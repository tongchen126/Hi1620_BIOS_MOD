#!/usr/bin/env python3
"""Patch the TF-A v1.4 BL31 inside the D920S10 BIOS FIP to enable MPAM.

P0-1 fix: make EL3 initialize MPAM3_EL3 = 0x8000000000000000
(MPAMEN=1, TRAPLOWER=0) before lower ELs run.

The approach matches dixyes/d920s10 patch_bl.c:
  * find every occurrence in BL31 of the 12-byte init sequence
        msr daifclr, #4 ; mov x0, #0 ; msr cptr_el3, x0
  * replace the middle `mov x0, #0` with a BL to a small stub
  * place the stub at the 4-byte-aligned address of the panic string
        "Unhandled Interrupt Exception in EL3.\n"

The stub is:
    mov  x0, #0x8000
    lsl  x0, x0, #48          ; x0 = 0x8000000000000000
    msr  mpam3_el3, x0        ; S3_6_C10_C5_0
    isb
    mov  x0, #0
    ret

Usage:
    patch_mpam.py <input.bin> <output.bin>

The input image is never modified.  The output must not already exist and
must be a different path from the input.  Any unexpected image layout,
pattern count, string count, or out-of-range branch causes a hard failure.
"""

from __future__ import annotations

import hashlib
import os
import struct
import sys
from pathlib import Path

# --- Fixed layout of the D920S10 16 MiB SPI image ---------------------------

IMAGE_SIZE = 16 * 1024 * 1024
FIP_OFFSET = 0xBA0000

FIP_MAGIC = 0x12345678AA640001
FIP_HEADER_PREFIX_SIZE = 16          # u64 magic + u64 serial
FIP_ENTRY_SIZE = 40                  # 16-byte UUID + 3 * u64
FIP_MAX_ENTRIES = 256                # sanity bound while scanning table

# FIP entry UUID for BL31: 6d08d447-fe4c-4698-9b95-2950cbbd5a00
# stored in FIP wire order (little-endian 128-bit value).
BL31_UUID = bytes.fromhex("47d4086d4cfe98469b952950cbbd5a00")
EXPECTED_BL31_FILE_OFFSET = 0x30C0
EXPECTED_BL31_SIZE = 0x10230

# msr daifclr, #4 ; mov x0, #0 ; msr cptr_el3, x0
INIT_PATTERN = bytes.fromhex("ff4403d5000080d240111ed5")
INIT_PATCH_OFFSET = 4                # offset of `mov x0, #0` inside pattern
INIT_MOV_X0_ZERO = bytes.fromhex("000080d2")

STUB_STRING = b"Unhandled Interrupt Exception in EL3.\n"

# mov x0,#0x8000 ; lsl x0,x0,#48 ; msr mpam3_el3,x0 ; isb ; mov x0,#0 ; ret
STUB = bytes.fromhex(
    "000090d2"
    "003c50d3"
    "00a51ed5"
    "df3f03d5"
    "000080d2"
    "c0035fd6"
)

BL_BASE_OPCODE = 0x94000000
BL_IMM26_MASK = 0x03FFFFFF
BL_IMM26_MIN = -(1 << 25)
BL_IMM26_MAX = (1 << 25) - 1


class PatchError(Exception):
    """Any condition that makes the image unsafe or unexpected to patch."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_all(haystack: bytes, needle: bytes) -> list[int]:
    """Return every (possibly overlapping) match offset of needle in haystack."""
    if not needle:
        raise ValueError("empty needle")
    hits: list[int] = []
    pos = 0
    while True:
        pos = haystack.find(needle, pos)
        if pos < 0:
            return hits
        hits.append(pos)
        pos += 1


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def parse_fip(image: bytes) -> tuple[int, int, list[dict], dict]:
    """Parse the FIP header and entry table at FIP_OFFSET.

    Entry table layout:
        u64 magic
        u64 serial
        N * { u8 uuid[16]; u64 file_offset; u64 file_size; u64 flags; }
    The table ends with an entry whose 16-byte UUID is all zeroes.
    """
    if len(image) != IMAGE_SIZE:
        raise PatchError(
            f"unexpected image size 0x{len(image):x}, expected 0x{IMAGE_SIZE:x}"
        )
    if FIP_OFFSET + FIP_HEADER_PREFIX_SIZE > len(image):
        raise PatchError("FIP offset outside image")

    magic, serial = struct.unpack_from("<QQ", image, FIP_OFFSET)
    if magic != FIP_MAGIC:
        raise PatchError(
            f"bad FIP magic 0x{magic:016x} at 0x{FIP_OFFSET:x}, "
            f"expected 0x{FIP_MAGIC:016x}"
        )

    entries: list[dict] = []
    pos = FIP_OFFSET + FIP_HEADER_PREFIX_SIZE
    terminator: dict | None = None
    for index in range(FIP_MAX_ENTRIES):
        if pos + FIP_ENTRY_SIZE > len(image):
            raise PatchError("FIP entry table runs past end of image")
        uuid = image[pos : pos + 16]
        file_offset, file_size, flags = struct.unpack_from("<QQQ", image, pos + 16)
        if uuid == b"\x00" * 16:
            terminator = {
                "index": index,
                "header_offset": pos,
                "file_offset": file_offset,
                "file_size": file_size,
                "flags": flags,
            }
            break
        if file_offset + file_size > len(image) - FIP_OFFSET:
            raise PatchError(
                f"FIP entry {index} (offset 0x{file_offset:x}, size 0x{file_size:x}) "
                "is outside the image"
            )
        entries.append(
            {
                "index": index,
                "header_offset": pos,
                "uuid": uuid,
                "file_offset": file_offset,
                "file_size": file_size,
                "flags": flags,
            }
        )
        pos += FIP_ENTRY_SIZE
    if terminator is None:
        raise PatchError("FIP entry table has no zero-UUID terminator")

    payload_start_rel = terminator["header_offset"] + FIP_ENTRY_SIZE - FIP_OFFSET
    for entry in entries:
        if entry["file_offset"] < payload_start_rel:
            raise PatchError(
                f"FIP entry {entry['index']} overlaps the FIP header"
            )

    if not entries:
        raise PatchError("FIP has no entries")
    return magic, serial, entries, terminator


def diff_ranges(original: bytes, patched: bytes) -> list[tuple[int, int, int]]:
    """Return (start, end_exclusive, byte_count) for contiguous diff runs."""
    if len(original) != len(patched):
        raise PatchError("internal error: image sizes differ")
    ranges: list[tuple[int, int, int]] = []
    i = 0
    n = len(original)
    while i < n:
        if original[i] == patched[i]:
            i += 1
            continue
        start = i
        while i < n and original[i] != patched[i]:
            i += 1
        ranges.append((start, i, i - start))
    return ranges


def build_patched_image(image: bytes) -> tuple[bytes, dict]:
    """Validate the image and return (patched_image, metadata)."""
    magic, serial, entries, terminator = parse_fip(image)

    bl31_entries = [e for e in entries if e["uuid"] == BL31_UUID]
    if len(bl31_entries) != 1:
        raise PatchError(f"expected exactly one BL31 FIP entry, found {len(bl31_entries)}")
    bl31 = bl31_entries[0]
    if bl31["file_offset"] != EXPECTED_BL31_FILE_OFFSET:
        raise PatchError(
            f"unexpected BL31 FIP file_offset 0x{bl31['file_offset']:x}, "
            f"expected 0x{EXPECTED_BL31_FILE_OFFSET:x}"
        )
    if bl31["file_size"] != EXPECTED_BL31_SIZE:
        raise PatchError(
            f"unexpected BL31 FIP file_size 0x{bl31['file_size']:x}, "
            f"expected 0x{EXPECTED_BL31_SIZE:x}"
        )

    bl31_abs = FIP_OFFSET + bl31["file_offset"]
    bl31_end = bl31_abs + bl31["file_size"]
    if bl31_end > len(image):
        raise PatchError("BL31 extends past end of image")
    bl31_data = image[bl31_abs:bl31_end]
    if len(bl31_data) != bl31["file_size"]:
        raise PatchError("internal error: short BL31 slice")

    init_matches = find_all(bl31_data, INIT_PATTERN)
    if not init_matches:
        raise PatchError("init pattern not found in BL31")
    for rel in init_matches:
        if rel % 4 != 0:
            raise PatchError(
                f"init pattern at unaligned BL31 offset 0x{rel:x}; refusing to patch"
            )
        if bl31_data[rel + INIT_PATCH_OFFSET : rel + INIT_PATCH_OFFSET + 4] != INIT_MOV_X0_ZERO:
            raise PatchError(f"init pattern at 0x{rel:x} lacks expected mov x0,#0")

    string_matches = find_all(bl31_data, STUB_STRING)
    if len(string_matches) != 1:
        raise PatchError(
            f"expected exactly one stub string in BL31, found {len(string_matches)}"
        )
    string_rel = string_matches[0]
    stub_rel = align_up(string_rel, 4)
    stub_len = len(STUB)
    if stub_rel + stub_len > len(bl31_data):
        raise PatchError("stub does not fit inside BL31")
    if not (
        string_rel <= stub_rel
        and stub_rel + stub_len <= string_rel + len(STUB_STRING)
    ):
        raise PatchError(
            f"stub range [0x{stub_rel:x}, 0x{stub_rel + stub_len:x}) is not "
            f"contained in the panic string at [0x{string_rel:x}, "
            f"0x{string_rel + len(STUB_STRING):x})"
        )

    for rel in init_matches:
        init_start = rel
        init_end = rel + len(INIT_PATTERN)
        if not (init_end <= stub_rel or stub_rel + stub_len <= init_start):
            raise PatchError(
                f"stub range overlaps init pattern at BL31 offset 0x{rel:x}"
            )

    patched = bytearray(image)
    patch_records: list[dict] = []
    for rel in init_matches:
        bl_rel = rel + INIT_PATCH_OFFSET
        delta_bytes = stub_rel - bl_rel
        if delta_bytes % 4 != 0:
            raise PatchError(
                f"BL target delta 0x{delta_bytes:x} is not 4-byte aligned"
            )
        imm26 = delta_bytes // 4
        if not (BL_IMM26_MIN <= imm26 <= BL_IMM26_MAX):
            raise PatchError(
                f"BL from BL31+0x{bl_rel:x} to stub at +0x{stub_rel:x} is out "
                f"of signed 26-bit range (imm26={imm26})"
            )
        bl_word = BL_BASE_OPCODE | (imm26 & BL_IMM26_MASK)
        bl_bytes = struct.pack("<I", bl_word)
        abs_bl = bl31_abs + bl_rel
        old_bytes = bytes(patched[abs_bl : abs_bl + 4])
        if old_bytes != INIT_MOV_X0_ZERO:
            raise PatchError(f"unexpected bytes at BL site 0x{abs_bl:x}")
        patched[abs_bl : abs_bl + 4] = bl_bytes
        patch_records.append(
            {
                "init_rel": rel,
                "init_abs": bl31_abs + rel,
                "bl_rel": bl_rel,
                "bl_abs": abs_bl,
                "bl_word": bl_word,
                "bl_bytes": bl_bytes,
                "imm26": imm26,
                "target_abs": abs_bl + imm26 * 4,
                "target_rel": bl_rel + imm26 * 4,
            }
        )

    stub_abs = bl31_abs + stub_rel
    old_stub_bytes = bytes(patched[stub_abs : stub_abs + stub_len])
    patched[stub_abs : stub_abs + stub_len] = STUB

    # Self-check: only the intended BL words and stub bytes may differ, and
    # every changed byte must be inside BL31.
    ranges = diff_ranges(image, bytes(patched))
    allowed: set[int] = set()
    for rec in patch_records:
        allowed.update(range(rec["bl_abs"], rec["bl_abs"] + 4))
    allowed.update(range(stub_abs, stub_abs + stub_len))
    changed = {i for start, end, _ in ranges for i in range(start, end)}
    unexpected = changed - allowed
    if unexpected:
        sample = sorted(unexpected)[:8]
        raise PatchError(
            "internal self-check failed: unexpected changed bytes at "
            + ", ".join(f"0x{x:x}" for x in sample)
        )
    outside_bl31 = [i for i in changed if not (bl31_abs <= i < bl31_end)]
    if outside_bl31:
        raise PatchError(
            "internal self-check failed: changed bytes outside BL31 at "
            + ", ".join(f"0x{x:x}" for x in sorted(outside_bl31)[:8])
        )
    if not ranges:
        raise PatchError("internal self-check failed: image unchanged")

    meta = {
        "magic": magic,
        "serial": serial,
        "entries": entries,
        "terminator": terminator,
        "bl31": bl31,
        "bl31_abs": bl31_abs,
        "bl31_end": bl31_end,
        "init_matches": init_matches,
        "string_rel": string_rel,
        "string_abs": bl31_abs + string_rel,
        "stub_rel": stub_rel,
        "stub_abs": stub_abs,
        "old_stub_bytes": old_stub_bytes,
        "patches": patch_records,
        "diff_ranges": ranges,
        "changed_count": len(changed),
    }
    return bytes(patched), meta


def format_report(
    in_path: Path,
    out_path: Path,
    in_sha: str,
    out_sha: str,
    meta: dict,
) -> str:
    lines: list[str] = []
    lines.append(f"Input:  {in_path}")
    lines.append(f"Input  SHA-256: {in_sha}")
    lines.append(f"Output: {out_path}")
    lines.append(f"Output SHA-256: {out_sha}")
    lines.append(f"Image size: 0x{IMAGE_SIZE:x} bytes")
    lines.append(
        f"FIP @ 0x{FIP_OFFSET:x}: magic=0x{meta['magic']:016x} "
        f"serial=0x{meta['serial']:x}"
    )
    lines.append("FIP entries:")
    for e in meta["entries"]:
        lines.append(
            f"  [{e['index']}] uuid={e['uuid'].hex()} "
            f"file_offset=0x{e['file_offset']:x} size=0x{e['file_size']:x} "
            f"flags=0x{e['flags']:x}"
        )
    t = meta["terminator"]
    lines.append(
        f"  [{t['index']}] zero-UUID terminator at 0x{t['header_offset']:x} "
        f"(file_offset=0x{t['file_offset']:x} size=0x{t['file_size']:x})"
    )
    bl31 = meta["bl31"]
    lines.append(
        f"BL31 entry: index={bl31['index']} file_offset=0x{bl31['file_offset']:x} "
        f"size=0x{bl31['file_size']:x} abs=0x{meta['bl31_abs']:x}..0x{meta['bl31_end']:x}"
    )
    lines.append(f"Init pattern matches in BL31: {len(meta['init_matches'])}")
    for rec in meta["patches"]:
        lines.append(
            f"  init rel=0x{rec['init_rel']:x} abs=0x{rec['init_abs']:x}; "
            f"BL rel=0x{rec['bl_rel']:x} abs=0x{rec['bl_abs']:x}: "
            f"word=0x{rec['bl_word']:08x} bytes={rec['bl_bytes'].hex()} "
            f"imm26={rec['imm26']} target=0x{rec['target_abs']:x}"
        )
    lines.append(
        f"Stub string at BL31 rel=0x{meta['string_rel']:x} "
        f"abs=0x{meta['string_abs']:x}; stub start rel=0x{meta['stub_rel']:x} "
        f"abs=0x{meta['stub_abs']:x} (4-byte aligned)"
    )
    lines.append(f"Stub bytes ({len(STUB)}): {STUB.hex()}")
    lines.append(f"Overwritten string bytes: {meta['old_stub_bytes'].hex()}")
    lines.append(
        f"Diff vs input: {meta['changed_count']} bytes in "
        f"{len(meta['diff_ranges'])} contiguous ranges"
    )
    for start, end, count in meta["diff_ranges"]:
        lines.append(
            f"  0x{start:08x}..0x{end:08x} (len 0x{count:x}, {count} bytes)"
        )
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(f"Usage: {argv[0]} <input.bin> <output.bin>", file=sys.stderr)
        return 2

    in_path = Path(argv[1])
    out_path = Path(argv[2])

    try:
        if not in_path.exists():
            raise PatchError(f"input file does not exist: {in_path}")
        if not in_path.is_file():
            raise PatchError(f"input is not a regular file: {in_path}")
        if out_path.exists():
            raise PatchError(f"output file already exists: {out_path}")
        if out_path.parent and not out_path.parent.is_dir():
            raise PatchError(f"output directory does not exist: {out_path.parent}")
        if os.path.realpath(in_path) == os.path.realpath(out_path):
            raise PatchError("refusing to write in-place (input and output are the same path)")

        image = in_path.read_bytes()
        in_sha = sha256(image)
        patched, meta = build_patched_image(image)
        out_sha = sha256(patched)

        # Exclusive create: never overwrite an existing output or input.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            fd = os.open(out_path, flags, 0o644)
        except FileExistsError as exc:
            raise PatchError(f"output file already exists: {out_path}") from exc
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(patched)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            try:
                out_path.unlink()
            except OSError:
                pass
            raise

        written = out_path.read_bytes()
        if len(written) != IMAGE_SIZE or sha256(written) != out_sha:
            try:
                out_path.unlink()
            except OSError:
                pass
            raise PatchError("post-write verification failed; output removed")
        if sha256(in_path.read_bytes()) != in_sha:
            raise PatchError("input image changed during patching (unexpected)")
    except PatchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(format_report(in_path, out_path, in_sha, out_sha, meta))
    print("PATCH OK")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
