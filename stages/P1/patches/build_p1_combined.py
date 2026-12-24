#!/usr/bin/env python3
"""
Build the cumulative P1 integrated Hi1620/D920S10 BIOS image.

Combines the three independently generated P1 component outputs on top of the
verified P0 image:
  * P1-1  PPTT  (AcpiPptt PE patches, 16 bytes)
  * P1-2  CPPC  (CppcInitDxe PE patch, 4 bytes)
  * P1-A  ACPI  (IORT2 RC id_count fix + SSDT4, nested FV grown to 0xa5c680)

Approach (option a):
  Start from the ACPI component output (which already contains the nested FV
  growth / file1 repack / SSDT4 and shifted file offsets), decompress its
  outer FFS LZMA payload, locate AcpiPptt and CppcInitDxe FFS files by exact
  GUID, verify their PE payloads differ from P0 by exactly the 16 / 4 expected
  bytes, apply those PE byte patches, then rebuild the outer GUIDed section,
  LZMA payload and FFS header/checksum deterministically.

Safety:
  * All inputs are opened read-only.
  * Refuses to overwrite an existing output path.
  * Refuses in-place output (output path equal to any input path).
  * Atomic publish via temporary file in the output directory.
  * Inputs are pinned by size and SHA-256.
"""

from __future__ import annotations

import argparse
import hashlib
import lzma
import os
import struct
import sys
import tempfile
import uuid
from pathlib import Path

# ---------------------------------------------------------------------------
# Fixed layout / expected identities
# ---------------------------------------------------------------------------
IMAGE_SIZE = 0x1000000

OUTER_FV_OFF = 0x8A0000
OUTER_FV_LEN = 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN          # 0xB80000
OUTER_FV_HDR_LEN = 0x48
OUTER_FV_BLOCK_LEN = 0x10000
OUTER_FV_GUID_RAW = bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3")

TARGET_OUTER_FILE_GUID = uuid.UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792")
TARGET_OUTER_FILE_OFF = 0x95EB38
TARGET_OUTER_FILE_TYPE = 0x0B
TARGET_SECTION_GUID_RAW = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
TARGET_SECTION_TYPE = 0x02
TARGET_SECTION_DATA_OFFSET = 0x18
TARGET_SECTION_ATTRS = 0x0001

LZMA_HDR_LEN = 13
LZMA_PROPS = 0x5D
LZMA_DICT_SIZE = 0x01000000
LZMA_LC = 3
LZMA_LP = 0
LZMA_PB = 2
LZMA_FILTERS = [{
    "id": lzma.FILTER_LZMA1,
    "dict_size": LZMA_DICT_SIZE,
    "lc": LZMA_LC,
    "lp": LZMA_LP,
    "pb": LZMA_PB,
}]

REDEC_PREFIX_LEN = 0x80
RAW_PREFIX_END = 0x7C
FV_IMAGE_SECTION_TYPE = 0x17
NESTED_FV_OFF = 0x80
P0_NESTED_FV_LEN = 0xA5C540
ACPI_NESTED_FV_LEN = 0xA5C680
P0_REDEC_SIZE = 0xA5C5C0
ACPI_REDEC_SIZE = 0xA5C700
ACPI_FV_IMAGE_SIZE = 0xA5C684
NESTED_FV_HDR_LEN = 0x48
NESTED_FV_BLOCK_LEN = 0x40
NESTED_FV_FILE_COUNT = 112
FFS_FIXED_FILE_CHECKSUM = 0xAA
FFS_STATE_VALID = 0xF8

ACPI_FILE1_INDEX = 55
ACPI_FILE1_OFF = 0x4B6978
ACPI_FILE1_SIZE = 0xAF0E
ACPI_FILE1_HDR_CKSUM = 0xD3
ACPI_SHIFT_FILE_FROM = 56
ACPI_SHIFT_BYTES = 0x198

GUID_ACPI_PPTT = uuid.UUID("65766562-49e7-11e8-817f-286ed489ee9b")
GUID_CPPC_INIT_DXE = uuid.UUID("5f5439b1-0526-4eef-9be3-a77f95a91ced")
GUID_CPPC_DECOY = uuid.UUID("5f5439b1-0526-4ffc-9be3-a77f95a91ced")

# Exact PE-relative byte patches for AcpiPptt (7 semantic fixes / 16 bytes).
# (PE payload offset, bytes in P0, bytes in P1)
PPTT_PE_PATCHES = [
    (0x068C, bytes.fromhex("00001f32"), bytes.fromhex("1f2003d5")),  # nop orr #2 (clear ID_VALID)
    (0x06B0, bytes.fromhex("83"),       bytes.fromhex("9f")),        # str wzr,[x20,#0xc]
    (0x093A, bytes.fromhex("81"),       bytes.fromhex("88")),        # L3 sets 0x800 -> 0x4000
    (0x0940, bytes.fromhex("e001"),     bytes.fromhex("0002")),      # L3 assoc 0xf -> 0x10
    (0x0A28, bytes.fromhex("1204"),     bytes.fromhex("2401")),      # b #0xeb8 (low 2 bytes)
    (0x0A2B, bytes.fromhex("94"),       bytes.fromhex("14")),        # b #0xeb8 (4th byte)
    (0x0E28, bytes.fromhex("000c1f32"), bytes.fromhex("40038052")),  # mov w0,#0x1a leaf flags
    (0x6750, bytes.fromhex("01"),       bytes.fromhex("02")),        # PPTT header revision 1 -> 2
]

# Exact PE-relative byte patch for CppcInitDxe (1 instruction / 4 bytes).
CPPC_PE_PATCHES = [
    (0x0D44, bytes.fromhex("e103002a"), bytes.fromhex("41018052")),  # mov w1,#0xa
]

# Expected component input hashes (size 16 MiB each).
EXPECTED_SHA = {
    "p0": "72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818",
    "pptt": "1e47be4bcacd3109d6ac42a1eb61a5b6e83b86ab33cd19b09e6985ccbc01f330",
    "cppc": "99cb9871db691d54dc50feffb26a1c5373e586a875f2dd15cd342db0703f7b7e",
    "acpi": "1b59065dec04b115db8d92635f98fddd26a40bcc41274ca3e31446a2b1e580c8",
}

DEFAULT_BASE = Path("/tmp/opencode/hi1620/fix_work/p1")
DEFAULT_P0 = DEFAULT_BASE / "p0_input.bin"
DEFAULT_PPTT = DEFAULT_BASE / "pptt" / "p1_pptt.bin"
DEFAULT_CPPC = DEFAULT_BASE / "cppc" / "p1_cppc_mem.bin"
DEFAULT_ACPI = DEFAULT_BASE / "acpi" / "p1_acpi_tables.bin"
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "p1_combined.bin"


class BuildError(RuntimeError):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise BuildError(msg)


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# FFS / FV / section helpers
# ---------------------------------------------------------------------------
def ffs_header_checksum(hdr24: bytes) -> int:
    check(len(hdr24) == 24, "FFS header must be 24 bytes")
    tmp = bytearray(hdr24)
    tmp[16] = 0  # header checksum
    tmp[17] = 0  # file checksum (fixed 0xAA marker)
    tmp[23] = 0  # state
    return (-sum(tmp)) & 0xFF


def validate_ffs_header(hdr: bytes, where: str) -> None:
    check(len(hdr) == 24, f"{where}: truncated FFS header")
    check(hdr[16] == ffs_header_checksum(hdr), f"{where}: bad FFS header checksum")
    check(hdr[17] == FFS_FIXED_FILE_CHECKSUM,
          f"{where}: unexpected FFS file checksum byte {hdr[17]:#x}")
    check(hdr[23] == FFS_STATE_VALID,
          f"{where}: unexpected FFS state byte {hdr[23]:#x}")


def validate_fv_header(buf: bytes, fv_off: int, fv_len: int, where: str,
                       expected_block_len: int | None = None) -> int:
    check(fv_off + fv_len <= len(buf), f"{where}: FV outside buffer")
    fv = buf[fv_off:fv_off + fv_len]
    check(len(fv) >= NESTED_FV_HDR_LEN, f"{where}: FV too small")
    check(fv[0x28:0x2C] == b"_FVH", f"{where}: missing _FVH signature")
    check(fv[0x10:0x20] == OUTER_FV_GUID_RAW, f"{where}: unexpected FV GUID")
    hdr_len = struct.unpack_from("<H", fv, 0x30)[0]
    check(hdr_len == NESTED_FV_HDR_LEN,
          f"{where}: unexpected FV header length {hdr_len:#x}")
    fv_len_field = struct.unpack_from("<Q", fv, 0x20)[0]
    check(fv_len_field == fv_len,
          f"{where}: FV length field {fv_len_field:#x} != {fv_len:#x}")
    words = struct.unpack_from(f"<{hdr_len // 2}H", fv, 0)
    check((sum(words) & 0xFFFF) == 0,
          f"{where}: bad FV header checksum (stored {struct.unpack_from('<H', fv, 0x32)[0]:#x})")
    blocks = struct.unpack_from("<I", fv, 0x38)[0]
    block_len = struct.unpack_from("<I", fv, 0x3C)[0]
    if expected_block_len is not None:
        check(block_len == expected_block_len,
              f"{where}: block length {block_len:#x} != {expected_block_len:#x}")
    check(block_len > 0 and blocks * block_len == fv_len,
          f"{where}: block map {blocks}*{block_len:#x} != FV length {fv_len:#x}")
    check(fv[0x40:0x48] == b"\x00" * 8,
          f"{where}: FV block map terminator not zero")
    return hdr_len


def parse_ffs_files_in_fv(buf: bytes, fv_off: int, fv_len: int, hdr_len: int, where: str):
    """Parse contiguous 8-byte-aligned FFS files, allowing trailing 0xFF free space."""
    end = fv_off + fv_len
    off = fv_off + hdr_len
    files = []
    trailing_ff_start = None

    while off < end:
        if buf[off:off + 2] == b"\xff\xff" and buf[off:end] == b"\xff" * (end - off):
            trailing_ff_start = off
            break

        check(off + 24 <= end, f"{where}: truncated FFS header at {off:#x}")
        hdr = buf[off:off + 24]
        validate_ffs_header(hdr, f"{where} FFS at {off:#x}")
        size = int.from_bytes(hdr[20:23], "little")
        check(size >= 24, f"{where}: FFS at {off:#x} has invalid size {size:#x}")
        check(off + size <= end, f"{where}: FFS at {off:#x} extends past FV end")

        files.append({
            "off": off,
            "size": size,
            "rel_off": off - fv_off,
            "hdr": hdr,
            "guid_raw": hdr[:16],
            "guid": uuid.UUID(bytes_le=hdr[:16]),
            "type": hdr[18],
            "attr": hdr[19],
            "state": hdr[23],
            "hc": hdr[16],
            "fc": hdr[17],
            "raw": buf[off:off + size],
        })

        next_off = off + size
        if next_off == end:
            off = end
            break
        aligned = align_up(next_off, 8)
        check(aligned <= end, f"{where}: FFS at {off:#x} alignment past FV end")
        pad = buf[next_off:aligned]
        check(pad == b"\xff" * len(pad),
              f"{where}: non-FF FFS padding after {off:#x}")
        off = aligned

    check(off == end or trailing_ff_start is not None,
          f"{where}: did not reach FV end")
    if trailing_ff_start is not None:
        check(set(buf[trailing_ff_start:end]) == {0xFF},
              f"{where}: trailing free space is not all 0xFF")
    return files, trailing_ff_start


def parse_sections(file_raw: bytes, where: str):
    """Parse 4-byte-aligned sections inside an FFS file (24-byte header first)."""
    p = 24
    end = len(file_raw)
    sections = []
    while p < end:
        check(p + 4 <= end, f"{where}: truncated section header at {p:#x}")
        sec_size = int.from_bytes(file_raw[p:p + 3], "little")
        sec_type = file_raw[p + 3]
        check(sec_size >= 4, f"{where}: section at {p:#x} has invalid size {sec_size:#x}")
        check(p + sec_size <= end,
              f"{where}: section at {p:#x} extends past file end")
        sections.append({
            "off": p,
            "file_rel": p,
            "size": sec_size,
            "type": sec_type,
            "raw": file_raw[p:p + sec_size],
            "payload": file_raw[p + 4:p + sec_size],
        })
        next_p = p + sec_size
        if next_p < end:
            aligned = align_up(next_p, 4)
            check(aligned <= end,
                  f"{where}: section alignment past file end at {p:#x}")
            pad = file_raw[next_p:aligned]
            check(pad == b"\x00" * len(pad),
                  f"{where}: section padding after {p:#x} is not zero")
            p = aligned
        else:
            p = next_p
    check(p == end, f"{where}: section parsing did not end at file end")
    return sections


def extract_pe(raw: bytes, where: str):
    secs = parse_sections(raw, where)
    pe_secs = [s for s in secs if s["type"] == 0x10]
    check(len(pe_secs) == 1, f"{where}: expected exactly one PE32 section, found {len(pe_secs)}")
    s = pe_secs[0]
    pe_file_rel = s["file_rel"] + 4
    payload = s["payload"]
    check(len(payload) >= 0x100, f"{where}: PE payload too small")
    check(payload[:2] == b"MZ", f"{where}: PE payload missing MZ")
    check(payload[0x80:0x84] == b"PE\x00\x00", f"{where}: PE payload missing PE signature")
    return payload, pe_file_rel, secs


def parse_image_component(path: Path, role: str, expected_sha: str, expected_redec_len: int):
    data = path.read_bytes()
    check(len(data) == IMAGE_SIZE,
          f"{role}: size {len(data):#x} != {IMAGE_SIZE:#x}")
    actual_sha = sha256(data)
    check(actual_sha == expected_sha,
          f"{role}: SHA-256 {actual_sha} != expected {expected_sha}")

    validate_fv_header(data, OUTER_FV_OFF, OUTER_FV_LEN, f"{role} outer FV",
                        expected_block_len=OUTER_FV_BLOCK_LEN)
    outer_files, _ = parse_ffs_files_in_fv(
        data, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, f"{role} outer FV")
    matches = [f for f in outer_files if f["guid"] == TARGET_OUTER_FILE_GUID]
    check(len(matches) == 1, f"{role}: expected one target outer FFS")
    target = matches[0]
    check(target["off"] == TARGET_OUTER_FILE_OFF,
          f"{role}: target outer FFS at {target['off']:#x} != {TARGET_OUTER_FILE_OFF:#x}")
    check(target["type"] == TARGET_OUTER_FILE_TYPE, f"{role}: target FFS type mismatch")
    check(outer_files[-1] is target, f"{role}: target outer FFS is not the last outer file")

    sec_off = target["off"] + 24
    sec_hdr = data[sec_off:sec_off + 24]
    check(len(sec_hdr) == 24, f"{role}: truncated outer section header")
    old_sec_size = int.from_bytes(sec_hdr[0:3], "little")
    check(sec_hdr[3] == TARGET_SECTION_TYPE, f"{role}: outer section not GUIDed")
    check(sec_hdr[4:20] == TARGET_SECTION_GUID_RAW, f"{role}: outer section GUID mismatch")
    check(int.from_bytes(sec_hdr[20:22], "little") == TARGET_SECTION_DATA_OFFSET,
          f"{role}: outer section data offset mismatch")
    check(int.from_bytes(sec_hdr[22:24], "little") == TARGET_SECTION_ATTRS,
          f"{role}: outer section attributes mismatch")
    check(old_sec_size == target["size"] - 24,
          f"{role}: outer section size {old_sec_size:#x} != FFS size-24")

    payload_off = sec_off + TARGET_SECTION_DATA_OFFSET
    payload_end = target["off"] + target["size"]
    payload = data[payload_off:payload_end]
    check(len(payload) == old_sec_size - TARGET_SECTION_DATA_OFFSET,
          f"{role}: outer LZMA payload length mismatch")
    check(len(payload) > LZMA_HDR_LEN, f"{role}: outer LZMA payload too short")
    hdr13 = payload[:LZMA_HDR_LEN]
    check(hdr13[0] == LZMA_PROPS, f"{role}: LZMA props byte {hdr13[0]:#x} != {LZMA_PROPS:#x}")
    check(int.from_bytes(hdr13[1:5], "little") == LZMA_DICT_SIZE,
          f"{role}: LZMA dict size mismatch")
    props = hdr13[0]
    lc, lp, pb = props % 9, (props // 9) % 5, (props // 9) // 5
    check((lc, lp, pb) == (LZMA_LC, LZMA_LP, LZMA_PB),
          f"{role}: unexpected LZMA lc/lp/pb {(lc, lp, pb)}")
    declared = int.from_bytes(hdr13[5:13], "little")
    check(declared == expected_redec_len,
          f"{role}: declared uncompressed size {declared:#x} != {expected_redec_len:#x}")
    redec = lzma.decompress(payload, format=lzma.FORMAT_ALONE)
    check(len(redec) == declared,
          f"{role}: decompressed size {len(redec):#x} != declared {declared:#x}")

    # Prefix: RAW section 0x7c/type 0x19 + FV_IMAGE section header at 0x7c
    check(int.from_bytes(redec[0:3], "little") == RAW_PREFIX_END and redec[3] == 0x19,
          f"{role}: decompressed prefix is not RAW 0x7c/0x19")
    check(set(redec[4:RAW_PREFIX_END]) == {0},
          f"{role}: prefix RAW payload not all zero")
    fv_image_size = int.from_bytes(redec[RAW_PREFIX_END:RAW_PREFIX_END + 3], "little")
    check(redec[RAW_PREFIX_END + 3] == FV_IMAGE_SECTION_TYPE,
          f"{role}: prefix at 0x7c is not FV_IMAGE section")
    check(fv_image_size == 4 + (expected_redec_len - NESTED_FV_OFF),
          f"{role}: FV_IMAGE section size {fv_image_size:#x} mismatch")

    nfv = redec[NESTED_FV_OFF:]
    check(len(nfv) == expected_redec_len - NESTED_FV_OFF,
          f"{role}: nested FV length mismatch")
    validate_fv_header(nfv, 0, len(nfv), f"{role} nested FV",
                        expected_block_len=NESTED_FV_BLOCK_LEN)
    files, trailing = parse_ffs_files_in_fv(nfv, 0, len(nfv), NESTED_FV_HDR_LEN, f"{role} nested FV")
    check(len(files) == NESTED_FV_FILE_COUNT,
          f"{role}: nested FV has {len(files)} files, expected {NESTED_FV_FILE_COUNT}")
    check(trailing is not None, f"{role}: nested FV has no trailing 0xFF free space")

    return {
        "role": role,
        "path": path,
        "img": data,
        "sha": actual_sha,
        "target": target,
        "sec_hdr": sec_hdr,
        "old_sec_size": old_sec_size,
        "payload": payload,
        "payload_off": payload_off,
        "hdr13": hdr13,
        "redec": redec,
        "nfv": nfv,
        "files": files,
        "trailing": trailing,
        "fv_image_size": fv_image_size,
    }


def find_unique_file(files, guid, where: str):
    matches = [i for i, f in enumerate(files) if f["guid"] == guid]
    check(len(matches) == 1,
          f"{where}: expected exactly one FFS with GUID {guid}, found {len(matches)}")
    return matches[0], files[matches[0]]


def verify_patch_specs(pe_old: bytes, pe_new: bytes, specs, where: str) -> int:
    """Verify old->new PE differs at exactly the specified bytes; return changed byte count."""
    expected_diff = set()
    for off, old, new in specs:
        check(len(old) == len(new) and len(old) > 0,
              f"{where}: malformed patch spec at {off:#x}")
        check(pe_old[off:off + len(old)] == old,
              f"{where}: old bytes at PE+{off:#x} = {pe_old[off:off + len(old)].hex()} != {old.hex()}")
        check(pe_new[off:off + len(new)] == new,
              f"{where}: new bytes at PE+{off:#x} = {pe_new[off:off + len(new)].hex()} != {new.hex()}")
        for k, (a, b) in enumerate(zip(old, new)):
            if a != b:
                expected_diff.add(off + k)
            else:
                check(False, f"{where}: patch spec byte at PE+{off + k:#x} is not a real change")
    actual_diff = {i for i in range(len(pe_old)) if pe_old[i] != pe_new[i]}
    check(len(pe_old) == len(pe_new), f"{where}: PE size changed")
    check(actual_diff == expected_diff,
          f"{where}: actual PE diff set ({len(actual_diff)} bytes) != expected ({len(expected_diff)} bytes)")
    return len(actual_diff)


def build(p0_path: Path, pptt_path: Path, cppc_path: Path, acpi_path: Path, output_path: Path):
    inputs = {
        "p0": p0_path,
        "pptt": pptt_path,
        "cppc": cppc_path,
        "acpi": acpi_path,
    }
    out_resolved = output_path.resolve()
    for role, p in inputs.items():
        check(out_resolved != p.resolve(),
              f"refusing to modify input in place: output equals {role} input {p}")
    check(not output_path.exists() and not output_path.is_symlink(),
          f"refusing to overwrite existing output: {output_path}")

    # ------------------------------------------------------------------
    # 1. Load and validate all inputs / decompress target nested FVs
    # ------------------------------------------------------------------
    p0 = parse_image_component(p0_path, "p0", EXPECTED_SHA["p0"], P0_REDEC_SIZE)
    pptt = parse_image_component(pptt_path, "pptt", EXPECTED_SHA["pptt"], P0_REDEC_SIZE)
    cppc = parse_image_component(cppc_path, "cppc", EXPECTED_SHA["cppc"], P0_REDEC_SIZE)
    acpi = parse_image_component(acpi_path, "acpi", EXPECTED_SHA["acpi"], ACPI_REDEC_SIZE)

    check(len(acpi["nfv"]) == ACPI_NESTED_FV_LEN,
          f"ACPI nested FV length {len(acpi['nfv']):#x} != {ACPI_NESTED_FV_LEN:#x}")
    check(acpi["fv_image_size"] == ACPI_FV_IMAGE_SIZE,
          f"ACPI FV_IMAGE size {acpi['fv_image_size']:#x} != {ACPI_FV_IMAGE_SIZE:#x}")

    # ------------------------------------------------------------------
    # 2. Verify PPTT / CPPC components and extract exact PE patches vs P0
    # ------------------------------------------------------------------
    pptt_idx, p0_pptt_file = find_unique_file(p0["files"], GUID_ACPI_PPTT, "P0")
    spptt_idx, pptt_file = find_unique_file(pptt["files"], GUID_ACPI_PPTT, "PPTT")
    check(pptt_idx == spptt_idx, "PPTT: AcpiPptt file index changed vs P0")
    check(p0_pptt_file["off"] == pptt_file["off"]
          and p0_pptt_file["size"] == pptt_file["size"] == 0x706E,
          "PPTT: AcpiPptt file offset/size changed")
    check([f["raw"] for f in p0["files"] if f["guid"] != GUID_ACPI_PPTT]
          == [f["raw"] for f in pptt["files"] if f["guid"] != GUID_ACPI_PPTT],
          "PPTT: a nested FFS other than AcpiPptt changed")
    check(p0["nfv"][:0x48] == pptt["nfv"][:0x48], "PPTT: nested FV header changed")

    p0_pptt_pe, p0_pptt_pe_rel, _ = extract_pe(p0_pptt_file["raw"], "P0 AcpiPptt")
    pptt_pe, pptt_pe_rel, pptt_secs = extract_pe(pptt_file["raw"], "PPTT AcpiPptt")
    check(p0_pptt_pe_rel == pptt_pe_rel == 0x58,
          f"PPTT: PE file-relative offset {p0_pptt_pe_rel:#x}/{pptt_pe_rel:#x} != 0x58")
    pptt_changed = verify_patch_specs(p0_pptt_pe, pptt_pe, PPTT_PE_PATCHES, "AcpiPptt PE")
    check(pptt_changed == 16, f"PPTT: changed PE bytes {pptt_changed} != 16")
    check(p0_pptt_file["raw"][:p0_pptt_pe_rel] == pptt_file["raw"][:pptt_pe_rel]
          and p0_pptt_file["raw"][p0_pptt_pe_rel + len(p0_pptt_pe):]
          == pptt_file["raw"][pptt_pe_rel + len(pptt_pe):],
          "PPTT: bytes outside PE payload changed")
    check(pptt_file["raw"] == p0_pptt_file["raw"][:p0_pptt_pe_rel] + pptt_pe
          + p0_pptt_file["raw"][p0_pptt_pe_rel + len(p0_pptt_pe):],
          "PPTT: FFS raw != P0 with only the PE payload replaced")

    cppc_idx, p0_cppc_file = find_unique_file(p0["files"], GUID_CPPC_INIT_DXE, "P0")
    scppc_idx, cppc_file = find_unique_file(cppc["files"], GUID_CPPC_INIT_DXE, "CPPC")
    check(cppc_idx == scppc_idx, "CPPC: CppcInitDxe file index changed vs P0")
    check(p0_cppc_file["off"] == cppc_file["off"]
          and p0_cppc_file["size"] == cppc_file["size"] == 0x82D0,
          "CPPC: CppcInitDxe file offset/size changed")
    check([f["raw"] for f in p0["files"] if f["guid"] != GUID_CPPC_INIT_DXE]
          == [f["raw"] for f in cppc["files"] if f["guid"] != GUID_CPPC_INIT_DXE],
          "CPPC: a nested FFS other than CppcInitDxe changed")
    check(p0["nfv"][:0x48] == cppc["nfv"][:0x48], "CPPC: nested FV header changed")

    p0_cppc_pe, p0_cppc_pe_rel, _ = extract_pe(p0_cppc_file["raw"], "P0 CppcInitDxe")
    cppc_pe, cppc_pe_rel, cppc_secs = extract_pe(cppc_file["raw"], "CPPC CppcInitDxe")
    check(p0_cppc_pe_rel == cppc_pe_rel == 0x34,
          f"CPPC: PE file-relative offset {p0_cppc_pe_rel:#x}/{cppc_pe_rel:#x} != 0x34")
    cppc_changed = verify_patch_specs(p0_cppc_pe, cppc_pe, CPPC_PE_PATCHES, "CppcInitDxe PE")
    check(cppc_changed == 4, f"CPPC: changed PE bytes {cppc_changed} != 4")
    check(p0_cppc_file["raw"][:p0_cppc_pe_rel] == cppc_file["raw"][:cppc_pe_rel]
          and p0_cppc_file["raw"][p0_cppc_pe_rel + len(p0_cppc_pe):]
          == cppc_file["raw"][cppc_pe_rel + len(cppc_pe):],
          "CPPC: bytes outside PE payload changed")
    check(cppc_file["raw"] == p0_cppc_file["raw"][:p0_cppc_pe_rel] + cppc_pe
          + p0_cppc_file["raw"][p0_cppc_pe_rel + len(p0_cppc_pe):],
          "CPPC: FFS raw != P0 with only the PE payload replaced")

    # Decoy same-prefix driver must exist and be untouched in the CPPC output.
    p0_decoy_i, p0_decoy = find_unique_file(p0["files"], GUID_CPPC_DECOY, "P0 decoy")
    cppc_decoy_i, cppc_decoy = find_unique_file(cppc["files"], GUID_CPPC_DECOY, "CPPC decoy")
    check(p0_decoy_i == cppc_decoy_i and p0_decoy["raw"] == cppc_decoy["raw"],
          "CPPC: decoy driver 5f5439b1-0526-4ffc-... changed")

    # ------------------------------------------------------------------
    # 3. Verify ACPI component diff structure vs P0 (growth + shifted files)
    # ------------------------------------------------------------------
    acpi_files = acpi["files"]
    check(len(acpi_files) == len(p0["files"]) == NESTED_FV_FILE_COUNT,
          "ACPI: nested file count mismatch")
    check(acpi_files[ACPI_FILE1_INDEX]["off"] == ACPI_FILE1_OFF
          and acpi_files[ACPI_FILE1_INDEX]["size"] == ACPI_FILE1_SIZE
          and acpi_files[ACPI_FILE1_INDEX]["hc"] == ACPI_FILE1_HDR_CKSUM,
          "ACPI: file1 offset/size/header checksum mismatch")
    for i in range(ACPI_FILE1_INDEX):
        check(acpi_files[i]["raw"] == p0["files"][i]["raw"]
              and acpi_files[i]["off"] == p0["files"][i]["off"]
              and acpi_files[i]["size"] == p0["files"][i]["size"],
              f"ACPI: nested file {i} before file1 changed")
    for i in range(ACPI_SHIFT_FILE_FROM, NESTED_FV_FILE_COUNT):
        check(acpi_files[i]["raw"] == p0["files"][i]["raw"],
              f"ACPI: shifted nested file {i} raw changed")
        check(acpi_files[i]["off"] == p0["files"][i]["off"] + ACPI_SHIFT_BYTES,
              f"ACPI: shifted nested file {i} offset mismatch")
        check(acpi_files[i]["size"] == p0["files"][i]["size"],
              f"ACPI: shifted nested file {i} size changed")
    check(p0["nfv"][:0x48] != acpi["nfv"][:0x48], "ACPI: nested FV header did not change")
    # Only FvLength (0x20..0x28), checksum (0x32..0x34) and block count (0x38..0x3c) may differ.
    hdr_diff = [i for i in range(0x48) if p0["nfv"][i] != acpi["nfv"][i]]
    allowed_hdr_diff = {0x20, 0x21, 0x32, 0x33, 0x38}
    check(set(hdr_diff) == allowed_hdr_diff,
          f"ACPI: nested FV header changed at unexpected offsets {[hex(x) for x in hdr_diff]}")
    check(p0["redec"][:RAW_PREFIX_END] == acpi["redec"][:RAW_PREFIX_END],
          "ACPI: decompressed prefix RAW 0x7c changed")
    check(p0["redec"][RAW_PREFIX_END:RAW_PREFIX_END + 3]
          != acpi["redec"][RAW_PREFIX_END:RAW_PREFIX_END + 3],
          "ACPI: FV_IMAGE size field did not change")
    # PCCT must be absent in both P0 and ACPI component.
    check(b"PCCT" not in acpi["redec"], "PCCT present in ACPI component decompressed buffer")
    check(b"PCCT" not in acpi["nfv"], "PCCT present in ACPI component nested FV")

    # ------------------------------------------------------------------
    # 4. Apply PPTT and CPPC PE patches to ACPI nested FV files
    # ------------------------------------------------------------------
    ai_pptt, acpi_pptt_file = find_unique_file(acpi["files"], GUID_ACPI_PPTT, "ACPI")
    ai_cppc, acpi_cppc_file = find_unique_file(acpi["files"], GUID_CPPC_INIT_DXE, "ACPI")
    check(acpi_pptt_file["off"] == p0_pptt_file["off"] + ACPI_SHIFT_BYTES,
          "ACPI: AcpiPptt not at shifted offset")
    check(acpi_cppc_file["off"] == p0_cppc_file["off"] + ACPI_SHIFT_BYTES,
          "ACPI: CppcInitDxe not at shifted offset")
    check(acpi_pptt_file["size"] == p0_pptt_file["size"]
          and acpi_cppc_file["size"] == p0_cppc_file["size"],
          "ACPI: target driver size changed")
    check(acpi_pptt_file["raw"] == p0_pptt_file["raw"],
          "ACPI component unexpectedly altered AcpiPptt")
    check(acpi_cppc_file["raw"] == p0_cppc_file["raw"],
          "ACPI component unexpectedly altered CppcInitDxe")

    def patch_ffs_pe(ffs_raw: bytes, pe_old: bytes, pe_rel: int, pe_new: bytes, specs, where: str) -> bytes:
        secs = parse_sections(ffs_raw, where)
        pe_sec = [s for s in secs if s["type"] == 0x10]
        check(len(pe_sec) == 1, f"{where}: expected one PE32 section")
        check(ffs_raw[pe_rel:pe_rel + len(pe_old)] == pe_old,
              f"{where}: ACPI FFS PE payload != P0 PE")
        patched_pe = bytearray(pe_old)
        for off, old, new in specs:
            check(patched_pe[off:off + len(old)] == old,
                  f"{where}: pre-patch bytes mismatch at PE+{off:#x}")
            patched_pe[off:off + len(new)] = new
        check(bytes(patched_pe) == pe_new,
              f"{where}: patched PE != component PE")
        return ffs_raw[:pe_rel] + bytes(patched_pe) + ffs_raw[pe_rel + len(pe_old):]

    new_pptt_raw = patch_ffs_pe(
        acpi_pptt_file["raw"], p0_pptt_pe, p0_pptt_pe_rel, pptt_pe,
        PPTT_PE_PATCHES, "combined AcpiPptt")
    new_cppc_raw = patch_ffs_pe(
        acpi_cppc_file["raw"], p0_cppc_pe, p0_cppc_pe_rel, cppc_pe,
        CPPC_PE_PATCHES, "combined CppcInitDxe")
    check(new_pptt_raw == pptt_file["raw"], "combined AcpiPptt raw != PPTT component raw")
    check(new_cppc_raw == cppc_file["raw"], "combined CppcInitDxe raw != CPPC component raw")
    check(len(new_pptt_raw) == acpi_pptt_file["size"]
          and len(new_cppc_raw) == acpi_cppc_file["size"],
          "combined driver FFS size changed")

    # Build combined nested FV in-place (file offsets/sizes unchanged from ACPI).
    new_nfv = bytearray(acpi["nfv"])
    new_nfv[acpi_pptt_file["off"]:acpi_pptt_file["off"] + acpi_pptt_file["size"]] = new_pptt_raw
    new_nfv[acpi_cppc_file["off"]:acpi_cppc_file["off"] + acpi_cppc_file["size"]] = new_cppc_raw
    new_nfv = bytes(new_nfv)
    check(len(new_nfv) == ACPI_NESTED_FV_LEN,
          "combined nested FV length changed")
    validate_fv_header(new_nfv, 0, len(new_nfv), "combined nested FV",
                        expected_block_len=NESTED_FV_BLOCK_LEN)
    check(new_nfv[:0x48] == acpi["nfv"][:0x48],
          "combined nested FV header changed vs ACPI component")

    new_files, new_trailing = parse_ffs_files_in_fv(
        new_nfv, 0, len(new_nfv), NESTED_FV_HDR_LEN, "combined nested FV")
    check(len(new_files) == NESTED_FV_FILE_COUNT,
          f"combined nested FV has {len(new_files)} files")
    check(new_trailing == acpi["trailing"],
          "combined nested FV trailing free-space offset changed")
    changed_vs_acpi = []
    for i, (a, b) in enumerate(zip(acpi["files"], new_files)):
        check(a["guid"] == b["guid"] and a["off"] == b["off"] and a["size"] == b["size"],
              f"combined nested file {i} layout/GUID changed vs ACPI")
        if a["raw"] != b["raw"]:
            changed_vs_acpi.append(i)
    check(changed_vs_acpi == sorted([ai_pptt, ai_cppc]),
          f"combined nested files changed vs ACPI = {changed_vs_acpi}, expected {[ai_pptt, ai_cppc]}")
    check(new_files[ai_pptt]["raw"] == pptt_file["raw"],
          "combined AcpiPptt != PPTT component")
    check(new_files[ai_cppc]["raw"] == cppc_file["raw"],
          "combined CppcInitDxe != CPPC component")
    check(new_files[ACPI_FILE1_INDEX]["raw"] == acpi_files[ACPI_FILE1_INDEX]["raw"],
          "combined file1 != ACPI component file1")
    # Final 112-file semantic expectation vs P0 / components:
    changed_semantics = {ACPI_FILE1_INDEX, ai_pptt, ai_cppc}
    for i, b in enumerate(new_files):
        if i == ACPI_FILE1_INDEX:
            continue
        if i == ai_pptt:
            expected = pptt["files"][i]["raw"]
        elif i == ai_cppc:
            expected = cppc["files"][i]["raw"]
        else:
            expected = p0["files"][i]["raw"]
        check(b["raw"] == expected,
              f"combined nested file {i} raw does not match expected merge")
    check(len(changed_semantics) == 3, "internal")

    # ------------------------------------------------------------------
    # 5. Rebuild decompressed buffer and LZMA payload
    # ------------------------------------------------------------------
    new_redec = acpi["redec"][:NESTED_FV_OFF] + new_nfv
    check(len(new_redec) == ACPI_REDEC_SIZE,
          f"combined decompressed length {len(new_redec):#x} != {ACPI_REDEC_SIZE:#x}")
    check(new_redec[:NESTED_FV_OFF] == acpi["redec"][:NESTED_FV_OFF],
          "combined decompressed prefix changed vs ACPI")
    check(new_redec[:RAW_PREFIX_END] == p0["redec"][:RAW_PREFIX_END],
          "combined decompressed RAW prefix changed vs P0")

    new_hdr13 = acpi["hdr13"]
    check(new_hdr13 == bytes.fromhex("5d0000000100c7a50000000000"),
          f"ACPI LZMA header {new_hdr13.hex()} unexpected")
    raw_stream = lzma.compress(new_redec, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    new_payload = new_hdr13 + raw_stream
    check(lzma.decompress(new_payload, format=lzma.FORMAT_ALONE) == new_redec,
          "new LZMA payload failed FORMAT_ALONE round-trip")
    rd = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    check(rd.decompress(raw_stream) == new_redec,
          "new raw LZMA1 stream round-trip failed")
    check(rd.eof and rd.unused_data == b"",
          "new raw LZMA1 stream has trailing data / missing EOS")

    # ------------------------------------------------------------------
    # 6. Rebuild outer GUIDed section and outer FFS (same target offset)
    # ------------------------------------------------------------------
    new_sec_size = TARGET_SECTION_DATA_OFFSET + len(new_payload)
    new_ffs_size = 24 + new_sec_size
    check(new_sec_size <= 0xFFFFFF and new_ffs_size <= 0xFFFFFF,
          "new outer FFS/section exceeds 24-bit size field")
    new_ffs_end = TARGET_OUTER_FILE_OFF + new_ffs_size
    check(new_ffs_end <= OUTER_FV_END,
          f"new outer FFS end {new_ffs_end:#x} past outer FV end")

    new_sec_hdr = bytearray(acpi["sec_hdr"])
    new_sec_hdr[0:3] = new_sec_size.to_bytes(3, "little")
    check(new_sec_hdr[3:] == acpi["sec_hdr"][3:],
          "outer section header fields other than size changed")

    new_ffs_hdr = bytearray(acpi["target"]["hdr"])
    new_ffs_hdr[20:23] = new_ffs_size.to_bytes(3, "little")
    new_ffs_hdr[16] = ffs_header_checksum(bytes(new_ffs_hdr))
    validate_ffs_header(bytes(new_ffs_hdr), "new outer FFS header")
    check(new_ffs_hdr[17] == FFS_FIXED_FILE_CHECKSUM
          and new_ffs_hdr[23] == FFS_STATE_VALID,
          "new outer FFS fixed checksum/state changed")

    new_ffs = bytes(new_ffs_hdr) + bytes(new_sec_hdr) + new_payload
    check(len(new_ffs) == new_ffs_size, "new outer FFS size mismatch")

    out = bytearray()
    out += p0["img"][:TARGET_OUTER_FILE_OFF]
    out += new_ffs
    out += b"\xff" * (OUTER_FV_END - new_ffs_end)
    out += p0["img"][OUTER_FV_END:]
    check(len(out) == IMAGE_SIZE, f"output size {len(out):#x} != {IMAGE_SIZE:#x}")
    out_bytes = bytes(out)

    # ------------------------------------------------------------------
    # 7. Final structural checks
    # ------------------------------------------------------------------
    check(out_bytes[:TARGET_OUTER_FILE_OFF] == p0["img"][:TARGET_OUTER_FILE_OFF],
          "output bytes before target outer FFS differ from P0")
    check(out_bytes[OUTER_FV_END:] == p0["img"][OUTER_FV_END:],
          "output bytes after outer FV differ from P0")
    check(set(out_bytes[new_ffs_end:OUTER_FV_END]) == {0xFF},
          "output outer FV tail is not all 0xFF")
    validate_fv_header(out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, "output outer FV",
                        expected_block_len=OUTER_FV_BLOCK_LEN)
    out_outer_files, _ = parse_ffs_files_in_fv(
        out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, "output outer FV")
    out_target = [f for f in out_outer_files if f["guid"] == TARGET_OUTER_FILE_GUID]
    check(len(out_target) == 1 and out_target[0]["off"] == TARGET_OUTER_FILE_OFF,
          "output target outer FFS lookup failed")
    check(out_target[0]["size"] == new_ffs_size
          and out_target[0]["type"] == TARGET_OUTER_FILE_TYPE,
          "output target outer FFS size/type mismatch")
    check(out_target[-1] is out_outer_files[-1], "output target outer FFS not last")
    check(int.from_bytes(out_bytes[TARGET_OUTER_FILE_OFF + 24:TARGET_OUTER_FILE_OFF + 27], "little")
          == new_sec_size, "output section size field mismatch")
    out_payload = out_bytes[acpi["payload_off"]:acpi["payload_off"] + len(new_payload)]
    check(out_payload == new_payload, "output LZMA payload mismatch")
    out_redec = lzma.decompress(out_payload, format=lzma.FORMAT_ALONE)
    check(out_redec == new_redec, "output LZMA round-trip mismatch")

    # ------------------------------------------------------------------
    # 8. Atomic write (never in place / never overwrite)
    # ------------------------------------------------------------------
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=output_path.name + ".",
                                    suffix=".tmp", dir=str(output_path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(out_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        check(not output_path.exists() and not output_path.is_symlink(),
              f"refusing to overwrite existing output: {output_path}")
        os.replace(tmp_name, output_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    # ------------------------------------------------------------------
    # 9. Summary
    # ------------------------------------------------------------------
    print(f"p0:      {p0_path} ({len(p0['img'])} bytes, sha256 {p0['sha']})")
    print(f"pptt:    {pptt_path} ({len(pptt['img'])} bytes, sha256 {pptt['sha']})")
    print(f"cppc:    {cppc_path} ({len(cppc['img'])} bytes, sha256 {cppc['sha']})")
    print(f"acpi:    {acpi_path} ({len(acpi['img'])} bytes, sha256 {acpi['sha']})")
    print(f"output:  {output_path} ({len(out_bytes)} bytes, sha256 {sha256(out_bytes)})")
    print(f"AcpiPptt: nested idx {ai_pptt} off {new_files[ai_pptt]['off']:#x} "
          f"size {new_files[ai_pptt]['size']:#x} PE+{p0_pptt_pe_rel:#x} patches "
          f"{len(PPTT_PE_PATCHES)} sites / {pptt_changed} bytes")
    print(f"CppcInitDxe: nested idx {ai_cppc} off {new_files[ai_cppc]['off']:#x} "
          f"size {new_files[ai_cppc]['size']:#x} PE+{p0_cppc_pe_rel:#x} patches "
          f"{len(CPPC_PE_PATCHES)} sites / {cppc_changed} bytes")
    print(f"nested FV: len {len(new_nfv):#x}, files {len(new_files)}, "
          f"trailing_ff {new_trailing:#x} ({len(new_nfv) - new_trailing:#x} bytes)")
    print(f"decompressed: {len(new_redec):#x} (FV_IMAGE size {int.from_bytes(new_redec[0x7c:0x7f], 'little'):#x})")
    print(f"LZMA: header {new_hdr13.hex()}, raw stream {len(raw_stream):#x}, "
          f"payload {len(new_payload):#x}")
    print(f"outer FFS: off {TARGET_OUTER_FILE_OFF:#x}, size {new_ffs_size:#x} "
          f"(hc {new_ffs_hdr[16]:#04x}), end {new_ffs_end:#x}, "
          f"outer section size {new_sec_size:#x}")
    print(f"outer tail: {new_ffs_end:#x}..{OUTER_FV_END:#x} all 0xff "
          f"({OUTER_FV_END - new_ffs_end:#x} bytes)")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Build cumulative P1 Hi1620 image from P0 + PPTT/CPPC/ACPI component outputs")
    parser.add_argument("--p0", type=Path, default=DEFAULT_P0,
                        help=f"P0 base image (default: {DEFAULT_P0})")
    parser.add_argument("--pptt", type=Path, default=DEFAULT_PPTT,
                        help=f"PPTT component output (default: {DEFAULT_PPTT})")
    parser.add_argument("--cppc", type=Path, default=DEFAULT_CPPC,
                        help=f"CPPC component output (default: {DEFAULT_CPPC})")
    parser.add_argument("--acpi", type=Path, default=DEFAULT_ACPI,
                        help=f"ACPI component output (default: {DEFAULT_ACPI})")
    parser.add_argument("--output", "-o", type=Path, default=DEFAULT_OUTPUT,
                        help=f"Output image (must not exist; default: {DEFAULT_OUTPUT})")
    args = parser.parse_args(argv)
    try:
        build(args.p0, args.pptt, args.cppc, args.acpi, args.output)
    except BuildError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
