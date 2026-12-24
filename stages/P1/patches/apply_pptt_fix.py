#!/usr/bin/env python3
"""
Patch the AcpiPptt DXE driver inside the compressed DXE firmware volume of
the verified P0 Hi1620/D920S10 image.

Fixed PPTT builder defects:
  1. Header revision template 1 -> 2 (ACPI 6.3 processor flags are rev-2).
  2. Helper 0x640 core/non-leaf node no longer has ACPI_PROCESSOR_ID_VALID;
     its ACPI processor ID field is written as 0.
  3. Leaf node flags 0x1e (ID_VALID|IS_THREAD|LEAF|IDENTICAL) -> 0x1a
     (ID_VALID|LEAF|IDENTICAL); one thread per core, no SMT.
  4. L3 geometry 32 MiB / 2048 sets / 15-way / 128 B (3.75 MiB product)
     -> 32 MiB / 16384 sets / 16-way / 128 B (exact 32 MiB product).
  5. Optional hardening: zero-length MADT entry now aborts (free buffer and
     return without installing a partial PPTT) instead of installing a
     truncated table.

All PE patches are same-size byte patches inside AcpiPptt; the FFS file size,
nested FV layout, and every other FFS file stay unchanged.  Only the outer
LZMA1 payload and its outer GUIDed-section/FFS header sizes/checksum and the
0xFF tail padding are rebuilt.

The script validates every layer, refuses in-place or existing output, and
creates the output only after full in-memory verification.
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
# Known verified P0 input and BIOS layout
# ---------------------------------------------------------------------------
IMAGE_SIZE = 0x1000000
INPUT_SHA256 = "72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818"

OUTER_FV_OFF = 0x8A0000
OUTER_FV_LEN = 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN  # 0xB80000
OUTER_FV_HDR_LEN = 0x48
OUTER_FV_GUID_RAW = bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3")

TARGET_FILE_OFF = 0x95EB38
TARGET_FILE_GUID_RAW = bytes.fromhex("93fd219e729c154c8c4be77f1db2d792")
TARGET_FILE_TYPE = 0x0B
TARGET_SECTION_OFF = 0x95EB50
TARGET_SECTION_TYPE = 0x02
TARGET_SECTION_GUID_RAW = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
TARGET_SECTION_DATA_OFFSET = 0x18
TARGET_SECTION_ATTRS = 0x0001

LZMA_OFF = TARGET_SECTION_OFF + TARGET_SECTION_DATA_OFFSET
LZMA_HDR_ORIG = bytes.fromhex("5d00000001c0c5a50000000000")
LZMA_DICT_SIZE = 0x01000000
LZMA_LC = 3
LZMA_LP = 0
LZMA_PB = 2
REDEC_SIZE = 0xA5C5C0

REDEC_PREFIX_LEN = 0x80
NESTED_FV_OFF = 0x80
NESTED_FV_LEN = 0xA5C540
NESTED_FV_HDR_LEN = 0x48
NESTED_FV_FILE_COUNT = 112

ACPI_FILE1_OFF = 0x4B6978
ACPI_FILE1_GUID = uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
ACPI_FILE1_SIZE = 0xAD76
ACPI_FILE1_SIGNATURES = [
    b"FACS", b"FACP", b"GTDT", b"MCFG", b"SPCR",
    b"APIC", b"DSDT", b"IORT", b"IORT", b"SSDT",
]

ACPI_FILE2_OFF = 0x4D7238
ACPI_FILE2_GUID = uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")
ACPI_FILE2_SIZE = 0x1CBD6

PPT_T_FILE_OFF = 0x4C7EF8
PPT_T_FILE_GUID = uuid.UUID("65766562-49e7-11e8-817f-286ed489ee9b")
PPT_T_FILE_SIZE = 0x706E
PPT_T_FILE_TYPE = 0x07
PPT_T_PE_SECTION_FILE_OFF = 0x54
PPT_T_PE_SECTION_SIZE = 0x7004
PPT_T_PE_SIZE = 0x7000

PE_ENTRY_RVA = 0x288
PE_SECTIONS = [
    (b".text", 0x6500, 0x240, 0x6500, 0x240),
    (b".data", 0x06C0, 0x6740, 0x06C0, 0x6740),
    (b".reloc", 0x0200, 0x6E00, 0x0200, 0x6E00),
]

LZMA_FILTERS = [{
    "id": lzma.FILTER_LZMA1,
    "dict_size": LZMA_DICT_SIZE,
    "lc": LZMA_LC,
    "lp": LZMA_LP,
    "pb": LZMA_PB,
}]

FFS_FIXED_FILE_CHECKSUM = 0xAA
FFS_STATE_VALID = 0xF8

# (name, PE file offset, original bytes, patched bytes, decoded intent)
PATCHES = [
    ("template_revision", 0x6750, bytes.fromhex("01"), bytes.fromhex("02"),
     "PPTT header template revision 1 -> 2"),
    ("helper_clear_id_valid", 0x068C, bytes.fromhex("00001f32"),
     bytes.fromhex("1f2003d5"),
     "helper 0x640: orr w0,w0,#2 -> nop (clear ID_VALID)"),
    ("helper_zero_acpi_id", 0x06B0, bytes.fromhex("830e00b9"),
     bytes.fromhex("9f0e00b9"),
     "helper 0x640: str w3,[x20,#0xc] -> str wzr,[x20,#0xc]"),
    ("l3_sets", 0x0938, bytes.fromhex("00008152"), bytes.fromhex("00008852"),
     "L3 sets mov w0,#0x800 -> mov w0,#0x4000"),
    ("l3_assoc", 0x0940, bytes.fromhex("e0018052"), bytes.fromhex("00028052"),
     "L3 associativity mov w0,#0xf -> mov w0,#0x10"),
    ("leaf_flags", 0x0E28, bytes.fromhex("000c1f32"), bytes.fromhex("40038052"),
     "leaf flags orr w0,w0,#0x1e -> mov w0,#0x1a"),
    ("madt_zero_len_abort", 0x0A28, bytes.fromhex("12040094"),
     bytes.fromhex("24010014"),
     "zero-length MADT entry: bl #0x1a70 -> b #0xeb8 (free + abort)"),
]


class PatchError(RuntimeError):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise PatchError(msg)


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ffs_header_checksum(hdr24: bytes) -> int:
    check(len(hdr24) == 24, "FFS header must be 24 bytes")
    tmp = bytearray(hdr24)
    tmp[16] = 0
    tmp[17] = 0
    tmp[23] = 0
    return (-sum(tmp)) & 0xFF


def validate_ffs_header(hdr: bytes, where: str) -> None:
    check(len(hdr) == 24, f"{where}: truncated FFS header")
    check(hdr[16] == ffs_header_checksum(hdr), f"{where}: bad FFS header checksum")
    check(hdr[17] == FFS_FIXED_FILE_CHECKSUM,
          f"{where}: unexpected FFS file checksum byte {hdr[17]:#x}")
    check(hdr[23] == FFS_STATE_VALID,
          f"{where}: unexpected FFS state byte {hdr[23]:#x}")


def validate_fv_header(buf: bytes, fv_off: int, fv_len: int, where: str) -> int:
    check(fv_off + fv_len <= len(buf), f"{where}: FV outside buffer")
    fv = buf[fv_off:fv_off + fv_len]
    check(len(fv) >= 0x48, f"{where}: FV too small")
    check(fv[0x28:0x2C] == b"_FVH", f"{where}: missing _FVH signature")
    check(fv[0x10:0x20] == OUTER_FV_GUID_RAW, f"{where}: unexpected FV GUID")
    hdr_len = struct.unpack_from("<H", fv, 0x30)[0]
    check(hdr_len == 0x48, f"{where}: unexpected FV header length {hdr_len:#x}")
    fv_len_field = struct.unpack_from("<Q", fv, 0x20)[0]
    check(fv_len_field == fv_len,
          f"{where}: FV length field {fv_len_field:#x} != {fv_len:#x}")
    words = struct.unpack_from(f"<{hdr_len // 2}H", fv, 0)
    check((sum(words) & 0xFFFF) == 0, f"{where}: bad FV header checksum")
    return hdr_len


def parse_ffs_files_in_fv(buf: bytes, fv_off: int, fv_len: int, hdr_len: int,
                          where: str):
    end = fv_off + fv_len
    off = fv_off + hdr_len
    files = []
    trailing_ff_start = None
    while off < end:
        remaining = end - off
        if buf[off:end] == b"\xff" * remaining:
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
    return files, trailing_ff_start


def parse_sections(buf: bytes, file_off: int, file_size: int, where: str):
    p = file_off + 24
    end = file_off + file_size
    sections = []
    while p < end:
        check(p + 4 <= end, f"{where}: truncated section header at {p:#x}")
        sec_size = int.from_bytes(buf[p:p + 3], "little")
        sec_type = buf[p + 3]
        check(sec_size >= 4, f"{where}: section at {p:#x} invalid size {sec_size:#x}")
        check(p + sec_size <= end, f"{where}: section at {p:#x} past file end")
        sections.append({
            "off": p,
            "off_rel": p - file_off,
            "size": sec_size,
            "type": sec_type,
            "hdr": buf[p:p + 4],
            "payload": buf[p + 4:p + sec_size],
            "raw": buf[p:p + sec_size],
        })
        next_p = p + sec_size
        if next_p < end:
            aligned = align_up(next_p, 4)
            check(aligned <= end, f"{where}: section padding past file end")
            pad = buf[next_p:aligned]
            check(pad == b"\x00" * len(pad),
                  f"{where}: non-zero section padding after {p:#x}")
            p = aligned
        else:
            p = next_p
    check(p == end, f"{where}: section parsing did not end at file end")
    return sections


def parse_pe_sections(pe: bytes):
    check(len(pe) >= 0x240, "PE too short")
    check(pe[:2] == b"MZ", "PE missing MZ")
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    check(e_lfanew == 0x80, f"unexpected PE e_lfanew {e_lfanew:#x}")
    check(pe[e_lfanew:e_lfanew + 4] == b"PE\0\0", "PE signature missing")
    machine, nsec = struct.unpack_from("<HH", pe, e_lfanew + 4)
    opt_size = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
    check(machine == 0xAA64, f"unexpected PE machine {machine:#x}")
    check(nsec == len(PE_SECTIONS), f"unexpected PE section count {nsec}")
    check(opt_size == 0xF0, f"unexpected PE optional header size {opt_size:#x}")
    opt = pe[e_lfanew + 24:e_lfanew + 24 + opt_size]
    check(len(opt) == opt_size, "truncated PE optional header")
    check(struct.unpack_from("<H", opt, 0)[0] == 0x20B, "PE is not PE32+")
    check(struct.unpack_from("<I", opt, 16)[0] == PE_ENTRY_RVA,
          "unexpected PE entry RVA")
    check(struct.unpack_from("<Q", opt, 24)[0] == 0, "unexpected PE image base")
    check(struct.unpack_from("<I", opt, 0x40)[0] == 0,
          "unexpected non-zero PE checksum")
    sec_tbl = e_lfanew + 24 + opt_size
    out = []
    for idx, (name, vsz, va, rsz, raw) in enumerate(PE_SECTIONS):
        e = pe[sec_tbl + idx * 40:sec_tbl + (idx + 1) * 40]
        gname = e[:8].rstrip(b"\0")
        gvsz, gva, grsz, graw = struct.unpack_from("<IIII", e, 8)
        check(gname == name, f"PE section {idx} name {gname!r} != {name!r}")
        check((gvsz, gva, grsz, graw) == (vsz, va, rsz, raw),
              f"PE section {idx} layout mismatch")
        out.append({
            "name": name, "vsize": vsz, "va": va,
            "rsize": rsz, "raw": raw, "raw_bytes": pe[raw:raw + rsz],
        })
    return out


def parse_pe_relocations(pe: bytes):
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    opt_size = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
    opt = pe[e_lfanew + 24:e_lfanew + 24 + opt_size]
    rva, sz = struct.unpack_from("<II", opt, 0x70 + 5 * 8)
    check(rva == 0x6E00 and sz == 0x200, "unexpected base relocation directory")
    p = rva
    end = rva + sz
    relocs = []
    while p < end:
        page, bsz = struct.unpack_from("<II", pe, p)
        if bsz == 0:
            break
        check(bsz >= 8 and p + bsz <= end, "bad base relocation block")
        for j in range(8, bsz, 2):
            ent = struct.unpack_from("<H", pe, p + j)[0]
            typ, off = ent >> 12, ent & 0xFFF
            if typ:
                check(typ == 10, f"unexpected relocation type {typ}")
                relocs.append(page + off)
        p += bsz
    return relocs


def validate_acpi_header(payload: bytes, sig: bytes, where: str,
                         exact_length: bool = False,
                         require_checksum: bool = False) -> int:
    check(len(payload) >= 36, f"{where}: ACPI table too short")
    check(payload[:4] == sig,
          f"{where}: expected signature {sig!r}, got {payload[:4]!r}")
    length = int.from_bytes(payload[4:8], "little")
    if exact_length:
        check(length == len(payload),
              f"{where}: ACPI length {length:#x} != payload {len(payload):#x}")
    else:
        check(36 <= length <= len(payload),
              f"{where}: ACPI length {length:#x} outside payload {len(payload):#x}")
    if require_checksum:
        check((sum(payload) & 0xFF) == 0, f"{where}: invalid ACPI checksum")
    return length


def validate_acpi_storage_and_pptt(redec: bytes, where: str):
    """Validate P0 ACPI files, P0-2 PCCT removal, and AcpiPptt structure."""
    prefix = redec[:REDEC_PREFIX_LEN]
    check(int.from_bytes(prefix[0:3], "little") == 0x7C and prefix[3] == 0x19,
          f"{where}: prefix RAW section 0x7c mismatch")
    check(int.from_bytes(prefix[0x7C:0x7F], "little") == 4 + NESTED_FV_LEN
          and prefix[0x7F] == 0x17,
          f"{where}: prefix FV_IMAGE section 0xa5c544 mismatch")
    check(redec[REDEC_PREFIX_LEN:] == redec[NESTED_FV_OFF:],
          f"{where}: nested FV offset mismatch")
    nested = redec[NESTED_FV_OFF:]
    check(len(nested) == NESTED_FV_LEN, f"{where}: nested FV length mismatch")
    validate_fv_header(nested, 0, NESTED_FV_LEN, f"{where} nested FV")
    files, trailing_ff = parse_ffs_files_in_fv(
        nested, 0, NESTED_FV_LEN, NESTED_FV_HDR_LEN, f"{where} nested FV")
    check(len(files) == NESTED_FV_FILE_COUNT,
          f"{where}: nested FV has {len(files)} files, expected {NESTED_FV_FILE_COUNT}")
    check(trailing_ff is not None and set(nested[trailing_ff:]) == {0xFF},
          f"{where}: nested FV bad trailing free space")

    file1 = next((f for f in files if f["off"] == ACPI_FILE1_OFF), None)
    check(file1 is not None, f"{where}: ACPI file1 missing at {ACPI_FILE1_OFF:#x}")
    check(file1["guid"] == ACPI_FILE1_GUID and file1["type"] == 0x02
          and file1["size"] == ACPI_FILE1_SIZE,
          f"{where}: ACPI file1 identity/size mismatch")
    f1_secs = parse_sections(nested, file1["off"], file1["size"],
                             f"{where} ACPI file1")
    check(len(f1_secs) == len(ACPI_FILE1_SIGNATURES),
          f"{where}: ACPI file1 section count {len(f1_secs)}")
    for idx, (sec, sig) in enumerate(zip(f1_secs, ACPI_FILE1_SIGNATURES)):
        check(sec["type"] == 0x19, f"{where}: ACPI file1 section {idx} not RAW")
        if sig == b"FACS":
            check(len(sec["payload"]) >= 64 and sec["payload"][:4] == b"FACS",
                  f"{where}: ACPI file1 FACS invalid")
        else:
            validate_acpi_header(sec["payload"], sig,
                                 f"{where} ACPI file1 section {idx}")
    ssdt3_payload = f1_secs[-1]["payload"]
    check(len(ssdt3_payload) == 0xD6, f"{where}: SSDT3 length {len(ssdt3_payload):#x}")
    check(int.from_bytes(ssdt3_payload[4:8], "little") == 0xD6 and
          (sum(ssdt3_payload) & 0xFF) == 0 and ssdt3_payload[8] == 2 and
          ssdt3_payload[10:16] == b"HUAWEI" and
          ssdt3_payload[16:24] == b"D920FIX " and
          int.from_bytes(ssdt3_payload[24:28], "little") == 1,
          f"{where}: SSDT3 (new P0-3/P0-4 table in file1) invalid/changed")

    file2 = next((f for f in files if f["off"] == ACPI_FILE2_OFF), None)
    check(file2 is not None, f"{where}: ACPI file2 missing at {ACPI_FILE2_OFF:#x}")
    check(file2["guid"] == ACPI_FILE2_GUID and file2["type"] == 0x02
          and file2["size"] == ACPI_FILE2_SIZE,
          f"{where}: ACPI file2 identity/size mismatch")
    f2_secs = parse_sections(nested, file2["off"], file2["size"],
                             f"{where} ACPI file2")
    check(len(f2_secs) == 2, f"{where}: ACPI file2 has {len(f2_secs)} sections")
    for idx, (sec, exp_rev) in enumerate(zip(f2_secs, (0x18, 0x20))):
        check(sec["type"] == 0x19, f"{where}: ACPI file2 section {idx} not RAW")
        validate_acpi_header(sec["payload"], b"SSDT",
                             f"{where} ACPI file2 section {idx}",
                             exact_length=True, require_checksum=True)
        check(int.from_bytes(sec["payload"][24:28], "little") == exp_rev,
              f"{where}: ACPI file2 SSDT{idx+1} OEM revision mismatch")
        check(sec["payload"][:4] != b"PCCT", f"{where}: PCCT still present in file2")
    check(all(s["payload"][:4] != b"PCCT" for s in f2_secs),
          f"{where}: PCCT signature present in file2 (P0-2 lost)")

    pptt = next((f for f in files if f["off"] == PPT_T_FILE_OFF), None)
    check(pptt is not None, f"{where}: AcpiPptt FFS missing")
    check(pptt["guid"] == PPT_T_FILE_GUID and pptt["type"] == PPT_T_FILE_TYPE
          and pptt["attr"] == 0 and pptt["size"] == PPT_T_FILE_SIZE,
          f"{where}: AcpiPptt FFS identity/size mismatch")
    psecs = parse_sections(nested, pptt["off"], pptt["size"], f"{where} AcpiPptt")
    check([(s["type"], s["size"]) for s in psecs] ==
          [(0x13, 0x3A), (0x10, PPT_T_PE_SECTION_SIZE), (0x15, 0x16)],
          f"{where}: AcpiPptt section layout mismatch")
    check(psecs[1]["off_rel"] == PPT_T_PE_SECTION_FILE_OFF,
          f"{where}: AcpiPptt PE section offset mismatch")
    pe = psecs[1]["payload"]
    check(len(pe) == PPT_T_PE_SIZE, f"{where}: PE payload size mismatch")
    return files, file1, file2, f1_secs, f2_secs, pptt, psecs, pe, nested


def build(input_path: Path, output_path: Path) -> None:
    in_resolved = input_path.resolve()
    out_resolved = output_path.resolve()
    check(in_resolved != out_resolved, "refusing in-place output (same path)")
    check(not output_path.exists(), f"refusing to overwrite existing output {output_path}")
    if input_path.exists() and output_path.exists():
        check(not os.path.samefile(input_path, output_path),
              "refusing in-place output (same file)")

    image = input_path.read_bytes()
    check(len(image) == IMAGE_SIZE,
          f"input size {len(image):#x} != expected {IMAGE_SIZE:#x}")
    in_sha = sha256(image)
    check(in_sha == INPUT_SHA256,
          f"input SHA-256 {in_sha} != expected verified P0 image {INPUT_SHA256}")

    # ------------------------------------------------------------------
    # 1. Outer FV / GUIDed LZMA section / target outer FFS
    # ------------------------------------------------------------------
    validate_fv_header(image, OUTER_FV_OFF, OUTER_FV_LEN, "outer FV")
    outer_files, outer_trailing = parse_ffs_files_in_fv(
        image, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, "outer FV")
    check(len(outer_files) > 0, "outer FV has no FFS files")
    target = outer_files[-1]
    check(target["off"] == TARGET_FILE_OFF,
          f"last outer FFS at {target['off']:#x}, expected {TARGET_FILE_OFF:#x}")
    check(target["guid_raw"] == TARGET_FILE_GUID_RAW
          and target["type"] == TARGET_FILE_TYPE and target["attr"] == 0,
          "target outer FFS identity mismatch")
    old_ffs_size = target["size"]
    old_ffs_end = target["off"] + old_ffs_size
    check(old_ffs_end <= OUTER_FV_END, "target outer FFS past outer FV")
    check(set(image[old_ffs_end:OUTER_FV_END]) == {0xFF},
          "outer FV tail after target outer FFS is not all 0xFF")
    check(outer_trailing is not None,
          "outer FV parser did not report trailing free space")

    sec_hdr = image[TARGET_SECTION_OFF:TARGET_SECTION_OFF + 24]
    check(len(sec_hdr) == 24, "truncated outer GUIDed section header")
    old_sec_size = int.from_bytes(sec_hdr[0:3], "little")
    check(sec_hdr[3] == TARGET_SECTION_TYPE
          and sec_hdr[4:20] == TARGET_SECTION_GUID_RAW
          and int.from_bytes(sec_hdr[20:22], "little") == TARGET_SECTION_DATA_OFFSET
          and int.from_bytes(sec_hdr[22:24], "little") == TARGET_SECTION_ATTRS,
          "outer GUIDed section header fields mismatch")
    check(old_sec_size == old_ffs_size - 24,
          "outer section size != outer FFS size - 24")
    old_lzma_end = TARGET_SECTION_OFF + old_sec_size
    check(old_lzma_end == old_ffs_end,
          "outer section end != outer FFS end")
    check(LZMA_OFF == TARGET_SECTION_OFF + TARGET_SECTION_DATA_OFFSET,
          "LZMA offset mismatch")

    lzma_hdr = image[LZMA_OFF:LZMA_OFF + 13]
    check(lzma_hdr == LZMA_HDR_ORIG, f"unexpected LZMA header {lzma_hdr.hex()}")
    old_payload = image[LZMA_OFF:old_lzma_end]
    redec = lzma.decompress(old_payload, format=lzma.FORMAT_ALONE)
    check(len(redec) == REDEC_SIZE,
          f"decompressed size {len(redec):#x} != {REDEC_SIZE:#x}")
    raw_dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    check(raw_dec.decompress(old_payload[13:]) == redec,
          "raw LZMA1 stream does not match FORMAT_ALONE output")

    # ------------------------------------------------------------------
    # 2. Decompressed nested FV, P0 ACPI state, AcpiPptt PE, patch sites
    # ------------------------------------------------------------------
    (nested_files, file1, file2, f1_secs, f2_secs,
     pptt, psecs, old_pe, nested_old) = validate_acpi_storage_and_pptt(
        redec, "input")
    pe_sections = parse_pe_sections(old_pe)
    relocs = parse_pe_relocations(old_pe)

    # Template at .data+8 = PE 0x6748 (24 bytes) sanity + revision byte.
    tmpl = old_pe[0x6748:0x6748 + 0x24]
    check(tmpl[:4] == b"PPTT" and int.from_bytes(tmpl[4:8], "little") == 0x24
          and tmpl[8] == 1 and tmpl[9] == 0
          and tmpl[10:16] == b"HISI  " and tmpl[16:24] == b"HIP08   "
          and tmpl[24:28] == b"\0\0\0\0" and tmpl[28:32] == b"HISI"
          and tmpl[32:36] == bytes.fromhex("24111520"),
          "unexpected original PPTT header template")

    # Exact patch-site validation and relocation sanity.
    patched_pe = bytearray(old_pe)
    patch_abs_offsets = []
    for name, off, old_b, new_b, desc in PATCHES:
        check(len(old_b) == len(new_b) and len(old_b) in (1, 4),
              f"{name}: bad patch length")
        check(old_pe[off:off + len(old_b)] == old_b,
              f"{name}: original bytes at PE+{off:#x} are "
              f"{old_pe[off:off + len(old_b)].hex()}, expected {old_b.hex()}")
        check(all(not (off <= r < off + len(old_b)) for r in relocs),
              f"{name}: patch site is covered by a base relocation")
        patched_pe[off:off + len(new_b)] = new_b
        patch_abs_offsets.append((name, off, len(old_b)))
    patched_pe = bytes(patched_pe)
    check(len(patched_pe) == len(old_pe), "patched PE size changed")
    check(patched_pe[0x6748 + 8] == 2, "patched template revision is not 2")

    # Apply PE patches to the decompressed image at the PE section payload.
    pe_payload_off = psecs[1]["off_rel"] + 4
    check(pe_payload_off == PPT_T_PE_SECTION_FILE_OFF + 4,
          "PE payload offset mismatch")
    pe_nested_base = pptt["off"] + pe_payload_off
    pe_redec_base = NESTED_FV_OFF + pe_nested_base
    check(nested_old[pe_nested_base:pe_nested_base + len(old_pe)] == old_pe,
          "PE payload not located at expected nested offset")
    check(redec[pe_redec_base:pe_redec_base + len(old_pe)] == old_pe,
          "PE payload not located at expected decompressed offset")

    new_redec = bytearray(redec)
    for name, off, old_b, new_b, desc in PATCHES:
        length = len(old_b)
        abs_off = pe_redec_base + off
        check(bytes(new_redec[abs_off:abs_off + length]) == old_b,
              f"{name}: redec bytes mismatch before patch")
        new_redec[abs_off:abs_off + length] = new_b
    new_redec = bytes(new_redec)
    check(len(new_redec) == REDEC_SIZE, "new redec length changed")

    # Expected decompressed changed-byte set is exactly the union of patch bytes.
    expected_changed = set()
    for name, off, old_b, new_b, desc in PATCHES:
        for i in range(len(old_b)):
            if old_b[i] != new_b[i]:
                expected_changed.add(pe_redec_base + off + i)
    actual_changed = {i for i, (a, b) in enumerate(zip(redec, new_redec)) if a != b}
    check(actual_changed == expected_changed,
          f"unexpected decompressed changed bytes: {len(actual_changed)} vs "
          f"{len(expected_changed)}")

    # ------------------------------------------------------------------
    # 3. Validate patched nested FV / P0 state / only AcpiPptt changed
    # ------------------------------------------------------------------
    (new_nested_files, n_file1, n_file2, n_f1_secs, n_f2_secs,
     n_pptt, n_psecs, new_pe, new_nested) = validate_acpi_storage_and_pptt(
        new_redec, "patched")
    check(new_pe == patched_pe, "patched PE bytes in redec mismatch")
    check(len(new_nested) == len(nested_old), "nested FV length changed")
    check(new_nested[:NESTED_FV_HDR_LEN] == nested_old[:NESTED_FV_HDR_LEN],
          "nested FV header changed")
    check(len(new_nested_files) == len(nested_files) == NESTED_FV_FILE_COUNT,
          "nested FFS count mismatch")
    for idx, (old_f, new_f) in enumerate(zip(nested_files, new_nested_files)):
        check(old_f["off"] == new_f["off"], f"nested FFS {idx} moved")
        check(old_f["size"] == new_f["size"], f"nested FFS {idx} size changed")
        check(old_f["hdr"] == new_f["hdr"], f"nested FFS {idx} header changed")
        if old_f["off"] == pptt["off"]:
            check(new_f["raw"] != old_f["raw"], "AcpiPptt FFS bytes did not change")
            check(len(new_f["raw"]) == len(old_f["raw"]) == PPT_T_FILE_SIZE,
                  "AcpiPptt FFS size changed")
        else:
            check(new_f["raw"] == old_f["raw"],
                  f"nested FFS {idx} at {old_f['off']:#x} changed unexpectedly")
    # The target FFS diff must also equal exactly the PE patch bytes.
    old_target_raw = nested_old[pptt["off"]:pptt["off"] + pptt["size"]]
    new_target_raw = new_nested[n_pptt["off"]:n_pptt["off"] + n_pptt["size"]]
    target_changed = {i for i, (a, b) in enumerate(zip(old_target_raw, new_target_raw))
                      if a != b}
    target_expected = set()
    for name, off, old_b, new_b, desc in PATCHES:
        for i in range(len(old_b)):
            if old_b[i] != new_b[i]:
                target_expected.add(pe_payload_off + off + i)
    check(target_changed == target_expected,
          "AcpiPptt FFS diff is not exactly the expected patch bytes")
    check(n_file1["raw"] == file1["raw"] and n_file2["raw"] == file2["raw"],
          "P0 ACPI storage file1/file2 changed")
    check(n_f1_secs[-1]["payload"] == f1_secs[-1]["payload"],
          "P0 SSDT3 in file1 changed")
    check([s["raw"] for s in n_f2_secs] == [s["raw"] for s in f2_secs],
          "P0 ACPI file2 sections changed")
    check(new_redec[:REDEC_PREFIX_LEN] == redec[:REDEC_PREFIX_LEN],
          "decompressed prefix changed")
    check(new_redec[REDEC_PREFIX_LEN:] == new_nested, "new nested FV offset mismatch")

    # ------------------------------------------------------------------
    # 4. Recompress raw LZMA1, rebuild outer section/FFS, pad free tail
    # ------------------------------------------------------------------
    raw_stream = lzma.compress(new_redec, format=lzma.FORMAT_RAW,
                               filters=LZMA_FILTERS)
    new_payload = lzma_hdr + raw_stream
    check(lzma.decompress(new_payload, format=lzma.FORMAT_ALONE) == new_redec,
          "new LZMA FORMAT_ALONE round-trip failed")
    raw_dec2 = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    check(raw_dec2.decompress(raw_stream) == new_redec,
          "new raw LZMA1 round-trip failed")
    check(len(new_payload) <= 0xFFFFFF - 24 - 24,
          "new LZMA payload too large")

    new_sec_size = TARGET_SECTION_DATA_OFFSET + len(new_payload)
    new_ffs_size = 24 + new_sec_size
    new_ffs_end = TARGET_FILE_OFF + new_ffs_size
    check(new_ffs_size <= 0xFFFFFF, "new outer FFS size exceeds 3 bytes")
    check(new_ffs_end <= OUTER_FV_END, "new outer FFS does not fit in outer FV")

    new_sec_hdr = bytearray(sec_hdr)
    new_sec_hdr[0:3] = new_sec_size.to_bytes(3, "little")
    check(new_sec_hdr[3:] == sec_hdr[3:], "outer section header fields changed")
    new_ffs_hdr = bytearray(target["hdr"])
    new_ffs_hdr[20:23] = new_ffs_size.to_bytes(3, "little")
    new_ffs_hdr[16] = ffs_header_checksum(new_ffs_hdr)
    check(new_ffs_hdr[17] == FFS_FIXED_FILE_CHECKSUM
          and new_ffs_hdr[23] == FFS_STATE_VALID,
          "new outer FFS fixed checksum/state changed")
    validate_ffs_header(bytes(new_ffs_hdr), "new outer FFS")

    tail_len = OUTER_FV_END - new_ffs_end
    out = (image[:TARGET_FILE_OFF] + bytes(new_ffs_hdr) + bytes(new_sec_hdr)
           + new_payload + b"\xff" * tail_len + image[OUTER_FV_END:])
    check(len(out) == IMAGE_SIZE, "output image size mismatch")
    out_bytes = bytes(out)

    # ------------------------------------------------------------------
    # 5. Final structural verification on the output image bytes
    # ------------------------------------------------------------------
    check(out_bytes[:TARGET_FILE_OFF] == image[:TARGET_FILE_OFF],
          "bytes before target outer FFS changed")
    check(out_bytes[OUTER_FV_END:] == image[OUTER_FV_END:],
          "bytes after outer FV changed (includes BL31/FIP)")
    check(out_bytes[LZMA_OFF:LZMA_OFF + 13] == LZMA_HDR_ORIG,
          "output LZMA header changed")
    check(set(out_bytes[new_ffs_end:OUTER_FV_END]) == {0xFF},
          "output outer FV tail not all 0xFF")
    out_payload = out_bytes[LZMA_OFF:new_ffs_end]
    check(out_payload == new_payload, "output LZMA payload mismatch")
    check(lzma.decompress(out_payload, format=lzma.FORMAT_ALONE) == new_redec,
          "output LZMA decode mismatch")

    validate_fv_header(out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, "output outer FV")
    out_files, out_trailing = parse_ffs_files_in_fv(
        out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, "output outer FV")
    check(len(out_files) == len(outer_files), "output outer FFS count changed")
    out_target = out_files[-1]
    check(out_target["off"] == TARGET_FILE_OFF
          and out_target["guid_raw"] == TARGET_FILE_GUID_RAW
          and out_target["type"] == TARGET_FILE_TYPE
          and out_target["attr"] == 0
          and out_target["size"] == new_ffs_size,
          "output outer target FFS mismatch")
    for idx, (a, b) in enumerate(zip(outer_files[:-1], out_files[:-1])):
        check(a["raw"] == b["raw"], f"non-target outer FFS {idx} changed")
    out_sec_hdr = out_bytes[TARGET_SECTION_OFF:TARGET_SECTION_OFF + 24]
    check(int.from_bytes(out_sec_hdr[0:3], "little") == new_sec_size
          and out_sec_hdr[3:] == sec_hdr[3:],
          "output outer section header mismatch")
    check(out_trailing is not None and
          set(out_bytes[out_trailing:OUTER_FV_END]) == {0xFF},
          "output outer FV trailing space invalid")

    # Decompressed output re-check one more time from the built bytes.
    out_redec = lzma.decompress(out_payload, format=lzma.FORMAT_ALONE)
    check(out_redec == new_redec, "output decompressed buffer mismatch")
    (out_nfiles, out_file1, out_file2, out_f1_secs, out_f2_secs,
     out_pptt, out_psecs, out_pe, _) = validate_acpi_storage_and_pptt(
        out_redec, "output")
    check(len(out_nfiles) == NESTED_FV_FILE_COUNT and out_pe == patched_pe,
          "output nested validation mismatch")
    check(out_file1["raw"] == file1["raw"] and out_file2["raw"] == file2["raw"],
          "output P0 ACPI storage files changed")
    check(out_f1_secs[-1]["payload"] == f1_secs[-1]["payload"],
          "output SSDT3 changed")
    check([s["raw"] for s in out_f2_secs] == [s["raw"] for s in f2_secs],
          "output ACPI file2 sections changed")

    # Changed bytes outside target outer FFS must be zero; bytes outside outer
    # FV include BL31/FIP and are untouched.
    check(out_bytes[OUTER_FV_END:] == image[OUTER_FV_END:],
          "bytes after outer FV (BL31/FIP) changed")
    check(out_bytes[0xBA0000:] == image[0xBA0000:],
          "BL31/FIP region changed")

    # Write output atomically and exclusively (never overwrite/in-place).
    out_dir = output_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=output_path.name + ".",
                                    suffix=".tmp", dir=str(out_dir))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(out_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        try:
            os.link(tmp_name, output_path)
        except FileExistsError as exc:
            raise PatchError(f"refusing to overwrite existing output {output_path}") from exc
        os.unlink(tmp_name)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    # ------------------------------------------------------------------
    # 6. Concise deterministic build summary
    # ------------------------------------------------------------------
    print(f"input:  {input_path} ({len(image)} bytes, sha256 {in_sha})")
    print(f"output: {output_path} ({len(out_bytes)} bytes, sha256 {sha256(out_bytes)})")
    print(f"AcpiPptt FFS: nested {PPT_T_FILE_OFF:#x}, size {PPT_T_FILE_SIZE:#x} "
          f"(unchanged); PE payload nested {pe_nested_base:#x} "
          f"(redec {pe_redec_base:#x}), size {PPT_T_PE_SIZE:#x}")
    print("patches (PE file offsets):")
    for name, off, old_b, new_b, desc in PATCHES:
        nested_abs = pe_nested_base + off
        redec_abs = pe_redec_base + off
        print(f"  {name}: PE+{off:#05x} (nested {nested_abs:#x}, redec {redec_abs:#x}) "
              f"{old_b.hex()} -> {new_b.hex()}  [{desc}]")
    print(f"decompressed changed bytes: {len(expected_changed)} "
          f"(all inside AcpiPptt PE payload)")
    print(f"old outer FFS: off {TARGET_FILE_OFF:#x} size {old_ffs_size:#x}, "
          f"hdr_cksum {target['hc']:#04x}, section size {old_sec_size:#x}, "
          f"LZMA payload {len(old_payload):#x}, end {old_ffs_end:#x}")
    print(f"new outer FFS: size {new_ffs_size:#x}, hdr_cksum {new_ffs_hdr[16]:#04x}, "
          f"section size {new_sec_size:#x}, LZMA payload {len(new_payload):#x}, "
          f"end {new_ffs_end:#x}, tail 0xFF {tail_len:#x}")
    print(f"P0 state verified: ACPI file1 {len(f1_secs)} RAW sections incl. SSDT3; "
          f"ACPI file2 {len(f2_secs)} RAW sections (SSDT1/SSDT2, PCCT absent); "
          f"BL31/FIP bytes {OUTER_FV_END:#x}.. unchanged")
    print("all build validations passed")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", type=Path, help="verified P0 input image")
    parser.add_argument("output", type=Path, help="new output image (must not exist)")
    args = parser.parse_args(argv)
    try:
        build(args.input, args.output)
    except PatchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
