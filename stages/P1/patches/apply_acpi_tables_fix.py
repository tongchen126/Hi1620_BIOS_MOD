#!/usr/bin/env python3
"""
Apply cumulative P1 ACPI table/namespace fixes on a P0 Hi1620/D920S10 image.

Never modifies the input image and refuses to overwrite an existing output.

Fixes applied:
  P1-5  IORT2 Root Complex id_count off-by-one fix:
        change the six RC ID mapping id_count fields from
        0x4000/0x100/0x100/0x200/0x200/0x300 to
        0x3FFF/0xFF/0xFF/0x1FF/0x1FF/0x2FF and recompute the IORT2
        ACPI checksum (byte 9).
  P1-3  Append a new RAW section (SSDT4) to ACPI storage file 1
        (GUID 7e374e25-8e01-4fee-87f2-390c23c606cd):
          - Scope(\\_SB.UART) { Name(_STA, Zero) } to hide bogus PNP0501
          - Device ECAM (PNP0C02) under \\_SB with six QWordMemory
            ResourceConsumer ECAM ranges for PNP0A08:00..05.

All existing file1 RAW section payloads are preserved byte-identical
except IORT2's six id_count fields and checksum byte. File2 and all other
110 nested FFS files are preserved byte-identical. The outer FFS/FV/LZMA
container and checksums are rebuilt deterministically.

Note on container capacity: P0's nested FV has only 0x90 (144) trailing
0xFF bytes free, which cannot hold SSDT4 (402 bytes). This script grows
the nested FV by the minimum 0x40-aligned amount needed, updates the
nested FV header length/block-map/checksum, the FV_IMAGE section header,
the LZMA uncompressed-size field, and rebuilds the outer compressed FFS.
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
# Fixed layout constants for the P0 Hi1620/D920S10 image
# ---------------------------------------------------------------------------
IMAGE_SIZE = 0x1000000

OUTER_FV_OFF = 0x8A0000
OUTER_FV_LEN = 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN  # 0xB80000
OUTER_FV_HDR_LEN = 0x48
OUTER_FV_GUID_RAW = bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3")

TARGET_OUTER_FILE_GUID_RAW = bytes.fromhex("93fd219e729c154c8c4be77f1db2d792")
TARGET_OUTER_FILE_TYPE = 0x0B
TARGET_SECTION_GUID_RAW = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
TARGET_SECTION_TYPE = 0x02
TARGET_SECTION_DATA_OFFSET = 0x18
TARGET_SECTION_ATTRS = 0x0001  # EFI_GUIDED_SECTION_PROCESSING_REQUIRED

LZMA_HDR_LEN = 13
LZMA_PROPS = 0x5D
LZMA_DICT_SIZE = 0x01000000
LZMA_LC = 3
LZMA_LP = 0
LZMA_PB = 2

# P0 decompressed layout: 0x7c-byte RAW section + 4-byte FV_IMAGE header
# (size includes the 4-byte section header) + nested FV.
REDEC_PREFIX_LEN = 0x80
RAW_PREFIX_END = 0x7C
FV_IMAGE_SECTION_TYPE = 0x17
NESTED_FV_OFF = 0x80
P0_NESTED_FV_LEN = 0xA5C540
P0_REDEC_SIZE = 0xA5C5C0
NESTED_FV_HDR_LEN = 0x48
NESTED_FV_BLOCK_LEN = 0x40
NESTED_FV_FILE_COUNT = 112

ACPI_FILE1_INDEX = 55
ACPI_FILE1_OFF = 0x4B6978
ACPI_FILE1_GUID = uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
ACPI_FILE1_SIGNATURES = [b"FACS", b"FACP", b"GTDT", b"MCFG", b"SPCR",
                         b"APIC", b"DSDT", b"IORT", b"IORT"]
ACPI_FILE1_P0_SECTION_COUNT = 10  # original 9 + SSDT3
IORT2_SECTION_INDEX = 8

ACPI_FILE2_INDEX = 59
ACPI_FILE2_GUID = uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")
ACPI_FILE2_P0_OFF = 0x4D7238
ACPI_FILE2_P0_SIZE = 0x1CBD6

# IORT2 RC node / six mappings
IORT2_LEN = 0x590
IORT2_SIG = b"IORT"
IORT2_NODE_COUNT = 20
IORT2_NODE_OFF = 0x34
IORT2_RC_NODE_OFF = 0x4C
IORT2_RC_NODE_LEN = 0x9C
IORT2_RC_MAP_COUNT = 6
IORT2_RC_MAP_OFF = 0x24
IORT_MAP_ENTRY_LEN = 20
IORT2_OLD_ID_COUNTS = [0x4000, 0x100, 0x100, 0x200, 0x200, 0x300]
IORT2_NEW_ID_COUNTS = [0x3FFF, 0xFF, 0xFF, 0x1FF, 0x1FF, 0x2FF]

# Expected SSDT4 identity
SSDT4_OEM_ID = b"HUAWEI"
SSDT4_OEM_TABLE_ID = b"D920FIX4"
SSDT4_OEM_REV = 1

LZMA_FILTERS = [{
    "id": lzma.FILTER_LZMA1,
    "dict_size": LZMA_DICT_SIZE,
    "lc": LZMA_LC,
    "lp": LZMA_LP,
    "pb": LZMA_PB,
}]

FFS_FIXED_FILE_CHECKSUM = 0xAA
FFS_STATE_VALID = 0xF8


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
# FFS / FV / section parsing and validation helpers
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


def fv_header_checksum(header: bytes) -> int:
    check(len(header) == NESTED_FV_HDR_LEN, "FV header length must be 0x48")
    tmp = bytearray(header)
    tmp[0x32:0x34] = b"\x00\x00"
    words = struct.unpack_from(f"<{len(tmp) // 2}H", tmp, 0)
    return (-sum(words)) & 0xFFFF


def validate_fv_header(buf: bytes, fv_off: int, fv_len: int, where: str) -> int:
    check(fv_off + fv_len <= len(buf), f"{where}: FV outside buffer")
    fv = buf[fv_off:fv_off + fv_len]
    check(len(fv) >= NESTED_FV_HDR_LEN, f"{where}: FV too small")
    check(fv[0x28:0x2C] == b"_FVH", f"{where}: missing _FVH signature")
    check(fv[0x10:0x20] == OUTER_FV_GUID_RAW, f"{where}: unexpected FV GUID")
    hdr_len = struct.unpack_from("<H", fv, 0x30)[0]
    check(hdr_len == NESTED_FV_HDR_LEN,
          f"{where}: unexpected FV header length {hdr_len:#x}")
    check(hdr_len % 2 == 0, f"{where}: odd FV header length")
    fv_len_field = struct.unpack_from("<Q", fv, 0x20)[0]
    check(fv_len_field == fv_len,
          f"{where}: FV length field {fv_len_field:#x} != {fv_len:#x}")
    checksum = struct.unpack_from("<H", fv, 0x32)[0]
    words = struct.unpack_from(f"<{hdr_len // 2}H", fv, 0)
    check((sum(words) & 0xFFFF) == 0,
          f"{where}: bad FV header checksum (stored {checksum:#x}, sum {sum(words) & 0xFFFF:#x})")
    return hdr_len


def parse_ffs_files_in_fv(buf: bytes, fv_off: int, fv_len: int, hdr_len: int, where: str):
    """Parse contiguous FFS files in an FV, allowing trailing 0xFF free space."""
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
    """Parse UEFI sections in an FFS file (4-byte aligned, zero padded)."""
    p = file_off + 24
    end = file_off + file_size
    sections = []
    while p < end:
        check(p + 4 <= end, f"{where}: truncated section header at {p:#x}")
        sec_size = int.from_bytes(buf[p:p + 3], "little")
        sec_type = buf[p + 3]
        check(sec_size >= 4,
              f"{where}: section at {p:#x} has invalid size {sec_size:#x}")
        check(p + sec_size <= end,
              f"{where}: section at {p:#x} extends past file end")
        sections.append({
            "off": p,
            "file_rel": p - file_off,
            "size": sec_size,
            "type": sec_type,
            "hdr": buf[p:p + 4],
            "payload": buf[p + 4:p + sec_size],
            "raw": buf[p:p + sec_size],
        })
        next_p = p + sec_size
        if next_p < end:
            aligned = align_up(next_p, 4)
            check(aligned <= end,
                  f"{where}: section alignment past file end at {p:#x}")
            pad = buf[next_p:aligned]
            check(pad == b"\x00" * len(pad),
                  f"{where}: section padding after {p:#x} is not zero")
            p = aligned
        else:
            p = next_p
    check(p == end, f"{where}: section parsing did not end at file end")
    return sections


def validate_acpi_table(payload: bytes, sig: bytes, where: str,
                        require_valid_checksum: bool = True,
                        require_exact_length: bool = True) -> None:
    check(len(payload) >= 36, f"{where}: ACPI table too short")
    check(payload[:4] == sig,
          f"{where}: expected signature {sig!r}, got {payload[:4]!r}")
    table_len = int.from_bytes(payload[4:8], "little")
    if require_exact_length:
        check(table_len == len(payload),
              f"{where}: ACPI table length {table_len:#x} != payload {len(payload):#x}")
    else:
        check(36 <= table_len <= len(payload),
              f"{where}: ACPI table length {table_len:#x} outside payload {len(payload):#x}")
    if require_valid_checksum:
        check((sum(payload) & 0xFF) == 0, f"{where}: invalid ACPI checksum")


def load_ssdt4_aml(path: Path) -> bytes:
    aml = path.read_bytes()
    check(len(aml) >= 36, "SSDT4 AML too short")
    check(aml[:4] == b"SSDT", "SSDT4 AML signature is not SSDT")
    check(int.from_bytes(aml[4:8], "little") == len(aml),
          "SSDT4 AML length field mismatch")
    check((sum(aml) & 0xFF) == 0, "SSDT4 AML checksum invalid")
    check(aml[8] == 2, "SSDT4 AML revision is not 2")
    check(aml[10:16] == SSDT4_OEM_ID,
          f"SSDT4 OEM ID is {aml[10:16]!r}, expected {SSDT4_OEM_ID!r}")
    check(aml[16:24] == SSDT4_OEM_TABLE_ID,
          f"SSDT4 OEM Table ID is {aml[16:24]!r}, expected {SSDT4_OEM_TABLE_ID!r}")
    check(int.from_bytes(aml[24:28], "little") == SSDT4_OEM_REV,
          "SSDT4 OEM revision mismatch")
    return aml


# ---------------------------------------------------------------------------
# IORT2 patch
# ---------------------------------------------------------------------------
def patch_iort2(payload: bytes, where: str):
    check(len(payload) == IORT2_LEN,
          f"{where}: IORT2 payload length {len(payload):#x} != {IORT2_LEN:#x}")
    validate_acpi_table(payload, IORT2_SIG, where)
    check(int.from_bytes(payload[4:8], "little") == IORT2_LEN,
          f"{where}: IORT2 table length mismatch")
    node_count, node_off, reserved = struct.unpack_from("<III", payload, 36)
    check(node_count == IORT2_NODE_COUNT,
          f"{where}: IORT2 node_count {node_count} != {IORT2_NODE_COUNT}")
    check(node_off == IORT2_NODE_OFF,
          f"{where}: IORT2 node offset {node_off:#x} != {IORT2_NODE_OFF:#x}")
    check(reserved == 0, f"{where}: IORT2 reserved field nonzero")

    off = node_off
    nodes = []
    for idx in range(node_count):
        check(off + 16 <= len(payload), f"{where}: node {idx} header out of range")
        typ = payload[off]
        ln = struct.unpack_from("<H", payload, off + 1)[0]
        rev = payload[off + 3]
        ident = struct.unpack_from("<I", payload, off + 4)[0]
        mcnt = struct.unpack_from("<I", payload, off + 8)[0]
        moff = struct.unpack_from("<I", payload, off + 12)[0]
        check(ln >= 16 and off + ln <= len(payload),
              f"{where}: node {idx} invalid length {ln:#x}")
        nodes.append((idx, off, typ, ln, rev, ident, mcnt, moff))
        off += ln
    check(off == len(payload),
          f"{where}: IORT2 nodes end at {off:#x}, expected {len(payload):#x}")

    rc_nodes = [n for n in nodes if n[2] == 2]
    check(len(rc_nodes) == 1, f"{where}: expected exactly one RC node, got {len(rc_nodes)}")
    idx, rc_off, typ, ln, rev, ident, mcnt, moff = rc_nodes[0]
    check(rc_off == IORT2_RC_NODE_OFF,
          f"{where}: RC node offset {rc_off:#x} != {IORT2_RC_NODE_OFF:#x}")
    check(typ == 2 and ln == IORT2_RC_NODE_LEN and mcnt == IORT2_RC_MAP_COUNT
          and moff == IORT2_RC_MAP_OFF,
          f"{where}: unexpected RC node fields type={typ} len={ln:#x} "
          f"mcnt={mcnt} moff={moff:#x}")

    map_base = rc_off + moff
    check(map_base + IORT2_RC_MAP_COUNT * IORT_MAP_ENTRY_LEN <= rc_off + ln,
          f"{where}: RC mappings exceed RC node length")
    check(map_base == 0x70, f"{where}: unexpected RC mapping base {map_base:#x}")

    patched = bytearray(payload)
    old_entries = []
    new_entries = []
    for i in range(IORT2_RC_MAP_COUNT):
        o = map_base + i * IORT_MAP_ENTRY_LEN
        inp, idc, outb, outref, flags = struct.unpack_from("<IIIII", patched, o)
        check(idc == IORT2_OLD_ID_COUNTS[i],
              f"{where}: mapping {i} id_count {idc:#x} != expected "
              f"{IORT2_OLD_ID_COUNTS[i]:#x}")
        old_entries.append((o, inp, idc, outb, outref, flags))
        new_idc = IORT2_NEW_ID_COUNTS[i]
        struct.pack_into("<I", patched, o + 4, new_idc)
        new_entries.append((o, inp, new_idc, outb, outref, flags))
    # Recompute checksum byte 9 so byte sum over the whole table is 0.
    patched[9] = 0
    patched[9] = (-sum(patched)) & 0xFF
    check((sum(patched) & 0xFF) == 0, f"{where}: patched IORT2 checksum invalid")

    # Verify only the six 4-byte id_count fields and checksum byte changed.
    changed = [i for i, (a, b) in enumerate(zip(payload, patched)) if a != b]
    allowed = set([9])
    for i in range(IORT2_RC_MAP_COUNT):
        o = map_base + i * IORT_MAP_ENTRY_LEN + 4
        allowed.update(range(o, o + 4))
    for pos in changed:
        check(pos in allowed,
              f"{where}: unexpected changed byte at payload offset {pos:#x}")

    checksum_byte = patched[9]
    return bytes(patched), old_entries, new_entries, checksum_byte


# ---------------------------------------------------------------------------
# Main build
# ---------------------------------------------------------------------------
def build(input_path: Path, output_path: Path, ssdt_path: Path):
    in_resolved = input_path.resolve()
    out_resolved = output_path.resolve()
    check(in_resolved != out_resolved,
          "refusing to modify input in place (input == output path)")
    check(not output_path.exists(),
          f"refusing to overwrite existing output: {output_path}")
    if input_path.exists() and output_path.exists():
        check(not os.path.samefile(input_path, output_path),
              "refusing to modify input in place (same file)")

    aml = load_ssdt4_aml(ssdt_path)
    image = input_path.read_bytes()
    check(len(image) == IMAGE_SIZE,
          f"input size {len(image):#x} != expected {IMAGE_SIZE:#x}")

    # ------------------------------------------------------------------
    # 1. Outer FV, target outer FFS, GUIDed LZMA section
    # ------------------------------------------------------------------
    validate_fv_header(image, OUTER_FV_OFF, OUTER_FV_LEN, "outer FV")
    outer_files, outer_trailing_ff = parse_ffs_files_in_fv(
        image, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, "outer FV")
    check(outer_files, "outer FV contains no FFS files")
    matches = [f for f in outer_files if f["guid_raw"] == TARGET_OUTER_FILE_GUID_RAW]
    check(len(matches) == 1,
          f"expected one outer FFS with target GUID, found {len(matches)}")
    target = matches[0]
    check(outer_files[-1] is target,
          "target compressed ACPI FFS is not the last outer FFS file")
    check(target["type"] == TARGET_OUTER_FILE_TYPE,
          f"target outer FFS type {target['type']:#x} mismatch")
    check(target["attr"] == 0, "target outer FFS attributes mismatch")
    check(outer_trailing_ff is not None,
          "outer FV has no trailing 0xFF free space")
    old_outer_file_end = target["off"] + target["size"]
    check(old_outer_file_end <= OUTER_FV_END,
          "target outer FFS extends past outer FV end")

    sec_hdr_off = target["off"] + 24
    sec_hdr = image[sec_hdr_off:sec_hdr_off + 24]
    check(len(sec_hdr) == 24, "truncated outer GUIDed section header")
    old_sec_size = int.from_bytes(sec_hdr[0:3], "little")
    check(sec_hdr[3] == TARGET_SECTION_TYPE,
          "outer section type is not GUID_DEFINED")
    check(sec_hdr[4:20] == TARGET_SECTION_GUID_RAW,
          "outer section GUID mismatch")
    check(int.from_bytes(sec_hdr[20:22], "little") == TARGET_SECTION_DATA_OFFSET,
          "outer section data offset mismatch")
    check(int.from_bytes(sec_hdr[22:24], "little") == TARGET_SECTION_ATTRS,
          "outer section attributes mismatch")
    check(old_sec_size == target["size"] - 24,
          f"outer section size {old_sec_size:#x} != file size-24 {target['size'] - 24:#x}")

    lzma_off = sec_hdr_off + TARGET_SECTION_DATA_OFFSET
    old_payload = image[lzma_off:target["off"] + target["size"]]
    check(len(old_payload) == old_sec_size - TARGET_SECTION_DATA_OFFSET,
          "old LZMA payload length mismatch")
    check(len(old_payload) > LZMA_HDR_LEN, "old LZMA payload too short")
    old_lzma_hdr = old_payload[:LZMA_HDR_LEN]
    props = old_lzma_hdr[0]
    lc = props % 9
    lp = (props // 9) % 5
    pb = (props // 9) // 5
    check(props == LZMA_PROPS and (lc, lp, pb) == (LZMA_LC, LZMA_LP, LZMA_PB),
          f"unexpected LZMA properties byte {props:#x}")
    check(int.from_bytes(old_lzma_hdr[1:5], "little") == LZMA_DICT_SIZE,
          "unexpected LZMA dictionary size")
    old_declared_size = int.from_bytes(old_lzma_hdr[5:13], "little")
    redec = lzma.decompress(old_payload, format=lzma.FORMAT_ALONE)
    check(len(redec) == old_declared_size,
          f"decompressed size {len(redec):#x} != declared {old_declared_size:#x}")
    check(len(redec) == REDEC_PREFIX_LEN + P0_NESTED_FV_LEN,
          f"input decompressed size {len(redec):#x} != expected P0 size {P0_REDEC_SIZE:#x}")

    # ------------------------------------------------------------------
    # 2. Decompressed prefix + nested FV
    # ------------------------------------------------------------------
    prefix = redec[:REDEC_PREFIX_LEN]
    check(int.from_bytes(prefix[0:3], "little") == RAW_PREFIX_END and prefix[3] == 0x19,
          "prefix does not start with RAW section 0x7c/type 0x19")
    check(set(prefix[4:RAW_PREFIX_END]) == {0},
          "prefix RAW section payload is not all zero")
    old_fv_image_size = int.from_bytes(prefix[RAW_PREFIX_END:RAW_PREFIX_END + 3], "little")
    check(prefix[RAW_PREFIX_END + 3] == FV_IMAGE_SECTION_TYPE,
          "prefix at 0x7c is not an FV_IMAGE section header")
    check(old_fv_image_size == 4 + P0_NESTED_FV_LEN,
          f"FV_IMAGE section size {old_fv_image_size:#x} != 4+{P0_NESTED_FV_LEN:#x}")

    nested_orig = redec[NESTED_FV_OFF:]
    check(len(nested_orig) == P0_NESTED_FV_LEN,
          "nested FV length mismatch")
    validate_fv_header(nested_orig, 0, P0_NESTED_FV_LEN, "nested FV")
    old_blocks = struct.unpack_from("<I", nested_orig, 0x38)[0]
    old_block_len = struct.unpack_from("<I", nested_orig, 0x3C)[0]
    check(old_block_len == NESTED_FV_BLOCK_LEN,
          f"nested FV block length {old_block_len:#x} != {NESTED_FV_BLOCK_LEN:#x}")
    check(old_blocks * old_block_len == P0_NESTED_FV_LEN,
          "nested FV block map does not match FV length")
    check(nested_orig[0x40:0x48] == b"\x00" * 8,
          "nested FV block map has unexpected extra entries")

    nested_files, nested_trailing_ff = parse_ffs_files_in_fv(
        nested_orig, 0, P0_NESTED_FV_LEN, NESTED_FV_HDR_LEN, "nested FV")
    check(len(nested_files) == NESTED_FV_FILE_COUNT,
          f"nested FV has {len(nested_files)} FFS files, expected {NESTED_FV_FILE_COUNT}")
    check(nested_trailing_ff is not None, "nested FV has no trailing 0xFF free space")
    check(set(nested_orig[nested_trailing_ff:]) == {0xFF},
          "nested FV trailing free space is not all 0xFF")

    file1 = nested_files[ACPI_FILE1_INDEX]
    check(file1["off"] == ACPI_FILE1_OFF,
          f"ACPI file1 offset {file1['off']:#x} != {ACPI_FILE1_OFF:#x}")
    check(file1["guid"] == ACPI_FILE1_GUID, "ACPI file1 GUID mismatch")
    check(file1["type"] == 0x02, "ACPI file1 is not a freeform FFS file")
    file1_sections = parse_sections(nested_orig, file1["off"], file1["size"],
                                    "ACPI file1")
    check(len(file1_sections) == ACPI_FILE1_P0_SECTION_COUNT,
          f"ACPI file1 has {len(file1_sections)} sections, expected "
          f"{ACPI_FILE1_P0_SECTION_COUNT} in P0")
    for idx, (sec, expected_sig) in enumerate(zip(file1_sections, ACPI_FILE1_SIGNATURES)):
        check(sec["type"] == 0x19, f"ACPI file1 section {idx} is not RAW")
        if expected_sig == b"FACS":
            check(len(sec["payload"]) >= 64 and sec["payload"][:4] == b"FACS",
                  "ACPI file1 section 0 is not a valid FACS")
        else:
            validate_acpi_table(sec["payload"], expected_sig,
                                f"ACPI file1 section {idx}",
                                require_valid_checksum=False,
                                require_exact_length=False)
    ssdt3_sec = file1_sections[-1]
    check(ssdt3_sec["type"] == 0x19 and ssdt3_sec["payload"][:4] == b"SSDT",
          "ACPI file1 section 9 is not SSDT3")
    validate_acpi_table(ssdt3_sec["payload"], b"SSDT", "SSDT3")
    # P0 SSDT3 must remain present and unchanged.
    check(sha256(ssdt3_sec["payload"]) ==
          "4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb",
          "P0 SSDT3 payload is not the expected P0 SSDT3")

    file2 = nested_files[ACPI_FILE2_INDEX]
    check(file2["guid"] == ACPI_FILE2_GUID, "ACPI file2 GUID mismatch")
    check(file2["type"] == 0x02, "ACPI file2 is not a freeform FFS file")
    check(file2["off"] == ACPI_FILE2_P0_OFF and file2["size"] == ACPI_FILE2_P0_SIZE,
          f"ACPI file2 P0 layout mismatch off={file2['off']:#x} size={file2['size']:#x}")
    file2_sections = parse_sections(nested_orig, file2["off"], file2["size"],
                                    "ACPI file2")
    check(len(file2_sections) == 2,
          f"ACPI file2 has {len(file2_sections)} sections, expected 2 (PCCT absent)")
    check(all(s["type"] == 0x19 for s in file2_sections),
          "ACPI file2 has non-RAW section")
    check(file2_sections[0]["payload"][:4] == b"SSDT"
          and file2_sections[1]["payload"][:4] == b"SSDT",
          "ACPI file2 sections are not SSDT1/SSDT2")
    validate_acpi_table(file2_sections[0]["payload"], b"SSDT", "SSDT1")
    validate_acpi_table(file2_sections[1]["payload"], b"SSDT", "SSDT2")
    check(int.from_bytes(file2_sections[0]["payload"][24:28], "little") == 0x18,
          "file2 SSDT1 OEM revision mismatch")
    check(int.from_bytes(file2_sections[1]["payload"][24:28], "little") == 0x20,
          "file2 SSDT2 OEM revision mismatch")
    check(b"PCCT" not in redec, "PCCT signature unexpectedly present in P0 input")
    check(b"ECAM" not in nested_orig,
          "unexpected existing 'ECAM' NameSeg in nested FV input")

    # ------------------------------------------------------------------
    # 3. Patch IORT2 inside file1 section 8
    # ------------------------------------------------------------------
    iort2_sec = file1_sections[IORT2_SECTION_INDEX]
    check(iort2_sec["type"] == 0x19, "IORT2 section is not RAW")
    old_iort2 = iort2_sec["payload"]
    new_iort2, old_maps, new_maps, new_iort2_ck = patch_iort2(old_iort2, "IORT2")
    check(iort2_sec["size"] == 4 + len(old_iort2),
          "IORT2 RAW section size mismatch")
    check(iort2_sec["file_rel"] == 0xA708,
          f"unexpected IORT2 section file-relative offset {iort2_sec['file_rel']:#x}")

    # ------------------------------------------------------------------
    # 4. Build new file1: same 10 sections (IORT2 patched) + pad + SSDT4
    # ------------------------------------------------------------------
    old_file1_payload = file1["raw"][24:]
    iort2_payload_rel = iort2_sec["file_rel"] - 24 + 4
    check(iort2_payload_rel + len(old_iort2) <= len(old_file1_payload),
          "IORT2 payload offset outside file1 payload")
    new_file1_payload = bytearray(old_file1_payload)
    new_file1_payload[iort2_payload_rel:iort2_payload_rel + len(old_iort2)] = new_iort2

    pad_len = (-len(new_file1_payload)) % 4
    if pad_len:
        new_file1_payload += b"\x00" * pad_len
    ssdt4_section_rel = 24 + len(new_file1_payload)
    ssdt4_payload_rel = ssdt4_section_rel + 4

    ssdt4_sec_size = 4 + len(aml)
    check(ssdt4_sec_size <= 0xFFFFFF, "SSDT4 RAW section too large")
    ssdt4_sec = struct.pack("<I", ssdt4_sec_size)[:3] + b"\x19" + aml
    check(len(ssdt4_sec) == ssdt4_sec_size, "internal error building SSDT4 section")
    new_file1_payload += ssdt4_sec
    new_file1_size = 24 + len(new_file1_payload)
    check(new_file1_size <= 0xFFFFFF, "new ACPI file1 too large")

    new_file1_hdr = bytearray(file1["hdr"])
    new_file1_hdr[20:23] = new_file1_size.to_bytes(3, "little")
    new_file1_hdr[16] = ffs_header_checksum(new_file1_hdr)
    check(new_file1_hdr[17] == FFS_FIXED_FILE_CHECKSUM
          and new_file1_hdr[23] == FFS_STATE_VALID,
          "new file1 header changed fixed checksum/state bytes")
    new_file1 = bytes(new_file1_hdr) + bytes(new_file1_payload)
    validate_ffs_header(new_file1[:24], "new ACPI file1")

    new_file1_sections = parse_sections(new_file1, 0, new_file1_size,
                                        "new ACPI file1")
    check(len(new_file1_sections) == ACPI_FILE1_P0_SECTION_COUNT + 1,
          f"new file1 should contain {ACPI_FILE1_P0_SECTION_COUNT + 1} sections")
    for idx, (old_sec, new_sec) in enumerate(zip(file1_sections, new_file1_sections)):
        check(new_sec["type"] == 0x19, f"new file1 section {idx} is not RAW")
        if idx == IORT2_SECTION_INDEX:
            check(new_sec["raw"][:4] == old_sec["raw"][:4],
                  "patched IORT2 RAW section header changed")
            check(new_sec["payload"] == new_iort2, "patched IORT2 payload mismatch")
        else:
            check(new_sec["raw"] == old_sec["raw"],
                  f"new file1 original section {idx} not byte-identical")
    new_ssdt4_sec = new_file1_sections[-1]
    check(new_ssdt4_sec["type"] == 0x19, "new file1 SSDT4 section is not RAW")
    check(new_ssdt4_sec["raw"] == ssdt4_sec, "new file1 SSDT4 section mismatch")
    check(new_ssdt4_sec["payload"] == aml, "new file1 SSDT4 payload mismatch")
    check(new_ssdt4_sec["file_rel"] == ssdt4_section_rel,
          "new SSDT4 section offset mismatch")

    # ------------------------------------------------------------------
    # 5. Repack nested FV with all 112 files (only file1 changes bytes)
    # ------------------------------------------------------------------
    new_nested_buf = bytearray()
    # Reserve header; append files after it.
    new_nested_buf += nested_orig[:NESTED_FV_HDR_LEN]
    old_offsets = [f["off"] for f in nested_files]
    for idx, f in enumerate(nested_files):
        blob = new_file1 if idx == ACPI_FILE1_INDEX else nested_orig[f["off"]:f["off"] + f["size"]]
        new_nested_buf += blob
        pad = (-len(new_nested_buf)) % 8
        if pad:
            new_nested_buf += b"\xff" * pad
    used_end = len(new_nested_buf)
    new_nested_len = align_up(used_end, NESTED_FV_BLOCK_LEN)
    # Preserve at least P0 size if SSDT4 were somehow smaller (not expected).
    check(new_nested_len >= P0_NESTED_FV_LEN,
          "new nested FV computed smaller than P0 nested FV")
    check(new_nested_len % NESTED_FV_BLOCK_LEN == 0,
          "new nested FV length not block aligned")

    new_hdr = bytearray(nested_orig[:NESTED_FV_HDR_LEN])
    new_hdr[0x20:0x28] = new_nested_len.to_bytes(8, "little")
    new_blocks = new_nested_len // NESTED_FV_BLOCK_LEN
    struct.pack_into("<I", new_hdr, 0x38, new_blocks)
    new_hdr[0x32:0x34] = b"\x00\x00"
    struct.pack_into("<H", new_hdr, 0x32, fv_header_checksum(bytes(new_hdr)))
    new_nested_buf[:NESTED_FV_HDR_LEN] = new_hdr
    if len(new_nested_buf) < new_nested_len:
        new_nested_buf += b"\xff" * (new_nested_len - len(new_nested_buf))
    check(len(new_nested_buf) == new_nested_len, "new nested FV length mismatch")
    new_nested = bytes(new_nested_buf)
    validate_fv_header(new_nested, 0, new_nested_len, "new nested FV")
    check(struct.unpack_from("<I", new_nested, 0x38)[0] == new_blocks,
          "new nested FV block map count mismatch")
    check(struct.unpack_from("<I", new_nested, 0x3C)[0] == NESTED_FV_BLOCK_LEN,
          "new nested FV block length changed")
    check(new_nested[0x40:0x48] == b"\x00" * 8,
          "new nested FV block map terminator changed")

    new_nested_files, new_trailing_ff = parse_ffs_files_in_fv(
        new_nested, 0, new_nested_len, NESTED_FV_HDR_LEN, "new nested FV")
    check(len(new_nested_files) == NESTED_FV_FILE_COUNT,
          "new nested FV file count changed")
    check(new_trailing_ff is not None, "new nested FV has no trailing free space")
    check(set(new_nested[new_trailing_ff:]) == {0xFF},
          "new nested FV trailing padding is not all 0xFF")
    check(new_nested[:0x20] == nested_orig[:0x20]
          and new_nested[0x28:0x32] == nested_orig[0x28:0x32]
          and new_nested[0x34:0x38] == nested_orig[0x34:0x38]
          and new_nested[0x40:0x48] == nested_orig[0x40:0x48],
          "new nested FV header changed beyond length/block-count/checksum")

    changed_indices = []
    for idx, (old_f, new_f) in enumerate(zip(nested_files, new_nested_files)):
        check(old_f["guid"] == new_f["guid"],
              f"nested file {idx} GUID changed")
        check(old_f["type"] == new_f["type"]
              and old_f["attr"] == new_f["attr"]
              and old_f["state"] == new_f["state"],
              f"nested file {idx} header metadata changed")
        if idx == ACPI_FILE1_INDEX:
            check(new_f["off"] == ACPI_FILE1_OFF,
                  "new ACPI file1 moved from its expected offset")
            check(new_f["size"] == new_file1_size, "new file1 size mismatch in FV")
            check(new_f["raw"] == new_file1, "new file1 bytes mismatch in FV")
            changed_indices.append(idx)
        else:
            check(new_f["size"] == old_f["size"], f"nested file {idx} size changed")
            check(new_f["raw"] == old_f["raw"], f"nested file {idx} bytes changed")
    check(changed_indices == [ACPI_FILE1_INDEX],
          f"unexpected set of changed nested FFS files: {changed_indices}")

    new_file2 = new_nested_files[ACPI_FILE2_INDEX]
    check(new_file2["raw"] == file2["raw"], "ACPI file2 not byte-identical to P0")
    check(b"PCCT" not in new_nested, "PCCT signature present in new nested FV")

    # ------------------------------------------------------------------
    # 6. Rebuild decompressed buffer, LZMA stream/header
    # ------------------------------------------------------------------
    new_fv_image_size = 4 + new_nested_len
    check(new_fv_image_size <= 0xFFFFFF,
          f"FV_IMAGE section size {new_fv_image_size:#x} exceeds 24-bit field")
    new_prefix = (redec[:RAW_PREFIX_END]
                  + struct.pack("<I", new_fv_image_size)[:3]
                  + bytes([FV_IMAGE_SECTION_TYPE]))
    check(len(new_prefix) == REDEC_PREFIX_LEN, "new prefix length mismatch")
    check(new_prefix[:RAW_PREFIX_END] == redec[:RAW_PREFIX_END],
          "RAW prefix section changed")
    new_redec = new_prefix + new_nested
    new_redec_len = len(new_redec)
    check(new_redec_len == REDEC_PREFIX_LEN + new_nested_len,
          "new decompressed size mismatch")

    new_lzma_hdr = bytearray(old_lzma_hdr)
    new_lzma_hdr[5:13] = new_redec_len.to_bytes(8, "little")
    check(new_lzma_hdr[:5] == old_lzma_hdr[:5],
          "LZMA props/dict header changed")
    raw_stream = lzma.compress(new_redec, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    new_payload = bytes(new_lzma_hdr) + raw_stream
    check(lzma.decompress(new_payload, format=lzma.FORMAT_ALONE) == new_redec,
          "new LZMA payload failed FORMAT_ALONE round-trip")
    raw_dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    check(raw_dec.decompress(raw_stream) == new_redec,
          "raw LZMA1 stream round-trip failed")
    check(raw_dec.eof and raw_dec.unused_data == b"",
          "raw LZMA1 stream did not consume all input/EOS")
    check(len(new_payload) <= 0xFFFFFF - TARGET_SECTION_DATA_OFFSET - 24,
          "new LZMA payload too large")

    # ------------------------------------------------------------------
    # 7. Rebuild outer GUIDed section and outer FFS file
    # ------------------------------------------------------------------
    new_sec_size = TARGET_SECTION_DATA_OFFSET + len(new_payload)
    new_ffs_size = 24 + new_sec_size
    check(new_ffs_size <= 0xFFFFFF, "new outer FFS size exceeds 3-byte field")
    new_ffs_end = target["off"] + new_ffs_size
    check(new_ffs_end <= OUTER_FV_END,
          "new outer FFS file does not fit in outer FV")

    new_sec_hdr = bytearray(sec_hdr)
    new_sec_hdr[0:3] = new_sec_size.to_bytes(3, "little")
    check(new_sec_hdr[3:] == sec_hdr[3:],
          "outer GUIDed section header fields changed")

    new_ffs_hdr = bytearray(target["hdr"])
    new_ffs_hdr[20:23] = new_ffs_size.to_bytes(3, "little")
    new_ffs_hdr[16] = ffs_header_checksum(new_ffs_hdr)
    check(new_ffs_hdr[17] == FFS_FIXED_FILE_CHECKSUM
          and new_ffs_hdr[23] == FFS_STATE_VALID,
          "new outer FFS header changed fixed checksum/state bytes")
    validate_ffs_header(bytes(new_ffs_hdr), "new outer FFS")

    new_ffs = bytes(new_ffs_hdr) + bytes(new_sec_hdr) + new_payload
    check(len(new_ffs) == new_ffs_size, "new outer FFS size mismatch")
    tail_pad_len = OUTER_FV_END - new_ffs_end

    out = bytearray()
    out += image[:target["off"]]
    out += new_ffs
    out += b"\xff" * tail_pad_len
    out += image[OUTER_FV_END:]
    check(len(out) == IMAGE_SIZE, "output image size mismatch")
    out_bytes = bytes(out)

    # Final structural checks on output image.
    check(out_bytes[:target["off"]] == image[:target["off"]],
          "bytes before target outer FFS changed")
    check(out_bytes[OUTER_FV_END:] == image[OUTER_FV_END:],
          "bytes after outer FV changed")
    check(set(out_bytes[new_ffs_end:OUTER_FV_END]) == {0xFF},
          "new outer FV tail is not all 0xFF")
    validate_fv_header(out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, "output outer FV")
    out_sec_size = int.from_bytes(
        out_bytes[sec_hdr_off:sec_hdr_off + 3], "little")
    check(out_sec_size == new_sec_size, "output section size field mismatch")
    out_ffs_size = int.from_bytes(
        out_bytes[target["off"] + 20:target["off"] + 23], "little")
    check(out_ffs_size == new_ffs_size, "output FFS size field mismatch")
    validate_ffs_header(out_bytes[target["off"]:target["off"] + 24],
                        "output outer FFS")
    out_payload = out_bytes[lzma_off:lzma_off + len(new_payload)]
    check(out_payload == new_payload, "output LZMA payload mismatch")
    out_redec = lzma.decompress(out_payload, format=lzma.FORMAT_ALONE)
    check(out_redec == new_redec, "output LZMA payload round-trip failed")

    # ------------------------------------------------------------------
    # 8. Write output atomically (never in place / never overwrite)
    # ------------------------------------------------------------------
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
        # Re-check right before publish to avoid clobbering.
        check(not output_path.exists(),
              f"refusing to overwrite existing output: {output_path}")
        os.replace(tmp_name, output_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    # ------------------------------------------------------------------
    # 9. Concise build summary
    # ------------------------------------------------------------------
    iort_changed = [i for i in range(len(old_iort2)) if old_iort2[i] != new_iort2[i]]
    print(f"input:  {input_path} ({len(image)} bytes, sha256 {sha256(image)})")
    print(f"output: {output_path} ({len(out_bytes)} bytes, sha256 {sha256(out_bytes)})")
    print(f"SSDT4:  {ssdt_path} ({len(aml)} bytes = {len(aml):#x}, sha256 {sha256(aml)})")
    print(f"IORT2: checksum {old_iort2[9]:#04x} -> {new_iort2_ck:#04x}; "
          f"changed payload offsets {', '.join(hex(x) for x in iort_changed)}")
    for i, (old_e, new_e) in enumerate(zip(old_maps, new_maps)):
        o, inp, old_idc, outb, outref, flags = old_e
        _, _, new_idc, _, _, _ = new_e
        print(f"  map {i} @payload+{o:#x}: input_base={inp:#x} "
              f"id_count={old_idc:#x}->{new_idc:#x} output_base={outb:#x} "
              f"output_ref={outref:#x} flags={flags:#x}")
    print(f"ACPI file1: old off {file1['off']:#x} size {file1['size']:#x} "
          f"hdr_cksum {file1['hc']:#04x} end {file1['off'] + file1['size']:#x}")
    print(f"ACPI file1: new off {new_nested_files[ACPI_FILE1_INDEX]['off']:#x} "
          f"size {new_file1_size:#x} hdr_cksum {new_file1_hdr[16]:#04x} "
          f"end {new_nested_files[ACPI_FILE1_INDEX]['off'] + new_file1_size:#x}")
    print(f"  SSDT4 RAW section file+{ssdt4_section_rel:#x} "
          f"(nested {ACPI_FILE1_OFF + ssdt4_section_rel:#x}), size {ssdt4_sec_size:#x}, "
          f"payload file+{ssdt4_payload_rel:#x} "
          f"(nested {ACPI_FILE1_OFF + ssdt4_payload_rel:#x}), "
          f"file1 pad before SSDT4 {pad_len}")
    print(f"ACPI file2: off {file2['off']:#x} -> {new_file2['off']:#x}, "
          f"size {file2['size']:#x}, raw byte-identical {new_file2['raw'] == file2['raw']}")
    print(f"nested FV: old len {P0_NESTED_FV_LEN:#x} blocks {old_blocks:#x} "
          f"cksum {int.from_bytes(nested_orig[0x32:0x34], 'little'):#06x}, "
          f"trailing_ff {nested_trailing_ff:#x} ({P0_NESTED_FV_LEN - nested_trailing_ff:#x} bytes)")
    print(f"nested FV: new len {new_nested_len:#x} blocks {new_blocks:#x} "
          f"cksum {int.from_bytes(new_hdr[0x32:0x34], 'little'):#06x}, "
          f"trailing_ff {new_trailing_ff:#x} ({new_nested_len - new_trailing_ff:#x} bytes)")
    print(f"redec: old {len(redec):#x} (FV_IMAGE size {old_fv_image_size:#x}), "
          f"new {new_redec_len:#x} (FV_IMAGE size {new_fv_image_size:#x})")
    print(f"LZMA payload: old {len(old_payload):#x} hdr {old_lzma_hdr.hex()}")
    print(f"LZMA payload: new {len(new_payload):#x} hdr {bytes(new_lzma_hdr).hex()} "
          f"(raw stream {len(raw_stream):#x})")
    print(f"outer section: old size {old_sec_size:#x}, new size {new_sec_size:#x}")
    print(f"outer FFS: old off {target['off']:#x} size {target['size']:#x} "
          f"hdr_cksum {target['hc']:#04x} end {old_outer_file_end:#x}")
    print(f"outer FFS: new off {target['off']:#x} size {new_ffs_size:#x} "
          f"hdr_cksum {new_ffs_hdr[16]:#04x} end {new_ffs_end:#x}")
    print(f"outer FV tail padded 0xFF: {tail_pad_len:#x} bytes "
          f"({new_ffs_end:#x}..{OUTER_FV_END:#x})")
    print("all build validations passed")


def main(argv=None) -> int:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_image", nargs="?", type=Path,
                        help="input P0 image (positional)")
    parser.add_argument("output_image", nargs="?", type=Path,
                        help="output image path (positional, must not exist)")
    parser.add_argument("--input", "-i", dest="input_opt", type=Path,
                        help=f"input image (default: {script_dir.parent / 'p0_input.bin'})")
    parser.add_argument("--output", "-o", dest="output_opt", type=Path,
                        help=f"output image (default: {script_dir / 'p1_acpi_tables.bin'})")
    parser.add_argument("--ssdt", type=Path,
                        default=script_dir / "fix_ssdt4.aml",
                        help="compiled SSDT4 AML (default: fix_ssdt4.aml)")
    args = parser.parse_args(argv)

    if args.input_opt is not None and args.input_image is not None:
        parser.error("input specified both positionally and with --input")
    if args.output_opt is not None and args.output_image is not None:
        parser.error("output specified both positionally and with --output")
    input_path = args.input_opt or args.input_image or (script_dir.parent / "p0_input.bin")
    output_path = args.output_opt or args.output_image or (script_dir / "p1_acpi_tables.bin")

    try:
        build(input_path, output_path, args.ssdt)
    except BuildError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
