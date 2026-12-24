#!/usr/bin/env python3
"""
Build a P0 ACPI-fixed Hi1620/D920S10 BIOS image (never modifies the input).

Fixes implemented in the compressed DXE firmware volume:
  P0-2: remove the malformed PCCT RAW section from ACPI storage file 2
        (GUID bdd079a1-d3e7-4427-a21a-caae62838919, read by CppcInitDxe).
  P0-3/P0-4: append a new RAW section containing fix_ssdt.aml to the END of
        ACPI storage file 1 (GUID 7e374e25-8e01-4fee-87f2-390c23c606cd).
        File 1 is the table file whose RAW sections AcpiPlatform installs
        unconditionally; file 2 is only read by CppcInitDxe (which skips
        the OEM revision-1 SSDT). The SSDT adds _HID to \\_SB.I2C4.RTC0 and
        _STA=0 to \\_SB.DDR0..DDR3.

The script validates every layer it parses, rebuilds only the affected FFS
files/FV/LZMA payload, and verifies the result before writing the output.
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
# Fixed layout constants for this image (verified while parsing)
# ---------------------------------------------------------------------------
IMAGE_SIZE = 0x1000000

OUTER_FV_OFF = 0x8A0000
OUTER_FV_LEN = 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN  # 0xB80000
OUTER_FV_HDR_LEN = 0x48
OUTER_FV_GUID_RAW = bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3")

TARGET_FILE_OFF = 0x95EB38
TARGET_FILE_GUID_RAW = bytes.fromhex("93fd219e729c154c8c4be77f1db2d792")
TARGET_FILE_TYPE = 0x0B
TARGET_FILE_SIZE = 0x18F2BC
TARGET_SECTION_OFF = 0x95EB50
TARGET_SECTION_SIZE = 0x18F2A4
TARGET_SECTION_TYPE = 0x02
TARGET_SECTION_GUID_RAW = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
TARGET_SECTION_DATA_OFFSET = 0x18
TARGET_SECTION_ATTRS = 0x0001  # EFI_GUIDED_SECTION_PROCESSING_REQUIRED
TARGET_SECTION_END = 0xAEDDF4

LZMA_OFF = 0x95EB68
LZMA_HDR_LEN = 13
LZMA_HDR_ORIG = bytes.fromhex("5d00000001c0c5a50000000000")
LZMA_PROPS = 0x5D
LZMA_DICT_SIZE = 0x01000000
LZMA_LC = 3
LZMA_LP = 0
LZMA_PB = 2
REDEC_SIZE = 0xA5C5C0

# Decompressed buffer = 0x80-byte prefix (two sections) + nested FV at 0x80.
# prefix[0x00:0x7c] = RAW section, size 0x7c, type 0x19
# prefix[0x7c:0x80] = FIRMWARE_VOLUME_IMAGE section header:
#                     size 0xa5c544 (4 + 0xa5c540), type 0x17
REDEC_PREFIX_LEN = 0x80
NESTED_FV_OFF = 0x80
NESTED_FV_LEN = 0xA5C540
NESTED_FV_HDR_LEN = 0x48
NESTED_FV_GUID_RAW = OUTER_FV_GUID_RAW
NESTED_FV_FILE_COUNT = 112

ACPI_FILE1_OFF = 0x4B6978
ACPI_FILE1_GUID = uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
ACPI_FILE1_SIZE = 0xAC9C
ACPI_FILE1_SIGNATURES = [b"FACS", b"FACP", b"GTDT", b"MCFG", b"SPCR", b"APIC", b"DSDT", b"IORT", b"IORT"]

ACPI_FILE2_OFF = 0x4D7160
ACPI_FILE2_GUID = uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")
ACPI_FILE2_SIZE = 0x1CD3A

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


def ffs_header_checksum(hdr24: bytes) -> int:
    """PI FFS header checksum: byte16 makes header sum zero with byte17 and state=0."""
    check(len(hdr24) == 24, "FFS header must be 24 bytes")
    tmp = bytearray(hdr24)
    tmp[16] = 0  # header checksum
    tmp[17] = 0  # file checksum (fixed 0xAA marker)
    tmp[23] = 0  # state
    return (-sum(tmp)) & 0xFF


def validate_ffs_header(hdr: bytes, where: str) -> None:
    check(len(hdr) == 24, f"{where}: truncated FFS header")
    check(hdr[16] == ffs_header_checksum(hdr), f"{where}: bad FFS header checksum")
    check(hdr[17] == FFS_FIXED_FILE_CHECKSUM, f"{where}: unexpected FFS file checksum byte {hdr[17]:#x}")
    check(hdr[23] == FFS_STATE_VALID, f"{where}: unexpected FFS state byte {hdr[23]:#x}")


def validate_fv_header(buf: bytes, fv_off: int, fv_len: int, where: str) -> int:
    """Validate an EDK2 FV header and return its header length."""
    check(fv_off + fv_len <= len(buf), f"{where}: FV outside buffer")
    fv = buf[fv_off:fv_off + fv_len]
    check(len(fv) >= 0x48, f"{where}: FV too small")
    check(fv[0x28:0x2C] == b"_FVH", f"{where}: missing _FVH signature")
    check(fv[0x10:0x20] == NESTED_FV_GUID_RAW, f"{where}: unexpected FV GUID")
    hdr_len = struct.unpack_from("<H", fv, 0x30)[0]
    check(hdr_len == 0x48, f"{where}: unexpected FV header length {hdr_len:#x}")
    check(hdr_len % 2 == 0, f"{where}: odd FV header length")
    fv_len_field = struct.unpack_from("<Q", fv, 0x20)[0]
    check(fv_len_field == fv_len, f"{where}: FV length field {fv_len_field:#x} != {fv_len:#x}")
    checksum = struct.unpack_from("<H", fv, 0x32)[0]
    words = struct.unpack_from(f"<{hdr_len // 2}H", fv, 0)
    check((sum(words) & 0xFFFF) == 0, f"{where}: bad FV header checksum (stored {checksum:#x})")
    return hdr_len


def parse_ffs_files_in_fv(buf: bytes, fv_off: int, fv_len: int, hdr_len: int, where: str):
    """Parse contiguous FFS files in an FV, allowing trailing 0xFF free space.

    Returns (files, trailing_ff_start). Each file dict includes its absolute
    offset, size, GUID, type, attributes, state, and raw bytes.
    """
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
        check(pad == b"\xff" * len(pad), f"{where}: non-FF FFS padding after {off:#x}")
        off = aligned

    check(off == end or trailing_ff_start is not None, f"{where}: did not reach FV end")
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
        check(sec_size >= 4, f"{where}: section at {p:#x} has invalid size {sec_size:#x}")
        check(p + sec_size <= end, f"{where}: section at {p:#x} extends past file end")
        sections.append({
            "off": p,
            "size": sec_size,
            "type": sec_type,
            "hdr": buf[p:p + 4],
            "payload": buf[p + 4:p + sec_size],
            "raw": buf[p:p + sec_size],
        })
        next_p = p + sec_size
        if next_p < end:
            aligned = align_up(next_p, 4)
            check(aligned <= end, f"{where}: section alignment past file end at {p:#x}")
            pad = buf[next_p:aligned]
            check(pad == b"\x00" * len(pad), f"{where}: section padding after {p:#x} is not zero")
            p = aligned
        else:
            p = next_p
    check(p == end, f"{where}: section parsing did not end at file end")
    return sections


def validate_acpi_table(payload: bytes, sig: bytes, where: str,
                        require_valid_checksum: bool = True,
                        require_exact_length: bool = True) -> None:
    check(len(payload) >= 36, f"{where}: ACPI table too short")
    check(payload[:4] == sig, f"{where}: expected signature {sig!r}, got {payload[:4]!r}")
    table_len = int.from_bytes(payload[4:8], "little")
    if require_exact_length:
        check(table_len == len(payload), f"{where}: ACPI table length {table_len:#x} != payload {len(payload):#x}")
    else:
        check(36 <= table_len <= len(payload),
              f"{where}: ACPI table length {table_len:#x} outside payload {len(payload):#x}")
    if require_valid_checksum:
        check((sum(payload) & 0xFF) == 0, f"{where}: invalid ACPI checksum")


def load_ssdt_aml(path: Path) -> bytes:
    aml = path.read_bytes()
    check(len(aml) >= 36, "fix SSDT AML too short")
    check(aml[:4] == b"SSDT", "fix SSDT AML signature is not SSDT")
    check(int.from_bytes(aml[4:8], "little") == len(aml), "fix SSDT AML length field mismatch")
    check((sum(aml) & 0xFF) == 0, "fix SSDT AML checksum invalid")
    check(aml[8] == 2, "fix SSDT AML revision is not 2")
    check(aml[10:16] == b"HUAWEI", f"fix SSDT OEM ID is {aml[10:16]!r}, expected b'HUAWEI'")
    check(aml[16:24] == b"D920FIX ", f"fix SSDT OEM Table ID is {aml[16:24]!r}, expected b'D920FIX '")
    check(int.from_bytes(aml[24:28], "little") == 1, "fix SSDT OEM revision is not 1")
    return aml


def build(input_path: Path, output_path: Path, ssdt_path: Path) -> None:
    in_resolved = input_path.resolve()
    out_resolved = output_path.resolve()
    check(in_resolved != out_resolved, "refusing to modify input in place (input == output)")
    if output_path.exists() and input_path.exists():
        check(not os.path.samefile(input_path, output_path), "refusing to modify input in place (same file)")

    aml = load_ssdt_aml(ssdt_path)
    image = input_path.read_bytes()
    check(len(image) == IMAGE_SIZE, f"input size {len(image):#x} != expected {IMAGE_SIZE:#x}")

    # ------------------------------------------------------------------
    # 1. Validate outer FV and the target GUIDed/LZMA FFS file
    # ------------------------------------------------------------------
    validate_fv_header(image, OUTER_FV_OFF, OUTER_FV_LEN, "outer FV")
    outer_files, outer_trailing_ff = parse_ffs_files_in_fv(
        image, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, "outer FV"
    )
    check(outer_files, "outer FV contains no FFS files")
    target = outer_files[-1]
    check(target["off"] == TARGET_FILE_OFF,
          f"last outer FFS file at {target['off']:#x}, expected {TARGET_FILE_OFF:#x}")
    check(target["guid_raw"] == TARGET_FILE_GUID_RAW, "target outer FFS GUID mismatch")
    check(target["type"] == TARGET_FILE_TYPE, "target outer FFS type mismatch")
    check(target["attr"] == 0, "target outer FFS attributes mismatch")
    check(target["size"] == TARGET_FILE_SIZE, f"target outer FFS size {target['size']:#x} != {TARGET_FILE_SIZE:#x}")
    check(target["off"] + target["size"] == TARGET_SECTION_END,
          "target outer FFS does not end at expected payload end")

    sec_hdr = image[TARGET_SECTION_OFF:TARGET_SECTION_OFF + 24]
    check(len(sec_hdr) == 24, "truncated outer GUIDed section header")
    check(int.from_bytes(sec_hdr[0:3], "little") == TARGET_SECTION_SIZE,
          f"outer section size {int.from_bytes(sec_hdr[0:3], 'little'):#x} != {TARGET_SECTION_SIZE:#x}")
    check(sec_hdr[3] == TARGET_SECTION_TYPE, "outer section type is not GUID_DEFINED")
    check(sec_hdr[4:20] == TARGET_SECTION_GUID_RAW, "outer section GUID mismatch")
    check(int.from_bytes(sec_hdr[20:22], "little") == TARGET_SECTION_DATA_OFFSET,
          "outer section data offset mismatch")
    check(int.from_bytes(sec_hdr[22:24], "little") == TARGET_SECTION_ATTRS,
          "outer section attributes mismatch")
    check(TARGET_SECTION_OFF + TARGET_SECTION_SIZE == TARGET_SECTION_END,
          "outer GUIDed section end mismatch")
    check(LZMA_OFF == TARGET_SECTION_OFF + TARGET_SECTION_DATA_OFFSET,
          "LZMA payload offset mismatch")
    check(set(image[TARGET_SECTION_END:OUTER_FV_END]) == {0xFF},
          "original outer FV tail after target FFS is not all 0xFF")

    lzma_hdr = image[LZMA_OFF:LZMA_OFF + LZMA_HDR_LEN]
    check(lzma_hdr == LZMA_HDR_ORIG, f"unexpected original LZMA header: {lzma_hdr.hex()}")
    props = lzma_hdr[0]
    lc = props % 9
    lp = (props // 9) % 5
    pb = (props // 9) // 5
    check((lc, lp, pb) == (LZMA_LC, LZMA_LP, LZMA_PB), "LZMA properties mismatch")
    check(int.from_bytes(lzma_hdr[1:5], "little") == LZMA_DICT_SIZE, "LZMA dict size mismatch")
    check(int.from_bytes(lzma_hdr[5:13], "little") == REDEC_SIZE, "LZMA uncompressed size mismatch")

    original_lzma_payload = image[LZMA_OFF:TARGET_SECTION_END]
    redec = lzma.decompress(original_lzma_payload, format=lzma.FORMAT_ALONE)
    check(len(redec) == REDEC_SIZE, f"decompressed size {len(redec):#x} != {REDEC_SIZE:#x}")
    check(len(original_lzma_payload) == TARGET_SECTION_SIZE - TARGET_SECTION_DATA_OFFSET,
          "original LZMA payload length mismatch")

    # Prefix structure: RAW section 0x7c + FV_IMAGE section header at 0x7c.
    prefix = redec[:REDEC_PREFIX_LEN]
    check(int.from_bytes(prefix[0:3], "little") == 0x7C and prefix[3] == 0x19,
          "prefix does not start with RAW section 0x7c/type 0x19")
    check(int.from_bytes(prefix[0x7C:0x7F], "little") == 0x04 + NESTED_FV_LEN and prefix[0x7F] == 0x17,
          "prefix at 0x7c is not an FV_IMAGE section header of size 0xa5c544")
    check(prefix[0x7C] != 0, "unexpected zero FV_IMAGE section header")
    nested_orig = redec[NESTED_FV_OFF:]
    check(len(nested_orig) == NESTED_FV_LEN, "nested FV length mismatch")
    check(nested_orig == redec[REDEC_PREFIX_LEN:], "nested FV offset mismatch")

    # ------------------------------------------------------------------
    # 2. Validate nested FV and both ACPI storage files
    # ------------------------------------------------------------------
    validate_fv_header(nested_orig, 0, NESTED_FV_LEN, "nested FV")
    nested_files, nested_trailing_ff = parse_ffs_files_in_fv(
        nested_orig, 0, NESTED_FV_LEN, NESTED_FV_HDR_LEN, "nested FV"
    )
    check(len(nested_files) == NESTED_FV_FILE_COUNT,
          f"nested FV has {len(nested_files)} FFS files, expected {NESTED_FV_FILE_COUNT}")
    check(nested_trailing_ff is None, "original nested FV unexpectedly has trailing free space")

    file1 = next((f for f in nested_files if f["off"] == ACPI_FILE1_OFF), None)
    check(file1 is not None, "ACPI storage file 1 not found at expected offset")
    check(file1["guid"] == ACPI_FILE1_GUID, "ACPI storage file 1 GUID mismatch")
    check(file1["type"] == 0x02, "ACPI storage file 1 is not a freeform file")
    check(file1["size"] == ACPI_FILE1_SIZE, f"ACPI storage file 1 size {file1['size']:#x} mismatch")
    file1_sections = parse_sections(nested_orig, file1["off"], file1["size"], "ACPI file 1")
    check(len(file1_sections) == len(ACPI_FILE1_SIGNATURES), "ACPI file 1 section count mismatch")
    for idx, (sec, expected_sig) in enumerate(zip(file1_sections, ACPI_FILE1_SIGNATURES)):
        check(sec["type"] == 0x19, f"ACPI file 1 section {idx} is not RAW")
        if expected_sig == b"FACS":
            # FACS is a 64-byte structure, not a standard header-length/checksum table.
            check(len(sec["payload"]) >= 64 and sec["payload"][:4] == b"FACS",
                  "ACPI file 1 section 0 is not a valid FACS")
        else:
            # Original static tables are intentionally only checked for signature
            # and sane length: their checksum byte is 0 in this known-vendor image
            # and their sections carry padding beyond the ACPI header length.
            validate_acpi_table(sec["payload"], expected_sig, f"ACPI file 1 section {idx}",
                                require_valid_checksum=False, require_exact_length=False)

    file1_idx = next(i for i, f in enumerate(nested_files) if f is file1)
    file2_idx = None
    for idx, f in enumerate(nested_files):
        if f["off"] == ACPI_FILE2_OFF:
            file2_idx = idx
            break
    check(file2_idx is not None, "ACPI storage file 2 not found at expected offset")
    check(file1_idx < file2_idx, "unexpected nested FFS order (file1 must precede file2)")
    file2 = nested_files[file2_idx]
    check(file2["guid"] == ACPI_FILE2_GUID, "ACPI storage file 2 GUID mismatch")
    check(file2["type"] == 0x02, "ACPI storage file 2 is not a freeform file")
    check(file2["size"] == ACPI_FILE2_SIZE, f"ACPI storage file 2 size {file2['size']:#x} mismatch")

    file2_sections = parse_sections(nested_orig, file2["off"], file2["size"], "ACPI file 2")
    check(len(file2_sections) == 3, f"ACPI file 2 has {len(file2_sections)} sections, expected 3")
    pcct_sec, ssdt1_sec, ssdt2_sec = file2_sections
    check(pcct_sec["type"] == 0x19 and pcct_sec["size"] == 0x164, "unexpected PCCT section")
    check(ssdt1_sec["type"] == 0x19 and ssdt1_sec["size"] == 0xE64E, "unexpected SSDT1 section")
    check(ssdt2_sec["type"] == 0x19 and ssdt2_sec["size"] == 0xE56E, "unexpected SSDT2 section")
    check(pcct_sec["payload"][:4] == b"PCCT", "section 0 is not PCCT")
    check(ssdt1_sec["payload"][:4] == b"SSDT", "section 1 is not SSDT")
    check(ssdt2_sec["payload"][:4] == b"SSDT", "section 2 is not SSDT")
    validate_acpi_table(pcct_sec["payload"], b"PCCT", "PCCT",
                        require_valid_checksum=False, require_exact_length=False)
    validate_acpi_table(ssdt1_sec["payload"], b"SSDT", "SSDT1")
    validate_acpi_table(ssdt2_sec["payload"], b"SSDT", "SSDT2")
    check(int.from_bytes(ssdt1_sec["payload"][24:28], "little") == 0x18, "SSDT1 OEM revision mismatch")
    check(int.from_bytes(ssdt2_sec["payload"][24:28], "little") == 0x20, "SSDT2 OEM revision mismatch")

    # ------------------------------------------------------------------
    # 3. Build new ACPI file 1: original 9 RAW sections + appended SSDT3
    #    (AcpiPlatform installs all RAW sections of file 1 unconditionally;
    #     file 2 is only read by CppcInitDxe, so SSDT3 must live in file 1)
    # ------------------------------------------------------------------
    ssdt3_sec_size = 4 + len(aml)
    check(ssdt3_sec_size <= 0xFFFFFF, "new SSDT RAW section too large")
    ssdt3_sec = struct.pack("<I", ssdt3_sec_size)[:3] + b"\x19" + aml
    check(len(ssdt3_sec) == ssdt3_sec_size, "internal error building SSDT3 section")

    new_file1_payload = bytearray(file1["raw"][24:])
    if len(new_file1_payload) % 4:
        new_file1_payload += b"\x00" * (4 - (len(new_file1_payload) % 4))
    file1_ssdt3_off = 24 + len(new_file1_payload)
    new_file1_payload += ssdt3_sec
    new_file1_size = 24 + len(new_file1_payload)
    check(new_file1_size <= 0xFFFFFF, "new ACPI file 1 too large")
    new_file1_hdr = bytearray(file1["hdr"])
    new_file1_hdr[20:23] = new_file1_size.to_bytes(3, "little")
    new_file1_hdr[16] = ffs_header_checksum(new_file1_hdr)
    check(new_file1_hdr[17] == FFS_FIXED_FILE_CHECKSUM and new_file1_hdr[23] == FFS_STATE_VALID,
          "new file 1 header changed fixed checksum/state bytes")
    new_file1 = bytes(new_file1_hdr) + bytes(new_file1_payload)
    check(len(new_file1) == new_file1_size, "new file 1 size mismatch")
    validate_ffs_header(new_file1[:24], "new ACPI file 1")

    new_file1_sections = parse_sections(new_file1, 0, new_file1_size, "new ACPI file 1")
    check(len(new_file1_sections) == len(ACPI_FILE1_SIGNATURES) + 1,
          f"new file 1 should contain {len(ACPI_FILE1_SIGNATURES) + 1} sections")
    for idx, (old_sec, new_sec) in enumerate(zip(file1_sections, new_file1_sections)):
        check(new_sec["raw"] == old_sec["raw"],
              f"new file 1 original section {idx} not byte-identical")
        check(new_sec["type"] == 0x19, f"new file 1 section {idx} is not RAW")
    ssdt3_sec_in_file1 = new_file1_sections[-1]
    check(ssdt3_sec_in_file1["raw"] == ssdt3_sec, "new file 1 SSDT3 section mismatch")
    check(ssdt3_sec_in_file1["payload"] == aml, "new file 1 SSDT3 payload mismatch")
    check(ssdt3_sec_in_file1["off"] == file1_ssdt3_off, "new file 1 SSDT3 offset mismatch")
    check(ssdt3_sec_in_file1["type"] == 0x19, "new file 1 SSDT3 is not RAW")

    # ------------------------------------------------------------------
    # 4. Build new ACPI file 2: SSDT1 + SSDT2 only (PCCT removed, no SSDT3)
    # ------------------------------------------------------------------
    new_file2_payload = bytearray()
    new_file2_payload += ssdt1_sec["raw"]
    if len(new_file2_payload) % 4:
        new_file2_payload += b"\x00" * (4 - (len(new_file2_payload) % 4))
    ssdt1_end_aligned = len(new_file2_payload)
    new_file2_payload += ssdt2_sec["raw"]
    # SSDT2 is the last section; like the original file, its unaligned end
    # is the end of the file (no trailing pad counted in file size).
    new_file2_size = 24 + len(new_file2_payload)
    check(new_file2_size <= 0xFFFFFF, "new ACPI file 2 too large")
    new_file2_hdr = bytearray(file2["hdr"])
    new_file2_hdr[20:23] = new_file2_size.to_bytes(3, "little")
    new_file2_hdr[16] = ffs_header_checksum(new_file2_hdr)
    check(new_file2_hdr[17] == FFS_FIXED_FILE_CHECKSUM and new_file2_hdr[23] == FFS_STATE_VALID,
          "new file 2 header changed fixed checksum/state bytes")
    new_file2 = bytes(new_file2_hdr) + bytes(new_file2_payload)
    check(len(new_file2) == new_file2_size, "new file 2 size mismatch")
    validate_ffs_header(new_file2[:24], "new ACPI file 2")

    new_file2_sections = parse_sections(new_file2, 0, new_file2_size, "new ACPI file 2")
    check(len(new_file2_sections) == 2, "new file 2 should contain exactly 2 sections")
    check(new_file2_sections[0]["raw"] == ssdt1_sec["raw"], "new file 2 SSDT1 not byte-identical")
    check(new_file2_sections[1]["raw"] == ssdt2_sec["raw"], "new file 2 SSDT2 not byte-identical")
    check(new_file2_sections[0]["payload"] == ssdt1_sec["payload"], "new file 2 SSDT1 payload mismatch")
    check(new_file2_sections[1]["payload"] == ssdt2_sec["payload"], "new file 2 SSDT2 payload mismatch")
    check(all(s["type"] == 0x19 for s in new_file2_sections), "new file 2 has non-RAW section")
    check(all(s["payload"][:4] != b"PCCT" for s in new_file2_sections), "PCCT still present in new file 2")

    # ------------------------------------------------------------------
    # 5. Repack nested FV with all other files byte-identical
    # ------------------------------------------------------------------
    new_nested = bytearray(nested_orig[:NESTED_FV_HDR_LEN])
    for idx, f in enumerate(nested_files):
        if idx == file1_idx:
            blob = new_file1
        elif idx == file2_idx:
            blob = new_file2
        else:
            blob = nested_orig[f["off"]:f["off"] + f["size"]]
        new_nested += blob
        pad = (-len(new_nested)) % 8
        if pad:
            new_nested += b"\xff" * pad
        check(len(new_nested) <= NESTED_FV_LEN,
              f"repacked nested FV overflow after file index {idx}")
    if len(new_nested) < NESTED_FV_LEN:
        new_nested += b"\xff" * (NESTED_FV_LEN - len(new_nested))
    check(len(new_nested) == NESTED_FV_LEN, "repacked nested FV length mismatch")
    new_nested = bytes(new_nested)

    new_nested_files, new_trailing_ff = parse_ffs_files_in_fv(
        new_nested, 0, NESTED_FV_LEN, NESTED_FV_HDR_LEN, "new nested FV"
    )
    check(len(new_nested_files) == NESTED_FV_FILE_COUNT, "new nested FV file count changed")
    check(new_trailing_ff is not None, "new nested FV has no trailing free space")
    check(set(new_nested[new_trailing_ff:]) == {0xFF}, "new nested FV trailing padding is not all 0xFF")
    check(new_nested[:NESTED_FV_HDR_LEN] == nested_orig[:NESTED_FV_HDR_LEN],
          "nested FV header changed")

    changed_indices = []
    for idx, (old_f, new_f) in enumerate(zip(nested_files, new_nested_files)):
        check(old_f["guid"] == new_f["guid"], f"nested file {idx} GUID changed")
        check(old_f["type"] == new_f["type"] and old_f["attr"] == new_f["attr"] and
              old_f["state"] == new_f["state"], f"nested file {idx} header metadata changed")
        if idx == file1_idx:
            check(new_f["size"] == new_file1_size, "new file 1 size in FV mismatch")
            check(new_f["raw"] == new_file1, "new file 1 bytes in FV mismatch")
            changed_indices.append(idx)
        elif idx == file2_idx:
            check(new_f["size"] == new_file2_size, "new file 2 size in FV mismatch")
            check(new_f["raw"] == new_file2, "new file 2 bytes in FV mismatch")
            changed_indices.append(idx)
        else:
            check(new_f["size"] == old_f["size"], f"nested file {idx} size changed")
            check(new_f["raw"] == old_f["raw"], f"nested file {idx} bytes changed")
    check(changed_indices == [file1_idx, file2_idx],
          f"unexpected set of changed nested FFS files: {changed_indices}")
    new_file1_off = new_nested_files[file1_idx]["off"]
    new_file2_off = new_nested_files[file2_idx]["off"]
    check(new_file1_off == ACPI_FILE1_OFF, "ACPI storage file 1 moved from its expected offset")
    check(nested_files[file2_idx]["off"] == ACPI_FILE2_OFF, "original ACPI file 2 offset mismatch")
    check(new_file2_off > ACPI_FILE2_OFF, "ACPI storage file 2 did not shift after file 1 grew")

    # ------------------------------------------------------------------
    # 6. Rebuild redec buffer, compress raw LZMA1, prepend original header
    # ------------------------------------------------------------------
    new_redec = redec[:REDEC_PREFIX_LEN] + new_nested
    check(len(new_redec) == REDEC_SIZE, "new redec size mismatch")
    check(new_redec[:REDEC_PREFIX_LEN] == redec[:REDEC_PREFIX_LEN], "redec prefix changed")

    raw_stream = lzma.compress(new_redec, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    new_payload = lzma_hdr + raw_stream
    check(lzma.decompress(new_payload, format=lzma.FORMAT_ALONE) == new_redec,
          "new LZMA payload failed FORMAT_ALONE round-trip")
    raw_dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    check(raw_dec.decompress(raw_stream) == new_redec, "raw LZMA1 stream round-trip failed")
    check(len(new_payload) <= 0xFFFFFF - TARGET_SECTION_DATA_OFFSET - 24, "new payload too large")

    # ------------------------------------------------------------------
    # 7. Rebuild outer FFS file and outer image, padding tail with 0xFF
    # ------------------------------------------------------------------
    new_section_size = TARGET_SECTION_DATA_OFFSET + len(new_payload)
    new_ffs_size = 24 + new_section_size
    new_ffs_end = TARGET_FILE_OFF + new_ffs_size
    check(new_ffs_size <= 0xFFFFFF, "new outer FFS file size exceeds 3-byte field")
    check(new_ffs_end <= OUTER_FV_END, "new outer FFS file does not fit before FV end")

    new_section_hdr = bytearray(sec_hdr)
    new_section_hdr[0:3] = new_section_size.to_bytes(3, "little")
    check(new_section_hdr[3:] == sec_hdr[3:], "outer GUIDed section header fields changed")

    new_ffs_hdr = bytearray(target["hdr"])
    new_ffs_hdr[20:23] = new_ffs_size.to_bytes(3, "little")
    new_ffs_hdr[16] = ffs_header_checksum(new_ffs_hdr)
    check(new_ffs_hdr[17] == FFS_FIXED_FILE_CHECKSUM and new_ffs_hdr[23] == FFS_STATE_VALID,
          "new outer FFS header changed fixed checksum/state bytes")
    validate_ffs_header(new_ffs_hdr, "new outer FFS")

    new_ffs = bytes(new_ffs_hdr) + bytes(new_section_hdr) + new_payload
    check(len(new_ffs) == new_ffs_size, "new outer FFS size mismatch")
    tail_pad_len = OUTER_FV_END - new_ffs_end

    out = bytearray()
    out += image[:TARGET_FILE_OFF]
    out += new_ffs
    out += b"\xff" * tail_pad_len
    out += image[OUTER_FV_END:]
    check(len(out) == IMAGE_SIZE, "output image size mismatch")
    out_bytes = bytes(out)

    # Final structural checks on output image.
    check(out_bytes[:TARGET_FILE_OFF] == image[:TARGET_FILE_OFF], "bytes before target file changed")
    check(out_bytes[OUTER_FV_END:] == image[OUTER_FV_END:], "bytes after outer FV changed")
    check(set(out_bytes[new_ffs_end:OUTER_FV_END]) == {0xFF}, "new outer FV tail is not all 0xFF")
    out_sec_size = int.from_bytes(out_bytes[TARGET_SECTION_OFF:TARGET_SECTION_OFF + 3], "little")
    check(out_sec_size == new_section_size, "output section size field mismatch")
    out_ffs_size = int.from_bytes(out_bytes[TARGET_FILE_OFF + 20:TARGET_FILE_OFF + 23], "little")
    check(out_ffs_size == new_ffs_size, "output FFS size field mismatch")
    validate_ffs_header(out_bytes[TARGET_FILE_OFF:TARGET_FILE_OFF + 24], "output outer FFS")
    out_payload = out_bytes[LZMA_OFF:LZMA_OFF + len(new_payload)]
    check(out_payload == new_payload, "output LZMA payload mismatch")
    check(lzma.decompress(out_payload, format=lzma.FORMAT_ALONE) == new_redec,
          "output LZMA payload round-trip failed")

    # ------------------------------------------------------------------
    # 8. Write output atomically (never in place)
    # ------------------------------------------------------------------
    out_dir = output_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=output_path.name + ".", suffix=".tmp", dir=str(out_dir))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(out_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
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
    print(f"input:  {input_path} ({len(image)} bytes, sha256 {sha256(image)})")
    print(f"output: {output_path} ({len(out_bytes)} bytes, sha256 {sha256(out_bytes)})")
    print(f"fix SSDT AML: {ssdt_path} ({len(aml)} bytes, sha256 {sha256(aml)})")
    print(f"nested FV: {len(nested_files)} FFS files; ACPI file1 old off {ACPI_FILE1_OFF:#x} "
          f"-> new off {new_file1_off:#x}; ACPI file2 old off {ACPI_FILE2_OFF:#x} -> new off {new_file2_off:#x}")
    print(f"old ACPI file1: size {file1['size']:#x}, hdr_cksum {file1['hc']:#04x}, "
          f"{len(file1_sections)} RAW sections")
    print(f"new ACPI file1: size {new_file1_size:#x}, hdr_cksum {new_file1_hdr[16]:#04x}, "
          f"{len(new_file1_sections)} RAW sections; SSDT3 {ssdt3_sec_size:#x} @ file+{file1_ssdt3_off:#x} "
          f"(nested {new_file1_off + file1_ssdt3_off:#x}, payload nested {new_file1_off + new_file1_size - len(aml):#x})")
    print(f"old ACPI file2: size {ACPI_FILE2_SIZE:#x}, hdr_cksum {file2['hc']:#04x}, "
          f"sections PCCT {pcct_sec['size']:#x} / SSDT1 {ssdt1_sec['size']:#x} / SSDT2 {ssdt2_sec['size']:#x}")
    print(f"new ACPI file2: size {new_file2_size:#x}, hdr_cksum {new_file2_hdr[16]:#04x}, "
          f"SSDT1 {ssdt1_sec['size']:#x} @ file+{24:#x} (nested {new_file2_off + 24:#x}), "
          f"SSDT2 {ssdt2_sec['size']:#x} @ file+{24 + ssdt1_end_aligned:#x} "
          f"(nested {new_file2_off + 24 + ssdt1_end_aligned:#x})")
    print(f"new nested FV: size {len(new_nested):#x}, trailing 0xFF from {new_trailing_ff:#x} "
          f"({NESTED_FV_LEN - new_trailing_ff:#x} bytes)")
    print(f"new LZMA payload: {len(new_payload):#x} bytes (raw stream {len(raw_stream):#x} + header 13)")
    print(f"new outer section size: {new_section_size:#x}; new outer FFS size: {new_ffs_size:#x}; "
          f"FFS header cksum: {new_ffs_hdr[16]:#04x}; new FFS end: {new_ffs_end:#x}")
    print(f"outer FV tail padded 0xFF: {tail_pad_len:#x} bytes ({new_ffs_end:#x}..{OUTER_FV_END:#x})")
    print("all build validations passed")


def main(argv=None) -> int:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=script_dir / "original.bin",
                        help="input 16 MiB BIOS image (default: fix_work/original.bin)")
    parser.add_argument("--output", type=Path, default=script_dir / "p0_acpi_only.bin",
                        help="output image path (default: fix_work/p0_acpi_only.bin)")
    parser.add_argument("--ssdt", type=Path, default=script_dir / "fix_ssdt.aml",
                        help="compiled fix SSDT AML (default: fix_work/fix_ssdt.aml)")
    args = parser.parse_args(argv)
    try:
        build(args.input, args.output, args.ssdt)
    except BuildError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
