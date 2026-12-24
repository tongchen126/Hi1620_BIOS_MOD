#!/usr/bin/env python3
"""
P2-A: preserve FACS HardwareSignature in the Hi1620/D920S10 BIOS image.

Input is the verified cumulative P1 image (pinned by SHA-256).  The tool
decompresses the outer GUIDed-LZMA FFS (= nested FV with 112 FFS files), finds
the AcpiPlatform DXE driver (GUID cb933912-df8f-4305-b1f9-7b44fa11395c) by
GUID, and patches its PE32 payload in place without changing any size:

  * PE+0x0ae0:  bl 0x7c8    ->  bl 0x2a38
  * PE+0x2a38:  24-byte stub placed in an unreferenced helper block:
                    ldr  w2, [x0]              ; table signature
                    movz w3, #0x4146
                    movk w3, #0x5343, lsl #16  ; w3 = 0x53434146 ("FACS")
                    cmp  w2, w3
                    b.ne 0x7c8                 ; non-FACS -> original checksum
                    ret                        ; FACS -> skip checksum

The original checksum helper at PE+0x7c8 is left byte-identical.  AcpiPlatform
therefore no longer zeroes/writes byte 9 (the second byte of HardwareSignature,
not an ACPI checksum field) of the FACS table, while all other file-1 tables
still reach the normal checksum path.  Static FACS bytes are NOT modified.

The nested FV, outer GUIDed section, raw LZMA1 stream, outer FFS header and
outer image are then rebuilt deterministically.  Every layer is validated and
the tool refuses in-place or existing output paths.

Usage:
    python3 apply_facs_fix.py --input .../p1_input.bin --output .../p2_facs.bin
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
# Pinned input / layout constants (verified for the P1 image)
# ---------------------------------------------------------------------------
IMAGE_SIZE = 0x1000000
EXPECTED_INPUT_SHA256 = "b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7"
EXPECTED_REDEC_SHA256 = "c61b601a674f826407597ec80a7c7630412e44816a3229f75a33db1579ec56d7"
EXPECTED_P1_PE_SHA256 = "b89838ba62c96224b83fc286e9534b1bb086fb27e13ce98d5c837fc68c4bd5f8"
EXPECTED_P2_PE_SHA256 = "5c49fd589b83329855509009b6e937933e201e63f98846ee9884501aa667f9b5"

OUTER_FV_OFF = 0x8A0000
OUTER_FV_LEN = 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN  # 0xB80000
OUTER_FV_HDR_LEN = 0x48
OUTER_FV_GUID_RAW = bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3")
OUTER_FV_BLOCK_LEN = 0x10000

TARGET_OUTER_FILE_GUID = uuid.UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792")
TARGET_OUTER_FILE_OFF = 0x95EB38
TARGET_OUTER_FILE_TYPE = 0x0B
TARGET_LZMA_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")
TARGET_LZMA_GUID_RAW = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
TARGET_SECTION_TYPE = 0x02
TARGET_SECTION_DATA_OFFSET = 0x18
TARGET_SECTION_ATTRS = 0x0001

LZMA_HDR_LEN = 13
LZMA_HDR_13 = bytes.fromhex("5d0000000100c7a50000000000")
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
REDEC_SIZE = 0xA5C700
RAW_PREFIX_LEN = 0x7C
FV_IMAGE_SECTION_TYPE = 0x17
NESTED_FV_OFF = 0x80
NESTED_FV_LEN = 0xA5C680
NESTED_FV_HDR_LEN = 0x48
NESTED_FV_BLOCK_LEN = 0x40
NESTED_FV_GUID_RAW = OUTER_FV_GUID_RAW
NESTED_FV_FILE_COUNT = 112
NESTED_TRAILING_FF = 0xA5C648  # 0x38 bytes of 0xFF free space

ACPI_PLATFORM_GUID = uuid.UUID("cb933912-df8f-4305-b1f9-7b44fa11395c")
ACPI_FILE1_GUID = uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
ACPI_FILE2_GUID = uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")
ACPI_PPTT_GUID = uuid.UUID("65766562-49e7-11e8-817f-286ed489ee9b")
CPPC_INIT_GUID = uuid.UUID("5f5439b1-0526-4eef-9be3-a77f95a91ced")
CPPC_DECOY_GUID = uuid.UUID("5f5439b1-0526-4ffc-9be3-a77f95a91ced")

ACPI_PLATFORM_FILE_INDEX = 54
ACPI_PLATFORM_FILE_OFF = 0x4AC0A0
ACPI_PLATFORM_FILE_SIZE = 0xA8D6
ACPI_PLATFORM_PE_REL = 0x58
ACPI_PLATFORM_PE_SIZE = 0xA860

FFS_FIXED_FILE_CHECKSUM = 0xAA
FFS_STATE_VALID = 0xF8

# Pinned raw-file hashes (SHA-256) for P1 invariants.
SHA_P1_ACPI_PLATFORM_FILE = "2696d2a7451d52e2f6a11542a3e1160940f7c38ae36865c4a30c596249cc21c0"
SHA_P1_FILE1 = "b4d94f9a3b18b3ccd423f04c20a6c8160d929f11c3f22cd96977a444e6793353"
SHA_P1_FILE2 = "54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d"
SHA_P1_PPTT = "46dcfacb83793aa4486527d35065321d6ddb8544327e5249fec0480609d0d1e4"
SHA_P1_CPPC = "c32ccea3db7363e0b22584036f0cba39d80e937848fdeb5353a5adc93ac3afa1"
SHA_P1_DECOY = "e21e391c7c7e531794968614c4c6f4c0463cd7463f5c54a36ec11921d190ece7"

FACS_SIGNATURE_WORD = 0x53434146  # "FACS" little-endian in memory
FACS_STATIC_FIRST64_HEX = (
    "464143534000000052a1000000000000"
    "00000000000000000000000000000000"
    "02000000000000000000000000000000"
    "00000000000000000000000000000000"
)

# Exact PE patch sites (PE-relative offsets equal .text VA/file offsets).
PATCH_CALL_OFF = 0x0AE0
OLD_CALL_BYTES = bytes.fromhex("3affff97")  # bl #0x7c8
NEW_CALL_BYTES = bytes.fromhex("d6070094")  # bl #0x2a38
PATCH_STUB_OFF = 0x2A38
OLD_STUB_BYTES = bytes.fromhex("47160058616827b847160058626827b847160058e0130018")
NEW_STUB_BYTES = bytes.fromhex(
    "020040b9"  # 2a38: ldr  w2, [x0]
    "c3288852"  # 2a3c: movz w3, #0x4146
    "6368aa72"  # 2a40: movk w3, #0x5343, lsl #16
    "5f00036b"  # 2a44: cmp  w2, w3
    "01ecfe54"  # 2a48: b.ne #0x7c8
    "c0035fd6"  # 2a4c: ret
)
EXPECTED_CHECKSUM_FN_BYTES = bytes.fromhex(
    "fd7bbea9fd030091f30b00f91f240039f30300aacb09009460260039f30b40f9fd7bc2a8c0035fd6"
)
# Dead-block guard: the instruction immediately before the cave is a ret.
PRE_CAVE_RET_BYTES = bytes.fromhex("c0035fd6")

# P1 file-1 section structure.
FILE1_SECTION_SIZES = [0x164, 0x224, 0x1A4, 0x164, 0x164, 0x29C4,
                       0x6D8A, 0x7AC, 0x594, 0xDA, 0x196]
FILE1_SECTION_SIGS = [b"FACS", b"FACP", b"GTDT", b"MCFG", b"SPCR", b"APIC",
                      b"DSDT", b"IORT", b"IORT", b"SSDT", b"SSDT"]

# Expected byte 9 after the patched AcpiPlatform loop for each file-1 table.
# Index 7 (IORT1) is skipped earlier by the IORT updater; value shown is what
# the checksum function would leave if reached (checksum already valid).
EXPECTED_BYTE9 = {
    0: 0xA1,  # FACS HardwareSignature byte 1 (preserved)
    1: 0xEA,  # FACP
    2: 0xDA,  # GTDT
    3: 0x2A,  # MCFG
    4: 0x6B,  # SPCR
    5: 0x1E,  # APIC/MADT
    6: 0x5C,  # DSDT (already valid)
    7: 0x53,  # IORT1 (already valid; normally rejected before checksum)
    8: 0xCB,  # IORT2 (already valid)
    9: 0xD4,  # SSDT3 (already valid)
    10: 0x96,  # SSDT4 (already valid)
}
# Tables that actually reach the checksum call in the patched AcpiPlatform.
RUNTIME_CHECKSUM_TABLES = [0, 1, 2, 3, 4, 5, 6, 8, 9, 10]

# P1 PPTT and CPPC patch-site expectations (to prove P1 fixes remain intact).
PPTT_EXPECTED_PE_BYTES = [
    (0x068C, bytes.fromhex("1f2003d5")),
    (0x06B0, bytes.fromhex("9f")),
    (0x093A, bytes.fromhex("88")),
    (0x0940, bytes.fromhex("0002")),
    (0x0A28, bytes.fromhex("2401")),
    (0x0A2B, bytes.fromhex("14")),
    (0x0E28, bytes.fromhex("40038052")),
    (0x6750, bytes.fromhex("02")),
]
CPPC_EXPECTED_PE_BYTES = [(0x0D44, bytes.fromhex("41018052"))]

# P1 BL31 MPAM patch sites (absolute image offsets) that must be unchanged.
MPAM_SITES = [
    (0xBA314C, bytes.fromhex("543b0094")),
    (0xBA32E4, bytes.fromhex("ee3a0094")),
]


class BuildError(RuntimeError):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise BuildError(msg)


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_extend(value: int, bits: int) -> int:
    if value & (1 << (bits - 1)):
        value -= 1 << bits
    return value


def decode_bl_target(pc: int, word: bytes) -> int:
    check(len(word) == 4, "BL word must be 4 bytes")
    ins = struct.unpack("<I", word)[0]
    check((ins & 0xFC000000) == 0x94000000, f"not a BL instruction at {pc:#x}")
    return pc + 4 * sign_extend(ins & 0x03FFFFFF, 26)


def decode_bcond_target(pc: int, word: bytes) -> int:
    check(len(word) == 4, "B.cond word must be 4 bytes")
    ins = struct.unpack("<I", word)[0]
    check((ins & 0xFF000010) == 0x54000000,
          f"not a B.cond instruction at {pc:#x}: {ins:#010x}")
    return pc + 4 * sign_extend((ins >> 5) & 0x7FFFF, 19)


# ---------------------------------------------------------------------------
# UEFI FV/FFS/section parsing and validation
# ---------------------------------------------------------------------------
def ffs_header_checksum(hdr24: bytes) -> int:
    check(len(hdr24) == 24, "FFS header must be 24 bytes")
    tmp = bytearray(hdr24)
    tmp[16] = 0  # header checksum
    tmp[17] = 0  # file checksum (fixed 0xAA)
    tmp[23] = 0  # state
    return (-sum(tmp)) & 0xFF


def validate_ffs_header(hdr: bytes, where: str) -> None:
    check(len(hdr) == 24, f"{where}: truncated FFS header")
    check(hdr[16] == ffs_header_checksum(hdr),
          f"{where}: bad FFS header checksum (stored {hdr[16]:#x}, expected {ffs_header_checksum(hdr):#x})")
    check(hdr[17] == FFS_FIXED_FILE_CHECKSUM,
          f"{where}: unexpected FFS file checksum byte {hdr[17]:#x}")
    check(hdr[23] == FFS_STATE_VALID,
          f"{where}: unexpected FFS state byte {hdr[23]:#x}")


def validate_fv_header(buf: bytes, fv_off: int, fv_len: int, where: str,
                       expected_block_len: int) -> None:
    check(fv_off + fv_len <= len(buf), f"{where}: FV outside buffer")
    fv = buf[fv_off:fv_off + fv_len]
    check(len(fv) >= OUTER_FV_HDR_LEN, f"{where}: FV too small")
    check(fv[0x10:0x20] == OUTER_FV_GUID_RAW, f"{where}: unexpected FV GUID")
    check(fv[0x28:0x2C] == b"_FVH", f"{where}: missing _FVH signature")
    hdr_len = struct.unpack_from("<H", fv, 0x30)[0]
    check(hdr_len == OUTER_FV_HDR_LEN, f"{where}: unexpected FV header length {hdr_len:#x}")
    check(fv[0x37] == 2, f"{where}: unexpected FV revision {fv[0x37]:#x}")
    fv_len_field = struct.unpack_from("<Q", fv, 0x20)[0]
    check(fv_len_field == fv_len, f"{where}: FV length field {fv_len_field:#x} != {fv_len:#x}")
    checksum = struct.unpack_from("<H", fv, 0x32)[0]
    words = struct.unpack_from(f"<{hdr_len // 2}H", fv, 0)
    check((sum(words) & 0xFFFF) == 0,
          f"{where}: bad FV header checksum (stored {checksum:#x})")
    num_blocks, block_len = struct.unpack_from("<II", fv, 0x38)
    check(block_len == expected_block_len,
          f"{where}: block length {block_len:#x} != {expected_block_len:#x}")
    check(num_blocks * block_len == fv_len,
          f"{where}: block map {num_blocks:#x}*{block_len:#x} != {fv_len:#x}")
    check(fv[0x40:0x48] == b"\x00" * 8, f"{where}: block map terminator not zero")


def parse_ffs_files_in_fv(buf: bytes, fv_off: int, fv_len: int, hdr_len: int, where: str):
    """Parse contiguous 8-byte-aligned FFS files, allowing trailing 0xFF free space."""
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

    check(off == end or trailing_ff_start is not None,
          f"{where}: did not reach FV end")
    return files, trailing_ff_start


def parse_sections(buf: bytes, file_off: int, file_size: int, where: str):
    """Parse UEFI sections in an FFS file (4-byte aligned, zero padded)."""
    p = file_off + 24
    end = file_off + file_size
    check(p <= end, f"{where}: file smaller than 24-byte FFS header")
    sections = []
    while p < end:
        check(p + 4 <= end, f"{where}: truncated section header at {p:#x}")
        sec_size = int.from_bytes(buf[p:p + 3], "little")
        sec_type = buf[p + 3]
        check(sec_size >= 4, f"{where}: section at {p:#x} has invalid size {sec_size:#x}")
        check(p + sec_size <= end, f"{where}: section at {p:#x} extends past file end")
        sections.append({
            "off": p,
            "rel_off": p - file_off,
            "size": sec_size,
            "type": sec_type,
            "raw": buf[p:p + sec_size],
            "payload": buf[p + 4:p + sec_size],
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


def find_unique_file(files, guid: uuid.UUID, where: str):
    hits = [(i, f) for i, f in enumerate(files) if f["guid"] == guid]
    check(len(hits) == 1, f"{where}: expected exactly one FFS file with GUID {guid}, found {len(hits)}")
    return hits[0]


def parse_acpi_file1(raw: bytes, where: str):
    sections = parse_sections(raw, 0, len(raw), where)
    check(len(sections) == 11, f"{where}: expected 11 sections, got {len(sections)}")
    for i, (sec, size, sig) in enumerate(zip(sections, FILE1_SECTION_SIZES, FILE1_SECTION_SIGS)):
        check(sec["type"] == 0x19, f"{where} section {i}: not RAW type 0x19")
        check(sec["size"] == size, f"{where} section {i}: size {sec['size']:#x} != {size:#x}")
        check(sec["payload"][:4] == sig,
              f"{where} section {i}: signature {sec['payload'][:4]!r} != {sig!r}")
    facs = sections[0]["payload"]
    check(len(facs) == 0x160, f"{where}: FACS payload length {len(facs):#x} != 0x160")
    check(len(facs) >= 0x40, f"{where}: FACS payload shorter than 0x40")
    check(facs[:64].hex() == FACS_STATIC_FIRST64_HEX,
          f"{where}: static FACS first 64 bytes unexpected: {facs[:64].hex()}")
    check(int.from_bytes(facs[4:8], "little") == 0x40, f"{where}: FACS table length != 0x40")
    check(int.from_bytes(facs[8:12], "little") == 0x0000A152,
          f"{where}: FACS HardwareSignature != 0x0000a152")
    check(facs[8:12] == bytes.fromhex("52a10000"),
          f"{where}: FACS HardwareSignature bytes != 52 a1 00 00")
    return sections


def parse_pe(pe: bytes, where: str):
    check(len(pe) == ACPI_PLATFORM_PE_SIZE,
          f"{where}: PE length {len(pe):#x} != {ACPI_PLATFORM_PE_SIZE:#x}")
    check(pe[:2] == b"MZ", f"{where}: missing MZ header")
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    check(e_lfanew == 0x80, f"{where}: e_lfanew {e_lfanew:#x} != 0x80")
    check(pe[e_lfanew:e_lfanew + 4] == b"PE\x00\x00", f"{where}: missing PE signature")
    machine, nsec = struct.unpack_from("<HH", pe, e_lfanew + 4)
    optsz = struct.unpack_from("<H", pe, e_lfanew + 20)[0]
    check(machine == 0xAA64, f"{where}: machine {machine:#x} != AArch64")
    check(nsec == 3 and optsz == 0xF0, f"{where}: unexpected COFF header")
    opt = e_lfanew + 24
    check(struct.unpack_from("<H", pe, opt)[0] == 0x20B, f"{where}: not PE32+")
    entry = struct.unpack_from("<I", pe, opt + 16)[0]
    image_base = struct.unpack_from("<Q", pe, opt + 24)[0]
    size_img, size_hdr, pe_cksum = struct.unpack_from("<III", pe, opt + 56)
    check(entry == 0x288, f"{where}: entry point {entry:#x} != 0x288")
    check(image_base == 0, f"{where}: image base {image_base:#x} != 0")
    check(size_img == 0xA860, f"{where}: SizeOfImage {size_img:#x} != 0xa860")
    check(size_hdr == 0x240, f"{where}: SizeOfHeaders {size_hdr:#x} != 0x240")
    check(pe_cksum == 0, f"{where}: PE CheckSum {pe_cksum:#x} != 0")

    so = opt + optsz
    secs = []
    for i in range(nsec):
        name = pe[so:so + 8].rstrip(b"\x00")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", pe, so + 8)
        ch = struct.unpack_from("<I", pe, so + 36)[0]
        secs.append({"name": name, "vsz": vsz, "va": va, "rsz": rsz,
                     "rptr": rptr, "char": ch})
        so += 40
    check([s["name"] for s in secs] == [b".text", b".data", b".reloc"],
          f"{where}: unexpected section names {[s['name'] for s in secs]}")
    t, d, r = secs
    check((t["va"], t["vsz"], t["rptr"], t["rsz"]) == (0x240, 0xA240, 0x240, 0xA240),
          f"{where}: unexpected .text geometry")
    check((d["va"], d["vsz"], d["rptr"], d["rsz"]) == (0xA480, 0x180, 0xA480, 0x180),
          f"{where}: unexpected .data geometry")
    check((r["va"], r["vsz"], r["rptr"], r["rsz"]) == (0xA600, 0x260, 0xA600, 0x260),
          f"{where}: unexpected .reloc geometry")
    check(t["char"] == 0x60000020 and d["char"] == 0xC0000040 and r["char"] == 0x42000040,
          f"{where}: section characteristics changed")
    # Both patch sites must live inside .text and use identity VA==file offset.
    check(0x240 <= PATCH_CALL_OFF < PATCH_CALL_OFF + 4 <= 0x240 + 0xA240,
          f"{where}: call patch site outside .text")
    check(0x240 <= PATCH_STUB_OFF < PATCH_STUB_OFF + 24 <= 0x240 + 0xA240,
          f"{where}: stub patch site outside .text")
    return secs


def extract_pe_from_ffs(file_raw: bytes, where: str):
    secs = parse_sections(file_raw, 0, len(file_raw), where)
    pe_secs = [s for s in secs if s["type"] == 0x10]
    check(len(pe_secs) == 1, f"{where}: expected one PE32 section, got {len(pe_secs)}")
    pe_sec = pe_secs[0]
    pe_rel = pe_sec["off"] + 4
    pe = file_raw[pe_rel:pe_rel + len(pe_sec["payload"])]
    check(pe == pe_sec["payload"], f"{where}: PE extraction mismatch")
    return pe, pe_rel, secs


# ---------------------------------------------------------------------------
# Parse full image and validate P1 context
# ---------------------------------------------------------------------------
def parse_image(img: bytes, where: str):
    check(len(img) == IMAGE_SIZE, f"{where}: image size {len(img):#x} != {IMAGE_SIZE:#x}")
    validate_fv_header(img, OUTER_FV_OFF, OUTER_FV_LEN, f"{where} outer FV", OUTER_FV_BLOCK_LEN)
    outer_files, outer_trailing = parse_ffs_files_in_fv(
        img, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, f"{where} outer FV")

    hits = [(i, f) for i, f in enumerate(outer_files)
            if f["guid"] == TARGET_OUTER_FILE_GUID]
    check(len(hits) == 1, f"{where}: outer target FFS GUID occurrence count {len(hits)} != 1")
    target_idx, target = hits[0]
    check(target_idx == len(outer_files) - 1, f"{where}: target outer FFS is not last")
    check(target["off"] == TARGET_OUTER_FILE_OFF,
          f"{where}: target outer FFS offset {target['off']:#x} != {TARGET_OUTER_FILE_OFF:#x}")
    check(target["type"] == TARGET_OUTER_FILE_TYPE, f"{where}: target outer FFS type mismatch")
    check(target["attr"] == 0, f"{where}: target outer FFS attr != 0")
    check(outer_trailing is not None and outer_trailing >= target["off"] + target["size"],
          f"{where}: outer trailing free space not after target FFS")

    # Single GUIDed LZMA section inside target outer FFS.
    sec_off = target["off"] + 24
    sec_size = int.from_bytes(img[sec_off:sec_off + 3], "little")
    sec_type = img[sec_off + 3]
    check(sec_size == target["size"] - 24,
          f"{where}: outer section size {sec_size:#x} != FFS payload {target['size'] - 24:#x}")
    check(sec_type == TARGET_SECTION_TYPE, f"{where}: outer section not GUIDed (type 0x02)")
    check(img[sec_off + 4:sec_off + 20] == TARGET_LZMA_GUID_RAW,
          f"{where}: outer section LZMA GUID mismatch")
    data_off = struct.unpack_from("<H", img, sec_off + 20)[0]
    attrs = struct.unpack_from("<H", img, sec_off + 22)[0]
    check(data_off == TARGET_SECTION_DATA_OFFSET,
          f"{where}: outer section data offset {data_off:#x} != 0x18")
    check(attrs == TARGET_SECTION_ATTRS,
          f"{where}: outer section attrs {attrs:#x} != 0x1")
    payload_off = sec_off + data_off
    payload = img[payload_off:sec_off + sec_size]
    check(len(payload) == sec_size - data_off, f"{where}: LZMA payload length mismatch")
    check(payload[:LZMA_HDR_LEN] == LZMA_HDR_13,
          f"{where}: LZMA 13-byte header unexpected: {payload[:LZMA_HDR_LEN].hex()}")
    check(int.from_bytes(payload[5:13], "little") == REDEC_SIZE,
          f"{where}: LZMA declared uncompressed size != {REDEC_SIZE:#x}")
    check(len(payload) > LZMA_HDR_LEN, f"{where}: LZMA payload too short")

    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    redec = dec.decompress(payload)
    check(dec.eof, f"{where}: FORMAT_ALONE LZMA stream missing EOS")
    check(dec.unused_data == b"", f"{where}: FORMAT_ALONE LZMA unused data {len(dec.unused_data)} bytes")
    check(len(redec) == REDEC_SIZE, f"{where}: decompressed length {len(redec):#x} != {REDEC_SIZE:#x}")

    # Independent raw LZMA1 decode of payload[13:].
    rd = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    raw_out = rd.decompress(payload[LZMA_HDR_LEN:])
    check(raw_out == redec and rd.eof and rd.unused_data == b"",
          f"{where}: raw LZMA1 stream round-trip failure")

    # Decompressed stream = 0x7c RAW prefix + FV_IMAGE section + nested FV.
    check(redec[0:3] == bytes.fromhex("7c0000") and redec[3] == 0x19,
          f"{where}: decompressed prefix is not RAW section 0x7c/type 0x19")
    check(redec[4:RAW_PREFIX_LEN] == b"\x00" * (RAW_PREFIX_LEN - 4),
          f"{where}: RAW prefix payload is not zero")
    fvimg_size = int.from_bytes(redec[0x7C:0x7F], "little")
    check(redec[0x7F] == FV_IMAGE_SECTION_TYPE,
          f"{where}: prefix at 0x7c is not FV_IMAGE type 0x17")
    check(fvimg_size == 4 + NESTED_FV_LEN,
          f"{where}: FV_IMAGE section size {fvimg_size:#x} != {4 + NESTED_FV_LEN:#x}")
    check(RAW_PREFIX_LEN + fvimg_size == len(redec),
          f"{where}: decompressed section stream length mismatch")
    nfv = redec[NESTED_FV_OFF:]
    check(len(nfv) == NESTED_FV_LEN, f"{where}: nested FV length mismatch")
    validate_fv_header(nfv, 0, NESTED_FV_LEN, f"{where} nested FV", NESTED_FV_BLOCK_LEN)
    files, trailing = parse_ffs_files_in_fv(nfv, 0, NESTED_FV_LEN, NESTED_FV_HDR_LEN,
                                            f"{where} nested FV")
    check(len(files) == NESTED_FV_FILE_COUNT,
          f"{where}: nested FV has {len(files)} FFS files != {NESTED_FV_FILE_COUNT}")
    check(trailing is not None, f"{where}: nested FV has no trailing free space")
    check(trailing == NESTED_TRAILING_FF,
          f"{where}: nested trailing FF starts at {trailing:#x} != {NESTED_TRAILING_FF:#x}")
    check(nfv[trailing:] == b"\xff" * (NESTED_FV_LEN - trailing),
          f"{where}: nested trailing free space not all 0xFF")

    return {
        "img": img,
        "outer_files": outer_files,
        "target": target,
        "sec_hdr": img[sec_off:sec_off + 24],
        "payload_off": payload_off,
        "payload": payload,
        "redec": redec,
        "nfv": nfv,
        "files": files,
        "trailing": trailing,
        "pe_rel": ACPI_PLATFORM_PE_REL,
        "pe": nfv[ACPI_PLATFORM_FILE_OFF + ACPI_PLATFORM_PE_REL:
                  ACPI_PLATFORM_FILE_OFF + ACPI_PLATFORM_PE_REL + ACPI_PLATFORM_PE_SIZE],
        "pe_sha256": sha256(nfv[ACPI_PLATFORM_FILE_OFF + ACPI_PLATFORM_PE_REL:
                                ACPI_PLATFORM_FILE_OFF + ACPI_PLATFORM_PE_REL + ACPI_PLATFORM_PE_SIZE]),
        "payload_sha256": sha256(payload),
        "redec_sha256": sha256(redec),
    }


def validate_p1_context(p: dict) -> dict:
    check(sha256(p["redec"]) == EXPECTED_REDEC_SHA256,
          "input: decompressed buffer SHA-256 != pinned P1 value")

    # Outer FFS sizes (P1 known).
    target = p["target"]
    check(target["size"] == 0x18D3D2,
          f"input: target outer FFS size {target['size']:#x} != 0x18d3d2")
    check(len(p["payload"]) == 0x18D3A2,
          f"input: LZMA payload length {len(p['payload']):#x} != 0x18d3a2")
    check(p["target"]["raw"][48:] == p["payload"],
          "input: outer FFS payload != LZMA payload region")

    files = p["files"]
    # ---- AcpiPlatform (locate by GUID; validate known P1 location) ----
    ap_idx, ap_file = find_unique_file(files, ACPI_PLATFORM_GUID, "input")
    check(ap_idx == ACPI_PLATFORM_FILE_INDEX,
          f"input: AcpiPlatform index {ap_idx} != {ACPI_PLATFORM_FILE_INDEX}")
    check(ap_file["off"] == ACPI_PLATFORM_FILE_OFF,
          f"input: AcpiPlatform offset {ap_file['off']:#x} != {ACPI_PLATFORM_FILE_OFF:#x}")
    check(ap_file["size"] == ACPI_PLATFORM_FILE_SIZE,
          f"input: AcpiPlatform size {ap_file['size']:#x} != {ACPI_PLATFORM_FILE_SIZE:#x}")
    check(ap_file["type"] == 0x07, f"input: AcpiPlatform FFS type {ap_file['type']:#x} != 0x07")
    check(ap_file["attr"] == 0, "input: AcpiPlatform FFS attr != 0")
    check(sha256(ap_file["raw"]) == SHA_P1_ACPI_PLATFORM_FILE,
          "input: AcpiPlatform FFS raw SHA-256 != pinned P1 value")
    ap_pe, pe_rel, ap_secs = extract_pe_from_ffs(ap_file["raw"], "input AcpiPlatform")
    check(pe_rel == ACPI_PLATFORM_PE_REL,
          f"input: AcpiPlatform PE FFS-relative offset {pe_rel:#x} != 0x58")
    check(len(ap_pe) == ACPI_PLATFORM_PE_SIZE,
          f"input: AcpiPlatform PE length {len(ap_pe):#x} != 0xa860")
    check([s["type"] for s in ap_secs] == [0x13, 0x10, 0x15],
          "input: AcpiPlatform section types unexpected")
    check([s["rel_off"] for s in ap_secs] == [0x18, 0x54, 0xA8B8],
          "input: AcpiPlatform section offsets unexpected")
    check([s["size"] for s in ap_secs] == [0x3A, 0xA864, 0x1E],
          "input: AcpiPlatform section sizes unexpected")
    check(sha256(ap_pe) == EXPECTED_P1_PE_SHA256,
          "input: AcpiPlatform PE SHA-256 != pinned P1 value")
    parse_pe(ap_pe, "input AcpiPlatform PE")
    check(ap_pe[0x7C8:0x7F0] == EXPECTED_CHECKSUM_FN_BYTES,
          "input: checksum helper 0x7c8 bytes unexpected")
    check(ap_pe[PATCH_CALL_OFF:PATCH_CALL_OFF + 4] == OLD_CALL_BYTES,
          "input: checksum call-site bytes unexpected")
    check(decode_bl_target(PATCH_CALL_OFF, OLD_CALL_BYTES) == 0x7C8,
          "input: call site does not target 0x7c8")
    check(ap_pe[0x7DC:0x7E0] == bytes.fromhex("cb090094"),
          "input: checksum helper does not call 0x2f08")
    check(ap_pe[0x2A34:0x2A38] == PRE_CAVE_RET_BYTES,
          "input: instruction before cave is not ret")
    check(ap_pe[PATCH_STUB_OFF:PATCH_STUB_OFF + len(OLD_STUB_BYTES)] == OLD_STUB_BYTES,
          "input: cave pre-patch bytes unexpected")

    # ---- ACPI storage file 1 (FACS + 10 other RAW tables) ----
    f1_idx, f1 = find_unique_file(files, ACPI_FILE1_GUID, "input file1")
    check(f1_idx == 55, f"input: file1 index {f1_idx} != 55")
    check(f1["off"] == 0x4B6978 and f1["size"] == 0xAF0E,
          f"input: file1 offset/size {f1['off']:#x}/{f1['size']:#x} unexpected")
    check(sha256(f1["raw"]) == SHA_P1_FILE1,
          "input: file1 raw SHA-256 != pinned P1 value")
    f1_sections = parse_acpi_file1(f1["raw"], "input file1")
    check(len(f1["raw"]) == 0xAF0E, "input: file1 raw length mismatch")
    # FACS no-checksum table length & final static sum.
    check((sum(f1_sections[0]["payload"][:0x40]) & 0xFF) == 0x52,
          "input: static FACS sum8 over 0x40 != 0x52")
    # IORT2 P1 fix: six id_count fields.
    iort2 = f1_sections[8]["payload"]
    for off, expected in [(0x74, 0x3FFF), (0x88, 0xFF), (0x9C, 0xFF),
                          (0xB0, 0x1FF), (0xC4, 0x1FF), (0xD8, 0x2FF)]:
        val = int.from_bytes(iort2[off:off + 4], "little")
        check(val == expected,
              f"input: IORT2 id_count@0x{off:x} = {val:#x} != {expected:#x}")
    for idx in (6, 7, 8, 9, 10):
        sec = f1_sections[idx]
        tl = int.from_bytes(sec["payload"][4:8], "little")
        check(0x24 <= tl <= len(sec["payload"]),
              f"input: file1 section {idx} bad table length {tl:#x}")
        check((sum(sec["payload"][:tl]) & 0xFF) == 0,
              f"input: file1 section {idx} checksum not valid")

    # ---- ACPI storage file 2 (SSDT1/SSDT2 only; PCCT removed by P0) ----
    f2_idx, f2 = find_unique_file(files, ACPI_FILE2_GUID, "input file2")
    check(f2_idx == 59, f"input: file2 index {f2_idx} != 59")
    check(f2["off"] == 0x4D73D0 and f2["size"] == 0x1CBD6,
          f"input: file2 offset/size {f2['off']:#x}/{f2['size']:#x} unexpected")
    check(sha256(f2["raw"]) == SHA_P1_FILE2,
          "input: file2 raw SHA-256 != pinned P1 value")
    f2_secs = parse_sections(f2["raw"], 0, len(f2["raw"]), "input file2")
    check(len(f2_secs) == 2, f"input: file2 has {len(f2_secs)} sections != 2")
    check([s["type"] for s in f2_secs] == [0x19, 0x19],
          "input: file2 sections not both RAW")
    check([s["size"] for s in f2_secs] == [0xE64E, 0xE56E],
          "input: file2 section sizes unexpected")
    check([s["payload"][:4] for s in f2_secs] == [b"SSDT", b"SSDT"],
          "input: file2 sections not SSDT/SSDT")
    check(b"PCCT" not in p["redec"],
          "input: PCCT unexpectedly present in decompressed buffer")
    check(b"PCCT" not in p["nfv"], "input: PCCT unexpectedly present in nested FV")

    # ---- P1 PPTT / CPPC / decoy files ----
    pptt_idx, pptt = find_unique_file(files, ACPI_PPTT_GUID, "input AcpiPptt")
    check(pptt_idx == 57 and pptt["off"] == 0x4C8090 and pptt["size"] == 0x706E,
          "input: AcpiPptt location/size unexpected")
    check(sha256(pptt["raw"]) == SHA_P1_PPTT,
          "input: AcpiPptt raw SHA-256 != pinned P1 value")
    pptt_pe, _, _ = extract_pe_from_ffs(pptt["raw"], "input AcpiPptt")
    for off, exp in PPTT_EXPECTED_PE_BYTES:
        check(pptt_pe[off:off + len(exp)] == exp,
              f"input: AcpiPptt P1 patch bytes mismatch at PE+{off:#x}")

    cppc_idx, cppc = find_unique_file(files, CPPC_INIT_GUID, "input CppcInitDxe")
    check(cppc_idx == 58 and cppc["off"] == 0x4CF100 and cppc["size"] == 0x82D0,
          "input: CppcInitDxe location/size unexpected")
    check(sha256(cppc["raw"]) == SHA_P1_CPPC,
          "input: CppcInitDxe raw SHA-256 != pinned P1 value")
    cppc_pe, _, _ = extract_pe_from_ffs(cppc["raw"], "input CppcInitDxe")
    for off, exp in CPPC_EXPECTED_PE_BYTES:
        check(cppc_pe[off:off + len(exp)] == exp,
              f"input: CppcInitDxe P1 patch bytes mismatch at PE+{off:#x}")

    decoy_idx, decoy = find_unique_file(files, CPPC_DECOY_GUID, "input Cppc decoy")
    check(decoy["off"] == 0x4F3FA8 and decoy["size"] == 0x57E0,
          "input: Cppc decoy location/size unexpected")
    check(sha256(decoy["raw"]) == SHA_P1_DECOY,
          "input: Cppc decoy raw SHA-256 != pinned P1 value")

    # ---- BL31 MPAM patch words (outside outer FV, must survive) ----
    for off, exp in MPAM_SITES:
        check(p["img"][off:off + len(exp)] == exp,
              f"input: BL31 MPAM patch bytes missing at {off:#x}")

    return {
        "ap_idx": ap_idx,
        "ap_file": ap_file,
        "ap_pe": ap_pe,
        "ap_secs": ap_secs,
        "f1_idx": f1_idx,
        "f1": f1,
        "f1_sections": f1_sections,
        "f2_idx": f2_idx,
        "f2": f2,
        "pptt_idx": pptt_idx,
        "pptt": pptt,
        "cppc_idx": cppc_idx,
        "cppc": cppc,
        "decoy_idx": decoy_idx,
        "decoy": decoy,
    }


# ---------------------------------------------------------------------------
# PE patch
# ---------------------------------------------------------------------------
def build_patched_pe(old_pe: bytes) -> bytes:
    check(sha256(old_pe) == EXPECTED_P1_PE_SHA256, "patch: input PE SHA-256 mismatch")
    pe = bytearray(old_pe)
    check(bytes(pe[PATCH_CALL_OFF:PATCH_CALL_OFF + 4]) == OLD_CALL_BYTES,
          "patch: pre-patch call bytes mismatch")
    check(bytes(pe[PATCH_STUB_OFF:PATCH_STUB_OFF + len(OLD_STUB_BYTES)]) == OLD_STUB_BYTES,
          "patch: pre-patch cave bytes mismatch")
    pe[PATCH_CALL_OFF:PATCH_CALL_OFF + 4] = NEW_CALL_BYTES
    pe[PATCH_STUB_OFF:PATCH_STUB_OFF + len(NEW_STUB_BYTES)] = NEW_STUB_BYTES
    new_pe = bytes(pe)

    check(decode_bl_target(PATCH_CALL_OFF, NEW_CALL_BYTES) == PATCH_STUB_OFF,
          "patch: new call does not target stub")
    check(decode_bcond_target(PATCH_STUB_OFF + 0x10, NEW_STUB_BYTES[0x10:0x14]) == 0x7C8,
          "patch: stub b.ne does not target checksum function")
    diff = [i for i in range(len(old_pe)) if old_pe[i] != new_pe[i]]
    expected = sorted(set(range(PATCH_CALL_OFF, PATCH_CALL_OFF + 4)) |
                      set(range(PATCH_STUB_OFF, PATCH_STUB_OFF + len(NEW_STUB_BYTES))))
    check(diff == expected,
          f"patch: PE diff ranges unexpected ({len(diff)} bytes, expected {len(expected)})")
    check(sha256(new_pe) == EXPECTED_P2_PE_SHA256,
          "patch: patched PE SHA-256 != pinned expected value")
    check(new_pe[0x7C8:0x7F0] == EXPECTED_CHECKSUM_FN_BYTES,
          "patch: checksum helper 0x7c8 changed")
    return new_pe


# ---------------------------------------------------------------------------
# Patched runtime-path simulation (pure Python model of the exact instructions)
# ---------------------------------------------------------------------------
def checksum_function_model(payload: bytes) -> bytes:
    """Model of PE 0x7c8: zero byte 9, sum8 over header length, store -sum."""
    length = int.from_bytes(payload[4:8], "little")
    check(0x24 <= length <= len(payload),
          f"simulation: table length {length:#x} out of payload range {len(payload):#x}")
    b = bytearray(payload)
    b[9] = 0
    total = sum(b[:length]) & 0xFF
    b[9] = (-total) & 0xFF
    return bytes(b)


def patched_path_model(payload: bytes) -> bytes:
    """Model of patched loop: stub skips 0x7c8 iff signature word == FACS."""
    sig_word = int.from_bytes(payload[:4], "little")
    if sig_word == FACS_SIGNATURE_WORD:
        return bytes(payload)
    return checksum_function_model(payload)


def simulate_runtime(p1: dict, ctx: dict):
    f1_sections = ctx["f1_sections"]
    results = []
    facs_old = checksum_function_model(f1_sections[0]["payload"])
    check(facs_old[:4] == b"FACS", "simulation: FACS signature drift")
    check(facs_old[8:12] == bytes.fromhex("524f0000"),
          f"simulation: unpatched FACS HardwareSignature {facs_old[8:12].hex()} != 524f0000")
    check(int.from_bytes(facs_old[8:12], "little") == 0x00004F52,
          "simulation: unpatched HardwareSignature != 0x00004f52")

    for i, sec in enumerate(f1_sections):
        payload = sec["payload"]
        new_payload = patched_path_model(payload)
        tl = int.from_bytes(payload[4:8], "little")
        sig = payload[:4]
        if i == 0:
            check(new_payload == payload,
                  "simulation: patched FACS payload changed")
        else:
            old_model = checksum_function_model(payload)
            check(new_payload == old_model,
                  f"simulation: non-FACS table {i} did not follow normal checksum")
            check((sum(new_payload[:tl]) & 0xFF) == 0,
                  f"simulation: non-FACS table {i} final checksum not zero")
        diff_bytes = [j for j in range(len(payload)) if payload[j] != new_payload[j]]
        check(all(j == 9 for j in diff_bytes),
              f"simulation: table {i} changed bytes other than 9: {diff_bytes[:8]}")
        check(new_payload[9] == EXPECTED_BYTE9[i],
              f"simulation: table {i} final byte9 {new_payload[9]:#x} != {EXPECTED_BYTE9[i]:#x}")
        results.append({
            "index": i,
            "sig": sig.decode("ascii"),
            "length": tl,
            "pre_byte9": payload[9],
            "post_byte9": new_payload[9],
            "pre_hw_sig": int.from_bytes(payload[8:12], "little"),
            "post_hw_sig": int.from_bytes(new_payload[8:12], "little"),
            "bytes_changed": len(diff_bytes),
            "sum8": sum(new_payload[:tl]) & 0xFF,
            "runtime_reaches_checksum": i in RUNTIME_CHECKSUM_TABLES,
        })
        if i == 0:
            check(new_payload[8:12] == bytes.fromhex("52a10000"),
                  "simulation: patched FACS HardwareSignature bytes != 52 a1 00 00")
            check(int.from_bytes(new_payload[8:12], "little") == 0x0000A152,
                  "simulation: patched FACS HardwareSignature != 0x0000a152")
            check(new_payload == payload, "simulation: patched FACS not byte-identical")

    return results


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
def build(input_path: Path, output_path: Path) -> None:
    # Path safety: refuse in-place and existing output.
    in_resolved = input_path.resolve()
    out_resolved = output_path.resolve()
    if in_resolved == out_resolved:
        raise BuildError(f"refusing to modify input in place: {input_path}")
    if output_path.exists() or output_path.is_symlink():
        try:
            same = input_path.exists() and os.path.samefile(input_path, output_path)
        except OSError:
            same = False
        if same:
            raise BuildError(f"refusing to modify input in place (same file): {input_path}")
        raise BuildError(f"refusing to overwrite existing output: {output_path}")
    if not input_path.exists() or not input_path.is_file():
        raise BuildError(f"input image does not exist or is not a file: {input_path}")

    # ------------------------------------------------------------------
    # 1. Load and validate input (read-only)
    # ------------------------------------------------------------------
    img = input_path.read_bytes()
    check(len(img) == IMAGE_SIZE,
          f"input: size {len(img):#x} != {IMAGE_SIZE:#x}")
    in_sha = sha256(img)
    check(in_sha == EXPECTED_INPUT_SHA256,
          f"input: SHA-256 {in_sha} != pinned P1 SHA-256 {EXPECTED_INPUT_SHA256}")

    p1 = parse_image(img, "input")
    ctx = validate_p1_context(p1)

    # ------------------------------------------------------------------
    # 2. Patch AcpiPlatform PE in place (28 bytes)
    # ------------------------------------------------------------------
    old_pe = ctx["ap_pe"]
    new_pe = build_patched_pe(old_pe)
    ap_file = ctx["ap_file"]
    pe_rel = ACPI_PLATFORM_PE_REL
    check(ap_file["raw"][pe_rel:pe_rel + len(old_pe)] == old_pe,
          "patch: AcpiPlatform FFS PE slice mismatch")
    new_ap_raw = (ap_file["raw"][:pe_rel] + new_pe +
                  ap_file["raw"][pe_rel + len(old_pe):])
    check(len(new_ap_raw) == len(ap_file["raw"]) == ACPI_PLATFORM_FILE_SIZE,
          "patch: AcpiPlatform FFS size changed")
    new_ap_secs = parse_sections(new_ap_raw, 0, len(new_ap_raw), "patched AcpiPlatform")
    check([(s["rel_off"], s["size"], s["type"]) for s in new_ap_secs] ==
          [(s["rel_off"], s["size"], s["type"]) for s in ctx["ap_secs"]],
          "patch: AcpiPlatform section layout changed")
    check(new_ap_secs[1]["payload"] == new_pe,
          "patch: patched AcpiPlatform PE section payload mismatch")
    check(new_ap_raw[:pe_rel] == ap_file["raw"][:pe_rel] and
          new_ap_raw[pe_rel + len(old_pe):] == ap_file["raw"][pe_rel + len(old_pe):],
          "patch: changes outside PE payload in AcpiPlatform FFS")

    # ------------------------------------------------------------------
    # 3. Rebuild nested FV (same length), verify only AcpiPlatform changed
    # ------------------------------------------------------------------
    nfv = bytearray(p1["nfv"])
    ap_off = ap_file["off"]
    nfv[ap_off:ap_off + ap_file["size"]] = new_ap_raw
    new_nfv = bytes(nfv)
    check(len(new_nfv) == NESTED_FV_LEN, "nested FV length changed")
    check(new_nfv[:NESTED_FV_HDR_LEN] == p1["nfv"][:NESTED_FV_HDR_LEN],
          "nested FV header changed")
    validate_fv_header(new_nfv, 0, NESTED_FV_LEN, "output nested FV", NESTED_FV_BLOCK_LEN)
    new_files, new_trailing = parse_ffs_files_in_fv(
        new_nfv, 0, NESTED_FV_LEN, NESTED_FV_HDR_LEN, "output nested FV")
    check(len(new_files) == NESTED_FV_FILE_COUNT, "nested FFS count changed")
    check(new_trailing == p1["trailing"] == NESTED_TRAILING_FF,
          "nested trailing free space mismatch")
    changed = []
    for i, (a, b) in enumerate(zip(p1["files"], new_files)):
        check(a["guid"] == b["guid"] and a["off"] == b["off"] and a["size"] == b["size"],
              f"nested file {i} layout changed")
        if a["raw"] != b["raw"]:
            changed.append(i)
    check(changed == [ctx["ap_idx"]],
          f"nested files changed = {changed}, expected only [{ctx['ap_idx']}]")
    check(new_files[ctx["ap_idx"]]["raw"] == new_ap_raw,
          "nested patched AcpiPlatform raw mismatch")
    # Explicit P1 invariant checks after rebuild.
    check(new_files[ctx["f1_idx"]]["raw"] == p1["files"][ctx["f1_idx"]]["raw"] == ctx["f1"]["raw"],
          "file1 changed")
    check(new_files[ctx["f2_idx"]]["raw"] == p1["files"][ctx["f2_idx"]]["raw"] == ctx["f2"]["raw"],
          "file2 changed")
    check(new_files[ctx["pptt_idx"]]["raw"] == ctx["pptt"]["raw"], "AcpiPptt changed")
    check(new_files[ctx["cppc_idx"]]["raw"] == ctx["cppc"]["raw"], "CppcInitDxe changed")
    check(new_files[ctx["decoy_idx"]]["raw"] == ctx["decoy"]["raw"],
          "Cppc decoy changed")
    check(b"PCCT" not in new_nfv, "PCCT present in output nested FV")

    # ------------------------------------------------------------------
    # 4. Rebuild decompressed buffer; verify exact 28-byte semantic diff
    # ------------------------------------------------------------------
    new_redec = p1["redec"][:NESTED_FV_OFF] + new_nfv
    check(len(new_redec) == REDEC_SIZE, "new decompressed length mismatch")
    check(new_redec[:NESTED_FV_OFF] == p1["redec"][:NESTED_FV_OFF],
          "decompressed prefix changed")
    check(b"PCCT" not in new_redec, "PCCT present in output decompressed buffer")
    diff_pos = [i for i in range(REDEC_SIZE) if new_redec[i] != p1["redec"][i]]
    expected_pe_offsets = sorted(set(range(PATCH_CALL_OFF, PATCH_CALL_OFF + 4)) |
                                 set(range(PATCH_STUB_OFF, PATCH_STUB_OFF + len(NEW_STUB_BYTES))))
    expected_redec_offsets = sorted(NESTED_FV_OFF + ap_off + pe_rel + o
                                    for o in expected_pe_offsets)
    check(diff_pos == expected_redec_offsets,
          f"decompressed diff unexpected: {len(diff_pos)} bytes")
    check(new_redec[NESTED_FV_OFF + ap_off + pe_rel:
                    NESTED_FV_OFF + ap_off + pe_rel + len(new_pe)] == new_pe,
          "new decompressed AcpiPlatform PE mismatch")

    # ------------------------------------------------------------------
    # 5. Runtime path simulation for all file-1 tables
    # ------------------------------------------------------------------
    sim = simulate_runtime(p1, ctx)
    check(sim[0]["post_hw_sig"] == 0x0000A152 and sim[0]["post_byte9"] == 0xA1,
          "simulation: FACS HardwareSignature not preserved")
    check(b"FACS" == new_files[ctx["f1_idx"]]["raw"][0x1C:0x20],
          "simulation: FACS section signature moved")

    # ------------------------------------------------------------------
    # 6. Compress with raw LZMA1 + original 13-byte header
    # ------------------------------------------------------------------
    raw_stream = lzma.compress(new_redec, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    new_payload = LZMA_HDR_13 + raw_stream
    check(new_payload[LZMA_HDR_LEN - 8:LZMA_HDR_LEN] == REDEC_SIZE.to_bytes(8, "little"),
          "new LZMA header lacks expected uncompressed size")
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    check(dec.decompress(new_payload) == new_redec and dec.eof and dec.unused_data == b"",
          "new LZMA payload failed FORMAT_ALONE round-trip")
    rd = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    check(rd.decompress(raw_stream) == new_redec and rd.eof and rd.unused_data == b"",
          "new raw LZMA1 stream round-trip failure")
    check(len(new_payload) <= 0xFFFFFF - TARGET_SECTION_DATA_OFFSET - 24,
          "new LZMA payload exceeds 24-bit FFS/section size fields")

    # ------------------------------------------------------------------
    # 7. Rebuild outer GUIDed section, outer FFS and outer FV tail
    # ------------------------------------------------------------------
    new_sec_size = TARGET_SECTION_DATA_OFFSET + len(new_payload)
    new_ffs_size = 24 + new_sec_size
    new_ffs_end = TARGET_OUTER_FILE_OFF + new_ffs_size
    check(new_sec_size <= 0xFFFFFF and new_ffs_size <= 0xFFFFFF,
          "new outer sizes exceed 24-bit fields")
    check(new_ffs_end <= OUTER_FV_END, "new outer FFS extends past outer FV end")

    new_sec_hdr = bytearray(p1["sec_hdr"])
    new_sec_hdr[0:3] = new_sec_size.to_bytes(3, "little")
    check(bytes(new_sec_hdr[3:]) == p1["sec_hdr"][3:],
          "outer section header fields other than size changed")

    new_ffs_hdr = bytearray(p1["target"]["hdr"])
    new_ffs_hdr[20:23] = new_ffs_size.to_bytes(3, "little")
    new_ffs_hdr[16] = ffs_header_checksum(bytes(new_ffs_hdr))
    validate_ffs_header(bytes(new_ffs_hdr), "new outer FFS header")
    check(new_ffs_hdr[17] == FFS_FIXED_FILE_CHECKSUM and
          new_ffs_hdr[23] == FFS_STATE_VALID,
          "new outer FFS fixed checksum/state changed")
    new_ffs = bytes(new_ffs_hdr) + bytes(new_sec_hdr) + new_payload
    check(len(new_ffs) == new_ffs_size, "new outer FFS length mismatch")

    out = bytearray()
    out += img[:TARGET_OUTER_FILE_OFF]
    out += new_ffs
    out += b"\xff" * (OUTER_FV_END - new_ffs_end)
    out += img[OUTER_FV_END:]
    check(len(out) == IMAGE_SIZE, "output image size mismatch")
    out_bytes = bytes(out)

    # Final structural checks on the constructed image.
    check(out_bytes[:TARGET_OUTER_FILE_OFF] == img[:TARGET_OUTER_FILE_OFF],
          "output bytes before target outer FFS changed")
    check(out_bytes[OUTER_FV_END:] == img[OUTER_FV_END:],
          "output bytes after outer FV changed (BL31/MPAM/FIP must be intact)")
    check(out_bytes[new_ffs_end:OUTER_FV_END] == b"\xff" * (OUTER_FV_END - new_ffs_end),
          "output outer FV tail not all 0xFF")
    validate_fv_header(out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, "output outer FV",
                       OUTER_FV_BLOCK_LEN)
    out_outer_files, _ = parse_ffs_files_in_fv(
        out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, OUTER_FV_HDR_LEN, "output outer FV")
    out_target = [f for f in out_outer_files if f["guid"] == TARGET_OUTER_FILE_GUID]
    check(len(out_target) == 1 and out_target[0]["off"] == TARGET_OUTER_FILE_OFF,
          "output outer target FFS lookup failed")
    check(out_target[0]["size"] == new_ffs_size, "output outer FFS size mismatch")
    check(out_target[0]["type"] == TARGET_OUTER_FILE_TYPE,
          "output outer FFS type mismatch")
    out_payload = out_bytes[p1["payload_off"]:p1["payload_off"] + len(new_payload)]
    check(out_payload == new_payload, "output LZMA payload mismatch")
    for off, exp in MPAM_SITES:
        check(out_bytes[off:off + len(exp)] == exp,
              f"output: BL31 MPAM patch bytes missing at {off:#x}")

    # Re-parse output through the full parser to prove layer consistency.
    p2 = parse_image(out_bytes, "output")
    check(p2["redec"] == new_redec, "output decompressed buffer mismatch")
    check(p2["files"][ctx["ap_idx"]]["raw"] == new_ap_raw,
          "output parsed AcpiPlatform raw mismatch")
    check(p2["files"][ctx["f1_idx"]]["raw"] == ctx["f1"]["raw"],
          "output parsed file1 changed")
    check(p2["files"][ctx["f2_idx"]]["raw"] == ctx["f2"]["raw"],
          "output parsed file2 changed")
    check(p2["files"][ctx["pptt_idx"]]["raw"] == ctx["pptt"]["raw"],
          "output parsed AcpiPptt changed")
    check(p2["files"][ctx["cppc_idx"]]["raw"] == ctx["cppc"]["raw"],
          "output parsed CppcInitDxe changed")
    p2_pe, _, _ = extract_pe_from_ffs(p2["files"][ctx["ap_idx"]]["raw"], "output AcpiPlatform")
    check(p2_pe == new_pe and sha256(p2_pe) == EXPECTED_P2_PE_SHA256,
          "output parsed AcpiPlatform PE mismatch")
    for off, exp in PPTT_EXPECTED_PE_BYTES:
        p2_pptt_pe, _, _ = extract_pe_from_ffs(p2["files"][ctx["pptt_idx"]]["raw"], "output AcpiPptt")
        check(p2_pptt_pe[off:off + len(exp)] == exp,
              f"output: AcpiPptt patch bytes missing at PE+{off:#x}")
    p2_cppc_pe, _, _ = extract_pe_from_ffs(p2["files"][ctx["cppc_idx"]]["raw"], "output CppcInitDxe")
    for off, exp in CPPC_EXPECTED_PE_BYTES:
        check(p2_cppc_pe[off:off + len(exp)] == exp,
              f"output: CppcInitDxe patch bytes missing at PE+{off:#x}")

    # ------------------------------------------------------------------
    # 8. Atomic write, then verify output file and unchanged input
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
        if output_path.exists() or output_path.is_symlink():
            raise BuildError(f"refusing to overwrite existing output: {output_path}")
        check(not os.path.samefile(tmp_name, input_path),
              "refusing to modify input in place (temp file same as input)")
        os.replace(tmp_name, output_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    check(output_path.read_bytes() == out_bytes, "written output read-back mismatch")
    check(sha256(input_path.read_bytes()) == EXPECTED_INPUT_SHA256,
          "input image changed during build")

    # ------------------------------------------------------------------
    # 9. Summary
    # ------------------------------------------------------------------
    print(f"input:  {input_path} ({len(img)} bytes, sha256 {in_sha})")
    print(f"output: {output_path} ({len(out_bytes)} bytes, sha256 {sha256(out_bytes)})")
    print(f"AcpiPlatform: nested idx {ctx['ap_idx']} off {ap_off:#x} size {ap_file['size']:#x} "
          f"PE+{pe_rel:#x} len {len(old_pe):#x}")
    print(f"  PE SHA-256: P1 {sha256(old_pe)} -> P2 {sha256(new_pe)}")
    print(f"  call  PE+{PATCH_CALL_OFF:#x}: {OLD_CALL_BYTES.hex()} -> {NEW_CALL_BYTES.hex()} "
          f"(bl 0x7c8 -> bl {PATCH_STUB_OFF:#x})")
    print(f"  stub  PE+{PATCH_STUB_OFF:#x}: {OLD_STUB_BYTES.hex()} -> {NEW_STUB_BYTES.hex()}")
    print(f"  PE bytes changed: 28 (0xae0..0xae3, 0x2a38..0x2a4f); PE size unchanged 0xa860")
    print(f"nested FV: len {len(new_nfv):#x}, files {len(new_files)}, "
          f"changed indices [{ctx['ap_idx']}], trailing 0xFF @ {new_trailing:#x} "
          f"({NESTED_FV_LEN - new_trailing:#x} bytes)")
    print(f"decompressed: len {len(new_redec):#x}, sha256 {sha256(new_redec)}, "
          f"changed bytes {len(diff_pos)}")
    print(f"LZMA: raw stream {len(raw_stream):#x} bytes sha256 {sha256(raw_stream)}, "
          f"payload {len(new_payload):#x} bytes sha256 {sha256(new_payload)}")
    print(f"outer FFS: size 0x18d3d2 -> {new_ffs_size:#x} (delta +{new_ffs_size - 0x18d3d2:#x}), "
          f"hc 0x05 -> {new_ffs_hdr[16]:#04x}, section size {new_sec_size:#x}, "
          f"end {new_ffs_end:#x}")
    print(f"outer FV tail: {new_ffs_end:#x}..{OUTER_FV_END:#x} all 0xFF "
          f"({OUTER_FV_END - new_ffs_end:#x} bytes)")
    print("runtime checksum simulation (patched path; original helper 0x7c8 untouched):")
    print("  idx sig   len    byte9 pre->post  bytes8..11 pre->post  sum8  reaches 0xad8")
    for r in sim:
        print(f"  {r['index']:2d}  {r['sig']}  0x{r['length']:04x}  "
              f"0x{r['pre_byte9']:02x} -> 0x{r['post_byte9']:02x}    "
              f"0x{r['pre_hw_sig']:08x} -> 0x{r['post_hw_sig']:08x}  "
              f"0x{r['sum8']:02x}   {r['runtime_reaches_checksum']}")
    print("FACS runtime bytes 8..11: 52 a1 00 00; HardwareSignature = 0x0000a152")
    print("all build validations passed")


def main(argv=None) -> int:
    script_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="P2-A: patch AcpiPlatform so FACS HardwareSignature is preserved")
    parser.add_argument("--input", type=Path,
                        default=script_dir.parent / "p1_input.bin",
                        help="verified P1 image (default: ../p1_input.bin)")
    parser.add_argument("--output", type=Path,
                        default=script_dir / "p2_facs.bin",
                        help="output image path (default: ./p2_facs.bin)")
    args = parser.parse_args(argv)
    try:
        build(args.input, args.output)
    except BuildError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
