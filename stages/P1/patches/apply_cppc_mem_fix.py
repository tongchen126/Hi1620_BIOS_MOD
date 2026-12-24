#!/usr/bin/env python3
"""
Patch CppcInitDxe in the compressed DXE firmware volume of a Hi1620/D920S10
BIOS image so the 64 KiB CPPC/PCC shared-memory region at 0x44000000 is
allocated as EfiACPIMemoryNVS (0xA) instead of EfiLoaderData (2).

Target:
  nested DXE FV FFS file GUID 5f5439b1-0526-4eef-9be3-a77f95a91ced
  (CppcInitDxe, 33488-byte FFS file, PE32 section 0x8284 bytes)
  PE offset 0xd44:  mov w1, w0   (e1 03 00 2a)  ->  mov w1, #0xa (41 01 80 52)

Only the MemoryType argument (w1) to gBS->AllocatePages is changed:
  w0 remains 2 (AllocateAddress), x2 remains 0x10 pages (16 x 4 KiB = 64 KiB),
  x3 remains &base where base = 0x44000000.
The preceding gDS->AddMemorySpace call remains unchanged:
  GcdMemoryType=2 (SystemMemory), Base=0x44000000, Length=0x10000,
  Capabilities=0x8000000000000001 (EFI_MEMORY_UC | EFI_MEMORY_RUNTIME).

The script:
  * validates the outer FV, GUIDed LZMA section, decompressed 0x80-byte
    prefix, nested FV, all 112 FFS files, the CppcInitDxe PE, and the P0
    repairs (PCCT absent; file 1 has SSDT3 appended; file 2 has SSDT1+SSDT2);
  * patches only the single AArch64 instruction at PE offset 0xd44;
  * repacks the nested FV with every other FFS file byte-identical;
  * deterministically recompresses the raw LZMA1 stream with the original
    13-byte LZMA header and rebuilds the outer FFS file/section/checksums;
  * re-validates the resulting image end-to-end before writing;
  * refuses to modify the input in place and refuses an existing output path.
"""

from __future__ import annotations

import argparse
import hashlib
import lzma
import os
import struct
import sys
import uuid
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

# ---------------------------------------------------------------------------
# Layout constants for this 16 MiB image family
# ---------------------------------------------------------------------------
IMAGE_SIZE = 0x1000000

OUTER_FV_OFF = 0x8A0000
OUTER_FV_LEN = 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN  # 0xB80000
OUTER_FV_HDR_LEN = 0x48
FV_GUID_RAW = bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3")

TARGET_FILE_OFF = 0x95EB38
TARGET_FILE_GUID_RAW = bytes.fromhex("93fd219e729c154c8c4be77f1db2d792")
TARGET_FILE_TYPE = 0x0B
TARGET_SECTION_GUID_RAW = bytes.fromhex("98584eee143959429d6edc7bd79403cf")
TARGET_SECTION_TYPE = 0x02
TARGET_SECTION_DATA_OFFSET = 0x18
TARGET_SECTION_ATTRS = 0x0001  # EFI_GUIDED_SECTION_PROCESSING_REQUIRED

LZMA_HDR = bytes.fromhex("5d00000001c0c5a50000000000")
LZMA_HDR_LEN = 13
LZMA_DICT_SIZE = 0x01000000
LZMA_LC = 3
LZMA_LP = 0
LZMA_PB = 2
REDEC_SIZE = 0xA5C5C0
REDEC_PREFIX_LEN = 0x80
NESTED_FV_LEN = 0xA5C540
NESTED_FV_HDR_LEN = 0x48
NESTED_FV_FILE_COUNT = 112

LZMA_FILTERS = [{
    "id": lzma.FILTER_LZMA1,
    "dict_size": LZMA_DICT_SIZE,
    "lc": LZMA_LC,
    "lp": LZMA_LP,
    "pb": LZMA_PB,
}]

FFS_FILE_CHECKSUM_MARKER = 0xAA
FFS_STATE_VALID = 0xF8

CPPC_GUID = uuid.UUID("5f5439b1-0526-4eef-9be3-a77f95a91ced")
OTHER_CPPC_PREFIX_GUID = uuid.UUID("5f5439b1-0526-4ffc-9be3-a77f95a91ced")
ACPI_FILE1_GUID = uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
ACPI_FILE2_GUID = uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")

CPPC_FFS_SIZE = 0x82D0
CPPC_PE_FILE_OFF = 0x34  # 24-byte FFS header + 4-byte section header + 0x30 section offset
CPPC_PE_SIZE = 0x8280
CPPC_PATCH_PE_OFF = 0xD44
CPPC_OLD_INSN = bytes.fromhex("e103002a")  # mov w1, w0
CPPC_NEW_INSN = bytes.fromhex("41018052")  # mov w1, #0xa (EfiACPIMemoryNVS)

# P0 ACPI repair expectations
ACPI_FILE1_SECTIONS = 10
ACPI_FILE1_SIGS = [b"FACS", b"FACP", b"GTDT", b"MCFG", b"SPCR", b"APIC", b"DSDT", b"IORT", b"IORT", b"SSDT"]
ACPI_FILE2_SECTIONS = 2
SSDT1_SIZE = 0xE64A
SSDT2_SIZE = 0xE56A
SSDT1_SECTION_SIZE = 0xE64E
SSDT2_SECTION_SIZE = 0xE56E
SSDT1_OEM_REV = 0x18
SSDT2_OEM_REV = 0x20
SSDT3_SIZE = 0xD6
SSDT3_SECTION_SIZE = 0xDA


class PatchError(RuntimeError):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise PatchError(msg)


def u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf: bytes, off: int) -> int:
    return struct.unpack_from("<Q", buf, off)[0]


def u24(buf: bytes, off: int) -> int:
    return buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ffs_header_checksum(hdr: bytes) -> int:
    check(len(hdr) == 24, "FFS header length is not 24")
    tmp = bytearray(hdr)
    tmp[16] = 0  # integrity/header checksum
    tmp[17] = 0  # file checksum marker
    tmp[23] = 0  # state
    return (-sum(tmp)) & 0xFF


def validate_ffs_header(hdr: bytes, where: str) -> None:
    check(len(hdr) == 24, f"{where}: truncated FFS header")
    check(hdr[16] == ffs_header_checksum(hdr), f"{where}: invalid FFS header checksum")
    check(hdr[17] == FFS_FILE_CHECKSUM_MARKER,
          f"{where}: unexpected FFS file checksum marker {hdr[17]:#04x}")
    check(hdr[23] == FFS_STATE_VALID, f"{where}: unexpected FFS state {hdr[23]:#04x}")


def validate_fv_header(buf: bytes, fv_off: int, fv_len: int, where: str) -> int:
    check(fv_off + fv_len <= len(buf), f"{where}: FV out of bounds")
    fv = buf[fv_off:fv_off + fv_len]
    check(fv[0x28:0x2C] == b"_FVH", f"{where}: missing _FVH signature")
    check(fv[0x10:0x20] == FV_GUID_RAW, f"{where}: unexpected FV filesystem GUID")
    check(u64(fv, 0x20) == fv_len, f"{where}: FV length field mismatch")
    hdr_len = u16(fv, 0x30)
    check(hdr_len == 0x48, f"{where}: unexpected FV header length {hdr_len:#x}")
    checksum = u16(fv, 0x32)
    words = struct.unpack_from(f"<{hdr_len // 2}H", fv, 0)
    check((sum(words) & 0xFFFF) == 0, f"{where}: invalid FV header checksum ({checksum:#06x})")
    return hdr_len


def parse_ffs_files(buf: bytes, fv_off: int, fv_len: int, hdr_len: int, where: str):
    end = fv_off + fv_len
    off = fv_off + hdr_len
    files = []
    trailing_ff = None
    while off < end:
        if buf[off:end] == b"\xff" * (end - off):
            trailing_ff = off
            break
        check(off + 24 <= end, f"{where}: truncated FFS header at {off:#x}")
        hdr = buf[off:off + 24]
        validate_ffs_header(hdr, f"{where} FFS at {off:#x}")
        size = u24(hdr, 20)
        check(size >= 24, f"{where}: invalid FFS size {size:#x} at {off:#x}")
        check(off + size <= end, f"{where}: FFS at {off:#x} extends past FV")
        files.append({
            "off": off,
            "size": size,
            "hdr": hdr,
            "guid_raw": hdr[:16],
            "guid": uuid.UUID(bytes_le=hdr[:16]),
            "type": hdr[18],
            "attr": hdr[19],
            "state": hdr[23],
            "raw": buf[off:off + size],
        })
        nxt = off + size
        if nxt == end:
            off = end
            break
        aligned = (nxt + 7) & ~7
        check(aligned <= end, f"{where}: FFS alignment runs past FV at {off:#x}")
        check(buf[nxt:aligned] == b"\xff" * (aligned - nxt),
              f"{where}: non-0xFF padding after FFS at {off:#x}")
        off = aligned
    check(off == end or trailing_ff is not None, f"{where}: parse did not reach FV end")
    return files, trailing_ff


def parse_sections(raw: bytes, where: str):
    """Parse PI sections in an FFS file payload (offset 24 to end)."""
    end = len(raw)
    p = 24
    secs = []
    while p < end:
        check(p + 4 <= end, f"{where}: truncated section header at {p:#x}")
        size = u24(raw, p)
        stype = raw[p + 3]
        check(size >= 4, f"{where}: invalid section size {size:#x} at {p:#x}")
        check(p + size <= end, f"{where}: section at {p:#x} extends past file")
        secs.append({
            "off": p,
            "size": size,
            "type": stype,
            "raw": raw[p:p + size],
            "payload": raw[p + 4:p + size],
            "hdr": raw[p:p + 4],
        })
        nxt = p + size
        if nxt < end:
            aligned = (nxt + 3) & ~3
            check(aligned <= end, f"{where}: section alignment runs past file")
            check(raw[nxt:aligned] == b"\x00" * (aligned - nxt),
                  f"{where}: non-zero padding after section at {p:#x}")
            p = aligned
        else:
            p = nxt
    check(p == end, f"{where}: section parse did not end at file end")
    return secs


def check_acpi_table(payload: bytes, sig: bytes, length: int, where: str,
                     oem_rev: int | None = None) -> None:
    check(len(payload) == length, f"{where}: payload length {len(payload):#x} != {length:#x}")
    check(payload[:4] == sig, f"{where}: signature {payload[:4]!r} != {sig!r}")
    check(u32(payload, 4) == len(payload), f"{where}: ACPI length field mismatch")
    check((sum(payload) & 0xFF) == 0, f"{where}: invalid ACPI checksum")
    if oem_rev is not None:
        check(u32(payload, 24) == oem_rev, f"{where}: OEM revision {u32(payload, 24):#x} != {oem_rev:#x}")


def validate_p0_acpi_fixes(dec: bytes, nested: bytes, files, label: str):
    """Validate P0 fixes (PCCT absent, SSDT3 in file1, SSDT1/2 in file2)."""
    check(b"PCCT" not in dec, f"{label}: PCCT signature still present in decompressed image")
    check(b"PCCT" not in nested, f"{label}: PCCT signature still present in nested FV")

    file1s = [f for f in files if f["guid"] == ACPI_FILE1_GUID]
    file2s = [f for f in files if f["guid"] == ACPI_FILE2_GUID]
    check(len(file1s) == 1, f"{label}: expected one ACPI file1")
    check(len(file2s) == 1, f"{label}: expected one ACPI file2")
    file1 = file1s[0]
    file2 = file2s[0]

    secs1 = parse_sections(file1["raw"], f"{label} ACPI file1")
    check(len(secs1) == ACPI_FILE1_SECTIONS,
          f"{label}: ACPI file1 has {len(secs1)} sections, expected {ACPI_FILE1_SECTIONS}")
    for idx, (sec, sig) in enumerate(zip(secs1, ACPI_FILE1_SIGS)):
        check(sec["type"] == 0x19, f"{label}: ACPI file1 section {idx} is not RAW")
        check(sec["payload"][:4] == sig,
              f"{label}: ACPI file1 section {idx} signature {sec['payload'][:4]!r} != {sig!r}")
    check(secs1[9]["size"] == SSDT3_SECTION_SIZE,
          f"{label}: SSDT3 section size {secs1[9]['size']:#x} != {SSDT3_SECTION_SIZE:#x}")
    ssdt3 = secs1[9]["payload"]
    check_acpi_table(ssdt3, b"SSDT", SSDT3_SIZE, f"{label} SSDT3")
    check(ssdt3[8] == 2, f"{label}: SSDT3 revision is not 2")
    check(ssdt3[10:16] == b"HUAWEI", f"{label}: SSDT3 OEM ID mismatch")
    check(ssdt3[16:24] == b"D920FIX ",
          f"{label}: SSDT3 OEM Table ID mismatch")
    check(u32(ssdt3, 24) == 1, f"{label}: SSDT3 OEM revision mismatch")

    secs2 = parse_sections(file2["raw"], f"{label} ACPI file2")
    check(len(secs2) == ACPI_FILE2_SECTIONS,
          f"{label}: ACPI file2 has {len(secs2)} sections, expected {ACPI_FILE2_SECTIONS}")
    check(secs2[0]["type"] == 0x19 and secs2[0]["size"] == SSDT1_SECTION_SIZE,
          f"{label}: ACPI file2 SSDT1 section mismatch")
    check(secs2[1]["type"] == 0x19 and secs2[1]["size"] == SSDT2_SECTION_SIZE,
          f"{label}: ACPI file2 SSDT2 section mismatch")
    check_acpi_table(secs2[0]["payload"], b"SSDT", SSDT1_SIZE, f"{label} SSDT1", SSDT1_OEM_REV)
    check_acpi_table(secs2[1]["payload"], b"SSDT", SSDT2_SIZE, f"{label} SSDT2", SSDT2_OEM_REV)
    return file1, file2, secs1, secs2


def validate_cppc_pe(pe: bytes, label: str) -> None:
    check(len(pe) == CPPC_PE_SIZE, f"{label}: PE size {len(pe):#x} != {CPPC_PE_SIZE:#x}")
    check(pe[:2] == b"MZ", f"{label}: missing MZ header")
    peoff = u32(pe, 0x3C)
    check(peoff == 0x80, f"{label}: unexpected PE header offset {peoff:#x}")
    check(pe[peoff:peoff + 4] == b"PE\x00\x00", f"{label}: missing PE signature")
    check(u16(pe, peoff + 4) == 0xAA64, f"{label}: machine is not AArch64")
    nsec = u16(pe, peoff + 6)
    check(nsec == 3, f"{label}: expected 3 sections, got {nsec}")
    opt = peoff + 24
    check(u16(pe, peoff + 20) == 0xF0, f"{label}: unexpected optional header size")
    check(u16(pe, opt) == 0x20B, f"{label}: not PE32+")
    check(u32(pe, opt + 16) == 0x288, f"{label}: entry RVA changed")
    check(u64(pe, opt + 24) == 0, f"{label}: image base is not 0")
    check(u32(pe, opt + 64) == 0, f"{label}: PE checksum field is not zero")
    check(u32(pe, opt + 108) == 16, f"{label}: unexpected data directory count")
    check(u32(pe, opt + 112 + 4 * 8) == 0 and u32(pe, opt + 112 + 4 * 8 + 4) == 0,
          f"{label}: unexpected security data directory")
    sec_table = opt + u16(pe, peoff + 20)
    expected = [
        (b".text", 0x7D40, 0x240, 0x7D40, 0x240),
        (b".data", 0x120, 0x7F80, 0x120, 0x7F80),
        (b".reloc", 0x1E0, 0x80A0, 0x1E0, 0x80A0),
    ]
    for i, (name, vsz, va, rsz, rptr) in enumerate(expected):
        off = sec_table + i * 40
        check(pe[off:off + 8].rstrip(b"\x00") == name, f"{label}: section {i} name mismatch")
        sec_vsz, sec_va, sec_rsz, sec_rptr = struct.unpack_from("<IIII", pe, off + 8)
        check((sec_vsz, sec_va, sec_rsz, sec_rptr) == (vsz, va, rsz, rptr),
              f"{label}: section {i} layout mismatch")


def decode_insn(md: Cs, data: bytes, addr: int, where: str):
    insns = list(md.disasm(data, addr))
    check(len(insns) == 1, f"{where}: did not decode exactly one instruction at {addr:#x}")
    return insns[0]


def validate_old_code(pe: bytes, md: Cs) -> None:
    checks = [
        (0xC90, "mov", "x0, #0x44000000"),
        (0xCA0, "mov", "x1, #0x10000"),
        (0xCA4, "blr", "x2"),
        (0xCDC, "ldr", "x0, [x20]"),
        (0xCE0, "ldr", "x1, [x29, #0x28]"),
        (0xCE4, "ldr", "x4, [x0, #0x18]"),
        (0xCE8, "mov", "x2, #0x10000"),
        (0xCEC, "mov", "w0, #2"),
        (0xCF0, "mov", "x3, #-0x7fffffffffffffff"),
        (0xCF4, "blr", "x4"),
        (0xD2C, "ldr", "x0, #0xe58"),
        (0xD30, "mov", "x2, #0x10"),
        (0xD34, "ldr", "x0, [x0]"),
        (0xD38, "add", "x3, x29, #0x28"),
        (0xD3C, "ldr", "x4, [x0, #0x28]"),
        (0xD40, "mov", "w0, #2"),
        (0xD44, "mov", "w1, w0"),
        (0xD48, "blr", "x4"),
        (0xD4C, "mov", "x19, x0"),
    ]
    for addr, mnem, ops in checks:
        ins = decode_insn(md, pe[addr:addr + 4], addr, "old CppcInitDxe PE")
        check(ins.mnemonic == mnem and ins.op_str == ops,
              f"unexpected old instruction at {addr:#x}: {ins.mnemonic} {ins.op_str!r}, "
              f"expected {mnem} {ops!r}")
    check(pe[CPPC_PATCH_PE_OFF:CPPC_PATCH_PE_OFF + 4] == CPPC_OLD_INSN,
          "old patch bytes mismatch at 0xd44")


def validate_new_code(pe: bytes, md: Cs) -> None:
    ins = decode_insn(md, pe[CPPC_PATCH_PE_OFF:CPPC_PATCH_PE_OFF + 4],
                      CPPC_PATCH_PE_OFF, "new CppcInitDxe PE")
    check(ins.mnemonic == "mov" and ins.op_str == "w1, #0xa",
          f"patched instruction decodes as {ins.mnemonic} {ins.op_str!r}, expected 'mov w1, #0xa'")
    check(pe[CPPC_PATCH_PE_OFF:CPPC_PATCH_PE_OFF + 4] == CPPC_NEW_INSN,
          "new patch bytes mismatch at 0xd44")
    # Neighbouring instructions must be unchanged.
    for addr, mnem, ops in [
        (0xD40, "mov", "w0, #2"),
        (0xD48, "blr", "x4"),
    ]:
        ins = decode_insn(md, pe[addr:addr + 4], addr, "new CppcInitDxe PE")
        check(ins.mnemonic == mnem and ins.op_str == ops,
              f"neighbouring instruction changed at {addr:#x}: {ins.mnemonic} {ins.op_str}")


def build_image(input_path: Path, output_path: Path) -> bytes:
    in_resolved = input_path.resolve()
    out_resolved = output_path.resolve()
    check(in_resolved != out_resolved,
          "refusing to modify input in place (input and output are the same path)")
    if input_path.exists() and output_path.exists():
        check(not os.path.samefile(input_path, output_path),
              "refusing to modify input in place (same file)")
    check(not os.path.lexists(output_path),
          f"refusing to overwrite existing output: {output_path}")
    check(input_path.is_file(), f"input is not a regular file: {input_path}")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    image = input_path.read_bytes()
    check(len(image) == IMAGE_SIZE, f"input size {len(image):#x} != {IMAGE_SIZE:#x}")

    # ------------------------------------------------------------------
    # 1. Outer FV / target FFS / GUIDed LZMA section
    # ------------------------------------------------------------------
    outer_hdr_len = validate_fv_header(image, OUTER_FV_OFF, OUTER_FV_LEN, "outer FV")
    outer_files, outer_trailing = parse_ffs_files(
        image, OUTER_FV_OFF, OUTER_FV_LEN, outer_hdr_len, "outer FV")
    check(outer_files, "outer FV contains no FFS files")
    target = outer_files[-1]
    check(target["off"] == TARGET_FILE_OFF,
          f"last outer FFS file at {target['off']:#x}, expected {TARGET_FILE_OFF:#x}")
    check(target["guid_raw"] == TARGET_FILE_GUID_RAW, "target outer FFS GUID mismatch")
    check(target["type"] == TARGET_FILE_TYPE, "target outer FFS type mismatch")
    check(target["attr"] == 0, "target outer FFS attributes mismatch")
    check(outer_trailing is not None, "outer FV has no trailing 0xFF free space")
    check(set(image[outer_trailing:OUTER_FV_END]) == {0xFF},
          "outer FV trailing free space is not all 0xFF")

    tsecs = parse_sections(target["raw"], "target outer FFS")
    check(len(tsecs) == 1, f"target outer FFS has {len(tsecs)} sections, expected 1")
    tsec = tsecs[0]
    check(tsec["type"] == TARGET_SECTION_TYPE, "target section is not GUID_DEFINED")
    check(tsec["raw"][4:20] == TARGET_SECTION_GUID_RAW, "target GUIDed section GUID mismatch")
    check(u16(tsec["raw"], 20) == TARGET_SECTION_DATA_OFFSET,
          "target GUIDed section data offset mismatch")
    check(u16(tsec["raw"], 22) == TARGET_SECTION_ATTRS,
          "target GUIDed section attributes mismatch")
    lzma_stream = tsec["raw"][TARGET_SECTION_DATA_OFFSET:]
    check(lzma_stream[:LZMA_HDR_LEN] == LZMA_HDR,
          f"unexpected LZMA header: {lzma_stream[:LZMA_HDR_LEN].hex()}")
    props = LZMA_HDR[0]
    lc = props % 9
    lp = (props // 9) % 5
    pb = (props // 9) // 5
    check((lc, lp, pb) == (LZMA_LC, LZMA_LP, LZMA_PB), "LZMA properties mismatch")
    check(u32(LZMA_HDR, 1) == LZMA_DICT_SIZE, "LZMA dictionary size mismatch")
    check(u64(LZMA_HDR, 5) == REDEC_SIZE, "LZMA uncompressed size mismatch")

    dec = lzma.decompress(lzma_stream, format=lzma.FORMAT_ALONE)
    check(len(dec) == REDEC_SIZE, f"decompressed size {len(dec):#x} != {REDEC_SIZE:#x}")
    check(dec[:4] == b"\x7c\x00\x00\x19", "unexpected RAW prefix section")
    check(set(dec[4:0x7C]) == {0}, "RAW prefix payload is not zero-filled")
    check(u24(dec, 0x7C) == 4 + NESTED_FV_LEN and dec[0x7F] == 0x17,
          "prefix at 0x7c is not an FV_IMAGE section header")
    nested = dec[REDEC_PREFIX_LEN:]
    check(len(nested) == NESTED_FV_LEN, "nested FV length mismatch")

    # Deterministic-compression sanity check: recompressing the unmodified
    # decompressed buffer with our raw LZMA1 settings must reproduce the input
    # LZMA stream byte-for-byte.
    check(LZMA_HDR + lzma.compress(dec, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS) == lzma_stream,
          "raw LZMA1 settings do not reproduce the input payload byte-for-byte")

    # ------------------------------------------------------------------
    # 2. Nested FV / 112 FFS files / P0 checks
    # ------------------------------------------------------------------
    nested_hdr_len = validate_fv_header(nested, 0, NESTED_FV_LEN, "nested FV")
    check(nested_hdr_len == NESTED_FV_HDR_LEN, "unexpected nested FV header length")
    files, trailing_ff = parse_ffs_files(nested, 0, NESTED_FV_LEN, nested_hdr_len, "nested FV")
    check(len(files) == NESTED_FV_FILE_COUNT,
          f"nested FV has {len(files)} FFS files, expected {NESTED_FV_FILE_COUNT}")
    check(trailing_ff is not None and set(nested[trailing_ff:]) == {0xFF},
          "nested FV trailing free space is not all 0xFF")

    file1, file2, secs1, secs2 = validate_p0_acpi_fixes(dec, nested, files, "input")

    cppc_matches = [f for f in files if f["guid"] == CPPC_GUID]
    check(len(cppc_matches) == 1, f"expected one CppcInitDxe GUID match, got {len(cppc_matches)}")
    cppc = cppc_matches[0]
    check(cppc["type"] == 0x07 and cppc["attr"] == 0, "CppcInitDxe is not a DXE driver FFS")
    check(cppc["size"] == CPPC_FFS_SIZE, f"CppcInitDxe FFS size {cppc['size']:#x} != {CPPC_FFS_SIZE:#x}")
    other_cppc = [f for f in files if f["guid"] == OTHER_CPPC_PREFIX_GUID]
    check(len(other_cppc) == 1, "expected the separate 5f5439b1-...4ffc driver to be present untouched")

    # ------------------------------------------------------------------
    # 3. CppcInitDxe sections / PE / one-instruction patch
    # ------------------------------------------------------------------
    csecs = parse_sections(cppc["raw"], "CppcInitDxe")
    check(len(csecs) == 3, f"CppcInitDxe has {len(csecs)} sections, expected 3")
    check(csecs[0]["off"] == 0x18 and csecs[0]["size"] == 0x16 and csecs[0]["type"] == 0x13,
          "CppcInitDxe section 0 layout mismatch")
    check(csecs[1]["off"] == 0x30 and csecs[1]["size"] == 0x8284 and csecs[1]["type"] == 0x10,
          "CppcInitDxe PE section layout mismatch")
    check(csecs[2]["off"] == 0x82B4 and csecs[2]["size"] == 0x1C and csecs[2]["type"] == 0x15,
          "CppcInitDxe UI section layout mismatch")
    pe = csecs[1]["payload"]
    check(cppc["raw"][CPPC_PE_FILE_OFF:CPPC_PE_FILE_OFF + CPPC_PE_SIZE] == pe,
          "CppcInitDxe PE offset mismatch")
    validate_cppc_pe(pe, "input CppcInitDxe PE")
    validate_old_code(pe, md)

    new_pe = bytearray(pe)
    new_pe[CPPC_PATCH_PE_OFF:CPPC_PATCH_PE_OFF + 4] = CPPC_NEW_INSN
    new_pe = bytes(new_pe)
    validate_new_code(new_pe, md)
    pe_diffs = [i for i, (a, b) in enumerate(zip(pe, new_pe)) if a != b]
    check(pe_diffs == list(range(CPPC_PATCH_PE_OFF, CPPC_PATCH_PE_OFF + 4)),
          f"unexpected PE diff offsets: {pe_diffs}")

    new_cppc = bytearray(cppc["raw"])
    new_cppc[CPPC_PE_FILE_OFF + CPPC_PATCH_PE_OFF:
             CPPC_PE_FILE_OFF + CPPC_PATCH_PE_OFF + 4] = CPPC_NEW_INSN
    new_cppc = bytes(new_cppc)
    check(len(new_cppc) == len(cppc["raw"]), "CppcInitDxe FFS size changed")
    check(new_cppc[:24] == cppc["raw"][:24], "CppcInitDxe FFS header changed")
    validate_ffs_header(new_cppc[:24], "new CppcInitDxe FFS")
    check(new_cppc[:CPPC_PE_FILE_OFF] == cppc["raw"][:CPPC_PE_FILE_OFF] and
          new_cppc[CPPC_PE_FILE_OFF + CPPC_PE_SIZE:] == cppc["raw"][CPPC_PE_FILE_OFF + CPPC_PE_SIZE:],
          "CppcInitDxe non-PE bytes changed")

    # ------------------------------------------------------------------
    # 4. Repack nested FV; all other files byte-identical
    # ------------------------------------------------------------------
    new_nested = bytearray(nested[:nested_hdr_len])
    new_files_meta = []
    for idx, f in enumerate(files):
        blob = new_cppc if f is cppc else f["raw"]
        off = len(new_nested)
        new_nested += blob
        pad = (-len(new_nested)) % 8
        if pad:
            new_nested += b"\xff" * pad
        new_files_meta.append((idx, off, len(blob), f["guid"], f["type"], f["attr"], f["state"]))
        check(len(new_nested) <= NESTED_FV_LEN,
              f"repacked nested FV overflow after file index {idx}")
    if len(new_nested) < NESTED_FV_LEN:
        new_nested += b"\xff" * (NESTED_FV_LEN - len(new_nested))
    new_nested = bytes(new_nested)
    check(len(new_nested) == NESTED_FV_LEN, "repacked nested FV length mismatch")
    check(new_nested[:nested_hdr_len] == nested[:nested_hdr_len], "nested FV header changed")

    nested_diffs = [i for i, (a, b) in enumerate(zip(nested, new_nested)) if a != b]
    expected_nested_off = cppc["off"] + CPPC_PE_FILE_OFF + CPPC_PATCH_PE_OFF
    check(nested_diffs == list(range(expected_nested_off, expected_nested_off + 4)),
          f"unexpected nested FV diff offsets: first={nested_diffs[:8]}, count={len(nested_diffs)}")

    new_nested_files, new_trailing = parse_ffs_files(
        new_nested, 0, NESTED_FV_LEN, nested_hdr_len, "new nested FV")
    check(len(new_nested_files) == NESTED_FV_FILE_COUNT, "nested FV file count changed")
    check(new_trailing == trailing_ff, "nested FV trailing free-space offset changed")
    check(set(new_nested[new_trailing:]) == {0xFF}, "new nested FV trailing padding is not 0xFF")
    for idx, (old_f, new_f) in enumerate(zip(files, new_nested_files)):
        check(old_f["off"] == new_f["off"] and old_f["size"] == new_f["size"],
              f"nested file {idx} offset/size changed")
        check(old_f["guid"] == new_f["guid"] and old_f["type"] == new_f["type"] and
              old_f["attr"] == new_f["attr"] and old_f["state"] == new_f["state"],
              f"nested file {idx} metadata changed")
        if old_f is cppc:
            check(new_f["raw"] == new_cppc, "new nested FV CppcInitDxe raw mismatch")
        else:
            check(new_f["raw"] == old_f["raw"], f"nested file {idx} bytes changed")

    # P0 fixes still structurally intact in the repacked FV; file1/file2 raw
    # equality is also guaranteed by the exact-4-byte nested diff above.
    new_file1, new_file2, new_secs1, new_secs2 = validate_p0_acpi_fixes(
        dec[:REDEC_PREFIX_LEN] + new_nested, new_nested, new_nested_files, "output")
    check(new_file1["raw"] == file1["raw"] and new_file2["raw"] == file2["raw"],
          "P0 ACPI storage files changed")

    # ------------------------------------------------------------------
    # 5. Recompress decompressed image and rebuild outer FFS/FV
    # ------------------------------------------------------------------
    new_dec = dec[:REDEC_PREFIX_LEN] + new_nested
    dec_diffs = [i for i, (a, b) in enumerate(zip(dec, new_dec)) if a != b]
    expected_dec_off = REDEC_PREFIX_LEN + expected_nested_off
    check(dec_diffs == list(range(expected_dec_off, expected_dec_off + 4)),
          f"unexpected decompressed diff offsets: count={len(dec_diffs)}")

    new_raw_stream = lzma.compress(new_dec, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    new_payload = LZMA_HDR + new_raw_stream
    check(lzma.decompress(new_payload, format=lzma.FORMAT_ALONE) == new_dec,
          "new LZMA payload failed FORMAT_ALONE round-trip")
    raw_dec = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    check(raw_dec.decompress(new_raw_stream) == new_dec,
          "new raw LZMA1 stream failed round-trip")

    new_section_size = TARGET_SECTION_DATA_OFFSET + len(new_payload)
    new_ffs_size = 24 + new_section_size
    check(new_section_size <= 0xFFFFFF, "new outer section size exceeds 24-bit field")
    check(new_ffs_size <= 0xFFFFFF, "new outer FFS size exceeds 24-bit field")
    new_ffs_end = TARGET_FILE_OFF + new_ffs_size
    check(new_ffs_end <= OUTER_FV_END, "new outer FFS extends past outer FV")
    tail_len = OUTER_FV_END - new_ffs_end

    new_sec_hdr = bytearray(tsec["raw"][:24])
    new_sec_hdr[0:3] = new_section_size.to_bytes(3, "little")
    check(new_sec_hdr[3:24] == tsec["raw"][3:24], "GUIDed section header fields changed")

    new_ffs_hdr = bytearray(target["hdr"])
    new_ffs_hdr[20:23] = new_ffs_size.to_bytes(3, "little")
    new_ffs_hdr[16] = ffs_header_checksum(new_ffs_hdr)
    check(new_ffs_hdr[17] == FFS_FILE_CHECKSUM_MARKER and new_ffs_hdr[23] == FFS_STATE_VALID,
          "new outer FFS header fixed checksum/state changed")
    validate_ffs_header(new_ffs_hdr, "new outer FFS")

    new_ffs = bytes(new_ffs_hdr) + bytes(new_sec_hdr) + new_payload
    check(len(new_ffs) == new_ffs_size, "new outer FFS size mismatch")
    out_bytes = image[:TARGET_FILE_OFF] + new_ffs + b"\xff" * tail_len + image[OUTER_FV_END:]
    check(len(out_bytes) == IMAGE_SIZE, "output image size mismatch")
    check(out_bytes[:TARGET_FILE_OFF] == image[:TARGET_FILE_OFF],
          "bytes before target outer FFS changed")
    check(out_bytes[OUTER_FV_END:] == image[OUTER_FV_END:],
          "bytes after outer FV changed (BL31 patch etc. must stay identical)")
    check(set(out_bytes[new_ffs_end:OUTER_FV_END]) == {0xFF}, "new outer FV tail is not all 0xFF")

    # ------------------------------------------------------------------
    # 6. Independent end-to-end re-parse of the output image
    # ------------------------------------------------------------------
    out_hdr_len = validate_fv_header(out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, "output outer FV")
    out_files, out_trailing = parse_ffs_files(
        out_bytes, OUTER_FV_OFF, OUTER_FV_LEN, out_hdr_len, "output outer FV")
    out_target = out_files[-1]
    check(out_target["off"] == TARGET_FILE_OFF, "output target outer FFS moved")
    check(out_target["guid_raw"] == TARGET_FILE_GUID_RAW and out_target["type"] == TARGET_FILE_TYPE,
          "output target outer FFS metadata mismatch")
    check(out_target["raw"] == new_ffs, "output target outer FFS bytes mismatch")
    check(out_trailing == ((new_ffs_end + 7) & ~7), "output outer FV trailing offset mismatch")
    check(set(out_bytes[out_trailing:OUTER_FV_END]) == {0xFF}, "output outer FV tail not 0xFF")

    out_secs = parse_sections(out_target["raw"], "output target outer FFS")
    check(len(out_secs) == 1 and out_secs[0]["raw"][:4] == bytes(new_sec_hdr[:4]),
          "output GUIDed section header mismatch")
    out_sec = out_secs[0]
    check(out_sec["type"] == TARGET_SECTION_TYPE and
          out_sec["raw"][4:20] == TARGET_SECTION_GUID_RAW and
          u16(out_sec["raw"], 20) == TARGET_SECTION_DATA_OFFSET and
          u16(out_sec["raw"], 22) == TARGET_SECTION_ATTRS,
          "output GUIDed section metadata mismatch")
    out_payload = out_sec["raw"][TARGET_SECTION_DATA_OFFSET:]
    check(out_payload == new_payload, "output LZMA payload mismatch")
    out_dec = lzma.decompress(out_payload, format=lzma.FORMAT_ALONE)
    check(out_dec == new_dec and len(out_dec) == REDEC_SIZE, "output decompressed data mismatch")
    out_nested = out_dec[REDEC_PREFIX_LEN:]
    validate_fv_header(out_nested, 0, NESTED_FV_LEN, "output nested FV")
    out_nested_files, out_nested_trailing = parse_ffs_files(
        out_nested, 0, NESTED_FV_LEN, NESTED_FV_HDR_LEN, "output nested FV")
    check(len(out_nested_files) == NESTED_FV_FILE_COUNT, "output nested file count mismatch")
    out_cppc = [f for f in out_nested_files if f["guid"] == CPPC_GUID]
    check(len(out_cppc) == 1, "output CppcInitDxe missing/duplicated")
    out_cppc = out_cppc[0]
    out_csecs = parse_sections(out_cppc["raw"], "output CppcInitDxe")
    check(len(out_csecs) == 3, "output CppcInitDxe section count mismatch")
    out_pe = out_csecs[1]["payload"]
    validate_cppc_pe(out_pe, "output CppcInitDxe PE")
    validate_new_code(out_pe, md)
    check(out_pe[:CPPC_PATCH_PE_OFF] == pe[:CPPC_PATCH_PE_OFF] and
          out_pe[CPPC_PATCH_PE_OFF + 4:] == pe[CPPC_PATCH_PE_OFF + 4:],
          "output CppcInitDxe PE differs beyond 0xd44..0xd47")
    out_file1, out_file2, _, _ = validate_p0_acpi_fixes(out_dec, out_nested, out_nested_files, "output")
    check(out_file1["raw"] == file1["raw"] and out_file2["raw"] == file2["raw"],
          "output P0 ACPI files differ from input")

    # ------------------------------------------------------------------
    # 7. Summary (written after successful verification)
    # ------------------------------------------------------------------
    out_diffs = [i for i, (a, b) in enumerate(zip(image, out_bytes)) if a != b]
    inner_diffs = [i for i in out_diffs if TARGET_FILE_OFF <= i < new_ffs_end]
    print(f"input : {input_path} ({len(image)} bytes, sha256 {sha256(image)})")
    print(f"output: {output_path} ({len(out_bytes)} bytes, sha256 {sha256(out_bytes)})")
    print(f"input LZMA payload: {len(lzma_stream):#x} bytes (sha256 {sha256(lzma_stream)})")
    print(f"new   LZMA payload: {len(new_payload):#x} bytes (sha256 {sha256(new_payload)})")
    print(f"raw LZMA1 stream: input {len(lzma_stream) - LZMA_HDR_LEN:#x} -> new {len(new_raw_stream):#x}")
    print(f"outer FFS: off {TARGET_FILE_OFF:#x}, size {target['size']:#x} -> {new_ffs_size:#x}, "
          f"hdr_cksum {target['hdr'][16]:#04x} -> {new_ffs_hdr[16]:#04x}, end {new_ffs_end:#x}")
    print(f"outer FV tail 0xFF: {tail_len:#x} bytes ({new_ffs_end:#x}..{OUTER_FV_END:#x})")
    print(f"decompressed diff: 4 bytes at {dec_diffs[0]:#x}..{dec_diffs[-1]:#x} "
          f"(nested {nested_diffs[0]:#x}..{nested_diffs[-1]:#x})")
    print(f"CppcInitDxe FFS: nested off {cppc['off']:#x} size {cppc['size']:#x}; "
          f"PE file off {CPPC_PE_FILE_OFF:#x} size {len(pe):#x}; patch at PE+{CPPC_PATCH_PE_OFF:#x}")
    print(f"bytes at PE+0xd44: {CPPC_OLD_INSN.hex()} (mov w1, w0) -> {CPPC_NEW_INSN.hex()} (mov w1, #0xa)")
    print(f"full-image diff vs input: {len(out_diffs)} changed bytes "
          f"({len(inner_diffs)} in target outer FFS, 4 in nested payload, 0 outside outer FV)")
    print(f"P0 checks intact: PCCT signature absent; file1 10 RAW sections + SSDT3 "
          f"(sha256 {sha256(secs1[9]['payload'])}); file2 SSDT1+SSDT2 "
          f"(sha256 {sha256(secs2[0]['payload'])} / {sha256(secs2[1]['payload'])})")
    print(f"other nested files: {NESTED_FV_FILE_COUNT - 1} byte-identical; "
          f"non-target outer bytes and image outside outer FV byte-identical")
    return out_bytes


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("input", type=Path, help="input 16 MiB BIOS image (read-only)")
    parser.add_argument("output", type=Path, help="new output image path (must not exist)")
    args = parser.parse_args(argv)
    try:
        check(args.input.resolve() != args.output.resolve(),
              "refusing to modify input in place (input == output)")
        check(not os.path.lexists(args.output),
              f"refusing to overwrite existing output: {args.output}")
        out = build_image(args.input, args.output)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # Re-check right before creation, then use O_EXCL to make the refusal
        # race-safe.
        check(not os.path.lexists(args.output),
              f"refusing to overwrite existing output: {args.output}")
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(out)
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            try:
                os.unlink(args.output)
            except OSError:
                pass
            raise
    except (PatchError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print("all build and self-verification checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
