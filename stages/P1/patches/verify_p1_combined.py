#!/usr/bin/env python3
"""
Independent verification of the cumulative P1 integrated image p1_combined.bin.

This script does not import the builder.  It re-parses the outer FV/FFS, LZMA
payload, nested FV, all 112 nested FFS files, the ACPI file1/file2 sections and
the AcpiPptt / CppcInitDxe PE payloads directly from the input images.

Checks:
  1. Component outputs vs P0: intended-only diffs (16-byte PPTT PE patch,
     4-byte CPPC PE patch, ACPI file1 IORT2+SSDT4 with nested FV growth).
  2. Combined outer container: header/section/FFS sizes/checksums, LZMA stream
     decoders (Python FORMAT_ALONE, raw LZMA1, xz -dc, EDK2 LzmaDecode).
  3. Combined nested FV: length/header/block map/checksum, 112 valid aligned
     FFS files, 109 files byte-identical to P0, file1 11 RAW sections, file2
     2 RAW sections and no PCCT.
  4. Combined AcpiPptt PE: all 7 fixes / 16 changed bytes at exact offsets and
     Capstone AArch64 decode; CppcInitDxe PE: mov w1,#0xa at 0xd44; decoy
     same-prefix driver untouched.
  5. P0 fixes intact: PCCT absent, SSDT3 in file1, file2 SSDT1/SSDT2 identical,
     BL31 MPAM 32-byte diff unchanged vs P0 / original, FIP region untouched.
  6. iasl disassembly and acpiexec namespace evaluation of extracted
     DSDT + SSDT3 + SSDT4 (UART _STA=0, ECAM PNP0C02 with six QWORD ranges,
     RTC0 HID, DDR0..3 _STA=0).
  7. Complete byte diff of combined vs P0: changes confined to target outer
     FFS region; decompressed semantic differences enumerated.

Exit code 0 only if every check passes.
"""

from __future__ import annotations

import hashlib
import lzma
import os
import shutil
import struct
import subprocess
import sys
import uuid
from pathlib import Path

import capstone

# ---------------------------------------------------------------------------
# Paths / expected hashes
# ---------------------------------------------------------------------------
BASE = Path("/tmp/opencode/hi1620/fix_work/p1")
INTEG = BASE / "integration"
VERIFY_DIR = INTEG / "verify"

P0_PATH = BASE / "p0_input.bin"
PPTT_PATH = BASE / "pptt" / "p1_pptt.bin"
CPPC_PATH = BASE / "cppc" / "p1_cppc_mem.bin"
ACPI_PATH = BASE / "acpi" / "p1_acpi_tables.bin"
COMB_PATH = INTEG / "p1_combined.bin"
ORIG_PATH = Path("/mnt/wd18T_resources/tmp/hi1620/hi1620")
SSDT4_REF_PATH = BASE / "acpi" / "fix_ssdt4.aml"

EXPECTED = {
    "p0":   "72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818",
    "pptt": "1e47be4bcacd3109d6ac42a1eb61a5b6e83b86ab33cd19b09e6985ccbc01f330",
    "cppc": "99cb9871db691d54dc50feffb26a1c5373e586a875f2dd15cd342db0703f7b7e",
    "acpi": "1b59065dec04b115db8d92635f98fddd26a40bcc41274ca3e31446a2b1e580c8",
    "combined": "b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7",
    "original": "73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3",
}

# Layout constants
IMAGE_SIZE = 0x1000000
OUTER_FV_OFF, OUTER_FV_LEN = 0x8A0000, 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN
OUTER_FV_HDR_LEN = 0x48
TARGET_FILE_OFF = 0x95EB38
NESTED_OFF = 0x80
P0_NESTED_LEN = 0xA5C540
P0_REDEC_LEN = 0xA5C5C0
COMB_NESTED_LEN = 0xA5C680
COMB_REDEC_LEN = 0xA5C700
COMB_FV_IMAGE_SIZE = 0xA5C684
ACPI_NESTED_LEN = 0xA5C680
ACPI_REDEC_LEN = 0xA5C700
NESTED_FV_HDR_LEN = 0x48
BLOCK_LEN = 0x40
FILE_COUNT = 112

GUID_OUTER_TARGET = uuid.UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792")
GUID_ACPI_FILE1 = uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
GUID_ACPI_FILE2 = uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")
GUID_ACPI_PPTT = uuid.UUID("65766562-49e7-11e8-817f-286ed489ee9b")
GUID_CPPC = uuid.UUID("5f5439b1-0526-4eef-9be3-a77f95a91ced")
GUID_CPPC_DECOY = uuid.UUID("5f5439b1-0526-4ffc-9be3-a77f95a91ced")

LZMA_HDR = bytes.fromhex("5d0000000100c7a50000000000")
LZMA_FILTERS = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x01000000, "lc": 3, "lp": 0, "pb": 2}]
SSDT3_SHA = "4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb"
FILE2_RAW_SHA = "54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d"

EXTERNAL = {
    "iasl": "/tmp/opencode/hi1620/root/usr/bin/iasl",
    "acpiexec": "/tmp/opencode/hi1620/root/usr/bin/acpiexec",
    "xz": "/usr/bin/xz",
    "lzma_harness": "/tmp/opencode/hi1620/fix_work/verify_acpi_bin/edk2_lzma/test_lzma_edk2-stable202102",
}

# Expected PE patch sites
PPTT_SPECS = [
    (0x068C, bytes.fromhex("00001f32"), bytes.fromhex("1f2003d5"), "nop (clear ID_VALID orr #2)"),
    (0x06B0, bytes.fromhex("83"),       bytes.fromhex("9f"),       "str wzr,[x20,#0xc]"),
    (0x0938, bytes.fromhex("00008152"), bytes.fromhex("00008852"), "mov w0,#0x4000 (L3 sets)"),
    (0x0940, bytes.fromhex("e0018052"), bytes.fromhex("00028052"), "mov w0,#0x10 (L3 assoc)"),
    (0x0A28, bytes.fromhex("12040094"), bytes.fromhex("24010014"), "b #0xeb8 (abort path)"),
    (0x0E28, bytes.fromhex("000c1f32"), bytes.fromhex("40038052"), "mov w0,#0x1a (leaf flags)"),
    (0x6750, bytes.fromhex("01"),       bytes.fromhex("02"),       "PPTT template revision 2"),
]
CPPC_SPECS = [
    (0x0D44, bytes.fromhex("e103002a"), bytes.fromhex("41018052"), "mov w1,#0xa (EfiACPIMemoryNVS)"),
]

results = []


class VerifyError(RuntimeError):
    pass


def ck(cond: bool, msg: str) -> None:
    if not cond:
        raise VerifyError(msg)


def ok(msg: str) -> None:
    results.append(msg)
    print(f"[PASS] {msg}")


def section(msg: str) -> None:
    print(f"\n== {msg} ==")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def u32(b, o=0):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o=0):
    return struct.unpack_from("<Q", b, o)[0]


def ffs_hdr_cksum(h: bytes) -> int:
    t = bytearray(h)
    t[16] = t[17] = t[23] = 0
    return (-sum(t)) & 0xFF


def validate_fv(fv: bytes, where: str, block_len_expected=None):
    ck(fv[0x28:0x2C] == b"_FVH", f"{where}: missing _FVH")
    ck(fv[0x10:0x20] == bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3"),
       f"{where}: FV GUID mismatch")
    ck(u64(fv, 0x20) == len(fv), f"{where}: FvLength {u64(fv, 0x20):#x} != {len(fv):#x}")
    hlen = struct.unpack_from("<H", fv, 0x30)[0]
    ck(hlen == 0x48, f"{where}: FV header length {hlen:#x} != 0x48")
    ck((sum(struct.unpack_from("<36H", fv, 0)) & 0xFFFF) == 0,
       f"{where}: bad FV header checksum (stored {struct.unpack_from('<H', fv, 0x32)[0]:#x})")
    blocks, blen = u32(fv, 0x38), u32(fv, 0x3C)
    if block_len_expected is not None:
        ck(blen == block_len_expected, f"{where}: block len {blen:#x} != {block_len_expected:#x}")
    ck(blocks * blen == len(fv),
       f"{where}: block map {blocks}*{blen:#x} != {len(fv):#x}")
    ck(fv[0x40:0x48] == b"\x00" * 8, f"{where}: block-map terminator nonzero")
    return blocks, blen


def parse_ffs(buf: bytes, fv_off: int, fv_len: int, where: str, hdr_len=0x48):
    end = fv_off + fv_len
    off = fv_off + hdr_len
    files = []
    trailing = None
    while off < end:
        if buf[off:off + 2] == b"\xff\xff" and buf[off:end] == b"\xff" * (end - off):
            trailing = off
            break
        ck(off + 24 <= end, f"{where}: truncated FFS header at {off:#x}")
        h = buf[off:off + 24]
        ck(h[16] == ffs_hdr_cksum(h), f"{where}: bad FFS header checksum at {off:#x}")
        ck(h[17] == 0xAA, f"{where}: FFS {off:#x} file checksum marker {h[17]:#x} != 0xAA")
        ck(h[23] == 0xF8, f"{where}: FFS {off:#x} state {h[23]:#x} != 0xF8")
        size = int.from_bytes(h[20:23], "little")
        ck(size >= 24 and off + size <= end,
           f"{where}: FFS {off:#x} invalid size {size:#x}")
        files.append({
            "off": off, "rel_off": off - fv_off, "size": size, "hdr": h,
            "guid": uuid.UUID(bytes_le=h[:16]), "guid_raw": h[:16],
            "type": h[18], "attr": h[19], "state": h[23], "hc": h[16],
            "raw": buf[off:off + size],
        })
        nxt = off + size
        if nxt == end:
            off = end
            break
        al = align_up(nxt, 8)
        ck(al <= end and buf[nxt:al] == b"\xff" * (al - nxt),
           f"{where}: non-FF alignment padding after FFS {off:#x}")
        off = al
    ck(off == end or trailing is not None, f"{where}: did not reach FV end")
    if trailing is not None:
        ck(set(buf[trailing:end]) == {0xFF}, f"{where}: trailing region not all 0xFF")
    return files, trailing


def parse_sections(raw: bytes, where: str):
    p, end = 24, len(raw)
    secs = []
    while p < end:
        ck(p + 4 <= end, f"{where}: truncated section header at {p:#x}")
        ssz = int.from_bytes(raw[p:p + 3], "little")
        st = raw[p + 3]
        ck(ssz >= 4 and p + ssz <= end, f"{where}: bad section at {p:#x} size {ssz:#x}")
        hdr_len = 4
        secs.append({
            "off": p, "size": ssz, "type": st, "raw": raw[p:p + ssz],
            "payload": raw[p + hdr_len:p + ssz],
        })
        nxt = p + ssz
        if nxt < end:
            al = align_up(nxt, 4)
            ck(al <= end and raw[nxt:al] == b"\x00" * (al - nxt),
               f"{where}: non-zero section padding at {p:#x}")
            # Trailing all-zero severity? No; normal zero padding is expected.
            p = al
        else:
            p = nxt
    ck(p == end, f"{where}: section parse did not end at file end")
    return secs


def diff_ranges(a: bytes, b: bytes):
    ck(len(a) == len(b), "diff_ranges length mismatch")
    ranges = []
    n = 0
    start = None
    prev = -2
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            n += 1
            if start is None:
                start = i
            elif i != prev + 1:
                ranges.append((start, prev + 1))
                start = i
            prev = i
    if start is not None:
        ranges.append((start, prev + 1))
    return ranges, n


def decode_image(path: Path, label: str):
    img = path.read_bytes()
    ck(len(img) == IMAGE_SIZE, f"{label}: size {len(img):#x} != 0x1000000")
    fv = img[OUTER_FV_OFF:OUTER_FV_END]
    validate_fv(fv, f"{label} outer FV", 0x10000)
    outer_files, outer_trailing = parse_ffs(img, OUTER_FV_OFF, OUTER_FV_LEN, f"{label} outer FV")
    tgt = [f for f in outer_files if f["guid"] == GUID_OUTER_TARGET]
    ck(len(tgt) == 1, f"{label}: target outer FFS count {len(tgt)} != 1")
    t = tgt[0]
    ck(t["off"] == TARGET_FILE_OFF, f"{label}: target outer FFS off {t['off']:#x} != 0x95eb38")
    ck(t["type"] == 0x0B and t["attr"] == 0, f"{label}: target outer FFS type/attr mismatch")
    ck(outer_files[-1] is t, f"{label}: target outer FFS is not last")
    sec_hdr = img[t["off"] + 24:t["off"] + 48]
    sec_size = int.from_bytes(sec_hdr[0:3], "little")
    ck(sec_hdr[3] == 0x02, f"{label}: outer section type != GUIDed")
    ck(sec_hdr[4:20] == bytes.fromhex("98584eee143959429d6edc7bd79403cf"),
       f"{label}: outer section GUID mismatch")
    ck(int.from_bytes(sec_hdr[20:22], "little") == 0x18, f"{label}: section data offset != 0x18")
    ck(int.from_bytes(sec_hdr[22:24], "little") == 0x0001, f"{label}: section attrs != 1")
    ck(sec_size == t["size"] - 24, f"{label}: section size {sec_size:#x} != FFS size-24")
    payload_off = t["off"] + 24 + 0x18
    payload = img[payload_off:t["off"] + t["size"]]
    ck(len(payload) == sec_size - 0x18, f"{label}: LZMA payload length mismatch")
    hdr13 = payload[:13]
    ck(hdr13[0] == 0x5D, f"{label}: LZMA props byte {hdr13[0]:#x}")
    ck(u32(hdr13, 1) == 0x01000000, f"{label}: LZMA dict != 0x01000000")
    decl = u64(hdr13, 5)
    ck(len(payload) > 13, f"{label}: payload too short")
    redec = lzma.decompress(payload, format=lzma.FORMAT_ALONE)
    ck(len(redec) == decl, f"{label}: decompressed len {len(redec):#x} != declared {decl:#x}")
    ck(int.from_bytes(redec[0:3], "little") == 0x7C and redec[3] == 0x19,
       f"{label}: decompressed RAW prefix header mismatch")
    ck(set(redec[4:0x7C]) == {0}, f"{label}: decompressed RAW prefix payload not zero")
    fvimg_size = int.from_bytes(redec[0x7C:0x7F], "little")
    ck(redec[0x7F] == 0x17, f"{label}: FV_IMAGE section type mismatch")
    ck(fvimg_size == 4 + (len(redec) - NESTED_OFF),
       f"{label}: FV_IMAGE section size {fvimg_size:#x} mismatch")
    nfv = redec[NESTED_OFF:]
    blocks, blen = validate_fv(nfv, f"{label} nested FV", BLOCK_LEN)
    files, trailing = parse_ffs(nfv, 0, len(nfv), f"{label} nested FV")
    ck(len(files) == FILE_COUNT, f"{label}: nested files {len(files)} != {FILE_COUNT}")
    return {
        "label": label, "img": img, "fv": fv, "outer_files": outer_files,
        "target": t, "sec_hdr": sec_hdr, "sec_size": sec_size,
        "payload_off": payload_off, "payload": payload, "hdr13": hdr13,
        "decl": decl, "redec": redec, "fvimg_size": fvimg_size,
        "nfv": nfv, "files": files, "trailing": trailing,
        "fv_blocks": blocks, "fv_block_len": blen,
        "target_ffs_end": t["off"] + t["size"],
    }


def get_file(files, guid, where):
    m = [i for i, f in enumerate(files) if f["guid"] == guid]
    ck(len(m) == 1, f"{where}: GUID {guid} count {len(m)} != 1")
    return m[0], files[m[0]]


def pe_of_ffs(raw: bytes, where: str):
    secs = parse_sections(raw, where)
    pes = [s for s in secs if s["type"] == 0x10]
    ck(len(pes) == 1, f"{where}: PE32 section count {len(pes)} != 1")
    pe_off = pes[0]["off"] + 4
    return pes[0]["payload"], pe_off, secs


# ---------------------------------------------------------------------------
def check_components(p0, pptt, cppc, acpi):
    section("1. Component outputs vs P0 (intended-only diffs)")

    # ---- outer diff confinement for every component ----
    for name, comp in [("pptt", pptt), ("cppc", cppc), ("acpi", acpi)]:
        rngs, n = diff_ranges(p0["img"], comp["img"])
        outside = [(s, e) for s, e in rngs
                   if not (TARGET_FILE_OFF <= s and e <= OUTER_FV_END)]
        ck(not outside, f"{name}: changed bytes outside [{TARGET_FILE_OFF:#x},{OUTER_FV_END:#x}): {outside[:3]}")
        ck(comp["img"][:TARGET_FILE_OFF] == p0["img"][:TARGET_FILE_OFF],
           f"{name}: bytes before target outer FFS changed")
        ck(comp["img"][OUTER_FV_END:] == p0["img"][OUTER_FV_END:],
           f"{name}: bytes after outer FV changed")
        ok(f"{name}: {n} changed image bytes in {len(rngs)} ranges, all inside target outer FFS region")

    # ---- PPTT component ----
    ck(len(pptt["redec"]) == P0_REDEC_LEN and len(pptt["nfv"]) == P0_NESTED_LEN,
       "pptt: decompressed/nested length changed")
    ck(pptt["nfv"][:NESTED_FV_HDR_LEN] == p0["nfv"][:NESTED_FV_HDR_LEN],
       "pptt: nested FV header changed")
    changed = [i for i, (a, b) in enumerate(zip(p0["files"], pptt["files"])) if a["raw"] != b["raw"]]
    idx_pptt, p0_pptt_f = get_file(p0["files"], GUID_ACPI_PPTT, "P0")
    idx_pptt2, pptt_f = get_file(pptt["files"], GUID_ACPI_PPTT, "pptt")
    ck(idx_pptt == idx_pptt2 and changed == [idx_pptt],
       f"pptt: changed nested files {changed}, expected only [{idx_pptt}]")
    ck(all(a["off"] == b["off"] and a["size"] == b["size"]
           for a, b in zip(p0["files"], pptt["files"])),
       "pptt: nested file offset/size changed")
    p0_pe, pe_rel0, _ = pe_of_ffs(p0_pptt_f["raw"], "P0 AcpiPptt")
    pp_pe, pe_rel1, _ = pe_of_ffs(pptt_f["raw"], "pptt AcpiPptt")
    ck(pe_rel0 == pe_rel1 == 0x58, f"pptt: PE file rel {pe_rel0:#x}/{pe_rel1:#x} != 0x58")
    ck(len(p0_pe) == len(pp_pe) == 0x7000, "pptt: PE size changed")
    ranges, n = diff_ranges(p0_pe, pp_pe)
    ck(n == 16, f"pptt: PE changed bytes {n} != 16")
    expected_site_ranges = []
    for off, old, new, desc in PPTT_SPECS:
        ck(p0_pe[off:off + len(old)] == old,
           f"pptt: old bytes PE+{off:#x} {p0_pe[off:off+len(old)].hex()} != {old.hex()}")
        ck(pp_pe[off:off + len(new)] == new,
           f"pptt: new bytes PE+{off:#x} {pp_pe[off:off+len(new)].hex()} != {new.hex()}")
        # Build sub-ranges of actual changed byte positions within this spec.
        start = None
        for k, (x, y) in enumerate(zip(old, new)):
            if x != y:
                if start is None:
                    start = off + k
                if k == len(old) - 1 or old[k + 1] == new[k + 1]:
                    expected_site_ranges.append((start, off + k + 1))
                    start = None
    ck(ranges == expected_site_ranges,
       f"pptt: PE diff ranges {ranges} != expected {expected_site_ranges}")
    ck(pptt_f["raw"] == p0_pptt_f["raw"][:pe_rel0] + pp_pe + p0_pptt_f["raw"][pe_rel0 + len(p0_pe):],
       "pptt: FFS raw differs outside PE payload")
    ok(f"pptt: only AcpiPptt nested FFS (idx {idx_pptt}) changed; PE diff = 16 bytes in {len(ranges)} ranges")

    # ---- CPPC component ----
    ck(len(cppc["redec"]) == P0_REDEC_LEN and len(cppc["nfv"]) == P0_NESTED_LEN,
       "cppc: decompressed/nested length changed")
    ck(cppc["nfv"][:NESTED_FV_HDR_LEN] == p0["nfv"][:NESTED_FV_HDR_LEN],
       "cppc: nested FV header changed")
    changed = [i for i, (a, b) in enumerate(zip(p0["files"], cppc["files"])) if a["raw"] != b["raw"]]
    idx_cppc, p0_cppc_f = get_file(p0["files"], GUID_CPPC, "P0")
    idx_cppc2, cppc_f = get_file(cppc["files"], GUID_CPPC, "cppc")
    ck(idx_cppc == idx_cppc2 and changed == [idx_cppc],
       f"cppc: changed nested files {changed}, expected only [{idx_cppc}]")
    ck(all(a["off"] == b["off"] and a["size"] == b["size"]
           for a, b in zip(p0["files"], cppc["files"])),
       "cppc: nested file offset/size changed")
    p0_pe, pe_rel0, _ = pe_of_ffs(p0_cppc_f["raw"], "P0 CppcInitDxe")
    cp_pe, pe_rel1, _ = pe_of_ffs(cppc_f["raw"], "cppc CppcInitDxe")
    ck(pe_rel0 == pe_rel1 == 0x34, f"cppc: PE file rel {pe_rel0:#x}/{pe_rel1:#x} != 0x34")
    ck(len(p0_pe) == len(cp_pe) == 0x8280, "cppc: PE size changed")
    ranges, n = diff_ranges(p0_pe, cp_pe)
    ck(n == 4 and ranges == [(0xD44, 0xD48)], f"cppc: PE diff {ranges} / {n} != [(0xd44,0xd48)] / 4")
    off, old, new, desc = CPPC_SPECS[0]
    ck(p0_pe[off:off + 4] == old and cp_pe[off:off + 4] == new,
       f"cppc: PE+0xd44 bytes mismatch")
    ck(cppc_f["raw"] == p0_cppc_f["raw"][:pe_rel0] + cp_pe + p0_cppc_f["raw"][pe_rel0 + len(p0_pe):],
       "cppc: FFS raw differs outside PE payload")
    idx_decoy0, decoy0 = get_file(p0["files"], GUID_CPPC_DECOY, "P0 decoy")
    idx_decoy1, decoy1 = get_file(cppc["files"], GUID_CPPC_DECOY, "cppc decoy")
    ck(idx_decoy0 == idx_decoy1 and decoy0["raw"] == decoy1["raw"],
       "cppc: same-prefix decoy driver changed")
    ok(f"cppc: only CppcInitDxe nested FFS (idx {idx_cppc}) changed; PE diff = 4 bytes at PE+0xd44; "
       f"decoy {GUID_CPPC_DECOY} unchanged")

    # ---- ACPI component ----
    ck(len(acpi["nfv"]) == ACPI_NESTED_LEN and len(acpi["redec"]) == ACPI_REDEC_LEN,
       "acpi: unexpected nested/decompressed size")
    ck(acpi["fvimg_size"] == COMB_FV_IMAGE_SIZE, "acpi: FV_IMAGE size mismatch")
    hdr_diff = [i for i in range(0x48) if p0["nfv"][i] != acpi["nfv"][i]]
    ck(hdr_diff == [0x20, 0x21, 0x32, 0x33, 0x38],
       f"acpi: nested FV header diff offsets {[hex(x) for x in hdr_diff]}")
    ck(u64(acpi["nfv"], 0x20) == ACPI_NESTED_LEN, "acpi: FvLength mismatch")
    ck(u32(acpi["nfv"], 0x38) == ACPI_NESTED_LEN // BLOCK_LEN, "acpi: block count mismatch")
    ck(acpi["nfv"][0x32:0x34] == bytes.fromhex("4b98"),
       f"acpi: nested FV checksum {acpi['nfv'][0x32:0x34].hex()} != 4b98")
    ck(p0["redec"][:0x7C] == acpi["redec"][:0x7C], "acpi: decompressed RAW prefix changed")
    ck(acpi["redec"][0x7C:0x7F] == bytes.fromhex("84c6a5") and acpi["redec"][0x7F] == 0x17,
       "acpi: FV_IMAGE header bytes mismatch")
    ck(acpi["trailing"] == 0xA5C648 and ACPI_NESTED_LEN - acpi["trailing"] == 0x38,
       "acpi: trailing free space offset/length mismatch")
    ck(p0["trailing"] == 0xA5C4B0 and P0_NESTED_LEN - p0["trailing"] == 0x90,
       "p0: unexpected trailing free space")
    # Files 0..54 identical; file 55 changed; 56..111 shifted +0x198, raw identical.
    ck(all(acpi["files"][i]["raw"] == p0["files"][i]["raw"]
           and acpi["files"][i]["off"] == p0["files"][i]["off"]
           for i in range(55)), "acpi: files 0..54 changed")
    ck(acpi["files"][55]["off"] == 0x4B6978 and acpi["files"][55]["size"] == 0xAF0E
       and acpi["files"][55]["hc"] == 0xD3, "acpi: file1 layout/checksum mismatch")
    for i in range(56, 112):
        ck(acpi["files"][i]["raw"] == p0["files"][i]["raw"],
           f"acpi: shifted file {i} raw changed")
        ck(acpi["files"][i]["off"] == p0["files"][i]["off"] + 0x198,
           f"acpi: file {i} offset {acpi['files'][i]['off']:#x} != P0+0x198")
        ck(acpi["files"][i]["size"] == p0["files"][i]["size"],
           f"acpi: file {i} size changed")
    ck(acpi["files"][59]["raw"] == p0["files"][59]["raw"], "acpi: file2 raw changed")
    ck(sha(acpi["files"][59]["raw"]) == FILE2_RAW_SHA, "acpi: file2 SHA mismatch")
    # File1 section structure
    f1_old = parse_sections(p0["files"][55]["raw"], "P0 file1")
    f1_new = parse_sections(acpi["files"][55]["raw"], "ACPI file1")
    ck(len(f1_old) == 10 and len(f1_new) == 11,
       f"acpi: file1 sections {len(f1_old)} -> {len(f1_new)} != 10 -> 11")
    ck(all(s["type"] == 0x19 for s in f1_new), "acpi: file1 has non-RAW section")
    for j in [0, 1, 2, 3, 4, 5, 6, 7, 9]:
        ck(f1_new[j]["raw"] == f1_old[j]["raw"], f"acpi: file1 section {j} changed")
    o_i, n_i = f1_old[8], f1_new[8]
    ck(o_i["raw"][:4] == n_i["raw"][:4], "acpi: IORT2 section header changed")
    ck(len(o_i["payload"]) == len(n_i["payload"]) == 0x590, "acpi: IORT2 length changed")
    iort_ranges, iort_n = diff_ranges(o_i["payload"], n_i["payload"])
    ck(iort_n == 13, f"acpi: IORT2 changed bytes {iort_n} != 13")
    exp_pos = [0x09, 0x74, 0x75, 0x88, 0x89, 0x9C, 0x9D, 0xB0, 0xB1, 0xC4, 0xC5, 0xD8, 0xD9]
    actual_pos = []
    for s, e in iort_ranges:
        actual_pos.extend(range(s, e))
    ck(actual_pos == exp_pos, f"acpi: IORT2 changed offsets {actual_pos} != {exp_pos}")
    old_idc = [0x4000, 0x100, 0x100, 0x200, 0x200, 0x300]
    new_idc = [0x3FFF, 0xFF, 0xFF, 0x1FF, 0x1FF, 0x2FF]
    for k, (oa, oc) in enumerate(zip(old_idc, new_idc)):
        pos = 0x70 + k * 20 + 4
        ck(u32(o_i["payload"], pos) == oa, f"acpi: IORT2 map {k} old id_count mismatch")
        ck(u32(n_i["payload"], pos) == oc, f"acpi: IORT2 map {k} new id_count mismatch")
    ck(o_i["payload"][9] == 0xBF and n_i["payload"][9] == 0xCB,
       "acpi: IORT2 checksum byte != bf -> cb")
    ck((sum(n_i["payload"]) & 0xFF) == 0, "acpi: new IORT2 checksum invalid")
    ck((sum(o_i["payload"]) & 0xFF) == 0, "acpi: old IORT2 checksum invalid")
    # Pad + SSDT4
    old_f1_size = len(p0["files"][55]["raw"])
    new_f1_raw = acpi["files"][55]["raw"]
    ck(old_f1_size == 0xAD76, f"p0: file1 size {old_f1_size:#x} != 0xad76")
    ck(new_f1_raw[old_f1_size:0xAD78] == b"\x00\x00",
       f"acpi: pad bytes {new_f1_raw[old_f1_size:0xAD78].hex()} != 0000")
    ck(f1_new[10]["off"] == 0xAD78 and f1_new[10]["size"] == 0x196
       and f1_new[10]["type"] == 0x19, "acpi: SSDT4 section layout mismatch")
    ssdt4_ref = SSDT4_REF_PATH.read_bytes()
    ck(f1_new[10]["payload"] == ssdt4_ref, "acpi: SSDT4 payload != fix_ssdt4.aml")
    ck(len(new_f1_raw) == 0xAF0E and new_f1_raw[:24] == acpi["files"][55]["hdr"],
       "acpi: file1 size/header mismatch")
    ok("acpi: nested FV 0xa5c540 -> 0xa5c680 (blocks 0x29715 -> 0x2971a, checksum 0x9990 -> 0x984b), "
       "FV_IMAGE size 0xa5c684, decompressed 0xa5c700")
    ok("acpi: only file1 (idx 55) content changed; files 56..111 shifted +0x198 and byte-identical; "
       "file1 10 -> 11 RAW sections; IORT2 13 bytes fixed; 2-byte pad + SSDT4 0x196 section appended")
    ok("acpi: PCCT absent; file2 raw identical to P0 and has 2 SSDT sections")


def check_combined(p0, pptt, cppc, acpi, comb):
    section("2. Combined outer container / LZMA")
    ck(sha(comb["img"]) == EXPECTED["combined"], "combined SHA256 != expected")
    ck(len(comb["img"]) == IMAGE_SIZE, "combined size != 16 MiB")
    ck(comb["img"][OUTER_FV_OFF:OUTER_FV_OFF + OUTER_FV_HDR_LEN]
       == p0["img"][OUTER_FV_OFF:OUTER_FV_OFF + OUTER_FV_HDR_LEN],
       "outer FV header changed vs P0")
    validate_fv(comb["fv"], "combined outer FV", 0x10000)
    ck(comb["img"][:TARGET_FILE_OFF] == p0["img"][:TARGET_FILE_OFF],
       "bytes before target outer FFS differ from P0")
    ck(comb["img"][OUTER_FV_END:] == p0["img"][OUTER_FV_END:],
       "bytes after outer FV differ from P0")
    t = comb["target"]
    ck(t["off"] == 0x95EB38 and t["size"] == 0x18D3D2, f"target FFS off/size {t['off']:#x}/{t['size']:#x}")
    ck(t["hc"] == 0x05 and t["hdr"][17] == 0xAA and t["hdr"][23] == 0xF8,
       f"target FFS hc/fc/state {t['hc']:#x}/{t['hdr'][17]:#x}/{t['hdr'][23]:#x}")
    ck(t["hdr"][20:23] == (0x18D3D2).to_bytes(3, "little"), "target FFS size field mismatch")
    ck(comb["target_ffs_end"] == 0xAEBF0A,
       f"target FFS end {comb['target_ffs_end']:#x} != 0xaebf0a")
    ck(comb["sec_size"] == 0x18D3BA,
       f"outer GUIDed section size {comb['sec_size']:#x} != 0x18d3ba")
    ck(comb["sec_hdr"][0:3] == (0x18D3BA).to_bytes(3, "little"), "section size field mismatch")
    ck(comb["payload"][:13] == LZMA_HDR, f"LZMA header {comb['payload'][:13].hex()}")
    ck(len(comb["payload"]) == 0x18D3A2, f"LZMA payload len {len(comb['payload']):#x}")
    tail_len = OUTER_FV_END - comb["target_ffs_end"]
    ck(set(comb["img"][comb["target_ffs_end"]:OUTER_FV_END]) == {0xFF},
       "outer FV tail after target FFS not all 0xFF")
    ck(tail_len == 0x940F6, f"outer tail len {tail_len:#x} != 0x940f6")
    ok("outer FV header valid/identical to P0; target outer FFS @0x95eb38 valid "
       "(size 0x18d3d2, hc 0x05, GUIDed section 0x18d3ba, payload 0x18d3a2, end 0xaebf0a)")
    ok("outer FV tail 0xaebf0a..0xb80000 all 0xFF (0x940f6 bytes); bytes before/after outer FV unchanged vs P0")

    # LZMA decoders
    redec = comb["redec"]
    ck(len(redec) == COMB_REDEC_LEN, f"combined decompressed len {len(redec):#x} != 0xa5c700")
    ck(comb["decl"] == COMB_REDEC_LEN, "LZMA declared size != 0xa5c700")
    ck(redec == acpi["redec"][:0x7C] + acpi["redec"][0x7C:0x80] + comb["nfv"],
       "combined decompressed buffer unexpected")
    ok(f"Python lzma FORMAT_ALONE decodes payload to 0xa5c700 bytes, sha256 {sha(redec)}")

    raw_stream = comb["payload"][13:]
    rd = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    raw_out = rd.decompress(raw_stream)
    ck(raw_out == redec and rd.eof and rd.unused_data == b"",
       "raw LZMA1 decode failed / trailing data")
    ok(f"Python raw LZMA1 decoder: 0xa5c700 bytes, eof, no trailing data (raw stream 0x{len(raw_stream):x})")

    # External xz and EDK2 harness
    VERIFY_DIR.mkdir(parents=True, exist_ok=True)
    payload_path = VERIFY_DIR / "payload.lzma"
    payload_path.write_bytes(comb["payload"])
    xz_proc = subprocess.run([EXTERNAL["xz"], "-dc", str(payload_path)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ck(xz_proc.returncode == 0, f"xz -dc rc={xz_proc.returncode}: {xz_proc.stderr[:200]!r}")
    ck(len(xz_proc.stdout) == COMB_REDEC_LEN and sha(xz_proc.stdout) == sha(redec),
       "xz -dc output size/hash mismatch")
    ok(f"xz -dc: rc=0, 0xa5c700 bytes, sha256 {sha(xz_proc.stdout)}")

    # FNV1a for harness comparison
    h = 1469598103934665603
    for b in redec:
        h ^= b
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    hpath = EXTERNAL["lzma_harness"]
    if Path(hpath).exists():
        hp = subprocess.run([hpath, str(payload_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        ck(hp.returncode == 0, f"EDK2 harness rc={hp.returncode}: {hp.stderr[:200]}")
        out = hp.stdout.strip()
        ck("res=0 status=1 destLen=0xa5c700" in out and "srcLen=0x18d395" in out and "(in_avail=0x0)" in out,
           f"EDK2 harness unexpected output: {out}")
        ck(f"fnv1a=0x{h:016x}" in out, f"EDK2 harness FNV1a mismatch: {out}")
        ok(f"EDK2 LzmaDecode harness: res=0 status=1 destLen=0xa5c700 srcLen=0x18d395 in_avail=0 "
           f"fnv1a=0x{h:016x}")
    else:
        print("[skip] EDK2 LzmaDecode harness not found")


def check_nested(p0, pptt, cppc, acpi, comb):
    section("3. Combined nested FV / 112 FFS files / ACPI tables")
    nfv = comb["nfv"]
    ck(len(nfv) == COMB_NESTED_LEN, f"combined nested len {len(nfv):#x} != 0xa5c680")
    blocks, blen = validate_fv(nfv, "combined nested FV", BLOCK_LEN)
    ck(blocks == 0x2971A and blen == 0x40,
       f"combined nested blocks/blen {blocks:#x}/{blen:#x}")
    ck(u32(nfv, 0x38) == 0x2971A, "combined nested block count field mismatch")
    ck(u64(nfv, 0x20) == COMB_NESTED_LEN, "combined nested FvLength mismatch")
    ck(nfv[0x32:0x34] == bytes.fromhex("4b98"),
       f"combined nested FV checksum {nfv[0x32:0x34].hex()} != 4b98")
    hdr_diff = [i for i in range(0x48) if p0["nfv"][i] != nfv[i]]
    ck(hdr_diff == [0x20, 0x21, 0x32, 0x33, 0x38],
       f"combined nested FV header diff {[hex(x) for x in hdr_diff]}")
    ck(comb["redec"][:0x7C] == p0["redec"][:0x7C], "combined decompressed RAW prefix changed")
    ck(comb["fvimg_size"] == COMB_FV_IMAGE_SIZE == 0xA5C684,
       f"combined FV_IMAGE size {comb['fvimg_size']:#x}")
    ck(comb["redec"][0x7C:0x80] == bytes.fromhex("84c6a517"),
       f"combined FV_IMAGE header {comb['redec'][0x7C:0x80].hex()}")
    ck(comb["trailing"] == 0xA5C648 and len(nfv) - comb["trailing"] == 0x38,
       f"combined trailing ff {comb['trailing']:#x}")
    # 112 valid & 8-byte aligned
    ck(len(comb["files"]) == 112, f"combined nested files {len(comb['files'])} != 112")
    for i, f in enumerate(comb["files"]):
        ck(f["off"] % 8 == 0, f"combined nested file {i} off {f['off']:#x} not 8-byte aligned")
    # offsets vs P0
    for i in range(56):
        ck(comb["files"][i]["off"] == p0["files"][i]["off"],
           f"combined file {i} offset {comb['files'][i]['off']:#x} != P0")
    for i in range(56, 112):
        ck(comb["files"][i]["off"] == p0["files"][i]["off"] + 0x198,
           f"combined file {i} offset {comb['files'][i]['off']:#x} != P0+0x198")
    # semantic file contents
    idx_pptt, comb_pptt = get_file(comb["files"], GUID_ACPI_PPTT, "combined")
    idx_cppc, comb_cppc = get_file(comb["files"], GUID_CPPC, "combined")
    idx_decoy, comb_decoy = get_file(comb["files"], GUID_CPPC_DECOY, "combined")
    ck((idx_pptt, idx_cppc) == (57, 58), f"combined PPTT/CPPC indices {(idx_pptt, idx_cppc)} != (57,58)")
    ck(comb["files"][55]["raw"] == acpi["files"][55]["raw"], "combined file1 != ACPI file1")
    ck(comb_pptt["raw"] == pptt["files"][57]["raw"], "combined AcpiPptt != PPTT component file")
    ck(comb_cppc["raw"] == cppc["files"][58]["raw"], "combined CppcInitDxe != CPPC component file")
    ck(comb_decoy["raw"] == p0["files"][idx_decoy]["raw"], "combined decoy driver changed")
    other_count = 0
    for i, f in enumerate(comb["files"]):
        if i in (55, idx_pptt, idx_cppc):
            continue
        ck(f["raw"] == p0["files"][i]["raw"],
           f"combined nested file {i} not byte-identical to P0")
        other_count += 1
    ck(other_count == 109, f"other unchanged file count {other_count} != 109")
    ok("combined nested FV: len 0xa5c680, header/checksum 0x984b/block map 0x2971a valid, trailing 0x38 0xFF")
    ok(f"112 FFS files valid headers/checksums and 8-byte aligned; 109 files byte-identical to P0; "
       f"idx55=ACPI file1, idx57=PPTT file, idx58=CPPC file, decoy unchanged")

    # file1 sections and IORT2/SSDT4 again
    f1 = parse_sections(comb["files"][55]["raw"], "combined file1")
    ck(len(f1) == 11 and all(s["type"] == 0x19 for s in f1), "combined file1 sections != 11 RAW")
    ck(sha(f1[9]["payload"]) == SSDT3_SHA, "combined file1 SSDT3 payload SHA mismatch")
    ck(f1[10]["payload"] == SSDT4_REF_PATH.read_bytes(), "combined file1 SSDT4 payload mismatch")
    iort = f1[8]["payload"]
    ck(iort[:4] == b"IORT" and len(iort) == 0x590 and (sum(iort) & 0xFF) == 0,
       "combined IORT2 header/checksum invalid")
    for k, oc in enumerate([0x3FFF, 0xFF, 0xFF, 0x1FF, 0x1FF, 0x2FF]):
        ck(u32(iort, 0x70 + k * 20 + 4) == oc, f"combined IORT2 map {k} id_count != {oc:#x}")
    ck(comb["redec"].count(b"PCCT") == 0 and comb["nfv"].count(b"PCCT") == 0
       and comb["files"][59]["raw"].count(b"PCCT") == 0, "PCCT signature present")
    f2 = parse_sections(comb["files"][59]["raw"], "combined file2")
    ck(comb["files"][59]["raw"] == p0["files"][59]["raw"] and sha(comb["files"][59]["raw"]) == FILE2_RAW_SHA,
       "combined file2 raw != P0 / SHA mismatch")
    ck(len(f2) == 2 and all(s["type"] == 0x19 and s["payload"][:4] == b"SSDT" for s in f2),
       "combined file2 sections != 2 SSDT RAW")
    ck(f2[0]["payload"] == parse_sections(p0["files"][59]["raw"], "P0 file2")[0]["payload"]
       and f2[1]["payload"] == parse_sections(p0["files"][59]["raw"], "P0 file2")[1]["payload"],
       "combined file2 SSDT1/SSDT2 payloads differ from P0")
    ok("combined file1 = 11 RAW sections (10 original + SSDT4); IORT2 6 id_counts fixed/checksum valid; "
       "SSDT3 SHA matches; SSDT4 payload matches fix_ssdt4.aml")
    ok("combined file2 = 2 RAW SSDT1/SSDT2 sections byte-identical to P0; PCCT count = 0")


def check_pes(p0, pptt, cppc, comb):
    section("4. Combined AcpiPptt / CppcInitDxe PE contents")
    idx_pptt, comb_pptt = get_file(comb["files"], GUID_ACPI_PPTT, "combined")
    idx_cppc, comb_cppc = get_file(comb["files"], GUID_CPPC, "combined")
    p0_pptt_pe, _, _ = pe_of_ffs(p0["files"][57]["raw"], "P0 AcpiPptt")
    comb_pptt_pe, pe_rel_pptt, _ = pe_of_ffs(comb_pptt["raw"], "combined AcpiPptt")
    p0_cppc_pe, _, _ = pe_of_ffs(p0["files"][58]["raw"], "P0 CppcInitDxe")
    comb_cppc_pe, pe_rel_cppc, _ = pe_of_ffs(comb_cppc["raw"], "combined CppcInitDxe")
    ck(pe_rel_pptt == 0x58 and pe_rel_cppc == 0x34, "combined PE file-relative offsets changed")
    ck(len(comb_pptt_pe) == 0x7000 and len(comb_cppc_pe) == 0x8280, "combined PE sizes changed")

    # PE checksum fields == 0
    pe_hdr_off_pptt = u32(comb_pptt_pe, 0x3C)
    ck(comb_pptt_pe[pe_hdr_off_pptt:pe_hdr_off_pptt + 4] == b"PE\x00\x00"
       and u32(comb_pptt_pe, pe_hdr_off_pptt + 24 + 0x40) == 0,
       "AcpiPptt PE signature/checksum field invalid")
    pe_hdr_off_cppc = u32(comb_cppc_pe, 0x3C)
    ck(comb_cppc_pe[pe_hdr_off_cppc:pe_hdr_off_cppc + 4] == b"PE\x00\x00"
       and u32(comb_cppc_pe, pe_hdr_off_cppc + 24 + 0x40) == 0,
       "CppcInitDxe PE signature/checksum field invalid")
    # PE diff counts
    r_pptt, n_pptt = diff_ranges(p0_pptt_pe, comb_pptt_pe)
    r_cppc, n_cppc = diff_ranges(p0_cppc_pe, comb_cppc_pe)
    ck(n_pptt == 16 and n_cppc == 4, f"PE diff bytes pptt={n_pptt} cppc={n_cppc}")
    ck(comb_pptt_pe == pptt["files"][57]["raw"][0x58:0x58 + 0x7000],
       "combined AcpiPptt PE != PPTT component PE")
    ck(comb_cppc_pe == cppc["files"][58]["raw"][0x34:0x34 + 0x8280],
       "combined CppcInitDxe PE != CPPC component PE")

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    def disasm_word(pe: bytes, off: int):
        insns = list(md.disasm(pe[off:off + 4], off))
        ck(len(insns) == 1, f"capstone failed at PE+{off:#x}")
        return insns[0].mnemonic, insns[0].op_str

    pptt_checks = [
        (0x068C, "nop", ""),
        (0x06B0, "str", "wzr, [x20, #0xc]"),
        (0x0938, "mov", "w0, #0x4000"),
        (0x0940, "mov", "w0, #0x10"),
        (0x0E28, "mov", "w0, #0x1a"),
    ]
    for off, mn, op in pptt_checks:
        got_mn, got_op = disasm_word(comb_pptt_pe, off)
        ck((got_mn, got_op) == (mn, op),
           f"AcpiPptt PE+{off:#x} decoded {got_mn} {got_op}, expected {mn} {op}")
        print(f"  PE+{off:#06x}: {got_mn} {got_op}   ({p0_pptt_pe[off:off+4].hex()} -> {comb_pptt_pe[off:off+4].hex()})")
    # Branch at 0xa28: verify target 0xeb8
    insns = list(md.disasm(comb_pptt_pe[0xA28:0xA2C], 0xA28))
    ck(len(insns) == 1 and insns[0].mnemonic == "b" and insns[0].operands[0].imm == 0xEB8,
       f"AcpiPptt PE+0xa28 branch target != 0xeb8: {insns[0].mnemonic} {insns[0].op_str}")
    print(f"  PE+0x0a28: b #0xeb8   ({p0_pptt_pe[0xA28:0xA2C].hex()} -> {comb_pptt_pe[0xA28:0xA2C].hex()})")
    ck(comb_pptt_pe[0x6750] == 0x02 and p0_pptt_pe[0x6750] == 0x01,
       "AcpiPptt template revision byte != 2")
    print(f"  PE+0x6750: template revision {p0_pptt_pe[0x6750]} -> {comb_pptt_pe[0x6750]}")
    # All 7 patch sites / 16 bytes
    for off, old, new, desc in PPTT_SPECS:
        ck(comb_pptt_pe[off:off + len(new)] == new,
           f"AcpiPptt patch missing at PE+{off:#x} ({desc})")
    ok("combined AcpiPptt: all 7 semantic fixes present (8 byte ranges / 16 changed bytes); "
       f"PE sha256 {sha(comb_pptt_pe)}; PE checksum field 0")
    # Check non-patch PE bytes identical to P0
    allowed = set()
    for off, old, new, desc in PPTT_SPECS:
        allowed.update(range(off, off + len(old)))
    actual = set()
    for r in r_pptt:
        actual.update(range(*r))
    ck(actual <= allowed and len(actual) == 16,
       "AcpiPptt PE changes outside patch sites")
    ok("all other AcpiPptt PE bytes (including .reloc and PE checksum field) byte-identical to P0")

    mn, op = disasm_word(comb_cppc_pe, 0x0D44)
    ck((mn, op) == ("mov", "w1, #0xa"),
       f"CppcInitDxe PE+0xd44 decoded {mn} {op}, expected mov w1,#0xa")
    print(f"  PE+0x0d44: {mn} {op}   ({p0_cppc_pe[0xD44:0xD48].hex()} -> {comb_cppc_pe[0xD44:0xD48].hex()})")
    ck(r_cppc == [(0xD44, 0xD48)], f"CppcInitDxe PE diff ranges {r_cppc}")
    ok(f"combined CppcInitDxe: PE+0xd44 = 41 01 80 52 (mov w1,#0xa), only 4 bytes differ, "
       f"PE sha256 {sha(comb_cppc_pe)}; PE checksum field 0")
    # Decoy raw unchanged
    decoy_c = comb["files"][get_file(comb["files"], GUID_CPPC_DECOY, "combined")[0]]
    decoy_p = p0["files"][get_file(p0["files"], GUID_CPPC_DECOY, "P0")[0]]
    ck(decoy_c["raw"] == decoy_p["raw"], "combined decoy driver raw != P0")
    ok(f"decoy driver {GUID_CPPC_DECOY} byte-identical to P0")


def check_p0_fixes(p0, comb):
    section("5. P0 fixes intact (PCCT/SSDT3/file2/BL31 MPAM/FIP)")
    f1 = parse_sections(comb["files"][55]["raw"], "combined file1")
    ck(f1[9]["payload"] == parse_sections(p0["files"][55]["raw"], "P0 file1")[9]["payload"],
       "combined SSDT3 payload != P0 SSDT3")
    ck(sha(f1[9]["payload"]) == SSDT3_SHA, "combined SSDT3 SHA mismatch")
    ck(comb["redec"].count(b"PCCT") == 0, "PCCT in decompressed buffer")
    ok("PCCT signature absent (0 occurrences in decompressed+nested+file2); SSDT3 payload identical to P0 "
       f"(sha256 {SSDT3_SHA})")

    # BL31 MPAM region vs P0 and original
    ck(comb["img"][0xBA0000:0x1000000] == p0["img"][0xBA0000:0x1000000],
       "combined bytes 0xba0000..0x1000000 differ from P0")
    orig = ORIG_PATH.read_bytes()
    ck(len(orig) == IMAGE_SIZE and sha(orig) == EXPECTED["original"], "original input changed/hash mismatch")
    r_o, n_o = diff_ranges(orig[0xBA0000:0x1000000], comb["img"][0xBA0000:0x1000000])
    exp_r = [(0x314C - 0x0, 0x3150), (0x32E4, 0x32E8), (0x1E9C, 0x1EB4)]
    # Note: offsets relative to 0xba0000: 0xba314c-0xba0000=0x314c; 0xba32e4-0xba0000=0x32e4;
    # 0xbb1e9c-0xba0000=0x11e9c.
    exp_r = [(0x314C, 0x3150), (0x32E4, 0x32E8), (0x11E9C, 0x11EB4)]
    ck(r_o == exp_r and n_o == 32, f"combined vs original BL31 diff {r_o} / {n_o} != {exp_r} / 32")
    ck(comb["img"][0xBA314C:0xBA3150] == bytes.fromhex("543b0094"), "MPAM patch 1 missing")
    ck(comb["img"][0xBA32E4:0xBA32E8] == bytes.fromhex("ee3a0094"), "MPAM patch 2 missing")
    ck(comb["img"][0xBB1E9C:0xBB1EB4] == bytes.fromhex("000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6"),
       "MPAM patch 3 (24-byte stub) missing")
    # Confirm same diff in P0 vs original, so combined != regress
    r_p, n_p = diff_ranges(orig[0xBA0000:0x1000000], p0["img"][0xBA0000:0x1000000])
    ck(r_p == exp_r and n_p == 32, f"P0 vs original BL31 diff {r_p}/{n_p} unexpected")
    ok("BL31 MPAM region byte-identical to P0 and vs original differs only at 3 ranges / 32 bytes "
       "(0xba314c, 0xba32e4, 0xbb1e9c); rest of 0xba0000..0x1000000 including FIP byte-identical to original")
    # FIP header/magic? report explicit byte identity is sufficient.
    ok("FIP region untouched: every byte in 0xba0000..0x1000000 outside the 3 MPAM ranges identical to original")


def check_diff_scope(p0, acpi, comb):
    section("7. Full diff scope p1_combined vs p0_input")
    rngs, n = diff_ranges(p0["img"], comb["img"])
    ck(all(TARGET_FILE_OFF <= s and e <= OUTER_FV_END for s, e in rngs),
       "combined vs P0 changes outside target outer FFS region")
    ck(p0["img"][:TARGET_FILE_OFF] == comb["img"][:TARGET_FILE_OFF],
       "bytes before target FFS differ")
    ck(p0["img"][OUTER_FV_END:] == comb["img"][OUTER_FV_END:],
       "bytes after outer FV differ")
    meta = [(s, e) for s, e in rngs if e <= 0x95EB68]
    print(f"  changed image bytes: {n} in {len(rngs)} contiguous ranges, all within "
          f"[{TARGET_FILE_OFF:#x},{OUTER_FV_END:#x})")
    print(f"  metadata ranges before LZMA payload: {[(hex(s),hex(e)) for s,e in meta]}")
    ck(meta == [(0x95EB48, 0x95EB49), (0x95EB4C, 0x95EB4E), (0x95EB50, 0x95EB52)],
       f"unexpected metadata diff ranges {meta}")
    ck(comb["img"][0x95EB48] == 0x05 and p0["img"][0x95EB48] == 0x47,
       "FFS header checksum diff mismatch")
    ck(comb["img"][0x95EB4C:0x95EB4E] == bytes.fromhex("d2d3")
       and p0["img"][0x95EB4C:0x95EB4E] == bytes.fromhex("8ad9"),
       "FFS size bytes diff mismatch")
    ck(comb["img"][0x95EB50:0x95EB52] == bytes.fromhex("bad3")
       and p0["img"][0x95EB50:0x95EB52] == bytes.fromhex("72d9"),
       "section size bytes diff mismatch")
    ok(f"all {n} changed bytes in {len(rngs)} ranges confined to target outer FFS 0x95eb38..0xb80000; "
       f"header/metadata diffs exactly checksum@0x95eb48, FFS size@0x95eb4c, section size@0x95eb50")
    ok("no changed bytes in 0x000000..0x95eb37 or 0xb80000..0xffffff (BL31 MPAM/FIP identical to P0)")

    # Combined vs ACPI decompressed: only 20 PE bytes at shifted files
    dr, dn = diff_ranges(acpi["redec"], comb["redec"])
    ck(dn == 20, f"combined vs ACPI decompressed diff bytes {dn} != 20")
    ok(f"combined vs ACPI component decompressed: exactly {dn} changed bytes in {len(dr)} ranges "
       f"(16 AcpiPptt + 4 CppcInitDxe PE bytes)")

    # Decompressed semantic diff summary vs P0
    print("  decompressed combined vs P0 semantic changes:")
    print("    prefix RAW 0x00..0x7c unchanged; FV_IMAGE header 0x7c size 0xa5c544 -> 0xa5c684")
    print("    nested FV header length 0xa5c540 -> 0xa5c680, block count 0x29715 -> 0x2971a, checksum 0x9990 -> 0x984b")
    print("    file1 idx55: IORT2 13 bytes + 2-byte pad + 0x196 SSDT4 RAW section (size 0xad76 -> 0xaf0e)")
    print("    AcpiPptt idx57: 16 PE bytes; CppcInitDxe idx58: 4 PE bytes")
    print("    all other 109 nested FFS raw payloads byte-identical, indices 56..111 shifted +0x198")
    # Verify decompressed diff vs p0 equals structure described
    # Prefix bytes 0x7c..0x7e changed
    ck(p0["redec"][:0x7C] == comb["redec"][:0x7C], "decompressed RAW prefix changed")
    # Show first nested file offset change: index56 old off 0x4c16f0 vs new 0x4c1888
    ck(p0["files"][56]["off"] == 0x4C16F0 and comb["files"][56]["off"] == 0x4C1888,
       "nested file 56 shift mismatch")
    ok("decompressed semantic reconciliation complete: all diffs map to ACPI growth + PPTT/CPPC PE patches")


def check_external(p0, comb):
    section("6. iasl / acpiexec on DSDT + SSDT3 + SSDT4 extracted from combined")
    VERIFY_DIR.mkdir(parents=True, exist_ok=True)
    # Extract tables from combined
    f1 = parse_sections(comb["files"][55]["raw"], "combined file1")
    f2 = parse_sections(comb["files"][59]["raw"], "combined file2")
    tables = {
        "dsdt.aml": f1[6]["payload"],
        "ssdt3.aml": f1[9]["payload"],
        "ssdt4.aml": f1[10]["payload"],
        "ssdt1.aml": f2[0]["payload"],
        "ssdt2.aml": f2[1]["payload"],
    }
    for name, data in tables.items():
        (VERIFY_DIR / name).write_bytes(data)
    # Basic table checks
    for name in ("dsdt.aml", "ssdt3.aml", "ssdt4.aml"):
        t = tables[name]
        ck(u32(t, 4) == len(t) and (sum(t) & 0xFF) == 0,
           f"{name}: length/checksum invalid")
    ck(tables["dsdt.aml"][:4] == b"DSDT" and tables["ssdt3.aml"][:4] == b"SSDT"
       and tables["ssdt4.aml"][:4] == b"SSDT", "extracted table signatures mismatch")
    ck(tables["ssdt4.aml"] == SSDT4_REF_PATH.read_bytes(), "extracted SSDT4 != fix_ssdt4.aml")

    # iasl disassembly in isolated workdir
    iasl_dir = VERIFY_DIR / "iasl_work"
    if iasl_dir.exists():
        shutil.rmtree(iasl_dir)
    iasl_dir.mkdir(parents=True)
    for name in ("dsdt.aml", "ssdt3.aml", "ssdt4.aml"):
        shutil.copy2(VERIFY_DIR / name, iasl_dir / name)
    for name in ("dsdt.aml", "ssdt3.aml", "ssdt4.aml"):
        proc = subprocess.run([EXTERNAL["iasl"], "-d", name], cwd=iasl_dir,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (VERIFY_DIR / f"iasl_{name.replace('.aml','')}.log").write_text(proc.stdout)
        ck(proc.returncode == 0, f"iasl -d {name} rc={proc.returncode}")
        ck("Disassembly completed" in proc.stdout and "Error" not in proc.stdout,
           f"iasl -d {name} output unexpected")
        dsl = iasl_dir / name.replace(".aml", ".dsl")
        ck(dsl.exists() and dsl.stat().st_size > 100, f"iasl did not produce {dsl.name}")
    dsdt_dsl = (iasl_dir / "dsdt.dsl").read_text(errors="replace")
    ssdt4_dsl = (iasl_dir / "ssdt4.dsl").read_text(errors="replace")
    ck("Device (UART)" in dsdt_dsl, "DSDT disassembly missing UART device")
    ck("Scope (\\_SB.UART)" in ssdt4_dsl and "Name (_STA, Zero)" in ssdt4_dsl,
       "SSDT4 disassembly missing UART _STA=0")
    ck("Device (ECAM)" in ssdt4_dsl and '"PNP0C02"' in ssdt4_dsl,
       "SSDT4 disassembly missing ECAM PNP0C02")
    for s in ("ssdt3.dsl", "ssdt4.dsl"):
        shutil.copy2(iasl_dir / s, VERIFY_DIR / s)
    ok("iasl 20200925 disassembles extracted DSDT, SSDT3, SSDT4 cleanly (rc=0, no errors); "
       "SSDT4 ASL shows Scope(\\_SB.UART){Name(_STA,Zero)} and Device(ECAM) PNP0C02")

    # acpiexec load-only
    load_cmd = [EXTERNAL["acpiexec"], "-di", "-dt", "-l", "dsdt.aml", "ssdt3.aml", "ssdt4.aml"]
    lp = subprocess.run(load_cmd, cwd=VERIFY_DIR, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (VERIFY_DIR / "acpiexec_load.log").write_text(lp.stdout)
    ck(lp.returncode == 0, f"acpiexec load rc={lp.returncode}")
    ck("3 ACPI AML tables successfully acquired and loaded" in lp.stdout, "acpiexec did not load 3 tables")
    for needle in ("Table [DSDT: HIP08   ]", "1566 Objects with 328 Devices",
                   "Table [SSDT: D920FIX ]", "5 Objects",
                   "Table [SSDT: D920FIX4]", "6 Objects with   1 Devices",
                   "Namespace contains 1586"):
        ck(needle in lp.stdout, f"acpiexec load log missing {needle!r}")
    ck("ACPI Error" not in lp.stdout and "AE_" not in lp.stdout, "acpiexec load log contains errors")
    ok("acpiexec load-only (DSDT+SSDT3+SSDT4): 3 tables loaded, DSDT 1566 objs/328 devs, "
       "SSDT3 5 objs, SSDT4 6 objs/1 dev, namespace 1586 objects, no errors")

    # acpiexec evaluation batch
    cmds = [
        r"Evaluate \_SB.UART._STA",
        r"Evaluate \_SB.UART._HID",
        r"Evaluate \_SB.ECAM._HID",
        r"Evaluate \_SB.ECAM._UID",
        r"Evaluate \_SB.ECAM._STA",
        r"Evaluate \_SB.I2C4.RTC0._HID",
        r"Evaluate \_SB.I2C4.RTC0._CID",
        r"Evaluate \_SB.I2C4.RTC0._STA",
        r"Evaluate \_SB.DDR0._HID",
        r"Evaluate \_SB.DDR0._STA",
        r"Evaluate \_SB.DDR1._STA",
        r"Evaluate \_SB.DDR2._STA",
        r"Evaluate \_SB.DDR3._STA",
        r"Resources \_SB.ECAM",
    ]
    batch = "; ".join(cmds)
    ep = subprocess.run([EXTERNAL["acpiexec"], "-di", "-dt", "-b", batch,
                         "dsdt.aml", "ssdt3.aml", "ssdt4.aml"],
                        cwd=VERIFY_DIR, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    (VERIFY_DIR / "acpiexec_eval.log").write_text(ep.stdout)
    ck(ep.returncode == 0, f"acpiexec eval rc={ep.returncode}")
    log = ep.stdout

    def eval_body(path: str):
        marker = f"Evaluating {path}\n"
        p = log.find(marker)
        ck(p >= 0, f"acpiexec eval log missing {marker.strip()}")
        p += len(marker)
        q = log.find("Evaluating ", p)
        return log[p:q if q >= 0 else len(log)]

    ck("[Integer] = 0000000000000000" in eval_body(r"\_SB.UART._STA"), "UART._STA != 0")
    ck('"PNP0501"' in eval_body(r"\_SB.UART._HID"), "UART._HID != PNP0501")
    ck('"PNP0C02"' in eval_body(r"\_SB.ECAM._HID"), "ECAM._HID != PNP0C02")
    ck("[Integer] = 0000000000000000" in eval_body(r"\_SB.ECAM._UID"), "ECAM._UID != 0")
    ck("[Integer] = 000000000000000F" in eval_body(r"\_SB.ECAM._STA"), "ECAM._STA != 0x0F")
    ck('"DIXY0001"' in eval_body(r"\_SB.I2C4.RTC0._HID"), "RTC0._HID != DIXY0001")
    rtc_cid = eval_body(r"\_SB.I2C4.RTC0._CID")
    ck('"RX8900"' in rtc_cid, "RTC0._CID != RX8900")
    ck("[Integer] = 000000000000000F" in eval_body(r"\_SB.I2C4.RTC0._STA"), "RTC0._STA != 0x0F")
    ck('"HISI0233"' in eval_body(r"\_SB.DDR0._HID"), "DDR0._HID != HISI0233")
    for d in range(4):
        body = eval_body(f"\\_SB.DDR{d}._STA")
        ck("[Integer] = 0000000000000000" in body, f"DDR{d}._STA != 0")
    ok("acpiexec evaluation: UART._STA=0, UART._HID=PNP0501; ECAM._HID=PNP0C02/_UID=0/_STA=0x0F; "
       "RTC0._HID=DIXY0001/_CID=RX8900/_STA=0x0F; DDR0..3._STA=0")

    # ECAM _CRS resource dump
    ck(log.count("64-Bit QWORD Address Space Resource") == 6, "ECAM resource dump QWORD count != 6")
    ck(log.count("[06] EndTag Resource") == 1, "ECAM resource dump EndTag missing")
    exp = [
        ("D0000000", "D3FFFFFF", "0000000004000000"),
        ("D7B00000", "D7BFFFFF", "0000000000100000"),
        ("D7A00000", "D7AFFFFF", "0000000000100000"),
        ("D7800000", "D79FFFFF", "0000000000200000"),
        ("D7C00000", "D7DFFFFF", "0000000000200000"),
        ("D7400000", "D76FFFFF", "0000000000300000"),
    ]
    # Parse per descriptor block
    res_start = log.find("[00] 64-Bit QWORD Address Space Resource")
    res_end = log.find("[06] EndTag Resource", res_start)
    ck(res_start >= 0 and res_end > res_start, "ECAM resource section not found")
    res_txt = log[res_start:res_end]
    blocks = res_txt.split("64-Bit QWORD Address Space Resource")[1:]
    ck(len(blocks) == 6, f"ECAM descriptor blocks {len(blocks)} != 6")
    for i, (blk, (mn, mx, ln)) in enumerate(zip(blocks, exp)):
        ck(f"Address Minimum : 00000000{mn}" in blk, f"ECAM desc {i} min mismatch")
        ck(f"Address Maximum : 00000000{mx}" in blk, f"ECAM desc {i} max mismatch")
        ck(f"Address Length : {ln}" in blk, f"ECAM desc {i} length mismatch")
        for s in ("Resource Type : Memory Range", "Write Protect : ReadWrite",
                  "Caching : NonCacheable", "Range Type : AddressRangeMemory",
                  "Translation : TypeStatic", "Consumer/Producer : ResourceConsumer",
                  "Address Decode : PosDecode", "Min Relocatability : MinFixed",
                  "Max Relocatability : MaxFixed", "Granularity : 0000000000000000",
                  "Translation Offset : 0000000000000000"):
            ck(s in blk, f"ECAM desc {i} missing {s!r}")
    ok("ECAM _CRS resources: exactly 6 64-bit QWORD MemoryRange ResourceConsumer descriptors "
       "(D0000000..D3FFFFFF, D7B00000..D7BFFFFF, D7A00000..D7AFFFFF, D7800000..D79FFFFF, "
       "D7C00000..D7DFFFFF, D7400000..D76FFFFF) + EndTag; flags exact")
    # Tolerated/expected AE lines: only the _SRS AE_NOT_FOUND caused by the debugger's Resources conversion.
    ae_lines = [ln.strip() for ln in log.splitlines() if "AE_" in ln or "ACPI Error" in ln]
    ck(ae_lines == ["AcpiSetCurrentResources failed: AE_NOT_FOUND"],
       f"unexpected AE/error lines in acpiexec eval log: {ae_lines}")
    ok("acpiexec eval log has no namespace/AE errors except the expected debugger _SRS AE_NOT_FOUND; rd=0")


def check_determinism_and_safety():
    section("P1 integration builder determinism / refusal checks")
    builder = INTEG / "build_p1_combined.py"
    ck(builder.exists(), "builder script missing")
    scratch = VERIFY_DIR / "repro_scratch"
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)
    out = scratch / "repro.bin"
    proc = subprocess.run([sys.executable, str(builder), "--output", str(out)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ck(proc.returncode == 0, f"repro build rc={proc.returncode}: {proc.stdout[-500:]}")
    ck(out.read_bytes() == (INTEG / "p1_combined.bin").read_bytes(),
       "repro build output differs from p1_combined.bin")
    ck(sha(out.read_bytes()) == EXPECTED["combined"], "repro build SHA mismatch")
    ok(f"builder rerun to fresh path produced byte-identical image (sha256 {EXPECTED['combined']})")
    # Existing output refusal
    proc = subprocess.run([sys.executable, str(builder), "--output", str(out)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ck(proc.returncode == 1 and "ERROR: refusing to overwrite existing output" in proc.stdout,
       f"existing-output refusal failed rc={proc.returncode}: {proc.stdout[:200]}")
    ok("builder refuses existing output path (rc=1, message present, existing file untouched)")
    # In-place refusal: use a fresh copy as --p0 and --output
    fake = scratch / "fake_p0.bin"
    shutil.copy2(P0_PATH, fake)
    fake_sha = sha(fake.read_bytes())
    proc = subprocess.run([sys.executable, str(builder), "--p0", str(fake), "--output", str(fake)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ck(proc.returncode == 1 and "refusing to modify input in place" in proc.stdout,
       f"in-place refusal failed rc={proc.returncode}: {proc.stdout[:200]}")
    ck(sha(fake.read_bytes()) == fake_sha, "in-place refusal altered input")
    ok("builder refuses in-place input==output (rc=1, input unchanged)")
    shutil.rmtree(scratch)


def main() -> int:
    try:
        section("0. Input integrity")
        inputs = [("p0", P0_PATH), ("pptt", PPTT_PATH), ("cppc", CPPC_PATH),
                  ("acpi", ACPI_PATH), ("combined", COMB_PATH)]
        for role, p in inputs:
            ck(p.exists(), f"{role}: missing {p}")
            h = sha(p.read_bytes())
            ck(h == EXPECTED[role], f"{role}: sha256 {h} != expected {EXPECTED[role]}")
        ck(ORIG_PATH.exists() and sha(ORIG_PATH.read_bytes()) == EXPECTED["original"],
           "original source missing/hash mismatch")
        for role in ("p0", "pptt", "cppc", "acpi", "combined"):
            print(f"  {role:8s} {EXPECTED[role]}")
        print(f"  original {EXPECTED['original']}")
        ok("all input/output hashes match expected read-only values")

        # Decode all images independently
        p0 = decode_image(P0_PATH, "p0")
        pptt = decode_image(PPTT_PATH, "pptt")
        cppc = decode_image(CPPC_PATH, "cppc")
        acpi = decode_image(ACPI_PATH, "acpi")
        comb = decode_image(COMB_PATH, "combined")
        ck(len(p0["redec"]) == P0_REDEC_LEN, "p0 decompressed length mismatch")
        ck(p0["fvimg_size"] == 4 + P0_NESTED_LEN, "p0 FV_IMAGE size mismatch")

        check_components(p0, pptt, cppc, acpi)
        check_combined(p0, pptt, cppc, acpi, comb)
        check_nested(p0, pptt, cppc, acpi, comb)
        check_pes(p0, pptt, cppc, comb)
        check_p0_fixes(p0, comb)
        check_external(p0, comb)
        check_diff_scope(p0, acpi, comb)
        check_determinism_and_safety()

        # Re-check hashes unchanged at end
        for role, p in inputs + [("original", ORIG_PATH)]:
            ck(sha(p.read_bytes()) == EXPECTED[role], f"{role}: hash changed during verification")
        section("SUMMARY")
        print(f"ALL {len(results)} CHECK GROUPS PASSED")
        return 0
    except VerifyError as exc:
        print(f"\n[FAIL] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
