#!/usr/bin/env python3
"""Independent verifier for P2-A FACS fix (does not import apply_facs_fix.py)."""

from __future__ import annotations

import hashlib
import lzma
import struct
import subprocess
import sys
import uuid
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_X19,
                                 UC_ARM64_REG_X29)

BASE = Path(__file__).resolve().parent
P1 = BASE.parent / "p1_input.bin"
P2 = BASE / "p2_facs.bin"
ORIG = Path("/mnt/wd18T_resources/tmp/hi1620/hi1620")

SHA_P1_IMG = "b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7"
SHA_P1_REDEC = "c61b601a674f826407597ec80a7c7630412e44816a3229f75a33db1579ec56d7"
SHA_P1_PE = "b89838ba62c96224b83fc286e9534b1bb086fb27e13ce98d5c837fc68c4bd5f8"
SHA_P2_PE = "5c49fd589b83329855509009b6e937933e201e63f98846ee9884501aa667f9b5"
SHA_ORIG = "73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3"
LZMA_HDR = bytes.fromhex("5d0000000100c7a50000000000")
FILTERS = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x01000000,
            "lc": 3, "lp": 0, "pb": 2}]

G_AP = uuid.UUID("cb933912-df8f-4305-b1f9-7b44fa11395c")
G_F1 = uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
G_F2 = uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")
G_PPTT = uuid.UUID("65766562-49e7-11e8-817f-286ed489ee9b")
G_CPPC = uuid.UUID("5f5439b1-0526-4eef-9be3-a77f95a91ced")
G_DECOY = uuid.UUID("5f5439b1-0526-4ffc-9be3-a77f95a91ced")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def ck(cond, msg):
    if not cond:
        raise AssertionError(msg)


def ffs_hc(h: bytes) -> int:
    t = bytearray(h)
    t[16] = t[17] = t[23] = 0
    return (-sum(t)) & 0xFF


def check_ffs(h: bytes, where: str):
    ck(len(h) == 24 and h[16] == ffs_hc(h), f"{where}: bad FFS header checksum")
    ck(h[17] == 0xAA and h[23] == 0xF8, f"{where}: bad FFS fixed checksum/state")


def parse_fv(buf: bytes, off: int, length: int, where: str):
    fv = buf[off:off + length]
    ck(len(fv) == length and fv[0x28:0x2C] == b"_FVH", f"{where}: bad _FVH")
    ck(fv[0x10:0x20] == bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3"),
       f"{where}: bad FV GUID")
    hl = struct.unpack_from("<H", fv, 0x30)[0]
    ck(hl == 0x48, f"{where}: header length")
    ck(sum(struct.unpack_from("<36H", fv, 0)) & 0xFFFF == 0,
       f"{where}: header checksum")
    ck(struct.unpack_from("<Q", fv, 0x20)[0] == length, f"{where}: FvLength")
    return fv, hl


def parse_ffs(buf: bytes, start: int, end: int, hlen: int):
    off = start + hlen
    files = []
    trailing = None
    while off < end:
        if buf[off:end] == b"\xff" * (end - off):
            trailing = off
            break
        h = buf[off:off + 24]
        check_ffs(h, f"FFS@{off:#x}")
        sz = int.from_bytes(h[20:23], "little")
        ck(sz >= 24 and off + sz <= end, f"FFS@{off:#x}: size")
        files.append({
            "off": off, "size": sz, "hdr": h,
            "guid": uuid.UUID(bytes_le=h[:16]), "type": h[18], "attr": h[19],
            "raw": buf[off:off + sz],
        })
        nxt = off + sz
        if nxt == end:
            off = end
            break
        al = (nxt + 7) & ~7
        ck(al <= end and buf[nxt:al] == b"\xff" * (al - nxt),
           f"FFS@{off:#x}: alignment pad")
        off = al
    ck(off == end or trailing is not None,
       f"FFS parsing did not reach end: {off:#x} vs {end:#x}")
    if trailing is not None:
        ck(buf[trailing:end] == b"\xff" * (end - trailing), "trailing not FF")
    return files, trailing


def parse_sections(raw: bytes, where: str):
    p, end, out = 24, len(raw), []
    while p < end:
        ck(p + 4 <= end, f"{where}: truncated section")
        sz = int.from_bytes(raw[p:p + 3], "little")
        typ = raw[p + 3]
        ck(sz >= 4 and p + sz <= end, f"{where}: section size")
        out.append({"off": p, "size": sz, "type": typ,
                    "raw": raw[p:p + sz], "payload": raw[p + 4:p + sz]})
        nxt = p + sz
        if nxt < end:
            al = (nxt + 3) & ~3
            ck(al <= end and raw[nxt:al] == b"\0" * (al - nxt),
               f"{where}: section pad")
            p = al
        else:
            p = nxt
    ck(p == end, f"{where}: section parse end")
    return out


def parse_img(img: bytes, label: str):
    ck(len(img) == 0x1000000, f"{label}: image size")
    parse_fv(img, 0x8A0000, 0x2E0000, f"{label} outer FV")
    outer, _ = parse_ffs(img, 0x8A0000, 0xB80000, 0x48)
    tgt = [f for f in outer if str(f["guid"]) == "9e21fd93-9c72-4c15-8c4b-e77f1db2d792"]
    ck(len(tgt) == 1 and tgt[0] is outer[-1] and tgt[0]["off"] == 0x95EB38,
       f"{label}: target outer FFS")
    t = tgt[0]
    ck(t["type"] == 0x0B, f"{label}: target type")
    so = t["off"] + 24
    ssz = int.from_bytes(img[so:so + 3], "little")
    ck(ssz == t["size"] - 24 and img[so + 3] == 2, f"{label}: GUIDed section header")
    ck(img[so + 4:so + 20] == bytes.fromhex("98584eee143959429d6edc7bd79403cf"),
       f"{label}: LZMA GUID")
    ck(struct.unpack_from("<HH", img, so + 20) == (0x18, 1), f"{label}: data offset/attrs")
    payload = img[so + 0x18:so + ssz]
    ck(payload[:13] == LZMA_HDR, f"{label}: LZMA header")
    ck(int.from_bytes(payload[5:13], "little") == 0xA5C700,
       f"{label}: LZMA uncompressed size")
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
    redec = dec.decompress(payload)
    ck(dec.eof and dec.unused_data == b"" and len(redec) == 0xA5C700,
       f"{label}: FORMAT_ALONE decode")
    rd = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=FILTERS)
    ck(rd.decompress(payload[13:]) == redec and rd.eof and rd.unused_data == b"",
       f"{label}: FORMAT_RAW decode")
    ck(redec[:4] == bytes.fromhex("7c000019"), f"{label}: RAW prefix")
    ck(int.from_bytes(redec[0x7C:0x7F], "little") == 0xA5C684 and redec[0x7F] == 0x17,
       f"{label}: FV_IMAGE section")
    nfv = redec[0x80:]
    check_fv = parse_fv(nfv, 0, 0xA5C680, f"{label} nested FV")
    files, trailing = parse_ffs(nfv, 0, 0xA5C680, 0x48)
    ck(len(files) == 112 and trailing == 0xA5C648,
       f"{label}: nested files/trailing")
    return {"img": img, "outer": outer, "target": t, "payload": payload,
            "redec": redec, "nfv": nfv, "files": files,
            "outer_hdr": img[0x8A0000:0x8A0048]}


def file_by_guid(files, guid):
    x = [f for f in files if f["guid"] == guid]
    ck(len(x) == 1, f"guid {guid}: count {len(x)}")
    return x[0]


def sections_by_guid(files, guid):
    f = file_by_guid(files, guid)
    return f, parse_sections(f["raw"], f"file {guid}")


def pe_from_file(f):
    secs = parse_sections(f["raw"], f"PE file {f['guid']}")
    pes = [s for s in secs if s["type"] == 0x10]
    ck(len(pes) == 1, "one PE section")
    return f["raw"][pes[0]["off"] + 4:pes[0]["off"] + pes[0]["size"]], pes[0]["off"] + 4


def parse_pe(pe: bytes):
    ck(pe[:2] == b"MZ" and pe[0x3C:0x40] == struct.pack("<I", 0x80),
       "PE DOS header")
    e = 0x80
    ck(pe[e:e + 4] == b"PE\0\0", "PE sig")
    mach, nsec = struct.unpack_from("<HH", pe, e + 4)
    optsz = struct.unpack_from("<H", pe, e + 20)[0]
    ck(mach == 0xAA64 and nsec == 3 and optsz == 0xF0, "COFF")
    opt = e + 24
    ck(struct.unpack_from("<H", pe, opt)[0] == 0x20B, "PE32+")
    base = struct.unpack_from("<Q", pe, opt + 24)[0]
    entry = struct.unpack_from("<I", pe, opt + 16)[0]
    so = opt + optsz
    secs = []
    for _ in range(nsec):
        name = pe[so:so + 8].rstrip(b"\0")
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", pe, so + 8)
        secs.append((name, va, vsz, rptr, rsz))
        so += 40
    ck(base == 0 and entry == 0x288, "PE base/entry")
    return secs


def lzma_xz_check(payload: bytes, expected: bytes):
    r = subprocess.run(["xz", "--format=lzma", "-dc"], input=payload,
                       capture_output=True)
    ck(r.returncode == 0 and r.stdout == expected, "xz -dc LZMA check failed")
    return len(r.stdout)


def dead_block_audit(pe: bytes):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    lo, hi = 0x2A38, 0x2D78
    # 1) Reachable code from entry point (+ callback at 0x240) does not enter cave.
    work = [0x288, 0x240]
    visited = set()
    while work:
        a = work.pop()
        while a not in visited and 0x240 <= a < 0x64C8:
            visited.add(a)
            ins = next(md.disasm(pe[a:a + 4], a), None)
            if not ins:
                break
            mn = ins.mnemonic
            nxt = a + ins.size
            if mn == "b" or mn == "bl":
                t = ins.operands[0].imm
                if mn == "bl":
                    work.append(t)
                    a = nxt
                    continue
                if t not in visited:
                    work.append(t)
                break
            if mn.startswith("b."):
                work.append(ins.operands[0].imm)
                a = nxt
                continue
            if mn in ("cbz", "cbnz"):
                work.append(ins.operands[1].imm)
                a = nxt
                continue
            if mn in ("tbz", "tbnz"):
                work.append(ins.operands[2].imm)
                a = nxt
                continue
            if mn in ("ret", "br", "blr", "eret", "brk"):
                break
            a = nxt
    ck(not any(lo <= a < hi for a in visited), "reachable code entered cave")
    # 2) Raw aligned-word scan for direct branch/adr targets anywhere in .text.
    raw_hits = []
    for a in range(0x240, 0xA480, 4):
        ins = next(md.disasm(pe[a:a + 4], a), None)
        if not ins:
            continue
        if ins.mnemonic in ("b", "bl", "b.eq", "b.ne", "b.hs", "b.lo", "b.hi",
                            "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "b.mi",
                            "b.pl", "b.vs", "b.vc", "b.al", "cbz", "cbnz",
                            "tbz", "tbnz", "adr", "adrp"):
            for op in ins.operands:
                if op.type == 2 and lo <= op.imm < hi:  # ARM64_OP_IMM
                    raw_hits.append((a, ins.mnemonic, op.imm))
    ck(len(raw_hits) > 0 and all(lo <= a < hi for a, _, _ in raw_hits),
       f"external branch/adr into cave: {[h for h in raw_hits if not lo <= h[0] < hi][:5]}")
    # 3) Relocations: no DIR64 target value in cave.
    p = 0xA600
    end = 0xA600 + 0x260
    reloc_count = 0
    while p + 8 <= end:
        page, bs = struct.unpack_from("<II", pe, p)
        if bs == 0:
            break
        for q in range(p + 8, p + bs, 2):
            e = struct.unpack_from("<H", pe, q)[0]
            typ, off = e >> 12, e & 0xFFF
            ck(typ in (0, 10), f"unexpected reloc type {typ}")
            if typ == 10:
                reloc_count += 1
                val = struct.unpack_from("<Q", pe, page + off)[0]
                ck(not (lo <= val < hi), f"relocation points into cave: {val:#x}")
        p += bs
    ck(reloc_count == 246, f"reloc count {reloc_count}")
    # 4) No aligned 8-byte literal qword anywhere in the PE points into cave.
    for off in range(0, len(pe) - 8, 8):
        q = struct.unpack_from("<Q", pe, off)[0]
        ck(not (lo <= q < hi), f"literal qword at {off:#x} points into cave: {q:#x}")
    # 5) No fallthrough: previous word is ret.
    ck(pe[0x2A34:0x2A38] == bytes.fromhex("c0035fd6"), "cave predecessor not ret")
    return visited, raw_hits, reloc_count


def emulate(pe: bytes, payload: bytes, trace=False):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0, 0x200000)
    mu.mem_map(0x200000, 0x10000)
    mu.mem_map(0x300000, 0x10000)
    mu.mem_write(0, pe)
    mu.mem_write(0x200000, payload)
    mu.mem_write(0x6620, b"\0")
    mu.mem_write(0x302068, struct.pack("<Q", 0x200000))
    mu.reg_write(UC_ARM64_REG_SP, 0x308000)
    mu.reg_write(UC_ARM64_REG_X29, 0x302000)
    mu.reg_write(UC_ARM64_REG_X19, int.from_bytes(payload[4:8], "little"))
    tr = []

    def hook(uc, addr, size, user):
        if trace:
            tr.append(addr)

    if trace:
        mu.hook_add(UC_HOOK_CODE, hook)
    mu.emu_start(0xAD8, 0xAE4, count=2_000_000)
    out = bytes(mu.mem_read(0x200000, len(payload)))
    return out, tr


def main():
    p1_img = P1.read_bytes()
    p2_img = P2.read_bytes()
    ck(sha(p1_img) == SHA_P1_IMG, "P1 input SHA changed")
    ck(len(p2_img) == 0x1000000, "P2 size")
    if ORIG.exists():
        ck(sha(ORIG.read_bytes()) == SHA_ORIG, "original source image changed")

    p1 = parse_img(p1_img, "P1")
    p2 = parse_img(p2_img, "P2")
    ck(sha(p1["redec"]) == SHA_P1_REDEC, "P1 redec SHA")
    print(f"P1 image SHA-256: {sha(p1_img)}")
    print(f"P2 image SHA-256: {sha(p2_img)}")
    print(f"P2 outer FFS: size {p2['target']['size']:#x}, hc {p2['target']['hdr'][16]:#x}, "
          f"end {p2['target']['off'] + p2['target']['size']:#x}")
    ck(p2["target"]["size"] == 0x18D41C and p2["target"]["hdr"][16] == 0xBA,
       "P2 outer FFS expected size/hc")
    ck(p2["target"]["off"] + p2["target"]["size"] == 0xAEBF54, "P2 outer FFS end")
    ck(p2["img"][0xAEBF54:0xB80000] == b"\xff" * (0xB80000 - 0xAEBF54),
       "P2 outer tail not FF")
    ck(p2["outer_hdr"] == p1["outer_hdr"], "outer FV header changed")
    ck(p2_img[:0x95EB38] == p1_img[:0x95EB38], "bytes before target FFS changed")
    ck(p2_img[0xB80000:] == p1_img[0xB80000:], "bytes after outer FV changed")
    print(f"LZMA payload: {len(p2['payload']):#x} bytes; xz -dc decoded "
          f"{lzma_xz_check(p2['payload'], p2['redec']):#x} bytes OK")

    # Nested FV only AcpiPlatform changed (28 PE bytes).
    ck(p1["nfv"][:0x48] == p2["nfv"][:0x48], "nested FV header changed")
    changed = [i for i, (a, b) in enumerate(zip(p1["files"], p2["files"]))
               if a["raw"] != b["raw"]]
    ck(changed == [54], f"changed nested files {changed}")
    for i in range(112):
        ck(p1["files"][i]["off"] == p2["files"][i]["off"] and
           p1["files"][i]["size"] == p2["files"][i]["size"] and
           p1["files"][i]["guid"] == p2["files"][i]["guid"],
           f"nested file {i} layout changed")
    pe1, pe_rel = pe_from_file(p1["files"][54])
    pe2, pe_rel2 = pe_from_file(p2["files"][54])
    ck(pe_rel == pe_rel2 == 0x58 and len(pe1) == len(pe2) == 0xA860,
       "AcpiPlatform PE geometry")
    ck(sha(pe1) == SHA_P1_PE and sha(pe2) == SHA_P2_PE, "PE SHA mismatch")
    parse_pe(pe1)
    parse_pe(pe2)
    expected_diffs = sorted(set(range(0xAE0, 0xAE4)) |
                            set(range(0x2A38, 0x2A50)))
    pe_diffs = [i for i in range(len(pe1)) if pe1[i] != pe2[i]]
    ck(pe_diffs == expected_diffs, f"PE diff offsets unexpected: {len(pe_diffs)}")
    redec_diffs = [i for i in range(len(p1["redec"])) if p1["redec"][i] != p2["redec"][i]]
    base = 0x80 + 0x4AC0A0 + 0x58
    ck(redec_diffs == [base + x for x in expected_diffs],
       "decompressed diff offsets unexpected")
    print(f"AcpiPlatform PE: {len(pe2):#x} bytes, sha256 {sha(pe2)}")
    print(f"PE changed bytes: {len(pe_diffs)} at PE+0xae0..0xae3 and PE+0x2a38..0x2a4f")
    print(f"decompressed buffer changed bytes: {len(redec_diffs)} (nested idx 54 only)")

    # Disassembly proof.
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    def dis1(pe, addr):
        ins = next(md.disasm(pe[addr:addr + 4], addr))
        return f"{addr:#06x}: {ins.bytes.hex():8s} {ins.mnemonic:7s} {ins.op_str}"

    print("call site P1:", dis1(pe1, 0xAE0))
    print("call site P2:", dis1(pe2, 0xAE0))
    ck(dis1(pe1, 0xAE0).split()[2:] == ["bl", "#0x7c8"], "P1 call disasm")
    ck(dis1(pe2, 0xAE0).split()[2:] == ["bl", "#0x2a38"], "P2 call disasm")
    print("stub P1 (replaced dead bytes):")
    for a in range(0x2A38, 0x2A50, 4):
        print("  ", dis1(pe1, a))
    print("stub P2:")
    for a in range(0x2A38, 0x2A50, 4):
        print("  ", dis1(pe2, a))
    ck(pe2[0x7C8:0x7F0] == pe1[0x7C8:0x7F0], "checksum helper 0x7c8 changed")
    ck(sha(pe1[0x7C8:0x7F0]) == sha(pe2[0x7C8:0x7F0]), "checksum helper hash")

    # Dead-block audit.
    visited, raw_hits, rcount = dead_block_audit(pe1)
    ck(not any(0x2A38 <= a < 0x2D78 for a in visited), "cave reachable from entry")
    ck(all(0x2A38 <= a < 0x2D78 for a, _, _ in raw_hits), "external branch to cave")
    print(f"dead-block audit: reachable-insns={len(visited)}, "
          f"branch/adr hits into 0x2a38..0x2d78={len(raw_hits)} (all internal), "
          f"DIR64 relocs={rcount} (none to cave)")

    # Invariants: file1, file2, Pptt, Cppc, decoy, PCCT, MPAM.
    ck(p2["files"][55]["raw"] == p1["files"][55]["raw"] and
       p2["files"][59]["raw"] == p1["files"][59]["raw"], "file1/file2 unchanged")
    f1 = p2["files"][55]["raw"]
    f1s = parse_sections(f1, "file1")
    ck(len(f1s) == 11, "file1 11 sections")
    sizes = [0x164, 0x224, 0x1A4, 0x164, 0x164, 0x29C4,
             0x6D8A, 0x7AC, 0x594, 0xDA, 0x196]
    ck([s["size"] for s in f1s] == sizes and
       all(s["type"] == 0x19 for s in f1s), "file1 sizes/types")
    facs = f1s[0]["payload"]
    ck(facs[:4] == b"FACS" and int.from_bytes(facs[4:8], "little") == 0x40 and
       facs[8:12] == bytes.fromhex("52a10000") and
       int.from_bytes(facs[8:12], "little") == 0xA152, "static FACS")
    ck(sha(f1) == "b4d94f9a3b18b3ccd423f04c20a6c8160d929f11c3f22cd96977a444e6793353",
       "file1 P1 SHA")
    iort2 = f1s[8]["payload"]
    ck([int.from_bytes(iort2[o:o + 4], "little")
        for o in (0x74, 0x88, 0x9C, 0xB0, 0xC4, 0xD8)] ==
       [0x3FFF, 0xFF, 0xFF, 0x1FF, 0x1FF, 0x2FF], "IORT2 id_count")
    ck((sum(iort2[:int.from_bytes(iort2[4:8], "little")]) & 0xFF) == 0,
       "IORT2 checksum")
    for idx in (9, 10):
        pl = f1s[idx]["payload"]
        ck(pl[:4] == b"SSDT" and
           (sum(pl[:int.from_bytes(pl[4:8], "little")]) & 0xFF) == 0,
           f"SSDT section {idx} checksum")
    f2s = parse_sections(p2["files"][59]["raw"], "file2")
    ck(len(f2s) == 2 and [s["payload"][:4] for s in f2s] == [b"SSDT", b"SSDT"] and
       sha(p2["files"][59]["raw"]) ==
       "54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d",
       "file2 invariant")
    ck(b"PCCT" not in p2["redec"] and b"PCCT" not in p2["nfv"], "PCCT absent")
    pptt_pe, _ = pe_from_file(p2["files"][57])
    for off, exp in [(0x68C, "1f2003d5"), (0x6B0, "9f"), (0x93A, "88"),
                     (0x940, "0002"), (0xA28, "2401"), (0xA2B, "14"),
                     (0xE28, "40038052"), (0x6750, "02")]:
        ck(pptt_pe[off:off + len(bytes.fromhex(exp))] == bytes.fromhex(exp),
           f"PPTT patch @{off:#x}")
    cppc_pe, _ = pe_from_file(p2["files"][58])
    ck(cppc_pe[0xD44:0xD48] == bytes.fromhex("41018052"), "CPPC patch")
    ck(sha(p2["files"][57]["raw"]) ==
       "46dcfacb83793aa4486527d35065321d6ddb8544327e5249fec0480609d0d1e4",
       "PPTT file SHA")
    ck(sha(p2["files"][58]["raw"]) ==
       "c32ccea3db7363e0b22584036f0cba39d80e937848fdeb5353a5adc93ac3afa1",
       "CPPC file SHA")
    ck(sha(p2["files"][60]["raw"]) ==
       "e21e391c7c7e531794968614c4c6f4c0463cd7463f5c54a36ec11921d190ece7",
       "decoy file SHA")
    ck(p2_img[0xBA314C:0xBA3150] == bytes.fromhex("543b0094") and
       p2_img[0xBA32E4:0xBA32E8] == bytes.fromhex("ee3a0094"), "MPAM sites")
    print("invariants OK: PCCT absent, file1 11 sections/IORT2/SSDT3/SSDT4, "
          "file2 unchanged, PPTT/CPPC/decoy unchanged, BL31 MPAM sites present")

    # Unicorn emulation of the actual patched and unpatched code paths.
    rows = []
    for i, sec in enumerate(f1s):
        payload = sec["payload"]
        p1_out, p1_tr = emulate(pe1, payload, trace=True)
        p2_out, p2_tr = emulate(pe2, payload, trace=True)
        tl = int.from_bytes(payload[4:8], "little")
        sig = payload[:4]
        if i == 0:
            ck(p1_out != payload and p1_out[9] == 0x4F and
               int.from_bytes(p1_out[8:12], "little") == 0x4F52, "P1 FACS bug")
            ck(p2_out == payload and p2_out[9] == 0xA1 and
               int.from_bytes(p2_out[8:12], "little") == 0xA152, "P2 FACS preserve")
            ck(0x7C8 not in p2_tr and 0x2A38 in p2_tr and 0x2A4C in p2_tr,
               "FACS did not bypass 0x7c8 via stub")
            facs_tr = p2_tr
        else:
            ck(p2_out == p1_out, f"table {i}: P2 non-FACS differs from P1")
            ck(0x7C8 in p2_tr and 0x2A38 in p2_tr and 0x2A48 in p2_tr,
               f"table {i}: non-FACS did not reach 0x7c8")
            ck((sum(p2_out[:tl]) & 0xFF) == 0, f"table {i}: sum8 != 0")
            diffs = [j for j in range(len(payload)) if payload[j] != p2_out[j]]
            ck(all(j == 9 for j in diffs), f"table {i}: other bytes changed")
        rows.append((i, sig.decode(), tl, payload[9], p1_out[9], p2_out[9],
                     sum(p2_out[:tl]) & 0xFF, 0x7C8 in p2_tr))
    print("Unicorn emulation (actual PE bytes, call path 0xad8..0xae4):")
    print("  idx sig  len     byte9(pre/P1/P2)  sum8  P2 hits 0x7c8")
    for r in rows:
        print(f"  {r[0]:2d}  {r[1]} 0x{r[2]:04x}  0x{r[3]:02x}/0x{r[4]:02x}/0x{r[5]:02x}"
              f"     0x{r[6]:02x}  {r[7]}")
    print("FACS P2 executed path: " +
          " -> ".join(f"{a:#x}" for a in facs_tr))
    ck(facs_tr[0] == 0xAD8 and 0xAE0 in facs_tr and 0x2A48 in facs_tr and
       facs_tr[-1] == 0x2A4C, "FACS trace")
    print("Mnemonic trace (FACS, patched P2): " + " ; ".join(
        f"{a:#x} " + next(md.disasm(pe2[a:a + 4], a)).mnemonic +
        " " + next(md.disasm(pe2[a:a + 4], a)).op_str for a in facs_tr))
    print("P2 FACS final bytes 8..11: 52 a1 00 00; HardwareSignature=0x0000a152")
    print("ALL INDEPENDENT VERIFICATION CHECKS PASSED")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as e:
        print(f"VERIFY FAILED: {e}", file=sys.stderr)
        raise SystemExit(1)
