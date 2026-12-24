#!/usr/bin/env python3
"""
Optional PPTT builder simulation on the AcpiPptt PE extracted from the
combined P1 image.

Imports only the simulation/validation helpers from the component verifier
(p1/pptt/verify_pptt.py), extracts the AcpiPptt PE from p1_combined.bin and
p0_input.bin, checks the patched PE template revision and byte identity with
p1_pptt.bin, then reruns the 8-CPU (0x492-byte runtime-matching) and 16-CPU
builder simulations plus the zero-length MADT-entry abort check.
"""

from __future__ import annotations

import hashlib
import importlib.util
import lzma
import struct
import sys
import uuid
from pathlib import Path

BASE = Path("/tmp/opencode/hi1620/fix_work/p1")
INTEG = BASE / "integration"
VERIFY_DIR = INTEG / "verify"

def load_module():
    path = BASE / "pptt" / "verify_pptt.py"
    spec = importlib.util.spec_from_file_location("verify_pptt_comp", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def get_redec_pe(path: Path, guid: uuid.UUID):
    img = path.read_bytes()
    t = 0x95EB38
    sz = int.from_bytes(img[t + 20:t + 23], "little")
    redec = lzma.decompress(img[t + 0x30:t + sz], format=lzma.FORMAT_ALONE)
    nfv = redec[0x80:]
    off, files = 0x48, []
    while off < len(nfv):
        if nfv[off:off + 2] == b"\xff\xff" and nfv[off:] == b"\xff" * (len(nfv) - off):
            break
        h = nfv[off:off + 24]
        s = int.from_bytes(h[20:23], "little")
        files.append((off, s, uuid.UUID(bytes_le=h[:16]), nfv[off:off + s]))
        off = (off + s + 7) & ~7
    match = [f for f in files if f[2] == guid]
    assert len(match) == 1, f"{path}: GUID {guid} count {len(match)}"
    foff, fsize, _, raw = match[0]
    # parse FFS sections and find PE32 (type 0x10)
    p, sections = 24, []
    while p < fsize:
        ssz = int.from_bytes(raw[p:p + 3], "little")
        sections.append((p, ssz, raw[p + 3]))
        p = (p + ssz + 3) & ~3
    pes = [s for s in sections if s[2] == 0x10]
    assert len(pes) == 1
    p, ssz, _ = pes[0]
    pe = raw[p + 4:p + ssz]
    return pe, foff, redec


def main() -> int:
    mod = load_module()
    GUID_PPTT = uuid.UUID("65766562-49e7-11e8-817f-286ed489ee9b")
    p0_pe, p0_off, p0_redec = get_redec_pe(BASE / "p0_input.bin", GUID_PPTT)
    pptt_pe, pptt_off, _ = get_redec_pe(BASE / "pptt" / "p1_pptt.bin", GUID_PPTT)
    comb_pe, comb_off, comb_redec = get_redec_pe(INTEG / "p1_combined.bin", GUID_PPTT)
    assert p0_off == 0x4C7EF8 and pptt_off == 0x4C7EF8 and comb_off == 0x4C8090
    assert comb_pe == pptt_pe and hashlib.sha256(comb_pe).hexdigest() == \
        "1737499d6797fa2d6dd37f363a6b7cc770d885790288f542963a9722f49b2a05"
    assert len(comb_redec) == 0xA5C700 and comb_off == p0_off + 0x198
    print(f"combined AcpiPptt nested off {comb_off:#x} (P0 {p0_off:#x} + 0x198); "
          f"PE sha256 {hashlib.sha256(comb_pe).hexdigest()}")
    print(f"combined AcpiPptt PE identical to p1_pptt.bin PE: {comb_pe == pptt_pe}")

    tmpl_old = p0_pe[0x6748:0x6748 + 0x24]
    tmpl_new = comb_pe[0x6748:0x6748 + 0x24]
    assert tmpl_old[8] == 1 and tmpl_new[8] == 2
    print(f"template revision P0={tmpl_old[8]} -> combined={tmpl_new[8]}")

    ccsidr = {
        "L1I": mod.make_ccsidr(2, 4, 256, 0b0110),
        "L1D": mod.make_ccsidr(2, 4, 256, 0b0111),
        "L2":  mod.make_ccsidr(2, 8, 1024, 0b0111),
        "L3":  0,
    }
    levels = [ccsidr["L1I"], ccsidr["L1D"], ccsidr["L2"], ccsidr["L3"]]
    print("synthetic CCSIDR: " + ", ".join(f"{k}={v:#010x}" for k, v in ccsidr.items()))
    procs8 = [(0, 0x180000), (1, 0x180100), (2, 0x180200), (3, 0x180300),
              (4, 0x190000), (5, 0x190100), (6, 0x190200), (7, 0x190300)]
    procs16 = []
    uid = 0
    for slot in range(4):
        for aff1 in range(4):
            procs16.append((uid, (0x18 + slot) << 16 | aff1 << 8))
            uid += 1

    old8 = mod.simulate_builder(procs8, levels, patched=False, template=tmpl_old)
    assert len(old8) == 0x492
    st = mod.parse_pptt(old8)
    o_id_valid = []
    o_leaf_thread = 0
    o_l3 = None
    for s in st:
        if s["type"] == 0 and s["len"] >= 0x14:
            fl, pa, aid, np_ = struct.unpack_from("<IIII", s["raw"], 4)
            if fl & 2:
                o_id_valid.append(aid)
            if (fl & 0x8) and (fl & 0x4):
                o_leaf_thread += 1
        if s["type"] == 1:
            size, sets = struct.unpack_from("<II", s["raw"], 12)
            assoc = s["raw"][20]
            line = struct.unpack_from("<H", s["raw"], 22)[0]
            if sets == 0x800 and assoc == 0x0F:
                o_l3 = (size, sets, assoc, line)
    print(f"old builder / 8 CPUs: len={len(old8):#x}, rev={old8[8]}, "
          f"ID_VALID nodes={len(o_id_valid)} ids={sorted(o_id_valid)}, "
          f"leaf-with-IS_THREAD={o_leaf_thread}, L3={o_l3} "
          f"product={o_l3[1]*o_l3[2]*o_l3[3]:#x} vs declared {o_l3[0]:#x}")

    new8 = mod.simulate_builder(procs8, levels, patched=True, template=tmpl_new)
    print(f"\npatched builder (combined PE template) / 8 CPUs: len={len(new8):#x}")
    sum8, _ = mod.summarize_and_validate_pptt(new8, procs8, levels, True, "new8", True)

    new16 = mod.simulate_builder(procs16, levels, patched=True, template=tmpl_new)
    print(f"\npatched builder (combined PE template) / 16 CPUs: len={len(new16):#x}")
    sum16, _ = mod.summarize_and_validate_pptt(new16, procs16, levels, True, "new16", True)

    abort_new = mod.simulate_builder(procs8[:5], levels, patched=True,
                                     template=tmpl_new, mad_zero_len_after=4)
    partial_old = mod.simulate_builder(procs8[:5], levels, patched=False,
                                       template=tmpl_old, mad_zero_len_after=4)
    assert abort_new is None
    assert partial_old is not None and len(partial_old) < 0x492
    print(f"\nzero-length MADT entry after 4 GICCs: patched -> abort (None); "
          f"old -> partial table len={len(partial_old):#x}")

    assert sum8["len"] == 0x492 and sum8["n_cpu"] == 8
    assert sum16["n_cpu"] == 16 and sum16["len"] == 0x89A
    print("\nCOMBINED-IMAGE PPTT SIMULATION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
