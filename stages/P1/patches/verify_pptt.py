#!/usr/bin/env python3
"""
Independent verification of p1_pptt.bin vs p0_input.bin:
  - full layer parse/validations (outer FV, LZMA, nested FV, FFS, PE)
  - byte-exact diff checks
  - P0 regression checks (PCCT absent, SSDT3 in file1, file2 SSDT1/SSDT2, BL31 MPAM)
  - separate high-level simulation of the original and patched PPTT builder
    for 8 CPUs (runtime dmesg topology) and 16 CPUs.
"""

from __future__ import annotations

import hashlib
import lzma
import struct
import sys
import uuid
from pathlib import Path

import capstone

BASE = Path("/tmp/opencode/hi1620/fix_work/p1")
IN_PATH = BASE / "p0_input.bin"
OUT_PATH = BASE / "pptt" / "p1_pptt.bin"
SRC_PATH = Path("/mnt/wd18T_resources/tmp/hi1620/hi1620")
SSDT3_PATH = Path("/tmp/opencode/hi1620/fix_work/fix_ssdt.aml")

EXPECTED_IN_SHA = "72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818"
EXPECTED_OUT_SHA = "1e47be4bcacd3109d6ac42a1eb61a5b6e83b86ab33cd19b09e6985ccbc01f330"
IMAGE_SIZE = 0x1000000
OUTER_FV_OFF, OUTER_FV_LEN = 0x8A0000, 0x2E0000
OUTER_FV_END = OUTER_FV_OFF + OUTER_FV_LEN
TARGET_FILE_OFF = 0x95EB38
TARGET_SEC_OFF = 0x95EB50
LZMA_OFF = 0x95EB68
LZMA_HDR = bytes.fromhex("5d00000001c0c5a50000000000")
REDEC_SIZE = 0xA5C5C0
NESTED_OFF = 0x80
NESTED_LEN = 0xA5C540
PPT_T_NESTED_OFF = 0x4C7EF8
FILE1_NESTED_OFF = 0x4B6978
FILE2_NESTED_OFF = 0x4D7238
PE_PAYLOAD_REL = 0x58
PE_SIZE = 0x7000
PE_NESTED_OFF = PPT_T_NESTED_OFF + PE_PAYLOAD_REL
PE_REDEC_OFF = NESTED_OFF + PE_NESTED_OFF

PATCH_SPECS = [
    ("template_revision", 0x6750, 1),
    ("helper_clear_id_valid", 0x068C, 4),
    ("helper_zero_acpi_id", 0x06B0, 4),
    ("l3_sets", 0x0938, 4),
    ("l3_assoc", 0x0940, 4),
    ("leaf_flags", 0x0E28, 4),
    ("madt_zero_len_abort", 0x0A28, 4),
]


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def u32(b, o=0):
    return struct.unpack_from("<I", b, o)[0]


def u64(b, o=0):
    return struct.unpack_from("<Q", b, o)[0]


def align_up(v, a):
    return (v + a - 1) & ~(a - 1)


def ffs_hdr_checksum(h: bytes) -> int:
    t = bytearray(h)
    t[16] = t[17] = t[23] = 0
    return (-sum(t)) & 0xFF


def validate_fv(fv: bytes, where: str):
    assert fv[0x28:0x2C] == b"_FVH", where
    assert fv[0x10:0x20] == bytes.fromhex("78e58c8c3d8a1c4f9935896185c32dd3"), where
    assert u64(fv, 0x20) == len(fv), where
    hlen = struct.unpack_from("<H", fv, 0x30)[0]
    assert hlen == 0x48, where
    assert (sum(struct.unpack_from("<36H", fv, 0)) & 0xFFFF) == 0, where
    return hlen


def parse_ffs_files(fv: bytes, hdr_len=0x48, check_ffs_checksum=True):
    files = []
    off = hdr_len
    trailing = None
    while off < len(fv):
        if fv[off:] == b"\xff" * (len(fv) - off):
            trailing = off
            break
        h = fv[off:off + 24]
        assert len(h) == 24
        if check_ffs_checksum:
            assert h[16] == ffs_hdr_checksum(h), f"ffs hdr cksum at {off:#x}"
        assert h[17] == 0xAA and h[23] == 0xF8, f"ffs marker at {off:#x}"
        size = int.from_bytes(h[20:23], "little")
        assert size >= 24 and off + size <= len(fv)
        files.append({
            "off": off, "size": size, "hdr": h,
            "guid": uuid.UUID(bytes_le=h[:16]), "guid_raw": h[:16],
            "type": h[18], "attr": h[19], "hc": h[16], "state": h[23],
            "raw": fv[off:off + size],
        })
        nxt = off + size
        if nxt == len(fv):
            off = nxt
            break
        al = align_up(nxt, 8)
        assert fv[nxt:al] == b"\xff" * (al - nxt), f"ffs pad at {nxt:#x}"
        off = al
    return files, trailing


def parse_sections(file_raw: bytes, where=""):
    p = 24
    out = []
    while p < len(file_raw):
        assert p + 4 <= len(file_raw), where
        sz = int.from_bytes(file_raw[p:p + 3], "little")
        typ = file_raw[p + 3]
        assert sz >= 4 and p + sz <= len(file_raw), (where, p, sz)
        out.append({
            "rel": p, "size": sz, "type": typ, "hdr": file_raw[p:p + 4],
            "payload": file_raw[p + 4:p + sz], "raw": file_raw[p:p + sz],
        })
        nxt = p + sz
        if nxt < len(file_raw):
            al = align_up(nxt, 4)
            assert file_raw[nxt:al] == b"\x00" * (al - nxt), (where, nxt)
            p = al
        else:
            p = nxt
    assert p == len(file_raw)
    return out


def decode_image(image: bytes):
    """Return dict with outer/nested structures and decompressed buffers."""
    assert len(image) == IMAGE_SIZE
    outer_fv = image[OUTER_FV_OFF:OUTER_FV_END]
    validate_fv(outer_fv, "outer FV")
    outer_files, outer_trailing = parse_ffs_files(outer_fv)
    t = outer_files[-1]
    assert t["off"] + OUTER_FV_OFF == TARGET_FILE_OFF
    assert t["guid_raw"] == bytes.fromhex("93fd219e729c154c8c4be77f1db2d792")
    assert t["type"] == 0x0B and t["attr"] == 0
    sec_off = TARGET_SEC_OFF - OUTER_FV_OFF
    sh = outer_fv[sec_off:sec_off + 24]
    sec_size = int.from_bytes(sh[0:3], "little")
    assert sh[3] == 0x02 and sh[4:20] == bytes.fromhex("98584eee143959429d6edc7bd79403cf")
    assert int.from_bytes(sh[20:22], "little") == 0x18
    assert int.from_bytes(sh[22:24], "little") == 1
    assert TARGET_SEC_OFF + sec_size == TARGET_FILE_OFF + t["size"]
    lz_off = TARGET_SEC_OFF + 0x18
    assert lz_off == LZMA_OFF
    payload = image[lz_off:lz_off + sec_size - 0x18]
    assert payload[:13] == LZMA_HDR
    redec = lzma.decompress(payload, format=lzma.FORMAT_ALONE)
    assert len(redec) == REDEC_SIZE
    raw_filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x1000000, "lc": 3, "lp": 0, "pb": 2}]
    assert lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=raw_filters).decompress(payload[13:]) == redec
    prefix = redec[:NESTED_OFF]
    nested = redec[NESTED_OFF:]
    assert len(nested) == NESTED_LEN
    assert nested == redec[NESTED_OFF:]
    validate_fv(nested, "nested FV")
    nfiles, ntrail = parse_ffs_files(nested)
    assert len(nfiles) == 112 and ntrail is not None
    assert nested[ntrail:] == b"\xff" * (len(nested) - ntrail)
    return {
        "image": image, "outer_files": outer_files, "target": t,
        "sec_hdr": sh, "sec_size": sec_size, "payload": payload,
        "lz_end": lz_off + len(payload), "redec": redec,
        "prefix": prefix, "nested": nested, "nfiles": nfiles,
        "ntrail": ntrail, "raw_filters": raw_filters,
    }


def check_p0_semantics(info, label):
    """Check P0-2/3/4 state from decoded layers. Returns details."""
    n = info["nested"]
    f1 = next(f for f in info["nfiles"] if f["off"] == FILE1_NESTED_OFF)
    f2 = next(f for f in info["nfiles"] if f["off"] == FILE2_NESTED_OFF)
    assert f1["guid"] == uuid.UUID("7e374e25-8e01-4fee-87f2-390c23c606cd")
    assert f2["guid"] == uuid.UUID("bdd079a1-d3e7-4427-a21a-caae62838919")
    s1 = parse_sections(f1["raw"], f"{label} file1")
    s2 = parse_sections(f2["raw"], f"{label} file2")
    sig1 = [s["payload"][:4] for s in s1]
    sig2 = [s["payload"][:4] for s in s2]
    assert sig1 == [b"FACS", b"FACP", b"GTDT", b"MCFG", b"SPCR", b"APIC",
                    b"DSDT", b"IORT", b"IORT", b"SSDT"], sig1
    assert sig2 == [b"SSDT", b"SSDT"], sig2
    assert b"PCCT" not in f2["raw"], "PCCT bytes present in file2"
    ssdt3 = s1[-1]["payload"]
    assert len(ssdt3) == 0xD6 and int.from_bytes(ssdt3[4:8], "little") == 0xD6
    assert (sum(ssdt3) & 0xFF) == 0 and ssdt3[8] == 2
    assert ssdt3[10:16] == b"HUAWEI" and ssdt3[16:24] == b"D920FIX "
    assert int.from_bytes(ssdt3[24:28], "little") == 1
    return {
        "file1": f1, "file2": f2, "s1": s1, "s2": s2,
        "ssdt3": ssdt3, "sig1": sig1, "sig2": sig2,
    }


def diff_ranges(a: bytes, b: bytes):
    idx = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    ranges = []
    if not idx:
        return ranges, 0
    s = p = idx[0]
    for i in idx[1:]:
        if i == p + 1:
            p = i
        else:
            ranges.append((s, p + 1))
            s = p = i
    ranges.append((s, p + 1))
    return ranges, len(idx)


# ---------------------------------------------------------------------------
# PPTT builder simulator (high-level mirror of the AcpiPptt code)
# ---------------------------------------------------------------------------
def make_ccsidr(line_exp: int, assoc: int, sets: int, wt_wb_ra_wa: int) -> int:
    """line_exp is log2(line)-4 (CCSIDR[2:0]); fields are 1-based counts."""
    assert 0 <= line_exp <= 7 and 1 <= assoc <= 256 and 1 <= sets <= 32768
    assert 0 <= wt_wb_ra_wa <= 0xF
    return (((wt_wb_ra_wa & 0xF) << 28) | (((sets - 1) & 0x7FFF) << 13)
            | (((assoc - 1) & 0x3FF) << 3) | (line_exp & 7))


def build_staging_caches(ccsidr_levels, patched: bool):
    """Mirror of 0x798 loop over 4 cache levels (L1I, L1D, L2, L3)."""
    caches = []
    for i in range(4):
        c = ccsidr_levels[i]
        type_attr = [0x04, 0x00, 0x08, 0x08][i]  # I, D, unified, unified
        attr = type_attr
        # Allocation type: only if WA (bit28) set does code enter the block;
        # WA=1,RA=0 -> 1 (write allocate); WA=1,RA=1 -> 2 (RW allocate);
        # WA=0 (any RA) -> 0 (read allocate).
        if c & (1 << 28):
            attr = (attr & ~3) | 1
            if c & (1 << 29):
                attr = (attr & ~3) | 2
        if c & (1 << 31):
            attr |= 0x10  # write-through; else write-back
        if i == 3:
            # L3 path at 0x930 (patched values)
            if patched:
                size, sets, assoc, attr, line = 0x2000000, 0x4000, 0x10, 0x0A, 0x80
            else:
                size, sets, assoc, attr, line = 0x2000000, 0x800, 0x0F, 0x0A, 0x80
        else:
            line = 1 << ((c & 7) + 4)
            sets = ((c >> 13) & 0x7FFF) + 1
            # Actual code: lsr x0,x20,#3; add w0,#1; uxtb w0 => low 8 bits
            assoc = ((c >> 3) + 1) & 0xFF
            size = (sets * assoc * line) & 0xFFFFFFFF
        caches.append({
            "type": 1, "length": 0x18, "flags": 0x7F, "next": 0,
            "size": size, "sets": sets, "assoc": assoc,
            "attributes": attr, "line": line,
        })
    return caches


def pack_cache(c):
    return struct.pack("<BBHIIIIBBH", c["type"], c["length"], 0, c["flags"],
                       c["next"], c["size"], c["sets"], c["assoc"],
                       c["attributes"], c["line"])


def parse_pptt(blob: bytes):
    """Parse PPTT sequentially into structures with absolute-in-table offsets."""
    assert blob[:4] == b"PPTT"
    length = u32(blob, 4)
    assert length == len(blob)
    structs = []
    p = 0x24
    while p < length:
        typ, ln = blob[p], blob[p + 1]
        assert ln >= 2 and p + ln <= length, (p, typ, ln)
        structs.append({"off": p, "type": typ, "len": ln, "raw": blob[p:p + ln]})
        p += ln
    assert p == length
    return structs


def simulate_builder(procs, ccsidr_levels, patched: bool, template: bytes,
                     mad_zero_len_after=None):
    """Simulate ReadyToBoot builder 0x798 for GICC entries.

    procs: list of (uid, mpidr) for enabled GICC entries.
    If mad_zero_len_after=k, stop at a zero-length MADT entry after k GICCs;
    patched builder aborts (returns None), old builder installs partial table.
    """
    assert len(template) == 0x24
    table = bytearray(0x8000)
    total = 0x24
    remaining = 0x8000 - 0x24
    table[:0x24] = template
    staging = build_staging_caches(ccsidr_levels, patched)

    pkg_cache = {}
    cluster_cache = {}
    core_cache = {}
    helper_cache = {}

    def put(off, data):
        table[off:off + len(data)] = data

    def append_struct(data):
        nonlocal total, remaining
        off = total
        put(off, data)
        total += len(data)
        remaining -= len(data)
        return off

    def mk_proc(flags, parent, acpi_id, num_priv, length, priv_offsets=()):
        b = struct.pack("<BBHIIII", 0, length, 0, flags, parent, acpi_id, num_priv)
        for po in priv_offsets:
            b += struct.pack("<I", po)
        assert len(b) == length
        return b

    def mk_cache_with_next(c, next_off):
        cc = dict(c)
        cc["next"] = next_off
        return pack_cache(cc)

    def helper_create(parent_core_off, uid):
        nonlocal total, remaining
        node_off = total
        length = 0x20
        flags = 0x10 if patched else 0x12
        acpi_id = 0 if patched else uid
        priv_offsets = []
        # reserve node space (fields written before caches are copied)
        total += length
        remaining -= length
        for k in range(3):
            priv_offsets.append(total)
            append_struct(pack_cache(staging[k]))
        # Link L1I and L1D next-level to the L2 structure (third private res).
        l2_off = priv_offsets[2]
        table[priv_offsets[0] + 8:priv_offsets[0] + 12] = struct.pack("<I", l2_off)
        table[priv_offsets[1] + 8:priv_offsets[1] + 12] = struct.pack("<I", l2_off)
        # staging L2 next stays 0 (already)
        node = mk_proc(flags, parent_core_off, acpi_id, 3, length, priv_offsets)
        put(node_off, node)
        return node_off

    id_template = struct.pack("<BBH", 2, 0x1E, 0) + b"HISI" + b"\x00" * 22

    install = None
    aborted = False
    for idx, (uid, mpidr) in enumerate(procs):
        if mad_zero_len_after is not None and idx == mad_zero_len_after:
            if patched:
                aborted = True
                break
            # old code logged and broke out -> finalize partial table
            break
        aff2 = (mpidr >> 16) & 0xFF
        aff1 = (mpidr >> 8) & 0xFF
        # aff3 and aff0 are extracted in code but unused (aff0 overwritten)
        pkg_idx = (aff2 >> 5) & 3
        cluster_idx = (aff2 >> 3) & 0xF
        slot = aff2 & 7
        core_idx = cluster_idx * 8 + slot
        helper_idx = core_idx * 4 + aff1

        if pkg_idx not in pkg_cache:
            node_off = total
            # append 0x18-byte node, then 0x1e ID struct right after it
            total += 0x18
            remaining -= 0x18
            id_off = total
            append_struct(id_template)
            node = mk_proc(0x11, 0, 0, 1, 0x18, [id_off])
            put(node_off, node)
            pkg_cache[pkg_idx] = node_off
        pkg_off = pkg_cache[pkg_idx]

        if cluster_idx not in cluster_cache:
            node_off = total
            total += 0x18
            remaining -= 0x18
            l3_off = total
            append_struct(pack_cache(staging[3]))
            node = mk_proc(0x10, pkg_off, 0, 1, 0x18, [l3_off])
            put(node_off, node)
            cluster_cache[cluster_idx] = node_off
        cluster_off = cluster_cache[cluster_idx]

        if core_idx not in core_cache:
            node_off = total
            node = mk_proc(0x10, cluster_off, 0, 0, 0x14)
            append_struct(node)
            core_cache[core_idx] = node_off
        core_off = core_cache[core_idx]

        if helper_idx not in helper_cache:
            helper_off = helper_create(core_off, uid)
            helper_cache[helper_idx] = helper_off
        helper_off = helper_cache[helper_idx]

        # Leaf node for this GICC/CPU
        if remaining >= 0x14:
            leaf_flags = 0x1A if patched else 0x1E
            leaf_off = total
            leaf = mk_proc(leaf_flags, helper_off, uid, 0, 0x14)
            append_struct(leaf)

    if aborted:
        return None

    # Finalize header length + checksum (0x11c0 sum/neg)
    table[4:8] = struct.pack("<I", total)
    table[9] = 0
    table[9] = (-sum(table[:total])) & 0xFF
    blob = bytes(table[:total])
    assert (sum(blob) & 0xFF) == 0
    return blob


def summarize_and_validate_pptt(blob, procs, ccsidr_levels, patched: bool,
                                label: str, verbose: bool = True):
    """Validate generated PPTT for spec/internal consistency; return summary."""
    structs = parse_pptt(blob)
    length = u32(blob, 4)
    assert blob[:4] == b"PPTT"
    assert blob[8] == (2 if patched else 1), blob[8]
    assert (sum(blob) & 0xFF) == 0
    assert blob[10:16] == b"HISI  " and blob[16:24] == b"HIP08   "
    assert blob[24:28] == b"\x00\x00\x00\x00" and blob[28:32] == b"HISI"
    assert blob[32:36] == bytes.fromhex("24111520")
    by_off = {s["off"]: s for s in structs}
    cache_by_off = {}

    # Parse structures into dicts
    procs_nodes = []
    caches = []
    id_structs = []
    for s in structs:
        if s["type"] == 0:
            assert s["len"] >= 0x14
            flags, parent, aid, npriv = struct.unpack_from("<IIII", s["raw"], 4)
            assert s["len"] == 0x14 + 4 * npriv, ("proc len", s["off"])
            priv = list(struct.unpack_from(f"<{npriv}I", s["raw"], 0x14)) if npriv else []
            node = {"off": s["off"], "len": s["len"], "flags": flags,
                    "parent": parent, "id": aid, "npriv": npriv, "priv": priv,
                    "raw": s["raw"], "kind": "proc"}
            procs_nodes.append(node)
        elif s["type"] == 1:
            assert s["len"] == 0x18, ("cache len", s["off"])
            flags, nxt, size, sets, assoc = struct.unpack_from("<IIIIB", s["raw"], 4)
            attr, line = struct.unpack_from("<BH", s["raw"], 0x15)
            assert s["raw"][2:4] == b"\x00\x00"
            assert flags == 0x7F, ("cache flags", s["off"], flags)
            assert line != 0 and assoc != 0 and sets != 0
            assert size == sets * assoc * line, ("cache product", s["off"], size, sets, assoc, line)
            assert (attr & 0x03) in (0, 1, 2, 3)
            assert ((attr >> 2) & 0x03) in (0, 1, 2, 3)
            assert ((attr >> 4) & 0x01) in (0, 1)
            assert nxt == 0 or (nxt in by_off and by_off[nxt]["type"] == 1)
            cache = {"off": s["off"], "type": 1, "len": 0x18, "flags": flags, "next": nxt,
                     "size": size, "sets": sets, "assoc": assoc,
                     "attr": attr, "line": line, "raw": s["raw"], "kind": "cache"}
            caches.append(cache)
            cache_by_off[s["off"]] = cache
        elif s["type"] == 2:
            assert s["len"] == 0x1E, ("id len", s["off"])
            assert s["raw"][2:4] == b"\x00\x00"
            assert s["raw"][4:8] == b"HISI"
            id_structs.append({"off": s["off"], "len": 0x1E, "raw": s["raw"], "kind": "id"})
        else:
            raise AssertionError(("unknown PPTT type", s["type"], s["off"]))

    n_cpu = len(procs)
    # Processor flags/IDs/parent links
    proc_by_off = {n["off"]: n for n in procs_nodes}
    roots = [n for n in procs_nodes if n["parent"] == 0]
    assert len(roots) == 1 and (roots[0]["flags"] & 0x1), "single physical package root"
    id_valid_nodes = [n for n in procs_nodes if n["flags"] & 0x2]
    leaves = [n for n in procs_nodes if n["flags"] & 0x8]
    for n in procs_nodes:
        assert n["parent"] == 0 or n["parent"] in proc_by_off, ("bad parent", n["off"])
        if n["parent"] in proc_by_off:
            assert proc_by_off[n["parent"]]["off"] < n["off"], "parent must precede child"
        if not (n["flags"] & 0x2):
            assert n["id"] == 0, ("non-ID_VALID node has nonzero ID", n["off"], n["id"])
        # no node should be marked IS_THREAD in this single-thread topology
        assert not (n["flags"] & 0x4), ("IS_THREAD still set", hex(n["off"]))
    assert len(id_valid_nodes) == n_cpu, ("ID_VALID count", len(id_valid_nodes), n_cpu)
    assert len(leaves) == n_cpu, ("leaf count", len(leaves), n_cpu)
    for n in id_valid_nodes:
        assert n["flags"] == 0x1A, ("leaf flags", hex(n["off"]), hex(n["flags"]))
        assert (n["flags"] & 0x8) and (n["flags"] & 0x2) and not (n["flags"] & 4)
        assert n["npriv"] == 0
    ids = sorted(n["id"] for n in id_valid_nodes)
    assert ids == list(range(n_cpu)), ("UID set", ids)
    # No cycles / all reachable from root via parent chain
    for n in procs_nodes:
        seen = set()
        cur = n
        while cur["parent"] != 0:
            assert cur["off"] not in seen
            seen.add(cur["off"])
            cur = proc_by_off[cur["parent"]]
        assert cur is roots[0]

    # Structured hierarchy + cache checks per leaf/CPU
    roots_children = [n for n in procs_nodes if n["parent"] == roots[0]["off"]]
    # Root private resource = ID structure type 2
    assert roots[0]["npriv"] == 1 and len(roots[0]["priv"]) == 1
    assert roots[0]["priv"][0] in by_off and by_off[roots[0]["priv"][0]]["type"] == 2
    assert roots[0]["id"] == 0 and not (roots[0]["flags"] & 2)

    exp_cache_specs = {}
    # Expected caches derived from synthetic CCSIDR values
    st = build_staging_caches(ccsidr_levels, patched)
    l1i_exp, l1d_exp, l2_exp, l3_exp = st

    def cache_fields_match(c, exp, label):
        assert c["size"] == exp["size"], (label, "size", hex(c["off"]), hex(c["size"]), hex(exp["size"]))
        assert c["sets"] == exp["sets"], (label, "sets")
        assert c["assoc"] == exp["assoc"], (label, "assoc")
        assert c["line"] == exp["line"], (label, "line")
        assert c["attr"] == exp["attributes"], (label, "attr", hex(c["off"]), hex(c["attr"]), hex(exp["attributes"]))
        return c

    leaf_chains = []
    for leaf in sorted(leaves, key=lambda x: x["id"]):
        helper = proc_by_off[leaf["parent"]]
        assert helper["npriv"] == 3 and helper["flags"] == 0x10, ("helper node", hex(helper["off"]), helper["flags"])
        assert helper["id"] == 0
        assert len(helper["priv"]) == 3
        c0 = cache_by_off[helper["priv"][0]]
        c1 = cache_by_off[helper["priv"][1]]
        c2 = cache_by_off[helper["priv"][2]]
        assert c0["type"] == 1 and c1["type"] == 1 and c2["type"] == 1
        cache_fields_match(c0, l1i_exp, "L1I")
        cache_fields_match(c1, l1d_exp, "L1D")
        cache_fields_match(c2, l2_exp, "L2")
        assert ((c0["attr"] >> 2) & 3) == 1, "L1I cache type instruction"
        assert ((c1["attr"] >> 2) & 3) == 0, "L1D cache type data"
        assert ((c2["attr"] >> 2) & 3) == 2, "L2 cache type unified"
        assert c0["next"] == c2["off"] and c1["next"] == c2["off"] and c2["next"] == 0
        core = proc_by_off[helper["parent"]]
        assert core["npriv"] == 0 and core["flags"] == 0x10 and core["id"] == 0
        cluster = proc_by_off[core["parent"]]
        assert cluster["npriv"] == 1 and cluster["flags"] == 0x10 and cluster["id"] == 0
        l3 = cache_by_off[cluster["priv"][0]]
        cache_fields_match(l3, l3_exp, "L3")
        assert l3["next"] == 0
        assert ((l3["attr"] >> 2) & 3) == 2, "L3 cache type unified"
        if patched:
            assert l3["size"] == 0x2000000 and l3["sets"] == 0x4000
            assert l3["assoc"] == 0x10 and l3["line"] == 0x80
            assert l3["attr"] == 0x0A
            assert l3["sets"] * l3["assoc"] * l3["line"] == 0x2000000
        # cluster parent must be package root (or intermediate cluster? code has one cluster level)
        assert cluster["parent"] == roots[0]["off"] or cluster["parent"] in proc_by_off
        leaf_chains.append({
            "uid": leaf["id"], "leaf": leaf["off"], "helper": helper["off"],
            "core": core["off"], "cluster": cluster["off"], "root": roots[0]["off"],
            "L1I": c0["off"], "L1D": c1["off"], "L2": c2["off"], "L3": l3["off"],
            "leaf_flags": leaf["flags"], "attr": (c0["attr"], c1["attr"], c2["attr"], l3["attr"]),
        })
    # Verify uniqueness of cache nodes referenced and all caches referenced
    ref_caches = set()
    for n in procs_nodes:
        for po in n["priv"]:
            if by_off[po]["type"] == 1:
                ref_caches.add(po)
    assert ref_caches == {c["off"] for c in caches}
    # Expected counts per structure role for our synthetic topologies
    pkg_nodes = [n for n in procs_nodes if n["flags"] & 0x1]
    cluster_nodes = [n for n in procs_nodes if n["npriv"] == 1 and not (n["flags"] & 1)]
    core_nodes = [n for n in procs_nodes if n["npriv"] == 0 and n not in leaves]
    helper_nodes = [n for n in procs_nodes if n["npriv"] == 3]
    assert len(pkg_nodes) == 1
    assert len(helper_nodes) == n_cpu
    summary = {
        "len": length, "n_cpu": n_cpu, "revision": blob[8],
        "struct_count": len(structs),
        "proc_count": len(procs_nodes), "cache_count": len(caches),
        "id_count": len(id_structs),
        "package_nodes": pkg_nodes, "cluster_nodes": cluster_nodes,
        "core_nodes": core_nodes, "helper_nodes": helper_nodes,
        "leaf_nodes": leaves, "caches": caches, "id_nodes": id_structs,
        "leaf_chains": leaf_chains, "structs": structs,
        "l3": l3_exp, "l1i": l1i_exp, "l1d": l1d_exp, "l2": l2_exp,
    }
    if verbose:
        print(f"[{label}] PPTT len={length:#x} rev={blob[8]} checksum_sum={sum(blob)&0xff} "
              f"structs={len(structs)} procs={len(procs_nodes)} caches={len(caches)} id={len(id_structs)}")
        print(f"  nodes: package={len(pkg_nodes)} cluster={len(cluster_nodes)} "
              f"core={len(core_nodes)} helper={len(helper_nodes)} leaf={len(leaves)}")
        print(f"  cache templates: L1I size={l1i_exp['size']:#x} sets={l1i_exp['sets']} assoc={l1i_exp['assoc']} line={l1i_exp['line']} attr={l1i_exp['attributes']:#04x}")
        print(f"                   L1D size={l1d_exp['size']:#x} sets={l1d_exp['sets']} assoc={l1d_exp['assoc']} line={l1d_exp['line']} attr={l1d_exp['attributes']:#04x}")
        print(f"                   L2  size={l2_exp['size']:#x} sets={l2_exp['sets']} assoc={l2_exp['assoc']} line={l2_exp['line']} attr={l2_exp['attributes']:#04x}")
        print(f"                   L3  size={l3_exp['size']:#x} sets={l3_exp['sets']} assoc={l3_exp['assoc']} line={l3_exp['line']} attr={l3_exp['attributes']:#04x}")
        print(f"  ID_VALID nodes={len(id_valid_nodes)} unique UIDs={ids[0]}..{ids[-1]} "
              f"all flags=0x1a, IS_THREAD=0; non-ID_VALID nodes IDs all zero")
        print("  leaf chains (UID: leaf -> helper -> core -> cluster -> root; caches L1I/L1D/L2/L3):")
        for ch in leaf_chains:
            print(f"    CPU {ch['uid']:2d}: leaf {ch['leaf']:#05x} -> helper {ch['helper']:#05x} -> "
                  f"core {ch['core']:#05x} -> cluster {ch['cluster']:#05x} -> root {ch['root']:#05x}; "
                  f"caches {ch['L1I']:#05x}/{ch['L1D']:#05x}/{ch['L2']:#05x}/{ch['L3']:#05x}")
        print("  structure layout summary (type:offset+len count):")
        groups = []
        def add_group(name, lst, typ):
            offs = [x["off"] for x in lst]
            lens = sorted(set(x["len"] for x in lst))
            print(f"    {name:<16} type={typ} count={len(lst):2d} len={lens} offsets={min(offs):#05x}..{max(offs):#05x}")
        add_group("package node", pkg_nodes, 0)
        add_group("cluster node", cluster_nodes, 0)
        add_group("core node", core_nodes, 0)
        add_group("helper node", helper_nodes, 0)
        add_group("leaf node", leaves, 0)
        add_group("ID struct", id_structs, 2)
        l1i_nodes = [by_off[ch["L1I"]] for ch in leaf_chains]
        l1d_nodes = [by_off[ch["L1D"]] for ch in leaf_chains]
        l2_nodes = [by_off[ch["L2"]] for ch in leaf_chains]
        # unique L3 nodes
        l3_nodes = []
        seen = set()
        for ch in leaf_chains:
            if ch["L3"] not in seen:
                seen.add(ch["L3"])
                l3_nodes.append(by_off[ch["L3"]])
        add_group("cache L1I", l1i_nodes, 1)
        add_group("cache L1D", l1d_nodes, 1)
        add_group("cache L2", l2_nodes, 1)
        add_group("cache L3", l3_nodes, 1)
        print(f"  total accounted bytes = header 0x24 + sum(struct lens) = {sum(s['len'] for s in structs)+0x24:#x} == table len {length:#x}")
    return summary, (procs_nodes, caches, id_structs)


def main():
    print("== hashes / files ==")
    in_bytes = IN_PATH.read_bytes()
    out_bytes = OUT_PATH.read_bytes()
    print(f"input  {IN_PATH}: {len(in_bytes)} bytes sha256={sha(in_bytes)}")
    print(f"output {OUT_PATH}: {len(out_bytes)} bytes sha256={sha(out_bytes)}")
    assert sha(in_bytes) == EXPECTED_IN_SHA
    assert sha(out_bytes) == EXPECTED_OUT_SHA
    assert len(in_bytes) == len(out_bytes) == IMAGE_SIZE

    print("\n== decode layers ==")
    di = decode_image(in_bytes)
    do = decode_image(out_bytes)
    print(f"input  outer FFS off={di['target']['off']+OUTER_FV_OFF:#x} size={di['target']['size']:#x} "
          f"hdr_cksum={di['target']['hc']:#04x}; section size={di['sec_size']:#x}; "
          f"LZMA payload={len(di['payload']):#x}; end={di['lz_end']:#x}")
    print(f"output outer FFS off={do['target']['off']+OUTER_FV_OFF:#x} size={do['target']['size']:#x} "
          f"hdr_cksum={do['target']['hc']:#04x}; section size={do['sec_size']:#x}; "
          f"LZMA payload={len(do['payload']):#x}; end={do['lz_end']:#x}")
    print(f"output outer tail 0xFF {do['lz_end']:#x}..{OUTER_FV_END:#x} "
          f"({OUTER_FV_END-do['lz_end']:#x} bytes) all_ff={set(out_bytes[do['lz_end']:OUTER_FV_END])=={0xff}}")
    print(f"decompressed len both = {len(di['redec']):#x}; prefix identical={di['prefix']==do['prefix']}; "
          f"nested FV len={len(di['nested']):#x}; nested files={len(do['nfiles'])}")

    print("\n== outer image diff vs input ==")
    ranges, nchanged = diff_ranges(in_bytes, out_bytes)
    print(f"total changed bytes in 16MiB image: {nchanged} in {len(ranges)} contiguous ranges")
    outside = [(s, e) for s, e in ranges if not (TARGET_FILE_OFF <= s < OUTER_FV_END)]
    print(f"changed bytes outside target outer FFS [{TARGET_FILE_OFF:#x},{OUTER_FV_END:#x}): {sum(e-s for s,e in outside)}")
    assert not outside
    assert out_bytes[:TARGET_FILE_OFF] == in_bytes[:TARGET_FILE_OFF]
    assert out_bytes[OUTER_FV_END:] == in_bytes[OUTER_FV_END:]
    # Header byte diffs
    for name, off in [("outer FFS hdr checksum", TARGET_FILE_OFF + 16),
                      ("outer FFS size bytes", TARGET_FILE_OFF + 20),
                      ("outer section size bytes", TARGET_SEC_OFF)]:
        rng = 1 if "checksum" in name else (2 if "FFS size" in name else 2)
        oldb = in_bytes[off:off + rng]
        newb = out_bytes[off:off + rng]
        if oldb != newb:
            print(f"  {name} @ {off:#x}: {oldb.hex()} -> {newb.hex()}")
    assert in_bytes[TARGET_FILE_OFF + 17] == out_bytes[TARGET_FILE_OFF + 17] == 0xAA
    assert in_bytes[TARGET_FILE_OFF + 23] == out_bytes[TARGET_FILE_OFF + 23] == 0xF8
    # Compare payload/tail region: old [0x95eb68, old_end) vs new [0x95eb68, new_end) + FF tail
    print(f"  old payload region {LZMA_OFF:#x}..{di['lz_end']:#x}; new payload region {LZMA_OFF:#x}..{do['lz_end']:#x}")

    print("\n== decompressed byte diff (must be only AcpiPptt PE patches) ==")
    dranges, dn = diff_ranges(di["redec"], do["redec"])
    print(f"decompressed changed bytes: {dn} in {len(dranges)} ranges")
    pe_old = di["redec"][PE_REDEC_OFF:PE_REDEC_OFF + PE_SIZE]
    pe_new = do["redec"][PE_REDEC_OFF:PE_REDEC_OFF + PE_SIZE]
    assert len(pe_old) == len(pe_new) == PE_SIZE
    patch_abs = set()
    for name, off, ln in PATCH_SPECS:
        for i in range(ln):
            if pe_old[off + i] != pe_new[off + i]:
                patch_abs.add(PE_REDEC_OFF + off + i)
    actual_abs = {i for i, (a, b) in enumerate(zip(di["redec"], do["redec"])) if a != b}
    assert actual_abs == patch_abs, (len(actual_abs), len(patch_abs))
    # Print exact changed bytes per patch site
    for name, off, ln in PATCH_SPECS:
        oldb = pe_old[off:off + ln]
        newb = pe_new[off:off + ln]
        changed = [i for i in range(ln) if oldb[i] != newb[i]]
        print(f"  {name:<22} PE+{off:#05x} nested {PE_NESTED_OFF+off:#07x} redec {PE_REDEC_OFF+off:#07x} "
              f"bytes {oldb.hex()} -> {newb.hex()} (changed offsets {changed})")

    print("\n== nested FFS/FV diff ==")
    assert len(di["nfiles"]) == len(do["nfiles"]) == 112
    changed_files = []
    for idx, (a, b) in enumerate(zip(di["nfiles"], do["nfiles"])):
        assert a["off"] == b["off"] and a["size"] == b["size"] and a["hdr"] == b["hdr"], idx
        if a["raw"] != b["raw"]:
            changed_files.append((idx, a, b))
    print(f"nested FFS files with any byte change: {len(changed_files)} -> "
          f"{[(i, hex(a['off']), hex(a['size']), str(a['guid'])) for i,a,b in changed_files]}")
    assert len(changed_files) == 1 and changed_files[0][1]["off"] == PPT_T_NESTED_OFF
    idx, a, b = changed_files[0]
    assert a["size"] == b["size"] == 0x706E and a["hdr"] == b["hdr"]
    assert a["hdr"][16] == ffs_hdr_checksum(a["hdr"]) and b["hdr"][16] == ffs_hdr_checksum(b["hdr"])
    secs_old = parse_sections(a["raw"], "AcpiPptt old")
    secs_new = parse_sections(b["raw"], "AcpiPptt new")
    assert [(s["type"], s["size"], s["rel"]) for s in secs_old] == \
           [(s["type"], s["size"], s["rel"]) for s in secs_new]
    print("  AcpiPptt FFS size/header unchanged: 0x706e, hdr_cksum=0x%02x; sections: %s" %
          (a["hc"], [(hex(s["rel"]), hex(s["size"]), hex(s["type"])) for s in secs_new]))
    # AcpiPptt diff must be exactly patch bytes inside PE payload
    tdiff = {i: (a["raw"][i], b["raw"][i]) for i in range(len(a["raw"])) if a["raw"][i] != b["raw"][i]}
    assert set(tdiff.keys()) == {PE_PAYLOAD_REL + k for k in
                                 {off + i for _, off, ln in PATCH_SPECS for i in range(ln)
                                  if pe_old[off + i] != pe_new[off + i]}}
    print(f"  AcpiPptt FFS changed bytes: {len(tdiff)} (exactly PE patch bytes at file+0x58+PE offset)")
    print(f"  nested FV header identical={di['nested'][:0x48]==do['nested'][:0x48]}; "
          f"trailing FF identical={di['nested'][di['ntrail']:]==do['nested'][do['ntrail']:]}")

    print("\n== disassembly: original -> patched (Capstone AArch64) ==")
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for name, off, ln in PATCH_SPECS:
        if ln == 1:
            print(f"  {name:<22} data @PE+{off:#x}: {pe_old[off]:#04x} -> {pe_new[off]:#04x} (PPTT header revision)")
        else:
            io = next(md.disasm(pe_old[off:off + 4], off))
            inew = next(md.disasm(pe_new[off:off + 4], off))
            print(f"  {name:<22} @PE+{off:#x}: {pe_old[off:off+4].hex()} `{io.mnemonic} {io.op_str}` -> "
                  f"{pe_new[off:off+4].hex()} `{inew.mnemonic} {inew.op_str}`")
    # Explicit branch-target decode check for abort patch
    ins_abort = next(md.disasm(pe_new[0xA28:0xA2C], 0xA28))
    assert ins_abort.mnemonic == "b" and ins_abort.op_str == "#0xeb8", (ins_abort.mnemonic, ins_abort.op_str)
    # PE metadata / relocations sanity
    assert u32(pe_old, 0x80 + 24 + 0x40) == 0 and u32(pe_new, 0x80 + 24 + 0x40) == 0
    assert pe_old[0x6E00:0x7000] == pe_new[0x6E00:0x7000], "reloc section changed"
    print("  PE checksum field remains 0; .reloc section byte-identical; patch sites not relocated")

    print("\n== P0 regression checks (input and output) ==")
    pin = check_p0_semantics(di, "input")
    pout = check_p0_semantics(do, "output")
    assert pin["file1"]["raw"] == pout["file1"]["raw"]
    assert pin["file2"]["raw"] == pout["file2"]["raw"]
    assert pin["ssdt3"] == pout["ssdt3"]
    print(f"ACPI file1: {len(pout['s1'])} sections sigs={[s.decode() for s in pout['sig1']]} "
          f"size={pout['file1']['size']:#x} hdr_cksum={pout['file1']['hc']:#04x}; "
          f"SSDT3 len={len(pout['ssdt3']):#x} sha256={sha(pout['ssdt3'])}")
    if SSDT3_PATH.exists():
        assert pout["ssdt3"] == SSDT3_PATH.read_bytes()
        print(f"  SSDT3 payload equals fix_ssdt.aml ({SSDT3_PATH})")
    print(f"ACPI file2: {len(pout['s2'])} sections sigs={[s.decode() for s in pout['sig2']]} "
          f"size={pout['file2']['size']:#x} hdr_cksum={pout['file2']['hc']:#04x}; "
          f"PCCT bytes in file2: {b'PCCT' in pout['file2']['raw']}")
    assert pout["ssdt3"] == pin["ssdt3"] and pout["file2"]["raw"] == pin["file2"]["raw"]
    print("  file1/file2 raw bytes and SSDT3 payload identical between input and output")

    print("\n== original source comparison (BL31 MPAM P0-1 intact) ==")
    if SRC_PATH.exists():
        src = SRC_PATH.read_bytes()
        branges, bn = diff_ranges(out_bytes[0xBA0000:], src[0xBA0000:])
        print(f"output vs original source in 0xba0000..0x1000000: {bn} changed bytes in {len(branges)} ranges")
        for s, e in branges:
            print(f"  {0xBA0000+s:#08x}..{0xBA0000+e:#08x} len={e-s}: "
                  f"{src[0xBA0000+s:0xBA0000+e].hex()} -> {out_bytes[0xBA0000+s:0xBA0000+e].hex()}")
        assert [(0xBA0000 + s, 0xBA0000 + e) for s, e in branges] == [
            (0xBA314C, 0xBA3150), (0xBA32E4, 0xBA32E8), (0xBB1E9C, 0xBB1EB4)]
        assert out_bytes[0xBA0000:] == in_bytes[0xBA0000:]
        print("  output 0xba0000.. identical to p0_input; BL31 diff vs original = the 32-byte MPAM fix")
    else:
        print("  original source not present, skipped")

    print("\n== PPTT builder simulation ==")
    # Synthetic CCSIDR values consistent with 64K 4-way L1, 512K 8-way L2, 64B line.
    ccsidr = {
        "L1I": make_ccsidr(2, 4, 256, 0b0110),  # WT0 WB1 RA1 WA0 -> attr 0x04
        "L1D": make_ccsidr(2, 4, 256, 0b0111),  # WT0 WB1 RA1 WA1 -> attr 0x02
        "L2":  make_ccsidr(2, 8, 1024, 0b0111), # WT0 WB1 RA1 WA1 -> attr 0x0a
        "L3":  0,  # unused, hardcoded L3 path
    }
    ccs_levels = [ccsidr["L1I"], ccsidr["L1D"], ccsidr["L2"], ccsidr["L3"]]
    print("synthetic CCSIDR (offline no hardware registers): " +
          ", ".join(f"{k}={v:#010x}" for k, v in ccsidr.items()))

    procs8 = [
        (0, 0x180000), (1, 0x180100), (2, 0x180200), (3, 0x180300),
        (4, 0x190000), (5, 0x190100), (6, 0x190200), (7, 0x190300),
    ]
    procs16 = []
    uid = 0
    for slot in range(4):
        for aff1 in range(4):
            procs16.append((uid, (0x18 + slot) << 16 | aff1 << 8))
            uid += 1
    assert [p[0] for p in procs16] == list(range(16))
    tmpl_old = pe_old[0x6748:0x6748 + 0x24]
    tmpl_new = pe_new[0x6748:0x6748 + 0x24]
    assert tmpl_old[8] == 1 and tmpl_new[8] == 2

    # Old builder on 8 CPUs: reproduces dmesg observed total length 0x492
    old8 = simulate_builder(procs8, ccs_levels, patched=False, template=tmpl_old)
    print(f"old builder / 8 CPUs: len={len(old8):#x} (dmesg observed runtime PPTT length was 0x492)")
    assert len(old8) == 0x492
    # Old defects summary
    o_st = parse_pptt(old8)
    o_procs = []
    for s in o_st:
        if s["type"] == 0 and s["len"] >= 0x14:
            fl, pa, aid, np_ = struct.unpack_from("<IIII", s["raw"], 4)
            o_procs.append((s["off"], fl, aid, np_))
    o_id_valid = [x for x in o_procs if x[1] & 2]
    o_leaf_thread = [x for x in o_procs if (x[1] & 0x8) and (x[1] & 0x4)]
    o_ids = sorted(x[2] for x in o_id_valid)
    o_l3 = None
    for s in o_st:
        if s["type"] == 1:
            size, sets = struct.unpack_from("<II", s["raw"], 12)
            assoc = s["raw"][20]
            line = struct.unpack_from("<H", s["raw"], 22)[0]
            if sets == 0x800 and assoc == 0x0F:
                o_l3 = (size, sets, assoc, line)
    print(f"  old defects: rev={old8[8]}, ID_VALID nodes={len(o_id_valid)} for 8 CPUs ids={o_ids}, "
          f"leaf-with-IS_THREAD={len(o_leaf_thread)}, L3(size,sets,assoc,line)={o_l3} "
          f"product={o_l3[1]*o_l3[2]*o_l3[3]:#x} vs declared {o_l3[0]:#x}")

    # Patched builder 8 CPUs
    new8 = simulate_builder(procs8, ccs_levels, patched=True, template=tmpl_new)
    print(f"\npatched builder / 8 CPUs: len={len(new8):#x}")
    sum8, objs8 = summarize_and_validate_pptt(new8, procs8, ccs_levels, True, "new8", True)

    # Patched builder 16 CPUs
    new16 = simulate_builder(procs16, ccs_levels, patched=True, template=tmpl_new)
    print(f"\npatched builder / 16 CPUs: len={len(new16):#x}")
    sum16, objs16 = summarize_and_validate_pptt(new16, procs16, ccs_levels, True, "new16", True)

    # Optional zero-length MADT-entry hardening simulation
    abort_new = simulate_builder(procs8[:5], ccs_levels, patched=True,
                                 template=tmpl_new, mad_zero_len_after=4)
    partial_old = simulate_builder(procs8[:5], ccs_levels, patched=False,
                                   template=tmpl_old, mad_zero_len_after=4)
    assert abort_new is None
    assert partial_old is not None and len(partial_old) < 0x492
    print(f"\nzero-length MADT entry after 4 GICCs: patched -> no table installed (abort); "
          f"old -> partial table len={len(partial_old):#x} installed")

    # Final assertions on 8/16
    assert sum8["len"] == 0x492 and sum8["n_cpu"] == 8
    assert sum16["n_cpu"] == 16
    assert sum16["len"] == 0x89A  # computed layout: 0x24+0x36+0x30+4*0x14+16*0x68+16*0x14
    print("\nALL INDEPENDENT VERIFICATION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
