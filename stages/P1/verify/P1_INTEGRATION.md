# Hi1620/D920S10 P1 Integration Report — PPTT + CPPC + ACPI Combined

**Date:** 2026-12-23 (HKT)
**Owner:** P1-INT integration subagent
**Working directory:** `/tmp/opencode/hi1620/fix_work/p1/integration/`

## Verdict

**PASS (static integration + independent verification).**

`p1_combined.bin` contains all three P1 component changes on top of P0:
the 16-byte `AcpiPptt` PE patch (7 semantic fixes), the 4-byte `CppcInitDxe`
PE patch, and the ACPI IORT2/SSDT4 fixes with the necessary nested-FV growth.
All 38 independent check groups and the combined-image PPTT builder simulation
passed. No hardware boot or OS runtime test was performed (see Caveats).

## 0. Deliverables

| File | Size | SHA-256 |
|---|---:|---|
| `build_p1_combined.py` | 38,909 | `acd877c4cb97ce2cae59d736d1e92a6568cf83899b4d4d8fba291fb79d2636f6` |
| `p1_combined.bin` | 16,777,216 (`0x1000000`) | `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7` |
| `verify_p1_combined.py` | 56,396 | `c84a667fa9656f518916995f4ffea417d488a226c5263ce3a6facc771140c62c` |
| `verify_pptt_combined.py` | 6,212 | `b794a4255e5d4aabd31dc869cce1e499a6b4b1fa6ee7e02f15329a566c342d71` |
| `verify/verify_output.txt` | 6,964 | `1a3b1da507c0adc0fe8a184aba91957071cf73ed556d38300b1103b322d260ef` |
| `verify/verify_pptt_combined.log` | 6,381 | `fbc310d517665580a730086f00cbdcb2f397c248346749faa33bdb10e1af3468` |
| `P1_INTEGRATION.md` | this report | — |

`verify/` also contains extracted combined-image tables (`dsdt.aml`, `ssdt3.aml`,
`ssdt4.aml`, `ssdt1.aml`, `ssdt2.aml`), iasl disassemblies/logs, acpiexec
load/evaluation logs, `payload.lzma`, and `iasl_work/`.

### Read-only inputs (verified unchanged before and after)

| Role | Path | SHA-256 |
|---|---|---|
| P0 base | `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin` | `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` |
| PPTT component | `/tmp/opencode/hi1620/fix_work/p1/pptt/p1_pptt.bin` | `1e47be4bcacd3109d6ac42a1eb61a5b6e83b86ab33cd19b09e6985ccbc01f330` |
| CPPC component | `/tmp/opencode/hi1620/fix_work/p1/cppc/p1_cppc_mem.bin` | `99cb9871db691d54dc50feffb26a1c5373e586a875f2dd15cd342db0703f7b7e` |
| ACPI component | `/tmp/opencode/hi1620/fix_work/p1/acpi/p1_acpi_tables.bin` | `1b59065dec04b115db8d92635f98fddd26a40bcc41274ca3e31446a2b1e580c8` |
| Original source (read-only) | `/mnt/wd18T_resources/tmp/hi1620/hi1620` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` |

### Build / reproduction

The builder takes the P0 reference plus all three component outputs and writes
a new output path. It pins every input by SHA-256, refuses an existing output
path, refuses an output equal to any input (in-place), and publishes atomically
via a temporary file.

```sh
cd /tmp/opencode/hi1620/fix_work/p1/integration
python3 build_p1_combined.py \
    --p0   /tmp/opencode/hi1620/fix_work/p1/p0_input.bin \
    --pptt /tmp/opencode/hi1620/fix_work/p1/pptt/p1_pptt.bin \
    --cppc /tmp/opencode/hi1620/fix_work/p1/cppc/p1_cppc_mem.bin \
    --acpi /tmp/opencode/hi1620/fix_work/p1/acpi/p1_acpi_tables.bin \
    --output /path/to/new_output.bin
```

Defaults are the paths above and `--output p1_combined.bin` in this directory
(which already exists, so a rerun to the same path is correctly refused).
Rerunning to a fresh path produced a byte-identical image (same SHA-256); rerun
against an existing output returned rc=1 with
`ERROR: refusing to overwrite existing output`; `--p0 <copy> --output <copy>`
returned rc=1 with `refusing to modify input in place` and left the copy
unchanged.

**Method (option a):** Start from the ACPI component output (already contains
IORT2+SSDT4, file1 resize, file1+0x198 shift of following nested files, and
nested-FV growth to `0xa5c680`). Decompress its outer target FFS LZMA payload,
locate the nested FFS files by exact GUID (so the shifted offsets are never
assumed), validate the 16-byte PPTT and 4-byte CPPC PE diffs against P0, apply
the exact PE patch sites to the ACPI nested files, recompress the 0xa5c700-byte
decompressed buffer with raw LZMA1 using the same header/filters, and rebuild
the outer GUIDed section, FFS size/checksum and trailing `0xFF` tail.

---

## 1. Component output verification vs P0 (independent, PASS)

All three component images are 16 MiB. In each, all changed bytes are inside
the target outer FFS region `0x95eb38..0xb80000`; bytes `0x000000..0x95eb37`
and `0xb80000..0xffffff` are byte-identical to P0.

| Component | Image bytes changed / ranges | Outer FFS @0x95eb38 | Outer FFS end | Decompressed size |
|---|---:|---|---|---|
| P0 input | — | size `0x18d98a`, hc `0x47` | `0xaec4c2` | `0xa5c5c0` (nested `0xa5c540`) |
| PPTT (`p1_pptt.bin`) | 1,069,075 / 4,159 | size `0x18d786`, hc `0x4d`, payload `0x18d756` | `0xaec2be` | `0xa5c5c0` (nested `0xa5c540`) |
| CPPC (`p1_cppc_mem.bin`) | 1,065,855 / 4,062 | size `0x18d69e`, hc `0x36`, payload `0x18d66e` | `0xaec1d6` | `0xa5c5c0` (nested `0xa5c540`) |
| ACPI (`p1_acpi_tables.bin`) | 1,621,994 / 6,481 | size `0x18d482`, hc `0x54`, payload `0x18d452` | `0xaebfba` | `0xa5c700` (nested `0xa5c680`) |

### 1a. PPTT component

- Nested FV header unchanged, length `0xa5c540`; of 112 nested FFS files, only
  idx **57** `AcpiPptt` (`65766562-49e7-11e8-817f-286ed489ee9b`, nested
  `0x4c7ef8`, size `0x706e`) changed; the other 111 files (headers, sizes,
  offsets, raw bytes) are byte-identical to P0.
- PE32 section is FFS file+`0x54`, size `0x7004`; PE payload is file+`0x58`,
  length `0x7000` (`MZ`, PE header at `0x80`, PE32+ machine `0xaa64`).
- PE payload differs from P0 in **exactly 16 bytes / 8 ranges** (verified byte
  by byte in `verify_p1_combined.py`), listed in §4.

### 1b. CPPC component

- Nested FV header unchanged, length `0xa5c540`; only idx **58**
  `CppcInitDxe` (`5f5439b1-0526-4eef-9be3-a77f95a91ced`, nested `0x4cef68`,
  size `0x82d0`) changed; other 111 files byte-identical to P0, including the
  same-prefix decoy `5f5439b1-0526-4ffc-9be3-a77f95a91ced` (idx 60).
- PE32 section at file+`0x30`, size `0x8284`; PE payload at file+`0x34`, length
  `0x8280`. PE payload differs from P0 in **exactly 4 bytes** at PE+`0xd44`.

### 1c. ACPI component

- Nested FV grew `0xa5c540 -> 0xa5c680` (block count `0x29715 -> 0x2971a`,
  block length `0x40`, checksum `0x9990 -> 0x984b`); header differs from P0 at
  exactly `0x20, 0x21, 0x32, 0x33, 0x38`. Decompressed buffer grew
  `0xa5c5c0 -> 0xa5c700`; FV_IMAGE section at decompressed `0x7c` changed size
  `0xa5c544 -> 0xa5c684` (type `0x17`); RAW prefix `0x00..0x7c` unchanged.
- Nested files 0..54 are byte-identical at identical offsets; idx 55 (file1)
  grew `0xad76 -> 0xaf0e` (header checksum `0x6d -> 0xd3`); idx 56..111 are
  byte-identical to P0 at offset **+0x198**. Trailing `0xFF` free space is
  `0xa5c648..0xa5c680` (`0x38` bytes).
- File1 (GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`) has 10 -> **11** RAW
  sections: section 8 IORT2 differs in exactly **13 payload bytes** (checksum
  byte `0x09` `0xbf -> 0xcb` plus low 2 bytes of the six `id_count` fields at
  `0x74,0x88,0x9c,0xb0,0xc4,0xd8`); all other original sections are byte-identical
  to P0; a 2-byte zero pad at file+`0xad76..0xad78` precedes new section 10
  SSDT4 (file+`0xad78`, size `0x196`, payload `0x192`).
- File2 (idx 59) raw is byte-identical to P0 (`SHA-256
  54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d`), only 2
  RAW sections (SSDT1/SSDT2), no PCCT.

---

## 2. Combined outer container / LZMA (PASS)

| Item | Value |
|---|---|
| Outer FV | `0x8a0000..0xb80000` (len `0x2e0000`), header valid and byte-identical to P0 (block map `0x2e * 0x10000`) |
| Target outer FFS | `0x95eb38`, GUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`, type `0x0b`, attr 0, fixed FC `0xaa`, state `0xf8` |
| Outer FFS size / hdr checksum | **`0x18d3d2`** / **`0x05`** (size field bytes at `0x95eb4c..0x95eb4e` = `d2 d3 18`) |
| Outer FFS header | `93fd219e729c154c8c4be77f1db2d792 05 aa 0b 00 d2 d3 18 f8` |
| Outer FFS end | **`0xaebf0a`**; tail `0xaebf0a..0xb80000` all `0xFF` (`0x940f6` bytes) |
| GUIDed section @ `0x95eb50` | size **`0x18d3ba`** (`ba d3 18`), type `0x02`, GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf`, data offset `0x18`, attrs `0x0001` |
| LZMA payload | starts `0x95eb68`, length **`0x18d3a2`**, SHA-256 `336f3fae34b32ac55cc484e5545c9d3419bfed4c037b29623d2f57b51abefb37` |
| LZMA 13-byte header | `5d 00 00 00 01 00 c7 a5 00 00 00 00 00` (props `0x5d` lc=3 lp=0 pb=2, dict `0x01000000`, uncompressed size `0xa5c700`) |
| Raw LZMA1 stream | length **`0x18d395`**, SHA-256 `687b979b30be851b1e2bccf081ec9da2c96f3e4b28bb876638b4982315d7653c` |
| Decompressed buffer | length **`0xa5c700`**, SHA-256 `c61b601a674f826407597ec80a7c7630412e44816a3229f75a33db1579ec56d7` |

Compared with the ACPI component, the outer FFS is `0xb0` bytes smaller
(`0x18d482 -> 0x18d3d2`, payload `0x18d452 -> 0x18d3a2`) purely from LZMA
recompression after the two PE edits; the free `0xFF` tail grew by `0xb0`.

Independent LZMA decode checks:

- Python `lzma.decompress(FORMAT_ALONE)`: length `0xa5c700`, SHA-256
  `c61b601a...ec56d7`, matches declared size.
- Python raw `LZMADecompressor(FORMAT_RAW, FILTER_LZMA1 lc=3 lp=0 pb=2
  dict=0x1000000)`: length `0xa5c700`, `eof=True`, `unused_data=b""`.
- `xz -dc` (XZ Utils 5.4.1): rc 0, length `0xa5c700`, same SHA-256.
- EDK2 `LzmaDecode` harness (`test_lzma_edk2-stable202102` and
  `verify_rev2_bin/test_lzma_own`): `res=0 status=1` (FINISHED_WITH_MARK),
  `destLen=0xa5c700`, `srcLen=0x18d395`, `in_avail=0x0`,
  `fnv1a=0xb23348a21d6dcc4c`.

---

## 3. Combined nested FV / 112 FFS files / ACPI tables (PASS)

| Item | Value |
|---|---|
| FV_IMAGE section @ decompressed `0x7c` | bytes `84 c6 a5 17` = size **`0xa5c684`**, type `0x17` |
| Nested FV @ decompressed `0x80` | length **`0xa5c680`**, SHA-256 `d8884720cbb6c08981e4ac4d18adbb3a91a62d911a0314fda1e72edf09f4bbf1` |
| Nested FV header | `_FVH`, FvLength `0xa5c680`, block count `0x2971a`, block length `0x40`, header checksum `0x984b` (sum16=0), block-map terminator zero |
| Nested FV header diff vs P0 | only bytes `0x20` (`40->80`), `0x21` (`c5->c6`), `0x32` (`90->4b`), `0x33` (`99->98`), `0x38` (`15->1a`) |
| Nested files | **112** valid FFS headers/checksums, every offset 8-byte aligned, inter-file pad `0xFF`, trailing free space `0xa5c648..0xa5c680` = `0x38` bytes `0xFF` |
| File offsets | idx 0..55 same as P0; idx 56..111 = P0 offset + **`0x198`** |
| Unchanged payloads | **109** of 112 files (all except idx 55 file1, idx 57 AcpiPptt, idx 58 CppcInitDxe) are raw byte-identical to P0 |

Key nested files in combined:

| Idx | File | Nested offset | Size | Raw SHA-256 |
|---:|---|---:|---:|---|
| 55 | ACPI file1 `7e374e25-...` | `0x4b6978` | `0xaf0e` | `b4d94f9a3b18b3ccd423f04c20a6c8160d929f11c3f22cd96977a444e6793353` |
| 56 | (shifted, unchanged) | `0x4c1888` | `0x6806` | `81e7ee833e77bfbdf746a45e51adaca132e5e562217b2e09ecb4acf42b8547db` |
| 57 | AcpiPptt `65766562-...` | `0x4c8090` | `0x706e` | `46dcfacb83793aa4486527d35065321d6ddb8544327e5249fec0480609d0d1e4` |
| 58 | CppcInitDxe `5f5439b1-...4eef-...` | `0x4cf100` | `0x82d0` | `c32ccea3db7363e0b22584036f0cba39d80e937848fdeb5353a5adc93ac3afa1` |
| 59 | ACPI file2 `bdd079a1-...` | `0x4d73d0` | `0x1cbd6` | `54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d` |
| 60 | decoy `5f5439b1-...4ffc-...` | `0x4f3fa8` | `0x57e0` | `e21e391c7c7e531794968614c4c6f4c0463cd7463f5c54a36ec11921d190ece7` (unchanged) |

### File1 (idx 55) section layout — 11 RAW sections

| # | Sig | File-rel off | Section size | Payload size | Status |
|---:|---|---:|---:|---:|---|
| 0 | FACS | `0x0018` | `0x0164` | `0x0160` | byte-identical to P0 |
| 1 | FACP | `0x017c` | `0x0224` | `0x0220` | byte-identical |
| 2 | GTDT | `0x03a0` | `0x01a4` | `0x01a0` | byte-identical |
| 3 | MCFG | `0x0544` | `0x0164` | `0x0160` | byte-identical |
| 4 | SPCR | `0x06a8` | `0x0164` | `0x0160` | byte-identical |
| 5 | APIC | `0x080c` | `0x29c4` | `0x29c0` | byte-identical |
| 6 | DSDT | `0x31d0` | `0x6d8a` | `0x6d86` | byte-identical, payload SHA `88a1a0f0...dbf954` |
| 7 | IORT1 | `0x9f5c` | `0x07ac` | `0x07a8` | byte-identical |
| 8 | IORT2 | `0xa708` | `0x0594` | `0x0590` | **13 bytes fixed** (6 `id_count` + checksum); payload SHA `d8c22d54...b45392` |
| 9 | SSDT3 | `0xac9c` | `0x00da` | `0x00d6` | byte-identical; payload SHA `45735389...3b43fb` |
| — | pad | `0xad76` | 2 | — | `00 00` |
| 10 | SSDT4 | `0xad78` | `0x0196` | `0x0192` | new; payload SHA `5d7d498c...1df553` = `fix_ssdt4.aml` |

- IORT2 `id_count` values (LE32 at payload `0x70 + k*20 + 4`):
  `0x4000->0x3fff`, `0x100->0xff`, `0x100->0xff`, `0x200->0x1ff`,
  `0x200->0x1ff`, `0x300->0x2ff`. Checksum byte 9 `0xbf -> 0xcb`, payload
  byte sum 0. Changed payload offsets exactly
  `0x09,0x74,0x75,0x88,0x89,0x9c,0x9d,0xb0,0xb1,0xc4,0xc5,0xd8,0xd9`.
- File1 header checksum `0xd3`; file1 new end nested `0x4b6978+0xaf0e = 0x4c1886`.
- SSDT4 section size `0x196`; payload exactly equals
  `/tmp/opencode/hi1620/fix_work/p1/acpi/fix_ssdt4.aml` (402 bytes).
- File2 (idx 59) is raw byte-identical to P0, 2 RAW sections: SSDT1
  (file+`0x18`, section `0xe64e`, payload `0xe64a`) and SSDT2 (file+`0xe668`,
  section `0xe56e`, payload `0xe56a`), both payloads byte-identical to P0.

### PCCT / SSDT3 / file2 preservation

- `PCCT` signature count: **0** in the combined decompressed buffer, **0** in
  the nested FV, **0** in file2.
- SSDT3 (file1 section 9) raw and payload are byte-identical to P0; payload
  SHA-256 `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb`.
- File2 raw SHA-256 `54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d`;
  both SSDT payloads byte-identical to P0.

---

## 4. Combined AcpiPptt / CppcInitDxe PE contents (PASS)

Nested idx 57 / idx 58 raw files equal the PPTT / CPPC component files, and
their PE payloads equal the component PEs:

- AcpiPptt PE (`0x7000` bytes, SHA-256
  `1737499d6797fa2d6dd37f363a6b7cc770d885790288f542963a9722f49b2a05`): PE
  signature `PE\0\0`, machine `0xaa64`, optional magic `0x20b`, checksum field
  (PE+`0xd8`) = `0`. Diff vs P0 PE is **exactly 16 bytes in 8 ranges**:

| PE offset | Old bytes -> new bytes | Changed | Decoded effect (Capstone 5.0.7) |
|---:|---|---:|---|
| `0x068c..0x0690` | `00001f32 -> 1f2003d5` | 4 | `orr w0,w0,#2` -> `nop` (clear ID_VALID) |
| `0x06b0` | `83 -> 9f` (word `830e00b9 -> 9f0e00b9`) | 1 | `str w3,[x20,#0xc]` -> `str wzr,[x20,#0xc]` |
| `0x093a` | `81 -> 88` (word `00008152 -> 00008852`) | 1 | `mov w0,#0x800` -> `mov w0,#0x4000` (L3 sets) |
| `0x0940..0x0942` | `e001 -> 0002` (word `e0018052 -> 00028052`) | 2 | `mov w0,#0xf` -> `mov w0,#0x10` (L3 assoc) |
| `0x0a28..0x0a2a` + `0x0a2b` | `1204 -> 2401`, `94 -> 14` (word `12040094 -> 24010014`) | 3 | `bl #0x1a70` -> `b #0xeb8` (abort path) |
| `0x0e28..0x0e2c` | `000c1f32 -> 40038052` | 4 | `orr w0,w0,#0x1e` -> `mov w0,#0x1a` (leaf flags) |
| `0x6750` | `01 -> 02` | 1 | PPTT header template revision 1 -> 2 |

  All other PE bytes, including `.reloc`, are byte-identical to P0; PE
  checksum remains 0. Capstone decoded the patched instructions as
  `nop`; `str wzr, [x20, #0xc]`; `mov w0, #0x4000`; `mov w0, #0x10`;
  `mov w0, #0x1a`; `b #0xeb8` (target verified `0xeb8`); template byte `2`.

- CppcInitDxe PE (`0x8280` bytes, SHA-256
  `57d8dbb26ee9ab8f9ec3028ea542d0aa95d2f74d39c52c2938483d68218f762a`): PE
  signature `PE\0\0`, machine `0xaa64`, magic `0x20b`, checksum field = 0.
  Diff vs P0 PE is **exactly 4 bytes** at PE+`0xd44..0xd48`:
  `e103002a -> 41018052`, Capstone: `mov w1, #0xa` (was `mov w1, w0`).
  All other PE bytes byte-identical to P0.
- Exact-GUID lookup selected `5f5439b1-0526-4eef-9be3-a77f95a91ced`; the decoy
  `5f5439b1-0526-4ffc-9be3-a77f95a91ced` (idx 60) is byte-identical to P0.

PPTT builder simulation on the combined AcpiPptt PE template
(`verify_pptt_combined.py`, using the component verifier's model with
synthetic representative CCSIDR values):

- Old builder, 8 CPUs: PPTT length `0x492` (matches observed runtime table
  length), rev 1, 16 `ID_VALID` processor nodes with duplicate IDs
  `[0,0,1,1,...,7,7]`, 8 leaves with `IS_THREAD`, L3 `(size=0x2000000,
  sets=0x800, assoc=0xf, line=0x80)` product `0x3c0000` != declared 32 MiB.
- Patched builder (combined PE template revision 2), 8 CPUs: length `0x492`,
  rev 2, checksum valid, 8 `ID_VALID` nodes with unique UIDs `0..7` and flags
  `0x1a`, `IS_THREAD=0`, non-ID nodes IDs zero; L3 `size=0x2000000,
  sets=0x4000, assoc=0x10, line=0x80` product = 32 MiB.
- Patched builder, 16 CPUs: length `0x89a`, 16 CPUs/UIDs validated.
- Zero-length MADT entry after 4 GICCs: patched builder aborts with no table
  installed (`None`); old builder installs partial `0x28e` bytes.

---

## 5. P0 fixes intact (PASS)

- **PCCT:** 0 occurrences in combined decompressed buffer / nested FV / file2.
- **SSDT3:** in file1 section 9, byte-identical to P0; SHA-256
  `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb`.
- **File2:** raw byte-identical to P0 (SHA-256 `54f9a252...0245d`), only two
  SSDT sections, payloads byte-identical to P0.
- **BL31 MPAM:** combined bytes `0xba0000..0x1000000` are byte-identical to P0.
  Compared with the original source image, the same three ranges / **32 bytes**
  differ as in P0, and no other byte in `0xba0000..0x1000000` differs:
  - `0xba314c..0xba3150` (4 B): `000080d2 -> 543b0094`
  - `0xba32e4..0xba32e8` (4 B): `000080d2 -> ee3a0094`
  - `0xbb1e9c..0xbb1eb4` (24 B):
    `68616e646c656420496e7465727275707420457863657074 ->
     000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6`
- **FIP:** every byte in `0xba0000..0x1000000` outside those three MPAM ranges
  is identical to the original source image (the combined image changes
  nothing in BL31/FIP relative to P0; the 32-byte MPAM fix is unchanged).
- Combined bytes `0xb80000..0xffffff` are byte-identical to P0; compared with
  the original source, only the same 32-byte MPAM fix (3 ranges) differs, so
  every other byte there is untouched. Bytes `0x000000..0x95eb37` are
  byte-identical to P0 (and to original).

---

## 6. iasl / acpiexec verification (PASS)

Extracted from the combined image: DSDT (file1 section 6, `0x6d86` bytes),
SSDT3 (section 9, `0xd6` bytes), SSDT4 (section 10, `0x192` bytes); table
lengths and checksums valid; SSDT4 equals `fix_ssdt4.aml`.

### iasl 20200925

`iasl -d` on extracted `dsdt.aml`, `ssdt3.aml`, `ssdt4.aml`: all rc=0,
"Disassembly completed", no errors. DSDT disassembly contains `Device (UART)`;
SSDT4 ASL shows `Scope (\_SB.UART) { Name (_STA, Zero) }` and
`Device (ECAM)` with `PNP0C02`. Logs: `verify/iasl_*.log`, `verify/*.dsl`.

### acpiexec 20200925

Load-only (`-di -dt -l dsdt.aml ssdt3.aml ssdt4.aml`, rc=0,
`verify/acpiexec_load.log`):

- `3 ACPI AML tables successfully acquired and loaded`
- DSDT `HIP08`: **1566 objects, 328 devices, 22 regions, 86 methods**
- SSDT3 `D920FIX`: **5 objects, 0 devices, 0 regions, 0 methods**
- SSDT4 `D920FIX4`: **6 objects, 1 device, 0 regions, 0 methods**
- Namespace **1586 (0x632) objects**; no `ACPI Error` / `AE_*`.

Evaluation batch (`-di -dt -b "...; Resources \_SB.ECAM"`, rc=0,
`verify/acpiexec_eval.log`):

| Object | Observed |
|---|---|
| `\_SB.UART._STA` | `0` (`[Integer] = 0000000000000000`) |
| `\_SB.UART._HID` | `"PNP0501"` |
| `\_SB.ECAM._HID` | `"PNP0C02"` |
| `\_SB.ECAM._UID` | `0` |
| `\_SB.ECAM._STA` | `0x0F` |
| `\_SB.I2C4.RTC0._HID` | `"DIXY0001"` |
| `\_SB.I2C4.RTC0._CID` | package `{"RX8900"}` |
| `\_SB.I2C4.RTC0._STA` | `0x0F` |
| `\_SB.DDR0..DDR3._STA` | `0` for all four (`HISI0233` for DDR0 `_HID` verified) |

`Resources \_SB.ECAM` dumped exactly **6** `64-Bit QWORD Address Space
Resource` entries + `[06] EndTag Resource`, every entry `Memory Range`,
`ReadWrite`, `NonCacheable`, `AddressRangeMemory`, `TypeStatic`,
`ResourceConsumer`, `PosDecode`, `MinFixed`, `MaxFixed`, granularity 0,
translation 0, with ranges:

| # | Minimum | Maximum | Length |
|---:|---|---|---|
| 0 | `0xD0000000` | `0xD3FFFFFF` | `0x04000000` |
| 1 | `0xD7B00000` | `0xD7BFFFFF` | `0x00100000` |
| 2 | `0xD7A00000` | `0xD7AFFFFF` | `0x00100000` |
| 3 | `0xD7800000` | `0xD79FFFFF` | `0x00200000` |
| 4 | `0xD7C00000` | `0xD7DFFFFF` | `0x00200000` |
| 5 | `0xD7400000` | `0xD76FFFFF` | `0x00300000` |

The only AE/error-looking line in the eval log is the expected debugger
`AcpiSetCurrentResources failed: AE_NOT_FOUND` from its automatic `_SRS`
attempt; there are no namespace/load errors.

---

## 7. Full diff scope: p1_combined vs p0_input (PASS)

- Full 16 MiB image diff: **1,622,212 changed bytes in 6,272 contiguous
  ranges**, all within the target outer FFS region **`0x95eb38..0xb80000`**.
- Bytes `0x000000..0x95eb37` and `0xb80000..0xffffff` are byte-identical to
  P0 (including BL31/FIP).
- Metadata diff ranges before the compressed payload:
  - `0x95eb48`: FFS header checksum `0x47 -> 0x05`
  - `0x95eb4c..0x95eb4e`: FFS size `0x18d98a -> 0x18d3d2` (`8a d9 -> d2 d3`)
  - `0x95eb50..0x95eb52`: section size `0x18d972 -> 0x18d3ba` (`72 d9 -> ba d3`)
  - `0x95eb68..0xaebf0a`: new compressed LZMA payload (expected large
    incompressible change region); bytes `0xaebf0a..0xb80000` are all `0xFF`
    (old P0 FFS ended at `0xaec4c2`; old tail from `0xaec4c2` was `0xFF`).
- Combined vs ACPI component at the decompressed layer: exactly **20 changed
  bytes in 9 ranges** — 16 bytes / 8 ranges in AcpiPptt PE, 4 bytes / 1 range in
  CppcInitDxe PE; no other decompressed byte differs.
- Decompressed semantic differences vs P0 (all intended):
  - RAW prefix `0x00..0x7c` unchanged; FV_IMAGE header at `0x7c` size
    `0xa5c544 -> 0xa5c684` (type `0x17` unchanged).
  - Nested FV header: length `0xa5c540 -> 0xa5c680`, block count
    `0x29715 -> 0x2971a`, checksum `0x9990 -> 0x984b` (5 byte positions).
  - File1 (idx 55): IORT2 13 bytes fixed + 2-byte pad + new `0x196` SSDT4
    section; file1 size `0xad76 -> 0xaf0e`; files 56..111 shift `+0x198`.
  - AcpiPptt (idx 57): 16 PE bytes; CppcInitDxe (idx 58): 4 PE bytes.
  - Remaining 109 nested FFS payloads byte-identical; file2 and SSDT3/DSDT
    unchanged; PCCT still absent.
- BL31 MPAM/FIP: unchanged vs P0; vs original only the same 32 MPAM bytes in
  3 ranges differ (§5).

---

## 8. Caveats

1. **Nested FV growth is required and retained.** Combined decompressed size
   is **`0xa5c700`**, nested FV length **`0xa5c680`**, FV_IMAGE section size
   **`0xa5c684`** — not P0's `0xa5c5c0` / `0xa5c540` / `0xa5c544` — because
   the ACPI component's 402-byte SSDT4 plus header/pad exceeds P0's 0x90-byte
   trailing free space. Any downstream tooling that hardcodes the P0 sizes must
   be updated. The combined image keeps all 112 nested files and stays inside
   the 16 MiB flash image.
2. **Compressed container differs from both P0 and ACPI component.** LZMA
   recompression after the PPTT/CPPC edits made the outer target FFS `0xb0`
   bytes smaller than the ACPI component; compressed offsets/lengths are not
   semantically comparable. All checks above were performed on the decompressed
   layer as well as the rebuilt outer container.
3. **Static verification only.** No hardware boot, no real firmware execution,
   no Linux/Windows runtime test, and no EFI memory-map/ACPI table installation
   was run. OS behavior (ECAM reservation, UART suppression, IORT2 warning
   removal, CPPC NVS SRAM retention, PPTT cache/ID reporting) is inferred from
   the binary, ACPI namespace evaluation, and simulations above.
4. **iasl/acpiexec are 20200925 static userspace tools.** `acpiexec`'s debugger
   emits a benign `AcpiSetCurrentResources failed: AE_NOT_FOUND` from its
   internal `_SRS` attempt when dumping `_CRS` resources; there were no
   namespace/table errors. The iasl/acpiexec logs are in `verify/`.
5. **PPTT simulation uses synthetic representative CCSIDR values** (L1I/L1D
   64 KiB 4-way 64 B, L2 512 KiB 8-way 64 B) because ARM CCSIDR registers
   cannot be read offline; the actual runtime PPTT contents depend on the
   hardware registers/topology. The simulation nevertheless validates the
   patched template/L3/flag/ID logic and reproduces the old `0x492` length.
6. **No workspace stage files were written** as instructed; all work is
   confined to `/tmp/opencode/hi1620/fix_work/p1/integration/`. Inputs and the
   original source image were verified unchanged.

---

## Verification commands

```sh
cd /tmp/opencode/hi1620/fix_work/p1/integration
python3 verify_p1_combined.py > verify/verify_output.txt 2>&1
python3 verify_pptt_combined.py > verify/verify_pptt_combined.log 2>&1
```

- `verify_p1_combined.py`: exit 0, **ALL 38 CHECK GROUPS PASSED**.
- `verify_pptt_combined.py`: exit 0, **COMBINED-IMAGE PPTT SIMULATION CHECKS
  PASSED**.
