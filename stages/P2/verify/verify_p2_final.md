# Independent Verification — Final P2 (FACS-only) Image

Image under test: `/tmp/opencode/hi1620/fix_work/p2/facs/p2_facs.bin`
Baseline: `/tmp/opencode/hi1620/fix_work/p2/p1_input.bin` (P1)
Reference: `/mnt/wd18T_resources/tmp/hi1620/hi1620` (original vendor image)

Verifier: independent subagent; all results re-derived from raw bytes for this final image (read-only on inputs).
Tools: Python 3 (`lzma.FORMAT_ALONE`, `hashlib`, `struct`), Capstone 5.0.7 (ARM64), `iasl` 20200925.
Scratch: `/tmp/opencode/hi1620/fix_work/p2/verify_bin/` (large decompressed temporaries removed after verification).

**Overall verdict: PASS (5/5 items). Final P2 is the FACS-only change from P1; GTDT is fully reverted to P1/original vendor bytes.**

---

## 1. Hashes / sizes / inputs unchanged — **PASS**

| Image | Size | SHA-256 |
|---|---:|---|
| Final P2 `p2_facs.bin` | 16,777,216 (0x1000000) | `9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c` |
| P1 `p1_input.bin` | 16,777,216 (0x1000000) | `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7` |
| Original `hi1620` | 16,777,216 (0x1000000) | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` |

- Final P2 SHA-256 matches expected `9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c`.
- P1 SHA-256 matches the known P1 hash `b8f57dd6…98a4d7`; original only read (unchanged).

---

## 2. Final P2 vs P1 — exactly 28 bytes in AcpiPlatform PE; no GTDT changes — **PASS**

### Raw image diff
- P1 → final P2: **1,080,371 differing raw bytes**, min offset `0x95eb48`, max offset `0xaebf53`; all inside the P2 outer FFS (`0x95eb38..0xaebf54`). Bytes before `0x95eb38` and from `0xaebf54` onward are **byte-identical** to P1 (and `0xaebf54..0xb80000` is all `0xFF`).
- Grouped raw ranges:
  - `0x95eb48..0x95eb51` (5 diff bytes): outer FFS/header/section size fields (`hdr checksum 0x05→0xba`, FFS size `0x18d3d2→0x18d41c`, GUIDed section size `0x18d3ba→0x18d404`).
  - `0x9e32e5..0xaebf53` (1,080,366 diff bytes): LZMA compressed payload re-encoded for the new outer FFS length; no other region touched.

### Decompressed FV diff
After independent LZMA decompression of both final P2 and P1 to `0xa5c700` bytes each:

- **Exactly 28 bytes differ**, in two runs:
  - decompressed `0x4acc58..0x4acc5b` (4 bytes) = AcpiPlatform PE RVA `0xae0..0xae3`
  - decompressed `0x4aebb0..0x4aebc7` (24 bytes) = AcpiPlatform PE RVA `0x2a38..0x2a4f`
- No other decompressed byte differs: prefix, FV header, all FFS headers/gaps, file1/GTDT, file2/SSDTs, all other FFS files and all other PE/sections are byte-identical to P1.

### FFS-level comparison (112 files)
- Same 112 files, GUIDs/order, offsets, sizes and headers as P1.
- **Only one file differs**: idx 54, GUID `cb933912-df8f-4305-b1f9-7b44fa11395c` (AcpiPlatform), FV offset `0x4ac0a0`, size `0xa8d6`: 28 body bytes changed.
- **All other 111 files are byte-identical to P1**, including:
  - file1 idx 55 `7e374e25-8e01-4fee-87f2-390c23c606cd`: all **11 sections byte-identical to P1** (FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT, IORT, IORT, SSDT3, SSDT4).
  - file2 idx 59 `bdd079a1-d3e7-4427-a21a-caae62838919`: SSDT1/SSDT2 byte-identical to P1 (and to original); no PCCT.

### GTDT reverified as unchanged vendor table
- file1 section index 2: section data length 416 bytes, table Length `0x7c` (124 bytes); **byte-identical to P1 and original** (full 416-byte section identical; 124-byte table SHA-256 `8d5f3996ecb80eb045894d7c874dcd209ad1e0dd40500558fc34d2bbed3144cf`).
- Vendor values preserved:
  - `0x34`, `0x3c`, `0x44`, `0x4c` = **`0x00000006`** (Trigger Mode 0, Polarity 1 active-low, Always On 1)
  - `0x78` (watchdog Timer Flags) = **`0x00000001`** (Trigger Mode 1 edge, Polarity 0, Security 0)
  - checksum byte `0x09` = **`0x00`** (original/P1 value); sum over Length `0x7c` = **`0x26`** (identical to original/P1; not the reverted `0xe3` rewrite)
- `iasl -d` on the final GTDT decodes it as valid structure with the above flags. (iasl notes vendor checksum byte is `00` and would be `DA` for a zero-sum table; this is the intentionally preserved P1/original vendor state; AcpiPlatform's non-FACS runtime path recalculates checksums.)
- No GTDT fix bytes present: offsets `0x34/0x3c/0x44/0x4c` are `06`, `0x78` is `01`, `0x09` is `00`.

---

## 3. Container / FFS validity and P0/P1 preservation — **PASS**

### Outer FFS / GUIDed section / LZMA
Final P2 outer FFS at `0x95eb38`:

- Header bytes: `93fd219e729c154c8c4be77f1db2d792 ba aa 0b 00 1c d4 18 f8`
  - GUID `9e21fd93-9c72-154c-8c4b-e77f1db2d792`, IntegrityCheck Header `0xba`, File `0xaa`, Type `0x0b`, Attr `0x00`, Size `0x18d41c`, State `0xf8`.
  - PI header checksum (State & File checksum zeroed) = 0 mod 256 → **valid**.
  - Extent `0x95eb38..0xaebf54`; bytes to `0xb80000` all `0xFF`.
- GUIDed section at `0x95eb50`: size `0x18d404` (`= file size - 24`), type `0x02`, GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf` (LZMA), DataOffset `0x18`, Attr `0x0001`.
- LZMA-alone payload at `0x95eb68`, compressed section payload length `1,627,116` (`0x18d3ec`), header `5d 00 00 00 01 00 c7 a5 00 00 00 00 00` (dict `0x01000000`, size `0xa5c700`).
- `lzma.LZMADecompressor(FORMAT_ALONE)`: output exactly `0xa5c700` bytes, `eof=True`, `unused_data=0` (all payload consumed), SHA-256 `c15726eb2f60f5763fef1f13635566a2cc12e197a8bb82cf3aac9a2d1c0e008f`.

### Prefix + nested FV
- Decompressed `0xa5c700` = `0x80` prefix + nested FV `0xa5c680`. Prefix byte-identical to P1.
- Nested FV at decompressed `0x80`: FS GUID `8c8ce578-8a3d-4f1c-9935-896185c32dd3` (FFS2), Length `0xa5c680`, `_FVH`, Attr `0x0007feff`, HeaderLength `0x48`, Checksum `0x984b`, Rev 2.
- 16-bit header sum over `0x48` bytes = `0x0000` → checksum valid.
- Block map `(0x2971a, 0x40), (0,0)` → `0x2971a × 0x40 = 0xa5c680`, exactly matches FV length.
- All P1 header fields unchanged (`cksum=0x984b`, same block map).

### 112 FFS files valid
- **112 files**, 0 validation errors in final P2:
  - All FFS header checksums valid; all states `0xf8`; sizes within FV; all `IntegrityCheck.File=0xaa` (no attr `0x40` file); all 77 inter-file pads `0xFF`; trailing free space `0x38` bytes from last file end `0xa5c648` to FV end `0xa5c680` is all `0xFF`.
  - File type distribution: `0x02`×6, `0x05`×1, `0x06`×1, `0x07`×100, `0x09`×3, `0xf0`×1.

### P0/P1 fixes intact in final P2
- **PCCT absent**: 0 occurrences of signature `PCCT` in the decompressed FV (and none in file1/file2 tables). idx 59 `bdd079a1…` has exactly 2 SSDT sections, size `0x1cbd6`.
- **file2 SSDT1/SSDT2**: two SSDT tables (len `0xe64a`=58954, cks `0x12`, sum 0; len `0xe56a`=58730, cks `0x0e`, sum 0), byte-identical to P1 and original.
- **SSDT3/SSDT4**: file1 sections 9/10 (`D920FIX` len 214, cks `0xd4`, sum 0; `D920FIX4` len 402, cks `0x96`, sum 0), byte-identical P1.
- **IORT2 `IdCount` fix**: file1 section 8 (second IORT, len 1424, cks `0xcb`, sum 0, 20 nodes). Node 1 (type 2 PCI Root Complex) six ID mappings in P2 = P1: `0x3fff`, `0xff`, `0xff`, `0x1ff`, `0x1ff`, `0x2ff` (vs original `0x4000`, `0x100`, `0x100`, `0x200`, `0x200`, `0x300`); checksum sum 0. IORT1 unchanged.
- **AcpiPptt PE 16-byte patch**: idx 57 `65766562-…` PE SHA-256 P1 == P2 (`1737499d6797fa2d…`), 16 bytes differ vs original; unchanged by final P2.
- **CppcInitDxe PE 4-byte patch**: idx 58 `5f5439b1-…` PE SHA-256 P1 == P2 (`57d8dbb26ee9ab8f…`), 4 bytes at PE `0xd44..0xd47` (`mov w1,w0` → `mov w1,#0xa`); unchanged.
- **BL31 MPAM 32-byte patch / FIP**: outside outer FFS, final P2 is byte-identical to P1 across the entire 16 MiB. Vs original, exactly 32 bytes differ outside the outer-FFS region: `0xba314c..4f` (4), `0xba32e4..e7` (4), `0xbb1e9c..b3` (24, MPAM3_EL3 enable stub); final P2 bytes equal P1 bytes at all three locations.

---

## 4. AcpiPlatform FACS stub safety and non-FACS checksum behavior — **PASS**

AcpiPlatform idx 54, FV off `0x4ac0a0`, size `0xa8d6` (unchanged P1→P2), header identical P1/P2 (`123993cb8fdf0543b1f97b44fa11395c13aa0700d6a800f8`).
Body sections unchanged: DXE_DEPEX `[0x0, 0x3a]`, PE32 `[0x3c, 0xa864]` (PE payload 0xa860), UI `[0xa8a0, 0x1e]` `"AcpiPlatform"`.
PE32+ AArch64, ImageBase 0, Entry RVA `0x288`, sections `.text` VA `0x240` VSize `0xa240` Raw `0x240+0xa240` Chars `0x60000020` (CODE|EXECUTE|READ), `.data` `0xa480+0x180`, `.reloc` `0xa600+0x260`. Directories: BaseReloc (`0xa600`, `0x260`) and Debug (`0xa534`, `0x1c`) only; **no CFG/load-config directory, no exception directory, DllCharacteristics=0**. PE stored checksum remains 0 as in P1. PE/FFS sizes unchanged.

### Exact changed bytes vs P1 (28 bytes, same as intended)
| PE offset/RVA | P1 | Final P2 |
|---|---|---|
| `0xae0..0xae3` (4) | `3a ff ff 97` | `d6 07 00 94` |
| `0x2a38..0x2a4f` (24) | `47 16 00 58 61 68 27 b8 47 16 00 58 62 68 27 b8 47 16 00 58 e0 13 00 18` | `02 00 40 b9 c3 28 88 52 63 68 aa 72 5f 00 03 6b 01 ec fe 54 c0 03 5f d6` |

### Capstone 5.0.7 disassembly (final P2)
Call site at RVA `0xae0` inside the per-table loop of the AcpiPlatform routine:
```
0x0ad8: a03740f9  ldr  x0, [x29, #0x68]   ; table pointer
0x0adc: e10313aa  mov  x1, x19            ; table length
0x0ae0: d6070094  bl   #0x2a38            ; P1 was: 3affff97 bl #0x7c8
0x0ae4: a02f40f9  ldr  x0, [x29, #0x58]
```
(P2's per-table loop continues at `0xb1c b 0xa3c` and processes the next table; see loop structure.)

Stub at RVA `0x2a38..0x2a50`:
```
0x2a38: 020040b9  ldr  w2, [x0]
0x2a3c: c3288852  mov  w3, #0x4146
0x2a40: 6368aa72  movk w3, #0x5343, lsl #16   ; w3 = 0x53434146 ("FACS")
0x2a44: 5f00036b  cmp  w2, w3
0x2a48: 01ecfe54  b.ne #0x7c8                 ; non-FACS -> checksum routine
0x2a4c: c0035fd6  ret                          ; FACS -> return to 0xae4
```
- Compares the 4-byte signature at `[x0]` against `0x53434146` (`"FACS"` little-endian), branches to `0x7c8` for every non-FACS table, returns immediately for FACS.
- Stub is inside executable `.text` (`0x2a38..0x2a50` ⊂ `0x240..0xa480`); raw offset == RVA.
- Relocations: 264 entries (types 0/10); **none** in `0xae0..0xae3`, `0x2a38..0x2a4f`, or entry `0x288`.
- Entry RVA `0x288` unaffected; no CFG/load-config or exception directory.
- Static PC-relative scan over whole `.text`: P2 direct targets to `0x2a38` = only `0xae0` (`bl`/`B`); targets into `0x2a50..0x2a60` = none; no literal/reloc pointer containing `0x2a38`. P1 old block at `0x2a38..0x2a50` was dead code (predecessor `0x2a30..0x2a34` ends in `ret`; no direct branch/ADR/ADRP target into it); leftover tail `0x2a50..0x2a70` has no external targets.

### Non-FACS tables still checksummed; FACS preserved
- The `0x7c8` routine (reached for every non-FACS signature via stub `b.ne`) is:
  ```
  0x07c8: stp x29,x30,[sp,#-0x20]!
  0x07cc: mov x29,sp
  0x07d0: str x19,[sp,#0x10]
  0x07d4: strb wzr,[x0,#9]        ; clear checksum byte at table+9
  0x07d8: mov x19,x0
  0x07dc: bl #0x2f08              ; compute negative byte sum over x1 length
  0x07e0: strb w0,[x19,#9]        ; write checksum at table+9
  0x07e4: ldr x19,[sp,#0x10]
  0x07e8: ldp x29,x30,[sp],#0x20
  0x07ec: ret
  ```
- `0x2f08` calls `0x2e68` (byte-sum loop over `[x19..x19+x20)` for length `x1`, accumulating modulo 256) and returns `neg w0` = two's-complement checksum. Thus every non-FACS table passed by the per-table loop still gets checksum byte 9 recalculated; only the `"FACS"` signature short-circuits before the write.
- **FACS result**: extracted FACS is 64 bytes, HardwareSignature at offset 8 = **`0xa152`** (`52 a1 00 00`), byte 9 = `0xa1`, SHA-256 `75fb19c412c28ac752743013e9f5629eac8ee2f626e87e41db0fc54c0f7e6d2f` (identical P1/original; `iasl -d` reports `Hardware Signature : 0000A152`). Emulating the old un-stubbed `0x7c8` routine on these FACS bytes: sum without byte9 = `0xb1`, so it would write checksum `0x4f` into offset 9, corrupting HardwareSignature `0xa152→0x4f52`. Final P2 keeps `0xa152` intact because the stub returns for FACS.

### ACPI table sanity
`iasl -d` (20200925) exit 0 on extracted final GTDT, FACS, DSDT, SSDT3, SSDT4 (all unchanged from P1 except none changed here); GTDT flags decode as vendor intended (`0x6` level/active-low/always-on; watchdog `0x1` edge). FACS decodes length `0x40`, Hardware Signature `0000A152`.

---

## 5. PASS/FAIL summary and caveats

| # | Item | Verdict | Evidence |
|---:|---|---|---|
| 1 | Hash/size; P1 unchanged | **PASS** | Final P2 `9f493a35…77479c`, 16 MiB; P1 `b8f57dd6…98a4d7`, 16 MiB; original `73bb39b0…5345a3` |
| 2 | P2 vs P1 only 28 AcpiPlatform PE bytes; GTDT identical vendor/P1 | **PASS** | Raw diff 1,080,371 B all inside outer FFS; decompressed diff exactly 28 B at PE `0xae0` (4) + `0x2a38..0x2a4f` (24); 111 files byte-identical; GTDT flags `0x6/0x6/0x6/0x6/0x1`, byte9 `0x00`, sum `0x26`, full section == P1 == original |
| 3 | Outer FV/FFS/LZMA/checksums; 112 files; P0/P1 fixes intact | **PASS** | FFS hdr cks 0, section size match, LZMA→`0xa5c700` eof/unused 0, FV hdr cks `0x984b` sum16 0, blockmap `0xa5c680`, 112 valid files; PCCT 0; SSDT1/2/3/4 intact; IORT2 id_counts fixed; PPTT 16 B/Cppc 4 B == P1; BL31 32 B == P1 |
| 4 | FACS stub/CFG/reloc safety; non-FACS checksums; FACS `0xa152` | **PASS** | Stub `cmp 0x53434146 / b.ne 0x7c8 / ret`; .text exec; no reloc/entry/CFG/branch collision; `0x7c8` clears/calls `0x2f08`/writes byte9 for non-FACS; FACS HardwareSignature `0xa152` intact (old code would have written `0x4f` → `0x4f52`) |

**Final verdict: PASS.**

### Caveats
- GTDT checksum byte 9 is `0x00` (sum `0x26`), exactly as original/P1 vendor table; `iasl` notes a zero-sum checksum would be `0xDA`, but it is intentionally unchanged and non-FACS tables are checksummed by AcpiPlatform at runtime. No GTDT edits remain in final P2.
- AcpiPlatform PE timestamp/checksum field: stored PE checksum is 0 in both P1 and final P2 (unchanged; not a PE checksum-verified image). No CFG/load-config or exception directory exists in this PE.
- FFS sizes/timestamps unchanged; final outer FFS grew slightly vs P1 (`0x18d3d2 → 0x18d41c`) solely due to LZMA re-encoding of the 28-byte PE change.
- Scratch cleaned of large decompressed images; `/tmp/opencode/hi1620/fix_work/p2/verify_bin/` retains only small scripts/logs.
