# P2-A FACS HardwareSignature Preservation — Fix Report

**Date:** 2026-12-24 (HKT)
**Agent:** P2-A (implementation)
**Working directory:** `/tmp/opencode/hi1620/fix_work/p2/facs/`

## Verdict

**PASS (static binary analysis + independent extraction + Unicorn AArch64 emulation of the actual patched instruction path).**

AcpiPlatform no longer runs its checksum helper on the file-1 `FACS` table. The clean
signature-skip patch is used (the alternative of mutating a reserved FACS byte was rejected).
FACS content is **not modified** anywhere in the image. Emulating the actual P2 AcpiPlatform
bytes against the actual P2 file-1 FACS payload leaves byte 9 at `0xa1` and yields:

- FACS bytes 8..11 = **`52 a1 00 00`**
- `HardwareSignature` = **`0x0000a152`**

All other file-1 tables still reach the unchanged checksum helper at PE `0x7c8`; the only
difference between P1 and P2 in the decompressed nested FV is **28 bytes inside the
AcpiPlatform PE** (plus deterministic container recompression). No hardware boot or OS
runtime test was performed (see Caveats).

---

## 0. Deliverables and read-only inputs

| Role | File | Size | SHA-256 |
|---|---|---:|---|
| Patcher | `apply_facs_fix.py` | 54,123 | `3ac642afc3f8a83f9f7dbed144a7db96e9e9c95ee9f80b3c817b4c4eab568267` |
| Patched image | `p2_facs.bin` | 16,777,216 (`0x1000000`) | `9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c` |
| Independent verifier | `verify_facs_fix.py` | 21,802 | `e9838bdc1f6e969385c1fd3859495a9d17110347073cd600c1156595ba01fe8b` |
| Verifier log | `verify_log.txt` | 2,479 | `d25d72bbcc01918ef8e38b7ecb9a35fe4cc28d1e969f84101902fd4d7102aee8` |
| Report | `FACS_FIX.md` | this file | — |

Read-only inputs (verified unchanged before/after):

| Role | Path | SHA-256 |
|---|---|---|
| P1 cumulative input | `/tmp/opencode/hi1620/fix_work/p2/p1_input.bin` | `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7` |
| Original source image | `/mnt/wd18T_resources/tmp/hi1620/hi1620` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` |

---

## 1. Root-causing the FACS corruption (re-derived from P1 bytes)

### 1.1 Container / AcpiPlatform location

- P1 image is `0x1000000` bytes. Outer FV at `0x8a0000`, length `0x2e0000`, block map
  `0x2e × 0x10000`, header checksum `0x57e0` (sum16 = 0); FV header SHA-256
  `058cfd187a6e01f397dcb57eb085488a00a52628d98ded231f3ec326a184d993`.
- Target outer FFS at `0x95eb38`: GUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`, type `0x0b`,
  size `0x18d3d2`, header `93fd219e729c154c8c4be77f1db2d792 05 aa 0b 00 d2 d3 18 f8`.
  Its single GUIDed LZMA section starts at `0x95eb50` (size `0x18d3ba`, GUID
  `ee4e5898-3914-4259-9d6e-dc7bd79403cf`, data offset `0x18`, attrs `1`); LZMA payload starts
  at `0x95eb68` with 13-byte header `5d 00 00 00 01 00 c7 a5 00 00 00 00 00`
  (lc=3, lp=0, pb=2, dict=`0x01000000`, uncompressed=`0xa5c700`).
- Decompressed buffer `0xa5c700` bytes = RAW prefix section (`0x7c` bytes) + FV_IMAGE section
  header at `0x7c` (`84 c6 a5 17`, size `0xa5c684`) + nested FV at `0x80` (`0xa5c680` bytes,
  header checksum `0x984b`, block map `0x2971a × 0x40`, 112 FFS files, trailing free space
  `0xa5c648..0xa5c680` = `0x38` bytes of `0xFF`). P1 decompressed SHA-256:
  `c61b601a674f826407597ec80a7c7630412e44816a3229f75a33db1579ec56d7`.
- AcpiPlatform driver is nested file **idx 54**: GUID
  `cb933912-df8f-4305-b1f9-7b44fa11395c`, offset `0x4ac0a0`, size `0xa8d6`, type `0x07`,
  header `123993cb8fdf0543b1f97b44fa11395c 13 aa 07 00 d6 a8 00 f8`.
  Sections: `0x13` @ file+`0x18` (size `0x3a`), **PE32 `0x10` @ file+`0x54`** (size `0xa864`),
  `0x15` @ file+`0xa8b8` (size `0x1e`). PE payload is file+`0x58` = nested `0x4ac0f8`, length
  `0xa860`, SHA-256 `b89838ba62c96224b83fc286e9534b1bb086fb27e13ce98d5c837fc68c4bd5f8`.
- PE header: PE32+ AArch64, image base 0, entry `0x288`, `SizeOfImage=0xa860`,
  `SizeOfHeaders=0x240`, PE CheckSum field 0; `.text` VA/file `0x240` size `0xa240`,
  `.data` `0xa480`/`0x180`, `.reloc` `0xa600`/`0x260`.
- `b"FACS"` occurs exactly once in the nested FV, at `0x4b6994` (the static FACS payload).
  The file-1 GUID occurs twice: in the AcpiPlatform PE literal pool and in the file-1 header.

### 1.2 File-1 table and FACS bytes

File 1 (idx 55, GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`, nested `0x4b6978`, size `0xaf0e`)
has 11 RAW sections. Section 0 is FACS at file+`0x18`, section size `0x164`, payload size
`0x160`, nested payload offset `0x4b6994`. FACS first 64 bytes:

```
46414353 40000000 52a10000 00000000
00000000 00000000 00000000 00000000
02000000 00000000 00000000 00000000
00000000 00000000 00000000 00000000
```

- signature `FACS`, table length field `[4:8]` = `0x40`, version `[0x20]` = 2.
- `HardwareSignature` is at FACS offset 8..11: bytes **`52 a1 00 00`** = `0x0000a152`.
  FACS has **no ACPI checksum field**; byte 9 is the second byte of `HardwareSignature`.

### 1.3 Why AcpiPlatform corrupts byte 9

Main loop (PE offsets, disassembled from the P1 PE):

```
0a38  mov  x20,#0                 ; RAW section instance counter
0a40..0a60  ReadSection(...)      ; x4=&Buffer, x5=&BufferSize, x6=&ChildHandle
0a6c  ldr  x23,[x29,#0x68]        ; table buffer
0a74  bl   0x1ba8                 ; signature updater dispatcher
0a78  mov  x22,x0                 ; updater status
0aa0  cbnz x22,#0xb00             ; nonzero updater result -> skip install/checksum
0aa4  ldr  x0,[x29,#0x68]
0aac  ldr  w19,[x0,#4]            ; table length from ACPI header (FACS: 0x40)
...
0ad8  ldr  x0,[x29,#0x68]         ; table pointer
0adc  mov  x1,x19                 ; table length
0ae0  bl   0x7c8                  ; checksum helper -- unconditional for every accepted table
0ae4  ldr  x0,[x29,#0x58]         ; AcpiTableProtocol interface
0ae8  ldr  x1,[x29,#0x68]
0aec  ldr  x4,[x0]
0af0  mov  x2,x19                 ; table length
0af4  add  x3,x29,#0x70           ; &TableKey
0af8  blr  x4                     ; InstallAcpiTable(iface, table, length, &key)
```

- Updater `0x1ba8` compares `DSDT`, `APIC`, `SRAT`, `SLIT`, `IORT`; for `FACS` it takes the
  default path and returns 0 (`0x1e88 mov x0,#0; b 0x1e98`), so FACS reaches `0xad8`.
- (The SPCR skip path at `0xa8c..0xa9c` is bypassed because `0x3aa8` is `mov w0,#1; ret`;
  SPCR therefore also reaches `0xad8`. IORT1 returns nonzero from the IORT updater and is
  skipped at `0xaa0`, as in P1.)

Checksum helper `0x7c8..0x7ef` (unchanged in P2):

```
07c8  stp  x29,x30,[sp,#-0x20]!
07cc  mov  x29,sp
07d0  str  x19,[sp,#0x10]
07d4  strb wzr,[x0,#9]            ; zero byte 9
07d8  mov  x19,x0
07dc  bl   0x2f08                 ; 0x2f08: bl 0x2e68 (sum8 loop), neg w0,w0
07e0  strb w0,[x19,#9]            ; store (-sum8) into byte 9
07e4  ldr  x19,[sp,#0x10]
07e8  ldp  x29,x30,[sp],#0x20
07ec  ret
```

For FACS (`length=0x40`): zeroing byte 9 makes `sum8(first 0x40 bytes) = 0xb1`, so
`-sum = 0x4f`; `0x4f` is stored at offset 9, turning bytes 8..11 from `52 a1 00 00` into
`52 4f 00 00` (`HardwareSignature` `0x0000a152` → `0x00004f52`). The static FACS sum8 with
byte9=`0xa1` is `0x52` (not relevant to ACPI checksums because FACS has none).
EDK2 AcpiTableDxe explicitly special-cases FACS ("Calculate the checksum if the table is not
FACS", EDK2 `AcpiTableDxe`; corroborated by P1 static verification/findings), so the
corrupted byte survives to the OS. Only S4/hibernation signature semantics are affected, but
it is a real data-preservation bug.

---

## 2. Fix applied: skip checksum for signature `FACS`

### 2.1 Selected design

Patch the single call site in AcpiPlatform so it calls a 24-byte stub placed in an
unreferenced helper block inside the same `.text`; the stub compares the 4-byte table
signature against `"FACS"` (`0x53434146` little-endian) and:
- if equal: returns immediately (skips `0x7c8`, leaves all FACS bytes untouched);
- otherwise: branches to the original `0x7c8` helper (which runs unchanged and returns to
  the instruction after the call site).

This preserves all FFS/PE/FV sizes; no nested FV growth is used (free space remains `0x38`).
The alternative "adjust a reserved FACS byte so the checksum routine computes `0xa1`" was
rejected because it mutates ACPI table content and relies on the buggy routine; FACS content
is byte-identical to P1 in P2.

### 2.2 Exact PE bytes and instructions

PE-relative offsets equal `.text` VA and file offsets in the PE payload (image base 0).
Nested offset = nested `0x4ac0f8` (PE payload start) + PE offset; decompressed offset = nested + `0x80`.

| Site | PE off | Nested off | Decompressed off | P1 bytes | P2 bytes |
|---|---:|---:|---:|---|---|
| Call site | `0x0ae0` | `0x4acbd8` | `0x4acc58` | `3a ff ff 97` = `bl #0x7c8` | `d6 07 00 94` = `bl #0x2a38` |
| Stub | `0x2a38..0x2a4f` | `0x4aeb30..0x4aeb47` | `0x4aebb0..0x4aebc7` | 24 bytes (below) | 24 bytes (below) |

Branch encodings verified by Capstone:
- `0xae0` P1: word `0x97ffff3a`, `imm26 = -0xc6`, target `0xae0 + 4*(-0xc6) = 0x7c8`.
- `0xae0` P2: word `0x940007d6`, `imm26 = 0x7d6`, target `0xae0 + 4*0x7d6 = 0x2a38`.
- Stub `b.ne` at `0x2a48`: word `0x54fefe01`, `imm19` gives target `0x7c8`.

**P1 bytes at PE `0x2a38..0x2a4f`** (`47160058616827b847160058626827b847160058e0130018`):

```
2a38  ldr  x7, #0x2d00        ; literal 0xd810
2a3c  str  w1, [x3, x7]
2a40  ldr  x7, #0x2d08        ; literal 0xd814
2a44  str  w2, [x3, x7]
2a48  ldr  x7, #0x2d10        ; literal 0xd818
2a4c  ldr  w0, #0x2cc8        ; literal 0x12001ffff
```

**P2 bytes at PE `0x2a38..0x2a4f`** (`020040b9c32888526368aa725f00036b01ecfe54c0035fd6`):

```
2a38  020040b9  ldr   w2, [x0]               ; w2 = table signature word
2a3c  c3288852  movz  w3, #0x4146
2a40  6368aa72  movk  w3, #0x5343, lsl #16   ; w3 = 0x53434146 = "FACS"
2a44  5f00036b  cmp   w2, w3
2a48  01ecfe54  b.ne  #0x7c8                 ; non-FACS: original checksum helper
2a4c  c0035fd6  ret                          ; FACS: skip checksum, return to caller
```

Capstone displays `movz w3,#0x4146` as the alias `mov w3, #0x4146`; `cmp w2,w3` is
`0x6b03005f`. The stub uses no literal loads/relocations and preserves `x0`/`x1` (table
pointer/length) for the non-FACS branch. `w2`/`w3` are caller-saved; the caller immediately
overwrites `x2`/`x3` at `0xaf0`/`0xaf4` before use, so clobbering them is safe.

Unchanged helpers: `0x7c8..0x7ef` (`fd7bbea9fd030091f30b00f91f240039f30300aacb09009460260039f30b40f9fd7bc2a8c0035fd6`),
`0x2f08` (`neg` wrapper), and `0x2e68` (sum8 loop) are byte-identical to P1.
PE SHA-256 changes from `b89838ba62c96224b83fc286e9534b1bb086fb27e13ce98d5c837fc68c4bd5f8`
to `5c49fd589b83329855509009b6e937933e201e63f98846ee9884501aa667f9b5`.
Exactly **28 bytes** changed: PE `0xae0..0xae3` (4 bytes) and `0x2a38..0x2a4f` (24 bytes).
PE size remains `0xa860`; no section/header/relocation changes.

### 2.3 Cave safety audit (why overwriting PE `0x2a38..0x2a4f` is safe)

The 24-byte stub overwrites the first 24 bytes of an unreferenced helper block at PE
`0x2a38..0x2d77` (0x340 bytes: memory/config-register helper routines, followed by small
system-register accessors `mrs/msr s3_1_c15_*` and their literal pool at `0x2cc8..0x2d70`).
Evidence it is unreachable in this exact PE:

1. **No fallthrough:** the instruction immediately before the block is
   `0x2a34: c0035fd6 ret`. The preceding live function ends at `0x2a30..0x2a34`.
2. **Direct CFG reachability:** traversing from driver entry `0x288` and relocated callback
   `0x240` (following direct `b`/`bl`/conditional/`cbz`/`tbz` branch targets) visits 2,669
   instructions, none in `0x2a38..0x2d77`.
3. **All-`.text` raw branch scan:** decoding every aligned word in `.text` (`0x240..0xa480`)
   finds 12 branch immediates landing in `0x2a38..0x2d78`; all 12 source addresses are inside
   that same block (internal loop branches at `0x2a6c, 0x2aa8, 0x2ae4, 0x2b20, 0x2b54,
   0x2b78, 0x2b9c, 0x2bc0, 0x2be4, 0x2c08, 0x2c2c, 0x2c50`). Zero external branches/ADRs.
4. **No pointer/reference:** PE has 246 `DIR64` relocations (+18 `ABSOLUTE`), none with a
   target value in the block; no 8-byte literal qword anywhere in the PE equals an address in
   the block; there are no `ADRP` instructions; the single `ADR` (`0x62b4 -> 0x62c0`) is a
   switch table whose `ldrb` offsets land only in `0x630c..0x6420`.
5. **Pinned preimage:** the builder verifies the full P1 PE SHA-256 and the exact 24 old
   bytes before patching; the remaining bytes of the dead block and its literal pool are
   untouched. No relocations are added by the new PC-relative `bl`/`b.ne` instructions.

Static proof only; see Caveats.

---

## 3. Control-flow proof

### 3.1 FACS path (patched)

`bl 0x2a38` at `0xae0` sets `LR = 0xae4`. Register inputs at the call:
`x0 = FACS payload pointer`, `x1 = x19 = 0x40` (loaded from `[x0,#4]` at `0xaac`).
The stub reads `w2 = [x0] = 0x53434146 ("FACS")`, builds `w3 = 0x53434146`, compares equal,
does **not** take `b.ne`, and executes `ret` to `0xae4`.

Unicorn trace of the actual P2 PE bytes (Python hook over actual code):

```
0xad8 ldr  x0,[x29,#0x68]
0xadc mov  x1,x19
0xae0 bl   #0x2a38                ; LR = 0xae4
0x2a38 ldr w2,[x0]                ; w2=0x53434146
0x2a3c mov w3,#0x4146
0x2a40 movk w3,#0x5343,lsl #16    ; w3=0x53434146
0x2a44 cmp w2,w3                  ; Z=1
0x2a48 b.ne #0x7c8                ; NOT taken
0x2a4c ret                        ; returns to 0xae4
0xae4 ... InstallAcpiTable(..., table, 0x40, ...)
```

`0x7c8` is **never executed** for FACS. FACS first 64 bytes remain exactly
`46414353 40000000 52a10000 ...`; bytes 8..11 stay `52 a1 00 00`.

The bytes handed to `InstallAcpiTable` at `0xae4..0xaf8` are the untouched static FACS
payload with length `0x40`. AcpiTableDxe's FACS branch does not recompute a checksum, so
these are the bytes exposed to the OS (static argument; see Caveats).

### 3.2 Non-FACS path (unchanged checksum behavior)

For every non-FACS table signature (`FACP=0x50434146`, `GTDT=0x54445447`, etc. — none equals
`0x53434146`), `cmp w2,w3` is not equal; `0x2a48 b.ne #0x7c8` is taken with `x0`/`x1` intact
and `LR` still `0xae4`. The original helper `0x7c8` saves `x30`, zeroes byte 9, calls
`0x2f08 -> 0x2e68` (sum8), stores `-sum` to byte 9, restores `x30` and returns to `0xae4`.
`0x7c8` itself is byte-identical to P1, so its behavior for every non-FACS table is
identical to P1.

Runtime notes (unchanged from P1): the IORT updater rejects IORT1 before `0xad8` (branch
`0xaa0 cbnz x22,#0xb00`), so IORT1 is neither checksummed nor installed; the SPCR skip check
is bypassed (`0x3aa8` returns constant 1), so SPCR still reaches `0xad8`; all other accepted
tables reach `0xad8`. The stub does not alter any of these decisions.

---

## 4. Runtime simulation (actual instruction bytes)

Method: Unicorn 2.1.4 (ARM64) mapped the actual AcpiPlatform PE extracted from `p2_facs.bin`
(and from P1 for comparison) at address 0, the actual file-1 table payload at `0x200000`
(stack at `0x300000`, `x29` frame with table pointer at `[x29+0x68]`, `x19=table length`,
debug-enable byte at `0x6620` = 0), started at `0xad8`, stopped at `0xae4`. The table parse
and sum8/checksum results were also independently cross-checked in Python.

| Idx | Signature | Table length | Static byte9 | P1 AcpiPlatform byte9 (emulated) | P2 patched byte9 (emulated) | Final sum8 | Hits `0x7c8` in P2 emulation | Runtime reaches `0xad8` |
|---:|---|---:|---:|---:|---:|---:|---|---|
| 0 | FACS | `0x40` | `0xa1` | **`0x4f`** | **`0xa1`** | `0x52` (no checksum) | **False** | Yes |
| 1 | FACP | `0x114` | `0x00` | `0xea` | `0xea` | `0x00` | True | Yes |
| 2 | GTDT | `0x7c` | `0x00` | `0xda` | `0xda` | `0x00` | True | Yes |
| 3 | MCFG | `0x3c` | `0x00` | `0x2a` | `0x2a` | `0x00` | True | Yes |
| 4 | SPCR | `0x50` | `0x00` | `0x6b` | `0x6b` | `0x00` | True | Yes |
| 5 | APIC | `0x2894` | `0x00` | `0x1e` | `0x1e` | `0x00` | True | Yes |
| 6 | DSDT | `0x6d86` | `0x5c` | `0x5c` | `0x5c` | `0x00` | True | Yes |
| 7 | IORT1 | `0x7a8` | `0x53` | `0x53` | `0x53` | `0x00` | True* | **No** (updater rejects) |
| 8 | IORT2 | `0x590` | `0xcb` | `0xcb` | `0xcb` | `0x00` | True | Yes |
| 9 | SSDT3 | `0xd6` | `0xd4` | `0xd4` | `0xd4` | `0x00` | True | Yes |
| 10 | SSDT4 | `0x192` | `0x96` | `0x96` | `0x96` | `0x00` | True | Yes |

\* IORT1's row is the direct `0xad8` call-path emulation; the real loop rejects IORT1 at
`0xaa0` before `0xad8`, as in P1.

- P1 emulation reproduces the bug: FACS byte 9 `0xa1 -> 0x4f`, bytes 8..11 `52 a1 00 00` →
  `52 4f 00 00`, `HardwareSignature` `0x0000a152 -> 0x00004f52`.
- P2 emulation: FACS payload is **byte-identical** to static input; byte 9 remains `0xa1`,
  bytes 8..11 remain **`52 a1 00 00`**, `HardwareSignature` remains **`0x0000a152`**.
- For all 10 non-FACS tables, P2 emulation output equals P1 emulation output exactly; only
  byte 9 ever changes (for the five tables that had static byte9=0); all non-FACS final
  sum8 = 0 (valid checksum).
- IORT2/DSDT/SSDT3/SSDT4 were already valid in P1, so rechecksumming leaves them unchanged.
- FACS static payload SHA-256 (all 0x160 bytes):
  `93b19ffe94e18c61ee04f5ed0b396bc1bdf355c5aee4cb9415d84411025ba881` (P1 == P2).

---

## 5. Layer rebuild and checks

### 5.1 Image / outer layers

| Layer | P1 | P2 |
|---|---|---|
| Image size / SHA-256 | `0x1000000` / `b8f57dd6...498a4d7` | `0x1000000` / `9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c` |
| Outer FV header | `0x8a0000..0x8a0048`, SHA `058cfd18...a184d993`, cksum `0x57e0` | **identical**, cksum valid (sum16=0) |
| Target outer FFS @ `0x95eb38` | size `0x18d3d2`, hc `0x05`, end `0xaebf0a` | size **`0x18d41c`** (+`0x4a`), hc **`0xba`**, end **`0xaebf54`** |
| Outer FFS header (P2) | — | `93fd219e729c154c8c4be77f1db2d792 ba aa 0b 00 1c d4 18 f8` |
| Outer GUIDed section @ `0x95eb50` | size `0x18d3ba` (`ba d3 18 02`) | size **`0x18d404`** (`04 d4 18 02`); GUID/dataoff/attrs unchanged |
| LZMA 13-byte header | `5d0000000100c7a50000000000` | identical |
| Raw LZMA1 stream | len `0x18d395`, sha `687b979b...15d7653c` | len **`0x18d3df`**, sha `99747a56b855836e95d130ffccc99510de6d310c6619f2be065d9473ba6644db` |
| LZMA payload @ `0x95eb68` | len `0x18d3a2`, sha `336f3fae...abefb37` | len **`0x18d3ec`**, sha `16ca7c0231e9fbb41c031aa03b5e02e683ca0b9e3c455b2c7e25c894d0b9d3ad` |
| Decompressed buffer | len `0xa5c700`, sha `c61b601a...9ec56d7` | len `0xa5c700`, sha **`c15726eb2f60f5763fef1f13635566a2cc12e197a8bb82cf3aac9a2d1c0e008f`** |
| Outer FV tail (`FF`) | `0xaebf0a..0xb80000`, `0x940f6` bytes | `0xaebf54..0xb80000`, `0x940ac` bytes, all `0xFF` |
| Bytes before `0x95eb38` / after `0xb80000` | — | byte-identical to P1 |

LZMA checks:
- Python `lzma.decompress(FORMAT_ALONE)`: `0xa5c700` bytes, `eof=True`, `unused_data=b""`.
- Python `LZMADecompressor(FORMAT_RAW, FILTER_LZMA1 lc=3 lp=0 pb=2 dict=0x1000000)` over
  `payload[13:]`: exact `0xa5c700` bytes, `eof=True`, `unused_data=b""`.
- `xz --format=lzma -dc` on the P2 payload: rc 0, output exact `0xa5c700` bytes matching
  the expected decompressed buffer (`verify_facs_fix.py`).
- Recompression is deterministic: a fresh run to a new path produced byte-identical
  `p2_facs.bin` (same SHA-256 `9f493a...479c`).

### 5.2 Nested FV / FFS / PE

- Nested FV header identical to P1 and valid: checksum `0x984b`, `FvLength=0xa5c680`,
  block map `0x2971a × 0x40`, trailing `0x38` bytes `FF` at `0xa5c648..0xa5c680`.
  112 FFS files, all header checksums/`0xAA`/`0xf8` valid; all offsets/sizes/GUIDs unchanged.
  Nested FV SHA-256 P2: `9db74a0aaceb395e1cb4c96cda4cc08eb5e57b73c1cb89a4a4ff15748fd6167d`
  (P1: `d8884720cbb6c08981e4ac4d18adbb3a91a62d911a0314fda1e72edf09f4bbf1`).
- **Only nested file idx 54 (AcpiPlatform) differs**: 111 other files are byte-identical to P1.
  AcpiPlatform FFS raw SHA changes `2696d2a7451d52e2f6a11542a3e1160940f7c38ae36865c4a30c596249cc21c0`
  → `3c6fdc1621897c37d8c2f6568603aa774d6e43645e2a10069b544954a543dd7c`; its
  FFS header and section layout are unchanged; PE SHA P1 `b89838...bd5f8` → P2 `5c49fd...f9b5`.
- Decompressed P1→P2 diff is **exactly 28 bytes**, at decompressed offsets
  `0x4acc58..0x4acc5b` and `0x4aebb0..0x4aebc7` (PE `0xae0..0xae3` and `0x2a38..0x2a4f`).
- PE header fields/sections unchanged (`.text` `0x240..0xa480`, `.data`, `.reloc`);
  PE CheckSum field stays 0; no relocation entries changed; no new pointers.
- Change scope vs P1: only the outer target FFS container (header size fields, LZMA payload,
  tail length) plus the 28-byte AcpiPlatform PE patch; every byte outside the outer FV and
  the FV header is identical.

---

## 6. P0/P1 fixes retained (byte-for-byte invariants)

- **PCCT absent:** `b"PCCT"` absent from P2 decompressed buffer and nested FV (0 occurrences).
- **File 1 unchanged:** raw SHA-256 `b4d94f9a3b18b3ccd423f04c20a6c8160d929f11c3f22cd96977a444e6793353`
  identical P1/P2. 11 RAW sections, sizes/signatures unchanged; final runtime byte9 values
  in §4. IORT2 (idx 8) P1 fix intact: `id_count` u32 at payload offsets
  `0x74/0x88/0x9c/0xb0/0xc4/0xd8` = `0x3fff/0xff/0xff/0x1ff/0x1ff/0x2ff`, checksum byte
  `0xcb`, sum8 = 0. SSDT3 (idx 9, `0xd6` payload) and SSDT4 (idx 10, `0x192` payload) are
  present with valid checksums (byte9 `0xd4` / `0x96`, sum8=0). FACS section static bytes
  unchanged.
- **File 2 unchanged:** raw SHA-256
  `54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d` identical P1/P2;
  2 RAW SSDT sections (sizes `0xe64e`, `0xe56e`), no PCCT.
- **AcpiPptt unchanged:** raw SHA-256
  `46dcfacb83793aa4486527d35065321d6ddb8544327e5249fec0480609d0d1e4` identical P1/P2;
  P1 PE patch bytes verified at 8 sites: PE+`0x68c` `1f2003d5`, +`0x6b0` `9f`, +`0x93a` `88`,
  +`0x940` `0002`, +`0xa28` `2401`, +`0xa2b` `14`, +`0xe28` `40038052`, +`0x6750` `02`.
- **CppcInitDxe unchanged:** raw SHA-256
  `c32ccea3db7363e0b22584036f0cba39d80e937848fdeb5353a5adc93ac3afa1` identical P1/P2;
  PE+`0xd44` = `41018052` (`mov w1,#0xa`). Same-prefix decoy file unchanged: raw SHA-256
  `e21e391c7c7e531794968614c4c6f4c0463cd7463f5c54a36ec11921d190ece7`.
- **BL31 MPAM unchanged:** entire region `0xb80000..0x1000000` is byte-identical P1/P2
  (SHA-256 `42a48159ef20c86250e142bfe72c81cd4850150ac5e809ac66ece6a7e8bd554b`);
  patched BL31 words present at `0xba314c` `543b0094` and `0xba32e4` `ee3a0094`. Since P1
  already contained the P0 MPAM fix (and all P1 ACPI/PPTT/CPPC fixes), P2 retains them.

---

## 7. Reproducibility / safety checks

```sh
cd /tmp/opencode/hi1620/fix_work/p2/facs
python3 apply_facs_fix.py \
  --input /tmp/opencode/hi1620/fix_work/p2/p1_input.bin \
  --output /tmp/opencode/hi1620/fix_work/p2/facs/p2_facs.bin
python3 verify_facs_fix.py          # prints ALL INDEPENDENT VERIFICATION CHECKS PASSED
```

- Builder refuses in-place output (rc=1, `refusing to modify input in place`) and existing
  output (rc=1, `refusing to overwrite existing output`); tested both cases without changing
  either input.
- A second build to a fresh path produced a byte-identical image
  (`sha256 9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c`).
- `p1_input.bin` SHA-256 remained `b8f57dd6...498a4d7` after all runs; original source image
  SHA-256 remained `73bb39b0...5345a3`.
- The builder is input-hash pinned (rejects any image other than the verified P1 image).
- Verifier independently re-parses the container/LZMA/nested FV/PE, audits the dead block,
  runs Unicorn emulation, checks all P1 invariants, and passes (see `verify_log.txt`).

---

## 8. Caveats

1. **Static + emulation only; no hardware/OS runtime.** The actual patched AArch64
   instructions were executed in a Unicorn CPU model on the actual PE and table bytes from
   `p2_facs.bin`; no Hi1620/D920S10 reset/boot, firmware execution, Linux or Windows runtime
   test was possible. The OS-visible result also depends on AcpiTableDxe's FACS skip, which
   was not re-emulated here (it rests on EDK2 source/P1 static verification; the bytes
   handed to `InstallAcpiTable` are proven to be `52 a1 00 00`).
2. **Unreferenced cave.** The stub lives in an unreferenced helper block (PE
   `0x2a38..0x2d77`) proven unreachable by direct-CFG traversal, an all-`.text` branch scan,
   relocation checks and literal-pointer scans. This conclusion is tied to the pinned P1
   PE SHA-256; the builder refuses any other image. The remaining bytes of that block are
   untouched.
3. **No PE checksum/signature.** The PE had CheckSum field 0 and no certificate directory;
   no relocations were added (only PC-relative `bl`/`b.ne`), and image/FFS/FV sizes are
   unchanged. EDK2 PE loading constraints are unaffected.
4. **Only FACS byte-9 semantics.** `HardwareSignature` affects S4/hibernation compatibility;
   the fix preserves the intended static value `0x0000a152` without touching any other FACS
   byte. All other ACPI table checksums are still recomputed by the unchanged helper.
5. IORT1 remains rejected by the IORT updater before checksum/install (P1 behavior preserved);
   its `0x53` checksum in §4 is only what the checksum call would produce if reached.
