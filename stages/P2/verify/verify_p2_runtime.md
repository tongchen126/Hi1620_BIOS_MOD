# Hi1620/D920S10 P2 Stage — Independent Runtime-Semantic Verification

**Date:** 2026-12-24 (HKT)
**Role:** independent verifier (P2 runtime), read-only on the two input images.
**Verdict:** static/emulation checks pass for the AcpiPlatform FACS patch, container integrity, P0/P1 retention and AML load; **GTDT structure/checksum are valid, but the semantic/no-regression claim for the GTDT flag rewrite is not supported** (watchdog edge→level conflicts with the Hi1620/D06 vendor source; timer polarity change also diverges from the vendor table). No hardware, UEFI runtime, Linux or Windows boot was performed.

## Inputs (SHA-256 re-checked, never modified)

| Role | Path | SHA-256 |
|---|---|---|
| P2 combined (subject) | `/tmp/opencode/hi1620/fix_work/p2/integration/p2_combined.bin` | `ec51d183fb1f6d9f3b4e79f5dbdab8cb6b887804d47d4561617623345b210152` |
| P1 cumulative input | `/tmp/opencode/hi1620/fix_work/p2/p1_input.bin` | `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7` |
| Original (for P0/P1 retention diff) | `/mnt/wd18T_resources/tmp/hi1620/hi1620` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` |

Scratch: `/tmp/opencode/hi1620/fix_work/p2/verify_runtime/` (kept at ~1.1 MB; scripts, logs, extracted tables/PEs).

## Verdict summary

| # | Item | Verdict | Key result |
|---:|---|---|---|
| 1 | FACS preservation / AcpiPlatform stub | **PASS** (static + Unicorn; no hardware) | Stub skips checksum only for `"FACS"`; emulated FACS final bytes 8..11 = `52 a1 00 00`, `HardwareSignature=0x0000a152`; all other tables checksum-valid; P1 path corrupts byte 9 to `0x4f`. AcpiTableDxe also skips FACS checksum. |
| 2 | GTDT flags | **FAIL (semantic/no-regression) — structure/checksum PASS** | Table valid: timer flags `0x4` = level/active-high/always-on, watchdog `0x0` = level/active-high/non-secure, checksum `0xe3` valid. But upstream Hi1620/D06 source generated timer `0x6` (active-low+always-on) and watchdog `0x1` (edge), and a D06 commit states Hi1620 watchdog interrupt is edge-triggered. Linux GICv3 ignores PPI polarity (timer likely neutral), but watchdog mapping changes GIC SPI edge→level. No hardware proof; regression risk not excludable. |
| 3 | AcpiPlatform runtime flow / RX / register safety | **PASS (static + emulation)** | Dynamic 11-section enumeration works with expanded file1/nested FV; 10 tables installed, **IORT1 skipped pre-existing** (not 11 installed — see correction); stub is in RX `.text`, dead code, no reloc/pointer/branch into it besides new `bl`; stack/x19–x28/x29/sp preserved. |
| 4 | P1/P0 retention + namespace | **PASS (static + acpiexec)** | P2 vs P1 decompressed diff exactly 34 bytes (28 in AcpiPlatform PE, 6 in GTDT); 110/112 nested files byte-identical; PPTT/Cppc/IORT2/SSDT4 and PCCT-absent/SSDT3/BL31-MPAM retained. `acpiexec -l` DSDT+SSDT3+SSDT4 clean (1586 namespace objects); values correct. GTDT/FACS add no AML conflicts. |
| 5 | OS impact | **UNVERIFIED (no hardware/OS runtime)** | FACS restoration is spec-correct and matches Linux/Windows FACS usage; GTDT timer change likely Linux-neutral, GTDT watchdog change is a risk if SBSA watchdog/WS0 is used or if an OS honors timer polarity. No S4/Linux/Windows boot test. |

---

## 1. FACS preservation and AcpiPlatform stub

### 1.1 Independent extraction/layout

Independently parsed outer FV `0x8a0000` (len `0x2e0000`, checksum `0x57e0` sum16=0), target outer FFS at `0x95eb38` (GUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`), GUIDed LZMA section at `0x95eb50` (`98584eee143959429d6edc7bd79403cf`, data offset `0x18`, attrs 1), payload at `0x95eb68`:

- P2 outer FFS: size `0x18d626`, header checksum byte `0xae`, fixed file checksum byte `0xaa`, end `0xaec15e`, header check `sum8(hdr)-State-FileChecksum=0`. GUIDed section size `0x18d60e`; LZMA payload length `0x18d5f6` (raw LZMA1 stream `0x18d5e9`).
- LZMA header unchanged: `5d 00 00 00 01 00 c7 a5 00 00 00 00 00` (lc=3/lp=0/pb=2, dict `0x1000000`, uncompressed `0xa5c700`). Python `lzma.decompress(FORMAT_ALONE)` and `xz -dc` both produce `0xa5c700` bytes, SHA-256 `75b7a36deb682d7923b6825c9286656dd07a8ab5a31d883234c6b8c63d1a4059`; `xz -t` rc=0. Tail `0xaec15e..0xb80000` all `0xFF` (`0x93ea2` bytes).
- Nested FV at decompressed `0x80`: length `0xa5c680`, hdr len `0x48`, checksum `0x984b` (sum16=0), block map `0x2971a × 0x40`, 112 valid FFS files (all header checksums valid, fixed checksum `0xAA`), trailing `0x38` bytes `0xFF` at `0xa5c648..0xa5c680`. P1/P2 nested layout offsets/sizes identical.
- File1 (idx 55, GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`, nested-relative `0x4b6978` = decompressed `0x4b69f8`, size `0xaf0e`, FFS header checksum `0xd3`): **11 RAW sections** (`FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT, IORT1, IORT2, SSDT3, SSDT4`). Section 0 FACS payload (decompressed `0x4b6a14`, declared len `0x40`, payload `0x160`): SHA-256 `93b19ffe94e18c61ee04f5ed0b396bc1bdf355c5aee4cb9415d84411025ba881`; **byte-identical between P2, P1 and original** over the full `0x160` payload.

P2 vs P1 decompressed diff is exactly 34 bytes in 8 ranges: AcpiPlatform PE call site `0x4acc58..0x4acc5c` (4 B), stub `0x4aebb0..0x4aebc8` (24 B), and GTDT `0x4b6da5` (checksum), `0x4b6dd0/0x4b6dd8/0x4b6de0/0x4b6de8` (timer flags), `0x4b6e14` (watchdog flags). Nested files differing P1→P2: idx 54 (28 B) and idx 55 (6 B); other 110 files byte-identical. P2 vs P1 raw image differs only inside target outer FFS `[0x95eb38,0xaec15e)` (4,093 ranges / 1,080,952 bytes; compressed stream recompression + header sizes/checksums); bytes outside are identical.

### 1.2 AcpiPlatform PE patch and stub disassembly

AcpiPlatform nested idx 54 (GUID `cb933912-df8f-4305-b1f9-7b44fa11395c`, nested-relative `0x4ac0a0`, decompressed `0x4ac120`, FFS size `0xa8d6`); PE32+ AArch64 size `0xa860`, SHA-256 P1 `b89838ba62c96224b83fc286e9534b1bb086fb27e13ce98d5c837fc68c4bd5f8`, P2 `5c49fd589b83329855509009b6e937933e201e63f98846ee9884501aa667f9b5`.

- PE diff P1→P2 is **exactly 28 bytes**: `0xae0..0xae3` `3affff97 → d6070094`, and `0x2a38..0x2a4f` (`47160058616827b847160058626827b847160058e0130018` → `020040b9c32888526368aa725f00036b01ecfe54c0035fd6`).
- PE headers, section table, all 16 data directories, PE checksum (`0x0`), entry `0x288`, `SizeOfImage=0xa860`, `SizeOfHeaders=0x240`, section sizes and relocation directory (`0xa600/0x260`) are identical P1/P2. FFS size `0xa8d6` unchanged. Exception directory is `(0,0)`.
- Sections: `.text` VA/file `0x240`, size `0xa240`, chars `0x60000020` = `CODE|EXECUTE|READ` (RX); `.data` `0xa480/0x180`, `0xc0000040`; `.reloc` `0xa600/0x260`, `0x42000040`. Stub `0x2a38..0x2a4f` is entirely inside `.text`.
- Relocations: 264 entries = 246 `DIR64` + 18 `ABSOLUTE`, identical bytes P1/P2. No relocation target offset and no DIR64 value points into `0x2a38..0x2d78`.

Patched code (Capstone on P2 PE bytes):

```text
0xad8: ldr  x0,[x29,#0x68]     ; table pointer
0xadc: mov  x1,x19             ; declared ACPI length (w19=[table+4] at 0xaac)
0xae0: bl   #0x2a38             ; d6070094; offset +0x1f58; reachable (target 0x2a38)
...
0x2a38: ldr  w2,[x0]            ; 020040b9
0x2a3c: mov  w3,#0x4146         ; c3288852
0x2a40: movk w3,#0x5343,lsl#16  ; 6368aa72 -> w3=0x53434146 "FACS"
0x2a44: cmp  w2,w3              ; 5f00036b
0x2a48: b.ne #0x7c8             ; 01ecfe54; target 0x7c8
0x2a4c: ret                     ; c0035fd6
```

Helper `0x7c8` (unchanged P1/P2): `stp x29,x30,[sp,#-0x20]!`, `strb wzr,[x0,#9]`, `mov x19,x0`, `bl 0x2f08`, `strb w0,[x19,#9]`, restore, `ret`. `0x2f08` calls `0x2e68(table,length)`, which sums bytes `[0..length)` mod 256 and returns `-sum`; storing at byte 9 makes total sum 0. So non-FACS path is a tail branch to the original helper with `x0`/`x1` unchanged.

### 1.3 Stub safety audit

- **Dead code / reachability:** Built recursive CFG from PE entry `0x288` plus the only code-pointer root in the image (`0x240`, callback stored at literal `0x3c0`; all other DIR64 values in `.text` are data/string pointers ≥`0x64c8`). P1 reachable code: 5,539 insns (`0x240..0x64c4`), **zero** reachable addresses in `0x2a38..0x2d78`. P2 reachable: 5,545 insns (the 6 new stub instructions); only `0x2a38..0x2a4c` in the dead range, reached only by the new `bl` at `0xae0`.
- **Targets/relocations/pointers:** Exhaustive aligned-word branch/ADR/ADRP scan over `.text`: the only instruction targeting `0x2a38..0x2a4f` is `0xae0 bl #0x2a38`. All other branch hits into `0x2a38..0x2d78` are internal dead-block branches (`0x2a6c`, `0x2aa8`, …), source-unreachable. No qword-aligned value anywhere in the PE points into `0x2a38..0x2d78`. Existing bytes at `0x2a34` are `ret` (no fallthrough); overwritten 24 bytes exactly cover 6 dead instructions; `0x2a50` is untouched dead code (original `str w0,[x3,x7]`).
- **Registers/flags/stack/return:** Stub reads `w2=[x0]`, writes only `w2`, `w3` and compares; touches no `x0`/`x1` store, no `sp`, no `x19–x28`, no `x29`, and never modifies `x30`. On FACS it returns via `ret` to `x30=BASE+0xae4`; on non-FACS `b.ne` leaves `x30` intact and `0x7c8` returns to `0xae4`. Flags NZCV are caller-clobbered (and `cmp` Z=1 on FACS); caller's next instruction `0xae4 ldr x0,[x29,#0x58]` does not consume flags. Caller after `0xae4` overwrites `x0,x1,x2,x3,x4` from the frame and does **not** use any return value from the checksum call, so the FACS path leaving `x0=table`/`x1=length` is harmless. Non-FACS path keeps `x0,x1` intact for `0x7c8` and clobbers only caller-saved `x2,x3` before the helper; helper does not read them.
- **Memory protection:** Stub is in `.text` (`CODE|EXECUTE|READ`, not writable); EDK2 DXE image protection maps code RX. No overlap with strings/data/literal pools used at runtime (the range is original dead function code, not data).
- **Exception/entry paths:** PE exception data directory is empty; no entry/exception/vector path targets the overwritten bytes. UEFI entry remains `0x288`; the only callback pointer is `0x240`.
- **Debug/assert paths:** `0x41f0` debug flag reads `[literal 0x4200] -> byte 0x6620`; `0x6620=0x0e`, bit0=0, so the `Size >= TableSize` debug print is disabled. No ASSERT/error path was added; `0x3aa8` is constant `mov w0,#1; ret`, making the old SPCR skip check at `0xa8c..0xa9c` unreachable (SPCR installs normally).

### 1.4 AcpiPlatform loop / how many sections install

Disassembly confirms dynamic section walk, no hardcoded count/offsets:

- `0x640` locates FV2 protocol (`220e73b6-6bdb-4413-8405-b974b108619a`) containing file1 GUID `7e374e25-...` via `ReadFile`.
- Main `0x7f0` loop at `0xa3c..0xb1c`: `FV2->ReadSection(this, file1 GUID=0x6610, w2=0x19 RAW, x3=x20 index, &buf, &size, &auth)`; `x20=0` at `0xa38`, increments at `0xb14`; exits to `0xb20 mov x0,#0` when `ReadSection` returns an error bit63 set. It enumerates all **11** RAW sections present in expanded file1 (no fixed section count or offsets; unaffected by expanded nested FV `0xa5c680`/file1 `0xaf0e`).
- Updater `0x1ba8` returns 0 (default) for `FACS,FACP,GTDT,MCFG,SPCR,SSDT3,SSDT4`; `APIC` (`0x1b18`) and `DSDT` (`0x1b48`) return 0. **Correction to task premise:** `IORT` dispatches to `0xef0`; for IORT1 (section 7) scan `0xe48` finds type-4 (SMMUv3) nodes and returns 1, making `0xef0` return error `0x8000...0015`; at `0xaa0 cbnz x22,#0xb00` AcpiPlatform frees/skips IORT1. IORT2 (type 0/1/2 only) returns 0 and installs. Thus the loop enumerates all 11, **installs 10 tables (FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT, IORT2, SSDT3, SSDT4)**; IORT1 skip is pre-existing P1 behavior, not introduced by P2. Order: DSDT section 6 before SSDT3/SSDT4 sections 9/10.
- For FACS: updater returns 0 → `0xad8` loads table ptr/length `0x40` → `0xae0 bl 0x2a38` → stub returns without `0x7c8` → `0xae4` loads ACPI table protocol (located at `0x848` from GUID `ffe06bdd-...` at `0xa410`) and calls `InstallAcpiTable(this, table, 0x40, &key)` at `0xaf8`. For non-FACS installed tables, stub `b.ne 0x7c8` runs the checksum helper before the same `InstallAcpiTable`.
- **AcpiTableDxe** (nested PE `9622e42c-...`, SHA `1bc108697cf0a2a768a3e9e9f86a6228e895e8c200f7484e245443b38b7051`, byte-identical P2/P1/original): disassembly of AddTableToList shows default-table checksum call at `0x16f8` (`bl 0xa00`); FACS case (`0x1554..0x1604`) only updates FADT `FirmwareCtrl`/`XFirmwareCtrl` and checksums FADT at `0x1594/0x1600`; the DSDT case similarly checksums FADT at `0x1674/0x16d4`. It never checksums the FACS table itself (matches EDK2 `AcpiTableProtocol.c`: "Calculate the checksum if the table is not FACS"). FACS is copied with `TableSize=0x40` into ACPI NVS pages and is not modified.

### 1.5 Independent Unicorn emulation (actual PE + actual file1 tables)

Harness `verify_runtime/emu_tables.py` maps the actual P2/P1 PE at `0x20000000` (with its 246 DIR64 relocations applied), stack at `0x30000000`, actual table at `0x40000000`, sets `x29` frame with `[x29+0x68]=table`, `x19=length`, starts at PE `0xad8`, records the instruction trace, and stops at return to `0xae4`. This executes actual `0xad8/0xadc/0xae0`, stub, `0x7c8`, `0x2f08`, `0x2e68` bytes.

| Table | Len | Static byte9 | P1 final byte9 (path) | P2 final byte9 (path) | P2 final sum8 | P2 hits 0x7c8 |
|---|---:|---:|---|---|---:|---|
| FACS | `0x40` | `0xa1` | **`0x4f`** (via 0x7c8, 494 trace steps) | **`0xa1`** (stub only, 10 steps) | `0x52`*** | **No** |
| FACP | `0x114` | `0x00` | `0xea` | `0xea` | `0x00` | Yes |
| GTDT | `0x7c` | `0xe3` | `0xda`** | `0xe3` | `0x00` | Yes |
| MCFG | `0x3c` | `0x00` | `0x2a` | `0x2a` | `0x00` | Yes |
| SPCR | `0x50` | `0x00` | `0x6b` | `0x6b` | `0x00` | Yes |
| APIC | `0x2894` | `0x00` | `0x1e` | `0x1e` | `0x00` | Yes |
| DSDT | `0x6d86` | `0x5c` | `0x5c` | `0x5c` | `0x00` | Yes |
| IORT1 | `0x7a8` | `0x53` | `0x53` | `0x53` | `0x00` | Yes (emulated; real loop skips before checksum) |
| IORT2 | `0x590` | `0xcb` | `0xcb` | `0xcb` | `0x00` | Yes |
| SSDT3 | `0xd6` | `0xd4` | `0xd4` | `0xd4` | `0x00` | Yes |
| SSDT4 | `0x192` | `0x96` | `0x96` | `0x96` | `0x00` | Yes |

\*FACS has **no checksum field**; it is not required to have sum8=0. Static sum8 `0x52` is expected; only byte 9 (HardwareSignature byte1) must remain `0xa1`.
\**P1 GTDT table has flags `0x6`, static byte9 `0`; zeroing byte9 leaves sum `0x26`, so the helper would write `0xda` (computed from actual P1 GTDT bytes; emulator asserted P1/P2 non-FACS helper equivalence using the P2 table and obtained `0xe3` for both).
\***P2 GTDT static table already has content-valid checksum `0xe3`; helper recomputes same `0xe3`.

Key emulation results:

- **FACS P2 trace:** `0xad8 -> 0xadc -> 0xae0 -> 0x2a38 -> 0x2a3c -> 0x2a40 -> 0x2a44 -> 0x2a48 -> 0x2a4c -> 0xae4`; never hits `0x7c8`, `0x2f08`, or `0x2e68`; **changed bytes = none**.
- **FACS P2 final bytes 0..0x3f:** `46 41 43 53 40 00 00 00 52 a1 00 00 00 00 00 00 ... 02 ...`; **bytes 8..11 = `52 a1 00 00`**, `HardwareSignature = 0x0000a152`, Version `2`, FirmwareWakingVector/XFirmwareWakingVector/Flags/OSPMFlags all 0.
- **FACS P1 emulation:** trace enters `0x7c8/0x2f08/0x2e68`, rewrites byte9 `0xa1->0x4f` → bytes 8..11 = `52 4f 00 00`, `HardwareSignature=0x00004f52` (reproduces the P1 bug).
- **Register/stack preservation (P2 FACS):** stack bytes unchanged; `x0` (table), `x1` (len `0x40`), `x4..x18` sentinels, `x19=len`, `x20..x28` sentinels, `x29` frame, `sp`, and `x30=BASE+0xae4` all preserved; only `x2=x3=0x53434146` and NZCV changed. All non-FACS emulated runs also finished at `0xae4` with `x19,x20..x28,x29,sp` preserved and checksum-valid final bytes; only byte 9 changed on any table.
- For FACS, `sum8` of final 0x40 bytes is `0x52`, not 0 — exactly as expected because FACS has no checksum field; the static table had the same sum.

### 1.6 ACPI spec correctness / OS reliance / residual risk

- ACPI FACS layout has no checksum field: offset 8..11 is `HardwareSignature` (byte 9 is its second byte). Skipping the generic byte-9 checksum for FACS is **spec-correct** and necessary; recomputing at offset 9 corrupts `HardwareSignature`.
- Linux arm64 (`arch/arm64/kernel/acpi.c:236-241`) reads FACS `hardware_signature` into `swsusp_hardware_signature` for hibernation/resume hardware-change detection. Windows ACPI uses FACS for S4/resume and HardwareSignature; neither OS validates a FACS checksum (none exists). AcpiTableDxe explicitly skips FACS checksumming as well.
- Residual risk: a nonstandard third-party checker that assumes every ACPI-like table has a byte-9 sum-valid checksum would reject this (and stock) FACS, whose static sum8 is `0x52` anyway; standard Linux/Windows/ACPICA do not. No hardware S4/resume test was performed.

**Item 1 verdict: PASS (static + emulation), with the correction that AcpiPlatform installs 10 of 11 enumerated sections (IORT1 skipped pre-existing) and no hardware runtime test.**

---

## 2. GTDT semantics

### 2.1 Independent GTDT structure/checksum parse

P2 file1 section 2 (GTDT, decompressed payload starts `0x4b6d9c`, declared length `0x7c`, payload `0x1a0`). P1→P2 changed exactly **6 bytes** within the table (`0x09`, `0x34`, `0x3c`, `0x44`, `0x4c`, `0x78`); bytes `0x7c..0x1a0` vendor tail unchanged. P2 table bytes `0x00..0x7c`:

```text
0000: 47 54 44 54 7c 00 00 00 02 e3 48 49 53 49 20 20
0010: 48 49 50 30 38 20 20 20 00 00 00 00 48 49 53 49
0020: 24 11 15 20 ff ff ff ff ff ff ff ff 00 00 00 00
0030: 1d 00 00 00 04 00 00 00 1e 00 00 00 04 00 00 00
0040: 1b 00 00 00 04 00 00 00 1a 00 00 00 04 00 00 00
0050: ff ff ff ff ff ff ff ff 01 00 00 00 60 00 00 00
0060: 01 1c 00 00 00 00 21 9c 00 00 00 00 00 00 20 9c
0070: 00 00 00 00 58 00 00 00 00 00 00 00
```

Parsed fields (all valid):

- Signature `GTDT`, Length `0x7c`, Revision `2`, Checksum `0xe3`; sum8 over `0x7c` = **0**. OEM ID `HISI  `, OEM Table ID `HIP08   `, OEM Rev 0, Creator `HISI`, Creator Rev `0x20151124`.
- CounterBlockAddress `0xffffffffffffffff`, Reserved `0`, CounterReadBlockAddress `0xffffffffffffffff`.
- Secure EL1 GSIV 29 / flags `0x4`; Non-secure EL1 GSIV 30 / flags `0x4`; Virtual GSIV 27 / flags `0x4`; Non-secure EL2 GSIV 26 / flags `0x4`.
- PlatformTimerCount `1`, PlatformTimerOffset `0x60`. At `0x60`: watchdog type `1`, length `0x1c` (28), reserved `0`, RefreshFrameAddress `0x9c210000`, ControlFrameAddress `0x9c200000`, TimerInterrupt GSIV `0x58` (88), TimerFlags `0x0`. Entry ends exactly at `0x60+0x1c=0x7c` (declared length), no overlap, no out-of-bounds.
- Checksum validity: P1 static byte9 `0` with sum `0x26` (invalid statically); P2 static byte9 `0xe3`, sum `0` (valid; runtime recompute also yields `0xe3`).

### 2.2 Bit semantics per ACPI spec / Linux behavior

ACPI (actbl1.h / ACPI 6.x §5.2.24; Linux `gtdt.c`):

- Timer flags bits: `bit0` 0=level, 1=edge; `bit1` 0=active-high, 1=active-low; `bit2` 1=always-on capability; bits 3..31 reserved 0.
- Watchdog flags bits: `bit0` 0=level, 1=edge; `bit1` 0=active-high, 1=active-low; `bit2` 0=non-secure, 1=secure; bits 3..31 reserved 0.

| Field | P1 value | Decoded P1 | P2 value | Decoded P2 |
|---|---:|---|---:|---|
| Timer flags `0x34/0x3c/0x44/0x4c` | `0x6` | level, active-low, always-on | `0x4` | level, active-high, always-on |
| Watchdog flags `0x78` | `0x1` | edge, active-high, non-secure | `0x0` | level, active-high, non-secure |

Linux behavior from `/tmp/opencode/linux/gtdt.c`, `irq-gic-v3.c`, `irq-gic-common.c`:

- `map_gt_gsi(interrupt, flags)` maps `bit0→level/edge`, `bit1→active-high/low` via `acpi_register_gsi`.
- Timer PPI path (`acpi_gtdt_map_ppi` for GSIV 30/27/26): flags `0x4` maps to `IRQ_TYPE_LEVEL_HIGH`; P1 `0x6` mapped to `IRQ_TYPE_LEVEL_LOW`. `gic_configure_irq` treats any `IRQ_TYPE_LEVEL_MASK` identically (clears the config bit to level), so GICv3 PPI programming is the same for level-high or level-low; `arch_timer` `check_ppi_trigger` accepts both `IRQF_TRIGGER_HIGH` and `IRQF_TRIGGER_LOW`; `acpi_gtdt_c3stop` uses `ALWAYS_ON` bit2, which is unchanged (`1`). Thus on Linux the timer flags change is expected to be functionally neutral (and still level-triggered as required).
- Watchdog path (`gtdt_import_sbsa_gwdt`): type=1, non-secure (bit2 clear), refresh/control nonzero, GSIV 88. P1 flags `1` mapped to `IRQ_TYPE_EDGE_RISING`; P2 flags `0` maps to `IRQ_TYPE_LEVEL_HIGH`. For an SPI, `gic_set_type` allows both and programs the GIC SPI trigger bit accordingly. So P2 **does change the OS-programmed GIC trigger for WS0 from edge to level**; if the hardware interrupt is edge-generated, this is a mismatch.

### 2.3 Common-platform comparison and vendor-hardware evidence (important caveat)

- **Common ACPI values:** QEMU `hw/arm/virt-acpi-build.c` uses level active-high timer flags (with always-on on non-secure EL1) and watchdog flags `0`; Ampere Altra `Gtdt.aslc` uses level active-high timer/watchdog flags (`0`). So P2's values are valid spec values and seen on common ARM platforms.
- **Hi1620/D06 vendor source evidence:** Upstream edk2-platforms `Silicon/Hisilicon/Hi1620/Hi1620AcpiTables/Gtdt.aslc` (commits by Ming Huang, Nov 2018) generates the P1 values exactly:
  - `GTDT_GTIMER_FLAGS = GTDT_TIMER_ALWAYS_ON_CAPABILITY | GTDT_TIMER_ACTIVE_LOW | GTDT_TIMER_LEVEL_TRIGGERED` → `0x6` (after the always-on patch for SBSA test 36);
  - watchdog initialized as `EFI_ACPI_6_2_SBSA_GENERIC_WATCHDOG_STRUCTURE_INIT(..., 88, 1)` → flags `1` (edge).
  - The D06 commit "Fix SBSA test case 42 failed issues" explicitly states: *"watchdog interrupt in Hi1620 is edge-trigger"*. The P1 GTDT bytes (`refresh=0x9c210000`, `control=0x9c200000`, `GSIV=88`, flags `1`) match that source line exactly.
  - ARM generic timer interrupt outputs are documented as active-low in several ARM TRMs (e.g., Juno/AMD Seattle `Gtdt` sources use `ACTIVE_LOW`), and Hi1620's source deliberately sets `ACTIVE_LOW`, so P2's active-high bit is not clearly a correction for this hardware (though Linux GICv3 PPI path ignores polarity).
- **Conclusion:** GTDT table structure, lengths/offsets and checksum are **PASS**. However the claim "no watchdog regression expected" is **FAIL / not supported**: the watchdog change `1→0` conflicts with the Hi1620 vendor table and commit statement that the Hi1620 watchdog interrupt is edge-triggered; Linux will now program SPI 88 as level. Impact is conditional (Linux SBSA watchdog driver default `action=0` does not request WS0; if armed or another OS driver requests it, trigger mismatch may cause missed/incorrect WS0 handling). Timer polarity change `0x6→0x4` is likely neutral on Linux (PPI polarity ignored/level either way) but is also contrary to vendor source and could matter to another OS/HAL that honors polarity. Always-on bit2 unchanged from P1 (no new C3 behavior change), and bit2=1 on all four timers is a vendor claim that remains unverified on hardware. No hardware/Windows runtime test.

**Item 2 verdict: FAIL (semantic/no-regression) — structure, bit decode and checksum PASS, but watchdog flag change is very likely inconsistent with Hi1620 hardware and no hardware proof exists; timer polarity change is at best Linux-neutral.**

---

## 3. AcpiPlatform runtime flow with P1 expanded file1/nested FV

- Expanded file1 (`0xaf0e`, 11 RAW sections), nested FV (`0xa5c680`, 112 files, checksum `0x984b`), outer FFS (`0x18d626`) and LZMA (`0xa5c700` uncompressed) are all internally consistent; AcpiPlatform locates file1/GUID dynamically via FV2 `LocateHandleBuffer`/`ReadFile` and streams sections with `ReadSection(index)` (`0xa40..0xa60`, loop back `0xb1c`, exit on error at `0xb20`). No hardcoded section count, file offset, or nested-FV size exists in the patched path. This works identically for 11 sections (P1 already proved; P2 PE only changes the 0xae0 call and dead code).
- Stub does not overlap runtime strings/data (`0x2a38..0x2a4f` was unreachable function code; next reachable data/function boundaries outside; no qword pointer, relocation, branch/ADR into it).
- Stub is in `.text` mapped RX (`0x60000020`), and all instructions/return are PC-relative; no relocations needed, PE/FFS sizes and checksum field unaffected.
- Register/stack safety independently proven by Unicorn (see §1.5): stub uses only `w2,w3` and NZCV, reads `[x0]`, preserves `x0,x1,x19–x28,x29,sp,x30`; FACS path returns to `0xae4`; non-FACS tail-branches with `x0,x1` intact to `0x7c8`. Caller does not use checksum return value; `x19` length stays live for `InstallAcpiTable` at `0xaf0`.
- Debug/assert: debug flag at `0x6620` bit0=0, so only debug print is skipped; SPCR-special skip check is dead because `0x3aa8` returns constant 1; no ASSERT/return/rejection path added. `AcpiTableDxe` checksum/FACS handling verified in binary (`0x16f8` default call, FACS case no current-table checksum) and source.
- **Section install count correction:** all 11 RAW sections are enumerated; 10 are installed; IORT1 is rejected by the pre-existing IORT updater (`0xe48` finds type-4 SMMUv3 nodes). If a requirement literally means "11 installed", it is not met by P1 or P2; P2 does not change this behavior.

**Item 3 verdict: PASS (static + emulation), with the 10/11 install nuance noted.**

---

## 4. P1/P0 retention and namespace verification

### 4.1 P2 vs P1 scope

- Decompressed diff exactly 34 bytes in 8 ranges (see §1.1): only AcpiPlatform PE (28 B) and GTDT table (6 B). Nested files: idx 54 AcpiPlatform (28 B), idx 55 file1 (6 B); 110/112 files and all offsets/sizes byte-identical.
- Outer FV header byte-identical to P1 (`FvLength 0x2e0000`, block map `0x2e × 0x10000`, checksum sum16=0); target outer FFS header checksum/size/end recomputed valid; tail `[0xaec15e,0xb80000)` all `0xFF`. P2 vs P1 raw changes are confined to target FFS `[0x95eb38,0xaec15e)`.
- P2 vs original image differs only inside original target FFS extent `[0x95eb38,0xaeddf4)` plus the preserved BL31 32 bytes (3 ranges below); zero differences elsewhere (`0x000000..0x95eb37`, `0xaeddf4..0xb80000`, `0xb80000..0xffffff` except BL31/P0; P2==P1 for `0xb80000..0x1000000`).

### 4.2 P1 fixes retained in P2

- **AcpiPptt** idx 57 (`65766562-49e7-11e8-817f-286ed489ee9b`, size `0x706e`): byte-identical to P1. Vs original exactly 16 bytes / 7 sites: template revision `0x6750` `01→02`; `0x68c` `orr w0,w0,#2` → `nop`; `0x6b0` `str w3,[x20,#0xc]`→`str wzr,[x20,#0xc]`; `0x93a` `mov w0,#0x800`→`mov w0,#0x4000`; `0x940` `mov w0,#0xf`→`mov w0,#0x10`; `0xa28` `bl #0x1a70`→`b #0xeb8`; `0xe28` `orr w0,w0,#0x1e`→`mov w0,#0x1a` (all Capstone-decoded from P2 PE; PE/FFS sizes, checksum fields and all else unchanged). Full P1 topology behavior not re-simulated here; patch bytes and context are retained identically to P1.
- **CppcInitDxe** idx 58 (`5f5439b1-0526-4eef-9be3-a77f95a91ced`, size `0x82d0`): byte-identical P1; vs original exactly 4 bytes at PE `0xd44..0xd47`: `e103002a` (`mov w1,w0` after `0xd40 mov w0,#2`) → `41018052` (`mov w1,#0xa`), i.e. gBS `AllocatePages` MemoryType `EfiACPIMemoryNVS`; `x2=0x10` pages, `w0=2`, `x3=&local`, `blr x4` context unchanged. Decoy idx 60 (`...4ffc...`, `PowerDownClusterDxe`) is byte-identical original/P1 (0 diff).
- **IORT2** file1 section 8: byte-identical P1; vs original exactly 13 payload bytes: checksum `0xbf→0xcb` (sum8=0) + six 16-bit `id_count` values at `0x74,0x88,0x9c,0xb0,0xc4,0xd8`: original `0x4000/0x100/0x100/0x200/0x200/0x300` → P2 `0x3fff/0xff/0xff/0x1ff/0x1ff/0x2ff`; RC range overlaps removed. IORT1 section 7 remains unchanged (`id_count` old values) and is not installed at runtime.
- **SSDT4** file1 section 10: payload `0x192`, SHA-256 `5d7d498c11cb8a3218d104360166b3f27a8455a97ed6410dddbbda58f61df553`, equals `fix_ssdt4.aml`; iasl disassembly shows `\_SB.UART { Name(_STA, Zero) }` and `\_SB.ECAM` `PNP0C02`, `_UID=0`, `_STA=0x0F`, `_CRS` with exactly 6 `QWordMemory` ranges (`D0000000..D3FFFFFF`, `D7B00000..D7BFFFFF`, `D7A00000..D7AFFFFF`, `D7800000..D79FFFFF`, `D7C00000..D7DFFFFF`, `D7400000..D76FFFFF`). acpiexec evaluates UART `_STA=0`/`_HID="PNP0501"`, ECAM `_HID="PNP0C02"`/`_UID=0`/`_STA=0x0F`.
- Nested FV/expanded file1: `0xa5c680`, 112 files, tail `0x38` `0xFF`, file1 11 sections; all checksums/alignments valid.

### 4.3 P0 fixes retained in P2

- **PCCT absent:** P2 decompressed buffer has 0 occurrences of `b"PCCT"`; file2 (idx 59, GUID `bdd079a1-d3e7-4427-a21a-caae62838919`, size `0x1cbd6`, raw SHA `54f9a252...`) is byte-identical to P1 and contains only 2 RAW sections: SSDT1 (`0xe64a`) and SSDT2 (`0xe56a`), payload-identical to original. Original file2 had 3 sections including PCCT; P2 has none.
- **SSDT3** file1 section 9: payload `0xd6`, SHA-256 `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb`, equals `fix_ssdt.aml`; iasl shows `RTC0._HID="DIXY0001"` and `DDR0..3._STA=0`. Since SSDT3 is now in file1 (section 9), AcpiPlatform default updater returns 0 → checksum `0xd4` recomputed/valid → `InstallAcpiTable` called; acpiexec evaluates RTC0 `_HID="DIXY0001"`, `_CID={"RX8900"}`, `_STA=0x0F`; DDR0..3 `_HID="HISI0233"`, `_STA=0` all four.
- **BL31 MPAM/FIP:** P2 `[0xb80000,0x1000000)` byte-identical P1; FIP `[0xba0000,0xbb3472)` SHA-256 `f55e0dcced91793541638702aaf27524a88d4f41c7d6804db90134e004a6e1bd` = P1. Vs original exactly 32 bytes in 3 ranges: `0xba314c` `000080d2` → `543b0094` (`bl #0xbb1e9c`), `0xba32e4` `000080d2` → `ee3a0094` (`bl #0xbb1e9c`), `0xbb1e9c..0xbb1eb3` 24-byte stub decoded `mov x0,#0x8000; lsl x0,x0,#0x30; msr mpam3_el3,x0; isb; mov x0,#0; ret` (original bytes there were string `"handled Interrupt Except"`). P0 MPAM fix retained.

### 4.4 acpiexec / iasl namespace checks

- `iasl -d` on extracted DSDT (`0x6d86`), SSDT3 (`0xd6`), SSDT4 (`0x192`): rc=0, all disassembled cleanly.
- `acpiexec -l dsdt.aml ssdt3.aml ssdt4.aml`: rc=0, DSDT `1566` objects/`328` devices/`22` regions/`86` methods; SSDT3 `5` objects; SSDT4 `6` objects/`1` device; namespace `1586` objects; **no ACPI errors**; no allocation errors on load-only.
- Evaluation (batch, `-dt`): values as listed; no ACPI error lines. `acpiexec` treats GTDT/FACS as data tables (not AML), so their changes add no namespace objects/conflicts; no duplicate/conflict introduced by P2.

**Item 4 verdict: PASS (static + acpiexec/iasl), with GTDT semantic caveat from §2.**

---

## 5. OS impact and residual risk

1. **FACS / HardwareSignature:** P2 restores static `HardwareSignature=0x0000a152` (bytes `52 a1 00 00`); P1 exposed `0x00004f52` (`52 4f 00 00`). FACS has no checksum field, so skipping the checksum is required per ACPI spec. Linux arm64 uses FACS HardwareSignature for `swsusp_hardware_signature`; Windows uses FACS for S4/resume/HardwareSignature; neither should depend on byte 9 being checksum-valid. Expected OS effect: neutral-to-correct; residual risk only nonstandard tools assuming a checksum, plus no S4/resume hardware test.
2. **GTDT flags:** Linux timer path treats level high/low identically at GICv3 PPI level (`gic_configure_irq` clears config bit for both) and arch timer accepts both; `always-on` bit2 is unchanged from P1. So Linux timer behavior is expected unchanged. Linux SBSA watchdog path maps flags to IRQ trigger and will change GIC SPI 88 from edge to level in P2; Hi1620 vendor source/commit says the Hi1620 watchdog interrupt is edge-triggered, so this is a potential watchdog regression when WS0 is used (Linux `sbsa_gwdt` default `action=0` does not request the IRQ, but `action=1`/other OS watchdog usage could be affected). Windows/other OS GTDT parsing and watchdog behavior are unverified; if an OS honors timer polarity for PPIs, the active-low→active-high change is also a divergence from vendor source. **Recommendation for follow-up:** do not treat GTDT flag rewrite as a validated fix; either revert to vendor values (timer `0x6`, watchdog `0x1`) or obtain Hi1620 hardware/TRM/Windows-Linux evidence confirming active-high/level semantics before shipping.
3. **Stub/FACS bypass:** Firmware-internal only; no new OS interface or namespace object. No hardware/OS runtime test performed; PE checksum is 0 (normal for these DXE PEs) and relocated DIR64 targets unaffected.
4. **P1/P0 fixes:** Static retention confirmed; GTDT is the only semantic change other than the FACS preservation fix. No new AML conflicts (`acpiexec` load clean).

**Item 5 verdict: UNVERIFIED for hardware/OS runtime (no hardware boot, UEFI runtime, Linux or Windows execution, or S4 test). Static assessment: FACS expected correct/safe; GTDT timer likely Linux-neutral; GTDT watchdog change is at-risk/likely incorrect for Hi1620.**

---

## 6. Verification artifacts

Scratch `/tmp/opencode/hi1620/fix_work/p2/verify_runtime/` (~1.1 MB after deleting 22 MB decompressed caches):

- `verify_core.py` + `core_output.txt`: independent container/LZMA/nested-FV/file1/FACS/GTDT/IORT2/PPTT/Cppc/BL31 parsing, diffs, Capstone CFG/reloc/pointer audit.
- `emu_tables.py` + `emu_output.txt`: independent Unicorn emulation of actual P1/P2 AcpiPlatform bytes against actual 11 tables, register/stack/trace checks.
- `AcpiPlatform_p1.pe`, `AcpiPlatform_p2.pe`, `AcpiPptt_p2.pe`, `CppcInitDxe_p2.pe`, `decoy_p2.pe`, `AcpiTableDxe_p2.pe`; extracted `tab00..tab10_*.bin`, `facs_p1.raw`, `facs_p2.raw`, `dsdt.aml`, `ssdt3.aml`, `ssdt4.aml`.
- `reachable.asm`: full recursive CFG disassembly of patched AcpiPlatform PE.
- `iasl_{dsdt,ssdt3,ssdt4}.log`, `dsdt.dsl`, `ssdt3.dsl`, `ssdt4.dsl`, `acpiexec_load.log`, `acpiexec_eval_dt.log` (clean load/eval), plus exploratory logs.
- Input images were only read; SHA-256 verified at start and unchanged.
