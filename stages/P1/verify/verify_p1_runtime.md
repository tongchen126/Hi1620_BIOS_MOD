# Hi1620 / D920S10 P1 Stage Runtime-Semantic Verification (Independent)

**Date:** 2026-12-24 (HKT)
**Verifier:** independent verify agent (did not use implementation/integration conclusions as evidence; re-derived from binary, EDK2 source, Linux source, ACPI tooling and simulations)
**Scope:** read-only on `/tmp/opencode/hi1620/fix_work/p1/integration/p1_combined.bin` and `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin`
**Scratch:** `/tmp/opencode/hi1620/fix_work/p1/verify_runtime/`
**Report:** `/tmp/opencode/hi1620/fix_work/p1/verify_p1_runtime.md`

Inputs verified (SHA-256):

| Role | Path | SHA-256 |
|---|---|---|
| P1 combined | `/tmp/opencode/hi1620/fix_work/p1/integration/p1_combined.bin` | `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7` |
| P0 input | `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin` | `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` |
| Original image (read-only cross-check) | `/mnt/wd18T_resources/tmp/hi1620/hi1620` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` |

## Verdict summary

| # | P1 sub-fix / integration item | Verdict |
|---|---|---|
| 1 | AcpiPlatform dynamic 11-section file1 read, SSDT4 default updater/checksum/install, DSDT-before-SSDT4, expanded FV tolerance | **PASS (static + EDK2 source)** |
| 2 | CppcInitDxe file2-only, PCCT-absent success, SSDT1/2 selection unchanged, AllocatePages `w1` = MemoryType `0xA` (NVS), GCD/EDK2 validity, alloc+init still unconditional | **PASS (static + EDK2 source)**; OS runtime UNVERIFIED |
| 3 | AcpiPptt PPTT rev2 builder for 8/16 CPUs, IDs/leaves/flags/L3 fields/checksum, zero-length MADT abort/cleanup | **PASS for patched semantics (disassembly + new simulator)**; residual compliance caveats below |
| 4 | SSDT4 UART `_STA=0`, ECAM `PNP0C02` six ranges, Linux `acpi_resource_consumer`/`resource_contains` match, no conflicts, OS implications | **PASS (static + acpiexec + Linux source simulation)**; Windows runtime UNVERIFIED |
| 5 | IORT2 six `id_count` ranges disjoint/exact/identity, checksum, Linux `iort_id_map` conflict removal; IORT1 not installed | **PASS (static + Linux logic simulation)** |
| 6 | Nested FV expansion compatibility (FV header/block map/checksum, outer FFS/section sizes, EDK2 LZMA/FV parsers, no hardcoded old sizes) | **PASS (static + EDK2 `LzmaDecode` harness)** |
| 7 | P0 fixes retained (PCCT removed, SSDT3, BL31 MPAM, no ACPI duplicates/conflicts) and P1 integration | **PASS (static)**; Windows 10/hardware runtime **UNVERIFIED** |

No real hardware boot, no firmware execution, and no Linux/Windows runtime test was possible in this agent; all claims below are from binary disassembly, EDK2/Linux source, ACPICA `acpiexec`, and simulators. Scratch evidence is in `verify_runtime/` (`extract.log`, `inspect_file1.log`, `extract_pe.log`, `extract_outer.log`, `sim_ecam.log`, `sim_pptt.log`, `sim_iort.log`, `lzma/`, `iasl/`, JSON/PE/table extracts).

---

## 0. Independent container extraction and diff scope

Extraction was reimplemented from scratch (`verify_runtime/extract.py`), not taken from previous reports.

- Outer FV at `0x8a0000`: `FvLength=0x2e0000`, header length `0x48`, block map `(46, 0x10000)`, checksum `0x57e0`, sum16 header valid.
- Outer target FFS at `0x95eb38`, GUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`, type `0x0b` (FV_IMAGE), size `0x18d3d2`, header bytes `93fd...d792 05 aa 0b 00 d2 d3 18 f8`:
  - header checksum field `0x05`; EDK2 check `sum8(header) - State - Checksum.File == 0` passes;
  - `Checksum.File=0xAA` (attr=0, FFS_FIXED_CHECKSUM) valid.
- Target FFS data (file+`0x18`) is one GUIDed section at `0x95eb50`: size `0x18d3ba`, type `0x02`, GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf` (LZMA), DataOffset `0x18`, Attributes `0x0001` (processing required), payload length `0x18d3a2` at `0x95eb68`.
- LZMA 13-byte header: `props=0x5d` (lc=3, lp=0, pb=2), dict `0x01000000`, uncompressed size `0xa5c700`; raw LZMA1 stream length `0x18d395`, SHA-256 `687b979b...5d7653c`.
- Decompressed data length `0xa5c700`, SHA-256 `c61b601a674f826407597ec80a7c7630412e44816a3229f75a33db1579ec56d7` (identical from independent Python raw-LZMA1 and EDK2 decoder; see §6).
- Decompressed section stream (`parse_sections`): `[0]` RAW type `0x19`, size `0x7c`; `[1]` FV_IMAGE type `0x17`, size `0xa5c684` at `0x7c`; total `0x7c + 0xa5c684 = 0xa5c700` exactly.
- Nested FV at decompressed `0x80`: `FvLength=0xa5c680`, header length `0x48`, revision 2, Attributes `0x7feff` (erase polarity 1, alignment 128), ExtHeaderOffset 0, checksum `0x984b` (`sum16` valid), block map `(0x2971a, 0x40)` and `0x2971a*0x40 = 0xa5c680`.
- Nested 112 FFS files: all header checksums and fixed file checksums valid, all offsets 8-byte aligned, inter-file pad `0xFF`, no duplicate GUIDs; last file ends at nested offset `0xa5c648`, trailing `0x38` bytes are `0xFF` to `0xa5c680`.
- P1 vs P0: `1,622,212` changed bytes in `6,272` ranges, all within outer target FFS `0x95eb48..0xaec4c1`; every byte outside `0x95eb38..0xaec4c2` is byte-identical (`0x000000..0x95eb37` and `0xaec4c2..0xffffff`). BL31/FIP `0xba0000..0x1000000` is byte-identical P1 vs P0.

---

## 1. AcpiPlatform / file1 11-section read / SSDT4 installation — **PASS**

Binary: nested file idx 54 `cb933912-df8f-4305-b1f9-7b44fa11395c`, PE SHA-256 identical P0 (no code changes).

### 1.1 Dynamic RAW-section read (no fixed section count)

Disassembly (`verify_runtime/cb.asm`, `disasm2.py`):

- Function `0x640` locates an FV2 protocol (`220e73b6-6bdb-4413-8405-b974b108619a`) containing file1 GUID `7e374e25-8e01-4fee-87f2-390c23c606cd` by `LocateHandleBuffer(ByProtocol)` + `HandleProtocol` + `FvReadFile(Buffer=NULL, BufferSize=&size)` (EDK2 `FvReadFile` returns `EFI_SUCCESS` and file size when `Buffer==NULL`; no fixed buffer).
- Main `0x7f0` loop reads section type `w2=0x19` (RAW) with `x3=w20` section instance:
  - `0xa4c mov w2,#0x19`; `0xa50 mov x3,x20`; `0xa54 add x4,x29,#0x68` (`Buffer**`, initially 0); `0xa58 add x5,x29,#0x78` (`BufferSize*`); `0xa5c add x6,x29,#0x54`; `0xa60 blr ReadSection`.
  - `x20` initialized 0 at `0xa38`; incremented `0xb14 add x20,x20,#1`; buffer pointer reset `0xb18 str xzr,[x29,#0x68]` and freed via `gBS->FreePool` at `0xb00..0xb0c`.
  - Termination: `0xa64 x19=status`; `0xa68 tbnz x0,#0x3f,#0xa3c`; at `0xa3c cbnz x19,#0xb20` -> `0xb20 mov x0,#0; ret` returns success once `ReadSection` returns an error (after last section).
- No fixed count, no fixed array of tables: 11 sections are processed identically to 10; section buffers are dynamically allocated by `ReadSection` (double-indirection `Buffer**`), not by AcpiPlatform stack/buffer sizes.

### 1.2 Updater dispatch, checksum and install for SSDT4

- Dispatcher `0x1ba8` compares 4-byte signature:
  - `DSDT` `0x54445344` -> `0x1e6c` -> `0x1b48` (GNVS `OpRegion` pointer/size patch);
  - `APIC` `0x43495041` -> `0x1b18`;
  - `SRAT` `0x54415253` -> `0x1c4c`;
  - `SLIT` `0x54494c53` -> `0x1e3c`;
  - `IORT` `0x54494f49` -> `0xef0`;
  - default `0x1e88: mov x0,#0; b 0x1e98` returns `0`.
- `SSDT` word `0x54445353` is > DSDT, not SLIT, not IORT -> branch `0x1c2c b.ne #0x1e88` -> returns 0.
- After updater returns 0 (`x22=0`), loop calls checksum at `0xad8 bl #0x7c8` with `(table, table_length)`:
  - `0x7c8`: `strb wzr,[x0,#9]`; `bl #0x2f08` (`0x2f08` calls `0x2e68` sum8 then `neg w0,w0`); `strb w0,[x19,#9]` — valid ACPI checksum recomputation.
- Then `0xae4`: loads ACPI table protocol interface from global (`0xffe06bdd-...` located at entry), calls `InstallAcpiTable(This, table, length, &key)` at `0xae4..0xaf8`; `0xafc` saves status; `0xb10` checks error.
- SPCR special skip (`0xa8c..0xa9c`) is bypassed because `0x3aa8` is literally `mov w0,#1; ret`, so SPCR still installs normally. SSDT4 is unaffected.
- IORT1 skip quantification: IORT updater `0xef0` → `0xfc0 bl #0xe48` scans IORT node types 3/4 (SMMU/SMMUv3); IORT1 has 4 SMMUv3 nodes, so `0xe48` returns 1 → `0xfcc..0xfd0` sets `x19=0x8000000000000015` → returns nonzero; AcpiPlatform loop at `0xaa0 cbnz x22,#0xb00` treats any nonzero updater result as skip-install (frees buffer, continues loop because `x19` ReadSection status remains 0). IORT2 has no SMMU nodes → returns 0 → installed. (See §5.)

### 1.3 File1 sections, order, checksums

Independent parse of combined file1 (`file1.raw`, size `0xaf0e`, header checksum `0xd3` valid, file checksum fixed `0xAA`; file1 data starts `0x18`):

| Sec | Signature | file-rel off | data-rel off | Size (payload) | Checksum sum8 |
|---:|---|---:|---:|---:|---:|
| 0 | FACS | `0x18` | `0x0000` | `0x164` (`0x160`) | n/a |
| 1 | FACP | `0x17c` | `0x0164` | `0x224` (`0x220`) | raw `0x1d` (header checksum byte 0, pre-existing; AcpiPlatform recomputes) |
| 2 | GTDT | `0x3a0` | `0x0388` | `0x1a4` (`0x1a0`) | pre-existing byte 0, recomputed |
| 3 | MCFG | `0x544` | `0x052c` | `0x164` (`0x160`) | pre-existing byte 0, recomputed |
| 4 | SPCR | `0x6a8` | `0x0690` | `0x164` (`0x160`) | pre-existing byte 0, recomputed |
| 5 | APIC/MADT | `0x80c` | `0x07f4` | `0x29c4` (`0x29c0`) | pre-existing byte 0, recomputed |
| 6 | DSDT | `0x31d0` | `0x31b8` | `0x6d8a` (`0x6d86`) | `0x00` valid (`0x5c`); SHA `88a1a0f0...bf954` identical P0 |
| 7 | IORT1 | `0x9f5c` | `0x9f44` | `0x7ac` (`0x7a8`) | `0x00` valid; identical P0; rejected at runtime by IORT updater (see §5) |
| 8 | IORT2 | `0xa708` | `0xa6f0` | `0x594` (`0x590`) | `0x00` valid (`0xcb`); 13 bytes changed vs P0 |
| 9 | SSDT3 | `0xac9c` | `0xac84` | `0xda` (`0xd6`) | `0x00` valid (`0xd4`); SHA `45735389...3b43fb` identical P0 |
| 10 | **SSDT4** | `0xad78` | `0xad60` | `0x196` (`0x192`) | `0x00` valid (`0x96`); SHA `5d7d498c...1df553` |

- Section stream alignment pads: 2 zero bytes after DSDT (`0x9f42..0x9f44`) and 2 zero bytes after SSDT3 (`0xad5e..0xad60`); file1 data ends exactly at `0xaef6` (`file size 0xaf0e - 0x18`); 2 `0xFF` FFS pad bytes to the next nested file at `0x4c1888` (nested-relative).
- DSDT is section 6, SSDT4 section 10: installed in that order. AcpiTableDxe appends installed tables to the ACPI table list/XSDT in call order; OS loads DSDT before SSDTs (Linux/Acpica explicitly loads DSDT first anyway). `Scope(\_SB.UART)` in SSDT4 resolves against DSDT (acpiexec load proves it).
- File1 grew `0xad76 -> 0xaf0e` (`+0x198`), but AcpiPlatform has no file-offset/size/fixed-section-count assumptions; it finds the FV2 protocol and file by GUID and streams RAW sections dynamically. Expanded nested FV/file1 therefore does not break it.

**Result:** PASS (static). SSDT4 is the 11th RAW section; updater default returns 0; checksum recomputed; `InstallAcpiTable` called; DSDT installed before SSDT4.

---

## 2. CppcInitDxe: file2-only, PCCT absent, NVS AllocatePages — **PASS (static)**

Binary: nested idx 58 `5f5439b1-0526-4eef-9be3-a77f95a91ced`; PE diff vs P0 is exactly 4 bytes at PE+`0xd44..0xd47`.
P0: `2a0003e1` = `orr w1,wzr,w0` (`mov w1,w0`); P1: `52800141` = `movz w1,#0xa`. Decoded by Capstone: `mov w1, w0` -> `mov w1, #0xa`.

### 2.1 `w1` is indeed the `MemoryType` argument and all other args unchanged

Driver entry tail at `0x68c: b #0xc80` (`CppcInitDxeEntryPoint` = `0xc80`). Disassembly:

- `0xc8c` loads global `0x7fc0` (`gDS`, verified DxeServicesTableLib constructor in same PE), `0xc94` calls method at `[gDS+0x30]` with `(x0=0x44000000, x1=0x10000)` = `gDS->RemoveMemorySpace(0x44000000, 0x10000)` (error only debug-logged "Remove CppcMemorySpace").
- `0xcdc..0xcf4`: `x0=[gDS]`, `x1=[sp+0x28]=0x44000000`, `x2=0x10000`, `w0=2` (`EfiGcdMemoryTypeSystemMemory`), `x3=0x8000000000000001` (`EFI_MEMORY_UC|EFI_MEMORY_RUNTIME`), `x4=[gDS+0x18]` -> `gDS->AddMemorySpace(SystemMemory, 0x44000000, 0x10000, UC|RUNTIME)`. Error debug-logged "Add CppcMemorySpace failed", execution continues regardless.
- `0xd2c..0xd48`: `x0=[global 0x7fa0]` = `gBS`, `x4=[gBS+0x28]` = `EFI_BOOT_SERVICES.AllocatePages`; `x2=0x10` pages; `x3=&sp+0x28` where `[sp+0x28]=0x44000000`; `w0=2` = `AllocateAddress`; **`w1` = MemoryType = `0xa` in P1** (was `2` = EfiLoaderData in P0, because P0's `mov w1,w0` copied the `AllocateAddress` value 2 into `w1`).
- AArch64 `EFI_ALLOCATE_PAGES` signature is `(Type=x0, MemoryType=x1, Pages=x2, Memory*=x3)`; no other operand at the call site changed (only byte `0xd44..0xd47`).
- On success (`0xd84`): `ZeroMem(0x44000000, 0x10000)` via `0xf58`; MMIO register `0x200A0F80330` read; `bl 0x698` at `0xdec` writes CPPC shared-memory structure (at `0x44000000`: signature/fields); then `bl 0xaf8` at `0xdf4` installs ACPI tables; regardless of table-install error (`0xe2c` sets `x19=0`) entry returns 0.

### 2.2 PCCT absent path and SSDT1/2 handling

- Helper `0xaf8` (`InstallAcpiTableForCppc`): `LocateProtocol(ACPI_TABLE_PROTOCOL)`; `0x830` locates FV2 containing **file2 GUID** `bdd079a1-d3e7-4427-a21a-caae62838919`; loop reads RAW sections (`w2=0x19`, instance `x20`) from **file2 only** (bytes of file1 GUID not in PE; only file2 GUID literal at `0x7f28`).
- `0xab0(table)` dispatches by signature:
  - `PCCT` (`0x54434350`): patches `[table+0x38]=0x44000000`, `[table+0x40]=0x10000`, returns 0 (would install). In P1 file2 no PCCT section exists.
  - `SSDT` (`0x54445353`): tail to `0x988`: `w19 = 0x20` if byte at `0x200A0FE8085 == 1`, else `0x18`; compares SSDT header `OEM Revision` at `[table+0x18]` against `w19`; if equal: debug "Select %d cores SSDT", clears `[table+0x18]=0`, returns 0 (install); if not equal: returns `0x8000000000000015` -> loop at `0xbe4 cbnz x0,#0xb90` skips/frees it.
  - other signature returns 0.
- Loop termination: on `ReadSection` error (after last section), `0xbd8 tbnz x0,#0x3f,#0xbac`; `0xbac cbnz x19,#0xc40` → `0xc40 mov x0,#0; ret` returns **success**. With file2 containing only 2 RAW sections (both SSDT, OEM revs `0x18`, `0x20`, checksums valid, file2 raw SHA-256 `54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d` identical P0), PCCT absence causes no error and the loop returns success after selecting/installing the matching SSDT. This SSDT selection logic is byte-identical P0 and file2 is byte-identical P0.

### 2.3 EDK2 GCD / AllocatePages validity (from EDK2 `edk2-stable202102` DxeCore source fetched into scratch)

- `CoreAddMemorySpace` → `CoreInternalAddMemorySpace` → `CoreConvertSpace(GCD_ADD_MEMORY_OPERATION, SystemMemory, ..., UC|RUNTIME)`:
  - `GcdMemoryType=2` valid (not NonExistent/Max);
  - new GCD entry gets `GcdMemoryType=SystemMemory`, `Capabilities = Capabilities | EFI_MEMORY_RUNTIME` = `UC|RUNTIME`;
  - since type is `SystemMemory`, `CoreAddMemorySpace` calls `CoreAllocateMemorySpace` for the whole range (owned by DxeCore) and `CoreAddMemoryDescriptor(EfiConventionalMemory, base, 16 pages, UC|RUNTIME)`.
- AArch64 `RUNTIME_PAGE_ALLOCATION_GRANULARITY = 0x10000`; `EfiACPIMemoryNVS` is in the runtime-type alignment class. Address `0x44000000` is 64 KiB aligned and 16 pages = `0x10000` bytes; `CoreInternalAllocatePages` rounds pages up to 16-page multiple (unchanged) and validates start/end.
- `CoreInternalAllocatePages` accepts `MemoryType=0xA` (`EfiACPIMemoryNVS`; `< EfiMaxMemoryType=16`, not Conventional/Persistent). `CoreConvertPages` converts the `EfiConventionalMemory` entry at `0x44000000..0x4400ffff` to `EfiACPIMemoryNVS`, inheriting `Entry->Attribute = UC|RUNTIME` from the added memory descriptor. No EDK2 check rejects `NVS` with `UC|RUNTIME`; the UEFI memory map descriptor becomes `Type=EfiACPIMemoryNVS (10)`, `Attribute=EFI_MEMORY_UC|EFI_MEMORY_RUNTIME`, 16 pages.
- **Linux/Windows implication:** The region is exported as EFI ACPI NVS, not normal usable RAM. On Linux generic EFI `reserve_regions()`/`is_memory()` only adds regions with WB/WT/WC attributes to `memblock.memory`; UC NVS is excluded from normal RAM/memblock usable memory and remains reserved firmware/OS-preserved memory (ACPI NVS). Windows preserves `EfiACPIMemoryNVS` across ExitBootServices by UEFI/ACPI rules and does not allocate it as normal RAM. With P0's `EfiLoaderData`, the region carried the same UC|RUNTIME attribute but had a reclaimable memory type; `EfiACPIMemoryNVS` is the semantically correct type for OS-visible CPPC shared memory. (Linux mm behavior is inferred from `drivers/firmware/efi/efi-init.c`; no Linux runtime run.)
- **Risk assessment:** NVS with `UC|RUNTIME` is somewhat unusual (ACPI NVS is often WB|RUNTIME), but legal: EDK2 accepts the GCD AddMemorySpace/AllocatePages pair, alignment matches, and Linux/Windows both reserve NVS. No EDK2 or expected OS rejection. Low risk; flag as a non-standard attribute combination to be validated in any future hardware boot log (look for the 64 KiB region as `ACPI NVS` at `0x44000000-0x4400ffff`, not as `Loader Data`/free RAM).
- The GCD remove/add/allocate/ZeroMem/init sequence is in the driver entry itself, executed unconditionally **before** `InstallAcpiTableForCppc` and independent of PCCT presence; with PCCT absent the init at `0x44000000` still happens as expected.

**Result:** PASS (static + EDK2 source). OS runtime behavior UNVERIFIED.

---

## 3. AcpiPptt / PPTT runtime semantics — **PASS for patched logic**, residual caveats

Binary: nested idx 57 `65766562-49e7-11e8-817f-286ed489ee9b`; PE SHA-256 `1737499d...f49b2a05`; diff vs P0 exactly 16 bytes / 8 ranges:

| PE off | P0 -> P1 bytes | Decoded effect |
|---:|---|---|
| `0x68c..0x68f` | `00001f32 -> 1f2003d5` | `orr w0,w0,#2` -> `nop` (helper processor node no longer `ID_VALID`) |
| `0x6b0` | `83 -> 9f` | `str w3,[x20,#0xc]` -> `str wzr,[x20,#0xc]` (helper node ACPI Processor ID = 0) |
| `0x93a` | `81 -> 88` | `mov w0,#0x800` -> `mov w0,#0x4000` (L3 NumberOfSets = 16384) |
| `0x940..0x941` | `e001 -> 0002` | `mov w0,#0xf` -> `mov w0,#0x10` (L3 Associativity = 16) |
| `0xa28..0xa2b` | `12040094 -> 24010014` | `bl #0x1a70` -> `b #0xeb8` (zero MADT entry length directly to cleanup) |
| `0xe28..0xe2b` | `000c1f32 -> 40038052` | `orr w0,w0,#0x1e` -> `mov w0,#0x1a` (leaf flags ID_VALID|LEAF|IDENTICAL, no thread bit) |
| `0x6750` | `01 -> 02` | PPTT header template revision 1 -> 2 |

### 3.1 Runtime flow reconstructed from disassembly (`pptt_full.asm`)

- Main `0xf50` entry locates ACPI table protocol (`0xffe06bdd-...`, stored at `0x6cf8`) and ACPI SDT protocol (`0xeb97088e-...`, stored at `0x6bf0`), registers ReadyToBoot callback `0x798` via `0x1e00` (event notify TPL 0x10). Callback `0x798` closes its event (`gBS+0x70`) then builds PPTT.
- Callback reads MADT via ACPI SDT protocol `GetAcpiTable` (`[iface+8]`, loop index 0..19 `cmp x20,#0x14`, stops at signature `APIC`). The installed MADT is the runtime-updated one from AcpiPlatform `UpdateMadtInfo` (`0x1818`/`0x14f0`), not the raw static table: `0x14f0` creates GICC entries with sequential ACPI UID (`[x23]` counter 0..N-1) and `MPIDR = (w24<<19) | (cluster<<16) | (core<<8)` at GICC+`0x44`, flags=1, for clusters `0..cores/4-1` and cores `0..3`; w24 is 1/3/5/7 depending config/socket. For typical 8-CPU / 16-CPU configurations: 2 or 4 clusters × 4 cores, one SCCL (w24=1), UIDs 0..7 / 0..15.
- Builder `0x798` cache-template loop `0x7e0..0x974`: 4 × 0x18-byte Cache structures at `0x6790`:
  - iteration 0 (CSSELR=1): L1I from `CCSIDR_EL1` (`0x18e0`), attributes `0x04` (Read/Instruction);
  - iteration 1 (CSSELR=0): L1D from CCSIDR, attributes `0x00` (Read/Data);
  - iteration 2 (CSSELR=2): L2 from CCSIDR, attributes `0x08` (Read/Unified);
  - iteration 3: L3 fixed fields patched: Size `0x02000000`, NumberOfSets `0x4000`, Associativity `0x10`, LineSize `0x80`, Attributes `0x0a` (Read-Write/Unified, write-back), Flags `0x7f` (all 7 validity bits).
  - CCSIDR-derived fields: `sets=((CCSIDR>>13)&0x7fff)+1`, `ways=((CCSIDR>>3)+1)&0xff`, `line=1<<((CCSIDR&7)+4)`, `size=line*ways*sets`; NextLevelOfCache zeroed (`stur wzr,[x19,#-0xd]`).
- Table buffer: `0x978 mov x0,#0x8000; bl #0x1cec` (`AllocateZeroPool(EfiBootServicesData,0x8000)`), `CopyMem` 0x24-byte header template from `0x6748` (rev=2, OEM `HISI  `, table ID `HIP08   `, blank checksum/length initial 0x24). Running table length is written directly into header `[x19,#4]`.
- Structure creation (all offsets relative to table start):
  - root per socket (`socket=(aff2>>5)&3`, keyed in `0x6d00`): Processor node Length `0x18`, Flags `0x11` (PhysicalPackage + IdenticalImplementation), Parent 0, NumberOfPrivateResources=1, ACPIProcessorId 0; after it append 0x1e-byte ID structure (type 2, vendor `HISI`, IDs/revs 0) at `0x6770`, private resource offset points to it.
  - SCCL node per `aff2>>3` (keyed in `0x6d08`, index 1 for w24=1): Processor Length `0x18`, Flags `0x10`, Parent=root offset, NumberOfPrivateResources=1, private resource points to a copy of L3 template (`0x6790+0x48=0x67d8`).
  - cluster node per `(w24,cluster)` (keyed in `0x6bf8`): Processor Length `0x14`, Flags `0x10`, Parent=SCCL offset, NumberOfPrivateResources=0.
  - per-core helper `0x640`: Processor Length `0x20`, Flags `0x10` (P1 cleared ID_VALID at `0x68c`), Parent=cluster offset, ACPIProcessorId 0 (P1 zeroed at `0x6b0`), NumberOfPrivateResources=3; appends copies of L1I/L1D/L2 templates and patches L1I.NextLevel=L2 offset and L1D.NextLevel=L2 offset (`0x740..0x758`); L2.NextLevel remains 0.
  - leaf node per CPU (built right after helper `0xe04..0xe5c`): Processor Length `0x14`, Flags `0x1a` (ID_VALID bit1 + NodeIsLeaf bit3 + IdenticalImplementation bit4; bit2 thread=0), Parent=core helper node, ACPIProcessorId=GICC UID.
- Finish `0xe88`: checksum `0x11c0` (`-sum8(table,len)`) stored at byte 9 (`0xe94`), then `InstallAcpiTable` through ACPI table protocol (`[iface]` from global `0x6cf8`) with `x1=table`, `x2=header length`, `x3=&handle`; buffer freed via `0x1cf8` (`gBS->FreePool`). Install status is not checked/logged.

### 3.2 Independent simulator (`verify_runtime/sim_pptt.py`) results

Built from the decoded builder logic, modelling runtime MADT entries with UID sequential and MPIDR `(1<<19)|(cluster<<16)|(core<<8)`, representative CCSIDR values (L1 64 KiB 4-way 64 B -> `0x1FE01A`; L2 512 KiB 8-way 64 B -> `0x7FE03A`):

| Property | 8 CPUs | 16 CPUs |
|---|---|---|
| Table length / header revision / checksum | `0x492` / 2 / `0xe5` (sum8=0) | `0x89a` / 2 / `0x51` (sum8=0) |
| Processor nodes | 20 (1 root, 1 SCCL, 2 cluster, 8 core, 8 leaf) | 38 (1 root, 1 SCCL, 4 cluster, 16 core, 16 leaf) |
| Cache nodes | 25 (8 L1I + 8 L1D + 8 L2 + 1 L3) | 49 (16 each L1/L1D/L2 + 1 L3) |
| ID structures | 1 (root private res) | 1 |
| `ID_VALID` nodes / UIDs | 8 / 0..7 unique | 16 / 0..15 unique |
| All `ID_VALID` = leaf, no thread flags | yes | yes |
| Non-ID nodes ACPI ID = 0 | yes | yes |
| Root flags / parent=0 | 1 root, `0x11` | 1 root, `0x11` |
| Tree connected, parent offsets valid, depth histogram (edges to root) | `{0:1, 1:1, 2:2, 3:8, 4:8}` | `{0:1, 1:1, 2:4, 3:16, 4:16}` |
| L1I/L1D NextLevel -> L2 | all valid | all valid |
| L2 NextLevel | all 0 | all 0 |
| L3 fields | size `0x2000000`, sets `0x4000`, assoc `0x10`, line `0x80`, flags `0x7f`, attrs `0x0a` | same |
| L3 product = 32 MiB | `16384*16*128 = 33,554,432` = `0x2000000` yes | yes |
| L3 attachment | private resource of SCCL node | private resource of SCCL node |
| L1/L2 sample fields | L1I/L1D `0x10000,256 sets,4 ways,64 B`; L2 `0x80000,1024,8,64`; products match | same |
| Private resource refs cache/id/bad | 25/1/0 | 49/1/0 |

The 8-CPU length `0x492` matches the previously observed runtime PPTT length, independently validating the builder model. Header checksum algorithm matches `0x11c0`; all structure lengths/offsets stay within the 0x8000 buffer (even 96 CPUs would fit).

### 3.3 Zero-length MADT entry abort

- P1 at `0xa20 ldrb w0,[x20,#1]` (MADT entry length), `0xa24 cbnz w0,#0xa60`; if length == 0: `0xa28 b #0xeb8` (patched; P0 was `bl #0x1a70`, then could fall to `0xa5c b #0xe88` success path).
- `0xeb8`: `mov x0,x19` (allocated table pointer); `bl #0x1cf8` (wraps `gBS->FreePool([gBS+0x48])` with buffer in x0); epilogue returns. It skips `0xe88` checksum, `0xeb4` InstallAcpiTable, so **no partial PPTT is installed**; the 0x8000 table buffer is freed.
- No partial-table fallback remains for this case.

### 3.4 Compliance implications / residual issues (unfixed by P1)

- **Header revision 2 is necessary and correct** for flags bits 2/3/4 (`ProcessorIsAThread`, `NodeIsALeaf`, `IdenticalImplementation`) and ID structure; Linux `acpi_pptt_leaf_node()` checks `table_hdr->revision > 1` and then trusts `NodeIsLeaf`, so rev2+leaf flags fix leaf discovery. Linux cache parsing starts at the leaf node and walks parent nodes; `acpi_find_cache_level`/`update_cache_properties` accept the table (requires `rev > 1` for new fields). Older ACPI 6.2-only OSes expecting revision 1 could treat rev2/flags differently; Windows 10 builds from ~2019 onward generally support ACPI 6.3/PPTT rev2, but no Windows runtime test was done — **mark older-Windows rev2 handling as residual, unverified**.
- **L2.NextLevelOfCache = 0 while an L3 exists:** Spec-wise L2 says it is the last-level cache; correct value should be the offset of the L3 cache structure (per SCCL copy). Linux's current `pptt.c` computes levels cumulatively while walking ancestor nodes (`acpi_count_levels`), so it still finds L3 as level 3 from the SCCL node's private resource even with L2.NextLevel=0; Windows or other parsers that follow only `NextLevelOfCache` from L1/L2 could stop at L2 and miss L3 for cache reporting/scheduling. This is a **leftover compliance/topology-link risk**, not a topology connectivity failure (L3 is reachable through SCCL node private resource).
- **Cache attributes:** L1D `0x00` = AllocationType Read, CacheType Data; L2 `0x08` = Read, Unified; only L3 `0x0a` = Read-Write, Unified. L1I `0x04` = Read, Instruction. Flags `0x7f` mark all fields valid, so Linux `update_cache_properties` applies these attributes; L1D/L2 not marked write-allocate/read-write is semantically inaccurate (pre-existing P0 behavior; not changed by P1).
- **Actual cache geometry:** P1 fixes L3 sets/assoc to make declared 32 MiB self-consistent (`16384*16*128`); actual Hi1620 L3 size/sets/assoc and L1/L2 CCSIDR values depend on silicon; cannot verify from firmware image. If real hardware L3 differs from 32 MiB, the table is internally consistent but not hardware-accurate.
- **Ignored OOM:** `0x978 AllocateZeroPool(0x8000)` result `x19` is used immediately in `CopyMem(x19, 0x6748, 0x24)` at `0x994` with no NULL check (pre-existing, unfixed). `InstallAcpiTable` return status is also ignored (table freed regardless). Low probability in normal DXE, but residual.
- **ID structure:** root private resource points to type-2 ID structure with VendorId `HISI`, all Level1/Level2/Major/Minor/Spin zero. Valid structure; Linux ignores type-2 in cache walking. Not a failure.
- **Windows/Linux rev2 + topology:** expected compliant for modern OSes, but real OS behavior (especially Windows cache topology and rev2) remains UNVERIFIED without boot test.

**Result:** PASS for the P1 fixes and zero-length abort semantics; residual compliance caveats (L2->L3 NextLevel link, cache attributes, actual L3 size, ignored OOM/Install status, rev2 OS compatibility) remain and are not introduced by P1.

---

## 4. SSDT4 runtime semantics: UART hide + ECAM reservation — **PASS (static/ACPICA/Linux logic)**

SSDT4 independent extraction: `tbl_ssdt4.aml` length `0x192` (402), revision 2, checksum byte `0x96`, sum8=0, OEM `HUAWEI`, table ID `D920FIX4`, OEM rev 1, creator `INTL 20200925`. `iasl -d` clean (`verify_runtime/iasl/iasl_ssdt4.log`).

```asl
External (_SB_.UART, DeviceObj)
Scope (\_SB.UART) { Name (_STA, Zero) }
Scope (\_SB) {
  Device (ECAM) {
    Name (_HID, "PNP0C02") Name (_UID, Zero) Name (_STA, 0x0F)
    Name (_CRS, ResourceTemplate () {
      QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite, 0, 0xD0000000, 0xD3FFFFFF, 0, 0x04000000, ...)
      QWordMemory (... 0xD7B00000, 0xD7BFFFFF, 0, 0x00100000 ...)
      QWordMemory (... 0xD7A00000, 0xD7AFFFFF, 0, 0x00100000 ...)
      QWordMemory (... 0xD7800000, 0xD79FFFFF, 0, 0x00200000 ...)
      QWordMemory (... 0xD7C00000, 0xD7DFFFFF, 0, 0x00200000 ...)
      QWordMemory (... 0xD7400000, 0xD76FFFFF, 0, 0x00300000 ...)
    })
  }
}
```

### 4.1 UART `_STA=0`

- DSDT has exactly one `Device (UART)` under `\_SB` (line 4829 of `iasl/dsdt.dsl`); `grep -in uart dsdt.dsl` returns only that line. It is the only `PNP0501` device (`grep PNP0501`: line 4831 only), with `_UID=0`, `_CCA=1`, `_DSD`, `_CRS` QWordMemory `0x00000003F00003F8..0x00000003F00003FF` + IRQ `0x1e4`, and **no `_STA`** in DSDT. SSDT3 does not touch UART.
- `acpiexec -di -dt -l dsdt.aml ssdt3.aml ssdt4.aml`: rc 0, 3 tables loaded, namespace 1586 objects, no `ACPI Error`/`AE_*`; adding `Scope(\_SB.UART)` with `Name(_STA,0)` resolved with no duplicate-name error.
- Evaluation batch (`verify_runtime/iasl/acpiexec_eval.log`): `\_SB.UART._HID = "PNP0501"`, `\_SB.UART._STA = 0x0`; `\_SB.ECAM._HID = "PNP0C02"`, `\_SB.ECAM._STA = 0x0F`, `\_SB.ECAM._UID = 0`; `Resources \_SB.ECAM` gives six 64-bit QWORD Memory Range resources + EndTag.
- Linux: ACPI `acpi_bus_get_status()` reads `_STA=0`; `acpi_device_is_present()` checks `status.present || status.functional` -> false; `acpi_bus_attach()` (scan.c v6.1 lines 2183-2189) skips enumeration for not-ready/not-present devices, so no PNPACPI/platform device for `PNP0501`, `8250_pnp` never probes the bogus `0x3f00003f8` resource, no ghost `ttyS`/serial device. Linux's existing SPCR-serial hiding (`acpi_device_should_be_hidden`) checks only devices whose first memory `_CRS` equals SPCR base `0x94080000`; this UART's `_CRS` is `0x3F00003F8`, so the SPCR hide would **not** catch it; SSDT4 `_STA=0` is required. The real SPCR console is untouched.
- Windows: `_STA` bit0=0 means not present; ACPI doesn't enumerate the PNP0501 device/COM port. No duplicate `_STA` because DSDT lacks one under UART.

### 4.2 ECAM PNP0C02 `_STA` note

SSDT4 **does define `_STA = 0x0F`** (present/enabled/shown/functioning), not an absent/default `_STA`. So it is fully present and decoded by ACPI (Linux `Name` handling via `acpi_evaluate_integer`; ACPICA evaluates it fine). No name collision: DSDT has no `ECAM` device/name (acpiexec load succeeded with Device count +1).

### 4.3 Independent Linux `acpi_resource_consumer` / `resource_contains` simulation

Parsed SSDT4 AML `_CRS` directly (`sim_ecam.py`): six QWord descriptors (0x8A, length 0x2B, total 46 bytes at AML offsets 124,170,216,262,308,354), fields at descriptor+6:
`gran=0, min, max, trans=0, len=max-min+1`; resource type 0 (Memory); general flags `0x0d` = ResourceConsumer, PosDecode, MinFixed, MaxFixed; type flags `0x01` = ReadWrite; all lengths valid (`len == max-min+1`).

- Linux `acpi_decode_space()` for consumer resources ignores translation offset (0 anyway), produces `struct resource`: `start=min, end=max, flags=IORESOURCE_MEM|IORESOURCE_MEM_WRITEABLE`; `acpi_dev_resource_len_valid` passes (len nonzero, start<=end), so no `IORESOURCE_DISABLED/UNSET`.
- `resource_contains(r1,r2)` (Linux `include/linux/ioport.h`) requires `resource_type(r1)==resource_type(r2)` (`flags & 0x1f00`; both `IORESOURCE_MEM=0x200`), neither `IORESOURCE_UNSET`, and `r1->start <= r2->start && r1->end >= r2->end`.
- MCFG table (`tbl_mcfg.aml`, header length 60): one entry base `0xD0000000`, segment 0, buses `0x00..0xff`. Active root bridges from DSDT (`PNP0A08`, `_STA=0x0F`): PCI0 bus `0x00..0x3f`, PCI1 `0x7b`, PCI2 `0x7a`, PCI3 `0x78..0x79`, PCI4 `0x7c..0x7d`, PCI5 `0x74..0x76`. PCI6..PCIB are `_STA=0` (disabled) and not enumerated.
  - Linux `pci_mcfg_lookup()` computes for each root: `cfgres.start = 0xd0000000 + (bus_start<<20)`, `size = (bus_end-bus_start+1)<<20`, `flags=IORESOURCE_MEM`. Results:
    - PCI0 `0xd0000000-0xd3ffffff` (64 MiB) -> matches ECAM range 0;
    - PCI1 `0xd7b00000-0xd7bfffff` -> range 1;
    - PCI2 `0xd7a00000-0xd7afffff` -> range 2;
    - PCI3 `0xd7800000-0xd79fffff` -> range 3;
    - PCI4 `0xd7c00000-0xd7dfffff` -> range 4;
    - PCI5 `0xd7400000-0xd76fffff` -> range 5.
  - Simulated `acpi_resource_consumer(&cfgres)` over ACPI devices: for every active root the only matching consumer is ECAM (exact containment; UART range `0x3f00003f8-0x3f00003ff` doesn't cover anything; root `_CRS` producer windows are high `0x148.../0x208.../0xe0000000...` and bus-number resources are `IORESOURCE_BUS` type, so no match; inactive roots' hypothetical ECAM windows `0xd8000000..0xdbdfffff` are not matched and their devices are `_STA=0`).
  - Therefore Linux `pci_acpi_setup_ecam_mapping()` will call `acpi_resource_consumer` successfully and log `ECAM area [mem ...] reserved by PNP0C02:00` (the `dev_name` is HID-based `PNP0C02:00`, **not** `ECAM`), avoiding the `FW_BUG "ECAM area ... not reserved in ACPI namespace"` warning. No new conflict: `pci_ecam_create()` later calls `request_resource_conflict(&iomem_resource, "PCI ECAM")` on the same ranges; PNP0C02 is matched by Linux `acpi_pnp` (`acpi_pnp_device_ids` contains case-insensitive `"PNP0c02"`), its non-NULL attach returns 1 for normal PNP IDs (does not create a platform device / does not insert `_CRS` into iomem), so it does not block `pci_ecam_create()`.
- Overlap checks (`sim_ecam.log`): six ECAM ranges are pairwise disjoint; each equals its active root's MCFG-derived ECAM window exactly; none overlaps any decoded active/inactive root `_CRS` memory window (e.g., PCI0 non-prefetchable window `0xe0000000-0xeffeffff` starts above `0xd7dfffff`; high prefetch windows are above 4 GiB; PCI5 `0xa2000000-0xa2ffffff` far below); none overlaps UART range; all within MCFG span `0xd0000000-0xdfffffff` and cover exactly the six active roots (unused gaps `0xd4000000-0xd73fffff`, `0xd7700000-0xd77fffff`, `0xd7e00000-0xd7ffffff`, and inactive `0xd8000000..` are not declared).
- Windows expectation: PNP0C02 "Motherboard Resources" with `_STA=0x0F` reserves these memory ranges in the firmware/OS resource map; standard ACPI mechanism for ECAM reservation on ARM64, prevents Windows from assigning child PCI MMIO into ECAM windows; exact active-root coverage and non-overlap avoid Event 13/resource conflicts. No new UART COM port due `_STA=0`. Static compliance PASS; Windows runtime UNVERIFIED.

**Result:** PASS (static + acpiexec + Linux algorithm simulation). Caveat: Windows runtime and exact Linux log wording (`PNP0C02:00` not `ECAM`) noted; no hardware boot performed.

---

## 5. IORT2 `id_count` fix — **PASS**

Independent parse (`sim_iort.py`, `inspect_file1.py`): IORT2 section payload length `0x590` (1424), signature `IORT`, revision 0, checksum byte `0xcb`, sum8=0; `NodeCount=20` at 36, `NodeOffset=0x34`, reserved 0; nodes contiguous, end offset `0x590` exactly. RC node is node index 1 at offset `0x4c`, length `0x9c`, `mapping_count=6`, `mapping_offset=0x24` -> mapping entries at `0x70 + 20*k`; each mapping 20 bytes (`input_base+0`, `id_count+4`, `output_base+8`, `output_reference+12`, `flags+16`).

P1 vs P0 IORT2 diff exactly 13 bytes: checksum byte `0x09` (`bf -> cb`) and low two bytes of six `id_count` fields at payload `0x74/75, 0x88/89, 0x9c/9d, 0xb0/b1, 0xc4/c5, 0xd8/d9`; every other byte identical. IORT1 (payload `0x7a8`) is byte-identical P0 (still has old counts).

| Map | input_base | P0 count | P1 count | P1 inclusive range | output_base | out_ref | flags |
|---:|---:|---:|---:|---|---:|---:|---:|
| 0 | `0x0000` | `0x4000` | `0x3fff` | `0x0000..0x3fff` | `0x0000` | `0x34` | 0 |
| 1 | `0x7b00` | `0x100` | `0x00ff` | `0x7b00..0x7bff` | `0x7b00` | `0x34` | 0 |
| 2 | `0x7a00` | `0x100` | `0x00ff` | `0x7a00..0x7aff` | `0x7a00` | `0x34` | 0 |
| 3 | `0x7800` | `0x200` | `0x01ff` | `0x7800..0x79ff` | `0x7800` | `0x34` | 0 |
| 4 | `0x7c00` | `0x200` | `0x01ff` | `0x7c00..0x7dff` | `0x7c00` | `0x34` | 0 |
| 5 | `0x7400` | `0x300` | `0x02ff` | `0x7400..0x76ff` | `0x7400` | `0x34` | 0 |

- Union of inclusive ranges `[input_base, input_base+id_count]` equals the intended union exactly (18688 RIDs), pairwise disjoint, no gaps/overlaps; all `output_base == input_base` (identity) and all `output_reference=0x34` points to node 0 (type 0 ITS group at 0x34); all node refs valid.
- Linux `iort_id_map()` (v5.10/v6.1/v6.6, checked from upstream source; local `iort.c` same logic):
  - rejects outside `input_base..input_base+id_count`; on `check_overlap` logs `conflicting mapping for input ID ...` and returns workaround only if `rid_in == input_base`; sets `*rid_out=output_base+(rid-input)`; returns `-EAGAIN` when `id_count>0 && rid == input_base+id_count`; caller then tries subsequent maps and if none match maps through previous map's `output_reference` with the boundary output ID.
- Simulation of `iort_node_map_id` over the six maps:
  - **P1:** every RID in the intended ranges maps identity to node `0x34` with **zero** conflict/warning logs; boundary RIDs (`0x3fff`, `0x76ff`, `0x7aff`, `0x7bff`, `0x79ff`, `0x7dff`) return identity via `output_ref=0x34` without logging; outside RIDs `0x4000`, `0x7700`, `0x7e00` fail mapping (node NULL, ID unchanged) rather than leaking into ITS.
  - **P0:** RID `0x7c00` triggers `conflicting mapping for input ID 0x7c00` + `applying workaround` (map1 boundary 0x7c00 overlaps map4 start 0x7c00); boundary leaks map `0x4000`, `0x7700`, `0x7e00` to node `0x34`; union of inclusive ranges has overlaps (18691 RIDs vs 18688 intended).
- **IORT1 handling at runtime:** IORT1 has 4 SMMUv3 nodes (`{0:1,4:4,2:1,1:19}`), IORT2 has none (`{0:1,2:1,1:18}`). AcpiPlatform IORT updater `0xef0` calls `0xe8c` (passes since one ITS node, flag byte `0x6564=0`), then `0xe48` scans for node types 3/4 and returns 1 for IORT1 -> `0xfcc..0xfd0` sets `x19=0x8000000000000015` -> returns error -> AcpiPlatform loop `0xaa0 cbnz x22,#0xb00` skips installing IORT1; for IORT2 `0xe48` returns 0 -> updater returns 0 -> IORT2 installed. Thus Linux `acpi_get_table("IORT",0)` receives IORT2 only; IORT1's stale counts are never presented to the OS by this firmware path. (Residual note: IORT1 static bytes still contain P0 counts; if any other path installed it, it would warn; not done here.)

**Result:** PASS (static + exact Linux mapping simulation).

---

## 6. Nested FV expansion compatibility — **PASS**

### 6.1 Container/size consistency

- Outer FV `0x8a0000..0xb80000` header valid; outer target FFS at `0x95eb38`, size `0x18d3d2`, one GUIDed LZMA section size `0x18d3ba` DataOffset `0x18` -> payload `0x18d3a2`; `0x18 + 0x18d3ba = 0x18d3d2` exactly; file ends `0xaebf0a`; outer FV tail `0xaebf0a..0xb80000` all `0xFF` (`0x940f6` bytes). P0 target FFS ended `0xaec4c2`; P1 compressed payload is smaller (`-0x5b8`) despite larger decompressed payload due LZMA recompression; nothing else in outer FV changed.
- Outer target GUIDed section: GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf` (LZMA), attributes `0x0001` (processing required). LZMA header valid; payload SHA-256 `336f3fae...abefb37`.
- Decompressed size `0xa5c700`: section stream `[RAW 0x7c type 0x19][FV_IMAGE 0xa5c684 type 0x17]`; `0x7c + 0xa5c684 = 0xa5c700`; FV_IMAGE payload nested FV size `0xa5c684 - 4 = 0xa5c680`.
- Nested FV header (`0x80` in decompressed buffer): length `0xa5c680`, header length `0x48`, revision 2, attributes `0x7feff`, ExtHeaderOffset 0, checksum `0x984b` sum16 valid; block map `(0x2971a, 0x40)` and `0x2971a * 0x40 = 0xa5c680` exact; zero terminator.
- Nested 112 files: all FFS header checksums (`sum8 - State - Checksum.File == 0`) and fixed file checksums `0xAA` valid; all offsets 8-aligned; pad `0xFF`; last file ends `0xa5c648`; tail `0x38` bytes `0xFF`; last file index 111 `c68a0fc4-...`; all files within FvLength.

### 6.2 EDK2 decompression and FV parsing behavior

- PEI console path: outer FFS type `0x0b` FV_IMAGE is processed by PEI Core `ProcessFvFile`/`ProcessSection` (`MdeModulePkg/Core/Pei/FwVol/FwVol.c` fetched). `ProcessSection` finds GUIDed section, calls `VerifyGuidedSectionGuid` (LZMA GUID) -> `EFI_PEI_GUIDED_SECTION_EXTRACTION_PPI` installed by DxeIplPeim (`86d70125...` PEIM contains LzmaCustomDecompressLib + `LzmaGuidedSectionGetInfo`/`LzmaGuidedSectionExtraction`; `DxeLoad.c` `InstallIplPermanentMemoryPpis` installs PPI for each handler GUID).
- `LzmaGuidedSectionGetInfo` calls `LzmaUefiDecompressGetInfo`: parses 13-byte header (`LZMA_PROPS_SIZE=5` + 8-byte size), returns `DestinationSize=0xa5c700`, `ScratchSize=0x10000` (`SIZE_64KB`), `SectionAttribute=0x0001`. `CustomGuidedSectionExtract` allocates scratch 0x10000 (16 pages) and output buffer `EFI_SIZE_TO_PAGES(0xa5c700)` = 2653 pages (`0xa5d000` bytes). P0's 0xa5c5c0 also rounded to **2653 pages** (`ceil(0xa5c5c0/0x1000)=0xa5d`? both in `(0xa5c000,0xa5d000]`), so P1 requires **no additional PEI permanent-memory pages**.
- **EDK2 `LzmaDecode` harness** (built independently from `edk2-stable202102` `MdeModulePkg/Library/LzmaCustomDecompressLib/Sdk/C/LzmaDec.c`, `verify_runtime/lzma/lzma_harness`):
  - P1 payload: `res=0` (`SZ_OK`), `status=1` (`LZMA_STATUS_FINISHED_WITH_MARK`), `destLen=0xa5c700` (10864384), `srcLen=0x18d395` (1627029), header size `0xa5c700`; decoded SHA-256 `c61b601a...ec56d7` matches Python raw LZMA1 and decompressed buffer; no unused input data.
  - P0 payload: `res=0 status=1 destLen=0xa5c5c0 srcLen=0x18d94d`, decoded SHA-256 matches P0.
- After decompression, `ProcessSection` walks the 0xa5c700 section stream: RAW section at 0 (size 0x7c) skipped; FV_IMAGE at 0x7c has section length 0xa5c684 = 4+0xa5c680, payload pointer at buffer+0x80 returned. `ProcessFvFile` reads `FvHeader->FvLength` dynamically (0xa5c680), checks alignment: nested FV attributes `0x7feff` -> alignment bits `(0x7feff>>16)&0x3f = 7` -> required alignment 128 bytes; buffer base page-aligned + offset 0x80 (128) satisfies alignment; no copy/reallocation path needed. It installs FvInfo/FvInfo2 with `FvLength` 0xa5c680 and builds Fv/Fv2/Fv3 HOBs with `FvLength` 0xa5c680 dynamically.
- PEI `FindFileEx` uses `FvLength` and file lengths/8-alignment dynamically; scans first file at nested offset `0x48` (HeaderLength) and 112 valid files; after last file (`FileOffset=0xa5c648`), tail `0xFF` with erase polarity 1 gives `GetFileState = 0`, switch default returns `EFI_NOT_FOUND` after reading 24 bytes at `0xa5c648..0xa5c65f` (inside 0xa5c680 FV; no OOB read), even if loop condition would allow one further read at `0xa5c660..0xa5c677` also inside FV. DXE FwVol uses `IsBufferErased` first and treats all-`FF` tail as free space. No fixed-size FV assumptions.
- **Hardcoded old constants search:** extracted all 117 PE/TE binaries (104 nested PE files + 13 outer TE files); raw 32/64-bit searches for `0xa5c540`, `0xa5c5c0`, `0x18d98a`, `0x18d972`, `0x29715`, `0xa5c544` returned zero hits. No driver depends on old nested FV length/free space; outer FFS size drives LZMA output allocation via LZMA header, and FV parser uses header fields.
- Shifted nested files idx 56..111 (+0x198) and file1/file2/AcpiPptt/CppcInitDxe lookups: all use GUID/file search or section streams, no hardcoded nested offsets. File2 raw SHA unchanged P0.

**Result:** PASS (static + EDK2 source + actual EDK2 LZMA decode).

---

## 7. P0 fixes retained, integration, Windows / residual risks

### 7.1 P0 retention

- Image diff P1 vs P0: 1,622,212 bytes / 6,272 ranges, first `0x95eb48`, last `0xaec4c1`, entirely within outer target FFS; bytes `0x000000..0x95eb37` and `0xaec4c2..0xffffff` byte-identical. BL31/FIP `0xba0000..0x1000000` identical P0.
- Compared to original image, BL31 differs only in the same 32 bytes / 3 ranges:
  - `0xba314c` and `0xba32e4`: `000080d2` (`mov x0,#0`) -> `543b0094`/`ee3a0094` (`bl` to `0xbb1e9c`; target computed `0xba314c+0xed50=0xbb1e9c`, `0xba32e4+0xebb8=0xbb1e9c`);
  - `0xbb1e9c..0xbb1eb3`: injected stub decoded with Capstone: `mov x0,#0x8000; lsl x0,x0,#0x30; msr mpam3_el3,x0; isb; mov x0,#0; ret` = sets `MPAM3_EL3 = 0x8000000000000000` (MPAMEN), returns 0; P0 replaced 24 bytes of an ASCII debug-string area there with this stub. P0 MPAM patch intact; P1 doesn't touch BL31.
- PCCT absent: `PCCT` byte count 0 in decompressed nested FV; file2 raw SHA identical P0 (`54f9a252...0245d`), only 2 RAW sections (SSDT1/SSDT2, OEM rev `0x18`/`0x20`, checksums 0); DSDT (`88a1a0f0...bf954`) and SSDT3 (`45735389...3b43fb`) byte-identical P0; IORT1 unchanged; all outer PEIMs 0..26 unchanged. No PCCT section is reinstalled.
- ACPI duplicate/conflict: `acpiexec` load of DSDT+SSDT3+SSDT4 gives 3 tables, 1586 objects, 0 errors; SSDT4 adds only `\_SB.ECAM` device (unique) and `\_SB.UART._STA` (DSDT had none); SSDT3 unchanged; file2 unchanged; IORT2 installed and IORT1 rejected, so only one IORT reaches OS; PPTT only runtime-installed; no duplicate signatures/conflicts observed.
- CppcInitDxe still performs RemoveMemorySpace/AddMemorySpace/AllocatePages(NVS)/ZeroMem/CPPC init at `0x44000000` unconditionally even with PCCT absent; file2 section loop simply returns success after the two SSDTs.

### 7.2 Residual risks / caveats

1. **No hardware or OS runtime execution:** all OS outcomes (Linux ECAM reservation log, UART hiding, NVS preservation, PPTT cache/topology parsing, Windows 10 boot) are static/source/simulated; actual boot validation UNVERIFIED.
2. **PPTT rev2 + Windows:** rev2 is ACPI 6.3; modern Linux handles it (`rev > 1` paths in `pptt.c`), Windows 10 builds with PPTT rev2 support expected okay, but older Windows 10 builds / non-Linux/Windows OSes may treat rev2/flags conservatively. No Windows test.
3. **PPTT L2->L3 link:** `L2.NextLevelOfCache=0` while L3 exists on SCCL node; Linux still finds L3 via ancestor walk/cumulative cache level counting, but spec-wise L2 claims last-level; parsers relying solely on NextLevel chain could miss L3. L1D/L2 cache AllocationType attributes are Read-only/unified rather than read-write; L3 declared 32 MiB self-consistent but actual silicon geometry unverified.
4. **PPTT robustness:** AllocateZeroPool OOM unchecked before CopyMem; InstallAcpiTable status ignored (event callback). Not introduced by P1; no recovery path if OOM/install failure.
5. **Cppc NVS with UC|RUNTIME:** legal and accepted by EDK2; Linux/Windows reserve ACPI NVS; UC attribute means Linux EFI `is_memory()` won't treat it as RAM. Unusual vs typical WB NVS; low risk, check boot memmap on hardware if possible.
6. **IORT1 stale counts:** IORT1 still contains P0 `id_count` values; AcpiPlatform rejects it due SMMUv3 nodes and skips install, so it doesn't reach the OS through this firmware. If another path installed IORT1, Linux `conflicting mapping` would return. Residual only if alternate install path exists.
7. **No other P1 interaction found in static checks.**

### 7.3 Per-sub-fix final status

| Sub-fix | Status |
|---|---|
| AcpiPlatform dynamic 11 sections / SSDT4 install / DSDT order | **PASS** (static) |
| CppcInitDxe `w1` MemoryType 0xA / NVS validity / file2 / PCCT absent / init retained | **PASS** (static + EDK2 + Linux source); hardware OS runtime **UNVERIFIED** |
| AcpiPptt rev2 / ID/leaf/thread/ID-zero / L3 sets+assoc / zero-length abort | **PASS** (patched semantics); residual L2->L3 NextLevel, cache attrs, rev2 OS support, OOM unchecked |
| SSDT4 UART `_STA=0` / ECAM PNP0C02 six ranges / Linux consumer match / no conflicts | **PASS** (static + acpiexec + Linux simulation); Windows runtime **UNVERIFIED** |
| IORT2 id_count fix / checksum / identity / Linux `iort_id_map` conflict removal | **PASS** (static + simulation) |
| Nested FV expansion compatibility (outer/inner headers, block map, LZMA, EDK2 parsers, no hardcoded sizes) | **PASS** (static + EDK2 decode harness) |
| P0 retention / integration / no ACPI duplicates | **PASS** (static); Windows 10 boot **UNVERIFIED** |

---

## Verification artifacts in `/tmp/opencode/hi1620/fix_work/p1/verify_runtime/`

- `extract.py`, `extract.log`, `p1_analysis.json`, `p0_analysis.json`, `p1_decomp.bin`, `p0_decomp.bin`, `p1_payload.lzma`, `p0_payload.lzma`
- `extract_pe.py`, `extract_pe.log`, `p1_pe.json`, `p0_pe.json`, extracted `p1_*_0.pe` / `p0_*_0.pe`
- `extract_outer.py`, `extract_outer.log`, `p1_outer_te.json`, outer TEs `p1_outer_*.te`
- `inspect_file1.py`, `inspect_file1.log`, `tbl_facs.aml`, `tbl_facp.aml`, `tbl_gtdt.aml`, `tbl_mcfg.aml`, `tbl_spcr.aml`, `tbl_madt.aml`, `tbl_dsdt.aml`, `tbl_iort1.aml`, `tbl_iort2.aml`, `tbl_iort2_p0.aml`, `tbl_ssdt3.aml`, `tbl_ssdt4.aml`
- `iasl/` (`dsdt.dsl`, `ssdt3.dsl`, `ssdt4.dsl`, `acpiexec_load.log`, `acpiexec_eval.log`, iasl logs)
- `lzma/` (fetched EDK2 `LzmaDec.c`/headers, `harness.c`, `lzma_harness`), `p1_lzma_out.bin`, `p0_lzma_out.bin`
- `disasm2.py`, `disasm_te.py`, `cb.asm`, `pptt_full.asm`, `pptt_p0_full.asm`, `cppc_full.asm`, `te26.asm`
- `sim_ecam.py`, `sim_ecam.log`, `sim_pptt.py`, `sim_pptt.log`, `sim_iort.py`, `sim_iort.log`, `evidence_extra.log`
- EDK2/Linux reference sources fetched during verification (`edk2_dxe_Gcd.c`, `edk2_dxe_Page.c`, `edk2_dxe_FwVolRead.c`, `edk2_dxe_FwVol.c`, `Pei_FwVol.c`, `edk2_LzmaDecompress.c`, `edk2_GuidedSectionExtraction.c`, `linux_scan.c`, `linux_pptt.c`, `iort_v6.1.c`, `linux_ecam.c`, `linux_platform.c`, `acpi_pnp.c`, etc.)
