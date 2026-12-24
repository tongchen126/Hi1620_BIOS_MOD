# FINDER AGENT B findings — Hi1620/T100 ACPI DXE drivers

Scope: static reverse engineering of `AcpiPlatform_cb933912_t16_3c.pe` (HisiAcpiPlatformDxe), `CppcInitDxe_5f5439b1_t16_18.pe`, `AcpiPptt_65766562_t16_3c.pe`, `AcpiPlatform_e0829681_t16_4c.pe` (UpdateDsdt), and `AcpiTableDxe_9622e42c_t16_18.pe`. All PE image base = 0, so VAs are file offsets. Disassembly listings: `/tmp/opencode/hi1620/scratch_b/*.full.s`; helper scripts under `/tmp/opencode/hi1620/scratch_b/`. Original BIOS was not modified.

Quick inventory of the two ACPI storage files in `nested_full.fv` (from `extracted/index.json`):

- File GUID `7e374e25-8e01-4fee-87f2-390c23c606cd` at 0x4b6978, 9 raw sections (EFI_SECTION_RAW = 0x19):
  `FACS` 0x4b6994 (len 356, table len 0x40), `FACP` 0x4b6af8 (table len 0x114), `GTDT` 0x4b6d1c (0x7c), `MCFG` 0x4b6ec0 (0x3c), `SPCR` 0x4b7024 (0x50), `APIC` 0x4b7188 (0x2894), `DSDT` 0x4b9b4c (0x6d86), `IORT1` 0x4c08d8 (0x7a8), `IORT2` 0x4c1084 (0x590). No SRAT/SLIT/PPTT/SSDT here.
- File GUID `bdd079a1-d3e7-4427-a21a-caae62838919` at 0x4d7160, 3 raw sections:
  `PCCT` 0x4d717c (table len 0x8a, checksum byte 0), `SSDT1` 0x4d72e0 (0xe64a, OEM rev 0x18), `SSDT2` 0x4e5930 (0xe57a, OEM rev 0x20).
- No static `SRAT`/`SLIT`/`PPTT`/`RSDT`/`XSDT`/`RSDP` anywhere in the decompressed DXE FV or uncompressed PEI FV (searched for the 4-byte ASCII signatures; only driver debug strings contain SRAT/PPTT).

---

## 1. AcpiPlatform_cb933912 (HisiAcpiPlatformDxe) — table selection, MADT rewrite, IORT choice, checksum handling

### 1.1 Main flow (confidence: high)

- Real entry point is `0x7f0` (PE entry `0x288` runs constructor wrapper `0x3c8`, then `0x634 -> b 0x7f0`).
- It:
  1. Locates `gBS`, allocates a 0x1000-byte `EfiACPIMemoryNVS` (pool type 0xa) buffer with `gBS->AllocatePool` at `0x860-0x874`; the pointer global is at `0xa500`, and it installs a protocol whose interface is the global struct at `0xa500` with GUID `5a725b2b-831e-43f8-9a47-a555f2995903` (`0xa400`) — the "GNVS" protocol (debug string at `0x667a`: `"Install GNVS Protocol (%r)."` / `0x671a`: `"Install Global Data Area Protocal End..."`).
  2. Reads UEFI variable `OemConfig` (GUID `42927b59-58fc-41be-8f59-d17c021a7013` at `0xa470`) into stack `x29+0x90` (`0x8d0-0x8f0`); on failure buffer remains zeroed by a prior `gBS->SetMem(&buf,0x3ff,0)` at `0x810-0x830`.
  3. Populates the 0x1000 GNVS buffer bytes 1..6 (`0x92c-0x9a0`):
     - `[1]=read8(0x200a0f80310)`, `[2]=read8(0x200a0f80312)`, `[3]=read8(0x200a0f80313)` via helper `0x2d98`
     - `[4]=read8(0x200a0fe8084)` (the "SmmuEnable" byte)
     - `[5]=OemConfig[0x397]` (stack `x29+0x427`)
     - `[6]=bit1(*(u32*)0x200a0fe8000)` via `0x2168` (bitfield `ubfx x0,x0,#1,#1` at `0x217c`)
     (DSDT only declares fields at GNVS offsets 1..4: MPBF/STBO/PGIF/SMMU; bytes 5/6 are unused by DSDT.)
  4. Calls `0x640(&x29+0x60)`: scans all FV handles via `gBS->LocateHandleBuffer(ByProtocol=2, &gEfiFirmwareVolume2ProtocolGuid=220e73b6-..., ...)`, `HandleProtocol`, and `FV2->ReadFile` query (`[fv+0x10]`, Buffer=NULL) for the hard-coded file GUID `7e374e25-...` (`0x6610`, loaded into `x27`). Returns the FV2 protocol interface of the first FV containing that file.
  5. Loops `ReadSection(FV2, GUID=7e374e25..., SectionType=0x19, SectionInstance=x20, &buffer,&size,&auth)` at `0xa40-0xb1c` (`[proto+0x18]` = FV2->ReadSection). For each raw section:
     - calls `UpdateAcpiTable = 0x1ba8(table)` (`0xa70-0xa78`).
     - if `UpdateAcpiTable` returns error (`x22 != 0` at `0xaa0`), frees buffer and skips installation (continues loop; `x19` is still 0 so driver does not fail).
     - else gets `length = *(u32*)(table+4)` (`0xaac`), checks debug `size >= length`, calls `TableChecksum = 0x7c8(table, length)` (`0xae0`), then `AcpiTableProtocol->InstallAcpiTable(This, table, length, &key)` (`0xae4-0xaf8`), then `gBS->FreePool(table)` (`0xb04-0xb0c`). Loop continues until ReadSection fails (index max ~0x14 in different driver; here until FV2 returns error).
- It therefore processes exactly the 9 raw sections in the 7e374e25 file, in the order listed above.

### 1.2 `UpdateAcpiTable` dispatcher at `0x1ba8` (confidence: high)

Signature comparisons (little-endian u32):
- `"DSDT"` -> tail branch `b 0x1b48` (GNVS patch, see 1.6)
- `"APIC"` -> tail `b 0x1b18` = `UpdateMadtInfo (0x1818)` then `UpdateMadt_ITS (0x1ab0)`
- `"SRAT"` -> `b 0x1c4c` (UpdateSrat)
- `"SLIT"` -> `b 0x1e3c` (calls 0xbb8 + 0x3a90; mostly no-op)
- `"IORT"` -> tail `b 0xef0` (SelectIort/UpdateIort)
- anything else (FACP, GTDT, MCFG, SPCR, FACS) -> returns 0 unchanged.

Because the 7e374e25 storage file contains no SRAT and no SLIT, the whole SRAT/SLIT update path is **dead code on this platform** (see 1.8).

### 1.3 `UpdateMadtInfo` at `0x1818` and GICC generator `0x14f0` (confidence: high)

Exact behavior:
- Hard-coded old tail offset: `x20 = table + 0x282c` (`0x184c-0x1854`), which in the static APIC.bin is the GICD entry (after 96×80-byte GICC entries from 0x2c..0x1e2c and a 0xa00-byte zero gap 0x1e2c..0x282c).
- Writes GICD base = `0xaa000000` at `[table+0x282c+8]` (`0x1858-0x185c`). This is **consistent with platform code** (PrePeiCore literal pool in original BIOS at 0x8ac168 = 0xaa000000; 0x8ac148 = 0x9b000000 GICC base); the static APIC.bin had stale GICD=0xae000000, so this write is an intentional fix, not a bug.
- Reads `w23 = read32( 0x9038e030 )` (`0x183c-0x1848`: `0x39e8(3)` returns 0x90000000, +0x38e030, `0x2db0` reads u32). This value is passed as `w2` to `0x14f0` but is never used inside `0x14f0` (dead argument).
- Loops `x22=0..1` ("socket" index), `w21` starts at 3 and increments by 4:
  - calls `0x29c8(x22)` to test socket presence. **On this firmware `0x29c8(0)` is always true and `0x29c8(1)` is always false**, because:
    * `0x29d8`: `[0x2a20] = 0x660c`; `w19 = *(u32*)0x660c = 2`;
    * `0x29e0`: `bl 0x3a90`; `0x3a90` returns the byte at `0x6564`, which is 0;
    * so `cbz w0,0x29f4` is taken → returns `(x22 == 0)`.
    Thus only socket 0 is ever present (`scc = 1` and `scc = 3`, i.e. 2 SCCLs × PlatformGetCoreCount cores = **8 or 16 runtime GICC entries**).
  - calls `bl 0x2370` which is a constant function returning `0x81180000`; compared against `w24 = 0x81180000` (`0x1868`, `0x187c-0x1884`) → always equal → both `0x14f0` calls execute: one with `w3 = w21-2` (1, then 5) and one with `w3 = w21` (3, then 7).
  - Call signature to `0x14f0`: `(table, &count at x29+0x48, w23_dead, scc_index, &uid at x29+0x4c)`.
- `PlatformGetCoreCount` at `0x2188`:
  - writes 1 to 0x94190034/58/6c, clears bits in 0x94100004/0x94110004, reads 0x94100050/0x94110050, derives a 3-bit "BDCFG" value (`0x2238-0x2270`: bit10 0x94110050 → +1, bit5 → +2, bit28 of 0x94100050 → +4), then returns **4 if value==1, else 8** (`0x22a8-0x2338`). Debug strings: `"PlatformGetCoreCount config cpu core"` (0x6c79), `"PlatformGetCoreCount GPIO BDCFG= %d"` (0x6c9e), `"PlatformGetCoreCount cpu config 4 core"` (0x6cc4), `"PlatformGetCoreCount cpu config 8 core"` (0x6ceb), `"PlatformGetCoreCount GPIO BDCFG!= 0x1 OR 0x2"` (0x6d12).
  - So `0x14f0` loops `clusters = ret/4` (1 or 2) × 4 cores = 4 or 8 GICC entries per SCCL call. Two SCCL calls per present socket 0 → 8 or 16 GICC entries total; UIDs 0..7 or 0..15.
- Each 80-byte GICC entry written at `table + 0x2c + index*0x50`:
  - `+0=0x0b, +1=0x50, +2..3=0`, `+4=+8=uid` (CpuInterfaceNumber and ACPI Processor UID both sequential), `+0xc=flags=1`, `+0x10=parking=0`, `+0x14=perf GSIV=0x17`, `+0x18=0`, `+0x20=GICC phys=0x9b000000`, `+0x28=GICV=0x9b020000`, `+0x30=GICH=0x9b010000`, `+0x38=VGIC maint IRQ=0x19`, `+0x3c=GICR base`, `+0x44=MPIDR`, `+0x4e=SPE IRQ=0x15` (see 0x1628-0x1748).
  - MPIDR: `w28 = (scc << 19) | (cluster << 16)` (`0x1554: lsl w0,w24,#0x13`, `0x1580: orr w28,w3,w22,lsl#16`); final `w26 = w28 | (core << 8)` (`0x1750: orr w26,w28,w26,lsl #8`), stored at `+0x44` (`0x175c: stur x26,[x0,#0x44]`).
    * This encodes MPIDR Aff2=(scc<<3)|cluster, Aff1=core, Aff0=0. This is **correct for this silicon**: ATF/BL31 at file offset 0xbada90 computes CPU linear index as `Aff1 + (Aff2&7)*4 + ((Aff2>>3)&0xf)*32` (and 0xba41a8 extracts bits 16..18 = cluster, 0xba41bc bits 8..15 = core). So the static APIC.bin template MPIDRs (0x10000-style, Aff2=scc, Aff1=cluster, Aff0=core) are the stale ones; runtime rewrites them to the silicon layout.
  - GICR base via `0x39b0(scc)` (`0x1728`):
    * `0x39b0`: index `w2=scc&3`, node=`(scc>>2)&3`; loads qword from table `0x9030 + 8*w2` (entries: idx1=0xac000000, idx3=0xa8000000); calls `0x2a28(node)` which is `lsl x0,x0,#0x2d` = `node << 45`; returns base.
    * then `gicr = base + 0x2100000 + (cluster*4+core)*0x40000` (`0x1734-0x1748`).
    * For scc=1: 0xac000000+0x2100000=0xae100000 (matches static). For scc=3: 0xa8000000+0x2100000=0xaa100000 (matches static).
    * **Latent bug for socket 1**: scc=5/7 would add `1<<45 = 0x2000_0000_0000`, giving 0x2000ae100000/0x2000aa100000, whereas the static APIC.bin (and presumably die-1 memory map) uses `0x4000_ae100000`/`0x4000_aa100000` = `1<<46`. `0x2a28` uses shift 45 (`#0x2d`), should be 46 (`#0x2e`) to match the table. On this firmware the socket-1 path is dead anyway because `0x29c8(1)` is hard-coded false (run-time mask constant 2 / 0x3a90()=0), so it cannot manifest here; it would manifest on a variant that enables `0x3a90()`/mask bit1.
- After generating entries, moves the old tail (`table+0x282c`, 0x2894-0x282c = 0x68 bytes: GICD+4×ITS) down to `table + 0x2c + count*0x50` using `0x3898(dst, src, len)` (`0x18e4-0x18fc`), and updates table length by `newptr - oldptr` (`0x193c-0x1948`).
- **Final runtime MADT = header 0x2c + (8 or 16) GICC entries + GICD (base 0xaa000000) + 1 ITS** (after UpdateMadt_ITS).

### 1.4 `UpdateMadt_ITS` at `0x1ab0` (confidence: high)

- `0x1b18` (APIC handler) calls `0x1818` then `0x1ab0`.
- `0x1ab0`: calls `0x3a90()` (returns 0), `PrintCurrentTime` (0x1978), debug prints `"UpdateMadt_ITS -> Socket = (0x%lx)"` with `w2=1`, then **unconditionally does `*(u32*)(table+4) -= 0x3c`** (`0x1af4-0x1afc`).
- 0x3c = 60 bytes = 3 GIC ITS entries of 20 bytes each. The static tail has 4 ITS entries (ids 0..3, bases 0x202100000, 0x200202100000, 0x400202100000, 0x600202100000). So the runtime MADT always drops ITS entries 1..3 and keeps only ITS id 0 (base 0x202100000). IORT1/IORT2 only reference ITS identifier 0 (`ItsCount=1, Identifiers=[0]`), so this looks intentional for this ACPI set, but it is a blind length subtraction with no parsing/validation: it corrupts any MADT whose tail is not exactly 3 extra ITS entries.

### 1.5 IORT selection: IORT1 always rejected, IORT2 installed (confidence: high on code path; medium on whether intentional Pangea bypass)

- `0xef0` (UpdateIort):
  - `bl 0xe8c`: walks IORT node list at `*(u32*)(table+0x28)` (NodeOffset), counts nodes with type 0x00 (ITS), returns `(count == 1) || (0x3a90()!=0)`. Both IORT1 and IORT2 have exactly 1 ITS node → true.
  - Reads OemConfig variable into stack via `gRT->GetVariable` (`0xf10-0xf3c`) but **never uses it** (dead code).
  - Reads the real SmmuEnable byte from fixed address `*(u64*)0xa488 = 0x200a0fe8000` + 0x84 (`0xf74-0xf80`), stores to stack `x29+0xce`, debug `"Pangea, SMMU Byepass."` (`0xfa0`), then **writes 0 to that byte** (`0xfac-0xfb4`).
  - `bl 0xe48`: walks nodes and returns 1 if any node type is 3 (SMMUv1/v2) or 4 (SMMUv3).
  - If has-SMMU (`0xe48 != 0`): sets `x19 = 0x8000000000000015` (EFI_ABORTED) (`0xfcc-0xfd0`). No condition on SmmuEnable!
  - If no SMMU: if saved SmmuEnable != 0, calls `0xd38(table)` which walks nodes and patches proximity-domain fields of SMMU nodes (`[node+0x3c]`), then returns 0. (0xd38 is dead for QEMU? On tables with no SMMU nodes it is a no-op; because SMMU tables were already rejected, **0xd38 is unreachable dead code**.)
  - Debug string `"SmmuEnable=%x, return %r for Iort table."` (0x10068) prints saved SmmuEnable and status.
- Static IORT tables parsed:
  - IORT1 (0x4c08d8): 25 nodes = type0 ITS(1), type4 SMMUv3(4), type2 RC(1), type1 named(19). Has SMMU → **always returns EFI_ABORTED; never installed**.
  - IORT2 (0x4c1084): 20 nodes = type0 ITS(1), type2 RC(1), type1 named(18). No SMMU → returns 0; **always installed**.
- Comparison to upstream D06 `HisiAcpiPlatformDxe/UpdateAcpiTable.c` `SelectIort()`:
  ```
  if (IsIortWithSmmu(Table)) { if (!Configuration.EnableSmmu) Status = EFI_ABORTED; }
  else                       { if ( Configuration.EnableSmmu) Status = EFI_ABORTED; }
  ```
  Our binary’s two branches are collapsed/miscompiled: it aborts whenever the table has SMMU (regardless of SmmuEnable) and accepts the no-SMMU table (regardless of SmmuEnable), while clearing the shared SmmuEnable byte. The debug "Pangea, SMMU Byepass." suggests this may be an intentional hard bypass for the Pangea/T100 variant, but it also discards the OemConfig read and silently disables SMMU even if setup enabled it. **Effect: OS only ever sees IORT2 (no SMMU nodes); SMMU proximity-domain update code never runs; the shared config byte at 0x200a0fe8084 is permanently cleared.**

### 1.6 DSDT GNVS patch at `0x1b48` (confidence: high)

- Scans every byte of DSDT (`x1` from table to table+length following `*(u32*)(table+4)`): looks for `*(u32*)x1 == "GNVS"` and `*(u8*)(x1-1) == 0x80` (AML `OpRegionOp` 0x80; DSDT raw bytes are `5b 80 47 4e 56 53 00 0c 00 00 ff ff 0b 55 aa`).
- On match writes:
  - `*(u32*)(x1+6) = low32( *(u64*)0xa500 )` (GNVS pool buffer pointer, allocated 0x1000 NVS; overwrites the 0xffff0000 DWord address)
  - `*(u16*)(x1+0xb) = 0x1000` (overwrites length 0xaa55)
- Only one GNVS occurrence in DSDT; patch is correct for this DSDT. Risk: depends on the hole bytes/prefix layout (OpRegion with DWord address `0x0c` at +5 and Word length `0x0b` at +0xa); another encoding would be corrupted. Pointer is truncated to 32 bits; if the NVS pool allocation ever lands ≥4 GB, DSDT points at the wrong address.

### 1.7 Checksum handling in AcpiPlatform and FACS corruption (confidence: high)

- `0x7c8(table, length)`: `strb wzr,[x0,#9]`, calls `0x2f08` (`CheckSum8` over `x0,x1`: `0x2f08` calls `0x2e68`, negates), stores result at `[x19,#9]`. Called unconditionally at `0xae0` for **every** installed raw section, including FACS.
- FACS table (raw section 0 at 0x4b6994, length 0x40) has **no checksum field**; byte 9 is inside `HardwareSignature` (bytes 8..11, original little-endian `0x0000a152`, bytes `52 a1 00 00`). Running the checksum routine changes byte 9 from `0xa1` to `0x4f` (checksum of FACS with byte9=0), making HardwareSignature `0x00004f52`. FACS is then installed via AcpiTableProtocol; **AcpiTableDxe’s FACS case deliberately does not recompute FACS’s checksum** (see section 5), so the corrupted value survives.
- Effect: spec-invalid modification of FACS HardwareSignature (used by OS for S4/resume hardware-signature comparison; not a boot blocker, but a concrete bug). Note AcpiTableDxe also allocates FACS from EfiACPIReclaimMemory (w1=9) via its FACS/UEFI special path, and updates FADT FirmwareCtrl/XFirmwareCtrl pointers after copying.

### 1.8 SRAT / SLIT: absent tables and dead update code (confidence: high)

- No SRAT or SLIT exists in the 7e374e25 storage file (or any other firmware file/PEI FV), and no driver creates them. So the OS gets **no SRAT and no SLIT** (NUMA disabled / all memory node 0).
- If an SRAT were present, the handler (`0x1c4c` -> `0xbb8` OemSetupIsNumaOn, HOB `gHisiEfiMemoryMapGuid`, memory-affinity build at `0x1cd0-0x1e20`, `UpdateSratGiccInfo 0x1308`, `UpdateSRAT_ITS 0x1070`) has serious quirks:
  - `UpdateSratGiccInfo 0x1308`: rebuilds 18-byte type-3 GICC affinity entries; `0x11a0` writes proximity domain **0 unconditionally** (`0x127c: stur wzr,[x0,#2]`), processor id = sequential UID counter (`+6`), flags=1 (`+0xa`), clock=0; counter `0x4884` is a stub returning 0 so all cores are emitted. It moves the tail from a fixed 128-entry GICC region (`x25+0x930`).
  - `UpdateSratGiccInfo` also hardcodes `x25 = table + MemoryNodeCount*0x28` (assumes compacted memory-entry array before GICC array of fixed 128×18 bytes) and x1 (memory count) <=19.
  - `UpdateSRAT_ITS 0x1070`: unconditionally subtracts 0x24 from SRAT length and patches a 0x30-byte trailing entry at `oldlen-0x30` (proximity domain at +2, halves it if global byte[5] nonzero). This assumes a non-standard custom trailing entry; on a standard SRAT it would truncate/corrupt the table.
  - `RemoveUnusedMemoryNode` copies from `&Table->Memory[20]` down to `&Table->Memory[MemoryNode]` (fixed layout), updates length.
- Conclusion: SRAT code is unreachable on this image; whether missing SRAT affects Windows 10 NUMA on this board is unverified (single-node desktop likely tolerates it, though Windows/ACPI validation may expect SRAT on ARM64 server SKUs).

### 1.9 GNVS/DSDT SMMU inconsistency (confidence: medium)

- AcpiPlatform entry stores `GNVS[4] = read8(0x200a0fe8084)` at startup (`0x974-0x988`). UpdateIort later clears that source byte to 0 (`0xfb4`) and forces the no-SMMU IORT2, but GNVS[4] remains the original value.
- DSDT methods (e.g., `HPE0/_DSM` at DSDT.dsl line 2254, `RDE0/_DSM` line 2281) test `If ((SMMU == Zero))` before writing 0x1081 to PCIe HQM/RQM registers (`HAU1` at 0x2081000CC, `RAU1` at 0x2089000CC). If SmmuEnable was 1 at boot, GNVS SMMU=1 → DSDT skips those writes while IORT says no SMMU. Could affect PCIe configuration, not proven boot blocker.

---

## 2. AcpiPptt (65766562) — PPTT generation (Windows topology suspect)

### 2.1 Entry and no duplicate PPTT (confidence: high)

- Driver entry `0xf50`: locates `gEfiAcpiTableProtocolGuid` (`ffe06bdd-...` at 0x66c8, output 0x6cf8) and `gEfiAcpiSdtProtocolGuid` (`eb97088e-...` at 0x66f8, output 0x6bf0), then calls `0x1e00` = `EfiCreateEventReadyToBootEx`-style helper with TPL=0x10, callback `0x798`, context 0, out event (`0x1030-0x1040`).
- `0x798` is the one-shot ReadyToBoot callback: it closes its event first (`0x7b8-0x7c8`: gBS->CloseEvent), then builds and installs PPTT once.
- Static `PPTT` string/header at 0x6748 is **only a 36-byte template** (`"PPTT"`, length 0x24, rev 1, checksum 0, OEM "HISI  "/"HIP08   ") in AcpiPptt’s own `.data`, copied into a dynamically allocated 0x8000-byte zeroed pool buffer (`0x978: mov x0,#0x8000; bl AllocateZeroPool 0x1cec`; `0x980-0x994: CopyMem(pool, 0x6748, 0x24)`). It is **not** an installed ACPI table and is not in the ACPI storage FV.
- No static PPTT exists anywhere else; only this driver installs PPTT, exactly once (event closed before build; no retry if it fails). So **no duplicate PPTT is installed** (assuming ReadyToBoot event fires once; standard).
- Buffer 0x8000 = 32768; remaining counter `[x29+0x84]=0x7fdc` (`0x9fc`). At end length `*(u32*)(buf+4)` is updated on every append; checksum computed at `0xe88-0xe94` via `0x11c0 -> 0x1120` CheckSum8 with length `[buf+4]`, stored at byte 9; then `AcpiTableProtocol->InstallAcpiTable(proto, buf, len, &key)` via `[proto+0]` at `0xe98-0xeb4`; buffer freed at `0xeb8` (`bl 0x1cf8`).
- Finding MADT: loops `AcpiSdtProtocol->GetAcpiTable` (method at `[sdt+8]`, index 0..0x13 = 0..19) at `0x9a0-0x9e4`, looking for signature `"APIC"` (`0x43495041`). If not found/error before index 20 → frees pool and returns (no PPTT). Since runtime installed tables ≈10 (`FACS,FACP,GTDT,MCFG,SPCR,APIC,DSDT,IORT2,PCCT,SSDT`), index limit 20 is okay now but brittle.

### 2.2 MADT parsing and CPU iteration (confidence: high)

- Starts at `x20 = madt + 0x2c`, loops while `x20 < madt + *(u32*)(madt+4)`, advancing by `*(u8*)(x20+1)` (entry length) at `0xe7c-0xe84`.
- If length==0: debug `"[%a:%d] - Invalid MADT sub structure at 0x%x"` (`0xa44`, string `"GetApic"`) then `b 0xe88` → **finalizes and installs a partial PPTT anyway** instead of aborting. On the static MADT this would trigger at the 0xa00 zero gap after 96 GICC entries; on the runtime MADT (tail moved contiguously, no gap) it does not trigger.
- Non-GICC entries (`type != 0x0b`) are skipped by length (`0xa60-0xa68`). GICC with flags bit0 clear skipped (`0xa6c-0xa70`). It iterates all enabled GICC entries actually present (8 or 16 on T100 runtime MADT; 96 on unmodified static MADT).
- Per GICC entry: `mpidr = *(u64*)(entry+0x44)` (`0xa74: ldur x21,[x20,#0x44]`); `uid = *(u32*)(entry+8)` (`0xd9c/0xde8: ldr w3/w22,[x20,#8]`).
- Bitfield helper `0x11d8` = `BitFieldRead64(value,start,end)`; call sequence extracts Aff3(32..39), Aff2(16..23), Aff1(8..15), Aff0(0..7). Then `bl 0x1364`, which is a constant **`mov w0,#1; ret`**, so the "new MPIDR" branch is always taken (`0xad4`):
  - `P = (Aff2 >> 3) & 0xf` → SCCL index (`[x29+0x78]`)
  - `Q = (Aff2 >> 5) & 0x3` → socket/die (`0xadc`)
  - `R = Aff2 & 7` → cluster (`0xae0: and x25,x22,#7`)
  - `core = Aff1` (`[x29+0x6c]` set at `0xab4`)
  - Aff0/Aff3 are effectively ignored (dead `0xaec` branch never taken).
- This decode is consistent with the runtime MADT MPIDR layout (Aff2=(scc<<3)|cluster, Aff1=core) confirmed by BL31 code at 0xbada90/0xba41a8.

### 2.3 Generated structures and hierarchy (confidence: high)

Templates/caches built first:
- `0x7b8-0x974` builds 4 cache structures (24 bytes each) at static `.data` 0x6790..0x67e8 using CSSELR/CCSIDR (`0x18e0: msr csselr_el1,x0; mrs x0,ccsidr_el1`):
  - level0: `w22=1` → CSSELR=1 → L1I (cache type bits 2:3 = 1, attributes eventually from CCSIDR flags)
  - level1: `w22=0` → CSSELR=0 → L1D (type=0)
  - level2: `w24=1` → `bfi w22,w24,#1,#3` = 2 → CSSELR=2 → L2 (type=2 unified)
  - level3: `w24=2` → 4 → L3; but L3 content is **hard-coded** at `0x930-0x958`: Type=1, Length=0x18, Flags=0x7f (all validity bits), Size=0x2000000 (32 MB), NumberOfSets=0x800 (2048), Associativity=0x0f (15), Attributes=0x0a (unified/RW-allocate/WB), LineSize=0x80 (128). These are mutually inconsistent (128 B × 15 ways × 2048 sets = 3.75 MB, not 32 MB; actual way count probably 16). CCSIDR-derived L1/L2 attributes are also mapped strangely (WT/WB bits set allocation-type bits 0:1; WA sets write-policy bit4) and all caches get Flags=0x7f including "cache type valid" from level index.
- `0x640(table,&remaining,parent,acpi_id)` creates a 0x20-byte Processor node: Type=0, Length=0x20, Flags=0x12 (`ACPI_PROCESSOR_ID_VALID|ACPI_IDENTICAL`), Parent=w2, ACPI Processor ID=x3, NumberOfPrivateResources=3, then copies the 3 cache structs from 0x6790 (L1I,L1D,L2) after the node and patches L1I/L1D NextLevelOfCache to point to L2 (`0x740-0x758`); L2 NextLevel stays 0 (no link to L3).

Per enabled GICC entry:
1. Socket/root node (`0xafc-0xbfc`): if `A[Q]==0` (A base 0x6d00 indexed by Q): 0x18-byte Processor node, Flags=0x11 (`PHYSICAL_PACKAGE|IDENTICAL`), Parent=0, ACPI ID=0, 1 private resource → appends an ID structure template from 0x6770 (Type=2, Length=0x1e=30, VendorId `"HISI"`, all zero IDs).
2. SCCL node (`0xc0c-0xcf0`): if `C[P]==0` (C base 0x6d08 indexed by P): 0x18-byte Processor node Flags=0x10, Parent=A[Q], ACPI ID=0, 1 private resource → appends the hard-coded L3 cache struct.
3. Cluster node (`0xcf4-0xd88`): stored at `D[(P<<3)|R]` (D base 0x6bf8): if zero, creates 0x14-byte Processor node Flags=0x10, Parent=C[P], ACPI ID=0, 0 private resources.
4. Core node (`0xda4-0xde4`, via 0x640): indexed by `E[(P+R)*4+core]` (E base 0x67f0); if zero, calls `0x640` with **Parent loaded from `D[P+R]`**, ACPI ID=GICC UID, flags 0x12, 3 private caches.
5. Leaf/thread node (`0xde4-0xe5c`): created for **every** GICC entry: 0x14-byte Processor node Flags=0x1e (`ID_VALID|IS_THREAD|LEAF_NODE|IDENTICAL`), Parent=E[...] (core node offset), ACPI ID=GICC UID, 0 private resources.

### 2.4 Concrete PPTT bugs

#### BUG-B1 (High confidence, High impact): PPTT core-node parent uses wrong array index → most/all core nodes have Parent=0
- Evidence:
  - Store index at `0xcf4-0xd14`: `x0 = [x29,#0x78]` (P=scc); `lsl x0,x0,#3` (P*8); `add x1,x0,x25` (P*8+R); `lsl x1,x1,#2`; `ldr w28,[x24,x1]`; `str w0,[x24,x1]` (writes `D[(P<<3)|R]`).
  - Read index at `0xda4-0xdd0`: `x2=[x29,#0x78]` (P); `add x0,x2,x25` (**P+R**, not P*8+R); `lsl x0,x0,#2`; ... `0xdd0: ldr w2,[x24,x0]` (reads `D[P+R]` as parent) then `0xde0: bl 0x640` (stores w2 into core node’s Parent field at `0x688: str w22,[x20,#8]`).
- On runtime T100 MADT only socket0 scc=1,3 (P∈{1,3}) and clusters R∈{0,1} exist. D is written at indices 8,9,24,25, while reads occur at indices 1,2,3,4 — all zero-initialized `.data` (no prior writes; `0x6bf8` is zero in file). Therefore **every core node created by 0x640 has Parent=0**, making it a separate root; the socket→SCCL→cluster nodes have no CPU descendants, and the L3 cache attached to SCCL nodes is unreachable from CPUs.
- Simulated output (script logic in scratch): for 8-core config (scc 1,3 × cl0 × 4 cores): root(0x24), scc(0x58), scc(0x28c), cluster nodes, all 8 core nodes Parent=0, all 8 leaf nodes Parent=core, 8 duplicate core/leaf ACPI IDs (0,0,1,1,...).
- Impact: Linux: `acpi_find_processor_node` (pptt.c) returns the leaf node (structurally leaf because core node has child); `acpi_cpu_is_threaded()` returns true because leaf has IS_THREAD bit2; `find_acpi_cpu_topology_cluster` walks leaf→core node, sees IS_THREAD and checks `core_node->parent`, which is 0 → returns -ENOENT. Linux ends with `cluster_id=-1`, `package_id=-1`, every CPU its own core; L3 cache never found because cache walk stops at core node. Windows 10 is stricter on PPTT; multiple root processor nodes with duplicate ACPI IDs and disconnected physical package hierarchy is a prime Windows boot/ACPI_BIOS_ERROR suspect (unverified on hardware).

#### BUG-B2 (High confidence, Medium-High impact): duplicate ACPI Processor ID and bogus IS_THREAD flags
- Core node flags=0x12 includes `ACPI_PROCESSOR_ID_VALID` and stores GICC UID (`0x688: str w3,[x20,#0xc]`); its child leaf node flags=0x1e also has `ID_VALID` and stores the same UID (`0xe3c: str w22,[x21,#0xc]`). Thus two PPTT processor nodes share the same ACPI Processor ID for every CPU (parent non-leaf and child leaf).
- Leaf flags 0x1e also set IS_THREAD for every core even though UID space (DSDT/SSDT) defines one thread per core; Linux therefore treats every CPU as SMT and `thread_id == core_id == UID` (after parent walk). Also, table header revision is 1 (template at 0x6748 byte 8 = 0x01) while bits 2,3,4 (`IS_THREAD`, `LEAF_NODE`, `IDENTICAL`) are ACPI 6.3/PPTT rev2+ definitions; in rev1 they are architecturally reserved and nonzero on every processor node (root 0x11, scc/cluster 0x10, core 0x12, leaf 0x1e). Linux ignores bit3/4 when rev1 but still consumes bit2; Windows parsing/validation of rev1 flags or duplicate IDs is unverified.

#### BUG-B3 (Medium confidence, Medium impact): E-array collision for >2 clusters/SCCL
- Core-node reuse key is `E[(P+R)*4+core]` (`0xda4-0xdc0`), while cluster key is `D[P*8+R]`. With P=1,3,5,7 and R 0..1 (`PlatformGetCoreCount` 4 or 8), P+R is unique (1..8). If a variant has ≥3 clusters per SCCL (e.g. 24-core/SCCL static config R=0..5), collisions occur: (P=1,R=2) and (P=3,R=0) both key 3*4+core, so distinct cores share one core node/ACPI ID. Latent for other SKUs; not triggered on T100 runtime config.

#### BUG-B4 (Medium confidence, Medium impact): cache/attributes issues
- L3 cache geometry inconsistency (32 MB vs 2048 sets × 15 ways × 128 B ≈ 3.75 MB; associativity likely should be 16, Linux uses field directly as ways). Flags=0x7f asserts all cache properties valid including cache-type/allocation/write-policy, which are populated incorrectly from CCSIDR WT/WB/RA/WA bits; L1I/L1D/L2 cache NextLevel links L1→L2 but L2→L3 is 0 (L3 lives on SCCL node; unreachable due to B1). Effect: wrong cacheinfo/sysfs, no boot failure alone.

#### BUG-B5 (Low-Medium): error handling / capacity
- Zero-length MADT substructure logs error then still installs a partial PPTT (`0xa20-0xa5c` -> `0xe88`). `0x640` returns EFI_OUT_OF_RESOURCES if remaining ≤0x17 mid-cache-copy (`0x764`), but caller at `0xde0` ignores the return, leaving a node claiming 3 private resources with incomplete/zero offsets. 0x8000 pool is enough for ≤128 CPUs, but 256-CPU configs could overflow/fragment.

### 2.5 Generated PPTT vs static template summary
- Static file: only 0x24-byte header at `.data` 0x6748 (not installed). Runtime: one dynamically built table of 0x4c0 bytes for 8 cores (21 nodes) or 0x8c8 for 16 cores (39 nodes) per my simulation, installed at ReadyToBoot after MADT is present. No duplicate PPTT.

---

## 3. CppcInitDxe (5f5439b1) — CPPC SRAM, PCCT and SSDT selection

### 3.1 Main flow (confidence: high)

- Real entry `0xc80` (driver wrapper jumps via `0x68c: b 0xc80`).
- It allocates the fixed 64 KB physical region 0x44000000..0x44010000:
  - `0xc90-0xcac`: `gDS->RemoveMemorySpace(0x44000000, 0x10000)` (gDS ptr global 0x7fc0; `[gDS+0x30]`), debug `"Remove CppcMemorySpace: %r"` (0xe48).
  - `0xcdc-0xcf4`: `gDS->AddMemorySpace(GcdMemoryType=2 (SystemMemory), Base=0x44000000, Length=0x10000, Capabilities=0x8000000000000001)` (EFI_MEMORY_RUNTIME|EFI_MEMORY_UC), debug on error `"Add CppcMemorySpace failed: %r"` (0xe50).
  - `0xd2c-0xd48`: `gBS->AllocatePages(AllocateAddress=2, MemoryType=EfiLoaderData=2, Pages=0x10, &base=0x44000000)`, debug `"allocation CPPC region: %r "` (0xe60). On failure returns immediately at `0xe30` without installing PCCT/SSDT.
  - `0xd84`: `ZeroMem(0x44000000,0x10000)`; `0xd90-0xda0`: writes 0x44000000 to fixed MMIO-ish address `0x200a0f80330` via `0x1af0`; reads back with `0x1a98` and debug `"CPPC SRAM(%x) Value is: 0x%lx"` (0xe68).
  - `0xdec-0xdf0`: calls `0x698(0x44000000)` to fill CPPC shared memory, then `0xaf8()` to install PCCT/SSDT.
- **Memory-type risk**: the 64 KB region referenced by the OS via PCCT BaseAddress is allocated with `EfiLoaderData`, not `EfiACPIMemoryNVS`/reserved. `EfiLoaderData` is normal OS-reclaimable RAM (Linux adds it to memblock as usable and may reuse it after boot; Windows likewise treats loader data as conventional memory). Also it requests GCD capabilities `UC|RUNTIME` (`0x8000000000000001`) while allocating EfiLoaderData pages — inconsistent attributes (UC + RUNTIME on a normal loader-data allocation). If an OS reclaims or remaps this range, CPPC/PCC shared memory gets corrupted or unmapped. Confidence high on code facts, medium on exact OS impact.

### 3.2 SRAM initialization at `0x698` (confidence: high)

- Writes at base:
  - `0x6a0-0x6b8`: `write32(base, 0x50434300)` (PCC signature `PCC_SIGNATURE` from Linux pcc.h) and `write32(base+4, 0x10000)`.
  - Reads `*(u64*)base` and debug `"Interrupt bit 0x%lx."` (0x45d0).
  - Computes `w20 = 0x14f0(domain=3, 0) / 1000` (`0x6fc-0x70c`: returns CPU PLL frequency; `0x14f0 -> 0x1608 -> 0x1538` checks domain 3 present in table at 0x7f88 `{4,10,14,0}` with package type 1; tail-calls `0x14a8`; `0x13e8` selects PLL register address via arrays 0x4700/0x4800; `0x19e0` reads PLL register; `0x22d0` reads `cntfrq_el0` as reference clock; divides by fields: `fbdiv=(pll>>6)&0xfff`, `refdiv=pll&0x3f`, `postdiv1=(pll>>18)&7`, `postdiv2=(pll>>21)&7`).
  - Optional duplicate freq check at `0x710-0x77c` (calls 0x14f0 again; debug `"CpuFreq0=0x%x CpuFreq2=0x%x."` 0x45e6).
  - Fills **128 entries of 0x64 (100) bytes** starting at base+8 (`x19` from base+8 to base+0x3208, stride 0x64, `0x77c-0x7e0`):
    - `[+0x00]=w20` (HighestPerformance)
    - `[+0x04]=w20` (NominalPerformance)
    - `[+0x08]=0x61a80` (400000, LowestNonlinearPerformance)
    - `[+0x0c]=0x30d40` (200000, LowestPerformance)
    - `[+0x2c]=1` (ReferencePerformanceCounter)
    - `[+0x30]=1` (DeliveredPerformanceCounter)
    - all other fields remain zero (Guaranteed=0, Desired=0, Min=0, Max=0, Tolerance=0, TimeWindow=0, CounterWrap=0, PerformanceLimited=0, CPPCEnable=0).
  - 64 KB region holds 128 entries (128×100 = 0x3200 + 8-byte header = 0x3208); only first 6 or 4 entries are ever referenced by SSDT1/SSDT2.
  - `w20` is PLL3 frequency /1000 (kHz). Potential issue: uses `cntfrq_el0` as PLL reference clock; if arch timer frequency differs from PLL ref (e.g., 50 MHz vs 100 MHz), reported performance values are scaled wrongly, though Linux treats CPPC performance as abstract. Also if PLL/domain read returns 0 (invalid PLL index path returns 0 at `0x1378`/`0x1488`), Highest=Nominal=0 < Lowest=200000.

### 3.3 SSDT selection at `0x988` (called from signature dispatcher `0xab0` for `"SSDT"`) (confidence: high)

- `0x998`: loads `w0 = *(u32*)0x45a4` (global; initial `.text` dword at 0x45a4 = 0).
  - If nonzero: calls `0x1620(0)` (socket0 present? 0x1620 uses dword at 0x4580=2 and byte at 0x44e4 → returns x20==0 style; on this build 0x1620(0)=1, 0x1620(1)=0), reads dword at `0xe78(3)+0x38e030` (0x9038e030) into `w19`; then `0x1620(1)` false so skips SCCL 7 read; if `w19 != 0` → **`w19 = 0x18`**; else reads byte `*(u8*)0x200a0fe8085`: if 1 → `0x20`; if 0 → `0x18`; other → `0x10`.
  - If zero (likely on this image if 0x45a4 BSS is 0 at that point): reads byte `0x200a0fe8085`; if 1 → `0x20`, else → `0x18`.
  - So selected class is typically **0x18 (24)** or **0x20 (32)**; `0x10 (16)` only in the nonzero-global + byte-not-0/1 path.
- Compares `w19` with SSDT header OEM Revision `*(u32*)(ssdt+0x18)`:
  - If equal: debug `"Select %d cores SSDT"` (0x4625), **writes 0 into OEM revision field** (`0xa88: str wzr,[x20,#0x18]`), returns 0.
  - If not equal: returns `0x8000000000000015` (EFI_ABORTED) → section skipped (not installed).
- Storage contains only `SSDT1` (OEM rev **0x18**) and `SSDT2` (OEM rev **0x20**), plus PCCT. **There is no OEM rev 0x10 SSDT.** Thus when the code computes `w19=0x10`, neither SSDT matches and only PCCT is installed (no _CPC at all).
- SSDT content (from `SSDT1.dsl`/`SSDT2.dsl`, 128 CPU scopes each):
  - Both define `_CPC` for CPU0..C127 (DSDT has CPU0..C255, UIDs 0..255 contiguous; SSDT scopes use CPU0..9, CP10..99, C100..127 matching DSDT names).
  - SSDT1: groups of **24 CPUs share the same PCC register offset set** 0x00,0x04,...,0x30,0x3c,0x40 (CPU0..23 → base 0x000; CPU24..47 → 0x064=100; ...; CPU120..127 → 0x1f4=500).
  - SSDT2: groups of **32 CPUs** per 100-byte region (0,0x64,0xc8,0x12c).
  - `_CPC` package: NumEntries=0x15 (21), Revision=2, 15 PCC GAS registers (space id 0x0a, BitWidth 0x20, BitOffset 0, AccessSize=0, address=offset) then 4 NULL SystemMemory registers (GAS all zero). AccessSize=0 is used by Linux as PCC subspace ID 0; PCCT has one subspace index 0, so that part is consistent.
- **Core-count/category mismatch (Medium-High)**: `PlatformGetCoreCount` yields 4 or 8 cores per SCCL (2 SCCLs = 8 or 16 CPUs on T100), whereas SSDT selection compares against 16/24/32 and SSDT grouping is 24 or 32 CPUs per PCC region. With runtime UIDs 0..7/15, **all actual CPUs fall into group 0 (offset 0) of either SSDT**, sharing one 100-byte PCC region (CPU0’s) rather than one region per SCCL/affinity group. If a 0x10-class system is detected, no SSDT is installed at all. Whether hardware CPPC control is per-SCCL or per-die is unverified, but the table geometry does not match the runtime CPU numbering.

### 3.4 PCCT and table installation at `0xab0` / `0xaf8` (confidence: high)

- `0xab0(table)`:
  - sig `"PCCT"` (0x54434350): writes `*(u64*)(table+0x38)=0x44000000` and `*(u64*)(table+0x40)=0x10000` (`0xadc-0xae8`) → patches PCCT subspace type-2 Base Address from 0 to 0x44000000, Address Length=0x10000. Returns 0.
  - sig `"SSDT"`: tail `b 0x988`.
  - else return 0.
- `0xaf8`:
  - Locates AcpiTableProtocol (`gEfiAcpiTableProtocolGuid` at 0x7f38) and FV containing file GUID `bdd079a1-...` (0x7f28) via `0x830`.
  - Loops raw sections (`SectionType=0x19`) from that FV file via `FV2->ReadSection` (`0xb98-0xbd0`):
    - calls `0xab0(table)`; if error (e.g., non-selected SSDT) frees pool and continues (`0xbe0-0xbe4`, `0xb90`).
    - checks buffer size (section size) >= table length (`0xbf0-0xbfc`); on size error debug `"[%a]:[%dL] Size Error"` (0x463b, "InstallAcpiTableForCppc") and skip.
    - calls `TableChecksum 0x808(table,length)`: zeros byte 9, computes `CheckSum8` via `0x1290`, writes byte 9.
    - calls `AcpiTableProtocol->InstallAcpiTable(proto, table, length, &key)` (`0xb68-0xb88`), frees buffer (`0xb9c`), continues.
  - Debug `"Istall Cppc acpi table:%r"` (0xe70; typo in original).
- PCCT static content (`PCCT.bin`, 138 bytes): header rev1, checksum 0, flags=0, reserved at 0x28 = 0xCB (nonzero reserved; spec says 0), one type-2 HW-reduced subspace len 0x5a: Platform Interrupt 0xFFFFFFFF, Flags 0, BaseAddress 0 (patched), Length 0x10000, Doorbell GAS SystemMemory BitWidth=0x20 AccessSize=1 addr 0x202010008, PreserveMask 0, WriteMask 1, CommandLatency 0x28, MaxAccessRate 0, MinTurnaround 0x0a, ACK GAS same address/bitwidth/access size, ACK masks 0/1. Driver only patches BaseAddress (and rewrites Length to same value); it does not fix reserved 0xCB, doesn't change Doorbell/ACK (same address with same masks; Linux caches ioremap and uses bit_width=32 so access_size is ignored; Window behavior unverified), and sets no interrupt (polling).
- PCCT checksum: zero in storage, but CppcInitDxe recomputes at `0x808` and AcpiTableDxe also recomputes (section 5), so final PCCT checksum is valid.

---

## 4. AcpiPlatform_e0829681 (UpdateDsdt) — MAC/SAS DSDT patch

### 4.1 Flow and mechanism (confidence: high)

- Driver wrapper `0x5dc -> 0x5e8`; `0x6c8` creates a ReadyToBoot event with callback `0x5e8` (creates via `EfiCreateEventReadyToBootEx`/`gBS->CreateEventEx` with strings `"Create ReadyToBoot event for UpdateAcpiDsdt failed./success."` at 0x4405/0x443a).
- Callback `0x5e8`: locates protocol GUID `ffe06bdd-...` (AcpiTableProtocol, 0x6440), calls `0x12e8`, closes its event via gBS->CloseEvent.
- `UpdateAcpiDsdtTable 0x12e8`:
  - debug `"Updating Ethernet MAC and SAS address in ACPI DSDT..."` (0x45fe).
  - Locates `gEfiAcpiSdtProtocolGuid` (`eb97088e-...` at 0x6400) and loops index `x19=0..0x13` (0..19) calling `AcpiSdt->GetAcpiTable` (`[sdt+8]`, args index,&table,&version,&key). When signature == `"DSDT"` (`0x54445344` at 0x136c):
    - `OpenSdt(TableKey, &handle)` (`[sdt+0x20]` at 0x1384-0x138c).
    - Recursively walks AML namespace using `GetChild` (`[sdt+0x30]`) and `GetOption` (`[sdt+0x38]`); `0x1240` descends into Scope nodes (opcode 0x10 detected by `0x11e8` via GetOption index0 DataSize==1 & Data[0]==0x10), `0xe98` handles Device nodes (opcode bytes 0x5b 0x82 at `0xef0-0xef8`).
    - For a Device, it iterates children whose GetOption(index0) DataType==2 is a NameString (`0xf88`). For `_HID`, it gets the `_HID` value string (GetOption index 2 -> CHILD DataType 6, Open, GetOption index 1 expects DataType 5 STRING) and compares against array `0x6488 = { "HISI00C1", "HISI00C2", "HISI0162" }` (`0x101c-0x103c`). Only on match does it call `GetDeviceInfo 0xcf0` (which requires device NameString length 4 and prefix "ETH" or "SAS" plus digit; strings `"The NameString %a is not ETHn or SASn"` 0x45b8).
    - When a device has been classified (type 1 ETH / type 2 SAS in `[x29+0x64]`), when child name is `"_DSD"` it opens the _DSD package and calls `0xcc8 -> 0x9d0`, which recursively walks AML depth 0..3 looking for a property child whose first byte is 0x0d (StringPrefix), whose GetOption(index1) DataType==5 string equals `"local-mac-address"` or `"sas-addr"`, then at depth 3 walks the value object’s children and writes bytes of the fetched MAC/SAS value via `GetOption(child,1)` DataType==4 (UINT) + `SetOption(child,1,&byte,1)` one byte at a time (`0xbe8-0xc2c`).
    - MAC fetch `GetEnvMac 0x798` returns 6 bytes (w0=6); SAS fetch `GetSasAddress 0x910` returns 8 bytes (w0=8); buffer allocated 0x1e zeroed via `AllocateZeroPool` at `0xb0c-0xb10`.
    - After processing, closes handle (`[sdt+0x28]` at 0x13cc-0x13d4), then recomputes DSDT checksum using `0x12c0`: `strb wzr,[table+9]`, `bl 0x14c0` (CheckSum8 over table length `[table+4]`), `strb w0,[table+9]` (`0x13d8-0x13e0`).
- No hardcoded DSDT byte offsets are used for MAC/SAS patches; instead it parses AML with AcpiSdt handles/options. It only rewrites DSDT entries whose device has matching _HID and NameString and whose _DSD includes the named property. It does not scan for multiple occurrences specially; recursively processes all matching devices/children. If the property value has fewer bytes than 6/8 or GetOption fails, it stops writing and frees buffer (partial update possible). If DSDT is not table index ≤19 it is missed.

### 4.2 Concrete UpdateDsdt bugs

#### BUG-E1 (High confidence, Medium impact): Driver is a no-op on the actual DSDT
- The device matching sequence requires a `_HID` child whose string value is `"HISI00C1"`, `"HISI00C2"`, or `"HISI0162"` before `GetDeviceInfo` is called (`0x101c-0x1040`, `0x1180-0x119c`).
- Actual DSDT.bin: there are **no ETH devices** and the four `Device (SAS0)`/`Device (SAS1)` blocks (at DSDT.dsl lines 2572, 2842, 4118, 4388) contain only `Name (_ADR, ...)` and `Name (_DSD, ...)` — **no `_HID` at all**. `grep "HISI00"` in DSDT/SSDTs returns nothing; `"local-mac-address"` is absent from DSDT.
- Therefore `GetDeviceInfo` is never reached, `_DSD` is never processed (`[x29+0x64]` stays 0 so `_DSD` falls to the `_ADR` branch at `0x1044/0x10f8`), and the driver only prints its banner and exits successfully. Static SAS addresses in DSDT remain hard-coded (e.g., `Package (0x08){0x50, One, 0x88, 0x20, 0x16, Zero, Zero, Zero}` / `...0x02` / `...0x03` for the four SAS instances).

#### BUG-E2 (High confidence, Medium impact): Even if matched, only the first byte of `sas-addr` is written
- The byte loop at `0xbb0-0xc2c` requires each package element to expose GetOption(index=1) as DataType 4 (UINT8) and then calls `SetOption(child,1,&buf[i],1)`; on any GetOption/SetOption error it jumps to `0xc30` and stops (`tbnz x19,#0x3f,0xc30`).
- The DSDT raw AML for `sas-addr` package (found at DSDT.bin offset 0x2ab6 for first SAS, 0x2fd1, 0x41ec, 0x4708 for the others) is:
  `12 0e 08 0a 50 01 0a 88 0a 20 0a 16 00 00 00`
  = Package(8) with elements: `0a 50` (BytePrefix 0x50), **`01` (OneOp)**, `0a 88`, `0a 20`, `0a 16`, **`00` (ZeroOp)**, `00`, `00`.
- Element 0 is a BytePrefix; element 1 is `OneOp` (single AML opcode with no term1). `AmlParseOptionCommon`/`AmlParseOptionTerm` (AcpiTableDxe AmlOption.c logic) returns EFI_INVALID_PARAMETER for GetOption(OneOp, index=1) (no term1/opcode consumes whole buffer). Thus iteration 0 writes byte0 of SAS address, iteration 1 fails at `GetOption` and aborts the loop, leaving bytes 1..7 stale. The same holds for elements 5..7 (`ZeroOp`). So a device with valid _HID would get a partially patched address (first byte only). (If the property were encoded as a BCD/byte buffer rather than Package, behavior would differ, but current DSDT encoding triggers this.)
- Also allocation 0x1e is only 30 bytes; no alignment issue; `GetSasAddress` returns 8; `local-mac-address` 6.

#### BUG-E3 (High confidence, Low-Medium): Wrong protocol handle in callback?
- `0x5e8` LocateProtocol uses GUID at `0x6440` = `ffe06bdd-...` = **gEfiAcpiTableProtocolGuid**, not AcpiSdt; it only uses this result as a prerequisite/error check and then `0x12e8` locates `gEfiAcpiSdtProtocolGuid` itself. Harmless if AcpiTableProtocol present (it is), otherwise it skips DSDT update. Unverified if a separate callback protocol is intended.

---

## 5. AcpiTableDxe (9622e42c) — checksum and installation semantics

- `InstallAcpiTable` is at `0x1918`:
  - validates non-null arguments and `Table->Length == AcpiTableBufferSize` (`0x1940-0x1950`: returns 0x8000000000000002 on mismatch at `0x1a08-0x1a0c`).
  - copies table via `0x59f8` (`AllocateCopyPool`), sets `*TableKey=0` (`0x19a4`), calls `AddTableToList` at `0x11b0` with `w2=1` (Checksum=TRUE), `w3=version`, `x4=TableKey` (`0x19b0-0x19bc`).
  - if success calls `PublishTables 0x1018`, frees copy, and if `PcdInstallAcpiSdtProtocol` calls `SdtNotifyAcpiList 0x2440`.
- `AddTableToList 0x11b0`:
  - allocates page-rounded buffer via `gBS->AllocatePages` (signatures "UEFI"/"FACS" use EfiACPIMemoryNVS 0xa at `0x12bc-0x12dc`, other tables EfiACPIReclaimMemory 9 at `0x12e0-0x12f4`), copies table (`0x132c-0x1334`), allocates list node.
  - Signature switch: `"FACS"` at `0x1350/0x135c` -> case `0x1554` updates FADT Facs pointers and ends at `0x159c` (x22=0) **skipping own-table checksum**; `"DSDT"` -> case `0x1608` updates FADT Dsdt/XDsdt and falls to `0x16d8`; `"FACP"` -> case `0x1384` -> `0x16d8`; default `0x16e4`.
  - `0x16d8-0x16f8`: if Checksum flag `w25` nonzero, `ldr x0,[x20,#0x20]` (copied table buffer), `ldr w1,[x0,#4]`, `mov x2,#9`, `bl 0xa00`. `0xa00` = `AcpiPlatformChecksum(buf,len,checksumOffset)`: stores byte 0 at [buf+offset], sums all `len` bytes, stores `-sum` at [buf+offset] (`0xa00-0xa34`). This covers DSDT, FACP and all default signatures (GTDT/MCFG/SPCR/APIC/IORT/PCCT/SSDT/PPTT).
  - `0xf78` (`ChecksumCommonTables`) recomputes RSDT checksum (offset 8), XSDT (offset 8 and at +0x20), FADT1/FADT3 (offset 9), skipping FADT1 if version bit1 clear (`0xf90-0xff8`). Called at end of PublishTables / constructor.
- **Answer to Q7**: AcpiTableDxe **does recompute (not merely verify) the ACPI checksum at byte offset 9 for all installed description tables**, so the static zero-checksum FACP/GTDT/MCFG/SPCR/APIC and CppcInitDxe’s PCCT are fixed before OS even if the installing driver did not do it. FACS is explicitly excluded (correctly has no checksum field), so AcpiPlatform’s FACS byte-9 corruption survives. Note tables with checksum byte 0 in storage are *not* rejected; AddTableToList overwrites them with the computed checksum. RSDT/XSDT/FADT checksums are maintained separately by `0xf78`.

---

## 6. Other observations / caveats

- **MPAM**: no string, instruction, or ACPI table referencing MPAM exists in any extracted DXE PE, the decompressed DXE FV, the uncompressed PEI FV, or BL31/ATF (searched capstone mnemonics/op_str and ASCII/UTF-16 strings). The mainline-Linux MPAM patches (forcing `id_aa64pfr0_mpam()` false, skipping `__init_el2_mpam`, test_has_mpam false) cannot be explained by these ACPI/table DXE drivers; it points to CPU feature ID advertisement vs EL3/ATF MPAM enable/trap configuration outside this driver set (unverified beyond absence in firmware).
- **FACP flags**: `0x00300000` = HW_REDUCED_ACPI (bit20) + LOW_POWER_S0_IDLE_CAPABLE (bit21)? ARM boot flags at 0x81 = 0x0001 (PSCI compliant, no HVC). FADT Reset GAS all zero; FACS/DSDT pointers patched by AcpiTableDxe. SPCR interface type 3, 0x94080000, IRQ 0x8D, baud 7. GTDT platform watchdog at 0x9C200000/0x9C210000, IRQ 0x58, flags 1 (unverified whether watchdog is real/expected). MCFG base 0xD0000000.
- **Static zero checksums**: FACP/GTDT/MCFG/SPCR/APIC/PCCT all have checksum byte 0 and nonzero raw sum; fixed as above.
- **No SRAT/SLIT/PPTT in storage**; only dynamic PPTT from AcpiPptt, PCCT+selected SSDT from CppcInitDxe; no duplicate PPTT.
- **Windows 10 boot failure**: strongest ACPI-driver suspects are (1) AcpiPptt’s malformed PPTT (BUG-B1/B2/B4: disconnected root nodes, duplicate processor IDs, IS_THREAD on all CPUs, rev1 reserved flag bits, inconsistent L3), (2) CppcInitDxe risky EfiLoaderData/UC|RUNTIME 0x44000000 shared region and mismatched SSDT grouping, and (3) IORT SMMU table never published / SMMU disabled even if setup enabled. None can be proven to cause Windows bugcheck without hardware/boot logs; flag as high-priority verification targets.
- **Unverified items**: exact Windows PPTT validation behavior; whether T100 is single-socket (code forces socket0-only via 0x29c8, so socket-1 GICR shift-45 bug is latent); actual `PlatformGetCoreCount()` value on the user’s board (4 vs 8 -> runtime MADT 8 vs 16 CPUs); actual CppcInitDxe `0x45a4` global and `0x200a0fe8085` value -> selected SSDT class; actual hardware L3 geometry and whether 0x9038e030 PLL register values match cntfrq_el0 reference; whether the board’s DSDT differs from the storage DSDT after any other patch (UpdateDsdt reads installed DSDT, which is the GNVS-patched copy); whether DSDT `_HID` devices are added dynamically elsewhere (no other driver string matched HISI00C1/C2/0162 in extracted PEs—verify with full-tree grep if needed).
- **Evidence files**: Full linear disassemblies are in `/tmp/opencode/hi1620/scratch_b/{AcpiPlatform_cb933912_t16_3c,CppcInitDxe_5f5439b1_t16_18,AcpiPptt_65766562_t16_3c,AcpiPlatform_e0829681_t16_4c,AcpiTableDxe_9622e42c_t16_18}.full.s`; PPTT simulation/analysis was scripted in scratch (not saved as a deliverable). Original BIOS untouched.
