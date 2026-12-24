# Findings A: Static ACPI tables (FACP/FACS, GTDT, MCFG, SPCR, PCCT, IORT, MADT/APIC)

Analyst: Finder Agent A. Sources: `/tmp/opencode/hi1620/acpi/*.bin`, `/tmp/opencode/hi1620/nested_full.fv`,
disassembly of `AcpiPlatform_cb933912` (GUID cb933912…) and `CppcInitDxe_5f5439b1`, ACPICA
actbl*.h, Linux `lib/fw_table.c`, `drivers/irqchip/irq-gic-v3.c`, `drivers/mailbox/pcc.c`,
`drivers/acpi/arm64/gtdt.c`, `drivers/acpi/cppc_acpi.c`, `arch/arm64/kernel/efi.c`, EDK2
`AcpiTableDxe/AcpiTableProtocol.c`, plus external d920s10 fixer (`github.com/dixyes/d920s10`).

**Important context:** most tables in the FV are **unchecksummed templates** that are patched before
installation:
* `AcpiPlatform` (cb933912) reads the FV file 7e374e25 (FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT,
  IORT1, IORT2), pre-processes each table via function `0x1ba8`, computes the table checksum
  (helper `0x7c8`: zero byte 9, `CheckSum8` via `0x2f08`, store at +9), and installs it.
* `AcpiTableDxe` also checksums every non-FACS table on `InstallAcpiTable` and fills FADT
  `FirmwareCtrl`/`Dsdt`/`XDsdt` when FACS/DSDT are installed.
* `CppcInitDxe` reads the FV file bdd079a1 (PCCT, SSDT1, SSDT2), patches PCCT BaseAddress/Length,
  selects one SSDT by OEM revision (SSDT1 rev 0x18=24, SSDT2 rev 0x20=32), zeroes its OEM
  revision, checksums and installs.
* `AcpiPlatform` rewrites MADT GICCs/GICD/ITS in place (`UpdateMadtInfo` 0x1818,
  `UpdateMadt_ITS` 0x1ab0) and rejects IORT1, installing only IORT2.

So "checksum byte = 0 / nonzero sum" in the static blobs is **not** a runtime bug, and several static
MADT/IORT/PCCT anomalies are masked or partially masked.  Details are given per finding.

---

## Finding 1 (CRITICAL / likely Windows 10 boot blocker): PCCT table is malformed (Reserved=0xcb, PlatformInterrupt=0xffffffff, doorbell GAS AccessWidth=1, BaseAddress=0 in static image)

**Severity:** Critical for Windows boot (externally confirmed that removing PCCT is required for
this board); Medium/High for Linux (Linux tolerates most of the fields, but the table is
spec-invalid and its shared memory has a separate reservation bug, Finding 2).

**Exact evidence (`PCCT.bin`, length 0x8A=138, rev 1, checksum 0 in static storage):**
```
offset  field (ACPI 6.x struct acpi_table_pcct / acpi_pcct_hw_reduced_type2)   value
0x024   Flags (u32)                                                            0x00000000
0x028   Reserved (u64)                                                         0x00000000000000cb  <-- MUST BE 0
0x030   subtable Type=0x02 (HW-reduced type 2), Length=0x5a (90)               0x02 0x5a
0x032   PlatformInterrupt (u32)                                                0xffffffff          <-- invalid GSI
0x036   Flags (u8) / Reserved (u8)                                             0x00 / 0x00
0x038   BaseAddress (u64)                                                      0x0  (patched to 0x44000000 at runtime)
0x040   Length (u64)                                                           0x10000
0x048   DoorbellRegister GAS: space=0, BitWidth=32, BitOffset=0, AccessWidth=1, Address=0x202010008
0x054   Doorbell PreserveMask (u64)                                            0x0
0x05c   Doorbell WriteMask (u64)                                               0x1
0x064   Latency(u32)=40, MaxAccessRate(u32)=0, MinTurnaroundTime(u16)=10
0x06e   PlatformAckRegister GAS: identical to Doorbell GAS (Address 0x202010008, AccessWidth=1)
0x07a   AckPreserveMask=0; 0x082 AckSetMask=1
```
Raw bytes of subtable header/base/doorbell:
`30: 02 5a ff ff ff ff 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 20 00 01 08 00 01 02 02 00 00 00`

**Runtime patching:** `CppcInitDxe` function `0xab0` (called at 0xbdc-0xbe0) sees signature "PCCT"
and writes `0x44000000` at table+0x38 and `0x10000` at table+0x40 (`0xadc..0xae8`), then
`0x808` recomputes the checksum before install.  The Reserved byte 0xcb, PlatformInterrupt
0xffffffff, AccessWidth=1 and ack register are **not** fixed.

**External corroboration:** `github.com/dixyes/d920s10` ("ACPI fix for D920S10 Windows/Linux boot"):
README says *"PCCT table is corrupt, removed"*; initial commit comment `// uninstall wrong pcct`;
`uinstall_pcct()` finds the installed PCCT via ACPI SDT protocol and `UninstallAcpiTable()`s it
(the older tool did this unconditionally; newer tool does it when SMBIOS reports one Type-4 entry,
i.e. D920S10).  This fixer is known to make Windows boot on D920S10, strongly implicating PCCT
corruption as a Windows boot blocker on this exact board.

**Mechanism / impact:**
* **Linux:** `acpi_pcc_probe()` only counts valid subspace types with
  `acpi_table_parse_entries_array(ACPI_SIG_PCCT, sizeof(acpi_table_pcct), ...)` (48-byte header,
  subtable at 0x30).  `pcc_mbox_probe()`: since PCCT header Flags bit0 (`ACPI_PCCT_DOORBELL`, really
  Platform-Interrupt flag) is 0, it sets `txdone_poll=true`, `txdone_irq=false`, therefore
  `pcc_parse_subspace_irq()` is **not** called and PlatformInterrupt=0xffffffff is ignored.
  `pcc_parse_subspace_db_reg()` uses `gas->bit_width` (32) and ignores `access_width=1`, maps 4
  bytes at 0x202010008.  BaseAddress 0x44000000/length 0x10000 are mapped on channel request.
  So Linux accepts the malformed table (reserved is ignored) and will try to use PCC for CPPC.
  The separate memory-reservation bug (Finding 2) can corrupt it later.
* **Windows:** Windows ARM64 ACPI/PCC parser is much stricter.  Likely failure points are the
  non-zero Reserved field (ACPI requires reserved bytes zero), the invalid PlatformInterrupt GSI
  0xffffffff (if parsed for type 2), and the inconsistent GAS AccessWidth=1 (byte) with
  BitWidth=32.  On D920S10, simply removing the PCCT makes Windows boot (dixyes fixer), so at least
  one of these fields breaks Windows ACPI/PCC initialization (bugcheck/ACPI_BIOS_ERROR or hang).

**Confidence:** Table corruption confirmed.  Exactly which field breaks Windows is likely
(Reserved/PlatformInterrupt most probable); needs a Windows test zeroing `Reserved` and
`PlatformInterrupt` one at a time.

**Remaining verification:** dump runtime PCCT after DXE to confirm BaseAddress=0x44000000 and
Reserved still 0xcb; test Windows with a corrected PCCT (Reserved=0, PlatformInterrupt=0 or valid
GSI, AccessWidth=3/DWord) instead of uninstalling.

---

## Finding 2 (HIGH for runtime reliability): PCCT shared memory (0x44000000, 64 KiB) is allocated as EfiLoaderData and left usable to the OS

**Severity:** High (silent corruption of PCC/CPPC shared memory possible); not necessarily a
boot-time stopper, could cause random hangs/crashes later.

**Exact evidence (`CppcInitDxe` function 0xc80, called from entry):**
```
0xc9c..0xca4  gDS->RemoveMemorySpace(0x44000000, 0x10000)
0xce4..0xcf4  gDS->AddMemorySpace(EfiGcdMemoryTypeSystemMemory=2, 0x44000000, 0x10000, 0xFFFFFFFFFFFFFFFF)
0xd2c..0xd48  gBS->AllocatePages(AllocateAddress=2, EfiLoaderData=2, 0x10 pages, &base=0x44000000)
0xd84..0xd8c  ZeroMem(0x44000000, 0x10000)
0xd90..0xda0  writes/reads MMIO 0x200a0f80330 ("CPPC SRAM(%x) Value is: 0x%lx")
0xdec..0xdf0  init_cppc_sram(0x44000000)  (function 0x698)
0xdf4         installs PCCT + selected SSDT
```
`init_cppc_sram` (0x698) writes signature `0x50434300` at 0x44000000, `0x10000` at +4
(command=0, status=1), then 128 blocks of 0x64 bytes starting at 0x44000008, ending 0x44003208.
PCCT BaseAddress is patched to 0x44000000 (length 0x10000).  The pages are never freed/retyped to
EfiACPIMemoryNVS/Runtime/Reserved.

**Mechanism / impact:**
* **Linux:** `drivers/firmware/efi/efi-init.c:is_usable_memory()` treats `EFI_LOADER_DATA` as
  usable System RAM (if `EFI_MEMORY_WB`); its `reserve_regions()` calls
  `early_init_dt_add_memory_arch()` and only reserves `EFI_ACPI_RECLAIM_MEMORY` (not LoaderData).
  The buddy allocator can therefore hand out 0x44000000-0x4400FFFF for normal kernel/page use
  while `cppc_acpi.c`/`pcc.c` directly reads/writes the same physical memory via
  `acpi_os_ioremap`/`GET_PCC_VADDR(shmem+8+offset)`.  Any allocation there destroys PCC status
  and CPPC registers, causing `check_pcc_chan()` timeouts, `-EIO`, CPUfreq failures or memory
  corruption.  Linux does not reserve PCCT pointed-to shared memory anywhere.
* **Windows:** Windows likewise treats EfiLoaderData as reclaimable after ExitBootServices; the
  same region can be reused, breaking PCC/CPPC (or the Windows PCC driver itself if it validates
  the region).
* Static PCCT has BaseAddress=0; if CppcInitDxe allocation/installation fails, the installed PCCT
  would point at physical 0 (worse).  (However when CppcInitDxe succeeds, base is 0x44000000.)

**Confidence:** Likely/confirmed from code; exact runtime effect needs hardware memmap check.

**Remaining verification:** dump UEFI memory map on board (`dmesg | grep -i efi`, `/proc/iomem`,
`efi=debug`) and check whether 0x44000000-0x4400FFFF is reported EfiLoaderData and eventually
allocated by Linux; test if adding a memblock/ACPI NVS reservation fixes stability.

---

## Finding 3 (CRITICAL if static MADT were used directly; MASKED at runtime): MADT has a 2560-byte zero-length run causing Linux MADT parsing to fail with -EINVAL

**Severity:** Critical for raw/static MADT; currently mitigated by `AcpiPlatform` rewriting the
MADT at boot.  Worth fixing in the template/build tool.

**Exact evidence (`APIC.bin`, length 0x2894=10388, rev 4):**
* Header 0x00..0x2b; 96 valid GICC entries (type 0x0B, len 0x50=80) from 0x002C through 0x1E2B
  (UIDs 0..95).
* **0x1E2C..0x282B = 0x0A00 = 2560 zero bytes** (exactly 32 × 80-byte placeholder slots).
* GICD entry @0x282C: `0c 18 00 00 00 00 00 00 00 00 00 ae 00 00 00 00 00 00 00 00 04 00 00 00`
  (type 0x0C, len 0x18, GicId 0, BaseAddress 0xae000000, GSI base 0, Version=4).
* 4 ITS entries type 0x0F len 0x14: @0x2844 (transid 0, base 0x202100000),
  @0x2858 (transid 1, base 0x200202100000), @0x286C (transid 2, base 0x400202100000),
  @0x2880 (transid 3, base 0x600202100000).

**Linux parser behavior (verified current and old kernels):**
* Current `lib/fw_table.c:acpi_parse_entries_array()` (and older `drivers/acpi/tables.c` in
  v4.19/v5.4/v5.10/v6.1/v6.6) scans entries from table_size=44; after the 96 GICCs it reaches the
  zero entry (`entry->type=0, entry->length=0`) and executes:
  `pr_err("[APIC:0x0b] Invalid zero length\n"); return -EINVAL;`
  (the comment says this guard exists to avoid an infinite loop; without it old parsers would spin).
* Handlers for the preceding 96 GICCs are already called (so `acpi_parse_and_init_cpus()` ignores
  the return and still builds the cpu logical map), BUT callers that check the return fail:
  `drivers/irqchip/irq-gic-v3.c:gic_acpi_count_gicr_regions()` calls
  `acpi_table_parse_madt(ACPI_MADT_TYPE_GENERIC_INTERRUPT, gic_acpi_match_gicc, 0)`; return is
  -EINVAL (not >0), so `acpi_validate_gic_table()` returns false and neither `gic_v3` nor
  `gic_v4` IRQCHIP_ACPI_DECLARE probe succeeds -> no GIC/IRQ controller -> kernel hangs/fails
  early.  (`GENERIC_REDISTRIBUTOR` parse also returns -EINVAL.)
* **Windows:** a zero-length MADT subtable is invalid; Windows ACPI parser likely rejects the
  table / bugchecks (ACPI_BIOS_ERROR, 0xC4) or stops enumerating GIC/CPUs.  Speculative on exact
  bugcheck code.

**Runtime mitigation (confirmed in `AcpiPlatform` cb933912):**
* `0x1ba8` dispatches "APIC" to `0x1b18`.
* `0x1b18` calls `0x1818` (`UpdateMadtInfo`) then `0x1ab0` (`UpdateMadt_ITS`), returns 0.
* `UpdateMadtInfo` (0x1818): rewrites GICC entries starting at table+0x2C using
  `PlatformGetCoreCount()` (0x2188 returns 4 or 8 cores) and up to 2 sockets; each GICC is 0x50
  bytes (fields written: type=0x0b,len=0x50, cpuif/uid sequential, flags=1, perf=0x17,
  base=0x9b000000, gicv=0x9b020000, gich=0x9b010000, vgic=0x19, gicr, mpidr, spe=0x15).
  It then memmoves the old GICD+4 ITS block from 0x282C to the new end and updates table length
  (new length = 0x94 + count*0x50).  For an 8-core single-socket D920S10, count=8 -> GICCs occupy
  0x2C..0x2AB and the zero run is gone.
* `UpdateMadt_ITS` (0x1ab0) subtracts 0x3c (60 = 3 ITS × 20) from length, leaving only ITS0.

**Confidence:** Confirmed for Linux parser/static table; runtime mitigation confirmed in code.

**Remaining verification:** runtime `acpidump`/`/sys/firmware/acpi/tables/APIC` to confirm final
length and GICC count (likely 0x2d8 and 8 for 8-core); verify no path installs the raw table.

---

## Finding 4 (MEDIUM static-table bug; MASKED at runtime): GICC GICR base addresses for CPUs 48..95 set bit 46 instead of bit 45 (off-by-one socket address)

**Severity:** Medium in static template; no impact on D920S10 runtime because UpdateMadtInfo
overwrites GICC entries.  Would hang/fault on a socket-1 system if raw template were used.

**Exact evidence:**
* `APIC.bin` GICC entries (0x2C + n*0x50; GICR_BASE at entry+0x3C):
  * CPU0 (aff2=1): 0x00AE100000; CPU23: 0x00AE6C0000
  * CPU24 (aff2=3): 0x00AA100000; CPU47: 0x00AA6C0000
  * CPU48 @0x0F2C (aff2=5): gicr @0x0F68 = **0x4000AE100000**
  * CPU72 @0x16AC (aff2=7): gicr @0x16E8 = **0x4000AA100000**
* Socket-1 high offset in this platform is **1<<45 = 0x200000000000**, not 1<<46:
  * DSDT PCI1 (socket0) memory window 0x148800000..0x148FFFFFF; PCI7 (socket1) window
    0x200148800000..0x200148FFFFFF -> difference exactly 0x200000000000 (bit 45).
    PCI6 vs PCI0 window difference also 0x200000000000.
  * Runtime `AcpiPlatform` GICR lookup `0x39b0`: loads table at 0x9030 indexed by `(id & 3)`,
    adds `((id >> 2) & 3) << 45` (`0x2a28: lsl x0,x0,#0x2d`), plus 0x2100000 and
    cpu_index*0x40000.  For socket0 id=3: 0xa8000000+0x2100000 = 0xaa100000 (matches static
    aff2=3).  For socket1 id=7: 0xa8000000 + 0x200000000000 + 0x2100000 = **0x2000AA100000**.
    `UpdateMadtInfo` overwrites all GICC GICR bases, so runtime fixes the value.
  * The hardcoded address tables at 0x9030 (`[1]=0xac000000, [3]=0xa8000000, [5]=0x4000ac000000,
    [7]=0x4000a8000000`) also contain the bit-46 values at indices 5/7, but function 0x39b0 never
    reads indices 4..7 (it reconstructs with `<<45`).  Static MADT appears generated by direct
    indexing of those stale entries.
* Linux `irq-gic-v3.c:gic_acpi_parse_madt_gicc()` does `ioremap(gicc->gicr_base_address, size)`;
  a wrong bit-46 address would map non-existent device memory / fault when probing GICR.  Windows
  GIC driver would use the address for GICR as well.  (Masked on D920S10 single-socket.)

**Confidence:** Likely (static values inconsistent with DSDT and runtime formula; runtime masks).

**Remaining verification:** inspect registers/memory map for 0x4000_0000_0000; verify actual
hardware address for a 2-socket/4-socket config; confirm runtime APIC GICR values.

---

## Finding 5 (MEDIUM; static template vs runtime): MADT template fields are stale/inconsistent (GICD base, GICV/GICH, #ITS, MPIDR, CPU count) and are all overwritten at boot; only GICD Version=4 survives runtime

**Severity:** Medium as raw-table/spec inconsistency and Windows GIC-version risk; mostly masked
at runtime.

**Exact evidence (`APIC.bin` vs `AcpiPlatform` 0x1818/0x14f0/0x1ab0):**
1. **GICD BaseAddress:** static GICD @0x282C has BaseAddress @0x2834 = **0xAE000000** and
   Version @0x2840 = **0x04** (GICv4).  Runtime writes `0xAA000000` at table+0x282C+8
   (`0x1858: mov x0,#0xaa000000; 0x185c: str x0,[x20,#8]`, with x20=table+0x282c).  It moves the
   GICD+ITS block to the new GICC end.  GICD Version=4 is **not** changed.
2. **GICV/GICH:** static GICC gicv_base_address (entry+0x28) and gich_base_address (entry+0x30)
   are **0** for all 96 CPUs; runtime writes gicv=0x9B020000, gich=0x9B010000 (and base
   0x9B000000).  Static vgic_interrupt=0x19, perf=0x17, spe=0x15, flags=1 are repeated at runtime.
3. **ITS count:** static MADT contains 4 ITS entries (types 15, transids 0..3, bases above);
   IORT1/IORT2 ITS group node has `ItsCount=1, Identifiers[0]=0`.  Runtime `UpdateMadt_ITS`
   trims length by 60 bytes (removes ITS1..3), making MADT consistent with IORT ITS id 0.
   If static table were used unmodified, MADT would expose 4 ITS with IDs 1..3 that IORT never
   references and whose addresses 0x200202100000../0x600202100000 may not exist on a 1-socket board.
4. **MPIDR/topology:** static GICCs encode aff2=1,3,5,7 (24 CPUs each: aff1 0..5, aff0 0..3,
   96 entries).  Runtime `0x14f0` builds `mpidr = (w24<<19)|(cluster<<16)|(core<<8)`
   (0x1554 lsl #0x13, 0x1580, 0x1750); with socket base ids w3=3 and 7 this gives aff2 = 0x18/0x19
   (socket0) or 0x38/0x39 (socket1), aff1=0..3 (4 cores/cluster), aff0=0; PlatformGetCoreCount
   returns 4 or 8 cores per socket -> 1 or 2 clusters -> 4 or 8 GICC entries per socket.
   Static 96 GICC topology is therefore a completely different template (Kunpeng 920 has 4 cores
   per cluster and no SMT per public specs; static table has 4 aff0 levels per core).
5. **CPU counts:** DSDT defines 256 `ACPI0007` CPU devices UID 0..255; SSDT1/2 define `_CPC` for
   128 CPUs (UID 0..127); static MADT exposes 96 UIDs 0..95; runtime MADT exposes only
   PlatformGetCoreCount × sockets (4/8 per socket).  Linux ignores extra ACPI0007 devices
   (`acpi_get_phys_id`/`map_madt_entry` returns invalid -> `acpi_processor_add` fails/skips);
   Windows behavior for non-MADT processor devices unverified but likely similar.
6. **GICD Version=4 survives runtime:** static and runtime both give Version=4 (GICv4).  Linux
   supports it (`IRQCHIP_ACPI_DECLARE(gic_v4, ACPI_MADT_GIC_VERSION_V4, ...)`), but Windows 10
   inbox GIC driver may only accept GICv2/GICv3 (version 2/3); if so, Windows would fail to bind
   its GIC driver and not boot.  This is a high-value candidate for Windows 10 boot failure,
   speculative until verified against hardware PIDR2/Windows driver.
7. Static header MADT Address=0, Flags=0 (normal on ARM), checksum 0 in storage (fixed at install).

**Confidence:** Static-vs-runtime facts confirmed; Windows GICv4 incompatibility speculative.

**Remaining verification:** read GICD_PIDR2.ArchRev on hardware (v3 vs v4); test Windows with
MADT GICD Version byte changed to 3; capture runtime MADT (expect 8 GICC, 1 ITS, GICD base
0xaa000000, MPIDR aff2 0x18/0x19 on D920S10).

---

## Finding 6 (LOW; confirmed bug): AcpiPlatform corrupts FACS HardwareSignature by applying ACPI table checksum to offset 9

**Severity:** Low (no boot impact; affects FACS HardwareSignature used for S4/hardware-change
detection only; value remains deterministic across boots).

**Exact evidence:**
* `FACS.bin` (64 bytes): offset 8..11 HardwareSignature = `52 a1 00 00` = 0x0000A152; offset 9
  (0xA1) is **inside HardwareSignature** (FACS has no Checksum field).
* `AcpiPlatform` cb933912 table loop: at 0xA74 calls `0x1ba8(table)`; for signature "FACS"
  `0x1ba8` hits default `0x1e88` and returns 0 (not skipped).  At 0xAE0 calls checksum helper
  `0x7c8(table, length)`.  Helper: `strb wzr,[x0,#9]; bl 0x2f08 (CheckSum8 = -sum); strb w0,[x19,#9]`.
  With byte 9 zeroed, FACS sum = 0xB1 -> writes 0x4F at offset 9 -> HardwareSignature becomes
  0x0000A14F.
* AcpiTableDxe's FACS branch copies the corrupted 64-byte table and points FADT FirmwareCtrl at it
  (AcpiTableDxe does not checksum FACS itself).

**Impact:** Linux/Windows FACS HardwareSignature is corrupted (spec violation; S4 resume hardware
signature changed).  Not a boot blocker.  Fix: skip checksum helper for "FACS".

**Confidence:** Confirmed in code (no runtime dump needed; would show 0xa14f).

---

## Finding 7 (LOW-MEDIUM; confirmed static bug, not installed at runtime): IORT1 SEC0 ID mapping has invalid OutputReference 0x138 and bogus/absent named-component paths in IORT1/IORT2

**Severity:** Low at runtime because `AcpiPlatform` rejects IORT1 (SMMU enabled template) and installs
only IORT2; Medium as a firmware table defect if IORT1 were ever used.

**Exact evidence (`IORT1.bin`):**
* Header: NodeCount=25, NodeOffset=0x34, checksum valid.  Nodes: #0 ITS @0x34, #1..#4 SMMUv3
  @0x4c/0xcc/0x14c/0x1b8, #5 RC @0x224, #6..#21 named components, #22 SEC0 @0x6c0, #23 RDE0
  @0x714, #24 MB5E @0x768.
* Node #22 (`\_SB_.SEC0`) @0x6c0 len=0x54, mapping_offset=0x40 -> mapping @0x700:
  InputBase=0, IdCount=1, OutputBase=0x100, **OutputReference=0x138**, Flags=1 (single).
  0x138 is **not a node start**: Node #2 (SMMUv3) spans 0xcc..0x14b; 0x138 = 0xcc + 0x44 +
  2*0x14 = mapping #2 inside Node #2.  Node #3 starts at 0x14c.  IORT spec requires
  OutputReference to be a node offset from table start.  Linux `iort_node_map_platform_id()`
  would treat the fake node at 0x138 as type 0 (ITS group) and read garbage its_count/id.
* Named component paths that do not resolve in DSDT/SSDT: `\_SB_.SEC0` (IORT1 node22, IORT2
  node17) — no `Device (SEC0)` anywhere; `\_SB_.MB5E` (IORT1 node24) — absent; `\_SB_.MBI4`
  (IORT2 node19) — absent; `\_SB_.RDE0` (IORT1 node23, IORT2 node18) — DSDT has RDE0 only nested
  under PCI3/PCI9 P2P0 (`\_SB.PCI3.P2P0.RDE0`), not `\_SB.RDE0`.  IORT2 omits `\_SB_.POE0`
  (present in DSDT, enabled when STBO != 0x5A) and only has POE1.  Linux simply never matches
  these named components; Windows may log/ignore.
* Node lengths/padding: SEC0/RDE0 nodes are 84 bytes with 24 zero bytes between the null-terminated
  name and mapping_offset=0x40; legal padding but odd.
* IORT2 (`IORT2.bin`, len 0x590, checksum valid, NodeCount=20, NodeOffset=0x34) is structurally
  valid: ITS group id0; RC rev0 seg0 coherent (MemoryProperties=0x0100000000000001: CacheCoherency=1 + MemoryFlags MF_COHERENCY=1), ATS=0, 6 ID ranges
  (0..0x3fff, 0x7b00,0x7a00,0x7800,0x7c00,0x7400) mapping direct to ITS group 0x34 — these
  exactly match DSDT socket0 root bridges PCI0 (bus 0-0x3F) and PCI5/3/2/1/4 (0x74-0x7D),
  provided socket1 PCI6..PCIB are hidden by _STA when MPBF==0x55.
* **Runtime selection:** `AcpiPlatform` 0x1ba8("IORT") -> 0xef0.  It calls 0xe8c (requires one
  ITS group node), logs "Pangea, SMMU Byepass.", zeroes the OemConfig SmmuEnable byte, then calls
  0xe48 which scans for nodes of type 3/4 (SMMU/SMMUv3).  IORT1 has 4 SMMUv3 nodes -> 0xe48
  returns 1 -> x19=0x8000000000000015 -> returns error -> install loop at 0xaa0 (`cbnz x22,
  #0xb00`) frees/skips IORT1.  IORT2 has no SMMU nodes -> 0xe48 returns 0 -> accepted and
  installed.  Thus only IORT2 reaches the OS.

**Confidence:** Confirmed structural bug in IORT1; confirmed runtime rejection of IORT1 in code.

**Remaining verification:** runtime acpidump confirms only one IORT (IORT2); decide whether
SEC0/MB5E/MBI4/POE0 nodes should be added/fixed for other SKUs.

---

## Finding 8 (LOW; spec deviation): GTDT timer flags claim level/active-low (0x6) instead of level/active-high; SBSA watchdog flags claim edge (0x1) instead of level

**Severity:** Low spec deviation; Linux tolerates timer polarity; watchdog IRQ configuration could
be wrong.

**Exact evidence (`GTDT.bin`, rev2 len 0x7c):**
```
0x030 SecureEl1Interrupt=0x1d(29), 0x034 SecureEl1Flags=0x6
0x038 NonSecureEl1Interrupt=0x1e(30), 0x03c NonSecureEl1Flags=0x6
0x040 VirtualTimerInterrupt=0x1b(27), 0x044 VirtualTimerFlags=0x6
0x048 NonSecureEl2Interrupt=0x1a(26), 0x04c NonSecureEl2Flags=0x6
0x058 PlatformTimerCount=1, 0x05c PlatformTimerOffset=0x60
0x060 watchdog: type=1 len=0x1c res=0, Refresh=0x9c210000, Control=0x9c200000,
      TimerInterrupt=0x58(88), TimerFlags=0x1 (at 0x078)
```
Flag bits (ACPI GTDT): bit0 Interrupt Mode (0=level, 1=edge), bit1 Interrupt Polarity
(0=active high, 1=active low), bit2 AlwaysOn (timer) / Secure (watchdog).
* Timer flags 0x6 = level, **active-low**, always-on.  ARM generic timer PPIs are level-sensitive
  active-high; expected 0x4.  Linux `drivers/acpi/arm64/gtdt.c:map_gt_gsi()` translates bit1 to
  `ACPI_ACTIVE_LOW` -> `IRQ_TYPE_LEVEL_LOW` stored on PPI irq descriptors (gic_configure_irq only
  uses the level/edge bit, so hardware is probably unaffected).  Windows may ignore or reject.
* Watchdog flags 0x1 = **edge**, active-high, non-secure.  ARM SBSA generic watchdog WS0 is
  level-sensitive active-high (Linux DT binding uses IRQ_TYPE_LEVEL_HIGH; `gtdt_import_sbsa_gwdt`
  maps GSI 88 as EDGE_RISING with these flags).  If GIC SPI 88 is programmed edge-triggered while
  WS0 is a level line, the interrupt may be missed depending on line state/timing.  Linux
  `gic_set_type` permits EDGE_RISING for SPI; `sbsa_gwdt` may still fire once on assertion but
  this is a spec violation.  (Not boot critical; watchdog only.)
* CounterBlockAddress @0x24 = 0xFFFFFFFFFFFFFFFF and CounterReadBlockAddress @0x50 =
  0xFFFFFFFFFFFFFFFF: normal "not present"; Linux uses system-register counter.
* Platform timer offset/count and watchdog length are internally consistent (0x60+0x1c=0x7c).

**Confidence:** Confirmed field values and spec-bit decoding; practical impact medium-low /
speculative for Windows/watchdog.

---

## Finding 9 (LOW / speculative): PCCT shared memory doorbell is inside DSDT SCMI device _CRS and uses byte AccessWidth; SCMI/PCC may share hardware

* PCCT Doorbell GAS Address 0x202010008 lies inside `\_SB.SCMI` (`HISI0351`) `_CRS`
  0x202010000..0x20201FFFF (DSDT lines ~6509-6540), which has IRQ 0x1D8 and _DSD mailbox-num=8,
  mailbox-size=0x40.  If a future SCMI driver binds HISI0351, it could race with PCC doorbell.
  Currently no mainline HISI0351 driver identified; not a boot blocker.
* Doorbell/Ack GAS have `AccessWidth=1 (byte)` while `BitWidth=32`; Linux mailbox/pcc ignores
  access_width and uses bit_width=32 (readl/writel), so Linux works; Windows may use AccessWidth
  or validate it.
* Ack register is identical to doorbell (same address/preserve0/set1); only used if platform
  interrupt enabled (it is not, Flags bit0=0).

---

## Finding 10 (LOW / speculative): CppcInitDxe SSDT selection can pick target 0x10 (16) for which no SSDT exists; _PSD NumProcessors can exceed present CPUs

* `CppcInitDxe` function 0x988 computes OEM revision target w19:
  case global[0x45a4]!=0: reads platform byte; if nonzero -> w19=0x18 (24); else reads byte at
  0x200a0fe8085: 1 -> 0x20 (32), 0 -> 0x18 (24), other -> **0x10 (16)**.
  case global[0x45a4]==0: byte at 0x200a0fe8085 ==1 -> 0x20, else 0x18.
  It then compares [SSDT+0x18] (OEM revision) to w19; only tables with matching revision are
  installed (SSDT1 rev=0x18, SSDT2 rev=0x20; there is no SSDT with rev 0x10).
  On a config yielding w19=0x10, **neither** SSDT is installed -> no `_CPC`/`_PSD` at all (Linux
  CPUfreq/CPPC absent).  Verify whether 4-core/other SKU can hit 0x10.
* SSDT2 defines `_CPC` for 128 CPUs in four groups of 32 sharing PCC register offsets
  0x00..0x40, 0x64..0xa4, 0xc8..0x108, 0x12c..0x16c; each `_PSD` declares 5 entries
  {5,0,domain,0xFD,0x20} (domain 0..3, 32 processors).  On D920S10 runtime MADT exposes 8 CPUs
  (2 clusters × 4 cores), all in domain 0; `_PSD` claims 32 processors.  Linux
  `acpi_get_psd_map()` does not validate NumProcessors against possible CPUs (it builds shared
  map from matching domain among present CPUs); Windows may care.
* SSDT1 (OEM rev 0x18=24) has 6 groups of 24 (`_PSD` NumProcessors=24; last group only 8 CPUs
  120..127); used only if target 24.
* `_CPC` register offsets all fit PCCT Length 0x10000 (max offset SSDT1 0x234, SSDT2 0x16c);
  AccessWidth field = 0 -> PCC subspace id 0, matching the single PCCT subspace.  PCC addresses
  are offsets into PCC shared memory after the 8-byte header (`GET_PCC_VADDR = shmem+8+addr`),
  matching CppcInitDxe block initialization at 0x44000008 + n*0x64.  No offset/length mismatch.

**Confidence:** Code paths confirmed; SKU reachability and Windows impact speculative.

---

## Verified non-bugs / clean items

* **Checksums in static blobs (FACP/GTDT/MCFG/SPCR/APIC/PCCT byte9=0, nonzero sum):** Not a runtime
  bug.  `AcpiPlatform` 0x7c8 recomputes every FV table checksum before install (including on
  tables it patched); `CppcInitDxe` 0x808 recomputes PCCT/SSDT; `AcpiTableDxe:AddTableToList` also
  computes checksums on `InstallAcpiTable` (called with Checksum=TRUE) and re-checksums FADT after
  filling FACS/DSDT pointers.  Only FACS's non-checksum byte 9 is harmed (Finding 6).
* **FACP (276 bytes, rev 6, minor 2):**
  * Facs=0, Dsdt=0, XFacs=0, XDsdt=0 in template, filled by AcpiTableDxe (FirmwareCtrl low32
    because FACS allocated <4GB, X_FIRMWARE_CTRL zeroed; Dsdt + XDsdt both set by EDK2 standard
    behavior).
  * Flags @0x70 = 0x00300000 = ACPI_FADT_HW_REDUCED (bit20) | ACPI_FADT_LOW_POWER_S0 (bit21).
  * ArmBootFlags @0x81 = 1 = PSCI_COMPLIANT, PSCI_USE_HVC=0 (SMC conduit).  MinorRevision @0x83=2.
  * All PM1/PM2/GPE/Sleep registers zero (HW reduced); ResetReg zero/ResetValue 0 (PSCI reset
    used); BootFlags=0; PreferredProfile=1 (desktop).  Valid for ARM64 Linux; Windows PSCI/HW
    reduced matches.
* **FACS (64 bytes, version 2):** Length/version/XFirmwareWakingVector/OspmFlags reserved all
  zero/valid; only HardwareSignature byte9 corrupted at runtime (Finding 6).
* **MCFG (60 bytes, rev1):** One allocation: address 0xD0000000, segment 0, start bus 0,
  end bus 0xFF, reserved 0.  Covers all 12 PNP0A08 root bridges in DSDT (_SEG=0, bus ranges
  0x00-0x3F, 0x74-0x7D for socket0 and 0x80-0xBD for socket1 (hidden when MPBF==0x55)).  ECAM
  region 0xD0000000-0xDFFFFFFF does not overlap DSDT PCI0 window 0xE0000000-0xEFFEFFFF or PCI6
  0xF0000000-0xFFFEFFFF.  No _CBA needed.  Appears valid.
* **SPCR (80 bytes, rev2):** InterfaceType=0x03 = ACPI_DBG2_ARM_PL011, matching DSDT COM0
  `_HID "ARMH0011"` (PL011); GAS space=0, BitWidth=32, BitOffset=0, AccessWidth=3 (DWORD),
  Address 0x94080000; InterruptType=0x08 (ARMH GIC), PcInterrupt=0, GSI=0x8D=141; Baud=7
  (115200), 8n1, flow none, Terminal=3 (ANSI); PCI fields absent.  Matches DSDT COM0
  (`Memory32Fixed 0x94080000/0x1000`, IRQ 141 level high).  Linux `spcr.c` yields
  `pl011,mmio32,0x94080000,115200`.
* **IORT2:** Structurally valid (node lengths sum to 0x590; checksum valid; ITS id0 matches
  runtime MADT ITS0; RC ID ranges match socket0 host bridges; named component mappings are valid
  single mappings; SEC0/RDE0 padding zeros).  Installed at runtime (IORT1 skipped).
* **PCCT vs _CPC offsets:** `_CPC` PCC offsets 0x0..0x234 are within PCCT Length 0x10000 and
  subspace id 0 (GAS AccessWidth=0) matches single PCCT subspace index 0; no out-of-bounds.
* **CPU UID mapping:** DSDT CPU0..C255 `_UID` 0..255 sequential; SSDT scopes `CPU0..CPU9`,
  `CP10..CP99`, `C100..C127` match UIDs 0..127 exactly.  Static MADT UIDs 0..95 match those names.
  (Runtime MADT UIDs 0..N-1 with N<=16; no namespace mismatch for present CPUs.)
* **Static IORT1/IORT2 both present in FV:** not both installed; AcpiPlatform's 0xef0 rejects
  IORT1 because it contains SMMU nodes (SMMU bypassed) and installs IORT2 only.

---

## Priority summary

1. **PCCT malformed** (Reserved=0xcb, PlatformInterrupt=0xffffffff, AccessWidth=1, static
   BaseAddress=0) — externally confirmed that removing PCCT is required for Windows boot on
   D920S10.  Highest-value finding for the "Windows 10 does not boot" question.
2. **PCCT shared memory 0x44000000 allocated as EfiLoaderData** (not reserved/NVS) — Linux
   memblock treats it as usable RAM; possible runtime corruption of PCC/CPPC.
3. **Static MADT zero-length run** — fatal to Linux GICv3 probe (returns -EINVAL) if raw table
   reaches OS; masked by AcpiPlatform UpdateMadtInfo/UpdateMadt_ITS.
4. **Static MADT GICR bit-46 for CPUs 48..95 / GICD base 0xae vs runtime 0xaa / GICV-GICH zero /
   4 ITS vs 1 ITS / stale MPIDR** — static template is stale; runtime rewrites all but GICD
   Version=4 (GICv4), a speculative Windows 10 GIC-driver incompatibility.
5. **IORT1 SEC0 invalid OutputReference 0x138** + nonexistent named-component paths (IORT1/IORT2)
   — IORT1 not installed at runtime, IORT2 installed.
6. **GTDT timer flags active-low (0x6) and SBSA watchdog edge (0x1) instead of level** — spec
   deviations, low practical impact on Linux.
7. **FACS HardwareSignature byte 9 overwritten with checksum 0x4f (0xa152 -> 0xa14f)** —
   confirmed low-severity runtime corruption by AcpiPlatform generic checksum helper.
8. **CppcInitDxe SSDT target 0x10 has no matching SSDT** / _PSD 32 processors vs 8 present —
   speculative/low.
