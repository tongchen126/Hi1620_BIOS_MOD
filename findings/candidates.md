# Candidate findings (to be independently verified)

## From Finder C (findings_C.md)
- C1 [Linux boot, HIGH] BL31/TF-A v1.4 never writes MPAM3_EL3 (MPAMEN=0/TRAPLOWER=1 reset), CPU advertises MPAM -> Linux >=6.13 MPAM sysreg access traps to EL3 -> boot hang/oops; user's patches bypass.
- C2 [Windows boot, HIGH] PCCT malformed (Reserved=0xcb, PlatformInterrupt=0xffffffff, GAS access width=1, Doorbell/Ack at 0x202010008, BaseAddress runtime 0x44000000 EfiLoaderData) -> Windows MEMORY_MANAGEMENT bugcheck; remove PCCT works.
- C3 [Windows boot, HIGH] DSDT RTC0 (`\_SB.I2C4.RTC0`) has only _CID RX8900, no _HID/_ADR -> Windows ACPI_BIOS_ERROR 0xA5 param 0x0D; SSDT _HID fixes.
- C4 [non-blocker, HIGH] Static template defects fixed at runtime: FADT pointers/checksums via AcpiTableDxe+AcpiPlatform; MADT rebuilt by UpdateMadtInfo/UpdateMadt_ITS to 4/8 GICC, GICR 0xaa100000+core<<18, GICD 0xaa000000, single ITS id0; GNVS patched; IORT1 (SMMU) rejected, IORT2 installed; static zero checksums fixed on install.
- C5 [risk, HIGH installed] Duplicate PPTT: 36-byte stub in storage installed by AcpiPlatform + full PPTT generated/installed by AcpiPptt (no uninstall).
- C6 [anomaly] SSDT _CPC for 128 CPUs, _PSD.NumProcessors 24/32; CppcInitDxe selects by core count config (16/24/32?) but D920S10 4/8 cores; DSDT defines 256 CPU devices vs 4/8 MADT GICC.
- C7 [Linux hang, HIGH] 4 DDRC HISI0233 devices always exposed regardless of online channels -> hisi_ddrc_pmu probe reads offline DDRC VERSION -> hang (openSUSE 1200919). Not Windows blocker.
- C8 [optional] No DBG2 (SPCR present, PL011 0x94080000 GSIV141); debug only.
- C9 [Win11 24H2+] FEAT_LRCPC absent (ID_AA64ISAR1_EL1=0x11001) + MPAM; not Win10.
- C10 [note] Runtime GICD version still 4 (GICv4).

## From Finder A2 (findings_A2.md)
- A2-1 [Linux hang, HIGH] DDR0..3 all present no _STA; DDR2/DDR3 offline on D920S10 -> hisi_ddrc_pmu read DDRC_VERSION hang (same as C7).
- A2-2 [HIGH] DSDT `_SB.UART` PNP0501 bogus QWordMemory base 0x00000003F00003F8 (x86 COM1 typo), clock-frequency 1.8432MHz, IRQ 0x1E4; risk 8250_pnp/Windows serial abort; real serial is COM0 ARMH0011 0x94080000.
- A2-3 [Windows, HIGH] RTC0 no _HID/_ADR/_UID, only _CID "RX8900" (6-char invalid) (same as C3).
- A2-4 [HIGH/MED] DSDT 256 present ACPI0007 CPU devices UID 0..255 vs MADT 96 vs SSDT _CPC 128; 160 extra processors no MADT entry violate Windows requirement; Linux rejects cleanly.
- A2-5 [MEDIUM] All 14 PMU nodes hardcode scl-id=3 while MADT SCCLs aff2=1,3,5,7; only one SCCL described; PMU association missing/wrong. (Note: runtime MADT rebuilt to 4/8 cores maybe includes aff2? verify).
- A2-6 [MEDIUM] L306/L307 & MB36/MB37 gated by runtime PGIF==0x55 only; if PGIF!=0x55 nonexistent L3C probed -> L3C_VERSION read hang; PSTA duplicated at root.
- A2-7 [MEDIUM/LOW] SSDT1/2 alternatives: CppcInitDxe selects by OEM rev vs computed cores (0x18/0x20/0x10); SSDT1 24 CPUs/domain matches MADT; SSDT2 32 misalign; 16-core config installs no SSDT at all though PCCT installed. _CPC format valid.
- A2-8 [MEDIUM] TPM only _CID "SMO0768", no _HID, _ADR=0, SPI DeviceSelection=8 vs SPI0 num-cs=1; mainline spi-hisi-kunpeng matches HISI03E1 not HISI0333; TPM unusable.
- A2-9 [LOW-MED] 9 devices with both _HID and _ADR (GPO0,I2C0-4,NAD,EMMC,SPI0); PRTA no HID/CID; spec violation.
- A2-10 [MEDIUM] 14 MB30..MB3D HISI0152 identical _CRS 0xA8080000-0xA808FFFF, num-pins=1, overlapping; Linux irq-mbigen works if enabled+IORT; Windows no driver.
- A2-11 [MEDIUM-HIGH] CppcInitDxe allocates CPPC/PCC SRAM 0x44000000 as EfiLoaderData (MemoryType=2), not ACPI NVS/Reserved; OS may reuse -> corruption.
- A2-12 [MEDIUM] PCCT anomalies (same as C2); doorbell/ack inside SCMI MMIO 0x202010008; Flags=0.
- A2-13 [LOW] SAS _DSM missing return; HPE0/RDE0 _DSM returns integer 0 for func 0; RDE0 Arg2 inconsistency; _OSC Else CDW1 before CreateDWordField; _SB._INI raw MMIO.
- Verified benign: GNVS placeholder patched runtime; SSDT1/2 not both installed; _CPC valid; UID 0..95 consistent; HHA idx-id fallback; MBIGEN IRQ path valid; PCI bridge windows non-overlapping.

## From Finder A (findings_A.md)
- A1 [Windows CRITICAL] PCCT malformed: Reserved@0x28=0xcb, PlatformInterrupt@0x32=0xffffffff, doorbell GAS AccessWidth=1 with BitWidth=32, static BaseAddress=0->runtime 0x44000000; Windows removal required (same as C2/A2-12).
- A2 [HIGH runtime reliability] PCCT shared mem 0x44000000-0x4400FFFF allocated EfiLoaderData -> Linux memblock usable RAM, can be overwritten -> PCC/CPPC corruption (same as A2-11).
- A3 [static CRITICAL masked] Static MADT 2560 zero bytes -> Linux acpi_parse_entries_array returns -EINVAL on zero length; gic_acpi_count_gicr_regions/acpi_validate_gic_table fail if raw table reaches OS. Masked by runtime UpdateMadtInfo/UpdateMadt_ITS.
- A4 [static MEDIUM masked] Static GICR base CPUs 48-95 set bit46 instead of bit45 (0x4000ae100000 vs expected 0x2000aa100000); runtime rebuild overwrites.
- A5 [static MEDIUM masked; GICv4 speculative] Static MADT stale: GICD 0xae000000 vs runtime 0xaa000000; GICV/GICH 0 vs runtime 0x9b020000/0x9b010000; 4 ITS vs runtime 1; MPIDR aff2=1/3/5/7 vs runtime aff2=0x18/0x19; 96 GICCs vs DSDT256/SSDT128; GICD Version=4 survives runtime -> speculative Windows 10 GICv4 incompatibility.
- A6 [LOW confirmed] AcpiPlatform checksum helper zeroes byte 9 of FACS -> HardwareSignature 0xa152 becomes 0xa14f (FACS has no checksum field; byte9 inside HardwareSignature).
- A7 [LOW static; runtime filtered] IORT1 structurally invalid: SEC0 mapping OutputReference=0x138 (inside SMMU node mapping, not node start); named components SEC0/MB5E/MBI4 absent in DSDT, RDE0 path wrong, IORT2 omits POE0. IORT1 rejected at runtime, IORT2 installed.
- A8 [LOW spec] GTDT: all 4 timer flags=0x6 (level active-low always-on; expected active-high 0x4); SBSA watchdog flags=0x1 (edge; WS0 is level high). Linux tolerates timer polarity; watchdog IRQ may be wrong.
- A9 [LOW] PCCT doorbell inside SCMI HISI0351 _CRS 0x202010000-0x20201FFFF; no mainline SCMI driver; AccessWidth=1 vs BitWidth=32.
- A10 [LOW] CppcInitDxe w19=0x10 (16-core) config has no matching SSDT -> no _CPC; SSDT _PSD NumProcessors 32 vs 8 present.
- Verified clean: static checksums fixed, FACP valid, MCFG valid, SPCR valid, IORT2 valid, PCCT/_CPC offsets consistent, UIDs match.

## From Finder B (findings_B.md; agent final message errored but report file complete)
- B-flow: AcpiPlatform installs 9 tables from FV file 7e374e25; CppcInitDxe installs PCCT+selected SSDT from bdd079a1; AcpiTableDxe recomputes checksums (byte 9) for all tables; FADT pointers filled; FACS excluded from AcpiTableDxe checksum but AcpiPlatform corrupts FACS byte9.
- B1 [HIGH Windows/Linux topology suspect] AcpiPptt PPTT generation: core-node parent array index bug (store D[(P<<3)|R] vs read D[P+R]) -> all core nodes Parent=0, disconnected socket/SCCL/cluster nodes, L3 unreachable, duplicate ACPI Processor IDs (core node and leaf node both ID_VALID same UID), IS_THREAD flag set on every leaf, rev1 header with rev2 bits (0x1e), L3 geometry inconsistent (32MB vs 2048*15*128B), E-array collision for >2 clusters.
- B2 [CONFLICT with C5/A5] No duplicate PPTT: static PPTT at 0x4ce5c0 is inside AcpiPptt .data (template 0x6748), not installed; only dynamic PPTT installed once at ReadyToBoot. Need verify.
- B3 [HIGH] CppcInitDxe allocates 0x44000000 64KB as EfiLoaderData (type 2) with GCD add capabilities UC|RUNTIME; patches PCCT base 0x44000000/len 0x10000; no memory type change; OS may reuse -> PCC/CPPC corruption.
- B4 [MEDIUM-HIGH] CppcInitDxe SSDT selection: target 0x18 (24) or 0x20 (32), possibly 0x10 (16) with no matching SSDT; on runtime MADT actual CPUs 0..7/15 all fall in group0 of either SSDT (24/32 group), sharing one PCC region; mismatch.
- B5 [selection detail] UpdateMadtInfo: 0x29c8(0) true, 0x29c8(1) false -> only socket0; calls 0x14f0 twice per socket (scc=1 and 3); PlatformGetCoreCount returns 4 or 8 -> 8 or 16 GICC entries total (CONFLICT with A/C saying 4 or 8 GICCs). Need verify exact.
- B6 [IORT] UpdateIort rejects any IORT with SMMU nodes unconditionally (not conditional on SmmuEnable; upstream SelectIort collapsed); IORT1 rejected, IORT2 installed; clears SmmuEnable byte at 0x200a0fe8084; UpdateSMMU proximity code unreachable. GNVS SMMU byte retains original value -> possible DSDT _DSM inconsistency.
- B7 [UpdateDsdt] e0829681 UpdateDsdt MAC/SAS patch is no-op on actual DSDT (requires _HID HISI00C1/C2/0162 and device name ETHn/SASn; actual SAS0/1 have no _HID, no local-mac-address; no ETH devices). Even if matched, sas-addr package contains OneOp/ZeroOp so only first byte writes before GetOption fails.
- B8 [FACS value conflict] FACS HardwareSignature byte9 becomes 0x4f -> value 0x00004f52 (B) vs A said 0xa14f; verify.
- B9 [UpdateMadt_ITS] unconditional length -= 0x3c (3 ITS entries) without parsing; keeps ITS0 only; intentional for this table set.
- B10 [GNVS] AcpiPlatform patches DSDT GNVS address (low32) + length 0x1000; risk truncation if pool >4GB.
- B11 [AcpiPptt cap/error] zero-length MADT substructure logs error then installs partial PPTT; 0x640 OOM return ignored; 0x8000 buffer okay <=128 CPUs.
- B12 [SRAT/SLIT] absent tables; SRAT/SLIT update code dead; potential bugs only if present.
- B13 [MPAM] no MPAM refs in UEFI; consistent with C1.
