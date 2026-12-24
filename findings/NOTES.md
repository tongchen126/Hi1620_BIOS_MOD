# Hi1620 BIOS analysis workspace notes (read-only; do not modify original BIOS)

Original image: /mnt/wd18T_resources/tmp/hi1620/hi1620 (16 MiB, read-only, DO NOT MODIFY)
Board strings near 0xbf0000: Type2_Product="Kunpeng Desktop D920S10", BIOS "T100_2.0.0_B009" 2019.09.05, Huawei/ARM1620s/KunpengD920s.
Build path strings in ACPI tables: /home/huawei/CI_T100HQ/.../Hi1620sT100_HQ/.../Hi1620AcpiTables1620S/... (table set built for Hi1620s T100 HQ).

## Image layout (raw)
- 0x000000-0x010000: header/data; 0x001000/0x002000/0x003000/0x004000 contain 0x1000-ish blocks? (headers/table)
- 0x010000-0x030000: Hi1620 IMU firmware (FreeRTOS/OpenRTOS, built Sep 6 2019) -- duplicated exactly at 0x200000-0x230000
- 0x030000-0x200000: 0xFF
- 0x400000-0x440000: high-entropy compressed payload (unknown; maybe ACPI? check)
- 0x800000-0x8a0000: FV GUID 78e58c8c... (security core file, TE 520KB)
- 0x8a0000-0xb80000: FV GUID 78e58c8c... (PEI modules + GUIDed LZMA section -> nested DXE FV, decompressed 0xa5c540 bytes = nested_full.fv)
- 0xb80000-0xb90000: FV with FCE default variable data (2 files)
- 0xb90000-0xbc0000: ARM Trusted Firmware BL1/BL2/BL31 (v1.4(release):3eef59d-dirty, "Booting Trusted Firmware", "BL2: Failed to load BL33/BL31", P660/D06 platform strings)
- 0xbd0000-0xbf0000: FV GUID 8d2bf1ff... length 0x20000, contents look non-FFS/encrypted
- 0xbf0000-0xc00000: block with _FVH at +0x28 but zero header length; contains DMI strings "Type1_UUID=...", "Type2_Manufacturer=Huawei", "Type2_Product=Kunpeng Desktop D920S10"
- 0xc00000-0x1000000: mostly FF/zero with sparse data near 0xf0xxxx

## Extracted ACPI tables (from nested_full.fv freeform file at 0x4b6978 GUID 7e374e25-8e01-4fee-87f2-390c23c606cd, and 0x4d7160 GUID bdd079a1...)
Files in /tmp/opencode/hi1620/acpi:
- FACS.bin (0x4b6994), FACP.bin (0x4b6af8), GTDT.bin (0x4b6d1c), MCFG.bin (0x4b6ec0), SPCR.bin (0x4b7024), APIC.bin (0x4b7188, MADT), DSDT.bin (0x4b9b4c), IORT1.bin (0x4c08d8), IORT2.bin (0x4c1084), PCCT.bin (0x4d717c), SSDT1.bin (0x4d72e0, OEM rev 0x18), SSDT2.bin (0x4e5930, OEM rev 0x20).
- DSDT.dsl, SSDT1.dsl, SSDT2.dsl disassembled with iasl 20200925 (/tmp/opencode/hi1620/root/usr/bin/iasl)
- No static SRAT/SLIT/PPTT/XSDT/RSDP in storage (likely generated/updated at runtime by DXE drivers).
- Static FACP/GTDT/MCFG/SPCR/APIC/PCCT have checksum byte 0 and nonzero sum; DSDT/IORT/SSDT checksums valid.

## Initial observations (VERIFY, may be false leads)
- MADT: 96 GICC entries (type 0x0b, len 80, UID 0..95) then 2560 zero bytes (32*80) then GICD (type 0x0c) + 4 GIC ITS (type 0x0f) entries. GICC entries 48..95 have gicr_base with bit 46 set (0x4000ae100000.. / 0x4000aa100000..) vs 0..47 at 0xae100000../0xaa100000... 4 SCCLs: mpidr aff2=1,3,5,7, aff1 0..5, aff0 0..3 (96 cores). All gicc flags=1. gicv/gich=0. vgic irq 0x19, spe irq 0x15, perf gsiv 0x17. GICC base=0x9b000000.
- DSDT defines 256 CPU devices CPU0..C255 (_HID ACPI0007, _UID 0..255). SSDT1 & SSDT2 both define _CPC for 128 CPUs (CPU0..C127) with differing PCC addresses/OEM rev. CppcInitDxe has string "Select %d cores SSDT".
- DSDT PMU-ish devices: 8x L300-307 HISI0213 (L3C) scl-id=3 ccl-id=0..7; 4x DDR0-3 HISI0233 (DDRC) scl-id=3 ch-id=0..3; 2x HHA0-1 HISI0243 (HHA) scl-id=3; 14x MB30-MB3D HISI0152 (GPIO? interrupt parent with num-pins=1, all same MMIO 0xA8080000). Linux hisi_uncore_ddrc_pmu probes HISI0233 and reads DDRC_VERSION at probe -> if FW advertises non-existent DDRC blocks, synchronous abort/hang (openSUSE bug 1200919 said "FW advertises too many DDRC PMU blocks"). hisi driver's scl-id parsed from _DSD.
- IORT: two static tables; AcpiPlatform (GUID cb933912...) has strings "SmmuEnable=%x, return %r for Iort table.", "UpdateSRAT_ITS -> Socket = ...", "UpdateMadt_ITS -> Socket = ...", "UpdateMadtInfo", "UpdateSratGiccInfo.", "SRAT: Updating SRAT memory information.". Need reverse to see how MADT/SRAT/IORT/PPTT are modified at runtime.
- Second AcpiPlatform driver (GUID e0829681...) has "Updating Ethernet MAC and SAS address in ACPI DSDT..." / UpdateAcpiDsdtTable.
- AcpiPptt driver builds PPTT from MADT (strings: "Invalid MADT sub structure at 0x%x", "[Acpi PPTT] Level = ...").
- CppcInitDxe: strings "Select %d cores SSDT", "Remove CppcMemorySpace", "Add CppcMemorySpace failed", "allocation CPPC region", "CPPC SRAM(%x) Value is: 0x%lx", "Istall Cppc acpi table", "InstallAcpiTableForCppc".

## Kernel/userspace info
- openSUSE bug 1200919: "[Kunpeng 920] Wrong enumerated PMU nodes crashes kernel" - comments say disabling CONFIG_HISI_PMU / blacklisting hisi_ddrc_pmu fixes freeze; FW advertises too many DDRC PMU blocks. Linux commit ac4511c9364c (identifier sysfs) implicated.
- User says mainline Linux only boots with patches: (1) id_aa64pfr0_mpam() forced false in arch/arm64/include/asm/cpufeature.h; (2) skip MPAM init in arch/arm64/include/asm/el2_setup.h (.Linit_mpam b .Lskip_mpam); (3) test_has_mpam returns false in arch/arm64/kernel/cpufeature.c. Also Windows 10 does NOT boot on this board.
- Need find BIOS/firmware bugs that block mainline Linux and Windows 10. MPAM patch points to firmware/EL3 MPAM setup issue (MPAM ID advertised by CPU vs firmware enable/trap). Windows 10 ARM64 needs compliant ACPI (MADT/PPTT/PCCT/IORT/FADT/DSDT/CPC) -> look hard at ACPI anomalies + runtime ACPI driver bugs.

## Tooling/artifacts
- /tmp/opencode/hi1620/nested_full.fv : decompressed DXE FV (10.8MB) with 112 FFS files; FV at 0x4b6978 contains ACPI storage; 0x4d7160 contains PCCT+SSDTs.
- /tmp/opencode/hi1620/extracted/ : all PE/raw sections from nested FV named <Name>_<guid8>_t<type>_<off>.pe/raw ; index.json has mapping.
- /tmp/opencode/hi1620/tools/a64dis.py : AArch64 PE recursive-ish disassembler with literal-pool string annotations. Usage:
  python3 tools/a64dis.py file.pe --grep 'regex' --ctx 20
  python3 tools/a64dis.py file.pe --funcs
  python3 tools/a64dis.py file.pe --range 0x... 0x...
  (PE imagebase=0, VAs==file offsets for these EDK2 PEs; code in .text; literal pool qwords point to strings/data; strings annotated as STR:... or PTR:...)
- /tmp/opencode/linux/ : some fetched kernel files (hisi_uncore_ddrc_pmu.c, hisi_uncore_pmu.c, l3c, tables.c, cppc_acpi.c, acpi/arm64/iort.c, etc). Network works via cdn.jsdelivr.net / apt; raw.githubusercontent.com currently 429.
- python3 has capstone, uefi_firmware, lzma. iasl at /tmp/opencode/hi1620/root/usr/bin/iasl.
