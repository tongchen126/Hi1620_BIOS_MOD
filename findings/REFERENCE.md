# Public reference notes (for cross-check only; verify independently against this image)

Sources:
- https://github.com/dixyes/d920s10 (git clone at /tmp/opencode/d920s10) "ACPI fix for D920S10 Windows/Linux boot"
- openSUSE bug 1200919 comments
- openEuler forum / Linux MPAM docs: firmware must set MPAM3_EL3.MPAMEN and clear TRAPLOWER; arm64.nompam disables MPAM
- https://docs.kernel.org/arch/arm64/mpam.html

Claimed D920S10-family firmware bugs/fixes in dixyes/d920s10:
1. PCCT table corrupt -> removed for Windows (only when SMBIOS type4 count <=1); checksum? bytes: header Reserved=0xCB, PlatformInterrupt=0xffffffff, BaseAddress=0, Length=0x10000, Doorbell GAS at 0x202010008, PlatformAck similar, checksum 0.
2. RTC0 missing _HID (has _CID "RX8900") -> installs SSDT adding _HID; also for all DSDT Devices lacking both _HID and _ADR adds fake DIXYxxxx HID (because Windows requires _HID or _ADR).
3. DSDT advertises 4 DDRC PMU nodes (DDR0..DDR3, HISI0233) even when fewer DDRC channels online (single-way boards). Reading offline DDRC registers in Linux hisi_uncore_ddrc_pmu probe hangs kernel. Fix reads online DDRC bases from HOB gHisiEfiMemoryMapGuid (socket0 base 0x94d20000 + ch*0x10000; socket1 0x9cd20000 + ch*0x10000; socket2/3 0x400094d20000/0x40009cd20000 + ch*0x10000) and adds _STA=0 SSDT for offline HISI0233 nodes.
4. Missing DBG2 (SPCR exists in our image; repo adds both only if missing, for debug). Not for W510.
5. MPAM: Hi1620 supports MPAMv1.0, but BL31 (ATF) does not initialize MPAM (MPAM3_EL3.MPAMEN bit not set; TRAPLOWER resets to 1), so Linux >=6.13 (and openEuler backport) fails early in __init_el2_mpam accessing MPAM2_EL2 (Undefined instruction oops). Fix patch_bl patches BL31 at FIP (starts 0xba0000 per repo; magic 0x12345678AA640001; BL31 uuid 6d08d447-fe4c-4698-9b95-2950cbbd5a00) to set MPAM3_EL3 (S3_6_C10_C5_0) = 0x8000000000000000 (MPAMEN=1) at init. Linux workaround: arm64.nompam or user's patch forcing id_aa64pfr0_mpam() false / skipping MPAM EL2 setup / test_has_mpam false.
6. Windows 24H2+ also hits LDAPR/RCpc (FEAT_LRCPC) unsupported on Kunpeng 920 (id_aa64isar1_el1 lacks LRCPC; ntoskrnl uses ldapr; issue #6). Possibly also MPAM.
7. openSUSE wiki mentions BIOS OS whitelist and needing grub2-install --bootloader-id=ubuntu (unverified/speculative; no obvious whitelist strings found yet).
8. Windows 10/11 reportedly boots on D920S10/W510 using tablesfix.efi + chainload to bootmgfw.efi; no GPU driver issue.

Key open questions for verification:
- Does static PCCT corruption actually break Windows / Linux? What exact fields are invalid vs spec?
- Which DSDT devices lack both _HID/_ADR? (RTC0 at least; check others incl TPM.)
- Are there other ACPI table/AML bugs independent of repo? MADT static zero gap / GICR high bit; runtime UpdateMadtInfo behavior; IORT duplicates; DSDT PMU scl-id; SSDT1/2 selection by CppcInitDxe; AcpiPptt PPTT validity; UpdateDsdt.
- Verify BL31 in THIS image actually lacks MPAM3_EL3 enable and find exact location/instructions.
