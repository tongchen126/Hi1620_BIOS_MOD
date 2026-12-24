# Findings C — Hi1620 / Kunpeng 920 D920S10 firmware root causes

Scope: (1) firmware root cause of the mainline Linux MPAM boot failure; (2) firmware/ACPI defects that block Windows 10 ARM64 boot.
Image under analysis: `/mnt/wd18T_resources/tmp/hi1620/hi1620` (16 MiB, BIOS `T100_2.0.0_B009`, 2019-09-05, board DMI "Kunpeng Desktop D920S10").
Scratch work / extracted listings: `/tmp/opencode/hi1620/scratch_c/`.

---

## Executive summary

1. **MPAM root cause (confidence: HIGH, externally confirmed):**
   - The Hi1620 / TaiShan v110 CPU advertises MPAM v1.0 in `ID_AA64PFR0_EL1[43:40]`.
   - The EL3 firmware in this BIOS is TF-A `v1.4(release):3eef59d-dirty` (P660/Hi1620 port). It contains **no MPAM setup at all**: zero MPAM system-register instructions and zero "MPAM" strings/ACPI tables anywhere in the 16 MiB image.
   - TF-A never writes `MPAM3_EL3`; its reset value has `TRAPLOWER=1` (and `MPAMEN=0`). Therefore the first Linux access to any MPAM register (`MPAMIDR_EL1`, `MPAM2_EL2`, `MPAM1_EL1`) traps to EL3. BL31 has no handler for this trap (its vector points at "Unhandled Exception in EL3." / `PANIC in EL3`), and the EL3 handler itself faults → EL3 exception loop / hang. OpenEuler also reports an `Oops - Undefined instruction` at `__init_el2_mpam` writing `SYS_MPAM2_EL2` on old BIOS; Huawei fixed it in BIOS 1.70 (Jan 2021) by enabling MPAM in EL3.
   - The user's 3 kernel patches simply eliminate all three MPAM system-register accesses. Upstream Linux now has an equivalent `arm64.nompam` command-line option for exactly this broken-firmware case.
   - Firmware fix: write `MPAM3_EL3 = 0x8000000000000000` (`MPAMEN=1`, `TRAPLOWER=0`) on every core in BL31 (public tool `dixyes/d920s10` `patch_bl.c` does exactly this, inserting `msr S3_6_C10_C5_0, x0` at the BL31 init sequence).
   - Windows 10 / pre-24H2 Windows on ARM does **not** access MPAM (Windows ARM64 already booted on this board in 2023 with only ACPI fixes). Windows 11 24H2+ does hit MPAM (EL3 loop) and separately requires FEAT_LRCPC (`ldapr`), which TaiShan v110 lacks (`ID_AA64ISAR1_EL1=0x11001`); workaround is `undefshim`.

2. **Windows 10 ARM64 boot blockers (two, both externally reproduced and confirmed in this image):**
   - **PCCT is malformed** (static at `0x4d717c`): non-zero Reserved header field `0xcb`, invalid `PlatformInterrupt=0xFFFFFFFF`, doorbell/ack GAS pointing into SCMI SRAM `0x202010008` with inconsistent byte access width, BaseAddress patched at runtime to `0x44000000` and allocated as OS-reclaimable `EfiLoaderData`. Windows ARM64 bugchecks `MEMORY_MANAGEMENT` on it; removing PCCT makes that bugcheck disappear. The table is copied from the D06 server (BMC/SCMI) design; D920S10 has no BMC.
   - **DSDT `RTC0` has no `_HID` and no `_ADR`** (only `_CID` "RX8900", `_CRS`, `_STA`). Windows requires every device to have `_HID` or `_ADR`; otherwise bugcheck `0xA5 ACPI_BIOS_ERROR` (parameter 1 = `0x0D`). It is the only one of 328 DSDT devices missing both. Adding an SSDT with `_HID` on `RTC0` makes Windows boot.
   - Both are confirmed by the public D920S10 fix project/blog: with PCCT present → `MEMORY_MANAGEMENT`; remove PCCT → `ACPI_BIOS_ERROR`; add RTC0 `_HID` → Windows boots. Windows 10 ARM64 uses the same Windows ACPI loader/bugcheck rules; confidence high (direct Windows 10 trace not provided, but 0xA5/0x0D and PCCT parsing are Windows-wide).

3. **Static table defects that are fixed at runtime (not blockers, verified in driver code):**
   - FADT/FACS/DSDT pointers and zero checksums in the raw template are fixed by EDK2 `AcpiTableDxe` (FADT pointer update + checksum) and `AcpiPlatform` checksum routine `0x7c8`.
   - MADT static 96-core/zero-length-gap/4-ITS template is rebuilt at runtime by `AcpiPlatform` (`UpdateMadtInfo`, `UpdateMadt_ITS`): actual core count (4 or 8 on D920S10), single GICD with base `0xaa000000`, single ITS ID 0, GICR `0xaa100000 + core<<18`.
   - DSDT GNVS `OperationRegion 0xFFFF0000 length 0xAA55` is patched at runtime to the allocated GNVS buffer with length `0x1000`.
   - Runtime installs only the IORT without SMMU nodes (IORT2); IORT1 is rejected by `AcpiPlatform` because it contains SMMUv3 nodes.
   - Remaining anomalies (non-blocking / verify): duplicate PPTT (static 36-byte stub + AcpiPptt-generated), SSDT `_CPC` for 128 CPUs with `_PSD.NumProcessors` 24/32 on an 8-core board, DSDT advertises 256 CPU devices and 4 DDRCs regardless of installed cores/DIMMs (Linux `hisi_uncore_ddrc_pmu` hang).

---

# Part 1 — MPAM / mainline Linux

## F1. EL3/TF-A omission of MPAM3_EL3 setup is the root cause of the Linux boot failure

**Severity:** Critical (boot hang/panic for mainline Linux 6.13+ / kernels with MPAM support)
**Confidence:** HIGH (externally reproduced + confirmed by image analysis)

### Evidence

**A. CPU advertises MPAM:**
- `ID_AA64PFR0_EL1.MPAM` is implemented and reports v1.0 on Hi1620 (dixyes README: "arm8.2 adds MPAM ... Hi1620 supports MPAMv1.0"; Linux enters the MPAM path, which only happens when `id_aa64pfr0_mpam(pfr0)` is true).
- In mainline /tmp/opencode/linux/mpam:
  - `arch/arm64/include/asm/cpufeature.h:640-645` `id_aa64pfr0_mpam()` extracts `ID_AA64PFR0_EL1_MPAM_SHIFT` (bits 43:40) and returns `val > 0`.
  - `arch/arm64/kernel/cpufeature.c:300` registers the field in `ftr_id_aa64pfr0` (STRICT, FTR_LOWER_SAFE).
  - `arch/arm64/kernel/cpufeature.c:1194-1200` `detect_ftr_has_mpam()` returns `id_aa64pfr0_mpam(pfr0) || id_aa64pfr1_mpamfrac(pfr1)`.
  - `arch/arm64/kernel/cpufeature.c:1254-1255` `init_cpu_features()`: if MPAM is advertised, calls `init_cpu_ftr_reg(SYS_MPAMIDR_EL1, info->reg_mpamidr)` — i.e. **reads MPAMIDR_EL1 very early**.
  - `arch/arm64/kernel/cpufeature.c:2397-2405` `test_has_mpam()`: reads `SYS_MPAM1_EL1` and requires bit `MPAM1_EL1_MPAMEN`; `cpu_enable_mpam()` writes `MPAM1_EL1|MPAMEN`, `MPAMSM_EL1`, `MPAM0_EL1`.
  - `arch/arm64/include/asm/el2_setup.h:520-533` `finalise_el2_state`: on MPAM field >0 (or PFR1.MPAM_frac >0) jumps `.Linit_mpam`:
    - `msr_s SYS_MPAM2_EL2, x0` with `x0 = MPAM2_EL2_EnMPAMSM_MASK` (bit 50)
    - `mrs_s x0, SYS_MPAMIDR_EL1`
    - if `MPAMIDR_EL1.HAS_HCR` set: `msr_s SYS_MPAMHCR_EL2, xzr`
  - `arch/arm64/kernel/mpam.c:45-56` later reads sanitized `MPAMIDR_EL1` and registers requestor.
- Mainline documentation `Documentation/arch/arm64/mpam.rst` (fetched to scratch_c/mpam.rst.txt) says:
  - MPAM firmware controls: `MPAM3_EL3.MPAMEN` enables; **`TRAPLOWER`, which resets to 1, traps accesses to the MPAM system registers from lower exception levels to EL3.** Firmware must clear it or handle the trap & emulate MPAM disabled. "Where it does neither, the CPUs still advertise MPAM in the ID registers, the kernel's MPAM register accesses trap to EL3, and the boot fails."
  - Upstream added `arm64.nompam` for exactly this firmware: makes kernel treat CPUs as not implementing MPAM so no MPAM sysreg is accessed.
- TF-A master `include/arch/aarch64/arch.h` (scratch_c/tfa_arch.h) confirms encodings/reset:
  - `MPAM3_EL3 = S3_6_C10_C5_0` (line 1526)
  - `MPAM3_EL3_MPAMEN_BIT = 1<<63`, `MPAM3_EL3_TRAPLOWER_BIT = 1<<62` (lines 1621-1622)
  - `MPAM3_EL3_RESET_VAL = MPAM3_EL3_TRAPLOWER_BIT` (line 1624)
  - `MPAMIDR_EL1 = S3_0_C10_C4_4`, `MPAM2_EL2 = S3_4_C10_C5_0`, `MPAMHCR_EL2 = S3_4_C10_C4_0` (lines 1523-1525)

**B. This BIOS's TF-A never touches MPAM:**
- Raw image `0xb90000-0xbc0000` contains TF-A:
  - BL1/BL2/BL31 version strings `v1.4(release):3eef59d-dirty` at `0xb924e8`, `0xba1930`, `0xbaefc8`; platform strings `P660 System Reset...`, `D06_pwr_domain_on`, `P660` at `0xbaf0c9+`.
  - FIP header at `0xba0000` (`magic 0x12345678aa640001`): BL31 entry UUID `47d4086d-4cfe-9846-9b95-2950cbbd5a00` at offset `0xba30c0`, size `0x10230` (ends `0xbb32f0`).
- Full-image scan of every AArch64 word for exact MPAM system-register encodings (`MSR MPAM3_EL3 0xD51EA500`, `MSR MPAM2_EL2 0xD51CA500`, `MRS MPAMIDR_EL1 0xD538A480`, `MRS MPAM1_EL1 0xD538A500`, `MSR MPAM0_EL1 0xD518A520`, `MSR MPAMHCR_EL2 0xD51CA400`) → **0 occurrences**.
- Capstone disassembly of all MRS/MSR instructions in `0xb90000-0xbc0000` (BL1/BL2/BL31) and in every `.text` section of all 104 extracted UEFI PEs (`/tmp/opencode/hi1620/extracted/*.pe`) → **0 CRn=10/MPAM system register accesses**. BL31 only uses standard EL3 regs plus HiSilicon IMPDEF `s3_1_c15_*`, `s3_3_c15_*`, `s3_6_c15_*`.
- Strings: no "MPAM" substring anywhere in the 16 MiB image or nested_full.fv; no ACPI "MPAM" table signature in either ACPI storage file (tables found: FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT, IORT×2, PPTT stub, PCCT, SSDT×2).
- BL31 has standard unhandled-exception path: strings `"Unhandled Exception in EL3."` at `0xbb1e74` (and `"Unhandled Interrupt Exception in EL3."` at `0xbb1e9a`), `"PANIC in EL3 at x30 = 0x"` at `0xbb1e5b`, `"PANIC at PC : 0x"` at `0xbb1eca`. No MPAM trap emulation exists.

**C. External confirmation (independent, same board/firmware family):**
- `https://github.com/dixyes/d920s10` (README + `patch_bl.c`), author with D920S10/T100_HQ firmware:
  - "Hi1620 supports MPAMv1.0, but BL31 does not initialize it, so Linux kernel (since 6.13) will fail to boot very early."
  - `patch_bl.c` patches BL31 at pattern `msr DAIFClr,#4; mov x0,#0; msr CPTR_EL3,x0` (our image: matches at `0xba3148` and `0xba32e0` inside BL31 `0xba30c0..0xbb32f0`) with a stub that executes:
    `mov x0,#0x8000; lsl x0,x0,#48; msr S3_6_C10_C5_0, x0; isb; ret` → writes `MPAM3_EL3 = 0x8000000000000000` (`MPAMEN=1`, `TRAPLOWER=0`). This proves setting this one register fixes the boot.
  - Blog `dixyes.dev/posts/2025/08/17/d920s10-newer-linux-boot-issue/`: bisected to Linux 6.13 commit adding `__init_el2_mpam`; observed EL3 exception loop at the `msr SYS_MPAM2_EL2` access, EL3 exception handler then faults too; same symptom as Windows 24H2.
- OpenEuler forum topic 4932 (`forum.openeuler.org/t/topic/4932`, JSON fetched):
  - "旧版本的 BIOS 未使能 MPAM，即 MPAM3_EL3 的 MPAM_EN bit 未置位，导致内核访问 MPAM 寄存器发生非法指令异常 (Internal error: Oops - Undefined instruction ...). 其中最早一处位置是 __init_el2_mpam 访问 SYS_MPAM2_EL2 寄存器 ... BIOS 未对应将 MPAM 使能，会导致非法指令。需要 BIOS 使能 MPAM 功能，MPAM enable 的版本是 1.7 版本以后，发布的具体日期是 21年1月... 将 BIOS 更新到 1.70（2021.01）以后的版本，机器可以正常启动。"
  - Our BIOS is dated 2019-09-05 (`T100_2.0.0_B009`) → predates MPAM enablement in Huawei BIOS 1.70.

### Mechanism (exact sequence)
1. Kernel boot CPU reads `ID_AA64PFR0_EL1`; MPAM field = 1 (v1.0).
2. Depending on kernel version/build, the first MPAM register access occurs at one or more of:
   - `init_cpu_features()` → `init_cpu_ftr_reg(SYS_MPAMIDR_EL1, ...)` (read `MPAMIDR_EL1`);
   - `finalise_el2_state`/`__init_el2_mpam` at EL2 (write `MPAM2_EL2`, read `MPAMIDR_EL1`, conditional write `MPAMHCR_EL2`);
   - `test_has_mpam()` at EL1 (read `MPAM1_EL1`), then `cpu_enable_mpam()` (write `MPAM1_EL1/MPAMSM_EL1/MPAM0_EL1`).
3. Because firmware left `MPAM3_EL3.TRAPLOWER=1` (reset value) and never installed a sync-exception handler for these traps, the access traps to EL3. BL31's vector reports "Unhandled Exception in EL3" and panics/loops; the exception handler can fault itself while saving state ("EL3 exception loop"). On configurations where TRAPLOWER is clear but MPAMEN=0, the access may instead be UNDEF at EL2/EL1 (openEuler "Oops - Undefined instruction").
4. Boot dies before userspace (before early console in the observed 6.13 case).

### Why the 3-line Linux patch bypasses it
- Patch 1 (`id_aa64pfr0_mpam()` forced false in `cpufeature.h`): `init_cpu_features()` no longer calls `init_cpu_ftr_reg(SYS_MPAMIDR_EL1, ...)`; `detect_ftr_has_mpam()` returns false (assuming PFR1.MPAM_frac is 0; if PFR1.MPAM_frac is non-zero, patch 3 covers `test_has_mpam`); MPAM cpucap not registered as active; `verify_mpam_capabilities()` not run.
- Patch 2 (`.Linit_mpam b .Lskip_mpam` in `el2_setup.h`): skips `msr MPAM2_EL2`, `mrs MPAMIDR_EL1`, `msr MPAMHCR_EL2` at EL2 (also avoids any `arm64.nompam` interplay).
- Patch 3 (`test_has_mpam()` returns false): no read of `MPAM1_EL1`, and `cpu_enable_mpam()` is never invoked → no `MPAM1_EL1/MPAMSM_EL1/MPAM0_EL1` writes.
- Net effect: zero MPAM system-register instructions execute; kernel treats feature as absent. This is the same intent as upstream `arm64.nompam` (Documentation/arch/arm64/mpam.rst).

### What to verify
- On real board: read `ID_AA64PFR0_EL1` (bits 43:40 should be 1) and `MPAM3_EL3` from EL3 (should be 0x4000000000000000 after reset, TRAPLOWER=1).
- Apply `patch_bl` (or manually write `MPAM3_EL3 = 0x8000000000000000` in BL31 init for all cores) and boot unpatched mainline; expected: no EL3 trap; Linux boots. MPAM driver still won't bind because there is no MPAM ACPI table in this BIOS (no "MPAM" signature in image), so resctrl remains empty — harmless.
- With fixed EL3, check `dmesg | grep -i mpam` and confirm no "MPAM" ACPI table error.

### F1b. Architectural trap conditions (exact) and KVM/EL2 trap controls

- The architectural controls for MPAM at EL3 are in **`MPAM3_EL3`** (not HCR_EL2/SCR_EL3):
  - bit[63] **`MPAMEN`**: when 1, PARTID/PMG in `MPAMn_ELx` label CPU memory requests; when 0, MPAM is disabled (no partitioning/monitoring).
  - bit[62] **`TRAPLOWER`**: when 1, accesses to MPAM system registers from lower exception levels (EL2/EL1/EL0 where implemented) **trap to EL3**. Reset value = 1 (`MPAM3_EL3_RESET_VAL = 1<<62` in TF-A arch.h).
  - For this board firmware never touches `MPAM3_EL3`, so `TRAPLOWER=1` and `MPAMEN=0` at every cold/warm boot of every core.
- Lower-EL trap controls (not reached here because EL3 already traps):
  - `MPAM2_EL2` (S3_4_C10_C5_0): bit 63 `MPAMEN`, bit 50 `EnMPAMSM`, bit 49 `TRAPMPAM0EL1`, bit 48 `TRAPMPAM1EL1`, bit 58 `TIDR`; `MPAMHCR_EL2` (S3_4_C10_C4_0): bit 31 `TRAP_MPAMIDR_EL1`.
  - Linux `finalise_el2_state` writes `MPAM2_EL2 = EnMPAMSM` then clears `MPAMHCR_EL2`; KVM later sets `MPAM2_EL2.TRAPMPAM0EL1/TRAPMPAM1EL1` and `MPAMHCR_EL2.TRAP_MPAMIDR_EL1` in `arch/arm64/kvm/hyp/include/hyp/switch.h` to hide MPAM from guests. All of these are EL2-level traps that only work if EL3 has cleared `MPAM3_EL3.TRAPLOWER`; with `TRAPLOWER=1`, the host kernel's first `MPAM2_EL2`/`MPAMIDR_EL1` access traps to EL3 before KVM is relevant.
- `ID_AA64PFR0_EL1` is a read-only ID register at EL1/EL2; firmware cannot simply clear the MPAM field by writing it (dixyes blog tried `msr s3_0_c0_c4_0` → synchronous exception). EL3 firmware must either (a) set `MPAM3_EL3 = 0x8000000000000000` (`MPAMEN=1`, `TRAPLOWER=0`) so lower ELs can use the registers, or (b) leave `TRAPLOWER=1` but install an EL3 trap handler that emulates MPAM as disabled (returning 0 for `MPAMIDR_EL1`, etc.). TF-A v1.4 does neither.
- This is a **firmware EL3 omission, not a Hi1620 silicon erratum**: newer BIOS (1.70+, Jan 2021) enables MPAM and works; writing `MPAM3_EL3` alone via `patch_bl` fixes mainline Linux on this exact board; the CPU's MPAM registers respond once enabled. (Kunpeng 920C/legacy 920 SoCs implement MPAM v0.1 with `PFR0.MPAM=0, PFR1.MPAM_frac=1` per Jan 2026 LKML patch from Huawei; this Hi1620 desktop CPU reports v1.0 and is handled by the normal `PFR0.MPAM` path.)

---

## Windows 10 ARM64 ACPI requirement mapping (summary)

| Requirement | This firmware (runtime view) | Status |
|---|---|---|
| UEFI + ACPI 5.0+, HW-reduced FADT, PSCI compliant | FACP rev 6 minor 2, Flags 0x00300000 (HW_REDUCED + LOW_POWER_S0), ARM_BOOT_ARCH=1 PSCI (SMC), TF-A PSCI | PASS |
| Valid FADT DSDT/FACS pointers + table checksums | Static zeros/checksum 0 fixed by AcpiPlatform `0x7c8` + AcpiTableDxe FADT patch/checksum | PASS (runtime) |
| GTDT arch timer | rev2, GSIV 29/30/27/26 flags 6, watchdog 88 | PASS |
| MADT GICC/GICR/GICD/ITS GICv3 | Static template malformed (96 GICC, 32 zero-length placeholders, 4 ITS, GICD 0xae000000); runtime UpdateMadtInfo rebuilds N=4/8 GICC, GICR 0xaa100000+..., GICD base 0xaa000000 version 4; UpdateMadt_ITS leaves 1 ITS id0 | PASS at runtime (verify dump); static template would fail if unpatched |
| Processor devices `_HID "ACPI0007"`, `_UID` match MADT | DSDT 256 CPUs UID 0..255; MADT 4/8 UID 0..N-1; extra 248 CPU devices present, no _STA; SSDT _CPC for 128 CPUs | PARTIAL / anomaly (not confirmed blocker; Windows boots externally) |
| PPTT topology | Static 36-byte stub + AcpiPptt generated PPTT (no uninstall) → duplicate PPTT at runtime | RISK/verify (not confirmed blocker; Windows boots externally) |
| PCCT/PCC + CPPC `_CPC` | Malformed PCCT (Reserved=0xcb, PlatformIRQ=0xffffffff, GAS 0x202010008 access width 1, base 0x44000000 allocated EfiLoaderData); SSDT _CPC 128 CPUs, _PSD NumProcessors 24/32 | **FAIL — confirmed Windows MEMORY_MANAGEMENT blocker** |
| IORT / SMMU | IORT1 (SMMUv3) filtered by AcpiPlatform `0xef0`; IORT2 (no SMMU, ITS group id0 count1 id0) installed | PASS at runtime |
| Every DSDT device has `_HID` or `_ADR` | 1/328 missing both: `\_SB.I2C4.RTC0` only `_CID "RX8900"` | **FAIL — confirmed Windows ACPI_BIOS_ERROR (0xA5/0x0D) blocker** |
| SPCR / DBG2 debug | SPCR present/installed (PL011 0x94080000 GSIV141); no DBG2 | PASS/optional (debug only) |
| SRAT/SLIT/HMAT | Absent; single-node board | PASS (not required) |
| CPU feature baseline (Windows 11 24H2+) | No FEAT_LRCPC (`ID_AA64ISAR1_EL1=0x11001`, LRCPC bits 23:20=0); MPAM advertised but EL3 disabled | N/A for Windows 10; blocks Win11 24H2+ |

---

## F2. No MPAM ACPI table / no UEFI MPAM dependency

**Severity:** Informational / low
**Confidence:** HIGH

- Whole-image search: no `MPAM` string/signature (0 occurrences in 16 MiB raw image and nested_full.fv).
- All UEFI DXE PE `.text` sections scanned: no HPAM/MPAM system registers, no MPAM strings. UEFI never configures/relies on MPAM.
- Consequence: after fixing EL3, mainline Linux MPAM driver has no ACPI MPAM MSC description, so it will not create resctrl domains; this does not affect boot. The older Huawei BIOS MPAM ACPI table mentioned in openEuler kernel patch (`OEM Table ID "HIP08"`, ACPI rev wrongly 1) is absent from this 2019 BIOS; only newer BIOS (1.70+) likely added it.
- `dixyes/d920s10` README notes Hi1620 MPAM v1.0; newer Linux `mpam` support checks `ID_AA64PFR0_EL1.MPAM` (major) and `ID_AA64PFR1_EL1.MPAM_frac` (minor).

---

## F3. Does MPAM block Windows 10 ARM64?

**Severity:** None for Windows 10; critical for Windows 11 24H2+
**Confidence:** Medium-high for Windows 10 (inferred from external boot success), HIGH for Windows 24H2+ (external repro)

- Windows 10/pre-24H2 Windows on ARM does **not** access MPAM registers: the D920S10 Windows ARM64 fix project (2023 blog `dixyes.dev/posts/2023/03/27/run-windows-on-d920s10/`) booted Windows with only PCCT removal + RTC0 `_HID` fix, long before any MPAM/EL3 patch existed (MPAM patch added 2026). No Windows 10 MPAM support is known; Windows 10 ARM64 predates MPAM server features.
- Windows 11 24H2+ *does* touch MPAM and crashes with the same EL3 exception loop; the same blog (`dixyes.dev/posts/2026/10/12/24h2-on-d920s10/`, GitHub issue #6) says:
  - "MPAM问题：华为早期固件的BL31未设置MPAMEN和trap位，导致MPAM相关的访问会触发异常"
  - additionally 24H2 requires FEAT_LRCPC (`ldapr`/Load-Acquire RCpc), absent on TaiShan v110 (`ID_AA64ISAR1_EL1 = 0x0000000000011001`, bits 23:20 = 0), so even with MPAM fixed 24H2 needs an instruction-emulation shim (`undefshim`).
- Therefore: do not expect the MPAM fix alone to make Windows 10 boot; Windows 10's blockers are the ACPI defects in Part 2. MPAM matters for newer Linux and Windows 24H2+.

---

# Part 2 — Windows 10 ARM64 boot blockers and ACPI audit

## B1. PCCT table is malformed → Windows `MEMORY_MANAGEMENT` bugcheck

**Severity:** Critical Windows boot blocker (confirmed external repro)
**Confidence:** HIGH that PCCT is a Windows blocker; MEDIUM on which malformed field directly triggers the bugcheck (mechanism partly speculative)

### Evidence
- Static PCCT in ACPI storage file 2 at nested_full.fv offset `0x4d717c` (also `acpi/PCCT.bin`, 138 bytes, rev 1, OEM `HISI  HIP08 `, checksum 0 statically):
  - Header (36 bytes): Flags (`+0x24`) = 0; **Reserved u64 (`+0x28`) = 0x00000000000000cb** (ACPI requires Reserved = 0).
  - One subspace at `+0x30`: Type `0x02` (HW-reduced subspace type 2), Length `0x5a` = 90.
    - `PlatformInterrupt` (`+0x32`) = **0xFFFFFFFF** (invalid GSIV; Linux `pcc_map_interrupt` would reject; Windows expected to use this interrupt).
    - Flags = 0, Reserved = 0.
    - `BaseAddress` = 0 statically; **runtime patched to 0x44000000** by CppcInitDxe (`0xab0`: writes `[table+0x38]=0x44000000`, `[table+0x40]=0x10000`); Length = 0x10000 (64 KiB).
    - `DoorbellRegister` GAS (`+0x48`): space_id=0 SystemMemory, bit_width=0x20, bit_offset=0, **access_width=1 (Byte) for a 32-bit register**, address = **0x0000000202010008** (inside the DSDT SCMI mailbox window `0x202010000-0x20201FFFF`, *not* the 0x44000000 shared buffer).
    - PreserveMask=0, WriteMask=1, Latency=40, MaxAccessRate=0, MinTurnaround=10.
    - `PlatformAckRegister` GAS (`+0x6e`): **identical** GAS (`0x202010008`, bit_width 32, access_width 1); AckPreserveMask=0, AckWriteMask=1.
- CppcInitDxe (`extracted/CppcInitDxe_5f5439b1_t16_18.pe`, function at `0xc80`):
  - `gDS->RemoveMemorySpace(0x44000000, 0x10000)`, `gDS->AddMemorySpace(GcdMemoryTypeSystemMemory=2, 0x44000000, 0x10000, cap=0x8000000000000001)`.
  - `gBS->AllocatePages(AllocateAddress=2, MemoryType=2 EfiLoaderData, Pages=0x10, &0x44000000)` → the PCC shared-memory page is allocated as **OS-reclaimable EfiLoaderData**, not reserved memory.
  - Function at `0x69c` initializes the 0x44000000 region (writes header/values and per-CPU blocks stepping 0x64 bytes) before installing PCCT and the selected SSDT.
- External confirmation:
  - `dixyes.dev/posts/2023/03/27/run-windows-on-d920s10/`: "Windows引导是因为PCCT不知道哪里配炸开来" (Windows boot failed because PCCT was configured broken); "本来就怀疑这东西大约是OS和BMC一类的设备通信用的，D920S10哪有BMC...结合DSDT里巨量垃圾设备描述，几乎可以肯定百敖是偷懒直接把D06的bios搬过来了" (D920S10 has no BMC; BIOS copied from D06 server).
  - "然后删掉PCCT跑起来，MEMORY_MANAGEMENT报错没了，变成ACPI_BIOS_ERROR" — with PCCT present Windows bugchecks `MEMORY_MANAGEMENT`; removing PCCT eliminates that bugcheck (then the next bugcheck ACPI_BIOS_ERROR appears).
  - GitHub repo `dixyes/d920s10` README: "PCCT table is corrupt, removed"; `tablesfix.c` finds PCCT via ACPI SDT protocol and calls `UninstallAcpiTable` on single-socket boards (SMBIOS type 4 count `cpus <= 1`), i.e. D920S10.
- Why Linux is less affected: Linux `drivers/mailbox/pcc.c:pcc_parse_subspace_irq` calls `pcc_map_interrupt(0xffffffff, 0)`; invalid → error and the PCC channel is rejected; Linux boots without using CPPC-over-PCC. Windows tries to use/validate PCCT differently and crashes.

### Mechanism (evidence-backed + speculative detail)
- Confirmed: Windows ARM64 firmware boot path parses PCCT/PCC (used by `_CPC` if CPPC is used); the table contains invalid/contradictory fields (non-zero Reserved, 0xFFFFFFFF platform IRQ, byte-width access for 32-bit doorbell, doorbell/ack pointing into SCMI SRAM, shared memory 0x44000000 allocated as reclaimable EfiLoaderData). Removing PCCT avoids the `MEMORY_MANAGEMENT` bugcheck.
- Speculative specific trigger (verify with WinDbg dump 0x1A parameters / disassembly):
  1. Invalid `PlatformInterrupt=0xFFFFFFFF` / GAS access width causes Windows ACPI/PCC code to mis-register or corrupt structures; or
  2. BaseAddress 0x44000000 is EfiLoaderData (freeable RAM after ExitBootServices), so OS memory manager may reuse it while firmware/`_CPC` PCC accesses treat it as mailbox memory → memory corruption (`MEMORY_MANAGEMENT`).
  Either way, table removal is the proven workaround. For a real fix: delete PCCT and `_CPC` PCC references for D920S10 (no BMC/SCMI PCC responder), or rebuild a spec-compliant PCCT with reserved shared memory, valid IRQ or 0, correct GAS, and Reserved=0.

### What to verify
- Boot Windows 10 with PCCT removed (or patched) and confirm no 0x1A bugcheck; use WinDbg `!analyze -v` on 0x1A dump to see parameter 1/2/3/4 and stack (ACPI/PCC/HAL) to identify the exact field.
- Try only fixing PCCT Reserved/PlatformInterrupt/GAS vs only changing 0x44000000 memory type to reserved; see which removes the bugcheck.

---

## B2. DSDT `RTC0` lacks `_HID` and `_ADR` → Windows `ACPI_BIOS_ERROR` (0xA5, param 0x0D)

**Severity:** Critical Windows boot blocker (confirmed external repro)
**Confidence:** HIGH

### Evidence
- DSDT (`acpi/DSDT.bin`, 28038 bytes, rev 2, `HISI  HIP08 `):
  ```
  Scope (\_SB.I2C4) {
    Device (RTC0) {
      Name (_CID, Package (0x01) { "RX8900" })
      Name (_CRS, ResourceTemplate () { I2cSerialBusV2 (0x0032, ..., "\\_SB_.I2C4", ...) })
      Method (_STA, 0) { Return (0x0F) }
    }
  }
  ```
  No `_HID`, no `_ADR`. `_CID` alone does not satisfy Windows.
- Script over all 328 `Device` blocks in DSDT.dsl (direct children only): **exactly 1 device lacks both `_HID` and `_ADR`: `RTC0` (line 5421)**. All PCI devices have `_HID` or `_ADR`; `TPM` has `_ADR=0`; CPUs have `_HID "ACPI0007"`; `COM0/UART/GED1/PWRB/...` have `_HID`.
- Microsoft bugcheck 0xA5 documentation (learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-0xa5--acpi-bios-error): parameter 1 = `0x0D`: "ACPI could not find a required method or object in the namespace. This bug check code is used if there is no _HID or _ADR present."
- External confirmation:
  - `dixyes.dev/posts/2023/03/27/run-windows-on-d920s10/`: after removing PCCT, Windows changed to `ACPI_BIOS_ERROR`; WinDbg showed "DSDT的RTC0缺少了_HID或_ADR，于是我用SSDT加上，它 就 亮 了！" (added `_HID` via SSDT, Windows booted).
  - `dixyes/d920s10` `dsdt_fix.c`: walks every device node; if `(HAS_HID | HAS_ADR) == 0`, records full path and generates SSDT adding `_HID` "DIXYxxxx" inside `If (Zero) { ... }` scope; README item 2: "RTC0 missing _HID, patched with ssdt".

### Mechanism
- Windows ACPI namespace enumeration requires every device node to be identified by `_HID` and/or `_ADR` (to bind a PnP ID / bus address). A device with only `_CID` and no `_HID`/`_ADR` triggers bugcheck `0xA5` with parameter 1 `0x0D` during ACPI device extension construction. Linux tolerates this (and doesn't need RTC0), which is why Linux boots with the same DSDT.
- Fix: add `_HID` (e.g. `"RX8900"`/`"DIXY0001"`) to `\_SB.I2C4.RTC0` via SSDT (or correct DSDT), or hide RTC0 with `_STA=0` (Windows still requires HID/ADR for present devices; SSDT HID is the proven fix).

### What to verify
- Boot Windows 10 with only the RTC0 SSDT fix (PCCT still removed) and confirm 0xA5 disappears and boot proceeds.
- Check WinDbg 0xA5 parameter 1 is `0x0D` (confirms missing _HID/_ADR) before fix.

---

## B3. PCCT + RTC0 are the two confirmed Windows 10 blockers; rank order

**Severity:** High (ranking)
**Confidence:** HIGH for pre-24H2 Windows ARM64; HIGH confidence Windows 10 shares these ACPI code paths (Microsoft ACPI parser/bugcheck rules unchanged between Win10 ARM64 and Win11 pre-24H2)

1. **First failure (observed): PCCT malformed → `MEMORY_MANAGEMENT` bugcheck (0x1A)** early in Windows kernel boot. Removing PCCT removes this bugcheck.
2. **Second failure: DSDT RTC0 missing `_HID`/`_ADR` → `ACPI_BIOS_ERROR` (0xA5, param `0x0D`)**. Fixing RTC0 allows Windows to boot.
3. **Only for Windows 11 24H2+ (not Windows 10):** (a) MPAM EL3 exception loop (same as Linux; fixed by BL31 MPAM3_EL3 write); (b) mandatory FEAT_LRCPC `ldapr` instructions absent on TaiShan v110 (`ID_AA64ISAR1_EL1=0x11001`, LRCPC field bits 23:20=0); works only with `undefshim` or newer firmware/CPU.
4. Non-blocking/verify items below (PPTT duplicate, IORT selection, SSDT `_CPC`/CPU mismatch, 256 CPU devices, GICD version 4, DDRC Linux hang, DBG2/SPCR).

---

## B4. Static ACPI template defects that are fixed at runtime (NOT blockers — verified)

**Severity:** Informational (avoids false leads)
**Confidence:** HIGH (driver code + EDK2 source)

### B4.1 FADT/FACS/DSDT pointers and zero checksums
- Raw `FACP.bin` (rev 6, len 276, minor 2): `FACS=0`, `DSDT=0`, `X_FACS=0`, `X_DSDT=0`, checksum byte `0x00` (sum=0x16); Flags=0x00300000 (`HW_REDUCED_ACPI` bit20 + `LOW_POWER_S0` bit21); ARM_BOOT_ARCH=0x0001 (`PSCI_COMPLIANT`, SMC conduit, not HVC); no SCI/PM blocks (HW-reduced).
- Runtime fixes:
  - `AcpiPlatform` (`cb933912`) at `0x7c8` zeroes checksum byte and calls `AcpiTableChecksum` before `InstallAcpiTable` for every table (loop at `0x7b0-0xafc`).
  - EDK2 `AcpiTableDxe` (`scratch_c` fetched `acpitableprotocol.c`, lines 575-667) patches `FADT.FirmwareCtrl/Dsdt/XFirmwareCtrl/XDsdt` when FACS/DSDT/FADT are installed and recomputes common-table checksums (`ChecksumCommonTables`).
  - Static checksum zero on GTDT/MCFG/SPCR/APIC/PCCT is similarly fixed by the install checksum routine (CppcInitDxe `0x808` for PCCT/SSDT).
- Conclusion: Windows sees valid FADT pointers/checksums. Not a blocker.

### B4.2 MADT template anomalies fixed by `UpdateMadtInfo`/`UpdateMadt_ITS`
- Static `APIC.bin` (len 0x2894, rev 4):
  - 96 GICC entries (UID 0..95, MPIDR `0x10000..0x70503`, Aff2=1/3/5/7, flags=1, perf GSIV=0, GICR bases 0xae100000.../0xaa100000.../0x4000ae100000...).
  - **2560 zero bytes at `0x1e2c..0x282c` = 32 zero-length GICC placeholders** (malformed if exposed).
  - GICD entry at `0x282c`: phys base **0xae000000**, version **4** (GICv4), len 24.
  - 4 GIC ITS entries (ids 0..3) at bases `0x202100000`, `0x200202100000`, `0x400202100000`, `0x600202100000`.
- Runtime `AcpiPlatform` preprocess `0x1ba8` for signature "APIC" → `0x1b18` → `0x1818 UpdateMadtInfo` + `0x1ab0 UpdateMadt_ITS`:
  - `PlatformGetCoreCount()` (`0x2188`) reads GPIO config registers and returns **4 or 8** for D920S10 (matches D920S10 4/8-core spec).
  - Rebuilds N=4/8 GICC entries at `table+0x2c`: UID/CPU interface 0..N-1, flags=1, parking=0, perf GSIV=0x17, pbase=0x9b000000, gicv=0x9b020000, gich=0x9b010000, vgic=0x19, GICR=`0xaa100000 + (global_core_index<<18)`, MPIDR constructed from socket/cluster/core; zeros the remaining old area; sets **GICD base = 0xaa000000** (overwriting 0xae000000); `memmove`s GICD+4 ITS over the placeholder gap; length = 0x94+80*N.
  - `UpdateMadt_ITS` (`0x1ab0`) subtracts `0x3c` (60 bytes = 3 ITS entries × 20) from table length → keeps **only ITS ID 0**.
  - Final runtime MADT length = 0x58 + 80*N (e.g. 0x2d8 for N=8), no zero-length entries, one GICD (base 0xaa000000, version still 4), one ITS (id 0, base 0x202100000).
- Conclusion: static zero-gap/96-core/4-ITS template is NOT visible to Windows/Linux; runtime rebuild fixes it. Verify with `acpidump` on real machine that runtime MADT has exactly 4/8 GICCs and length 0x58+80N (if PlatformGetCoreCount path fails, malformed static MADT could leak — speculative low risk).
- Note GICD GIC version field remains 4 (GICv4); Linux supports GICv4 MADT (`irq-gic-v3.c` registers `gic_v4` for `ACPI_MADT_GIC_VERSION_V4`), and external Windows boot works, so not a blocker (verify Windows 10 build if paranoid).

### B4.3 DSDT GNVS OperationRegion placeholder
- DSDT starts with `OperationRegion (GNVS, SystemMemory, 0xFFFF0000, 0xAA55)`.
- `AcpiPlatform` preprocess for "DSDT" (`0x1ba8` → `0x1b48`) scans AML for `GNVS` signature preceded by `0x80` and rewrites base to the allocated GNVS buffer (global data area installed at entry) and length to `0x1000`.
- Not a blocker.

### B4.4 IORT selection
- Storage contains two IORT tables (`IORT1` at 0x4c08d8 len 1960, 25 nodes: ITS group id0 (1 ITS id0), 4 SMMUv3 nodes, PCI RC, named components POE0/POE1/MB30..MB3D/SEC0/RDE0/MB5E; `IORT2` at 0x4c1084 len 1424, 20 nodes: ITS group id0 (1 ITS id0), PCI RC, named components MB30..MB3D/POE1/SEC0/RDE0/MBE4, no SMMU nodes).
- `AcpiPlatform` preprocess for "IORT" (`0x1ba8` → `0xef0`):
  - Checks exactly one ITS group node (`0xe8c`).
  - Checks for SMMU nodes (type 3/4) via `0xe48`; if found, returns `EFI_INVALID_PARAMETER` (0x8000...15) and logs "SmmuEnable=%x, return %r for Iort table." → table skipped (`cbnz x22, 0xb00` in install loop).
  - Therefore **IORT1 (SMMUv3 nodes) is not installed; IORT2 (no SMMU) is installed**, matching runtime MADT's single ITS ID 0.
- Conclusion: single valid IORT at runtime, no duplicate IORT/SMMU mismatch. (IORT1 has SMMUv3 nodes; if it were installed alongside IORT2 it would be a duplicate/mismatch, but code filters it. Verify runtime table list.)

### B4.5 SPCR / DBG2
- Static `SPCR.bin` exists (PL011 at 0x94080000, GSIV 141, 115200) and is installed: the apparent SPCR skip branch at `0xa8c` is guarded by helper `0x3aa8` which returns **1** unconditionally (`mov w0,#1; ret`), so the skip is dead; SPCR passes preprocess and gets checksummed/installed.
- No `DBG2` table anywhere in image. DBG2/SPCR are for Windows serial debug only; not required to boot. `dixyes/d920s10` adds DBG2 (+SPCR if absent) solely for serial debugging.

---

## B5. Remaining ACPI/firmware anomalies and likely (lower-confidence) risks

### B5.1 Duplicate PPTT: static 36-byte stub + AcpiPptt generated table
**Severity:** Medium (topology anomaly; low confidence as boot blocker)
**Confidence:** HIGH that two PPTT tables are installed; LOW that Windows cares
- Static PPTT stub in ACPI storage file at nested_full.fv `0x4ce5c0`: header only, signature PPTT, length 0x24 (36), rev 1, OEM HIP08, **zero structures**.
- AcpiPlatform preprocess `0x1ba8` has no PPTT case → returns 0 → installs stub (checksum fixed).
- `AcpiPptt` (`extracted/AcpiPptt_65766562_t16_3c.pe`, Silicon/Hisilicon/Hi1620/Pptt/Pptt.c):
  - Registers a callback (entry `0xf50` locates ACPI_TABLE_PROTOCOL and ACPI_SDT_PROTOCOL; `0x1030` creates notify/event).
  - Callback `0x79c` allocates 0x8000 buffer, copies 36-byte PPTT template from literal `"PPTT$"` (`0xef8` = signature+length 0x24), locates existing "APIC" table via `ACPI_SDT_PROTOCOL->GetAcpiTable`, iterates MADT GICC entries (type 0x0b, flags bit0), reads GICC MPIDR (offset 0x44), builds PPTT processor/cache/ID structures using UID (`gicc+8`) and CCSIDR cache data; at `0xe98` gets `ACPI_TABLE_PROTOCOL` and calls `InstallAcpiTable` (first vtable entry) — **no UninstallAcpiTable call**.
  - Result: runtime contains both the 36-byte stub PPTT and the generated full PPTT (two tables with signature PPTT). Whether OS sees stub first depends on ACPICA/AcpiTableDxe XSDT ordering (EDK2 inserts tables at list head, so generated/later table may be found first; Linux `acpi_get_table(PPTT,0)` and Windows may also handle duplicates).
- External evidence: Windows ARM64 boots on D920S10 with only PCCT/RTC0 fixes, so this is not a confirmed Windows 10 blocker. Verify with runtime `acpidump`/ACPICA table list; fix would be to remove stub PPTT from storage or have AcpiPptt uninstall/replace it.

### B5.2 SSDT `_CPC`/`_PSD` vs actual CPU count / extra processor devices
**Severity:** Low–Medium (CPPC/topology correctness; not boot blocker per external Windows boot)
**Confidence:** HIGH on data mismatch; LOW as boot blocker
- ACPI storage file 2 contains two SSDTs (`SSDT1` at 0x4d72e0 len 0xe64a rev 0x18; `SSDT2` at 0x4e5930 len 0xe56a rev 0x20, both OEM ID `HISI  `, OEM Table ID `HIP07   ` (wrong: Hi1616 ID), revision 2, 128 `_CPC` scopes `CPU0..C127`).
  - Each `_CPC` = `Package(0x15)` = NumEntries 21, Revision 2, 19 register resources (**15** `Register(PCC, 32, 0, offset)` at offsets 0x00,0x04,...,0x30,0x3C,0x40 with access size/subspace ID omitted/0 + **4** empty `Register(SystemMemory,0,0,0)` placeholders) + `_PSD` Package(5) `{NumEntries=5, Revision=0, Domain=0, CoordType=0xFD, NumProcessors=0x18}`.
  - SSDT1 vs SSDT2 diff: only `_PSD` NumProcessors (`0x18`=24 vs `0x20`=32; i.e. OEM rev 0x18/0x20) and 16 extra `External` lines (C128..C143) in SSDT1. Both declare `_CPC` for 128 CPUs.
- `CppcInitDxe` (`0x988` "Select %d cores SSDT"):
  - Computes target core count w19 = 0x18 (24 cores) / 0x20 (32) / 0x10 (16) from socket register/config byte read at `0x200a0fe8085`; if `[table+0x18]` (OEM rev) != w19 returns EFI error (SSDT rejected); if equal logs "Select %d cores SSDT", zeroes OEM rev field, returns 0 → installed.
  - On D920S10 (8 cores), depending on config byte this either selects a 24/32/16-core SSDT or rejects both; in any case the installed SSDT's `_CPC` count (128) and `_PSD.NumProcessors` (24/32) do not match the 4/8 runtime CPUs. `_CPC` objects also exist on 120 CPU devices with no runtime MADT GICC entry.
- DSDT defines 256 CPU devices `CPU0..CPU9, CP10..CP99, C100..C255` with `_HID "ACPI0007"`, `_UID 0..255` sequential (verified), no `_STA` (default present). Runtime MADT has only 4/8 GICC entries with UID `0..N-1`. Windows may enumerate 256 ACPI0007 devices but matches processors by `_UID` to MADT; external evidence says Windows boots, so extra CPU devices appear tolerated; still worth cleaning in a fixed DSDT/SSDT.
- No SRAT/SLIT/HMAT tables at all (single-node board) — Windows doesn't require them; fine.

### B5.3 DDRC ACPI devices for unpopulated channels → Linux `hisi_uncore_ddrc_pmu` hang (not Windows)
**Severity:** Medium for Linux boot (secondary to MPAM); none known for Windows
**Confidence:** HIGH (openSUSE bug + author experiments + DSDT)
- DSDT defines 4 `HISI0233` devices `DDR0..DDR3` with `_CRS` 64 KiB windows at `0x94D20000`, `0x94D30000`, `0x94D40000`, `0x94D50000` and `_DSD` `hisilicon,scl-id=3`, `hisilicon,ch-id=0..3`.
- On D920S10/W510, only populated memory channels are initialized; reading DDRC MMIO (e.g. VERSION at 0x94D20710) on an unpopulated/unclocked DDRC hangs the bus (synchronous abort/hang). Linux `hisi_uncore_ddrc_pmu` probes all 4 devices and reads VERSION in probe → freeze at boot. openSUSE bug 1200919; workaround `initcall_blacklist=hisi_ddrc_pmu_module_init` or disable `CONFIG_HISI_PMU`; `dixyes/d920s10` generates an SSDT setting `_STA=0` on offline DDRCs based on the HiSilicon memory-map HOB.
- Windows has no inbox driver for `HISI0233`; not a Windows blocker (but ACPI still exposes 4 MMIO ranges; verify no Windows generic driver touches them).

### B5.4 Other observations
- `COM0` DSDT is `ARMH0011` PL011 at 0x94080000 + IRQ 141; `SPCR` matches; `DBG2` absent. Fine.
- `GTDT`: rev 2, timer interrupts 29 (secure EL1), 30 (NS EL1), 27 (virtual), 26 (EL2), flags=6 (level, active-low, always-on), CounterReadBlockAddress=0xFFFFFFFFFFFFFFFF, platform timer = SBSA watchdog at 0x9c200000/0x9c210000 GSIV 88 flags 1. Looks valid for Windows.
- `MCFG`: 1 entry, ECAM base 0xd0000000, segment 0, bus 0..0xff. Valid.
- `FADT` `ARM_BOOT_ARCH=1` (PSCI compliant, SMC conduit). TF-A PSCI present. Fine.
- `DSDT` has 328 devices including many unused server devices (copied from D06): multi PCIe root complexes, SAS, SPA, SMMU-related, L3C/DDRC/HHA uncore, 14 MBxx GPIO/interrupt-parent devices, SCMI; lots of `HISI*` vendor HIDs Windows won't bind. No duplicate named devices found; only RTC0 lacks HID/ADR.
- `DSDT` `_OSC`/`_PRT` etc not exhaustively validated; Windows external boot success after PCCT/RTC0 fixes suggests PCIe host bridge AML is acceptable for boot.
- `DSDT`/`SSDT` OEM IDs inconsistent (`HIP08` vs `HIP07`), static table checksums 0 (fixed at runtime), PCCT/SSDT housed in separate storage file GUID `bdd079a1` handled by CppcInitDxe; first ACPI storage file GUID `7e374e25` handled by AcpiPlatform.

---

## Suggested verification checklist (concrete)

MPAM/Linux:
1. On hardware: `mrs` `ID_AA64PFR0_EL1` (expect MPAM=1) and from EL3 `MPAM3_EL3` (expect 0x4000000000000000: TRAPLOWER=1, MPAMEN=0).
2. Demo: patch `MPAM3_EL3 = 0x8000000000000000` in BL31 (or use `dixyes/d920s10` `patch_bl`) → unpatched mainline Linux 6.13+ should boot without EL3 loop. Or boot with upstream `arm64.nompam` (if kernel has it) → boots.
3. Verify no `MPAM` ACPI table in `acpidump`; `dmesg | grep -i mpam` shows no MSC / resctrl empty (expected).

Windows 10 ARM64:
1. Runtime `acpidump`/ACPICA dump: confirm PCCT fields (Reserved 0xcb, PlatformInterrupt 0xffffffff, GAS 0x202010008, BaseAddress 0x44000000, Length 0x10000), static PPTT stub + generated PPTT, one IORT (IORT2 no SMMU), expected runtime MADT (4/8 GICC, 1 ITS, GICD 0xaa000000), one SSDT with OEM rev 0.
2. Remove PCCT (or patch to spec) → expect `MEMORY_MANAGEMENT` bugcheck gone.
3. Add `_HID` to `\_SB.I2C4.RTC0` via SSDT (or fix DSDT) → expect `ACPI_BIOS_ERROR` 0xA5 gone; Windows ARM64 boots.
4. Capture 0xA5/0x1A dump with WinDbg if possible: confirm 0xA5 parameter 1 = `0x0D` (no _HID/_ADR) and inspect 0x1A params/stack for PCCT/PCC/HAL path.
5. For Windows 11 24H2+ additionally: check `ID_AA64ISAR1_EL1` LRCPC field (0) and MPAM EL3 loop; requires MPAM patch + `undefshim` (LRCPC emulation).

---

## Primary external sources used
- `dixyes/d920s10` GitHub repo (ACPI fix for D920S10 Windows/Linux boot): `Readme.md`, `tablesfix.c`, `dsdt_fix.c`, `patch_bl.c`.
- `dixyes.dev/posts/2023/03/27/run-windows-on-d920s10/` — PCCT → MEMORY_MANAGEMENT; RTC0 missing _HID/_ADR → ACPI_BIOS_ERROR; Windows booted after fixes.
- `dixyes.dev/posts/2025/08/17/d920s10-newer-linux-boot-issue/` — Linux 6.13 bisect to `__init_el2_mpam` `msr SYS_MPAM2_EL2`; EL3 exception loop.
- `dixyes.dev/posts/2026/10/12/24h2-on-d920s10/` + GitHub issue #6 — Windows 24H2+ MPAM + LRCPC requirements.
- `dixyes.dev/posts/2026/07/21/kunpeng920-ddrc/` — DDRC offline MMIO hang.
- openEuler forum topic 4932 — old BIOS MPAM3_EL3.MPAMEN not set; BIOS 1.70+ enables MPAM.
- openSUSE bug 1200919 — `hisi_ddrc_pmu` freeze/FW advertises too many DDRC PMU blocks.
- Linux source fetched via jsDelivr (`torvalds/linux@master`): `arch/arm64/include/asm/cpufeature.h`, `arch/arm64/include/asm/el2_setup.h`, `arch/arm64/kernel/cpufeature.c`, `arch/arm64/kernel/mpam.c`, `Documentation/arch/arm64/mpam.rst`, `drivers/mailbox/pcc.c`.
- TF-A master `include/arch/aarch64/arch.h`, `lib/el3_runtime/aarch64/context_mgmt.c` for MPAM3_EL3 reset/bit definitions.
- Microsoft Learn bugcheck 0xA5 `ACPI_BIOS_ERROR`.
- EDK2 `MdeModulePkg/Universal/Acpi/AcpiTableDxe/AcpiTableProtocol.c` for FADT pointer/checksum fixup.
