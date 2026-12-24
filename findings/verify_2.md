# VERIFY AGENT 2 — independent verification report
Hi1620 / Kunpeng 920 (D920S10, BIOS T100_2.0.0_B009, 2019-09-05)

Method: re-read raw image bytes, re-disassembled the relevant PEs with `tools/a64dis.py`
(addresses below are PE VAs == file offsets), parsed ACPI tables/AML independently,
checked Linux/EDK2/TF-A source, re-read the public dixyes/d920s10 repo/blog and openSUSE
bug 1200919, and simulated the AcpiPptt builder. Original BIOS was not modified.

---

## 1. Verdict table (claims vs independent result)

| # | Claim | Verdict | Independent evidence / corrections |
|---|---|---|---|
| C1 | TF-A/BL31 never initializes MPAM -> mainline Linux traps | **CONFIRMED** | FIP at `0xba0000` magic `0x12345678aa640001`; BL31 UUID entry offset `0x30c0`, size `0x10230` => `0xba30c0..0xbb32f0`; version strings `v1.4(release):3eef59d-dirty` at `0xb924e8/0xba1930/0xbaefc8`; 0 MPAM sysreg instructions in BL1/2/BL31 or UEFI PE `.text`; 0 `MPAM` strings/signatures; no MPAM ACPI table; no EL3 handler; reset `MPAM3_EL3=1<<62` (TRAPLOWER=1, MPAMEN=0). Exact encodings verified. |
| B13 | No MPAM refs in UEFI | **CONFIRMED** | All 111 extracted files and every PE `.text`: 0 `CRn=10` MSR/MRS in UEFI; nested_full and 16 MiB raw image: 0 `MPAM`/`mpam` strings; ACPI storage has no MPAM signature. Only CRn=10 sysregs in BL31 are MAIR/AMAIR (`0xbad7a0`, `0xbae7d8`, `0xbae838`, `0xbae83c`). |
| C2 / A1 / A2-12 | PCCT is malformed and a Windows blocker | **CONFIRMED table + external blocker; mechanism PARTIALLY CONFIRMED** | `PCCT.bin` (0x8a bytes): Reserved@0x28=`0xcb`, PlatformInterrupt@0x32=`0xffffffff`, Doorbell/Ack GAS @0x48/0x6e: space 0, BitWidth 32, AccessWidth=1, addr `0x202010008`; BaseAddress@0x38=0 patched to `0x44000000`, Length@0x40=`0x10000`. CppcInitDxe `0xab0` writes only +0x38/+0x40; `0x808` recomputes checksum (expected runtime checksum `0xa6`). External blog confirms Windows `MEMORY_MANAGEMENT` disappears when PCCT removed; exact offending field/mechanism not externally proven. |
| C2 (Linux part) | Linux `pcc_parse_subspace_irq` rejects PCCT due to 0xffffffff | **FALSE (corrected)** | Table Flags@0x24=0 => `pcc_mbox_probe()` sets `txdone_poll=true, txdone_irq=false`, so `pcc_parse_subspace_irq()` is **not called**. `pcc_chan_reg_init()` checks only `bit_width` (32 valid), ignores `access_width=1`; Reserved ignored. Linux parses PCCT as one valid type-2 subspace. Later `acpi_os_ioremap(0x44000000,0x10000)` may reject EFI_LOADER_DATA/memblock memory (FW_BUG -> NULL) => CPPC PCC channel init fails cleanly; if mapped, region is unreserved/reclaimable risk. Not a Linux boot panic from table parse. |
| C3 / A2-3 | DSDT RTC0 lacks `_HID`/`_ADR`; only invalid `_CID "RX8900"` -> Windows 0xA5/0x0D | **CONFIRMED** | DSDT `Device (RTC0)` lines 5421-5438 under `\_SB.I2C4`: only `_CID {"RX8900"}`, `_CRS` I2C addr 0x32, `_STA 0x0F`. Independent parse of 328 devices: RTC0 is exactly the **only** device with neither `_HID` nor `_ADR` (TPM has `_ADR=0` + CID). MS Learn bugcheck 0xA5: parameter 1 `0x0D` explicitly means no `_HID`/`_ADR` present. External blog explicitly shows `ACPI_BIOS_ERROR` caused by RTC0 and boot after adding `_HID` via SSDT (blog does not print numeric 0xA5/0x0D; that part is doc-based). |
| C4 (static template defects masked) | MADT/SRAT/FADT/FACS/checksums fixed/rewritten at runtime | **PARTIALLY CONFIRMED / corrected details** | Checksums/FADT pointers fixed by AcpiPlatform `0x7c8` + AcpiTableDxe; MADT rebuilt to **8 or 16 GICCs (not 4/8)**; GICD base 0xaa000000, version 4 kept; 1 ITS; GNVS patched; only IORT2 installed. FACS byte9 is **not** fixed and ends as `0x4f52` (not 0xa14f). |
| C5 / A5 | Duplicate PPTT: 36-byte stub in ACPI storage installed by AcpiPlatform + generated PPTT | **FALSE** | 0x4ce5c0 is inside AcpiPptt FFS file `0x4c7e20..0x4cee8e`, PE `.data` at file offset `0x6748` (raw data starts 0x4c7e78). ACPI storage file `7e374e25` contains exactly FACS/FACP/GTDT/MCFG/SPCR/APIC/DSDT/IORT/IORT; no PPTT. AcpiPlatform only reads `7e374e25`. AcpiPptt copies template to a 0x8000 pool and installs once at ReadyToBoot; no UninstallAcpiTable call. **No duplicate PPTT.** |
| B1 / BUG-B1 | AcpiPptt core-node parent index bug (`store D[P<<3|R]`, `read D[P+R]`) -> parent 0/disconnected | **FALSE** | The stack slot `[x29,#0x78]` is overwritten at `0xd08: str x0,[x29,#0x78]` with `P<<3` after `0xcf4..0xd04`. Core-node read at `0xda4: ldr x2,[x29,#0x78]` therefore gets `P<<3`; `add x0,x2,x25` is `(P<<3)+R`; `ldr w2,[x24,x0]` at `0xdd0` reads `D[(P<<3)|R]` = cluster node. Core parent = cluster is correct. |
| B2 / BUG-B2 | Duplicate ACPI IDs (core + leaf both ID_VALID same UID), IS_THREAD on every leaf, rev1 header with rev2 flags | **CONFIRMED** | Core node `0x640`: flags byte 0x12 (ID_VALID bit1 | IDENTICAL bit4), ID=UID (`str w3,[x20,#0xc]`). Leaf node `0xde4..0xe5c`: flags `orr #0x1e` (ID_VALID|IS_THREAD bit2|LEAF bit3|IDENTICAL), ID=UID. Header template at 0x6748: signature PPTT, length 0x24, **revision 1** (`byte 8=0x01`); bits 2/3/4 are ACPI 6.3/PPTT rev2 definitions. Root flags 0x11, SCCL/cluster 0x10. |
| B3 / BUG-B3 | E-array collision for >2 clusters | **FALSE** | Core cache array E is indexed `((P<<3)+R)*4+core` (instructions `0xdac..0xdbc`: `add x0,P<<3,R; lsl #2; add core; lsl #2; ldr E[...]`), exactly the cluster index `(P<<3|R)` plus core; array at 0x67f0 has 256 dwords (64 clusters × 4 cores), no collision for runtime P∈{1,3,5,7}. (Only an out-of-bounds index is theoretically possible if P≥8, unreachable here.) |
| B4 / BUG-B4 | L3 geometry/attributes inconsistent | **CONFIRMED** | L3 hardcoded at `0x930..0x95c`: Size=0x2000000 (32 MiB), NumberOfSets=0x800 (2048), Associativity=0xf (15), Attributes=0x0a, LineSize=0x80 (128). 2048×15×128 = 3,932,160 B (3.75 MiB) ≠ 32 MiB. Cache Flags are forced to 0x7f (all 7 validity bits) for L1/L2/L3; L1/L2 attributes are derived crudely from CCSELR value bits + CCSIDR WT/WB/RA bits with wrong field mapping (e.g. RA sets write-policy/WT bit 4). L1→L2 NextLevel links set, L2→L3 stays 0 (L3 lives on SCCL node). |
| B5 / BUG-B5 | Error handling: zero-length MADT entry installs partial PPTT; ignored 0x640 OOM | **CONFIRMED** | `0xa20..0xa5c`: zero entry length logs "Invalid MADT sub structure" then jumps `0xe88` (checksum + InstallAcpiTable partial PPTT). `0xde0: bl 0x640` return ignored. 0x8000 pool okay for ≤128 CPUs. |
| B / CppcInitDxe mem | 0x44000000 64 KiB allocated EfiLoaderData, never retyped | **CONFIRMED (caps corrected)** | `0xc80`: RemoveMemorySpace(0x44000000,0x10000) `0xc9c`; AddMemorySpace(x0=2 SystemMemory, x1=0x44000000, x2=0x10000, **x3=-0x7fffffffffffffff = 0x8000000000000001 = UC|RUNTIME**) `0xcf0`; AllocatePages(x0=2 AllocateAddress, w1=2 **EfiLoaderData**, x2=0x10 pages, x3=&0x44000000) `0xd2c..0xd48`. No FreePages/SetMemoryAttributes/retype call in module (`InstallAcpiTable` only). A's caps `0xFFFFFFFFFFFFFFFF` is wrong; B's `UC|RUNTIME` correct. |
| C6 / A2-7 / B4 | CppcInitDxe SSDT selection 0x10/0x18/0x20; grouping 24/32; OEM rev zeroed | **CONFIRMED with correction** | `0x988`: global at 0x45a4 is 0 in `.text` and never written (only load at 0x998); therefore only `w19 = byte[0x200a0fe8085]==1 ? 0x20 : 0x18` is reachable. 0x10 branch is dead on this image. Compares OEM rev at SSDT+0x18; on match logs, `str wzr,[x20,#0x18]` (zeroes OEM rev), returns 0; mismatch returns `0x8000000000000015`. SSDT1 rev 0x18: 128 CPUs in groups of 24 (offsets 0x0,0x64,0xc8,0x12c,0x190,0x1f4; `_PSD.NumProcessors=0x18`); SSDT2 rev 0x20: groups of 32 (0x0,0x64,0xc8,0x12c; NumProcessors=0x20). Both cover 128 CPUs; runtime 8/16 CPUs all fall in group 0 (same PCC block). |
| A2-4 / C6 CPU count | DSDT 256 CPUs vs MADT runtime 8/16, SSDT 128 | **CONFIRMED anomaly; NOT boot blocker** | DSDT CPU0..C255 UIDs 0..255 all present (no `_STA`); runtime MADT 8/16 UIDs 0..N-1; SSDT `_CPC` CPU0..C127. Linux cleanly skips unmapped ACPI0007; external Windows boots. |
| C7 / A2-1 | 4 DDRC HISI0233 nodes unconditionally present -> Linux hisi_ddrc_pmu hang | **CONFIRMED second Linux issue** | DSDT DDR0..DDR3 lines 6288/6326/6364/6402, no `_STA`, bases 0x94D20000..0x94D50000. `hisi_uncore_ddrc_pmu.c:260` reads `readl(base + DDRC_VERSION(0x710))` inside `init_data` before IRQ. openSUSE 1200919 comments confirm freeze and workaround `initcall_blacklist=hisi_ddrc_pmu_module_init`/disable CONFIG_HISI_PMU; maintainer: "FW advertises too many DDRC PMU blocks". Not fixed by MPAM patches. |
| A2-2 UART | DSDT `_SB.UART` PNP0501 bogus QWordMemory 0x3F00003F8 | **CONFIRMED anomaly; latent/config-dependent, NOT proven boot blocker** | DSDT lines 4829-4859: `_HID "PNP0501"`, `_CRS` QWordMemory base 0x00000003F00003F8 len 8, IRQ 0x1E4, clock-frequency 0x1C2000; real console COM0 ARMH0011 0x94080000 IRQ141 + SPCR. On arm64 defconfig `CONFIG_PNP=n` so SERIAL_8250_PNP not built; distro kernels with PNP=y may probe/register bogus port; Windows boot proof (external) did not need UART fix. |
| C8 / DBG2/SPCR | SPCR present/installed; DBG2 absent; debug only | **CONFIRMED** | SPCR (rev2, len 0x50, iface 3 PL011, GAS 0x94080000 32-bit, GSIS 141, baud 7) is in storage and installed (AcpiPlatform 0x3aa8 always returns 1 so SPCR skip branch at 0xa8c is dead). No DBG2 signature in FV/image. Debug only. |
| C9 / Windows 24H2 | FEAT_LRCPC absent + MPAM affects Win11 24H2+, not Win10 | **CONFIRMED externally (no BIOS register read possible here)** | Blog 24H2 confirms MPAM trap + LRCPC/ldapr requirement; TaiShan v110 lacks LRCPC; not relevant to Windows 10. |
| C10 | Runtime MADT GICD Version=4 survives | **CONFIRMED anomaly; NOT boot blocker** | Static GICD version byte=4; UpdateMadtInfo changes only base to 0xaa000000 and moves tail; version remains 4. Linux supports GICv4; external Windows boots with same table set. |
| A6 / B8 | FACS HardwareSignature corrupted to 0x4f52 | **CONFIRMED; A's 0xa14f FALSE** | FACS.bin original bytes 8..11 = `52 a1 00 00` (0xa152); byte9 is inside HardwareSignature (FACS has no checksum field). With byte9=0 sum=0xb1 -> checksum 0x4f stored at +9 -> bytes `52 4f 00 00` = **0x00004f52**. AcpiTableDxe FACS branch skips checksum; value survives. |
| A7 / B6 | IORT1 rejected unconditionally; IORT2 installed regardless of SmmuEnable; SMMU byte cleared; GNVS mismatch | **CONFIRMED (stronger: UpdateSMMU dead unconditionally)** | `0xef0` reads SmmuEnable from *(0x200a0fe8000)+0x84 = 0x200a0fe8084, logs "Pangea, SMMU Byepass.", writes 0 to source byte, **also zeroes saved stack byte at 0xfbc**, so debug prints 0 and `0xd38` call is unreachable. `0xe48` returns 1 if any IORT node type 3/4 -> `EFI_ABORTED` regardless of SmmuEnable. IORT1 has 4 SMMUv3 nodes -> rejected; IORT2 none -> installed. GNVS[4] was filled at entry with original byte before clear -> DSDT SMMU may mismatch IORT. IORT1 SEC0 mapping OutputReference=0x138 (not node start), absent SEC0/MB5E/MBI4/root RDE0 in DSDT. |
| A9 | PCCT doorbell in SCMI MMIO aperture | **CONFIRMED note** | 0x202010008 inside DSDT `\_SB.SCMI` HISI0351 `_CRS` 0x202010000-0x20201FFFF; no mainline SCMI ACPI driver conflict currently; Linux ignores access width. |
| B7 / UpdateDsdt | e0829681 UpdateDsdt no-op on real DSDT; first-byte-only bug if matched | **CONFIRMED** | No HISI00C1/HISI00C2/HISI0162, no ETH devices, no local-mac-address in DSDT; SAS0/SAS1 have only `_ADR`+`_DSD` (no `_HID`); GetDeviceInfo requires HID match then 4-char ETHn/SASn name. Thus `_DSD` loop never reached. If reached, value byte loop `0xbb0..0xc2c` requires GetOption(child,1) DataType 4; `sas-addr` AML package contains element1 `OneOp` (0x01) and ZeroOp (0x00), causing early stop after byte0 written. No other driver references local-mac-address/sas-addr/HISI00C1/C2/0162. |
| A8 GTDT | Timer flags 0x6 active-low; watchdog flags 0x1 edge | **CONFIRMED spec deviation; non-blocker** | GTDT.bin flags at 0x34/0x3c/0x44/0x4c = 0x6; watchdog entry type1 len0x1c at 0x60, IRQ 88 flags@0x78=0x1. Linux tolerates arch timer polarity; watchdog edge flag questionable. |
| A2-5 / A2-6 PMU | PMU scl-id=3 hardcoded; L306/L307 gated by PGIF==0x55; possible L3C_VERSION hang | **CONFIRMED code/DSDT anomaly; latent risk** | DSDT L300-307/DDR0-3/HHA0-1 `_DSD scl-id=3`; PSTA hides ccl>5 only when PGIF==0x55 (else L306/L307 present and hisi_l3c_pmu `readl(L3C_VERSION)` at 0x901E1CF0/0x901F1CF0 risk). Runtime MADT Aff2 runtime 0x08/0x18 (or +0x09/0x19) not static 1/3/5/7; scl-id=3 matches SCCL P=3 only. |
| A2-8 TPM | TPM missing `_HID`, `_ADR=0`, DeviceSelection=8 vs num-cs=1; mainline SPI HISI0333 unsupported | **CONFIRMED anomaly; non-blocker** | DSDT lines 5388-5416; `_CID {"SMO0768"}`, no `_HID`; SPI0 HISI0333 while mainline spi-hisi-kunpeng matches HISI03E1; `_DSD cs-gpios` integer invalid. TPM unusable mainline/Windows, not boot blocker. |
| A2-9/A2-10/A2-13 | 9 devices both HID+ADR; MB30..3D overlapping identical CRS; AML `_DSM`/`_OSC` issues | **CONFIRMED anomalies; non-blockers** | Parser found 9 both HID+ADR (GPO0, I2C0-4, NAD, EMMC, SPI0); 14 MBIGEN identical 0xA8080000 range num-pins=1 (Linux irq-mbigen can bind non-exclusively if CONFIG_HISILICON_IRQ_MBIGEN + IORT named components; Windows no driver); `_DSM` missing returns / `_OSC` Else CDW1-before-CreateDWordField are latent. |

---

## 2. MPAM root cause (C1/B13): confirmed, with exact evidence

### Image/FIP layout
- Raw image 16 MiB, `0xba0000`: FIP magic `0x12345678aa640001` (LE bytes `01 00 64 aa 78 56 34 12`).
- FIP entries (header 16 bytes + 40-byte entries):
  - entry0 UUID `5ff9ec0b4d223e4d...`, offset 0xb0, size 0x3010 -> `0xba00b0..0xba30c0`.
  - entry1 UUID `47d4086d4cfe98469b952950cbbd5a00` = `6d08d447-fe4c-4698-9b95-2950cbbd5a00`, offset `0x30c0`, size `0x10230` -> **BL31 `0xba30c0..0xbb32f0`**.
  - entry2 UUID `d6d0eea7fcead54b...`, offset 0x132f0, size 0x182 -> `0xbb32f0..0xbb3472`.
- `v1.4(release):3eef59d-dirty` at `0xb924e8`, `0xba1930`, `0xbaefc8`; BL31 has `"Unhandled Exception in EL3."` @ `0xbb1e74`, `"Unhandled Interrupt Exception in EL3."` @ `0xbb1e9a`, `"PANIC in EL3"` @ `0xbb1e5b`. No MPAM emulation handler.
- `grep`/byte scan: `MPAM`, `mpam`, `MPAM3` = 0 occurrences in 16 MiB raw image, nested_full.fv, and all extracted files; no `"MPAM"` ACPI table signature in any raw ACPI section (ACPI storage tables only: FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT, IORT×2, PCCT, SSDT×2).

### Sysreg scan
Capstone-decoded exact encodings (verified):
- `msr mpam3_el3, x0` = `0xD51EA500` (S3_6_C10_C5_0)
- `msr mpam2_el2, x0` = `0xD51CA500` (S3_4_C10_C5_0)
- `mrs x0, mpamidr_el1` = `0xD538A480` (S3_0_C10_C4_4)
- `mrs x0, mpam1_el1` = `0xD538A500` (S3_0_C10_C5_0)
- `msr mpam0_el1, x0` = `0xD518A520`
- `msr mpamhcr_el2, x0` = `0xD51CA400`

Scanning every 4-byte word in `0xb90000..0xbc0000` and every PE `.text` for MSR/MRS with CRn=10 found only MAIR/AMAIR instructions in BL31:
`0xbad7a0 msr mair_el3,x1`, `0xbae7d8 mrs x13,mair_el3`, `0xbae838 mrs x14,mair_el1`, `0xbae83c mrs x15,amair_el1`.
**Zero** MPAM (CRm=4/5) accesses in BL1/2/BL31 or UEFI (UEFI PE `.text` had 0 CRn=10 hits at all).

### Reset state / architecture
TF-A master `include/arch/aarch64/arch.h` (independently fetched):
- `MPAM3_EL3 = S3_6_C10_C5_0`, `MPAM3_EL3_MPAMEN_BIT = 1<<63`, `MPAM3_EL3_TRAPLOWER_BIT = 1<<62`,
  `MPAM3_EL3_RESET_VAL = MPAM3_EL3_TRAPLOWER_BIT`.
So reset `MPAM3_EL3 = 0x4000000000000000` (TRAPLOWER=1, MPAMEN=0). TF-A v1.4 source has no MPAM reference; BL31 never writes the register. CPU advertises MPAM v1.0 (external CPU/docs + Linux takes MPAM path; can't read ID reg from image). Accesses to MPAM regs from EL2/EL1 therefore trap to EL3; BL31 has no handler -> EL3 exception loop/panic (openEuler reports Undefined instruction Oops at `__init_el2_mpam`'s `SYS_MPAM2_EL2` access).

### User's 3 Linux patches verified against v6.13/v6.14 source
- Patch 1: `arch/arm64/include/asm/cpufeature.h:616 id_aa64pfr0_mpam()` forced false.
  - Blocks `cpuinfo.c:482-483` (`info->reg_mpamidr = read_cpuid(MPAMIDR_EL1)`),
    `cpufeature.c:1181-1182 init_cpu_ftr_reg(SYS_MPAMIDR_EL1,...)`,
    `cpufeature.c:1440-1442 check_update_ftr_reg(SYS_MPAMIDR_EL1,...)`.
- Patch 2: `arch/arm64/include/asm/el2_setup.h:252-262 __init_el2_mpam` (called from `init_el2_state:282`); branch `.Linit_mpam b .Lskip_mpam` skips `msr_s SYS_MPAM2_EL2,xzr`, `mrs_s x0,SYS_MPAMIDR_EL1`, `msr_s SYS_MPAMHCR_EL2,xzr`. This is the **first** MPAM access on a normal EL2 boot.
- Patch 3: `arch/arm64/kernel/cpufeature.c:2412 test_has_mpam()` returning false. Without it, `has_cpuid_feature()` (ARM64_CPUID_FIELDS(ID_AA64PFR0_EL1, MPAM, 1)) is still true from raw sanitized ID, so it would execute `read_sysreg_s(SYS_MPAM1_EL1)`. Returning false also prevents `.cpu_enable = cpu_enable_mpam` (`write_sysreg_s(0, SYS_MPAM1_EL1)`) and disables ARM64_MPAM capability (KVM trap setup path).
- All three are necessary to eliminate all three access groups; semantically equivalent to latest upstream `arm64.nompam` documented in `docs.kernel.org/arch/arm64/mpam.html` ("TRAPLOWER, which resets to 1... Where it does neither... boot fails").

### patch_bl fix verified in this image
`d920s10/patch_bl.c` init pattern `FF 44 03 D5 00 00 80 D2 40 11 1E D5` (`msr daifclr,#4; mov x0,#0; msr cptr_el3,x0`) matches inside BL31 at **`0xba3148`** and **`0xba32e0`** (also at `0xb90084`, outside BL31, ignored by tool). Stub string at `0xbb1e9a` aligned to **`0xbb1e9c`** where patch_bl writes:
`mov x0,#0x8000; lsl x0,x0,#48; msr S3_6_C10_C5_0,x0; isb; mov x0,#0; ret`
=> `MPAM3_EL3 = 0x8000000000000000` (MPAMEN=1, TRAPLOWER=0) on boot paths. This is a firmware omission, not a CPU erratum; newer Huawei BIOS 1.70+ enables MPAM; openEuler thread confirms odd BIOS MPAMEN=0 causes failure. No MPAM ACPI table means Linux MPAM driver still has no MSC after fix, but boot succeeds.

---

## 3. PCCT runtime + Windows blocker; RTC0

### PCCT exact bytes (static `PCCT.bin`, nested 0x4d717c)
Header: sig `PCCT`, length 0x8a, rev 1, checksum 0 statically, OEM `HISI  ` / `HIP08   `.
- `+0x24 Flags = 0x00000000`
- `+0x28 Reserved (u64) = 0x00000000000000cb` (spec: 0)
- subtable `+0x30`: type 0x02, len 0x5a; `+0x32 PlatformInterrupt = 0xffffffff`; flags 0; reserved 0
- `+0x38 BaseAddress = 0` -> runtime patched `0x0000000044000000`
- `+0x40 Length = 0x10000`
- `+0x48 Doorbell GAS`: space=0, BitWidth=32, BitOffset=0, **AccessWidth=1**, Address=`0x0000000202010008`; PreserveMask=0, WriteMask=1
- `+0x6e PlatformAck GAS`: identical fields/address `0x202010008`; Ack masks 0/1
- latency 40, max access rate 0, min turnaround 10.

CppcInitDxe `0xab0` (`PCCT` signature compare at 0xab4/0xab8): `str x0,[x1,#0x38]` with 0x44000000; `str x0,[x1,#0x40]` with 0x10000; returns 0. `0x808` zeroes byte9, CheckSum8 (`0x1290->0x11f0`), stores byte9; AcpiTableDxe also recomputes. Expected runtime checksum **0xa6** with base/length patched; no other malformed fields changed.

### Linux response
- `pcc.c acpi_pcc_probe()` counts type 2 < `ACPI_PCCT_TYPE_RESERVED` => 1 valid subspace; no field validation of Reserved/PlatformInterrupt/access_width.
- `pcc_mbox_probe()`: table Flags bit0 (`ACPI_PCCT_DOORBELL`) is 0 => `txdone_irq=false, txdone_poll=true`; thus `pcc_parse_subspace_irq()` is **not called**, PlatformInterrupt=0xffffffff unused. Doorbell `pcc_chan_reg_init()` checks only BitWidth 32 (passes; maps `bit_width/8 = 4` bytes at 0x202010008), ignores AccessWidth=1. `pcc_parse_subspace_shmem()` sets shmem_base=0x44000000, size=0x10000, latency=40, mrtt=10, mpar=0.
- Linux `cppc_acpi.c` `register_pcc_channel()` -> `pcc_mbox_request_channel()` -> `acpi_os_ioremap(0x44000000, 0x10000)`. On arm64 `arch/arm64/kernel/acpi.c:acpi_os_ioremap()`: if region type is `EFI_LOADER_DATA` and memblock-backed (or not memblock region), it logs `FW_BUG "requested region covers kernel memory"` and returns NULL. Thus PCC channel setup normally fails cleanly (CPPC probe logged/skipped), not a table-parse panic. If the region were mapped (other attribute/config cases), it is not reserved and OS can reuse it. Linux does not reject PCCT at parse time.

### Windows evidence: confirmed vs speculative
Externally confirmed (`dixyes/d920s10` repo + `dixyes.dev/posts/2023/03/27/run-windows-on-d920s10/`):
- Blog: Windows boot failed because PCCT "configured broken"; after deleting PCCT, `MEMORY_MANAGEMENT` bugcheck disappeared, then `ACPI_BIOS_ERROR` appeared; WinDbg identified DSDT RTC0 missing `_HID` or `_ADR`; adding `_HID` via SSDT -> Windows booted.
- `tablesfix.c`: uninstalls PCCT via ACPI SDT/Table protocols when SMBIOS Type4 count `cpus <= 1` (skips multi-socket); injects synthetic `_HID DIXYxxxx` into every DSDT device with neither `_HID` nor `_ADR` (RTC0 plus platform extras); adds `_STA=0` SSDT for offline DDRC; adds DBG2/SPCR for debug; sets GOP FHD resolution; chainloads bootmgr when not run from CLI.
Speculative / not externally proven:
- Exact bugcheck code for `MEMORY_MANAGEMENT` (0x1A is plausible but blog only names error) and which specific PCCT defect triggers it (Reserved 0xcb vs PlatformInterrupt ffffffff vs AccessWidth=1 vs SCMI doorbell vs EfiLoaderData 0x44000000 shared memory). Removal fixes the whole table, so causality per-field remains unproven.
- EfiLoaderData 0x44000000 reclamation as the actual Windows trigger is unproven; it is a real separate defect (below).

### RTC0 exact
DSDT 5421-5438: `\_SB.I2C4.RTC0` has only `_CID {"RX8900"}` (6 chars, invalid 7/8-char ACPI ID), `_CRS` I2cSerialBusV2 addr 0x32, `_STA 0x0F`; no `_HID`/`_ADR`/`_UID`. Independent 328-device parse: exactly one device lacks both HID/ADR = RTC0. MS Learn 0xA5 table: Parameter 1 `0x0D` = "ACPI could not find a required method or object... used if there is no _HID or _ADR present." External blog confirms ACPI_BIOS_ERROR caused by RTC0 and successful boot after SSDT `_HID`.
Linux: ACPI `_CID` alone creates modalias from `RX8900:`; no RTC driver matches 6-char ID; I2C4 can bind; Linux boots without RTC0. Not a Linux blocker.

---

## 4. AcpiPlatform (cb933912) runtime behavior

### (a) Checksum helper and FACS
- `0x7c8(table,len)`: `strb wzr,[x0,#9]; bl 0x2f08 (CheckSum8 -> 0x2e68 sum, neg at 0x2f14); strb w0,[x19,#9]`.
- AcpiPlatform main install loop calls UpdateAcpiTable `0x1ba8`, rejects if error, then unconditionally `bl 0x7c8(table, len)` at `0xae0` for every installed raw section including FACS. FACS handler in `0x1ba8` falls to default `0x1e88` return 0 (not skipped).
- FACS len 0x40, bytes 8..11 = `52 a1 00 00` (0xa152). Zeroing byte9 gives sum 0xb1 => checksum byte 0x4f stored at offset 9 => bytes `52 4f 00 00` = **HardwareSignature 0x00004f52**.
- AcpiTableDxe `AddTableToList 0x11b0`: FACS branch at `0x135c -> 0x1554` updates FADT FirmwareCtrl pointer (and X_FIRMWARE_CTRL if >4GB) and jumps to `0x159c -> 0x16fc` **skipping** the checksum call at `0x16d8/0x16f8`; DSDT branch `0x1608` updates FADT Dsdt/XDsdt and then falls through checksum at `0x16d8`. Checksum helper `0xa00` zeroes byte at offset (x2=9), sums len bytes, stores negative.
- Result: FACS `0x4f52` survives to OS; FADT pointers/checksums and all non-FACS table checksums valid at runtime. Static zero checksums in FACP/GTDT/MCFG/SPCR/APIC/PCCT are not bugs.

### (b) MADT runtime rebuild (UpdateMadtInfo `0x1818`, GICC gen `0x14f0`)
- `0x1818`: computes `w20 = table + 0x282c` (old GICD tail in 96-entry static template); writes GICD Base=`0xaa000000` at `[table+0x282c+8]` (`0x1858-0x185c`); reads 0x9038e030 (dead w2 arg); loops socket x22=0..1 with w21 starting 3 (+4 per socket):
  - `0x29c8(socket)`: reads `w19 = *(u32*)0x660c = 2`; `0x3a90()` returns byte at `0x6564 = 0`; `cbz` taken -> returns `(socket == 0)`. **Socket0 always present, socket1 always absent** on this image.
  - `0x2370()` returns constant `0x81180000` = `w24` (`mov w24,#-0x7ee80000`) -> always equal -> calls `0x14f0` twice per present socket with w3 = w21-2 and w21: socket0 scc=1 and 3; socket1 (dead) scc=5 and 7.
- `0x14f0`: asks `PlatformGetCoreCount 0x2188`; `clusters = ret/4` (1 or 2); loops clusters × 4 cores:
  - Writes 0x50-byte GICC at `table+0x2c+count*0x50`: type 0x0b, len 0x50, +4 CPUif=uid, +8 UID=uid, +0xc flags=1, +0x10 parking=0, +0x14 perf GSIV=0x17, +0x20 GICC base=0x9b000000, +0x28 GICV=0x9b020000, +0x30 GICH=0x9b010000, +0x38 VGIC IRQ=0x19, +0x3c GICR base (8B), +0x44 MPIDR (8B), +0x4e SPE GSIV=0x15. `0x4884` always returns 0 (`mov w0,#0; ret`), so skip-core branch never taken; all cores emitted.
  - MPIDR = `(scc << 19) | (cluster << 16) | (core << 8)` => Aff2=(scc<<3)|cluster, Aff1=core, Aff0=0.
  - GICR base via `0x39b0(scc)`: `w2=scc&3`, `x19=table_9030[w2]` (idx1=0xac000000, idx3=0xa8000000; idx0/2=-1, idx4..7 unused), `node=(scc>>2)&3`, adds `0x2a28(node)=node<<45`, then +0x2100000 + (cluster*4+core)<<18. For scc1: 0xae100000 + index*0x40000; scc3: 0xaa100000 + index*0x40000.
- `0x2188 PlatformGetCoreCount`: writes 1 to 0x94190034/58/6c, toggles GPIO regs 0x94100004 / 0x94110004, reads 0x94100050/0x94110050; BDCFG = bit10(0x94110050)?4 + bit5?2 + bit28(0x94100050)?1; returns **4 iff BDCFG==1, else 8**.
- **Runtime GICC count = 2 SCCLs × (4 or 8) = 8 or 16** (not 4/8). On an 8-core D920S10, expected BDCFG=1 -> PlatformGetCoreCount=4 -> **8 GICCs** (UID 0..7; Aff2 0x08 for UIDs 0..3, 0x18 for UIDs 4..7; GICR 0xae100000..0xae1c0000 and 0xaa100000..0xaa1c0000). If the board reports 8 cores/SCCL -> 16 GICCs (UID 0..15; Aff2 0x08,0x09,0x18,0x19).
- Then memmove tail `0x3898(dst=table+0x2c+count*0x50, src=table+0x282c, len=oldlen-0x282c)`; `table.length = oldlen + newptr - oldptr` (`0x193c-0x1948`).
- `UpdateMadt_ITS 0x1ab0` (called after 0x1818 via 0x1b18): unconditionally `table.length -= 0x3c` (60 = 3 ITS entries), no parsing, regardless of socket/config. With 0x3c subtract: **final runtime length = 0x58 + count*0x50** (0x2d8 for 8 GICCs, 0x558 for 16). Tail = GICD (base 0xaa000000, version **4**, unchanged) + 1 ITS (id 0, base 0x202100000).
- Static zero gap (`0x1e2c..0x282c`) and stale 96-GICC template never reach OS; GICD version 4 does.

### Socket1 GICR bit46 vs bit45 resolution
- Runtime `0x39b0/0x2a28` computes **1<<45** (`lsl x0,x0,#0x2d`) for socket node 1, yielding 0x2000ae100000/0x2000aa100000 for scc 5/7.
- Static APIC has scc 5/7 GICR = 0x4000ae100000/0x4000aa100000 (bit46); table 0x9030 indices 5/7 also contain 0x4000ac000000/0x4000a8000000, but `0x39b0` masks `scc&3` and only reads indices 0..3, so indices 4..7 are dead stale entries. Static MADT likely used those stale entries directly.
- DSDT socket1 PCIe window `PCI7` = 0x200148800000 vs socket0 `PCI1` = 0x148800000 => socket1 offset = 0x200000000000 = **bit45**. dixyes `hob.c` uses 0x4000... only for sockets 2/3 and has odd 0x9cd20000 for socket1, suggesting bit46 may belong to socket2/3 in multi-socket address maps; for socket1 runtime formula bit45 matches DSDT PCI windows.
- On this image socket1 path is dead (`0x29c8(1)` always false), so mismatch is latent/static-template only. A/C's "static bit46 wrong for socket1" is supported; B's "bit46 intentional for socket1" is not supported; hob.c bit46 evidence applies to sockets 2/3, not socket1.

### (c) IORT selection `0xef0`
- `0xe8c`: requires one ITS group node (unless 0x3a90()!=0; it is 0). Both IORT1/IORT2 have 1 ITS node -> pass.
- Reads OemConfig (dead), reads SmmuEnable byte from `*(0xa488)=0x200a0fe8000 + 0x84 = 0x200a0fe8084`, prints "Pangea, SMMU Byepass.", **writes 0 to source byte**, then `strb wzr,[x29,#0xce]` clears saved copy too.
- `0xe48`: returns 1 if any node type 3 or 4 (SMMU/SMMUv3). If 1 -> x19=EFI_ABORTED `0x8000000000000015`; if 0 -> returns 0; `0x1008` tests saved SmmuEnable (always 0) -> `0xd38` is unreachable dead code.
- IORT1 has 4 SMMUv3 nodes -> always rejected; IORT2 has no SMMU -> always installed, regardless of SmmuEnable. `0x1ba8` returns error for IORT1 -> main loop frees/skips it.
- IORT1 details: node22 `\_SB_.SEC0` mapping OutputReference=`0x138` (inside SMMUv3 node2 0xcc..0x14b, not a node start); named `\_SB_.MB5E` absent; `\_SB_.RDE0` only nested under PCI3/PCI9 P2P0, not root. IORT2: node17 `\_SB_.SEC0`, node18 `\_SB_.RDE0`, node19 `\_SB_.MBI4`; SEC0/RDE0/MBI4 paths absent at root; POE1/MB30..3D exist; POE0 omitted. Structurally IORT2 nodes sum exactly 0x590, checksum valid; Linux ignores unmatched named components.
- GNVS inconsistency: GNVS[4] filled at entry (`0x980-0x988`) with `read8(0x200a0fe8084)` before UpdateIort clears source; if original byte was 1, DSDT `_DSM` methods see `SMMU==1` and skip PCIe HQM/RQM writes while IORT2 says no SMMU.

### (d) DSDT GNVS patch `0x1b48`
- Scans DSDT bytes for dword `"GNVS"` with preceding byte `0x80` (OpRegionOp). On match: `stur w2,[x1,#6]` writes low32 of GNVS pool pointer (from global `0xa500`, allocated `AllocatePool(EfiACPIMemoryNVS=0xa, 0x1000)` at `0x85c-0x874`), and `sturh w5,[x1,#0xb]` writes 0x1000 (replaces 0xAA55). Only 32-bit truncation risk if pool >4GB; static `0xFFFF0000/0xAA55` is placeholder, not bug.
- GNVS bytes: [1]=0x200a0f80310, [2]=0x200a0f80312, [3]=0x200a0f80313, [4]=0x200a0fe8084, [5]=OemConfig[0x397], [6]=bit1(*(u32*)0x200a0fe8000). DSDT fields: MPBF=1, STBO=2, PGIF=3, SMMU=4.

### (e) SRAT/SLIT dead
- `0x1ba8` recognizes "SRAT" -> 0x1c4c and "SLIT" -> 0x1e3c, but ACPI storage files contain no SRAT/SLIT (only the 12 raw tables listed), no driver creates them, no SRAT/SLIT table signatures exist. Handlers never execute. Single-node missing SRAT/SLIT is benign.

### (f) FADT/FACS/DSDT pointers and AcpiTableDxe
- Static FACP: FACS/DSDT/X_FACS/X_DSDT all 0; Flags 0x00300000 (HW_REDUCED + LOW_POWER_S0), ARM_BOOT_ARCH=1 PSCI/SMC, minor 2.
- AcpiTableDxe `InstallAcpiTable 0x1918` -> `AddTableToList 0x11b0`: allocates FACS/UEFI in EfiACPIMemoryNVS (0xa), others EfiACPIReclaimMemory (9); FACS branch 0x1554 fills FADT FirmwareCtrl (and X_FIRMWARE_CTRL if >4GB) and recomputes FADT checksum; DSDT branch 0x1608 fills FADT Dsdt (+XDsdt at +0x8c) and recomputes; default/DSDT/FACP checksum at 0x16d8/0x16f8 via 0xa00 offset9; FACS skips checksum. So runtime FADT pointers valid; FACS byte9 remains 0x4f.

---

## 5. AcpiPptt (65766562) — conflict resolved, BUG-B1/B3 false

### No duplicate PPTT (resolves C5/A5 vs B2)
- ACPI storage file `7e374e25` (`0x4b6978`, size 0xac9c) has exactly 9 raw sections: FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT, IORT (0x7a8), IORT (0x590). No PPTT.
- `nested_full.fv` PPTT occurrences: 0x4cc182/0x4cc1d9/0x4cc1f4 (strings/debug inside AcpiPptt PE) and **0x4ce5c0**. File map: AcpiPptt FFS file at `0x4c7e20` size `0x706e` ends `0x4cee8e`; PE raw section starts `0x4c7e78` size 0x7004; template 0x4ce5c0 - 0x4c7e78 = **0x6748** = PE `.data` offset (`.data` VA/file 0x6740, size 0x6c0). Template bytes: `50 50 54 54 24 00 00 00 01 00 48 49 53 49 20 20 ...` (PPTT len 0x24 rev 1 OEM HISI HIP08).
- Driver entry `0xf50`: locates AcpiTableProtocol + AcpiSdtProtocol, creates ReadyToBoot event via helper `0x1e00` with callback `0x798`. Callback `0x798` closes event (`[gBS+0x70]`) then builds once: allocates zero pool 0x8000 (`0x1cec`), copies 0x24 bytes from 0x6748 (`0x980-0x994`), finds APIC via AcpiSdt->GetAcpiTable index 0..0x13 (`0x9a0..0x9f0`; aborts/frees if not found), builds tree, checksum `0xe88` (`0x11c0->0x1120`, stores +9), `InstallAcpiTable` via `[proto+0]` at `0xe98-0xeb4`, frees pool (`0xeb8`). No `UninstallAcpiTable` call; no retry after event close. **Only one dynamic PPTT installed at ReadyToBoot; no static PPTT stub installed.**

### Exact builder structure and bug re-derivation
- Cache templates built at `0x7b8..0x974` into .data 0x6790 (4×0x18: L1I, L1D, L2, L3); node helper `0x640(table,&remaining,parent,acpi_id)` appends 0x20-byte Processor node (flags 0x12, Parent=w2, ACPI ID=w3, NumPrivate=3, private offsets to 3 cache structs; L1I/L1D NextLevel set to L2 offset; L2 NextLevel 0).
- MADT parse starts at madt+0x2c, stride entry length. For each GICC with flags bit0:
  - `mpidr=[entry+0x44]`; Aff2 = bits16..23; Aff1 = bits8..15 (core); `0x1364()` returns 1 always (`mov w0,#1;ret`), so new-decode path always:
    `P=(Aff2>>3)&0xf` (stored `[x29+0x78]`), `Q=(Aff2>>5)&3` (`[x29+0x70]`), `R=Aff2&7` (x25), `core=Aff1` (`[x29+0x6c]`), UID=`[entry+8]`.
  - Socket/root node if A[Q]==0 at 0x6d00: 0x18 node flags 0x11, Parent 0, ID 0, NumPrivate 1 -> offset to ID template 0x1e at 0x6770 (Type 2 len 0x1e VendorId "HISI", ids 0).
  - SCCL node if C[P]==0 at 0x6d08: 0x18 node flags 0x10, Parent=A[Q], ID 0, NumPrivate 1 -> hardcoded L3 cache (0x18).
  - Cluster node if D[(P<<3)|R]==0 at 0x6bf8: **store index** `0xcf4..0xd08`: x0=P<<3, x1=x0+R, x1<<=2, D[x1]=table.length, and **`str x0,[x29,#0x78]`** overwrites stack slot with P<<3. Creates 0x14 node flags 0x10, Parent=C[P], ID 0, NumPrivate 0.
  - Core node: `0xda4: ldr x2,[x29,#0x78]` = P<<3; `add x0,x2,x25` = P<<3+R; E index = `((P<<3+R)*4+core)` at 0x67f0; if new: `ldr w2,[x24,x0]` = D[(P<<3)|R] cluster offset; `bl 0x640(table,&rem,w2=cluster,UID)` -> core node 0x20 flags 0x12 Parent=cluster ID=UID NumPrivate=3 + 3 cache structs.
  - Leaf node: always appended per GICC: 0x14 node flags **0x1e**, Parent = E[...] core node offset, ID = UID, NumPrivate=0, length added; `0xde4..0xe5c`.
- **BUG-B1 FALSE**: B assumed `[x29,#0x78]` stayed P; actual code stores P<<3 at 0xd08. Parent chain is root←SCCL←cluster←core←leaf, L3 attached to SCCL reachable via core→cluster→SCCL cache walk. Simulation (exact algorithm):
  - 8-core (scc 1,3; cluster0; 4 cores each): 21 processor nodes (1 root +2 SCCL +2 cluster +8 core +8 leaf), plus 26 cache structs +1 ID; total length **0x4c2** (B's 0x4c0 off by 2); checksum valid; core parents = cluster offsets 0x8a/0x2be.
  - 16-core (scc 1,3; clusters0,1; 4 cores each): 39 processor nodes, total length **0x8ca** (B's 0x8c8 off by 2).
- **BUG-B2 CONFIRMED**: every CPU has core node flags 0x12 ID_VALID+IDENTICAL ID=UID and leaf flags 0x1e ID_VALID+IS_THREAD+LEAF+IDENTICAL ID=UID => duplicate ACPI processor IDs; all leaves claim IS_THREAD; header rev1 with rev2/ACPI6.3 flags bits 2/3/4. Linux rev1 uses structural leaf detection (`acpi_pptt_leaf_node` ignores LEAF flag), `flag_identical()` returns false for rev<2, `acpi_pptt_cpu_is_thread()` requires rev>=2 -> returns -ENOENT, but `find_acpi_cpu_topology_cluster()` directly reads `leaf->flags & IS_THREAD` (bit2) without revision check; with valid hierarchy and leaf marked thread it walks leaf->core->cluster and finds actual cluster node, so Linux topology/cache setup mostly survives (L3 reachable). Windows strict-parser behavior unverified; external boot suggests tolerated.
- **BUG-B3 FALSE**: E index uses `((P<<3)+R)*4+core`, not `(P+R)*4+core`; no collision for runtime P up to 7/R up to 7 (array 256 dwords = 64 cluster × 4 core). Only OOB if P≥8 (not reachable).
- **BUG-B4 CONFIRMED**: cache flags forced 0x7f; L3 hardcoded Size=0x2000000, Sets=0x800, Assoc=0xf, Attributes=0x0a, LineSize=0x80; 2048×15×128=3.75 MiB vs 32 MiB; L1/L2 attributes derived from CSSELR value bits + CCSIDR WT/WB/RA bits with wrong semantic mapping (e.g. bit31 RA sets write-policy/0x10 bit; L1D iteration still has CSSELR=1 from L1I). Geometry/attribute defects only, not boot.
- **BUG-B5 CONFIRMED**: zero-length MADT subtable logs error then installs partial PPTT; `bl 0x640` return ignored (OOM leaves inconsistent node); 0x8000 buffer enough for 8/16/128 CPUs.
- **Windows 10 blocker assessment**: NOT a hard boot blocker based on external evidence — tablesfix (PCCT removal + RTC0 HID) does not touch PPTT, and Windows ARM64 boots; furthermore B1/B3 false removes the "disconnected hierarchy/L3 unreachable" rationale. Treat as topology/cache correctness + possible strict-ACPI-validation risk only.

---

## 6. CppcInitDxe (5f5439b1)

- Entry `0xc80` allocates fixed **0x44000000..0x4400FFFF** (64 KiB, 0x10 pages):
  - `0xc90-0xca4`: `gDS->RemoveMemorySpace(0x44000000,0x10000)` (`[gDS+0x30]`).
  - `0xcdc-0xcf4`: `gDS->AddMemorySpace(GcdMemoryType=2 SystemMemory, Base=0x44000000, Len=0x10000, Capabilities=x3=-0x7fffffffffffffff=0x8000000000000001 = EFI_MEMORY_RUNTIME|EFI_MEMORY_UC)`.
  - `0xd2c-0xd48`: `gBS->AllocatePages(AllocateAddress=2, MemoryType=2 EfiLoaderData, Pages=0x10, &base=0x44000000)`.
  - Never retyped/reserved/freed: no FreePages/SetMemoryAttributes calls; module only calls Remove/Add/Allocate/ZeroMem/MmioWrite64/init/InstallAcpiTable.
  - `0xd84` ZeroMem(0x44000000,0x10000); `0xd90-0xda0` MmioWrite64(0x200a0f80330, 0x44000000) and MmioRead64 debug; `0xdec` init SRAM `0x698`; `0xdf4` install tables `0xaf8`.
  - Risk: memory type is OS-reclaimable loader data, not ACPI NVS/Reserved, despite PCCT BaseAddress pointing to it; GCD caps UC|RUNTIME are inconsistent with normal RAM and may affect EFI memmap attributes. Linux arm64 `acpi_os_ioremap()` rejects EFI_LOADER_DATA/memblock-backed mapping (FW_BUG) -> PCC channel init fails; if mapped/attributes permit, OS reuse corrupts PCC. Windows may reclaim or validate differently; part of speculative PCCT mechanism.
- SRAM init `0x698`:
  - base+0 `0x50434300` ("PCC\0"), base+4 `0x00010000` (command=0, status=1).
  - `w20 = PLL3 frequency/1000` via `0x14f0(3,0)`; writes 128 blocks of 0x64 bytes starting base+8, ending base+0x3208 (only first 6/4 referenced by SSDTs):
    +0x00=w20 (Highest), +0x04=w20 (Nominal), +0x08=0x61a80 (400000), +0x0c=0x30d40 (200000), +0x2c=1 (ReferencePerformanceCounter), +0x30=1 (DeliveredPerformanceCounter); rest zero.
- SSDT selection `0x988` (called from `0xab0` for "SSDT"):
  - Loads global dword at 0x45a4; **initial value 0 in PE `.text` (offset 0x45a4 bytes 00 00 00 00 40 42 0f 00) and no store anywhere in module** (only load at 0x998; literal at 0xaa0). Therefore nonzero-global path is dead on this image.
  - Actual target `w19 = byte[0x200a0fe8085] == 1 ? 0x20 : 0x18`. (`0x10` branch exists only when global!=0 and byte other than 0/1 -> dead.)
  - Compares `*(u32*)(table+0x18)` (OEM Revision) with w19; equal: debug "Select %d cores SSDT", `str wzr,[x20,#0x18]` (zero OEM rev), return 0; unequal: return `0x8000000000000015` (EFI_ABORTED), section skipped.
- PCCT/SSDT install loop `0xaf8`:
  - Locates AcpiTableProtocol and FV file `bdd079a1`; ReadSection raw sections index 0.. in order PCCT (0x4d717c, table len 0x8a), SSDT1 (0x4d72e0, rev 0x18, len 0xe64a), SSDT2 (0x4e5930, rev 0x20, len 0xe56a).
  - For each: `0xab0(table)`; error (non-selected SSDT) -> FreePool and continue; size check; checksum `0x808`; InstallAcpiTable; FreePool. PCCT always accepted and patched (if allocation succeeded); exactly one SSDT installed with OEM rev 0.
  - Both SSDTs define `_CPC` for CPU0..C127 (128 scopes; `_CPC` rev2, 21 entries, 15 PCC GAS + 4 null SystemMemory; `_PSD` coord 0xFD). SSDT1 groups 24 CPUs/domain (domains 0..5; NumProcessors 0x18); SSDT2 groups 32 (domains 0..3; NumProcessors 0x20). Runtime 8/16 CPUs all fall in group0 (PCC base offset 0x0), sharing CPU0's PCC block, with `_PSD.NumProcessors` claiming 24/32 vs 8/16 present. Linux `acpi_get_psd_map` does not enforce NumProcessors; cpc validation checks PCC register bounds against 0x10000 (all offsets <=0x1f4/0x12c fit). Functional mismatch, not proven boot blocker.
  - Static PCCT checksum 0 is fixed by CppcInitDxe `0x808` and again AcpiTableDxe.

---

## 7. AcpiPlatform_e0829681 UpdateDsdt

- Entry callback `0x5e8` (ReadyToBoot event created at 0x6c8), locates `ffe06bdd` GUID (actually AcpiTableProtocol, only prerequisite check), calls `UpdateAcpiDsdtTable 0x12e8`; closes event.
- `0x12e8`: locates AcpiSdtProtocol, loops table index 0..0x13 (20); finds DSDT, opens handle, recursively walks Scope (`0x1240`, opcode 0x10) and Device (`0x5b 0x82`) objects.
- Device classification: for each device child named `_HID`, compares string against table at 0x6488 = `{"HISI00C1","HISI00C2","HISI0162"}` (`0x101c-0x103c`). Only on match calls `GetDeviceInfo 0xcf0`, which requires device name length 4 (`cmp x0,#4`) and last char digit (`'0'..'9'`) then prefix `"ETH"` (type 1) or `"SAS"` (type 2) via `0x1668` comparisons with `0x45e7`/`0x45eb`.
- Then `_DSD` walker `0x9d0` searches properties `"local-mac-address"` or `"sas-addr"`, and for value package elements loops bytes fetching GetEnvMac (6 bytes) / GetSasAddress (8 bytes); writes each via GetOption(child,1) DataType==4 + SetOption(...,1 byte) at `0xbb0-0xc2c`, stopping on first error; recomputes DSDT checksum at `0x13d8`.
- Actual DSDT: `HISI00C1/C2/0162` = 0 occurrences; no ETH devices; 4 SAS devices (`PCI5.SAS0/1`, `PCIB.SAS0/1`) have only `_ADR` + `_DSD` (`sas-addr` package) + `_DSM`, **no `_HID`**; `local-mac-address` absent. So classification never occurs; driver only logs banner and recomputes identical checksum -> **no-op on this DSDT**.
- Latent first-byte bug: raw AML for `sas-addr` package e.g. at DSDT.bin 0x2abf: `12 0e 08 0a 50 01 0a 88 0a 20 0a 16 00 00 00` = Package(8) elements `BytePrefix 0x50`, **`OneOp` (0x01)**, BytePrefixes…, **`ZeroOp` (0x00)**, 0x00, 0x00. Driver expects GetOption(element,1) DataType 4 (UINT) and aborts on failure; element1 OneOp has no term1/GetOption fails, so only byte0 gets written before loop stops. (Would leave bytes1..7 stale if a matching device ever existed.)
- No other driver patches SAS/MAC: strings `local-mac-address` (1) / `sas-addr` (5) / `HISI00C1/C2/0162` (1 each) in nested_full occur only in this driver + DSDT AML; no other PE references them. Static SAS addresses remain hard-coded in DSDT.

---

## 8. Conflict resolutions (summary)

| Conflict | Resolution |
|---|---|
| Duplicate PPTT (C5/A5 vs B2) | **B2 correct**: no static PPTT in ACPI storage; 0x4ce5c0 is AcpiPptt PE `.data` offset 0x6748 template; only one dynamic PPTT installed at ReadyToBoot; no uninstall call. |
| Runtime MADT GICC count (A/C 4/8 vs B 8/16) | **B-style 8/16 correct**: two SCCL calls per socket0 (scc=1,3), each emits PlatformGetCoreCount (4 or 8) × clusters => 8 or 16 GICCs. D920S10 8-core expected BDCFG=1 => 4/SCCL => **8 GICCs**, MADT length 0x2d8. 16 GICCs => length 0x558. A/C conflated per-SCCL vs total. |
| FACS HardwareSignature (0x4f52 vs 0xa14f) | **0x00004f52** (bytes 52 4f 00 00). Byte9 zeroed, sum 0xb1 -> checksum 0x4f stored at offset 9 inside LE dword; A's 0xa14f wrong. |
| IORT selection | IORT1 (4 SMMUv3 nodes) always rejected; IORT2 (no SMMU) always installed; SmmuEnable source 0x200a0fe8084 cleared and saved copy zeroed so 0xd38 dead; GNVS[4] retains original. |
| Socket1 GICR bit46 vs bit45 | Runtime `0x39b0` uses mask `scc&3` indices 0..3 + node<<**45** => 0x2000... for scc 5/7 (socket1); static template's 0x4000... (bit46) matches dead table entries [5]/[7] and is stale. DSDT socket1 PCIe offset is bit45. bit46 in hob.c relates to sockets 2/3. Socket1 path dead on this image anyway (`0x29c8(1)=0`). |
| PPTT B1/B3 bug claims | **False**: stack slot 0x78 overwritten with P<<3 at 0xd08 before core read; parent and E index both use P<<3|R; tree connected, no E collision. Only B2/B4/B5 real (plus rev2 flags in rev1 header). |
| Linux PCCT rejection claim (C) | **False**: Flags=0 => txdone_poll, IRQ parse skipped; Reserved/AccessWidth ignored; table parses. Linux failure (if any) occurs at acpi_os_ioremap of unreserved EFI_LOADER_DATA 0x44000000, not PCCT field validation. |

---

## 9. Final ranked causality

### (A) Why mainline Linux fails without the user's MPAM patch
1. **Primary/certain early boot blocker — MPAM EL3 trap**: CPU advertises MPAM v1.0; this BIOS's TF-A v1.4 BL31 never writes `MPAM3_EL3`; architectural reset `TRAPLOWER=1, MPAMEN=0`; first kernel MPAM sysreg access (`__init_el2_mpam` `msr SYS_MPAM2_EL2` at EL2, then `MPAMIDR_EL1`/`MPAM1_EL1` reads at EL1) traps to EL3; BL31 has no MPAM handler -> EL3 exception loop / Undefined-instruction failure before boot. User's 3 patches cover all 3 access classes; equivalent upstream option `arm64.nompam`; firmware fix `MPAM3_EL3=0x8000000000000000` (patch_bl sets at BL31 0xba3148/0xba32e0 via stub 0xbb1e9c). Not silicon erratum; newer BIOS 1.70+ fixes.
2. **Second independent Linux issue — offline DDRC PMU probe hang**: DSDT unconditionally exposes DDR0..DDR3 HISI0233 (no `_STA`), `hisi_uncore_ddrc_pmu` reads `DDRC_VERSION` at base+0x710 during probe before IRQ; offline DDR2/DDR3 (0x94D40710/0x94D50710 on D920S10) can hang/abort the bus. openSUSE 1200919 confirms freeze; workaround `initcall_blacklist=hisi_ddrc_pmu_module_init` / disable CONFIG_HISI_PMU / SSDT `_STA=0`. Not fixed by MPAM patches; mainline arm64 defconfig has `CONFIG_HISI_PMU=y`, so after MPAM fixes a blacklist/SSDT/patch is still needed unless config disabled or hardware/BIOS fixed.
3. **Additional Linux-relevant anomalies (not proven boot blockers)**:
   - L306/L307 (and MB36/37) exposed if runtime GNVS `PGIF != 0x55`; probing non-existent L3C 0x901E0000/0x901F0000 reads L3C_VERSION at +0x1cf0 -> same class of bus hang risk (conditional on PGIF value; unverified on board).
   - PCCT malformed/EfiLoaderData 0x44000000: Linux accepts table; PCC channel ioremap may fail (FW_BUG -> CPPC unavailable) or memory is reclaimable risk; not a table-parse panic.
   - PPTT defects (duplicate IDs, rev1 flags, L3 geometry/cache attributes): topology/cache sysfs inaccuracies; hierarchy connected; not boot blocker.
   - DSDT 256 CPU devices / SSDT 128 `_CPC` with 24/32 groups vs runtime 8/16: extra CPUs cleanly rejected (`-ENODEV`); remaining CPUs share one PCC block; `_PSD.NumProcessors` not validated by Linux; functional/CPPC correctness issue.
   - UART PNP0501 bogus 0x3F00003F8: latent; arm64 defconfig CONFIG_PNP=n; distro configs with PNP/8250_PNP could bind/probe bogus port.
   - TPM missing HID/CS8/SPI HISI0333 unsupported; MBIGEN overlapping CRS (works on Linux with irq-mbigen + IORT if enabled); IORT named component paths absent/ignored; GTDT polarity/watchdog flags; FACS signature corruption 0x4f52 (S4 only); no DBG2/SPCR differences (debug only); no SRAT/SLIT (single-node OK).

### (B) Why Windows 10 fails (causality split)
1. **Externally reproduced blocker #1 — PCCT**: firmware installs malformed PCCT (Reserved 0xcb; PlatformInterrupt 0xffffffff; GAS AccessWidth=1 with BitWidth=32; Doorbell/Ack at 0x202010008 inside SCMI aperture; BaseAddress 0x44000000 allocated EfiLoaderData/UC|RUNTIME and unreserved). External D920S10 Windows blog: PCCT present -> `MEMORY_MANAGEMENT`; remove PCCT -> that error disappears. Exact field/bugcheck mechanism is **speculative** until WinDbg params/single-field fix tested; removing table fixes it.
2. **Externally reproduced blocker #2 — RTC0 `_HID`/`_ADR`**: DSDT `\_SB.I2C4.RTC0` has only `_CID "RX8900"`; violates ACPI device requirement; Windows bugcheck `ACPI_BIOS_ERROR` (0xA5, parameter 1 `0x0D` per MS docs = no `_HID`/`_ADR`). External blog/WinDbg identifies RTC0 and confirms adding `_HID` via SSDT makes Windows boot.
3. **Windows 11 24H2+ only (not Windows 10)**: MPAM EL3 trap + mandatory FEAT_LRCPC (`ldapr`) absent on TaiShan v110; external blog shows undefshim required; irrelevant to Windows 10.
4. **Speculative / non-blockers for Windows 10** (no external evidence they block; external boot succeeded without fixing them):
   - PPTT anomalies (no duplicate PPTT; hierarchy valid; duplicate IDs/flags/geometry only) — not a hard blocker.
   - DSDT 256 CPU devices vs MADT 8/16; SSDT `_CPC` 128 / PSD 24/32 mismatch — external Windows boot tolerates.
   - GICD version=4 in runtime MADT — external Windows boots with it; not blocker.
   - UART PNP0501 bogus resource — not touched by external fixer; external Windows boots.
   - PCCT 0x44000000 EfiLoaderData reclamation — could contribute to MEMORY_MANAGEMENT mechanism but unproven; removing PCCT removes it.
   - DBG2 absent / SPCR present — debug output only, not boot requirement (external fixer added DBG2/SPCR for serial debug).
   - No BDS/OS whitelist found: raw/nested strings contain no `whitelist`, `ubuntu`, `redhat`, `bootmgfw`; only capsule "Windows" strings. `tablesfix.efi` is chainloaded only because it must run as a UEFI pre-boot patcher; no evidence BDS blocks Windows. GOP resolution change is for display without GPU driver.
   - Level-2 observations: IORT2 named components absent/ignored; GNVS SMMU inconsistency; FACS signature corruption; UpdateDsdt dead code/first-byte bug; GTDT flags; FADT static zeros fixed at runtime.

### (C) Other real BIOS bugs vs benign/speculative
**Real firmware bugs (confirmed, mostly non-boot-blockers):**
- AcpiPlatform checksum helper corrupts FACS HardwareSignature byte9 -> 0x00004f52 (should skip FACS).
- AcpiPptt PPTT: duplicate ACPI processor IDs on every core+leaf; rev2 flag bits (IS_THREAD/LEAF/IDENTICAL) in rev1 header; IS_THREAD on every leaf; inconsistent L3 geometry (32 MiB vs 3.75 MiB product); cache attributes/flags sloppy; zero-length MADT entry installs partial PPTT; ignored 0x640 OOM. **Not** duplicate PPTT; **not** parent-index/E-array bug.
- CppcInitDxe allocates PCCT shared memory 0x44000000 64 KiB as EfiLoaderData with GCD UC|RUNTIME caps, never reserves/retypes; SSDT grouping 24/32 vs runtime 8/16 and PSD mismatch; 0x10 branch dead on this image (global 0); PCCT malformed fields not fixed.
- AcpiPlatform UpdateIort clears SmmuEnable but leaves GNVS copy stale; dead SMMU proximity update; IORT1 invalid SEC0 OutputReference 0x138 + missing named component paths in IORT1/IORT2; IORT1 rejected/IORT2 installed.
- UpdateDsdt (e0829681) no-op on actual DSDT (no matching HIDs/ETH, SAS lacks HID); latent first-byte-only patch bug; wrong prerequisite protocol GUID check.
- DSDT/SSDT: RTC0 missing HID/ADR + invalid CID; UART PNP0501 bogus QWordMemory 0x3F00003F8; 256 CPU devices vs 8/16 MADT; TPM missing HID/ADR/CS8 invalid; 9 devices both HID+ADR; 14 MBIGEN identical overlapping CRS; PMU hardcoded scl-id=3 and PGIF-dependent L306/L307; DDRC offline nodes; GTDT timer flags 0x6 active-low & watchdog edge 0x1; static MADT stale template (masked); no DBG2.
- Static ACPI template issues masked at runtime: zero checksums, FADT pointers 0, MADT zero gap/96 GICCs/GICD 0xae/GICV-GICH 0/GICR bit46/4 ITS/MPIDR stale; DSDT GNVS placeholder; static PCCT base 0/checksum 0.

**Benign / speculative / corrected false leads:**
- Duplicate PPTT (false; single dynamic PPTT).
- PPTT BUG-B1 parent index and BUG-B3 E-array collision (false; stack slot overwrite and index math verified; simulation shows connected tree).
- Linux rejecting PCCT due to PlatformInterrupt 0xffffffff (false; Flags=0 skips IRQ parse; Linux parses table; risk is EfiLoaderData mapping/reservation, not parse).
- Windows MEMORY_MANAGEMENT exact cause/field and exact bugcheck code (speculative; external only confirms removal fixes).
- PPTT / UART / CPU count / GICv4 / EfiLoaderData / DBG2 as Windows 10 boot blockers (no evidence; external Windows boot with only PCCT+RTC0 fixes).
- No MPAM ACPI table in this image (confirmed absent; no hidden MPAM table found in raw image/nested FV/all extracted files; MPAM boot fix is BL31 register write, not ACPI).
- FACS 0xa14f (wrong; 0x4f52).
- MPAM as CPU erratum (false; EL3 firmware omission, fixed in newer BIOS/patch_bl).
- SRAT/SLIT missing (benign single-node; handlers dead).
- SSDT1 and SSDT2 both installed (false; exactly one selected, OEM rev zeroed).
- PCCT/SSDT checksums zero at runtime (false; recomputed by CppcInitDxe/AcpiTableDxe; runtime PCCT checksum 0xa6).
- `_CPC` format invalid (false; rev2/21 entries/PCC subspace 0 valid; only grouping/CPU-count mismatch).
- IORT1/IORT2 both installed or SMMU enabled (false; IORT1 rejected, IORT2 installed, SMMU disabled unconditionally).
- OS whitelist / BDS blocking Windows (no whitelist strings found; unverified/speculative).
