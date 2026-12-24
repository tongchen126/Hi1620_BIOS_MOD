# dmesg 日志分析：P0 补丁 BIOS（`stages/P0/hi1620_P0.bin`）

> 日志：`/mnt/wd18T_resources/tmp/hi1620/dmesg.log`（748 行，只读分析，未修改）  
> 分析日期：2026-12-23  
> 说明：本报告以 dmesg 证据为主，结合 `REPORT.md`/`SEVERITY.md`、`stages/P0/verify/` 的静态验证结论做对照。日志来自 Debian 安装器内核（`/install.a64/vmlinuz`），很多驱动是模块且未加载；"日志里没出现"不等于"固件没做"。

---

## 1. 结论摘要

1. **启动成功，无 panic/oops/abort/hang/ACPI Error**：0.728s 到达 `/init`，日志持续到 77.85s 并完成 USB 存储枚举；8 个 CPU 全部启动，串口/PCIe/USB/AHCI/SAS/hns3 基本正常。
2. **确认运行的是 P0 ACPI 镜像**：
   - ACPI 表清单里**没有 PCCT**（P0-2 生效）；
   - 存在 `SSDT ... (v02 HUAWEI D920FIX 00000001 ...)`（P0-3/P0-4 的 SSDT3）；
   - `ACPI: 3 ACPI AML tables successfully acquired and loaded`（DSDT + CPPC SSDT + SSDT3 均加载，无 ACPI 命名空间错误）；
   - 仅安装 1 个 IORT（长度 `0x590` = IORT2），IORT1 已被过滤。
3. **P0 修复行为评估**：
   - **P0-1（MPAM）**：日志无任何 MPAM/trap/EL3 异常，但内核是 **6.12.38**，主线 arm64 的 MPAM EL2 初始化（`__init_el2_mpam`）从 **6.13** 才引入，MPAM 驱动到 **6.19** 才合并；本次启动**没有执行 MPAM 访问路径**，因此**不能验证 P0-1**，只能说不矛盾。
   - **P0-2（删 PCCT）**：PCCT 已不在 ACPI 表清单；无 PCC/CPPC/PCCT 报错，也无 `0x44000000` 映射 `FW_BUG`。但内存范围显示 `0x44000000-0x4400FFFF` 仍是 **64 KiB 非 System RAM 空洞**（CppcInitDxe 仍无条件初始化该区域）；Linux 未将其当可用 RAM 回收。CPPC/PCC 功能不可用（预期副作用，且本环境未加载 CPPC 驱动，日志无显式失败）。
   - **P0-3（RTC0 `_HID="DIXY0001"`）**：SSDT3 已加载；Linux 仍只有 `rtc-efi` 注册为 rtc0，**没有 RTC0/rtc-rx8010 设备**。主线 `rtc-rx8010` 并无 `DIXY0001` 的 ACPI 匹配表，且本安装器环境可能未加载 I2C 驱动；Linux RTC 仍不可用（与 P0 前相同，非回归；该修复目标本就是 Windows）。
   - **P0-4（隐藏 DDR0..DDR3）**：日志无 `hisi_ddrc_pmu`/`HISI0233`/DDRC 探测消息，无挂死；但本环境只看到 CPU PMUv3，无任何 HiSilicon uncore PMU 驱动加载，故**不能仅凭 dmesg 证明 `_STA=0` 生效**（需在完整系统 `modprobe hisi_uncore_ddrc_pmu` 验证）。
4. **未见 P0 引入的可见回归**。预期副作用是 CPPC/PCC 不可用、DDRC PMU 计数器不可用、Linux RTC 仍不可用。
5. **新发现（不在原 known-findings 列表）**：
   - **6 个 PCI 根桥的 ECAM 区域均未在 ACPI 命名空间保留**（`[Firmware Bug]`，明确的新 ACPI/_CRS 缺陷）；
   - **IORT2 Root Complex 的 `id_count` 全部差一**（填成 ID 数量而非数量-1），导致 6 个总线范围边界重叠，Linux 对 RID `0x7c00` 报 `conflicting mapping` 并应用 workaround（新 IORT2 缺陷，区别于已知 IORT1 非法/命名组件/SMMU 问题）；
   - 两个 SAS 控制器缺 `_PS0`/`_PR0`（驱动 `dev_notice`，低影响）；
   - DMI System Manufacturer 为占位符 `"XXXX"`（低影响/外观）；
   - 根桥 `_OSC` 声明平台不支持 `PCIeHotplug/SHPCHotplug/PME/AER/LTR`（能力限制/信息项）；
   - 内存范围另有 4 MiB 空洞 `0x3fc00000-0x3fffffff`（原因未明，低优先级观察）。
6. **与原静态分析的差异/修正**：原报告 §3.2 担心 Linux 把 `0x44000000` 的 `EfiLoaderData` 当可用 RAM 回收；本日志显示该 64 KiB 不在 memblock 可用内存范围（与区域带非 WB/UC 属性而被 Linux `is_memory()` 过滤一致），Linux 侧该风险本次未发生；但 CppcInitDxe 仍分配/初始化该区域，Windows 侧 P1-1 风险仍未消除，需 Windows/EFI memmap 验证。

---

## 2. 日志元数据

### 2.1 内核/启动环境

- 内核与编译信息：
  > `[    0.000000] Linux version 6.12.38+deb13-arm64 (debian-kernel@lists.debian.org) (aarch64-linux-gnu-gcc-14 (Debian 14.2.0-19) 14.2.0, GNU ld (GNU Binutils for Debian) 2.44) #1 SMP Debian 6.12.38-1 (2025-07-16)`
- 内核命令行（安装器环境，`quiet` 仅影响 console loglevel，不影响 dmesg ring buffer）：
  > `[    0.000000] Kernel command line: BOOT_IMAGE=/install.a64/vmlinuz --- quiet`  
  > `[    0.000000] Unknown kernel command line parameters "--- BOOT_IMAGE=/install.a64/vmlinuz", will be passed to user space.`（无害）
- EFI/安全启动/SMBIOS/DMI：
  > `[    0.000000] efi: EFI v2.7 by EDK II`  
  > `[    0.000000] efi: ACPI 2.0=0x39e00000 SMBIOS 3.0=0x3f0a0000 MEMATTR=0x3dc00018 MOKvar=0x310a0000 INITRD=0x3a0b4118 MEMRESERVE=0x3a0b4198`  
  > `[    0.000000] secureboot: Secure boot disabled`  
  > `[    0.257747] SMBIOS 3.1.1 present.`  
  > `[    0.257752] DMI: XXXX Kunpeng Desktop Board D920S10/Kunpeng Desktop D920S10, BIOS Kunpeng Desktop Board D920S10_2.0.0_B009 09/05/2019`  
  > `[    0.257766] DMI: Memory slots populated: 1/4`
  - 注意 DMI 厂商字段为 `"XXXX"`（新观察，见 §5）。
- CPU/中断/时钟：
  > `[    0.000000] Booting Linux on physical CPU 0x0000180000 [0x481fd010]`  
  > `[    0.237612] smp: Brought up 1 node, 8 CPUs`  
  > `[    0.237614] SMP: Total of 8 processors activated.`  
  > `[    0.237615] CPU: All CPU(s) started at EL2`  
  > `[    0.000000] psci: PSCIv1.1 detected in firmware.`  
  > `[    0.000000] GICv3: 640 SPIs implemented`  
  > `[    0.000000] GICv3: GICv3 features: 16 PPIs, DirectLPI`  
  > `[    0.000000] GICv3: CPU0: found redistributor 180000 region 0:0x00000000aa100000`  
  > `[    0.000000] ITS@0x0000000202100000: Using ITS number 0`  
  > `[    0.000000] arch_timer: cp15 timer(s) running at 100.00MHz (phys).`

### 2.2 ACPI 表清单（运行时）

> `[    0.000000] ACPI: RSDP 0x0000000039E00000 000024 (v02 HISI  )`  
> `[    0.000000] ACPI: XSDT 0x0000000039DF0000 000074 (v01 HISI   HIP08    00000000      01000013)`  
> `[    0.000000] ACPI: FACP 0x0000000039970000 000114 (v06 HISI   HIP08    00000000 HISI 20151124)`  
> `[    0.000000] ACPI: DSDT 0x0000000039920000 006D86 (v02 HISI   HIP08    00000000 INTL 20181213)`  
> `[    0.000000] ACPI: FACS 0x0000000039980000 000040`  
> `[    0.000000] ACPI: SSDT 0x0000000039DE0000 00E64A (v02 HISI   HIP07    00000000 INTL 20181213)`  
> `[    0.000000] ACPI: GTDT 0x0000000039960000 00007C (v02 HISI   HIP08    00000000 HISI 20151124)`  
> `[    0.000000] ACPI: MCFG 0x0000000039950000 00003C (v01 HISI   HIP08    00000000 HISI 20151124)`  
> `[    0.000000] ACPI: SPCR 0x0000000039940000 000050 (v02 HISI   HIP08    00000000 HISI 20151124)`  
> `[    0.000000] ACPI: APIC 0x0000000039930000 0002D8 (v04 HISI   HIP08    00000000 HISI 20151124)`  
> `[    0.000000] ACPI: IORT 0x0000000039910000 000590 (v00 HISI   HIP08    00000000 INTL 20181213)`  
> `[    0.000000] ACPI: SSDT 0x0000000039900000 0000D6 (v02 HUAWEI D920FIX  00000001 INTL 20200925)`  
> `[    0.000000] ACPI: VFCT 0x00000000315C0000 010084 (v01 HISI   HIP08    00000001 AMD  31504F47)`  
> `[    0.000000] ACPI: PPTT 0x0000000031500000 000492 (v01 HISI   HIP08    00000000 HISI 20151124)`

关键点：
- **无 `PCCT` 表**（P0-2）；无 `MPAM`、`TPM2`、`SRAT`、`SLIT`、`DBG2`、`HEST` 等表。
- **SSDT `HUAWEI D920FIX` 长度 `0xD6`** 即 P0 新增 SSDT3（`fix_ssdt.aml` 214 字节），已安装；OEM rev `1` 未被清（AcpiPlatform 不清 OEM rev，符合预期）。
- **SSDT `HISI HIP07` 长度 `0xE64A`** 即 CppcInitDxe 选中的 **SSDT1（24 CPU/域）**（SSDT2 长度 `0xE56A`），OEM rev 已被 CppcInitDxe 清零为 `00000000`；与静态分析（`CppcInitDxe` 选择逻辑、24/32 分组不匹配）一致。其 OEM Table ID 为 `HIP07`（与平台 HIP08 不同，属继承模板的小瑕疵，无功能影响）。
- **仅 1 个 IORT，长度 `0x590` = IORT2**，IORT1（0x7A8，含 SMMUv3）已被 AcpiPlatform 拒绝，符合已知结论。
- **MADT 0x2D8**：运行时 8 个 GICC（对应 8 CPU）+ 1 个 ITS；静态 MADT 畸形模板已被运行时重写掩盖，日志无 `Invalid zero length` 等错误。
- **PPTT 0x492**：已加载，内核无 PPTT 告警；已知合规问题（重复 processor ID、IS_THREAD、rev1 flags、L3 几何）不会被 Linux 这些日志暴露。
- **SPCR**：`[0.000000] ACPI: SPCR: console: pl011,mmio32,0x94080000,115200`，`[0.285417] ARMH0011:00: ttyAMA0 at MMIO 0x94080000 (irq = 13, base_baud = 0) is a SBSA`，串口正常。
- ACPI 核心无 `ACPI Error`/`ACPI BIOS Error`；`ACPI: 3 ACPI AML tables successfully acquired and loaded`（DSDT + SSDT1 + SSDT3）。

### 2.3 启动时序与结束状态

- 0.728s 解包 initramfs 并运行 `/init`：
  > `[    0.579396] Freeing initrd memory: 25392K`  
  > `[    0.728498] Run /init as init process`
- 0.94s–4.63s：USB/EHCI/OHCI/xHCI、AHCI（ata1/ata2 link down）、`hisi_sas_v3_hw`（scsi host2/host4）、USB 键盘/读卡器/音频枚举。
- 6.135s：`random: crng init done`。
- 38.15s–38.35s：`hns3` 驱动加载，两个网卡固件版本 `1.8.12.0`，重命名为 `enp125s0f0`/`enp125s0f1`。
- 76.69s–77.85s：SanDisk USB 盘 `sdb`（123 GB，`sdb1 sdb2`）枚举，日志在此结束（`[   77.851730] sd 5:0:0:0: [sdb] Attached SCSI removable disk`）。
- **无 panic/oops/WARNING/abort/RCU stall/watchdog 超时/EL3 异常**；无登录提示（内核日志只到安装器环境，未见 systemd/login）。
- 6.1s→38.1s 的 32s 间隔与 38.3s→76.7s 的 38s 间隔：时间戳连续推进且后续仍有新设备初始化，属于安装器用户态等待/模块加载/扫描，不是内核挂死（但仅凭 dmesg 不能判断用户态具体在做什么）。

---

## 3. P0 修复行为逐项评估

### P0-1：BL31 `MPAM3_EL3 = 0x8000000000000000`

- 日志中**没有任何 `mpam` 字符串**，也没有：
  - `Unhandled Exception in EL3` / EL3 panic / 同步外部中止 / `Unable to handle kernel` / oops；
  - 启动在早期阶段停止（8 个 CPU 全部 brought up，0.728s 到 `/init`）。
- **但必须注意：内核 6.12.38 主线不包含 arm64 MPAM EL2 初始化代码**（`arch/arm64/include/asm/el2_setup.h` 的 `__init_el2_mpam` 在 v6.13 才加入；`arch/arm64/kernel/cpufeature.c` 在 6.12 仅有 MPAM 特性位定义，不访问 `MPAMIDR_EL1`/`MPAM2_EL2`；MPAM 驱动 v6.19 才合并）。除非 Debian 对该内核回移了 MPAM 补丁（无证据），本次启动**完全没有触发 MPAM 系统寄存器访问**。
- 同时镜像无 MPAM ACPI 表，因此即使有 MPAM 驱动也没有 MSC 描述（预期）。
- **结论**：日志与 P0-1 不矛盾，但**本次测试不能证明 P0-1 有效**；必须用未打旧 MPAM 绕过补丁且不带 `arm64.nompam` 的 **≥6.13 内核**复测。`dmesg` 无 trap 是 6.12 的预期结果，不应据此判定 P0-1 已验证。

### P0-2：删除畸形 PCCT

- 证据：
  - ACPI 表清单中**无 `PCCT`**，XSDT/表列表只剩 3 个 AML 表（DSDT + SSDT1 + SSDT3）。
  - 日志无 `PCCT`/`PCC`/`CPPC` 报错，无 `acpi_os_ioremap`/`FW_BUG` 映射错误。
  - 内存范围在 `0x44000000` 处有一个 64 KiB 空洞：
    > `[    0.000000]   node   0: [mem 0x0000000040000000-0x00000000425fffff]`  
    > `[    0.000000]   node   0: [mem 0x0000000042600000-0x0000000043ffffff]`  
    > `[    0.000000]   node   0: [mem 0x0000000044010000-0x0000000045ffffff]`  
    > `[    0.000000]   node   0: [mem 0x0000000046000000-0x000000007fffffff]`
  - `0x44000000-0x4400FFFF` 正好是原 PCCT/PCC 共享区，也是 CppcInitDxe 仍无条件 `Remove/AddMemorySpace` + `AllocatePages(EfiLoaderData)` + 初始化 CPPC SRAM 的 64 KiB 区域（见 `stages/P0/verify/verify_p0_runtime_rev2.md` §3.2；删 PCCT 并不跳过 `0xc80` 的分配/初始化，只跳过 `0xab0` 的 PCCT 表补丁）。
  - 该区域未出现在 memblock 内存范围；按 Linux `drivers/firmware/efi/efi-init.c: is_memory()` 规则，只有带 WB/WT/WC 属性的 EFI 内存描述才会加入 memblock，这与该区域带 `UC`（非 WB）属性、被 Linux 排除的推断一致。**因此 Linux 没有把该 64 KiB 当普通可用 RAM 回收**，原报告 §3.2 的 Linux 侧最坏情况本次未发生；但固件仍保留该分配（Windows 侧 P1-1 风险未验证、未消除）。
- 副作用：
  - 没有 PCCT → 无 PCC mailbox → 基于 PCC 的 `_CPC` CPPC 无法工作；`_CPC` SSDT1 仍被 CppcInitDxe 安装（大 SSDT `0xE64A`），但无 PCCT 通道。
  - 本环境没有任何 cpufreq/CPPC 驱动加载日志，也没有 `Failed to find PCC channel` 报错（`processor_driver`/CPPC 驱动未加载时不会执行到该路径；`cppc_acpi.c` 的失败信息多为 `pr_debug`，只有 `register_pcc_channel` 失败会 `pr_err`）。故日志不能证明 CPPC 工作，也不能观察到显式 CPPC 失败；**预期副作用（CPPC/PCC 不可用）成立**，需完整系统加载 `cppc_cpufreq` 验证。
- **回归**：无。启动正常，无 PCCT 相关映射错误；代价是 CPPC 功能缺失（已知/预期）。

### P0-3：`\_SB.I2C4.RTC0` 增加 `_HID="DIXY0001"`

- SSDT3 已加载且无 ACPI 命名空间错误（`ACPI: 3 ACPI AML tables successfully acquired and loaded`）。
- RTC 日志只有 EFI RTC：
  > `[    0.650262] rtc-efi rtc-efi.0: registered as rtc0`  
  > `[    0.662591] rtc-efi rtc-efi.0: setting system clock to 2019-01-01T00:00:21 UTC (1546300821)`
- 日志中没有 `rtc-rx8010`、`i2c i2c-*`、`RTC0` 或 I2C 控制器绑定消息；Linux 的硬件 RTC 仍不可用，系统时间来自 EFI（2019-01-01）。
- 原因/判断：
  - 主线 v6.12 的 `rtc-rx8010` 驱动只有 `i2c_device_id "rx8010"` 和 OF `epson,rx8010`，**没有 `DIXY0001` 的 ACPI match 表**；`DIXY0001` 是 `dixyes/d920s10` 为满足 Windows HID 规则生成的合成 HID，不是 Linux 驱动 ID。
  - 此外本安装器 initrd 可能未加载 `i2c-designware-platform`（`HISI02A2` 的驱动），所以连 I2C 适配器/客户端都未必创建。
- **回归**：无（P0 前 Linux 也不支持 RTC0）；P0-3 是 Windows 启动修复，Linux 侧 RTC 仍不可用属已知/未解决项，不是本次 P0 回归。

### P0-4：SSDT3 隐藏 `\_SB.DDR0..DDR3`（`_STA=0`）

- 日志中没有 `HISI0233`、`hisi_ddrc_pmu`、`hisi_uncore`、DDRC 相关探测或异常，也没有在 DDRC 探测阶段挂死；启动继续到用户态并运行 77s 以上。
- 唯一 PMU 信息：
  > `[    0.664700] hw perfevents: enabled with armv8_pmuv3_0 PMU driver, 13 (0,80000fff) counters available`
  这是 CPU PMUv3；没有任何 HiSilicon uncore PMU（DDRC/HHA/L3C）注册日志。
- 但需注意：`hisi_uncore_ddrc_pmu` 是独立模块（`CONFIG_HISI_PMU` 可为 `m`），本安装器环境没有其加载记录，也没有 `hisi_ddrc_pmu` 驱动 probe 日志；因此**本次 dmesg 只能证明“没有发生 DDRC 探测/挂死”，不能单独证明是 `_STA=0` 把它隐藏了**（也可能只是模块没加载）。SSDT3 已被 ACPI 核心成功加载，且无命名空间冲突，静态验证已确认 `DDR0..DDR3._STA=0`。
- 预期代价：全部 4 个 DDRC PMU（包括在线通道）被隐藏，`perf` 看不到 `hisi_sccl3_ddrc*` 事件；需完整系统 `modprobe hisi_uncore_ddrc_pmu` 确认无 probe 且无挂死。

---

## 4. 已知问题的 dmesg 观察情况（与 prior findings 对照）

| 已知项 | 本次 dmesg 观察 | 判定 |
|---|---|---|
| IORT1 被拒绝 / 仅 IORT2 | 表清单仅 1 个 IORT `0x590`（=IORT2）；无 IORT1 | 已知结论得到验证 |
| IORT2 缺命名组件 / SMMU bypass | 无 SMMU 驱动 probe 日志；仅 `iommu: Default domain type: Translated` 与 `strict mode`；IORT2 无 SMMU 节点；无 SMMU 错误 | 与已知一致；dmesg 无法进一步确认 DMA 隔离（无 SMMU 硬件描述） |
| PPTT 合规问题 | PPTT `0x492` 加载，无内核告警 | Linux 不报这些合规问题，不能据此认为已修复 |
| GTDT flags 偏差 | `ACPI GTDT: found 1 SBSA generic Watchdog(s).`；`sbsa-gwdt sbsa-gwdt.0: Initialized with 10s timeout @ 100000000 Hz, action=0.` | 未见异常；flags 偏差未在 Linux 触发错误 |
| FACS HardwareSignature 损坏 | 仅表头 `FACS ... 000040`；内核不打印 HardwareSignature | dmesg 不可见 |
| TPM 不可用 | `[0.698536] ima: No TPM chip found, activating TPM-bypass!`；无 TPM2 表、无 tpm 驱动日志 | 已知 TPM 问题在 dmesg 中得到旁证 |
| UART PNP0501 假 `_CRS` | `pnp: PnP ACPI: found 1 devices`；无 `ttyS`/`serial8250` 绑定错误；真实串口 ttyAMA0 正常 | 已知风险本次未触发/未加载 8250_pnp，不能说明已修复 |
| 256 CPU 设备 vs MADT 8 | `ACPI: CPU0..CPU7 has been hot-added` 仅 8 个；`SMP: Total of 8 processors activated` | 与运行时 MADT 8 GIC 一致；Linux 干净跳过其余 CPU 设备 |
| CppcInitDxe SSDT 分组不匹配 | 安装 `SSDT 0xE64A`（SSDT1，24 CPU/域），OEM rev 清零 | 与静态分析一致；无 CPPC 驱动加载，未产生日志 |
| PCCT 共享内存 `EfiLoaderData` | `0x44000000-0x4400FFFF` 为内存空洞（非可用 RAM）；无 `FW_BUG` | Linux 侧未暴露为可用 RAM；固件仍保留该区域，Windows 侧待验证 |
| 无 DBG2 / SRAT / SLIT | 表清单无这些表；`NUMA: Faking a node at [mem 0x0000000000000000-0x00000021ffffffff]`；无告警 | 单节点可接受，正常 |
| 静态 MADT 畸形被运行时重写 | 8 CPU/GIC、1 ITS 正常；无 `Invalid zero length` | 运行时重写正常 |
| MBIGEN 相同 CRS / 9 设备 HID+ADR / UpdateDsdt no-op | 无相关内核报错或驱动日志（MBIGEN 驱动未加载） | dmesg 不可见/未触发 |

---

## 5. 新发现与其它值得注意的日志项

### 5.1 新发现 A（a：新的固件/ACPI 缺陷）— 6 个 PCI 根桥 ECAM 区域未在 ACPI 命名空间保留

精确日志（共 6 条，对应 `PNP0A08:00..05`）：

> `[    0.288262] acpi PNP0A08:00: [Firmware Bug]: ECAM area [mem 0xd0000000-0xd3ffffff] not reserved in ACPI namespace`  
> `[    0.294638] acpi PNP0A08:01: [Firmware Bug]: ECAM area [mem 0xd7b00000-0xd7bfffff] not reserved in ACPI namespace`  
> `[    0.295576] acpi PNP0A08:02: [Firmware Bug]: ECAM area [mem 0xd7a00000-0xd7afffff] not reserved in ACPI namespace`  
> `[    0.296626] acpi PNP0A08:03: [Firmware Bug]: ECAM area [mem 0xd7800000-0xd79fffff] not reserved in ACPI namespace`  
> `[    0.297949] acpi PNP0A08:04: [Firmware Bug]: ECAM area [mem 0xd7c00000-0xd7dfffff] not reserved in ACPI namespace`  
> `[    0.314007] acpi PNP0A08:05: [Firmware Bug]: ECAM area [mem 0xd7400000-0xd76fffff] not reserved in ACPI namespace`

- 含义：Linux `drivers/pci/pci-acpi.c: pci_acpi_setup_ecam_mapping()` 通过 `acpi_resource_consumer(&cfgres)` 在 ACPI 命名空间查找 `_CRS` 覆盖 ECAM 的资源消费者；找不到即报 `FW_BUG`。说明 MCFG 声明的 ECAM 区间没有被 DSDT 的根桥 `_CRS`（或专用 ACPI 设备资源）保留。
- 影响：ECAM 配置空间地址可能被 OS 资源分配器分给其它设备，存在潜在资源冲突；当前启动未见冲突/失败（Linux 仍映射 ECAM 使用）。这是明确违反 ACPI 资源保留要求的固件缺陷，原静态分析未覆盖。
- 严重度/置信度：**中低（P2/P3），高置信**（内核直接 FW_BUG）。
- 修复方向：在 DSDT 根桥 `_CRS` 或独立 ACPI 资源设备中保留 ECAM 区域（注意 ECAM 基址/长度与 MCFG 一致，包括 bus 0..0xFF 覆盖范围或各根桥实际使用子区间），使 Linux 打印 `ECAM area ... reserved by ...`。

### 5.2 新发现 B（a：新的 IORT2 固件缺陷）— RC ID mapping `id_count` 差一，导致 0x7c00 冲突告警

精确日志（出现两次）：

> `[    0.298043] ACPI: IORT: [Firmware Bug]: [map (____ptrval____)] conflicting mapping for input ID 0x7c00`  
> `[    0.307345] ACPI: IORT: [Firmware Bug]: applying workaround.`  
> `[    0.587833] ACPI: IORT: [Firmware Bug]: [map (____ptrval____)] conflicting mapping for input ID 0x7c00`  
> `[    0.597131] ACPI: IORT: [Firmware Bug]: applying workaround.`

- 含义：`0x7c00` 是 `0000:7c:00.0`（PCI4 根端口）的 RID。对照 `evidence/acpi/IORT2.bin`，Root Complex 节点的 6 个 ID mapping 的 `id_count` 分别填了 `0x4000/0x100/0x100/0x200/0x200/0x300`，而 ACPI IORT 规定 `id_count` 为 **ID 数量减 1**；固件填成了实际数量，使各范围末端多包含 1 个 ID：
  - `0x7800` 范围 `0x200` 末端的 `0x7a00` 与下一范围 `0x7a00` 重叠；
  - `0x7a00` 范围 `0x100` 末端的 `0x7b00` 与下一范围 `0x7b00` 重叠；
  - `0x7b00` 范围 `0x100` 末端的 `0x7c00` 与下一范围 `0x7c00` 重叠 → 访问 `7c:00.0` 时触发 `conflicting mapping`。
- Linux `iort_id_map()` 检测到前一范围在末端命中后又命中后一范围起点，打印 `FW_BUG` 并执行 workaround（取后一映射）；由于映射是 identity（`output_base` 等于输入基址，均指向 ITS #0），本次映射结果正确，未见功能失败。但这仍是真实的 IORT2 表编码错误，且原报告只列了 IORT1 非法/命名组件缺失，未列出此 id_count 问题。
- 严重度/置信度：**低（P2/P3），高置信**（二进制字段 + 内核日志 + 内核源码逻辑一致）。
- 修复方向：将 IORT2 RC 的 6 个 `id_count` 改为数量减一：`0x3FFF/0xFF/0xFF/0x1FF/0x1FF/0x2FF`，重建 IORT2 后确认 `dmesg` 不再出现 IORT `FW_BUG`。

### 5.3 新发现 C（a 轻微 / d 信息项）— SAS 控制器缺 `_PS0`/`_PR0`

精确日志：

> `[    2.625543] hisi_sas_v3_hw 0000:74:02.0: neither _PS0 nor _PR0 is defined`  
> `[    4.625522] hisi_sas_v3_hw 0000:74:04.0: neither _PS0 nor _PR0 is defined`

- 来源：`hisi_sas_v3_hw` 驱动检查 `acpi_device_power_manageable()` 后用 `dev_notice` 输出（不是 error）；说明两个 SAS PCI 设备的 ACPI 节点没有 `_PS0`/`_PR0` 电源方法。
- 影响：ACPI 无法对这些控制器做 D 状态电源管理；驱动仍正常注册 `scsi host2`/`scsi host4`（`[1.627520] scsi host2: hisi_sas_v3_hw`、`[3.641182] scsi host4: hisi_sas_v3_hw`），本日志无 SAS 盘挂载/错误。低风险，可能是有意省略。
- 严重度/置信度：**低/信息（P3），高置信观察**；如需要 ACPI 电源管理/休眠支持，可在 DSDT 补 `_PS0`/`_PR0`，否则可忽略。

### 5.4 其它次要/信息项（多数为 d：正常或良性）

1. **SMBIOS 厂商占位符 `"XXXX"`**（a 轻微，P3，置信度中）：
   > `[    0.257752] DMI: XXXX Kunpeng Desktop Board D920S10/Kunpeng Desktop D920S10, BIOS Kunpeng Desktop Board D920S10_2.0.0_B009 09/05/2019`
   - System Manufacturer 字符串为 `XXXX`，BIOS Version 字段混入产品名与日期；属 SMBIOS 字符串质量问题，不影响启动。原静态分析未列此字符串问题。
2. **`_OSC` 平台能力限制**（d/a 观察，P3，置信度中）：
   > `[    0.287380] acpi PNP0A08:00: _OSC: OS supports [ExtendedConfig ASPM ClockPM Segments MSI HPX-Type3]`  
   > `[    0.287424] acpi PNP0A08:00: _OSC: platform does not support [PCIeHotplug SHPCHotplug PME AER LTR]`  
   > `[    0.287488] acpi PNP0A08:00: _OSC: OS now controls [PCIeCapability]`
   - 6 个根桥全部如此。固件在 `_OSC` 响应中未授予 OS 控制 AER/PME/LTR/热插拔，因此这些功能不可用；可能是平台策略而非 bug。若期望 AER/PME，需要评估 DSDT `_OSC` 返回掩码。
3. **内存 4 MiB 空洞 `0x3fc00000-0x3fffffff`**（观察，未定性）：
   - 早于 `0x40000000` 的内存范围未包含该 4 MiB；dmesg 未说明用途，可能是固件保留区，无证据表明是 bug。另 `0x44000000-0x4400FFFF` 64 KiB 空洞已见 §3 P0-2。
4. **`pci 0000:78:00.0: bridge configuration invalid ([bus 00-00]), reconfiguring`**（d：正常/良性）：
   - Linux 发现 PCI3 下根端口总线号无效并自动重新配置为 bus 79（`pci 0000:79:00.0 ...`），属于固件未预配置桥总线号但 Linux 能修复的常见情况，未见后续错误。
5. **KVM 的 `[Firmware Bug]: CPU interface incapable of MMIO access` / `GICv4 support disabled`**（d：正常/良性，不是 BIOS 回归）：
   > `[    0.342625] kvm [1]: GICv4 support disabled`  
   > `[    0.342626] [Firmware Bug]: CPU interface incapable of MMIO access`  
   > `[    0.342628] kvm [1]: disabling GICv2 emulation`  
   > `[    0.342640] kvm [1]: GIC system register CPU interface enabled`  
   > `[    0.342659] kvm [1]: VHE mode initialized successfully`
   - KVM 的 `GICv4 support disabled` 是内核模块参数 `kvm-arm.vgic_v4_enable` 默认关闭（`static bool gicv4_enable`），非固件错误；`CPU interface incapable of MMIO access` 是 GICv3-only 硬件不支持 KVM GICv2 兼容接口时的提示，KVM 正常关闭 GICv2 模拟并启用 GICv3/VHE。无功能回归。
6. **`ACPI: CPU0..CPU7 has been hot-added`**（d：正常 arm64 ACPI 枚举消息）：
   > `[    0.286295] ACPI: CPU0 has been hot-added` ... `[    0.286457] ACPI: CPU7 has been hot-added`
   - 8 个 CPU 与 MADT 8 GICC 对应；其余 DSDT 中 256 个 CPU 设备未产生错误（与已知“Linux 干净跳过未映射 CPU 设备”一致）。
7. **`ima: No TPM chip found, activating TPM-bypass!`**（b：已知 TPM 问题在 dmesg 中观察）：
   > `[    0.698536] ima: No TPM chip found, activating TPM-bypass!`
   - 与已知 TPM 描述不完整/不可用一致；表清单也无 TPM2 表。
8. **`rtc-efi` 日期为 2019-01-01**（b/c：已知 RTC Linux 不可用 / P0-3 为 Windows 修复）：
   > `[    0.662591] rtc-efi rtc-efi.0: setting system clock to 2019-01-01T00:00:21 UTC (1546300821)`
   - 非回归；见 P0-3。
9. **安装器命令行噪声**（d：正常）：
   > `[    0.000000] Unknown kernel command line parameters "--- BOOT_IMAGE=/install.a64/vmlinuz", will be passed to user space.`
   - `quiet` 安装器命令行解析提示，无害。
10. **`pnp: PnP ACPI: found 1 devices` 与 8250 无 ttyS**：已知 PNP0501 假 `_CRS` 未在本次日志触发（可能未加载 `8250_pnp` 或未绑定），不能据此判断已修复。

---

## 6. P0 回归检查

| 检查项 | 日志证据 | 结论 |
|---|---|---|
| 早期启动/CPU 拉起 | `smp: Brought up 1 node, 8 CPUs`；`Run /init` | 正常，无回归 |
| MPAM 相关 trap/EL3 异常 | 无任何 MPAM/oops/EL3 报错 | 无回归，但 6.12 未覆盖 P0-1 路径 |
| DDRC 探测挂死 | 无 DDRC 日志，77s 持续运行 | 无挂死；`hisi_ddrc_pmu` 未加载，需完整系统复测 |
| PCCT/PCC/CPPC | 无 PCCT 表；无 PCC/CPPC 报错；无 cpufreq 驱动 | 无回归；CPPC/PCC 不可用属预期副作用（本环境未显式报错） |
| SSDT3 安装/命名空间 | `SSDT ... HUAWEI D920FIX` 在表清单；`3 ACPI AML tables successfully acquired and loaded`；无 `ACPI Error` | 无回归，SSDT3 加载正常 |
| RTC0 | 仅 `rtc-efi` 为 rtc0；无 `DIXY0001`/RTC0 驱动 | 无回归（P0 前 Linux 也不支持 RTC0）；Linux RTC 仍不可用 |
| 其它 ACPI/PCI | 仅新发现 ECAM/IORT 告警；无新 oops/IRQ/PCI 错误 | 无 P0 回归 |

**结论**：本次 dmesg **未见 P0 引入的回归**；所有可见异常（ECAM、IORT、SAS `_PS0`）属于原镜像固件既有问题，只是本次日志才被观察到，而非 P0 补丁引入（P0 改动只涉及 BL31 MPAM stub、删除 PCCT、file1 追加 SSDT3）。

---

## 7. 后续诊断命令与建议

### 7.1 立即在完整系统（非安装器 initramfs）复测

```bash
# 1) ACPI 表完整采集/反汇编（确认无 PCCT、有 D920FIX、IORT2 与 ECAM 保留情况）
sudo acpidump -b -o /tmp/acpi_dump
ls -l /sys/firmware/acpi/tables/
for f in /sys/firmware/acpi/tables/*; do echo "== $f"; done
# 或使用 acpidump 生成 .dat 后 iasl -d

# 2) 验证 SSDT3 / DDRC 隐藏 / RTC0 / I2C
ls /sys/bus/acpi/devices/ | grep -Ei 'DIXY|HISI0233|RTC|I2C'
for d in /sys/bus/acpi/devices/*; do
  [ -r "$d/hid" ] && echo "$(basename "$d") $(cat "$d/hid" 2>/dev/null) $(cat "$d/status" 2>/dev/null)"
done | grep -Ei 'DIXY|HISI0233|RTC|I2C'
ls /sys/bus/platform/drivers/hisi_uncore_ddrc_pmu 2>/dev/null
sudo modprobe hisi_uncore_ddrc_pmu
dmesg | tail -n 80
ls /sys/bus/event_source/devices/
perf list 2>/dev/null | grep -i hisi

sudo modprobe i2c-designware-platform
sudo modprobe rtc-rx8010
ls /sys/bus/i2c/devices/ /sys/class/rtc/
dmesg | grep -Ei 'i2c|rtc|rx8010|DIXY'
cat /sys/class/rtc/rtc0/name 2>/dev/null

# 3) CPPC/PCC 副作用检查
sudo modprobe cppc_cpufreq
ls /sys/devices/system/cpu/cpu0/cpufreq /sys/devices/system/cpu/cpu0/acpi_cppc 2>&1
dmesg | grep -Ei 'cppc|pcc|pcct|cpufreq'
ls /sys/bus/platform/drivers/pcc 2>/dev/null

# 4) 0x44000000 区域 / EFI memmap / memblock
cat /proc/iomem | grep -Ei '4400|3fc0'
sudo grep -i '4400\|3fc0' /sys/kernel/debug/memblock/memory 2>/dev/null
# 若需看 EFI 描述符类型/属性，加 efi=debug 重启后：
# dmesg | grep -Ei 'Processing EFI|44000000|3fc0|memmap'

# 5) IORT/SMMU/IOMMU
sudo modprobe arm-smmu-v3 2>/dev/null
dmesg | grep -Ei 'smmu|iommu|IORT'
ls /sys/class/iommu 2>/dev/null
```

### 7.2 P0-1（MPAM）必须用新内核复测

```bash
# 需要 >=6.13 内核（推荐 6.19+ 才带 arm_mpam 驱动），
# 且不要带 arm64.nompam，也不要打旧的 3 个 MPAM 绕过补丁
uname -r
dmesg | grep -Ei 'mpam|Unhandled|EL3|panic|abort'
# 6.19+ 且提供 MPAM ACPI 表时才有 resctrl；本机无 MPAM 表，resctrl 不可用属正常
ls /sys/fs/resctrl 2>/dev/null
```

- 预期：≥6.13 内核（无 `arm64.nompam`、无旧补丁）能启动到用户态且无 EL3 trap/panic；若仍挂死/报 EL3 异常，说明 BL31 stub 未生效或未覆盖所有入口。当前 6.12.38 日志不能作为 P0-1 验证。

### 7.3 BIOS 后续修复建议（按优先级）

1. **修复 ECAM 保留（新发现 A，P2）**：在 DSDT 各根桥 `_CRS`（或专用 ACPI 资源设备）中声明并保留 MCFG 对应的 ECAM 内存范围；验证 `dmesg` 由 `not reserved in ACPI namespace` 变为 `ECAM area ... reserved by ...`。
2. **修复 IORT2 RC `id_count`（新发现 B，P2/P3）**：将 6 个 mapping 的 `id_count` 改为 `0x3FFF/0xFF/0xFF/0x1FF/0x1FF/0x2FF`；重建 IORT2 后确认无 `ACPI: IORT: [Firmware Bug]`。
3. **P1-1（PCCT 共享内存）**：若后续恢复/重建合规 PCCT 以启用 CPPC，应把 `0x44000000..0x4400FFFF` 从 `EfiLoaderData`/UC 改为 `EfiACPIMemoryNVS`/Reserved，并在固件侧保证不被 OS 回收；同时评估 Windows 侧内存属性行为（本日志 Linux 未将其视为可用 RAM，但固件分配仍存在）。
4. **P0-1 上板验证**：用 ≥6.13 内核确认 BL31 `MPAM3_EL3` stub 真正解除 trap；6.12 测试无意义。
5. **RTC0 Linux 支持（可选）**：`DIXY0001` 是 Windows 合成 HID，Linux 主线 `rtc-rx8010` 无匹配；若需 Linux 硬件 RTC，需使用真实兼容 ID（如 RX8010/RX8900 对应驱动匹配）或给内核/驱动加匹配，不能仅靠当前 SSDT3。Windows 侧仍需实机确认 `ACPI_BIOS_ERROR` 消失。
6. **DDRC PMU（P0-4 后续）**：当前全部隐藏可避免挂死但丢失所有通道 PMU；后续可按 DIMM/通道在线情况仅隐藏离线 DDRC，保留在线通道计数。
7. **其它低优先**：`_PS0`/`_PR0`（如需要 ACPI 电源管理）、SMBIOS `"XXXX"` 厂商字符串、`_OSC` 的 AER/PME/LTR/热插拔能力按需求评估；`0x3fc00000` 4 MiB 空洞确认是否为有意保留。

---

## 8. 明确未验证/不确定项

- 本次日志来自 6.12.38 安装器内核，**不能验证**：P0-1 MPAM（6.12 无 MPAM 代码）、DDRC PMU 隐藏效果（模块未加载）、Linux RTC0 绑定（I2C/RTC 模块未加载且无匹配驱动）、CPPC 显式失败（CPPC 驱动未加载）、SMMU 行为（无 SMMU 驱动/无 SMMU 节点）、Windows 侧 PCCT/RTC 修复效果。
- `0x44000000` 64 KiB 空洞的原因（UC 属性被 `is_memory()` 过滤 vs EFI 描述符未标记为内存）为基于 Linux EFI 内存初始化逻辑的推断，需 `efi=debug` / EFI memmap 实测确认。
- `0x3fc00000-0x3fffffff` 4 MiB 空洞用途未知，未定性为 bug。
- IORT `conflicting mapping` 出现两次（0.298s 与 0.587s）均针对 `0x7c00`；具体触发调用路径未进一步追踪，但均应用 workaround，未见功能失败。
- 本日志没有 Windows 启动记录，P0-2/P0-3 的 Windows 效果不能由 Linux dmesg 证明。
