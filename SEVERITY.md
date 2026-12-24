# 严重程度排序（P0 = 阻碍 Linux / Windows 启动）

> 基于 `/home/user/workspace/hermes/2026-12-23_hi1620-bios-analysis/REPORT.md` 与 `findings/verify_1.md`、`verify_2.md` 的复核结论整理。  
> 排序原则：P0 只放**已确认会造成 Linux 或 Windows 启动失败/卡死**的问题；P1 为高危（运行时损坏、潜在启动/崩溃风险或条件性阻塞）；P2 为中低危功能/规范问题；P3 为已排除误报/良性项/平台限制。  
> **修复状态（2026-12-24）**：P0、P1 与 P2 可安全修复项已实施并通过独立验证，最终镜像 `stages/P2/hi1620_P2.bin`（SHA-256 `9f493a35…77479c`）；阶段记录/验证/残留项见 `stages/ROADMAP.md`、`stages/P2/FINAL_AUDIT.md`。以下保留原始排序，其中 GTDT 项经厂商源码核对已更正为非 bug（P2 试改后回退），TPM 参数描述已按最终审计更正。

## P0 — 阻碍启动（必须优先处理）

| 优先级 | 问题 | 影响平台 | 机制 / 证据 | 状态与处理建议 |
|---|---|---|---|---|
| **P0-1** | **BL31/TF-A 未初始化 `MPAM3_EL3`** | mainline Linux（≥6.13 及带 MPAM 支持的内核）；Windows 11 24H2+ 也命中 | 镜像 `0xba0000` FIP 中 BL31 `0xba30c0..0xbb32f0`（TF-A v1.4）无任何 MPAM 系统寄存器访问；CPU 报告 MPAM v1.0；`MPAM3_EL3` 复位 `TRAPLOWER=1, MPAMEN=0`，EL2/EL1 访问 `MPAMIDR_EL1/MPAM2_EL2/MPAM1_EL1` 陷入 EL3 且无处理 → 早期启动失败。你的 3 个补丁正好消除这三类访问 | **已确认**。临时：你的内核补丁或 `arm64.nompam`；固件修复：BL31 设置 `MPAM3_EL3=0x8000000000000000`（`dixyes/d920s10` 的 `patch_bl` 位置 `0xba3148/0xba32e0`，stub 写入 `0xbb1e9c`） |
| **P0-2** | **PCCT 表畸形** | Windows 10 ARM64（Linux 能解析接受，不因此崩溃） | `PCCT` @ DXE FV `0x4d717c`：表头 `Reserved@0x28=0xcb`（应为 0）；`PlatformInterrupt@0x32=0xffffffff`；Doorbell/Ack GAS 指向 SCMI `0x202010008`；静态 Base=0 运行时被 `CppcInitDxe` 改为 `0x44000000`。公开 D920S10 复现：保留 PCCT 报 `MEMORY_MANAGEMENT`，删除/修复 PCCT 后蓝屏消失 | **已确认表畸形 + 外部复现阻塞**；具体触发字段未单字段证实。处理：删除 PCCT 或重建合规表；同时修 §P1-1 共享内存属性 |
| **P0-3** | **`RTC0` 缺少 `_HID`/`_ADR`** | Windows 10 ARM64（Linux 可启动，仅 RTC 不可用） | DSDT 行 5421–5438：`\_SB.I2C4.RTC0` 只有 `_CID {"RX8900"}`（6 字符非法 ID），无 `_HID`、无 `_ADR`；全 DSDT 328 个设备中唯一缺二者；Windows bugcheck 0xA5 参数 1=`0x0D` 正是 “no _HID or _ADR” | **已确认 + 外部复现**（删 PCCT 后出现 ACPI_BIOS_ERROR，SSDT 补 `_HID` 后 Windows 启动）。处理：SSDT/DSDT 给 RTC0 增加合法 `_HID` |
| **P0-4** | **离线 DDRC PMU 节点 `DDR0..DDR3` 全部声明 present** | Linux（v5.11+，`CONFIG_HISI_PMU=y`；Windows 无此驱动，不受影响） | DSDT 6288–6438：4 个 `HISI0233` 节点均无 `_STA`（默认 present），基址 `0x94D20000..0x94D50000`；`hisi_uncore_ddrc_pmu` 在 probe `init_data()` 先 `readl(base+0x710)` 读 `DDRC_VERSION`；单路 D920S10 通常 DDR2/DDR3 通道离线，读取会挂死总线（openSUSE 1200919 复现） | **已确认问题类别 + 外部/上游复现**（具体哪些通道离线取决于 DIMM 配置，镜像静态数据无法判定）。处理：SSDT 将离线 `HISI0233` `_STA=0`、`initcall_blacklist=hisi_ddrc_pmu_module_init` 或关闭 `CONFIG_HISI_PMU`；MPAM 补丁不修复此项 |

> 注：Windows 11 24H2+ 的另一个阻塞点是 CPU 缺少 FEAT_LRCPC（`ldapr`，`ID_AA64ISAR1_EL1` 的 LRCPC=0），属 CPU/平台能力限制而非 BIOS 可配置 bug，需要 `undefshim` 或更新的硬件/固件支持（与 P0-1 MPAM 叠加）。

## P1 — 高危（运行时损坏 / 条件性启动风险 / 潜在挂死）

| 优先级 | 问题 | 影响 | 证据与判断 |
|---|---|---|---|
| **P1-1** | **PCCT 共享内存 `0x44000000..0x4400FFFF`（64 KiB）按 `EfiLoaderData` 分配，GCD 能力却为 `UC|RUNTIME`，且永不 Reserved/retype** | OS 可回收覆盖 PCC/CPPC 共享区；Linux `acpi_os_ioremap` 可能因 `EFI_LOADER_DATA` 报 `FW_BUG`/映射失败；可能与 Windows PCCT 蓝屏机制相关 | `CppcInitDxe` `0xc80`：RemoveMemorySpace/AddMemorySpace(`0x8000000000000001`=UC|RUNTIME)/AllocatePages(AllocateAddress, MemoryType=2 EfiLoaderData, 0x10 pages)；无后续保留/改类型。**已确认**。应与 P0-2 一起修 |
| **P1-2** | **AcpiPptt 生成的 PPTT 多处不合规** | 拓扑/缓存信息错误；Windows 严格 ACPI 校验风险（未证实是 Win10 启动阻塞，公开复现未修改 PPTT 也能启动） | 已确认：core 与 leaf 节点重复 ACPI Processor ID；所有 leaf 置 `IS_THREAD`；header rev1 使用 rev2 flags；L3 Size=32MiB 与 `2048×15×128=3.75MiB` 自相矛盾；缓存属性/flags 草率；MADT 零长度项仍安装部分 PPTT；`0x640` OOM 返回被忽略。**层级本身连通**（非 parent-index bug） |
| **P1-3** | **`_SB.UART` (`PNP0501`) `_CRS` 垃圾 MMIO 地址 `0x3F00003F8`** | 开启 `CONFIG_PNP/PNPACPI/SERIAL_8250_PNP` 的内核（如 Ubuntu/部分 defconfig）可能在 8250_pnp probe 时访问未映射地址 → 外设 abort/oops；Windows 串口探测也可能失败；未证明为本板必现启动阻塞 | DSDT 4829–4859：QWordMemory base `0x00000003F00003F8` len 8，IRQ `0x1E4`，`clock-frequency=0x1C2000`，x86 COM1 残留；真实串口是 COM0 `ARMH0011 @0x94080000` + SPCR。**已确认资源错误；严重度条件性** |
| **P1-4** | **静态 MADT 模板严重畸形（运行时被 `AcpiPlatform` 重写掩盖）** | 若 `UpdateMadtInfo/UpdateMadt_ITS` 失败或原表被暴露：Linux `acpi_parse_entries_array` 遇 2560 字节零长度项返回 `-EINVAL`，GIC 探测失败 → 无法启动；GICR bit46/GICD 0xae/4 ITS 等亦为陈旧错误 | 静态 `APIC.bin`：96 GICC + `0xa00` 零字节 + GICD base `0xae000000` + 4 ITS。运行时重写为 **4 或 8 个 GICC**（socket0/SCCL3，MPIDR Aff2=`0x18/0x19`，GICR `0xaa100000+…`），GICD base `0xaa000000`，仅保留 ITS0，长度 `0x198/0x2d8`；GICD Version=4 保留（Linux 支持；Windows 是否拒绝为未验证推测） |
| **P1-5** | **`L306/L307`/`MB36/MB37` 仅由运行时 `PGIF==0x55` 隐藏** | 条件性：若 `PGIF` 与实际 CCL 配置不符，会 probe 不存在的 L3C（`0x901E/0x901F`）并读 `L3C_VERSION`，可能类 DDRC 挂死；本机未复现 | DSDT `PSTA`：`PGIF==0x55 && Arg1>5` 时返回 0；`L300..L305`/DDR/HHA 无此门控。属预期门控，仅配置不一致时为 bug |
| **P1-6** | **CppcInitDxe 的 SSDT 选择/分组与运行时 CPU 数不匹配** | CPPC 性能域/寄存器块错误：只安装 24 或 32 CPU 分组的 SSDT（SSDT1/SSDT2），运行时 4/8 个 CPU 全部落入 group 0 共享同一 PCC 块；`_PSD.NumProcessors` 写 24/32；镜像无 rev 0x10 SSDT（16 核分支潜在地不安装任何 `_CPC`） | `CppcInitDxe` `0x988`：比对 SSDT OEM rev (`0x18/0x20`) 并按核心配置选择，安装时清零 OEM rev；`_CPC` 格式本身合法（rev2/21 项/15 PCC GAS + 4 空 SystemMemory）。**已确认，非启动阻塞** |

## P2 — 中低危（功能/规范/描述错误，不阻碍启动）

| 优先级 | 问题 | 影响/说明 |
|---|---|---|
| **P2-1** | DSDT 定义 256 个 present CPU 设备（`ACPI0007` UID 0..255），而静态 MADT 96、运行时 MADT 4/8、SSDT `_CPC` 128 | Linux 对无 MADT 映射的 CPU 设备干净跳过；Windows 规范要求 processor `_UID` 匹配 MADT，属违反，但公开 Windows 启动记录未裁剪 CPU 设备仍成功 → 非确认阻塞 |
| **P2-2** | TPM (`_SB.SPI0.TPM`) 不可用 | 只有 `_CID {"SMO0768"}` + `_ADR=0`（满足 HID/ADR 规则但缺 `_HID`）；更正：`DeviceSelection=0`（`0x08` 是 DataBitLength=8，不是片选），ConnectionSpeed=1 MHz 已存在；主因 `SPI0` HID `HISI0333` 不被 mainline `spi-hisi-kunpeng`（仅匹配 `HISI03E1`）支持；Linux/Windows TPM 不可用。非启动阻塞，需 OS/厂商驱动支持 |
| **P2-3** | IORT1 结构非法（SEC0 `OutputReference=0x138` 非节点起始）；IORT2 有不存在 Named Component 路径（SEC0/RDE0/MBI4，缺 POE0）；运行时拒绝 IORT1 只装 IORT2；SmmuEnable 源字节被清零、GNVS[4] 残留、SMMU 旁路 | IORT1 从不到达 OS；IORT2 结构合法，Linux 忽略未匹配命名组件；无 SMMU → identity DMA；SMMU proximity 更新成死代码；不影响启动 |
| **P2-4** | `UpdateDsdt` (AcpiPlatform_e0829681) 的 MAC/SAS 补丁在实际 DSDT 上 no-op | 匹配条件要求 `HISI00C1/C2/0162` 且设备名 `ETHn/SASn`，实际 DSDT 无 ETH、SAS 无 `_HID`、无 `local-mac-address`；即使匹配，`sas-addr` AML 含 `OneOp/ZeroOp` 导致只写首字节即中止。静态 SAS 地址保持不变 |
| **P2-5** | 9 个设备同时有 `_HID` 和 `_ADR`（`GPO0,I2C0..I2C4,NAD,EMMC,SPI0`） | ACPI 6.3 errata A/6.4+ 规定不可同时存在（iasl 9×Warning 3073）；Linux 容忍，Windows 可能仅记录校验；`PRTA`/`TPM` 只有 `_ADR=0` 属合规 |
| **P2-6** | ~~GTDT flags 偏差~~ **更正：非 bug** | 上游 Hi1620/D06 `Gtdt.aslc` 与提交明确定时器 `0x6`（active-low+always-on）、watchdog `0x1`（edge）是厂商刻意配置；P2 试改 `0x4/0x0` 经独立 verify 判定有看门狗回归风险，已完整回退。最终镜像 GTDT 与原厂一致 |
| **P2-7** | FACS `HardwareSignature` 被 `AcpiPlatform` 通用校验和例程改坏：`0xa152 → 0x4f52`（byte9 被写入 checksum 0x4f） | 仅影响 S4/休眠硬件签名；`AcpiTableDxe` 对 FACS 跳过校验和，所以错误值保留到 OS |
| **P2-8** | 低危 AML/方法问题：4 个 SAS `_DSM` 缺 Return；12 个 `_OSC` Else 分支引用未创建 `CDW1`；`HPE0/RDE0._DSM` 对 function 0 返回 0 且 PCI3/PCI9 的 RDE0 Arg2 不一致；`_SB._INI` 非 Serialized 中创建命名 OpRegion/裸 MMIO；PCI8 `_STA=0` | 全部潜在/低危；Linux/Windows 常规调用路径未触发；不影响启动 |

## P3 — 良性/非 bug/已排除误报/平台限制

- **MBIGEN `MB30..MB3D` 相同 `_CRS`（0xA8080000..0xA808FFFF）、`num-pins=1`**：逻辑 MBIGEN 节点设计；Linux `irq-mbigen` 非独占映射 + IORT2 Named Components 可工作（需 `CONFIG_HISILICON_IRQ_MBIGEN=y`）；Windows 无驱动但仅未知设备，不是严重 bug。
- **PMU 全部 `hisilicon,scl-id=3`**：本机运行时 MADT 只生成 socket0/SCCL 3（4 或 8 个 GICC，MPIDR Aff2=`0x18/0x19`），与 DSDT 一致，**不是 bug**；静态 4-SCCL/96 核 MADT 是陈旧模板。
- **缺 DBG2 / 无 SRAT/SLIT**：DBG2 仅调试可选（SPCR 存在且有效）；单节点无 SRAT/SLIT 可接受。
- **静态表零校验和 / FADT 指针 0 / DSDT GNVS `0xFFFF0000/0xAA55`**：运行时由 `AcpiPlatform`/`CppcInitDxe`/`AcpiTableDxe` 修正，不是运行时 bug。
- **无 OS 白名单证据**：未发现 whitelist/发行版名称字符串；公开 D920S10 复现也未涉及。
- **已推翻的误报**：重复 PPTT（`0x4ce5c0` 只是 AcpiPptt PE `.data` 模板，运行时仅装一份动态 PPTT）；PPTT parent 索引/E-array 碰撞（不成立，层级连通）；Linux 因 `PlatformInterrupt=0xffffffff` 拒绝 PCCT（不成立，Flags=0 跳过 IRQ 解析）；FACS 变 `0xa14f`（应为 `0x4f52`）；运行时 MADT 8/16 GICC（应为 4/8）；`L306/L307` 门控是 bug（属预期门控）；TPM/PRTA 违反 HID/ADR 规则（二者有 `_ADR=0`）；静态 checksum 为 0 是运行时 bug（安装时重算）。
- **平台限制（非 BIOS bug）**：Windows 11 24H2+ 需要 FEAT_LRCPC（`ldapr`），TaiShan v110 `ID_AA64ISAR1_EL1` LRCPC=0，只能 `undefshim`/更新硬件。
