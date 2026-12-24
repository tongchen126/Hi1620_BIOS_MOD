# 华为鲲鹏 920 / Hi1620（D920S10，BIOS T100_2.0.0_B009）BIOS 分析报告

> 分析对象：`/mnt/wd18T_resources/tmp/hi1620/hi1620`（16 MiB SPI flash dump，SHA-256 `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`）  
> 原则：只读分析，**未修改原始 BIOS**。  
> 方法：4 个 finder agent 分方向找 bug（静态 ACPI 表 / DSDT+SSDT AML / UEFI ACPI 驱动逆向 / MPAM+Windows 启动条件），再由 2 个独立 verify agent 逐条复核并仲裁冲突；关键冲突由主分析直接重反汇编确认。

---

## 1. 结论摘要（TL;DR）

### 1.1 为什么 mainline Linux 必须打你的 MPAM 补丁才能启动

**根因（已确认，HIGH）：EL3 固件 TF-A v1.4 的 BL31 完全没有初始化 MPAM3_EL3。**

- Hi1620 / TaiShan v110 CPU 在 `ID_AA64PFR0_EL1.MPAM` 中报告实现了 MPAM v1.0；
- 但镜像中 `0xba0000` 处的 FIP 里，BL31（`0xba30c0..0xbb32f0`，TF-A `v1.4(release):3eef59d-dirty`，2019 年）**没有任何 MPAM 系统寄存器访问**（全镜像 16 MiB、全部 UEFI PE 的 `.text`、BL1/BL2/BL31 扫描：MPAM 指令 0 条，`"MPAM"` 字符串 0 个，也无 MPAM ACPI 表）；
- `MPAM3_EL3` 复位值 `TRAPLOWER=1`、`MPAMEN=0`（`0x4000000000000000`），BL31 也没有 MPAM 陷阱处理程序（只有通用 `Unhandled Exception in EL3` / `PANIC in EL3`）；
- Linux ≥6.13 的 MPAM 初始化会依次访问 `MPAMIDR_EL1` / `MPAM2_EL2` / `MPAM1_EL1`，从 EL2/EL1 访问直接陷入 EL3，导致 EL3 异常循环/Undefined instruction，早期启动失败（openEuler 论坛也在 `__init_el2_mpam` 写 `SYS_MPAM2_EL2` 处复现）。

你的 3 个补丁正好逐一消除了这三类访问：

| 补丁 | 消除的 MPAM 访问 |
|---|---|
| `id_aa64pfr0_mpam()` 恒返回 false | 不再读 `MPAMIDR_EL1` / 不注册 MPAM 特性和相关 cpufeature |
| `el2_setup.h` 中 `.Linit_mpam: b .Lskip_mpam` | 跳过 `msr SYS_MPAM2_EL2`、`mrs MPAMIDR_EL1`、`msr MPAMHCR_EL2` |
| `test_has_mpam()` 恒返回 false | 不再读 `MPAM1_EL1`，不执行 `cpu_enable_mpam()` 写 `MPAM1_EL1/MPAMSM_EL1/MPAM0_EL1` |

- 这与 upstream 的 `arm64.nompam` 参数等价；是**旧 EL3 固件漏配 MPAM**，不是 CPU 硅片 erratum（新版华为 BIOS 1.70+ 修复；公开的 `dixyes/d920s10` `patch_bl` 向 BL31 注入写 `MPAM3_EL3 = 0x8000000000000000` 的 stub 后，不打内核补丁也能启动）。
- 注意：本镜像**没有 MPAM ACPI 表**，所以修复 EL3 后 Linux 虽能启动，但 MPAM resctrl 仍无 MSC 描述，属正常现象。

### 1.2 为什么 Windows 10 起不来

**两个已在本镜像中实锤、且被公开 D920S10 Windows 启动记录复现的 ACPI 阻塞项：**

1. **PCCT 表畸形 → Windows `MEMORY_MANAGEMENT` 蓝屏**
   - `PCCT`（`acpi/PCCT.bin`，位于 DXE FV 内 offset `0x4d717c`，138 字节）：
     - 表头 `Reserved @0x28 = 0xcb`（ACPI 要求恒为 0）；
     - type-2 subspace `PlatformInterrupt @0x32 = 0xffffffff`（非法 GSI）；
     - Doorbell/PlatformAck GAS 都指向 SCMI SRAM `0x202010008`（落在 DSDT `\_SB.SCMI` `_CRS` `0x202010000–0x20201FFFF` 内），`BitWidth=32` 而 `AccessWidth=1`；
     - 静态 `BaseAddress=0`，运行时被 `CppcInitDxe`（`0xadc–0xae8`）改写为 `0x44000000`、`Length=0x10000`；校验和会在安装时重算。
   - 公开的 D920S10 复现：保留 PCCT 时 Windows 报 `MEMORY_MANAGEMENT`；**删除 PCCT 后该蓝屏消失**。但具体是哪一个畸形字段触发蓝屏（Reserved / PlatformInterrupt / GAS / 或 `0x44000000` 共享内存属性问题）尚未做单字段验证，属推断。
   - Linux 侧：内核实际上**能解析并接受**这张表（表头 Flags=0 → `pcc_mbox_probe` 不解析 PlatformInterrupt；GAS 只看 BitWidth=32；Reserved 被忽略），所以它不是 Linux 的解析期阻塞；但 `0x44000000` 被按 `EfiLoaderData` 分配（见 §3.2），Linux 在 `acpi_os_ioremap` 时可能报 `FW_BUG`/映射失败，或该内存被 OS 回收后破坏 PCC/CPPC。

2. **DSDT `\_SB.I2C4.RTC0` 缺少 `_HID`/`_ADR` → Windows `ACPI_BIOS_ERROR`（0xA5，参数 1 = 0x0D）**
   - `RTC0`（`DSDT.dsl` 行 5421–5438）只有 `_CID {"RX8900"}`（6 字符，既不是合法 7 字符 PNP ID，也不是 8 字符 ACPI ID），没有 `_HID`、没有 `_ADR`、没有 `_UID`；`_CRS` 为 I2C 地址 0x32，`_STA=0x0F`。
   - 自动遍历 DSDT 全部 328 个 `Device` 对象：**RTC0 是唯一一个既无 `_HID` 也无 `_ADR` 的设备**。
   - Microsoft bugcheck 0xA5 文档：参数 1 = `0x0D` 明确是 “no _HID or _ADR present”。
   - 公开 D920S10 复现：删 PCCT 后 Windows 变成 `ACPI_BIOS_ERROR`，WinDbg 指向 RTC0；通过 SSDT 给 RTC0 增加 `_HID` 后 Windows 正常启动。
   - Linux 容忍该问题（可启动，只是 RTC 不可用）。

- **仅 Windows 11 24H2+（不是 Win10）**：还会遇到 MPAM EL3 陷阱，以及要求 FEAT_LRCPC（`ldapr`，`ID_AA64ISAR1_EL1` 的 LRCPC 字段为 0，TaiShan v110 不支持）；公开记录需要 MPAM 修复 + `undefshim`。
- **不是已确认 Windows 10 阻塞项**：PPTT 缺陷、UART PNP0501 假地址、256 个 CPU 设备、GICD Version=4、缺 DBG2 等（公开 Windows 启动记录在不修这些项的情况下仍成功）。也未发现 BDS/OS 白名单证据。

### 1.3 openSUSE bug 1200919 / PMU 死机是否存在？

**存在（已确认，HIGH，Linux 侧第二独立问题）：**

- DSDT 无条件暴露 4 个 `HISI0233` DDRC PMU 节点 `DDR0..DDR3`（基址 `0x94D20000/0x94D30000/0x94D40000/0x94D50000`，`_DSD hisilicon,scl-id=3, ch-id=0..3`，**没有 `_STA`**），ACPI 默认全部 present。
- Linux `hisi_uncore_ddrc_pmu` 自 v5.11 起在 probe 的 `init_data()` 里先执行 `readl(base + DDRC_VERSION (0x710))`（早于 IRQ/拓扑检查）。在单路 D920S10 上并非 4 个 DDRC 通道都上电/有 DIMM，离线 DDRC 的寄存器读取会导致总线挂死/外设中止 → 内核启动卡死。
- openSUSE 1200919 评论、linux-arm 2024-10 邮件、公开 `dixyes/d920s10`（其 `remove-ddrc.dsl` 历史上直接禁用 `DDR2/DDR3`，当前用 HOB 在线 DIMM 列表动态 `_STA=0`）均确认；绕过方法：`initcall_blacklist=hisi_ddrc_pmu_module_init`、禁用 `CONFIG_HISI_PMU`、或 SSDT 将离线 DDRC `_STA=0`。
- 该问题**不被你的 MPAM 补丁解决**；若你的内核启用了 `CONFIG_HISI_PMU=y`，修好 MPAM 后仍可能需要单独规避。具体哪几个通道离线取决于内存条安装；镜像本身没有 DIMM/HOB 数据，但 D920S10 公开记录指向 DDR2/DDR3 离线。

---

## 2. 镜像结构与分析路径

- DMI/SMBIOS 配置字符串（`0xbf0000` 区）：`Type2_Product=Kunpeng Desktop D920S10`，`T100_2.0.0_B009`，`2019.09.05`，`Huawei/ARM1620s/KunpengD920s`。ACPI 表编译路径字符串显示表集来自 `Hi1620sT100_HQ` / `Hi1620AcpiTables1620S`。
- 16 MiB 原始镜像布局：

| 原始偏移 | 内容 |
|---|---|
| `0x000000–0x010000` | 头部/杂项数据 |
| `0x010000–0x030000` | Hi1620 IMU 固件（OpenRTOS/FreeRTOS，2019-09-06），在 `0x200000–0x230000` 有完全相同的副本 |
| `0x400000–0x440000` | AArch32/Thumb 代码载荷（非主机启动路径） |
| `0x800000–0x8a0000` | FV（security core，TE 文件） |
| `0x8a0000–0xb80000` | PEI FV + GUIDed LZMA 压缩的 DXE FV；解压后 10,863,936 字节（112 个 FFS 文件） |
| `0xb80000–0xb90000` | FCE 默认变量 FV |
| `0xba0000` | **FIP**（`magic 0x12345678aa640001`）：BL1/BL2/**BL31**；BL31 UUID `6d08d447-fe4c-4698-9b95-2950cbbd5a00`，`file_offset=0x30c0, size=0x10230` → 绝对 `0xba30c0..0xbb32f0`；TF-A `v1.4(release):3eef59d-dirty` |
| `0xbd0000–0xc00000` | 变量/配置区（含 `0xbf0000` 的 DMI 默认配置） |

- ACPI 表在解压后的 DXE FV 中位于两个 freeform FFS 文件（各 table 是 EFI_SECTION_RAW 0x19）：
  - GUID `7e374e25-8e01-4fee-87f2-390c23c606cd` @ `0x4b6978`：FACS、FACP、GTDT、MCFG、SPCR、APIC(MADT)、DSDT、IORT1、IORT2；
  - GUID `bdd079a1-d3e7-4427-a21a-caae62838919` @ `0x4d7160`：PCCT、SSDT1(OEM rev 0x18)、SSDT2(OEM rev 0x20)。
- 运行时 ACPI 由 DXE 驱动重建/改写：`AcpiPlatform`(cb933912) 安装 `7e374e25` 表集并改写 MADT/DSDT GNVS/筛选 IORT；`CppcInitDxe`(5f5439b1) 分配 PCC 共享内存、改写 PCCT 并二选一安装 SSDT；`AcpiPptt`(65766562) 在 ReadyToBoot 生成并安装动态 PPTT；`AcpiTableDxe` 重算非 FACS 表校验和并回填 FADT 指针。

---

## 3. 已确认的其它 BIOS bug / 异常（含严重度）

| # | 问题 | 状态/严重度 | 说明与影响 |
|---|---|---|---|
| 3.1 | **离线 DDRC PMU 节点** `DDR0..DDR3` 无 `_STA` | 已确认；Linux 高 | 见 §1.3；openSUSE 1200919。Windows 无 HISI0233 驱动，不受影响。 |
| 3.2 | **PCCT 共享内存分配类型错误**：`0x44000000..0x4400FFFF` 被 `CppcInitDxe` 按 `EfiLoaderData`（MemoryType=2）分配，GCD 能力却为 `EFI_MEMORY_RUNTIME|EFI_MEMORY_UC`（`0x8000000000000001`），之后从不 Reserved/retype | 已确认；中高运行时风险 | Linux 把 `EfiLoaderData` 当作可用 RAM，可能回收该 64 KiB；而 PCCT/`_CPC` 通过 `acpi_os_ioremap` 直接读写同一物理地址，可能造成 PCC/CPPC 状态被覆盖或映射失败（`FW_BUG`）。Windows 也可能回收或校验失败；可能是 PCCT 蓝屏机制的一部分，但未单独验证。 |
| 3.3 | **AcpiPptt 生成的 PPTT 多处不合规** | 已确认；中（拓扑/缓存正确性，非启动阻塞） | ① 每个 CPU 的 core 节点（flags=0x12）与 leaf 节点（flags=0x1e）都带 `ID_VALID` 且写同一个 GICC UID → 每个 CPU 出现重复 ACPI Processor ID；② 每个 leaf 都置 `IS_THREAD`（实际一核一线程）；③ 表头 revision=1 却使用 ACPI 6.3/rev2 的 flags 位（0x10/0x1e 等）；④ L3 缓存硬编码 Size=32 MiB，但 Sets=2048 × Assoc=15 × LineSize=128 = 3.75 MiB 自相矛盾；缓存属性/flags（全部 0x7f）映射粗糙；⑤ MADT 子表长度为 0 时只报错仍安装部分 PPTT；`0x640` OOM 返回值被忽略。**注意：层级本身是连通的（见 §4）**。 |
| 3.4 | **静态 MADT 模板严重畸形（运行时被重建掩盖）** | 静态表若直接暴露=致命；本机运行时已修复 | 静态 `APIC.bin`：96 个 GICC 后紧跟 2560 字节全零（32×80 占位），然后才是 GICD 与 4 个 ITS。Linux `acpi_parse_entries_array()` 遇到 length=0 会 `pr_err("Invalid zero length")` 并返回 `-EINVAL`，`irq-gic-v3` 的 `acpi_validate_gic_table()` 失败 → 无 GIC/中断控制器，若原表到达 OS 会早期启动失败。运行时 `AcpiPlatform` 的 `UpdateMadtInfo`/`UpdateMadt_ITS` 会重写为 4 或 8 个 GICC（单 socket0、SCCL=3，MPIDR Aff2=`0x18/0x19`，GICR `0xaa100000+(index)*0x40000`），GICD 基址改为 `0xaa000000`，只保留 ITS0，长度 `0x198`(4 CPU) 或 `0x2d8`(8 CPU)，零长度间隙消失。另：静态 GICR 对 UID48–95 使用 bit46（`0x4000ae100000/0x4000aa100000`），而 DSDT 第二路地址偏移和运行时公式为 bit45（`0x200000000000`），属静态模板错误（socket1 路径在本镜像被 `0x29c8(1)=0` 关闭）；GICD Version=4 字段在运行时保留（Linux 支持 GICv4；Windows 是否拒绝属未验证推测）。 |
| 3.5 | **`_SB.UART` (`PNP0501`) `_CRS` 为垃圾地址 `0x3F00003F8`** | 已确认畸形；中（条件性探测风险） | DSDT 4829–4859：`QWordMemory` 基址 `0x00000003F00003F8`、长度 8、IRQ `0x1E4`、`clock-frequency=0x1C2000`，明显是 x86 COM1 `0x3F8` 残留。真实串口是 `COM0` (`ARMH0011`, `0x94080000`, IRQ141/SPCR 一致)。若内核开启 `CONFIG_PNP/PNPACPI/SERIAL_8250_PNP`（Ubuntu/部分 defconfig 开启），8250_pnp 可能 ioremap/autoconfig 该地址导致外设中止；若地址落在 RAM/被拒绝则可能无害失败。公开 D920S10 启动记录未修此设备仍能启动，故非已证实的启动阻塞。 |
| 3.6 | **DSDT 定义 256 个 CPU 设备，与 MADT/SSDT 不一致** | 已确认；低-中（规范/PnP 风险） | DSDT 59–1595 行有 256 个 `ACPI0007` 设备 `CPU0..C255`，`_UID` 0..255 且无 `_STA`；静态 MADT 96 个 GICC，运行时 MADT 实际 4/8 个（UID 0..3/7），SSDT 仅覆盖 128 个 CPU。Linux 对无 MADT 映射的 CPU 设备 `acpi_map_cpuid()` 失败并干净跳过；Windows 要求 processor `_UID` 匹配 MADT，属规范违反，但公开 tablesfix 未裁剪 CPU 设备而 Windows 仍启动 → 非证实阻塞项。 |
| 3.7 | **TPM 描述不完整/不可用** | 已确认；低-中（功能，非启动阻塞） | `_SB.SPI0.TPM` 只有 `_CID {"SMO0768"}`（无 `_HID`，但 `_ADR=0` 满足 HID/ADR 规则）；更正：`SpiSerialBusV2` 的 `DeviceSelection=0`（`0x08` 是 DataBitLength=8，不是片选；ConnectionSpeed=1 MHz 已存在）；真实主因是 `SPI0` `_HID "HISI0333"` 不被 mainline `spi-hisi-kunpeng`（仅匹配 `HISI03E1`）支持，且 TPM 无 `_HID`。Linux 主线/Windows 下 TPM 仍不可用。 |
| 3.8 | **9 个设备同时有 `_HID` 和 `_ADR`** | 已确认；低（规范） | `GPO0, I2C0..I2C4, NAD, EMMC, SPI0`；ACPI 6.3 errata A/6.4+ 规定二者不可同时存在（iasl 9×Warning 3073）；`PRTA` 和 `TPM` 仅有 `_ADR=0`，是合规的，不是问题。Linux 容忍，Windows 可能仅记录校验警告。 |
| 3.9 | **FACS `HardwareSignature` 被校验和例程改坏** | 已确认；低 | 原始 FACS 字节 8..11 = `52 a1 00 00` → `0x0000a152`；`AcpiPlatform` 通用校验和函数 `0x7c8` 对 FACS 也执行“清零 byte9 + 写回 checksum”，把 byte9 改成 `0x4f` → **`0x00004f52`**。FACS 没有 checksum 字段，byte9 是 HardwareSignature 的一部分；`AcpiTableDxe` 对 FACS 跳过校验和，因此错误值保留到 OS。仅影响 S4/休眠硬件签名，不影响启动。 |
| 3.10 | **GTDT flags（更正：非 bug，已回退不修）** | 更正；非 bug | 四个架构定时器 flags=`0x6`（level + active-low + always-on）、SBSA watchdog flags=`0x1`（edge）。独立核对上游 Hi1620/D06 `Gtdt.aslc` 及提交说明：这正是 Hi1620 厂商刻意配置（看门狗中断为 edge-triggered）。P2 曾试改 `0x4/0x0`，经 verify 发现与厂商硬件语义冲突后已完整回退；最终镜像保持原厂 GTDT。 |
| 3.11 | **IORT 表结构/命名组件问题（IORT1 被运行时过滤）** | 已确认；低 | IORT1（25 节点，含 4 个 SMMUv3）中 SEC0 节点映射 `OutputReference=0x138`，不是任何节点起始偏移（落在 SMMUv3 #2 内部），结构非法；`\_SB_.SEC0/MB5E/MBI4` 在 DSDT 不存在，`\_SB_.RDE0` 只有嵌套在 `PCI3/PCI9.P2P0.RDE0`，IORT2 缺少 `POE0` 节点。运行时 `AcpiPlatform` 的 `UpdateIort` 无条件拒绝含 SMMU 节点的 IORT（IORT1），只安装结构合法的 IORT2（无 SMMU），并清零 SmmuEnable 源字节 `0x200a0fe8084`；GNVS[4] 保留旧值导致 DSDT `_DSM` 的 `SMMU` 判断与 IORT 不一致；SMMU proximity 更新代码成为死代码。不影响启动。 |
| 3.12 | **`UpdateDsdt` MAC/SAS 地址补丁实际无效（且潜在只写首字节）** | 已确认；低 | `AcpiPlatform_e0829681` 只处理 `_HID` 为 `HISI00C1/HISI00C2/HISI0162` 且名字为 `ETHn/SASn` 的设备；实际 DSDT 没有 ETH 设备、4 个 SAS0/SAS1 无 `_HID`、无 `local-mac-address` → 驱动基本是 no-op。即使匹配，`sas-addr` 的 AML package 元素含 `OneOp/ZeroOp`，`GetOption` 取 byte 会失败并中止，只写入第一个字节。 |
| 3.13 | **CppcInitDxe 的 SSDT 选择/分组与运行时 CPU 数不匹配** | 已确认；低-中（CPPC 正确性） | 只安装一份 SSDT（OEM rev 0x18 的 SSDT1：24 CPU/域，或 rev 0x20 的 SSDT2：32 CPU/域），安装时 OEM rev 清零；运行时 4/8 个 CPU 全部落在 domain 0 / 同一个 PCC 寄存器块，`_PSD.NumProcessors` 却写 24 或 32；镜像没有 rev 0x10 的 SSDT（若 16 核分支可达则不会安装任何 `_CPC`；本镜像全局变量为 0 可能使该分支不可达）。`_CPC` 自身格式（rev2，21 项，15 个 PCC GAS + 4 个空 SystemMemory）经复核是合法的。 |
| 3.14 | **其它低危 AML 问题** | 已确认；低/潜在 | 4 个 SAS `_DSM` 在 UUID 不匹配时无 Return；全部 12 个 `_OSC` 在 `Else` 分支引用尚未 `CreateDWordField` 的 `CDW1`（只有非 PCI host UUID 调用才会触发）；`HPE0/RDE0._DSM` 对 function 0 也返回 Integer 0（应为 supported-UUID buffer），且 PCI3 与 PCI9 的 RDE0 参数判断 1 vs 0x02 不一致；`_SB._INI` 在非 Serialized 方法里创建命名 OpRegion 并做裸 MMIO 写；PCI8 `_STA` 恒 0（`_BBN=0xBA`）。Linux 启动均未受影响。 |
| 3.15 | **MBIGEN `MB30..MB3D` 14 个设备 `_CRS` 相同、`num-pins=1`** | 已确认；不算 bug | 这是逻辑 MBIGEN 节点表示；Linux 的 `irq-mbigen` 使用非独占 `devm_ioremap`，配合 IORT2 的 Named Components 可工作（需 `CONFIG_HISILICON_IRQ_MBIGEN=y`）；Windows 无驱动，最多未知设备/资源警告。 |
| 3.16 | **静态零校验和 / FADT 指针为 0 / DSDT GNVS 占位符** | 运行时已修正，不是 bug | `AcpiPlatform`/`CppcInitDxe`/`AcpiTableDxe` 安装时重算非 FACS 表校验和、回填 FADT `FirmwareCtrl/Dsdt/XDsdt`；DSDT `GNVS` 的 `0xFFFF0000/0xAA55` 在运行时由 `AcpiPlatform` 改成 4KB `EfiACPIMemoryNVS` 池地址/0x1000（仅 32 位地址截断风险）。`DBG2` 缺失（`SPCR` 存在且有效只用于调试）；无 `SRAT/SLIT`（单节点可接受）。 |

---

## 4. 复核后推翻/更正的说法（避免误报）

| 原候选说法 | 复核结论 |
|---|---|
| “存在重复 PPTT：ACPI storage 里有 36 字节 PPTT stub，由 AcpiPlatform 安装，同时 AcpiPptt 又生成一份” | **错误**。`nested_full.fv` `0x4ce5c0` 位于 `AcpiPptt` PE 文件内（PE offset `0x6748`，`.data` 模板），两个 ACPI storage 文件都没有 PPTT；AcpiPlatform 不处理 PPTT；运行时只在 ReadyToBoot 安装一份动态 PPTT。 |
| “AcpiPptt PPTT core 节点 parent 索引错误导致所有 core Parent=0 / 树断开、L3 不可达” | **错误**。`[x29,#0x78]` 在 `0xd08` 被覆盖为 `P<<3`，后续 core node 用 `(P<<3)|R` 读取 cluster 节点，层级连通；8 核仿真 21 个 processor 节点、长度 `0x4c2`，16 核 39 节点、长度 `0x8ca`。真实问题只有：重复 ACPI ID、leaf 全设 IS_THREAD、rev1 表头用 rev2 flags、L3 几何/缓存属性错误、零长度 MADT 仍安装部分 PPTT、忽略 0x640 OOM。 |
| “AcpiPptt 的 E 数组在 >2 cluster 时碰撞” | **错误**。E 索引是 `((P<<3)+R)*4+core`，数组 256 dword 足够；仅在不可达的 P≥8 时理论越界。 |
| “PMU 全部 `scl-id=3` 与 MADT 的 4 个 SCCL 不匹配” | **本机不是 bug**。运行时 `UpdateMadtInfo` 只发出 socket0 / SCCL 3 的 4 或 8 个 GICC（`0x2370` 返回 `0x81080000` ≠ `0x81180000`，只有 `w3=3` 的 `0x14f0` 调用；socket1 被 `0x29c8(1)=0` 关闭），MPIDR Aff2=`0x18/0x19`；DSDT 的 `scl-id=3` 与运行时一致。静态 4-SCCL/96 核表为陈旧模板。 |
| “运行时 MADT 有 8 或 16 个 GICC” | **错误（verify-2 误读）**。正确为 **4 或 8 个 GICC**（单 SCCL 3，4/8 核；最终 MADT 长度 `0x198` 或 `0x2d8`）。 |
| “Linux 因 PCCT PlatformInterrupt=0xffffffff 拒绝 PCCT / PCC 初始化失败” | **错误**。PCCT 表头 Flags=0 → `txdone_poll=true`，`pcc_parse_subspace_irq()` 不调用；PlatformInterrupt 被忽略；Reserved 与 AccessWidth 也未被 Linux 校验；Linux 能解析该表。Linux 侧风险来自 `0x44000000` 的 `EfiLoaderData` 映射/回收，不是字段解析。 |
| “FACS HardwareSignature 变成 `0xa14f`” | **错误（字节序写反）**。正确为 `0x00004f52`（字节 `52 4f 00 00`）。 |
| “L306/L307 由 `PGIF==0x55` 门控是 bug” | **是预期门控**，且与 MB36/MB37 的 `_STA`/中断源成对隐藏；只有 PGIF 与实际 CCL 配置不一致时才有潜在风险。根级重复 `\PSTA` 未被调用，无害。 |
| “TPM 缺 `_HID` 且缺 `_ADR`、违反设备规则” | TPM 有 `_ADR=0`，不违反“HID 或 ADR”规则；真实问题是缺 `_HID`（仅 CID `SMO0768`）、CS=8 vs num-cs=1、HISI0333 主线不支持、缺 `spi-max-frequency`。 |
| “PRTA 缺 HID/CID” | `PRTA` 有 `_ADR=0`，是合规的地址型子设备。 |
| “MBIGEN 相同 CRS 是严重资源冲突/IRQ 不可用” | 是逻辑 MBIGEN 节点设计；Linux `irq-mbigen` + IORT2 下可工作；Windows 无驱动但不阻塞启动。 |
| “静态 MADT 零长度间隙会阻塞当前 Linux” | 若原表暴露会，但运行时 `AcpiPlatform` 已重写 MADT，本机不会到达 OS；属实的是静态模板缺陷。 |
| “静态表 checksum 全 0 是运行时 bug” | 安装时被 `AcpiPlatform`/`CppcInitDxe`/`AcpiTableDxe` 重算，不是运行时 bug（FACS 除外，见 §3.9）。 |
| “OS 白名单/BIOS 故意重启非白名单系统” | 未在镜像中找到证据（无 whitelist/ubuntu/redhat 等字符串）；D920S10 公开复现也未提；不列为 bug。 |
| “GICD Version=4 导致 Windows 10 起不来” | 未验证的推测；Linux 支持 GICv4；公开 Windows 10 启动记录在相同表集下成功，故不作为确认结论。 |

---

## 5. 与启动失败的关系总结

### mainline Linux
1. **主因（确定）**：BL31 未设置 `MPAM3_EL3`（MPAMEN=0/TRAPLOWER=1）→ 内核 MPAM 初始化访问陷阱到 EL3；你的 3 个补丁 / `arm64.nompam` 绕过所有访问；固件修复为 BL31 初始化 `MPAM3_EL3 = 0x8000000000000000`（`patch_bl` 即可）。
2. **独立次因（确定问题类别）**：DSDT 暴露 4 个 DDRC PMU 节点但部分通道离线，现代内核 `hisi_ddrc_pmu` probe 读 `DDRC_VERSION` 挂死（openSUSE 1200919）；需 `initcall_blacklist=hisi_ddrc_pmu_module_init`、关 `CONFIG_HISI_PMU` 或 SSDT `_STA=0`（MPAM 补丁不修它）。
3. 其它（非已证实启动阻塞）：PCCT 共享内存 `EfiLoaderData` 映射/回收风险、UART PNP0501 假地址在特定内核配置下的探测风险、PPTT/CPC/CPU 数量等拓扑正确性问题。

### Windows 10 ARM64
1. **PCCT 畸形**（外部复现 `MEMORY_MANAGEMENT`；删除/修复 PCCT 后蓝屏消失；具体触发字段未单字段证实）。
2. **RTC0 缺 `_HID`/`_ADR`**（外部复现 `ACPI_BIOS_ERROR` 0xA5/0x0D；SSDT 增加 `_HID` 后可启动）。
3. 其它（PPTT、UART、CPU 数量、GICv4、DBG2、EfiLoaderData 回收）未被证实为 Windows 10 启动阻塞项；Windows 11 24H2+ 额外受 MPAM EL3 陷阱和缺失 FEAT_LRCPC 影响。

---

## 6. 验证记录与冲突仲裁

- Finder 报告：`findings/findings_A.md`（静态 ACPI 表）、`findings_A2.md`（DSDT/SSDT AML）、`findings_B.md`（UEFI ACPI 驱动逆向；finder 最终消息因服务短暂不可用报错，但完整报告已落盘）、`findings_C.md`（MPAM/Windows 启动条件）。
- 独立 Verify 报告：`findings/verify_1.md`（静态表/AML 18 项逐条复核）、`findings/verify_2.md`（驱动/MPAM/启动因果复核）。
- 关键冲突由主分析直接重反汇编确认：
  - `AcpiPlatform` `0x2370` 指令 `mov w0, #-0x7ef80000` = `0x81080000`，而 `0x1868` 比较值 `w24=0x81180000` → `b.ne` 跳过 `w3=w21-2` 调用，故运行时只有 `w3=3` 的一次 `0x14f0`，**4/8 个 GICC**（verify_1 正确，verify_2 该点误读）。
  - `0x4ce5c0` 位于 `AcpiPptt` FFS 文件范围（`0x4c7e20..0x4cee8e`）内的 PE `.data+8`，不是 ACPI storage；**无重复 PPTT**。
  - FACS 校验和计算：byte9 清零后总和 `0xb1`，写入 `0x4f`，HardwareSignature 字节 `52 4f 00 00` = **`0x00004f52`**。
  - PPTT parent 索引：`0xd08` 将 `[x29,#0x78]` 写为 `P<<3`，后续读取 `P<<3+R`；**B1/B3 误报**。

---

## 7. 交付文件清单

目录：`/home/user/workspace/hermes/2026-12-23_hi1620-bios-analysis/`

- `REPORT.md` — 本报告
- `SEVERITY.md` — 按严重程度排序（P0=阻碍启动 / P1 / P2 / P3）
- `stages/P0/` — **P0 修复阶段副本**：`hi1620_P0.bin`（SHA-256 `72ec6a2c…497818`）、`README.md`、可复现补丁脚本、独立验证报告与排障用 variants
- `stages/P1/` — **P1 修复阶段副本**：`hi1620_P1.bin`（SHA-256 `b8f57dd6…98a4d7`）、PPTT/CppcInitDxe/IORT2/SSDT4 修复、独立验证报告
- `stages/P2/` — **P2 最终修复副本**：`hi1620_P2.bin`（SHA-256 `9f493a35…77479c`）、FACS HardwareSignature 修复、GTDT 回退说明、独立验证与 `FINAL_AUDIT.md`
- `stages/ROADMAP.md` — P0/P1/P2 修复阶段、验证与剩余项管理记录
- `findings/dmesg_P0_analysis.md`、`findings/windows11_lrcpc_analysis.md` — P0 dmesg 分析与 Windows 11 LRCPC 诊断报告
- `findings/`
  - `findings_A.md`、`findings_A2.md`、`findings_B.md`、`findings_C.md` — finder 原始报告
  - `verify_1.md`、`verify_2.md` — 独立复核报告（含逐条 verdict 与证据）
  - `candidates.md`、`NOTES.md`、`REFERENCE.md` — 候选汇总、分析笔记、公开资料对照
- `evidence/acpi/` — 提取的 ACPI 表二进制与 iasl 反汇编：`FACP/FACS/GTDT/MCFG/SPCR/APIC/DSDT/IORT1/IORT2/PCCT/SSDT1/SSDT2` 的 `.bin`，以及 `DSDT.dsl`、`SSDT1.dsl`、`SSDT2.dsl`
- `evidence/disasm/` — 关键驱动完整反汇编清单（AcpiPlatform×2、CppcInitDxe、AcpiPptt、AcpiTableDxe）
- `scripts/a64dis.py` — 本次使用的 AArch64 PE 反汇编/字符串引用标注脚本
