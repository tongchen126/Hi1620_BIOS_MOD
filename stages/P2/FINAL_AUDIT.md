# Hi1620 / D920S10 最终审计报告（P2 最终镜像）

- 审计日期：2026-12-24（HKT）
- 角色：独立 FINAL AUDIT（只读，未修改 BIOS/既有报告；唯一写入文件为本报告）
- 审计对象：`stages/P2/hi1620_P2.bin`（16 MiB）及全部 P0/P1/P2 报告、验证报告
- 限制：审计当时未进行 P1/P2 上板或任何 OS 实机启动；本报告结论来自独立二进制/表检查、既有静态/仿真验证记录、上游源码核对，不构成硬件验证声明。
- **后续实测更新（2026-12-24，用户确认）**：最终 `stages/P2/hi1620_P2.bin` 已在实机正常启动 Windows 10 ARM64；P0 也已上板验证 Windows 10 可启动。Linux ≥6.13、DDRC 模块、Windows 11 等其余测试项仍待实测；本报告静态审计结论不变。

---

## 1. 结论摘要

1. **最终镜像 `stages/P2/hi1620_P2.bin` 保留全部预期修复，无未解决的验证 FAIL。**
   - SHA-256：`9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c`（与要求一致）。
   - 独立重算：P2 相对 P1 的解压层仅 **28 字节**变化，全部位于 `AcpiPlatform` PE（调用点 4B + FACS stub 24B）；111/112 个 nested FFS 文件与 P1 逐字节相同。
   - **GTDT 已完整回退**：P2 的 GTDT section 与 P1、原厂镜像逐字节相同，定时器 flags 为 `0x6/0x6/0x6/0x6`、看门狗 flags `0x1`、watchdog GSIV 88，无任何 GTDT 补丁残留。
2. **P1/P2 独立验证记录无未解决 FAIL**：`verify_p2_final.md` 5/5 PASS；`verify_p2_runtime.md` 中唯一的 GTDT FAIL 针对“含 GTDT 修改的候选镜像”，最终镜像已回退该修改；P1 `verify_p1_bin.md`（9 项）与 `verify_p1_runtime.md`（7 项）均 PASS；P0 各项验证均 PASS。
3. **剩余 SEVERITY 项中未发现被漏掉的启动级/高危可修 BIOS bug**。绝大多数为规范/描述偏差、良性设计、OS/硬件限制或已接受的取舍；仅 PPTT `L2.NextLevelOfCache=0` 属低优先级的真实规范残留（可选后续改进，不阻塞交付），以及 SMBIOS Type1 `"XXXX"`/RTC0 非规范 `_CID` 等纯外观/低价值残留。
4. **发现并更正既有报告中的两处事实问题**：
   - **TPM `DeviceSelection=8` 说法错误**：`SpiSerialBusV2` 第一参数才是 DeviceSelection，实际为 `0x0000`；`0x08` 是 `DataBitLength=8`，且 `ConnectionSpeed=0x000F4240=1 MHz` 已存在。TPM 不可用的真实原因主要是 `SPI0` HID `HISI0333` 不被 mainline `spi-hisi-kunpeng`（仅匹配 `HISI03E1`）支持、TPM 仅有 `_CID "SMO0768"` 无 `_HID`。
   - **GTDT 不是已确认 bug**：独立核对上游 edk2-platforms `Silicon/Hisilicon/Hi1620/Hi1620AcpiTables/Gtdt.aslc`（removal 前 `728c8bb9` 版本）确认 `GTDT_GTIMER_FLAGS = ALWAYS_ON | ACTIVE_LOW | LEVEL`（`0x6`）、watchdog flags `1`（edge）；P2 回退正确，未发现相反证据。
5. **最终建议**：`hi1620_P2.bin` **可以作为最终交付/定稿镜像**，但首次上板必须完成第 5 节测试（Windows 10、Linux ≥6.13、DDRC 模块、Win11 23H2 / 24H2+ undefshim）。P0 已硬件验证 Windows 10 可启动；P1/P2 目前仅静态/仿真验证，尚未上板。

---

## 2. 最终 P2 镜像独立复核

### 2.1 哈希与容器完整性

| 项目 | 独立复核结果 |
|---|---|
| 镜像大小/哈希 | 16,777,216 字节；P2 `9f493a35…77479c`、P1 `b8f57dd6…98a4d7`、P0 `72ec6a2c…497818`、原厂 `73bb39b0…345a3` 均匹配 |
| 外层 FV/FFS | 外层 FV `0x8a0000` 头部有效；目标 outer FFS `0x95eb38` 尺寸 P2 `0x18d41c`（结束 `0xaebf54`），头校验通过，GUIDed LZMA section 尺寸 `0x18d404` 一致 |
| LZMA / 解压 | 解压长度 `0xa5c700`，`xz`/Python 流完整；解压后 = `0x80` 前缀 + nested FV `0xa5c680` |
| Nested FV / FFS | nested FV 头校验 `0x984b`、block map `0x2971a×0x40=0xa5c680` 正确；112 个 FFS 文件头校验全部有效；尾部 `0x38` 字节均为 `0xFF` |
| 与 P1 差异 | 镜像原始层 4,145 个区间 / 1,080,371 字节，全部位于外层 ACPI FFS `[0x95eb38,0xaebf54)`（LZMA 重压缩）；解压层仅 28 字节，位于 `AcpiPlatform` PE `0xae0..0xae3` 与 `0x2a38..0x2a4f`；111/112 文件与 P1 逐字节相同 |
| 与原厂差异 | 原始层 6,310 个区间 / 1,628,645 字节，全部位于外层 ACPI FFS 或 BL31 32 字节（`0xba314c` 4B、`0xba32e4` 4B、`0xbb1e9c..0xbb1eb4` 24B）；其余字节与 P1 相同 |
| 解压层文件差异 | 与原厂相比仅 5 个文件不同：`AcpiPlatform`（28B FACS stub）、file1（IORT2 13B + SSDT3 + SSDT4）、`AcpiPptt`（16B）、`CppcInitDxe`（4B）、file2（删除 PCCT）；其余 107 个文件逐字节相同 |

### 2.2 P0/P1/P2 修复保留检查（独立提取）

| 修复 | 检查结果 |
|---|---|
| **P0-1 BL31 MPAM** | `0xba314c`/`0xba32e4` 均为 `bl 0xbb1e9c`；stub `0xbb1e9c..0xbb1eb3` = `mov x0,#0x8000; lsl x0,x0,#0x30; msr mpam3_el3,x0; isb; mov x0,#0; ret`；与 P1 相同，仅相对原厂 3 处 32B |
| **P0-2 删除 PCCT** | 解压后 nested FV 中 `b"PCCT"` 出现 0 次；file2 仅含 2 个 RAW section（SSDT1/SSDT2，payload 与原厂逐字节相同，校验和有效） |
| **P0-3 RTC0 `_HID`** | SSDT3（file1 第 9 section，214B，checksum `0xd4`）存在；iasl 反汇编为 `RTC0._HID="DIXY0001"` |
| **P0-4 DDRC 隐藏** | SSDT3 对 `\_SB.DDR0..DDR3` 均定义 `_STA=Zero`（iasl 确认） |
| **P1-1 CppcInitDxe NVS** | PE 仅 4 字节相对原厂变化（`0xd44..0xd47`，`mov w1,#0xa`），与 P1 相同 |
| **P1-2 AcpiPptt PPTT** | PE 相对原厂 16 字节 / 7 处变化（rev2、清 ID_VALID、leaf flags `0x1a`、L3 sets=0x4000/assoc=0x10、零长度 MADT 中止），与 P1 相同 |
| **P1-3 IORT2 `id_count`** | file1 第 8 section，IORT2 长度 0x590、checksum `0xcb` sum8=0；RC node @0x4c 6 个 mapping `id_count` = `0x3fff/0xff/0xff/0x1ff/0x1ff/0x2ff`，区间 `0x0..0x3fff, 0x7400..0x76ff, 0x7800..0x79ff, 0x7a00..0x7aff, 0x7b00..0x7bff, 0x7c00..0x7dff` 互不重叠（共 18,688 ID） |
| **P1-4 SSDT4** | file1 第 10 section，402B，checksum `0x96` sum8=0；iasl 反汇编确认 `\_SB.UART { Name(_STA, Zero) }` 与 `\_SB.ECAM`（`_HID "PNP0C02"`、6 个 QWordMemory ECAM 区间） |
| **P2 FACS 保护** | `AcpiPlatform` PE 仅 28B 差异：调用点 `bl 0x7c8 → bl 0x2a38`；stub 比较 `[x0]` 与 `0x53434146`（"FACS"），FACS 直接 `ret`，非 FACS `b.ne 0x7c8`。静态 FACS bytes 8..11 = `52 a1 00 00`（`HardwareSignature=0xa152`）；全 `.text` 直接分支扫描仅 `0xae0` 指向 stub，264 个重定位无目标落入 stub，无 qword 指针指向 stub，PE/FFS 尺寸不变 |

### 2.3 GTDT 回退复核

| 字段 | P2 值 | 原厂/P1 | 说明 |
|---|---:|---:|---|
| GTDT section | 0x1a0 bytes | 逐字节相同 | P2 与原厂、P1 的 GTDT section 哈希一致（`e69ee2ca…`），无补丁残留 |
| Table revision / checksum byte | 2 / `0x00` | 同 | 静态值；运行时由 `AcpiPlatform` 非 FACS 路径重算（flags `0x6` 时结果为 `0xda`，sum8=0） |
| 4 个架构定时器 flags（0x34/0x3c/0x44/0x4c） | `0x6` ×4 | 同 | level + active-low + always-on，与 Hi1620 `Gtdt.aslc` 一致 |
| SBSA watchdog flags（0x78） | `0x1` | 同 | edge-triggered；watchdog IRQ GSIV 88，refresh `0x9c210000`，control `0x9c200000` |

**结论**：GTDT 修改确已完全回退，供应商值保留；未发现反证。原 `REPORT.md §3.10` / `SEVERITY.md P2-6` 的“GTDT flags 偏差”应视为未证实推测/厂商预期行为，不应再作为待修 bug。

### 2.4 验证记录状态

- P2：`verify_p2_final.md` **PASS 5/5**（最终 FACS-only 镜像）；`verify_p2_runtime.md` 的 GTDT FAIL 针对 `p2_combined`（含 GTDT 修改，哈希 `ec51d1…`），最终 P2 已不含该修改，FACS/AcpiPlatform/P0-P1 保留项均 PASS。
- P1：`verify_p1_bin.md` 9 项 PASS；`verify_p1_runtime.md` 7 项 PASS（含静态/仿真/EDK2 解码器验证）。
- P0：`verify_mpam.md`、`verify_p0_bin_rev2.md`、`verify_p0_runtime_rev2.md` 均 PASS；已知 Windows 10 硬件上板可进入系统（P0 阶段记录），P1/P2 未上板。

---

## 3. 剩余 SEVERITY 项逐项分类

分类口径：**(a)** 真实 BIOS bug，值得后续阶段修；**(b)** 非阻塞、硬件/OS/驱动侧限制或已接受取舍；**(c)** 良性/误报/规范噪声，不影响启动；**(d)** 未验证/大概率为非问题。

| 项目 | 事实核对（含独立检查） | 分类 | 结论/建议 |
|---|---|---|---|
| **CPU 数 256 vs MADT 4/8、SSDT `_CPC` 128** | DSDT 256 个 `ACPI0007` UID 0..255 无 `_STA`；运行时 MADT 4/8 GICC；SSDT1/2 覆盖 CPU0..127。Linux 对无 MADT 映射的 CPU 干净跳过；公开 Windows 10 在不裁剪情况下可启动，P0 实测 Win10 启动 | **c**（真实规范偏差，启动良性） | 属模板/SKU 遗留（同一 DSDT 含 96 核服务器对象），裁剪 256 个 CPU 对象改动大、收益低，且有破坏其他 SKU/ACPI 引用风险；不值得为它再出 BIOS 阶段 |
| **TPM 不可用** | 真实：TPM `_ADR=0` + 仅 `_CID "SMO0768"` 无 `_HID`；SPI0 `_HID "HISI0333"`，mainline `spi-hisi-kunpeng` 仅匹配 `HISI03E1`；`cs-gpios` 是整数而非 package。**更正**：`SpiSerialBusV2` 第一参数 DeviceSelection 实际为 `0x0000`（不是 8）；`0x08` 是 DataBitLength；ConnectionSpeed=`0x000F4240`（1 MHz）已提供。Linux `tpm_tis_spi` 有 `SMO0768` 匹配，但 SPI 控制器无驱动，TPM 仍不可用 | **b/d**（主因 OS/驱动侧；硬件是否存在未证） | 非启动阻塞；若需 TPM 功能，需内核/厂商 SPI HISI0333 驱动支持，以及硬件确有 TPM。当前镜像无需为 TPM 再修；既有报告对 DeviceSelection/`spi-max-frequency` 的描述需更正 |
| **IORT1/IORT2 命名路径/结构** | IORT1 含 4 个 SMMUv3 节点，运行时被 `AcpiPlatform` 无条件拒绝，不到达 OS；IORT2 结构合法、checksum 有效，命名组件 `MB30..MB3D`、`POE1` 路径有效，`SEC0/RDE0/MBI4` 在 DSDT 不存在（dangling，OS 忽略），缺 `POE0`（无影响）；RC 6 个范围已修正 | **c** | 无运行时影响；IORT1 仅静态残留，IORT2 dangling 组件不会匹配设备，不值得再改表 |
| **9 个设备同时有 `_HID` 和 `_ADR`** | `GPO0, I2C0..I2C4, NAD, EMMC, SPI0`；iasl 9×Warning 3073；Linux 正常按 HID 绑定；P0 Windows 10 启动正常 | **c**（规范警告，良性） | 建议不修：删 `_ADR` 可能影响子设备寻址/OS 行为，收益极低 |
| **低危 AML**（SAS `_DSM` 无 Return、`_OSC` Else CDW1、HPE0/RDE0 `_DSM`、RDE0 Arg2 1 vs 2、`_SB._INI` 裸 MMIO、PCI8 `_STA=0`、非 Serialized `_CRS`） | 均确认存在，但只在非常规调用/未知 UUID/竞争路径触发；正常 Linux/Windows 调用路径未触发；P0 Win10 可启动 | **c** | 全部 latent/低危；修改 AML 方法需重写 DSDT/新增 SSDT 覆盖，风险大于收益，不修 |
| **`UpdateDsdt` MAC/SAS 补丁 no-op** | `AcpiPlatform_e0829681` 只匹配 `HID HISI00C1/C2/0162` + 设备名 `ETHn/SASn`；实际 DSDT 无 ETH、4 个 SAS 无 `_HID`，且 `sas-addr` package 含 `One/Zero` 导致最多只写首字节；静态 SAS 地址已有 4 组值（`50:01:88:20:16:xx`），dmesg 中 SAS 控制器正常注册 | **c**（真实死代码，无实际故障） | 无 ETH 设备，静态 SAS 地址可用；若未来需要从 EFI 变量注入 MAC/SAS，需重写驱动并补 `_HID`，当前不属于可安全小修 |
| **静态 MADT 模板畸形** | 静态 `APIC.bin` 含 2560B 零长度间隙、GICR 高位错误、GICD 0xae000000/4 ITS；运行时 `AcpiPlatform` 重写为 4/8 GICC、GICD `0xaa000000`、单 ITS、总长 `0x198/0x2d8`；P0 dmesg 正常 8 CPU/GIC | **c**（运行时已掩盖） | 非当前运行时 bug；仅当 `AcpiPlatform` MADT 更新路径失效才暴露，无需再修 |
| **PPTT 残留 L2 `NextLevel`/属性** | P1 已修 rev2、唯一 leaf ID、去 IS_THREAD、L3 32MiB 自洽、零长度 MADT 中止。残留：L2 的 `NextLevelOfCache=0`（L3 存在于 SCCL 节点 private resource，但 L2 未链到 L3）；L1D/L2 缓存属性为粗略值（0x00/0x08）；L3 实际硅片几何未硬件复核；OOM/Install 返回值未检查 | **L2.NextLevel：a（低优先级、可选）**；属性/几何/返回值：**d** | L2→L3 链接是客观规范残留：Linux 通过祖先遍历仍找到 L3，Windows 启动未见受影响（P0 Win10 用更差 PPTT 仍启动）；如后续追求 Windows/Linux 缓存拓扑完全准确，可单独做小阶段修复 AcpiPptt 写入 L2 NextLevel=L3 偏移，**不阻塞当前 P2**；属性/真实 L3 大小需 TRM/硬件证据，当前不臆改 |
| **PCCT 删除后 CPPC/PCC 副作用** | PCCT 已从镜像彻底删除；`CppcInitDxe` 仍初始化 `0x44000000` 共享区（P1 已改 NVS）并安装 SSDT1（OEM rev 0x18，dmesg 证实）。OS 侧无 PCC mailbox，`_CPC` 指向 PCC 寄存器；Linux 若加载 `processor`/CPPC 路径可能打印 `Failed to find PCC channel for subspace 0` 并禁用 CPPC；Windows 10 在 P0（同无 PCCT）已能启动 | **b**（已接受取舍，非回归阻塞） | 目前不具备安全重建 PCCT 的条件（原表畸形、共享内存/SCMI 语义需硬件验证）；不要求 P2 修。可选未来阶段重建合规 PCCT 以恢复 CPPC，但需 Windows/Linux 双验证，风险高 |
| **SMBIOS `"XXXX"`** | 配置区 `0xbff000` 仅有 `Type2_Manufacturer=Huawei` 等，缺 `Type1_Manufacturer`/`Type1_ProductName`；SMBIOS 驱动内默认字符串为 `"XXXX"`、`"Kunpeng Desktop Board D920S10"`；dmesg 显示 `DMI: XXXX Kunpeng Desktop Board D920S10/...` | **c**（真实但纯外观，可不修） | 不影响启动/OS 功能；修改默认配置/FV 字符串需重打包并有校验风险，不值得为它增加阶段；如需可作可选 cosmetic 清理 |
| **SAS `_PS0`/`_PR0` 缺失** | dmesg `hisi_sas_v3_hw ... neither _PS0 nor _PR0 is defined`（dev_notice）；SAS host 正常注册；DSDT SAS 节点无电源方法 | **c/d**（良性/可选 ACPI PM） | 仅影响 ACPI D 状态电源管理；驱动正常工作。不修 |
| **MBIGEN `MB30..MB3D` 相同 `_CRS` / `num-pins=1`** | 14 个逻辑 MBIGEN 节点共享 `0xA8080000-0xA808FFFF`；Linux `irq-mbigen` 非独占映射 + IORT2 命名组件可工作（需 `CONFIG_HISILICON_IRQ_MBIGEN=y`）；Windows 无 inbox 驱动，仅未知设备 | **c** | 逻辑设计，不是资源冲突 bug；不修 |
| **PMU `scl-id=3`** | 运行时 MADT 只生成 socket0/SCCL 3（MPIDR Aff2=0x18/0x19，4/8 GICC），与 DSDT 全部 14 个 PMU 的 `scl-id=3` 一致；静态 4-SCCL 模板是陈旧模板 | **c**（误报） | 本机不是 bug；不修 |
| **L306/L307 门控** | `_SB.PSTA` 在 `PGIF==0x55 && Arg1>5` 时隐藏 L306/L307、MB36/MB37，逻辑成对；仅当 PGIF 与实际 CCL 配置不符才可能探测不存在的 L3C；无 D920S10 实机失败报告 | **c/d**（预期门控，风险推测） | 不修；若未来换用其他 CCL 配置 SKU 再评估 |
| **Windows 11 LRCPC** | CPU `ID_AA64ISAR1_EL1=0x11001`，LRCPC=0；24H2+ `ntoskrnl` 使用 `ldapr` 导致 #UD 卡 logo；23H2 不需要；BIOS 无法伪造/模拟（EL1 的 #UD 不陷入 EL3，ExitBootServices 后固件退出） | **b**（CPU 硬件/OS 侧限制） | 非 BIOS 可修；Win11 23H2 可直接试，24H2/25H2/26H2 需引导侧 `undefshim`（UEFI Shell `load -nc`，不要塞进 FV）并关闭 VBS/HVCI/Hyper-V |
| **GTDT flags（已回退）** | P2 GTDT 与原厂/P1 逐字节相同：timer `0x6`、watchdog `0x1`；上游 `Gtdt.aslc` 证实为厂商刻意值 | **c**（原“偏差”为误报/未证实推测） | 保持回退，不再修改；见 §2.3 |

### 3.1 被遗漏的可修 bug 评估

- **未发现被遗漏的启动级或高危可修 BIOS bug。**
- 唯一可算作真实且可安全界定的小残留是 **PPTT L2.NextLevelOfCache 未指向 L3**（低优先级、可选；不影响当前启动，Linux 已可找到 L3）；以及纯外观的 SMBIOS Type1 `"XXXX"`、RTC0 非规范 6 字符 `_CID "RX8900"`（P0 添加 `_HID` 后 Windows 10 已可启动，Linux 仍无 RTC 驱动匹配）。这些均不足以再开一轮刷机阶段。
- **文档陈旧需注意**：`REPORT.md §3.7/§3.10`、`SEVERITY.md P2-2/P2-6/P2-7` 仍把 GTDT 列为 bug、把 FACS 列为未修，并保留 TPM DeviceSelection=8 的错误描述；本审计以 P2 最终镜像和验证报告为准（本报告只读未改旧文档）。

---

## 4. 已实施修复的回归风险披露

| 修复 | 已知/潜在回归风险 | 验证状态与建议 |
|---|---|---|
| **P0-1 BL31 MPAM stub** | 仅静态验证；Linux ≥6.13 的真实 MPAM 路径**未上板验证**（P0 的 6.12 dmesg 不经过 MPAM）；stub 覆盖 BL31 原 panic 字符串 24B，仅影响该 panic 文本；若其他 EL3 入口未覆盖，次核可能仍陷阱 | P0 Windows 10 已启动（不覆盖 Linux MPAM）；**必须**用 ≥6.13 内核且无 `arm64.nompam`/旧补丁复测 8 核启动 |
| **P0-2 删除 PCCT** | CPPC/PCC 频率控制不可用；`_CPC` SSDT 仍安装但无 PCC 通道，Linux `processor`/CPPC 路径可能打印 `Failed to find PCC channel for subspace 0` 并禁用 CPPC；Windows 10 已在 P0 实测可启动 | 已接受取舍；需在完整 Linux 确认无启动回归；若需 CPPC，另立高风险重建 PCCT 阶段 |
| **P0-3 SSDT3 RTC0/DDRC** | RTC0 仍保留非法 6 字符 `_CID "RX8900"`；Linux `rtc-rx8010` 不匹配 `DIXY0001`，RTC 仍不可用（非回归）；**DDR0..DDR3 全部** `_STA=0`，在线通道 DDRC PMU 计数器也丢失；SSDT3 依赖 `AcpiPlatform` 动态遍历 file1 RAW section | 无启动风险；Linux 完整系统 `modprobe hisi_uncore_ddrc_pmu` 应无探测/挂死但也无 DDRC perf 事件；如需要在线通道 PMU，未来可按 DIMM 在线状态细化 `_STA` |
| **P1-1 CppcInitDxe NVS+UC/RUNTIME** | 64 KiB `0x44000000` 变为 `EfiACPIMemoryNVS` 且仍带 `UC|RUNTIME`（NVS 通常为 WB，此组合少见但 EDK2/GCD 接受）；OS 保留该 64 KiB，不再当 LoaderData；可能改变 EFI memmap/Windows 内存管理行为 | P1/P2 未上板；Linux `efi=debug`/`/proc/iomem` 应看到 `ACPI NVS` 且非可用 RAM；Windows 10 需确认无内存管理异常 |
| **P1-2 AcpiPptt rev2/ID/leaf/L3/零长度中止** | PPTT 从 rev1 升 rev2，旧版 Windows/非标准解析器可能按 rev2 处理 flags；L3 改为 16384 sets × 16 ways × 128B = 32MiB，真实硅片 L3 几何未硬件复核；L1D/L2 attrs 未验证；L2 NextLevel=0 残留；`AllocateZeroPool` OOM 与 `InstallAcpiTable` 返回值仍未检查；零长度 MADT 时完全不安装 PPTT（比部分表更安全，但无拓扑表） | Linux 现代内核模拟/源码核对 PASS；**Windows 10/11 的 P1/P2 未上板**，若 P1/P2 出现 Windows 异常，PPTT 是重点排查组件之一；可回退 P0 对照 |
| **P1-3 IORT2 `id_count`** | 改为规范 count-1 后，旧有依赖原错误边界的非标准解析器理论上可能变化；Linux 已仿真无冲突；IORT1 仍保留旧 count（运行时被过滤，若其他路径安装 IORT1 会重新告警） | 低风险；Linux dmesg 应无 `conflicting mapping for input ID 0x7c00`；Windows P1/P2 待测 |
| **P1-4 SSDT4 UART hidden / ECAM PNP0C02** | UART `PNP0501` 被 `_STA=0` 隐藏（其 `_CRS` 为垃圾地址，无真实设备丢失）；新增 `PNP0C02` 保留 6 个 ECAM 区间：若 MBF/根桥使能配置改变（PCI6..PCIB 激活）则其 ECAM 未覆盖；Windows 资源管理器可能因 PNP0C02 改变 MMIO 分配（标准机制，Linux 已仿真无冲突）；SSDT4 依赖 file1 动态枚举 | P1/P2 未上板；Linux dmesg 预期 `ECAM area ... reserved by PNP0C02:00`；Windows 若出现 ACPI Event 13/资源冲突，重点排查此表；当前板 6 个活动根桥与 MCFG 精确匹配 |
| **P1 nested FV 扩容/重压缩** | nested FV `0xa5c540→0xa5c680`，解压缓冲区 `0xa5c5c0→0xa5c700`，外层 FFS 因重压缩缩小；nested 尾部仅剩 `0x38` 字节，后续任何新增都需再次扩容/重压缩；P1 改变了 LZMA 解压后大小与 nested FvLength/block map；虽 EDK2 `LzmaDecode` 实测通过、无硬编码旧尺寸，但 **P1/P2 未经真实 DXE/PEI 上板验证**；P0 的同路径重压缩曾上板成功（仅证明机制可行） | 低-中风险；上板若卡早期（PEI/DXE 解压），优先用 P0/原厂对照并检查容器；外部 FV 仍有约 `0x940f6` 空闲 |
| **P2 FACS stub** | 28B 补丁位于 `.text` 死代码区，分支/重定位/指针扫描无冲突；Unicorn 仿真确认 FACS 保持 `0xa152`、其他表校验和有效；FACS 无校验和字段，若第三方工具错误假设 byte9 为校验和可能告警（标准 OS 不会）；未做 S4/休眠实测 | 低风险；可选 S4 测试验证 FACS；若异常可回退 P1（P1 仅 FACS 值 0x4f52 的 S4 签名偏差，不影响启动） |
| **GTDT 回退** | 保持原厂 `0x6`/`0x1`，相对 P1 无新增风险；若原厂 watchdog edge 实际不匹配某些 OS 驱动，与 P1/原厂相同，不是 P2 回归 | 无需进一步改动 |

---

## 5. 最终建议与上板测试清单

### 5.1 是否 ready

**`stages/P2/hi1620_P2.bin` 可作为最终交付镜像**：其保留了全部 P0/P1/P2 预期修复，GTDT 已回退，静态/仿真验证无未解决 FAIL，剩余项均非启动阻塞。由于 **P1/P2 从未上板**，建议将其作为“最终候选”先完成以下实机确认，再标记为硬件验证通过。

### 5.2 刷写与回退

1. 备份当前 SPI flash 全片，确认原厂 dump SHA-256 `73bb39b0…345a3`。
2. 刷入 `stages/P2/hi1620_P2.bin`，读回校验 SHA-256 `9f493a35…77479c`。
3. 保留回退：`stages/P1/hi1620_P1.bin`（`b8f57dd6…98a4d7`）、`stages/P0/hi1620_P0.bin`（`72ec6a2c…497818`，已知 Windows 10 可启动）；不改原厂文件。

### 5.3 必做测试

| 测试 | 预期/检查点 |
|---|---|
| **Windows 10 ARM64**（P0 已验证，P1/P2 首测重点） | 能进入桌面；无 `MEMORY_MANAGEMENT` / `ACPI_BIOS_ERROR`；设备管理器无异常 PNP0501/COM、无 ACPI 资源冲突（Event 13）、无新增蓝屏；确认 P1 的 PPTT rev2、NVS 64KiB、ECAM PNP0C02 未引入回归 |
| **Linux ≥6.13（无 `arm64.nompam`、无旧 3 个 MPAM 内核补丁）** | 能启动到用户态/完整系统，8 核全起；无 EL3 trap/panic/oops（验证 P0-1）；无 MPAM ACPI 表时 resctrl 不可用属正常 |
| **Linux 完整系统 dmesg/ACPI 检查** | 无 `ECAM area ... not reserved`（应为 `reserved by PNP0C02:00`）；无 `IORT ... conflicting mapping for input ID 0x7c00`；无 PNP0501/`0x3F00003F8` 探测；`/sys/firmware/acpi/tables` 无 PCCT、有 D920FIX/D920FIX4；PPTT rev2、每 CPU 一个 processor ID、无 IS_THREAD、L3 32MiB；`efi=debug` 显示 `0x44000000-0x4400ffff` 为 ACPI NVS（非 LoaderData/可用 RAM）；`cppc` 若启用，`Failed to find PCC channel` 属已知预期副作用 |
| **DDRC 模块** | 完整系统执行 `modprobe hisi_uncore_ddrc_pmu`（或内核内置 `CONFIG_HISI_PMU=y` 启动）：确认无探测挂死；因 4 个 DDRC 全被 `_STA=0` 隐藏，`hisi_sccl3_ddrc*` PMU 事件不可用属预期取舍；记录 `perf list | grep hisi` 结果供后续是否细化 `_STA` |
| **Windows 11 23H2（22631）** | 预期无需 undefshim 可启动（23H2 不要求 LRCPC）；本机未实测，建议用干净镜像验证 P2 ACPI/PPTT |
| **Windows 11 24H2/25H2/26H2** | 需引导侧 `undefshim_driver.efi`（UEFI Shell `load -nc \undefshim_driver.efi` 后 chainload `bootmgfw.efi`，不要塞入 BIOS FV）；用 D920S10 `us.toml`（PL011 `0x94080000`, 115200, 200MHz），关闭/不启用 VBS/HVCI/Hyper-V/WSL2；串口抓 `rewrite: ntoskrnl holds N` 等里程碑。P2 不解决 LRCPC |
| **可选 S4/休眠** | 确认 FACS `HardwareSignature=0xa152`（Linux `acpidump` 或 Windows 工具），检查休眠/恢复无异常 |
| **异常定位** | 若 P2 启动异常：回退 P0（已知可启动）或 P1 对照；P0 提供 `variants/` 二分镜像（仅排障用） |

---

## 6. 明确超出 BIOS 范围的事项

- **Windows 11 24H2+ 的 FEAT_LRCPC 缺失**：CPU 硅片能力限制，BIOS 无法开启/模拟；只能 `undefshim` 或使用 23H2/Windows 10。
- **undefshim 与 VBS/HVCI/Hyper-V/WSL2 的不兼容**：OS/引导配置侧约束；需在测试 24H2+ 时关闭 virtualization-based security。
- **TPM 不可用**：mainline 无 `HISI0333` SPI 控制器驱动、TPM 仅 `_CID "SMO0768"`；需 OS/厂商驱动支持，且需确认硬件是否实际安装 TPM，不能仅靠 BIOS 表修复。
- **Linux RTC0 不可用**：`rtc-rx8010` 无 `DIXY0001` ACPI 匹配；可改内核驱动或使用 OS 侧 RTC/EFI RTC，不属必须的 BIOS 修复。
- **DDRC 在线通道 PMU 丢失 / CPPC 不可用**：分别是 P0-4 全隐藏取舍与 P0-2 删除 PCCT 取舍；如需 PMU/CPPC 功能，需要后续独立的 BIOS 阶段（动态 `_STA`、重建合规 PCCT）并配套硬件验证。
- **实际芯片 L3 几何、GIC 版本等**：需 TRM/硬件实测；当前 P2 已修到内部自洽，未验证真实硅片参数。
- **其他 OS/驱动侧**：Windows/Linux 对 SAS、MBIGEN、HNS3、SMMU（本镜像 IORT2 无 SMMU → identity DMA）等驱动支持；PCIe AER/PME/LTR 能力由 `_OSC` 平台策略限制。

---

## 7. 审计完成状态

- 已独立复核：哈希、容器/FFS/LZMA/nested FV、P2 vs P1 vs 原厂差异、P0/P1/P2 各修复字节/表内容、GTDT 原厂值、FACS stub 分支/重定位安全、IORT2 id_count、SSDT3/SSDT4 内容、PCCT 缺失、验证报告 PASS/FAIL 状态。
- 未做：上板、真实 UEFI 运行时、Linux/Windows 启动、S4 测试（不声称已做）。
- 既有 BIOS 文件与既有报告均未修改；本报告为唯一新增文件：`/home/user/workspace/hermes/2026-12-23_hi1620-bios-analysis/stages/P2/FINAL_AUDIT.md`。
