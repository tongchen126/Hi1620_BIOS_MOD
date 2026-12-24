# Hi1620 / Kunpeng 920 D920S10 BIOS 分析与分阶段修复

> 对象：Huawei Kunpeng 920 / Hi1620 桌面主板 **D920S10**，BIOS `T100_2.0.0_B009`（2019-09-05，16 MiB）。  
> 内容：从原始 BIOS dump 出发的静态逆向分析、分阶段修复（P0 → P1 → P2）、独立验证记录与复现脚本。  
> 状态：**P0 已上板验证 Windows 10 ARM64 可正常启动**；P1/P2 已完成静态/仿真验证，尚未上板复测（见各阶段 README 与 `stages/P2/FINAL_AUDIT.md`）。

> ⚠️ **重要声明**
> - 刷写 SPI flash 有变砖/数据丢失风险；请先完整备份原镜像并确认读回校验。风险由使用者自行承担。
> - 本仓库**不包含**任何华为 BIOS 镜像、提取的固件二进制/反汇编；仅提供分析文档、补丁脚本源码与自行生成的 SSDT 源码。
> - 本项目与华为公司无关联，仅供已合法拥有该设备的用户研究、修复与兼容性测试使用。  
> - 原始 BIOS 镜像 SHA-256：`73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`。

## 摘要

本机 BIOS/AIF 存在多个会导致 Linux 或 Windows 启动失败及 ACPI 不合规的问题。修复分为三阶段（均为累积镜像，需用户自行用匹配的 16 MiB dump 重建）：

| 阶段 | 修复内容 | 最终镜像 SHA-256（自行重建） | 验证状态 |
|---|---|---|---|
| **P0** | ① TF-A BL31 初始化 `MPAM3_EL3=0x8000000000000000`（Linux ≥6.13 MPAM 早期陷阱）；② 删除畸形 `PCCT`（Windows 10 `MEMORY_MANAGEMENT`）；③ SSDT3 给 `RTC0` 增加 `_HID="DIXY0001"`（Windows `ACPI_BIOS_ERROR` 0xA5/0x0D）；④ SSDT3 隐藏 `DDR0..DDR3`（Linux `hisi_ddrc_pmu` 离线 DDRC 探测挂死） | `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` | 独立验证 PASS；**Windows 10 上板实测可进系统** |
| **P1** | ① `AcpiPptt` 生成的 PPTT 合规修复（rev2、唯一 processor ID、去 `IS_THREAD`、L3 32 MiB 几何自洽、零长度 MADT 不安装部分表）；② `CppcInitDxe` 将 `0x44000000` 64 KiB 共享内存改为 `EfiACPIMemoryNVS`；③ IORT2 RC 6 个 `id_count` 差一修正；④ SSDT4 隐藏假 `UART`（PNP0501）并用 `PNP0C02` 保留 6 个根桥 ECAM 区间 | `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7` | 独立二进制+运行时行为验证 PASS（静态/仿真） |
| **P2（最终）** | 保护 FACS `HardwareSignature`（`AcpiPlatform` 补丁只对 `FACS` 跳过通用校验和，保持 `0xa152`，原会被改坏成 `0x4f52`） | **`9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c`** | 独立验证 PASS（5/5）+ 最终审计 PASS（静态/仿真） |

> 注：P2 曾尝试修改 GTDT flags（`0x6/0x1 → 0x4/0x0`），但独立验证发现上游 Hi1620/D06 `Gtdt.aslc` 及提交说明表明原厂值是有意配置（定时器 active-low+always-on、看门狗 **edge-triggered**），修改存在看门狗回归风险，**已完整回退**。最终 P2 的 GTDT 与原厂逐字节一致。

### Windows 11 卡在 logo 的说明

这是 **CPU 硬件 + OS 侧限制，不是 BIOS 能修复的 ACPI/配置问题**：

- Windows 11 **24H2/25H2/26H2** 需要 `FEAT_LRCPC`（`ldapr` 指令）；TaiShan v110 / Hi1620 的 `ID_AA64ISAR1_EL1=0x11001`，LRCPC=0，`ntoskrnl` 执行 `ldapr` 触发 #UD，表现为卡在 Windows logo。
- BIOS/EL3 无法开启不存在的硬件指令或伪造 ID 寄存器让 Windows 工作。可选方案：
  1. 使用 **Windows 11 23H2（22631）**（不要求 LRCPC，高置信可启动，待实机确认）；
  2. 继续使用 Windows 10；
  3. 对 24H2+ 使用引导侧 shim [`dixyes-digital-wastes/undefshim`](https://github.com/dixyes-digital-wastes/undefshim)：在 UEFI Shell 中 `load -nc` 加载 `undefshim_driver.efi` 后再 chainload `bootmgfw.efi`（不要当普通 DXE 驱动塞进 BIOS FV；且不兼容 VBS/HVCI/Hyper-V/WSL2）。
- 详见 [`findings/windows11_lrcpc_analysis.md`](findings/windows11_lrcpc_analysis.md)。

## 仓库结构

```text
.
├── README.md                          # 本文件
├── LICENSE                            # GPL-3.0
├── REPORT.md                          # 完整逆向分析报告（根因、证据、验证与冲突仲裁）
├── SEVERITY.md                        # 按严重度排序及修复状态说明
├── findings/                          # 发现/验证/诊断报告
│   ├── findings_A.md / A2 / B / C     # 静态 ACPI、AML、UEFI 驱动、MPAM/Windows 初查
│   ├── verify_1.md / verify_2.md      # 独立复核报告
│   ├── dmesg_P0_analysis.md           # P0 镜像 Linux dmesg 分析（含新发现 ECAM/IORT2）
│   ├── windows11_lrcpc_analysis.md    # Windows 11 24H2+ LRCPC 诊断与方案
│   └── candidates.md / NOTES.md / REFERENCE.md
├── scripts/
│   └── a64dis.py                      # AArch64 PE 反汇编/字符串引用标注工具
├── stages/
│   ├── ROADMAP.md                     # P0/P1/P2 阶段计划、状态与执行记录
│   ├── P0/{README.md,patches/,verify/}
│   ├── P1/{README.md,patches/,verify/}
│   └── P2/{README.md,FINAL_AUDIT.md,patches/,verify/}
└── evidence/
    └── README.md                      # 说明：本地提取的固件/ACPI 二进制不随仓库分发
```

## 复现修复镜像

要求：Python 3.10+，标准库即可运行核心补丁脚本；如果需要运行验证脚本，额外需要 `capstone`（反汇编）、`unicorn`（FACS 仿真）以及 ACPICA `iasl`/`acpiexec`。

准备你自己合法持有的、SHA-256 匹配 `73bb39b0…345a3` 的 16 MiB 原始 dump，记为 `orig.bin`（不要修改它；所有脚本都要求输出路径不存在且拒绝原地覆盖）：

```bash
# 0) 前提：自备 orig.bin（16,777,216 字节，SHA-256 73bb39b0...345a3）

# 1) P0：先构建 ACPI 修复版（删除 PCCT + 向 file1 追加 SSDT3），再给 BL31 打 MPAM 补丁
python3 stages/P0/patches/build_acpi_p0.py \
  --input orig.bin --output p0_acpi.bin \
  --ssdt stages/P0/patches/fix_ssdt.aml
python3 stages/P0/patches/patch_mpam.py p0_acpi.bin p0.bin
# 预期 p0.bin SHA-256 = 72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818

# 2) P1：三个组件分别基于 P0 生成，再统一整合
python3 stages/P1/patches/apply_pptt_fix.py p0.bin pptt.bin
python3 stages/P1/patches/apply_acpi_tables_fix.py \
  --input p0.bin --output acpi.bin \
  --ssdt stages/P1/patches/fix_ssdt4.aml
python3 stages/P1/patches/apply_cppc_mem_fix.py p0.bin cppc.bin
python3 stages/P1/patches/build_p1_combined.py \
  --p0 p0.bin --pptt pptt.bin --cppc cppc.bin --acpi acpi.bin \
  --output p1.bin
# 预期 p1.bin SHA-256 = b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7

# 3) P2：在 P1 上修复 FACS 校验和路径（GTDT 保持原厂，不修改）
python3 stages/P2/patches/apply_facs_fix.py --input p1.bin --output p2.bin
# 预期 p2.bin SHA-256 = 9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c
```

> 验证脚本（`stages/*/patches/verify_*.py`）是分析期间的独立校验/模拟器，部分脚本内含本次分析环境的绝对路径或依赖 `iasl`/`capstone`/`unicorn`；公开复现核心镜像只需上面的补丁脚本。  
> 上述 P0→P1→P2 流程已在分析环境用原镜像实测，输出三个 SHA-256 与阶段副本完全一致。  
> 更详细的层结构（外层 FV/FFS/GUIDed LZMA、nested FV、112 个嵌套文件、校验和）见 `stages/P0/README.md`、`stages/P1/README.md`、`stages/P2/README.md` 与各 `verify/` 报告。

## 验证与测试建议

### 已完成的验证

- **P0**：独立二进制/指令级验证 + Windows 10 ARM64 上板实测（可正常启动进入系统）。
- **P1**：独立验证外层/嵌套 FV、FFS/FV/LZMA 校验、112 文件差异范围、PPTT 8/16 核模拟、IORT2 `id_count`/区间、SSDT4 UART/ECAM 语义与 Linux `acpi_resource_consumer` 匹配、CppcInitDxe 参数/EDK2 GCD 合法性；**尚未上板**。
- **P2**：独立确认 FACS stub 分支/重定位/CFG 安全、Unicorn 仿真 FACS 最终字节保持 `52 a1 00 00`（`0xa152`）而非 P1 的 `52 4f 00 00`（`0x4f52`）；GTDT 已回退原厂；**尚未上板**。
- 最终审计：`stages/P2/FINAL_AUDIT.md`（未发现遗漏的启动级/高危可修 BIOS bug）。

### 上板测试清单（推荐）

1. 备份原 SPI flash，确认原镜像 SHA-256；刷入 `p2.bin`，读回校验 `9f493a35…77479c`。
2. **Windows 10 ARM64**：能进入系统；无 `MEMORY_MANAGEMENT`/`ACPI_BIOS_ERROR`；设备管理器无异常 PNP0501/COM 设备；无新增 ACPI 资源冲突。
3. **Linux ≥6.13**（**不要**带 `arm64.nompam` 或旧 3 个 MPAM 内核补丁，才能验证 P0-1）：8 核启动到用户态，无 EL3 trap/panic；`CONFIG_HISI_PMU` 或完整系统 `modprobe hisi_uncore_ddrc_pmu` 无离线 DDRC 挂死；`dmesg` 无 `ECAM area ... not reserved`、无 `IORT ... conflicting mapping for input ID 0x7c00`、无 PNP0501 探测；`0x44000000-0x4400ffff` 为 ACPI NVS 保留；PPTT rev2、唯一 processor ID、无 `IS_THREAD`、L3 32 MiB。
4. **Windows 11**：23H2 预期可直接启动（待实测）；24H2/25H2/26H2 需 `undefshim`（见上）并关闭 VBS/HVCI/Hyper-V。
5. 可选 S4/休眠：检查 FACS `HardwareSignature=0xa152`。
6. 异常可回退 `stages/P0/README.md` 记录的已实测 P0 镜像（需自备/重建）。P0 阶段还保留两个排障用变体（仅 MPAM / 仅 ACPI），不在仓库分发。

## 已知副作用与未修项（非阻塞）

- **P0 删除 PCCT**：CPPC/PCC 频率控制不可用（`_CPC` 仍安装但无 PCC mailbox）；不影响启动，Windows 10 上板已证。未来如需 CPPC，需在硬件验证下重建合规 PCCT。
- **P0 隐藏 DDR0..DDR3**：在线 DDRC 的 `hisi_ddrc_pmu` 性能计数器也一并不可用；这是为任何 DIMM 配置下都避免离线 DDRC 挂死而采用的保守方案。后续可按 DIMM 在线状态细化 `_STA`。
- **RTC0**：Windows 已由 `_HID` 修复启动；Linux 主线 `rtc-rx8010` 不匹配合成 ID `DIXY0001`，RTC 仍不可用（非回归）。`_CID "RX8900"` 仍保留。
- **P1 PPTT 残留**：`L2.NextLevelOfCache=0`（Linux 可经祖先找到 L3，低优先级可选）；L1/L2 属性与真实 L3 几何未做硬件实测。
- **低风险/规范项**：256 CPU DSDT 设备 vs 运行时 8、9 个 HID+ADR 设备、TPM 描述（实际 `DeviceSelection=0`，主因 `HISI0333` 无主线 SPI 驱动/仅 CID）、IORT2 命名组件路径、静态 MADT 模板（运行时被重写）、UpdateDsdt no-op、SAS `_PS0/_PR0`、SMBIOS `"XXXX"` 等 — 见 `SEVERITY.md` 与 `stages/P2/FINAL_AUDIT.md`，当前不修改。
- **Windows 11 LRCPC**：硬件/OS 限制，需 `undefshim` 或 23H2，非 BIOS 可修。

## 参考与致谢 / Credits

- [dixyes/d920s10](https://github.com/dixyes/d920s10)：D920S10 ACPI 修复与 `patch_bl` 思路（GPL-3.0）；本项目 P0-1 的 BL31 stub 位置/模式与 P0-2/P0-3/P0-4 的修复方向受其公开工作启发。
- [dixyes-digital-wastes/undefshim](https://github.com/dixyes-digital-wastes/undefshim)：Windows 11 24H2+ ARM64 的 `ldapr`/UD shim（AGPL-3.0；本项目**未包含**其代码/二进制，仅引用其公开结论）。
- 公开 issue：<https://github.com/dixyes/d920s10/issues/6>、<https://github.com/dixyes/d920s10/issues/1> 等。
- 分析/验证中参考了 EDK2、TF-A、Linux arm64/ACPI 相关源码及 ACPI 规范；具体偏移/证据见 `REPORT.md`、`stages/*/README.md` 与 `stages/*/verify/*.md`。

## 许可证

本项目以 **GNU General Public License v3.0** 发布，见 [`LICENSE`](LICENSE)。其中补丁思路参考了 GPL-3.0 的 `dixyes/d920s10`；分析文档与脚本按 GPL-3.0 提供，不附带任何担保。所有引用的商标、固件与第三方项目归其各自权利人所有。
