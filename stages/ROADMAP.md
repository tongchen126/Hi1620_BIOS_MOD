# 修复路线图与阶段管理（Hi1620 / D920S10）

> 规则：每个阶段由一个或多个实现 agent 修改/重建 -> 合并为阶段候选镜像 -> 由独立 verify agent 复核 -> 通过后保存到 `stages/Px/` 作为阶段副本；原始 BIOS `/mnt/wd18T_resources/tmp/hi1620/hi1620` 永不修改。

## 当前状态

- **P0：已完成并上板测试（2026-12-23）**
  - Windows 10 ARM64：**可以正常启动并进入系统**（P0-2 删除 PCCT 解决 `MEMORY_MANAGEMENT`，P0-3 RTC0 `_HID` 解决 `ACPI_BIOS_ERROR`）。
  - Linux：`dmesg.log`（6.12.38 安装器内核）确认可启动到用户态，无 P0 回归；但 6.12 不包含 6.13 的 MPAM 访问路径，P0-1 仍需 ≥6.13 内核复测；P0-4 需完整系统加载 `hisi_uncore_ddrc_pmu` 复测。
  - Windows 11：**卡在 Windows logo**。当前证据强烈指向 Windows 11 24H2+ 强制要求 FEAT_LRCPC（`ldapr`），而 TaiShan v110 的 `ID_AA64ISAR1_EL1` LRCPC=0；公开资料（dixyes/d920s10 issue #6、dixyes-digital-wastes/undefshim）表明需要 OS/引导侧 `undefshim` 或改用 23H2，不是 BIOS 能直接配置的 CPU 能力。已安排诊断 agent 进一步确认并写入 `findings/windows11_lrcpc_analysis.md`。
- **P0 镜像**：`stages/P0/hi1620_P0.bin`（SHA-256 `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818`）。

## P1（已完成并验证，2026-12-24）

- **P1 镜像**：`stages/P1/hi1620_P1.bin`（SHA-256 `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7`）
- 已完成：CppcInitDxe `EfiLoaderData→EfiACPIMemoryNVS`；AcpiPptt PPTT 合规修复（rev2、唯一 Processor ID、去 `IS_THREAD`、L3 32MiB 几何、零长度 MADT 不安装部分表）；IORT2 6 个 `id_count` 修正；SSDT4 隐藏假 UART + `PNP0C02` 保留 6 个 ECAM 区间（nested FV 扩到 `0xa5c680`，解压 `0xa5c700`）。
- 独立验证：`stages/P1/verify/verify_p1_bin.md`（9 项 PASS）、`verify_p1_runtime.md`（PASS，静态/模拟）。P1 修复包含在最终 P2 镜像中，随 P2 在 Windows 10 上板运行正常（P1 独立镜像未单独上板）。

| 编号 | 问题 | 修复内容 | 主要风险/目标 |
|---|---|---|---|
| P1-1 | CppcInitDxe 将 `0x44000000..0x4400FFFF` 按 `EfiLoaderData` 分配（GCD 能力却为 `UC\|RUNTIME`），OS 可回收/retype 不一致 | 修补 CppcInitDxe：`AllocatePages` 的 MemoryType 从 `EfiLoaderData(2)` 改为 `EfiACPIMemoryNVS(0xA)`（并核对 GCD 能力/属性一致性） | 避免 OS 把 PCC/CPPC 共享区当可用 RAM；P0 已删 PCCT，仍需保证该 64KiB 不被回收 |
| P1-2 | AcpiPptt 生成的 PPTT 多处不合规：core+leaf 重复 ACPI Processor ID、leaf 全置 `IS_THREAD`、rev1 表头却用 rev2 flags、L3 `Size=32MiB` 与 `2048×15×128=3.75MiB` 矛盾 | 修补 AcpiPptt：表头 rev2；仅 leaf 保留 `ID_VALID` 且唯一 UID，core 清除 ID_VALID/ID；leaf 清除 `IS_THREAD`；L3 改用自洽的 32MiB 几何（16384 sets × 16-way × 128B），核对 flags/属性 | 拓扑/缓存合规；Windows 严格 PPTT 校验；非已证 Win10 阻塞 |
| P1-3 | `\_SB.UART`（PNP0501）假 `_CRS` `0x3F00003F8` | 新 SSDT4 在 file1 增加 `Scope(\_SB.UART){ Name(_STA,0) }`，隐藏伪设备 | 避免启用 PNPACPI/8250_PNP 的内核探测垃圾地址 |
| P1-4 | dmesg 新发现：6 个 PCI 根桥 ECAM 区间未在 ACPI 命名空间保留（`[Firmware Bug]`） | SSDT4 增加 `PNP0C02` 资源设备，`_CRS` 用 6 个 QWordMemory 精确覆盖 MCFG/根桥 ECAM 区间（`0xd0000000-0xd3ffffff`、`0xd7b00000-0xd7bfffff`、`0xd7a00000-0xd7afffff`、`0xd7800000-0xd79fffff`、`0xd7c00000-0xd7dfffff`、`0xd7400000-0xd76fffff`） | 让 Linux `acpi_resource_consumer()` 找到消费设备，消除 FW_BUG/资源冲突风险 |
| P1-5 | dmesg 新发现：IORT2 RC `id_count` 差一，导致 0x7c00 `conflicting mapping` | 修正 IORT2 6 个 mapping：`0x4000/0x100/0x100/0x200/0x200/0x300` → `0x3FFF/0xFF/0xFF/0x1FF/0x1FF/0x2FF`，重算表校验和 | 消除 Linux IORT FW_BUG/workaround；结构合规 |
| P1-Diag | Windows 11 卡 logo 诊断 | 独立研究/诊断 agent 核实 LRCPC 要求、BIOS 是否可绕过、`undefshim`/23H2 方案 | 明确 BIOS 可修/不可修边界 |

**P1 验收**：合并镜像 `hi1620_P1.bin`；差异仅限预期组件（AcpiPptt PE、CppcInitDxe PE、file1 IORT2/SSDT4、外层 FV/LZMA 容器与校验和）；所有 FFS/FV/LZMA/ACPI 校验和有效；PPTT 模拟、acpiexec 合并求值、IORT2 id_count 核对、CppcInitDxe 指令核对全部通过；P0 修复逐项保持不变（PCCT 缺失、SSDT3、BL31 MPAM）；独立 verify agent 通过后保存 `stages/P1/`。

## P2（已完成并验证，2026-12-24）

- **P2 最终镜像**：`stages/P2/hi1620_P2.bin`（SHA-256 `9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c`）
- 实际修复：**FACS HardwareSignature 保留** —— AcpiPlatform 打 28 字节补丁（`bl 0x7c8 → bl 0x2a38` + 24 字节 stub），仅对 `FACS` 签名跳过通用校验和；Unicorn 仿真确认 HardwareSignature 保持 `0xa152`，其他表仍计算有效校验和。
- **GTDT 修复已试验后回退**：独立 verify 发现上游 Hi1620/D06 `Gtdt.aslc` 与 D06 提交明确 Hi1620 定时器使用 active-low+always-on（0x6）、看门狗为 edge-triggered（0x1）；改成 0x4/0x0 有看门狗回归风险。最终镜像 GTDT 与原厂/P1 逐字节相同。原 `SEVERITY.md` 中 GTDT 项应视为未证实推测/非 bug。
- 独立验证：`stages/P2/verify/verify_p2_final.md`（5/5 PASS）、`FACS_FIX.md`、`verify_p2_runtime.md`（FACS PASS；GTDT FAIL 作为回退依据）。**最终 P2 镜像已由用户上板实测 Windows 10 ARM64 可正常启动**；Linux/Windows 11 等其余测试项待复测。

## P3（最终审计/无新增 BIOS 修改）

剩余已知项均为不修改或非 BIOS 可修：CPU 设备数量 256 vs 运行时 8、TPM 描述、IORT1（运行时被过滤）、IORT2 命名组件路径、9 个 HID+ADR 设备、低危 AML、SMBIOS `"XXXX"`、SAS `_PS0/_PR0`、静态 MADT 模板、PCCT 删除后 CPPC/PCC 不可用、Windows 11 LRCPC 硬件限制（需 `undefshim` 或 23H2）。最终交付镜像为 `stages/P2/hi1620_P2.bin`。

## 阶段交付规范

每个通过验证的阶段保存到 `stages/PN/`：
- `hi1620_PN.bin`（16 MiB 镜像）
- `README.md`（改动清单、偏移、验证结论、已知副作用）
- `patches/`（可复现脚本与 SSDT/ASL 源）
- `verify/`（独立验证报告）
- `variants/`（可选二分排障镜像）
