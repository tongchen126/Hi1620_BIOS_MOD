# P0 阶段修复副本（Hi1620 / D920S10，BIOS T100_2.0.0_B009）

> 基线原镜像：`/mnt/wd18T_resources/tmp/hi1620/hi1620`（16 MiB，SHA-256 `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`，分析/修复全程未修改）  
> 本阶段镜像：`stages/P0/hi1620_P0.bin`（16 MiB，SHA-256 **`72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818`**）

## 本阶段包含的 P0 修复

### P0-1：TF-A BL31 初始化 MPAM3_EL3（解决 mainline Linux MPAM 早期陷阱）

- FIP 位于 `0xba0000`；BL31 位于 `0xba30c0..0xbb32f0`（TF-A v1.4）。
- 在 BL31 的两处 EL3 入口初始化序列（`0xba3148`、`0xba32e0`）中，把中间的 `mov x0,#0` 改为 `BL` 跳转到 `0xbb1e9c` 的 stub：
  - `0xba314c`: `0x94003b54` → `bl #0xbb1e9c`
  - `0xba32e4`: `0x94003aee` → `bl #0xbb1e9c`
- stub（24 字节，`0xbb1e9c..0xbb1eb4`）：
  `mov x0,#0x8000; lsl x0,x0,#48; msr MPAM3_EL3,x0; isb; mov x0,#0; ret`
  写入 `MPAM3_EL3 = 0x8000000000000000`（`MPAMEN=1, TRAPLOWER=0`），然后恢复 `x0=0`，原后续 `msr CPTR_EL3,x0` 语义不变。
- 仅修改 BL31 内 32 字节；BL1 中相同模式（`0xb90084`）保持不动（BL1 只写 `CPTR_EL3`，且 BL31 冷/热入口都会重新设置 `MPAM3_EL3`）。
- 副作用：stub 覆盖了 BL31 panic 字符串 `"Unhandled Interrupt Exception in EL3.\n"` 的 24 字节，仅影响该 panic 路径的诊断文本（会显示 `"Un"`），不影响控制流。

### P0-2：删除畸形 PCCT 表（解决 Windows 10 `MEMORY_MANAGEMENT` 蓝屏）

- 原 PCCT 位于 ACPI 存储 file2（GUID `bdd079a1-d3e7-4427-a21a-caae62838919`）的第一个 RAW section，表头 `Reserved=0xcb`、`PlatformInterrupt=0xffffffff`、GAS 指向 SCMI 区间、静态 Base=0（运行时被 CppcInitDxe 改成 `0x44000000`）等。
- 本阶段从 file2 中**完整删除 PCCT RAW section**；file2 现在仅包含原有的 SSDT1、SSDT2（均逐字节未改）。
- 运行时 `CppcInitDxe` 不再看到 PCCT，直接跳过 PCCT 分支并返回成功；全镜像/解压后 FV 中已无任何 `PCCT` 表或副本。
- 副作用：OS 侧基于 PCCT/PCC 的 CPPC 频率控制可能不可用（不影响启动）；后续阶段可考虑重建合规 PCCT。

### P0-3：为 `\_SB.I2C4.RTC0` 增加 `_HID`（解决 Windows 10 `ACPI_BIOS_ERROR` 0xA5/0x0D）

- 原 DSDT 中 `RTC0` 只有非法 6 字符 `_CID "RX8900"`，既无 `_HID` 也无 `_ADR`，是全 DSDT 328 个设备中唯一缺二者的设备。
- 新增一份 214 字节 SSDT（OEM ID `HUAWEI`，Table ID `D920FIX `，OEM rev `1`，校验和有效）：
  - `Scope (\_SB.I2C4.RTC0) { Name (_HID, "DIXY0001") }`
  - 原有 `_CID "RX8900"`、`_STA=0x0F`、`_CRS` 保持不变。

### P0-4：隐藏全部 4 个 DDRC PMU 设备（解决 Linux `hisi_ddrc_pmu` 探测离线 DDRC 挂死）

- 原 DSDT 无条件暴露 `\_SB.DDR0..DDR3`（`HISI0233`，无 `_STA`）；Linux ≥5.11 `hisi_uncore_ddrc_pmu` 在 probe 时先读 `base+0x710`（`DDRC_VERSION`），遇到离线 DDRC 会挂死。
- 同一份 SSDT 增加：
  - `Scope (\_SB.DDR0..DDR3) { Name (_STA, Zero) }`
- ACPI 枚举会跳过 `_STA=0` 的设备，因此任何 DIMM 配置下都不会触发 DDRC PMU probe。
- 代价：本阶段隐藏了全部 4 个 DDRC，在线通道的 `hisi_ddrc_pmu` 性能计数器也一并不可用；后续阶段可在确认在线通道后改为只隐藏离线通道。

### 关键实现细节：SSDT3 放在 file1（不是 file2）

- `AcpiPlatform`（GUID `cb933912...`）只读取并安装 **file1**（GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`）里的 RAW sections；`file2`（GUID `bdd079a1...`）只由 `CppcInitDxe` 读取，而 `CppcInitDxe` 对 SSDT 按 OEM revision（仅接受 `0x10/0x18/0x20`）过滤，会跳过 OEM rev 1 的 SSDT。
- 因此本阶段把 SSDT3 追加为 **file1 的第 10 个 RAW section**（nested FV 偏移 `0x4c1614`，section 大小 `0xda`，payload `0x4c1618..0x4c16ee`）。`AcpiPlatform` 动态遍历 file1 的所有 RAW section，对未知签名 SSDT 会通用重算校验和并调用 `InstallAcpiTable`，因此 SSDT3 会被无条件安装，且顺序在 DSDT（第 7 个 RAW section）之后。
- `CppcInitDxe` 只读 file2，不会再看到/过滤 SSDT3；file2 中仅剩原有 SSDT1/SSDT2，继续按原逻辑二选一安装 CPU `_CPC` SSDT。

## 镜像改动范围（相对原镜像）

| 区域 | 改动 |
|---|---|
| `0x000000..0x95eb38` | 无变化 |
| `0x95eb48..0xaeddf3` | 外层 FFS `0x95eb38`（ACPI/FV 压缩容器）重建；file1/file2 调整、LZMA 重压缩、旧 payload 尾部填 `0xFF`（共 1,628,446 字节差异） |
| `0xaeddf4..0xba314c` | 无变化（含整个 FIP 头、BL1/BL2、其余 FV） |
| `0xba314c..0xbb1eb3` | BL31 两处 BL（各 4 字节）+ stub（24 字节），共 32 字节差异 |
| `0xbb1eb4..0xffffff` | 无变化 |

- 总差异：6,340 个连续区间 / 1,628,478 字节；两个改动区域互不重叠。
- 压缩层：外层 FFS `0x95eb38` 新大小 `0x18d98a`，GUIDed section `0x18d972`，LZMA payload 从 `0x95eb68` 开始，解压后仍为 `0xa5c5c0` 字节（`0x80` 前缀 + `0xa5c540` nested FV），`nested FV` 112 个文件，尾部 `0x90` 字节 `0xFF` 空闲。
- 校验：外层 FV/FFS、nested FV/FFS、ACPI 表校验和均有效；EDK2 `LzmaDecode(..., LZMA_FINISH_END)` 实测可解压新流（新流带 EOS marker，返回 `FINISHED_WITH_MARK`；旧流无 EOS，返回 `MAYBE_FINISHED_WITHOUT_MARK`）。

## 独立验证结论（全部 PASS）

- `verify/verify_mpam.md`：P0-1 指令级验证 PASS；组合镜像差异完整性 PASS（硬件执行未测）。
- `verify/verify_p0_bin_rev2.md`：修订版二进制/FV/FFS/LZMA/SSDT/差异范围全部 PASS。
- `verify/verify_p0_runtime_rev2.md`：P0-1/P0-2/P0-3/P0-4 运行时固件行为全部 PASS（硬件启动未测）。
- `verify/MPAM_REPORT.md`、`verify/ACPI_REPORT.md`：实现侧报告（ACPI_REPORT 为 revision 2）。

验证要点：
- `iasl` 反汇编 SSDT3 无错误；`acpiexec` 加载原 DSDT + SSDT3 无命名空间错误，求值：
  - `\_SB.I2C4.RTC0._HID` = `"DIXY0001"`，`_CID` = `{"RX8900"}`，`_STA` = `0x0F`
  - `\_SB.DDR0..DDR3._STA` = `0`
- 反汇编确认 `AcpiPlatform` 只读 file1、动态遍历 RAW section 并安装全部 section；`CppcInitDxe` 只读 file2，SSDT3 不会再被其 OEM-rev 过滤器跳过。
- 反汇编确认 `CppcInitDxe` 在 PCCT 缺失时不会崩溃/断言，返回成功。
- 反汇编确认 `AcpiTableDxe` 的 XSDT/FADT/校验和处理对新增/删除表均为动态，无固定槽位/计数被破坏。

## 测试建议（首次上板）

1. **务必备份原 SPI flash 全片**，并确认读回原镜像 SHA-256 为 `73bb39b0...345a3`。
2. 将 `stages/P0/hi1620_P0.bin` 写入 SPI flash；写后读回校验 SHA-256 应为 `72ec6a2c...497818`。
3. **Linux 测试**：
   - 使用未打你之前 3 个 MPAM 绕过补丁的 mainline 内核（或保留补丁也可）启动，确认不再在 MPAM 初始化阶段挂死；
   - 若内核启用 `CONFIG_HISI_PMU`，确认不再因离线 DDRC 探测挂死（本阶段 4 个 `HISI0233` 均被 `_STA=0` 隐藏，代价是 DDRC PMU 计数器不可用）。
4. **Windows 10 ARM64 测试**：
   - 预期不再出现 PCCT 相关的 `MEMORY_MANAGEMENT` 蓝屏；
   - 预期不再出现 `ACPI_BIOS_ERROR`（0xA5/0x0D，RTC0 缺 `_HID`）；
   - 说明：Windows 11 24H2+ 还需要 CPU FEAT_LRCPC（`ldapr`），本阶段未处理（属平台限制，需 `undefshim`）。
5. 若合并镜像出现异常，可用 `variants/` 做二分定位：
   - `variants/hi1620_P0_mpam_only.bin`：仅 P0-1（BL31 MPAM），保留原 ACPI 问题；
   - `variants/hi1620_P0_acpi_only.bin`：仅 P0-2/3/4（删 PCCT + file1 SSDT3），保留原 MPAM 问题。
   这两个是排障用中间镜像，不建议长期使用。

## 已知风险/留待后续阶段

- 尚未做真实硬件启动测试；以上“PASS”均为静态二进制/反汇编/命名空间验证。
- Windows 10 具体 PCCT 触发字段未做单字段证明；本阶段采用已验证的“删除 PCCT”方案。
- 删除 PCCT 后 CPPC/PCC 频率控制可能失效（不影响启动）；后续可重建合规 PCCT。
- 4 个 DDRC PMU 全隐藏导致在线通道 PMU 计数器丢失；后续可按 DIMM 在线情况细化 `_STA`。
- RTC0 仍保留非规范 6 字符 `_CID "RX8900"`；添加 `_HID` 已被公开复现证明可让 Windows 启动，后续可清理 `_CID`。
- MPAM stub 放在 BL31 只读数据区（与公开 `patch_bl` 相同），冷/热入口执行时 EL3 MMU 尚未开启，且该区域在 EL3 映射中为 RO/X；仍建议上板确认。

## 文件清单

```
stages/P0/
├── hi1620_P0.bin                     # P0 完整修复镜像（16 MiB）
├── README.md                         # 本文件
├── patches/
│   ├── patch_mpam.py                 # P0-1 可复现补丁脚本
│   ├── build_acpi_p0.py              # P0-2/3/4 可复现重建脚本（revision 2）
│   ├── fix_ssdt.asl                  # SSDT3 源码
│   └── fix_ssdt.aml                  # SSDT3 编译结果（214 字节）
├── verify/
│   ├── verify_mpam.md                # 独立 verify：MPAM + 组合差异
│   ├── verify_p0_bin_rev2.md         # 独立 verify：修订版二进制完整性
│   ├── verify_p0_runtime_rev2.md     # 独立 verify：修订版运行时行为
│   ├── MPAM_REPORT.md                # 实现侧 MPAM 报告
│   └── ACPI_REPORT.md                # 实现侧 ACPI 报告（revision 2）
└── variants/
    ├── hi1620_P0_mpam_only.bin       # 仅 P0-1（排障用）
    └── hi1620_P0_acpi_only.bin       # 仅 P0-2/3/4（排障用，revision 2）
```
