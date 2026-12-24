# P2 阶段修复副本（Hi1620 / D920S10，BIOS T100_2.0.0_B009）

> 原镜像：`/mnt/wd18T_resources/tmp/hi1620/hi1620`（SHA-256 `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`，未修改）  
> P1 镜像：`stages/P1/hi1620_P1.bin`（SHA-256 `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7`）  
> **本阶段最终镜像：`stages/P2/hi1620_P2.bin`（16,777,216 字节，SHA-256 `9f493a350fae96ebd04a3232071daab3f0cb85beddb1989f4ea7a80f2277479c`）**  
> 本阶段为累积镜像：P0 + P1 全部修复 + P2 新修复（FACS HardwareSignature 保护）。

## 本阶段实际修复（P2-A：FACS HardwareSignature 保留）

### 原问题

- 静态 FACS 表（file1 第 0 个 RAW section，表长 `0x40`）的 `HardwareSignature` 位于偏移 8..11，原值字节 `52 a1 00 00` = `0x0000a152`；FACS 没有 ACPI 校验和字段，byte 9 的 `0xa1` 是 HardwareSignature 的一部分。
- `AcpiPlatform`（GUID `cb933912-df8f-4305-b1f9-7b44fa11395c`）安装 file1 的所有 RAW section 时，对每个表在安装前调用通用校验和函数 `0x7c8(table,len)`：会把 byte 9 清零、对表头长度求 sum8、再把 `-sum` 写入 byte 9。
- `AcpiTableDxe` 对 FACS 正确地跳过校验和，但 AcpiPlatform 已经先改坏了 byte 9：`0xa1 → 0x4f`，最终 FACS `HardwareSignature = 0x00004f52`。

### 修复内容

- 在 `AcpiPlatform` PE 内做 28 字节同尺寸补丁（PE/FFS 大小不变）：
  - 调用点 PE `0xae0`：`bl #0x7c8` → `bl #0x2a38`（`3a ff ff 97` → `d6 07 00 94`）
  - 在 `.text` 内原有不可达代码区写入 24 字节 stub（PE `0x2a38..0x2a4f`）：
    - 读取 `[table]` 签名，比较 `0x53434146`（"FACS"）
    - 若为 FACS：直接 `ret`，不进入 `0x7c8`（FACS 原样安装）
    - 非 FACS：`b.ne 0x7c8`，继续原有校验和逻辑
- stub 位于可执行 `.text`（RX），覆盖原不可达死代码；无重定位/入口/CFG/指针/分支引用冲突，只使用 caller-clobbered `w2/w3`，不破坏 `x0/x1/x19–x28/x29/sp/x30`。
- Unicorn 实际指令仿真（实现侧 + 独立 verify）确认：
  - P2 路径 FACS 不经过 `0x7c8`，最终字节 8..11 = `52 a1 00 00`，**HardwareSignature = 0x0000a152**；
  - P1 路径会写成 `52 4f 00 00` = `0x00004f52`（复现原 bug）；
  - FACP/GTDT/MCFG/SPCR/APIC/DSDT/IORT2/SSDT3/SSDT4 仍全部经过 `0x7c8`，最终 sum8 = 0（校验和有效）。
- P2 vs P1 解压层仅 28 字节差异，全部位于 AcpiPlatform PE；其余 111 个嵌套 FFS 文件与 P1 逐字节相同。

## 重要：GTDT 修复已试验并回退（未包含在最终 P2）

- 最初按旧分析尝试修复 GTDT：4 个架构定时器 flags `0x6→0x4`、SBSA 看门狗 flags `0x1→0x0`。
- 独立运行时 verify agent 发现该修改前提不成立：
  - 上游 edk2-platforms Hi1620/D06 `Silicon/Hisilicon/Hi1620/Hi1620AcpiTables/Gtdt.aslc` 及提交说明表明：Hi1620 定时器 flags 刻意设为 active-low + always-on（`0x6`），**Hi1620 看门狗中断是 edge-triggered（flags `0x1`）**；
  - 将看门狗 `0x1→0x0` 会让 Linux 把 SPI 88 从 edge 改为 level，存在看门狗回归风险；定时器 polarity 改动也偏离厂商表。
- 因此 **GTDT 修改已完全回退**，最终 `hi1620_P2.bin` 的 GTDT 与 P1/原镜像厂商表逐字节相同（flags `0x6/0x6/0x6/0x6`、watchdog `0x1`、静态 byte9 原值），不作为 bug 修复。
- 结论：原 `REPORT.md §3.10` 的“GTDT flags 偏差”属于**未证实的规范推测**，结合厂商源码应视为平台预期行为，后续不再修改（避免无硬件证明的回归）。

## 硬件实测更新（用户验证）

- **最终 `hi1620_P2.bin` 已上板实测：Windows 10 ARM64 可正常启动**（2026-12-24 用户确认）。
- P0 也已在更早阶段上板验证 Windows 10 可启动；P2 为累积镜像，包含 P1/P2 全部修复。
- Linux ≥6.13（MPAM 未绕过）、DDRC 模块、Windows 11 23H2/24H2+ 等测试项仍待实机复测（见 `README.md` 测试清单）。

## 验证结论（全部 PASS）

- 独立 verify `verify/verify_p2_final.md`：最终 P2（FACS-only）5/5 项 PASS：
  - 哈希/大小正确；P1/原镜像未变；
  - P2 vs P1 解压层精确 28 字节（AcpiPlatform 调用点 4 + stub 24）；111 个其他文件逐字节相同；**GTDT 完整回退到 P1/原厂值**；
  - 外层 FV/FFS/GUIDed 段/LZMA（`0xa5c700`）、nested FV `0xa5c680`/112 文件/block map/checksum 全部有效；
  - P0/P1 修复全部保留：PCCT 缺失、file2 仅 SSDT1/SSDT2、SSDT3/SSDT4、IORT2 6 个 id_count、AcpiPptt 16 字节、CppcInitDxe 4 字节、BL31 MPAM 32 字节/FIP；
  - FACS stub 安全性/非 FACS 校验路径通过；FACS HardwareSignature 保持 `0xa152`。
- `verify/verify_p2_runtime.md`：P2 候选（含 GTDT 修改）运行时验证：FACS PASS（静态+Unicorn）、AcpiPlatform 流程 PASS、P1/P0 保留 PASS、GTDT 语义 **FAIL**（据此回退 GTDT）。该报告保留作为 GTDT 回退依据；其中 FACS/AcpiPlatform/P1 保留结论对最终 P2 同样成立。
- `verify/FACS_FIX.md`、`verify/verify_log.txt`：FACS 实现与组件自检报告。

## 文件清单

```
stages/P2/
├── hi1620_P2.bin                 # P2 累积最终镜像（P0+P1+FACS；GTDT 保持原厂）
├── README.md                     # 本文件
├── patches/
│   ├── apply_facs_fix.py         # 从 P1 镜像生成 P2（FACS 保护）的可复现脚本
│   └── verify_facs_fix.py        # FACS 组件验证脚本
└── verify/
    ├── verify_p2_final.md        # 独立 verify：最终 FACS-only P2（5/5 PASS）
    ├── verify_p2_runtime.md      # 运行时验证：FACS PASS；GTDT FAIL（回退依据）
    ├── FACS_FIX.md               # FACS 实现报告
    └── verify_log.txt            # FACS 组件验证日志
```

## 测试建议

1. 刷入 `stages/P2/hi1620_P2.bin` 前备份原 SPI flash；读回校验 SHA-256 `9f493a35…77479c`。
2. Windows 10 ARM64：确认仍能进入系统；P2 只增加 FACS 字节保留，预期不影响启动。
3. Linux：确认 P1 的 ECAM/IORT2/UART hidden/PPTT/memmap 效果继续保持；`dmesg` 仍无 ECAM/IORT FW_BUG。
   - 如测试 S4/休眠，FACS HardwareSignature 现已恢复为 `0xa152`（原 P1 为 `0x4f52`）。
   - 注意 GTDT 保持原厂 `0x6/0x1`，这是刻意回退，不是遗漏。
4. Windows 11 24H2+ 仍需 `undefshim` 或改用 23H2；与 P2 FACS 无关。

## 后续收尾

所有 P0/P1/P2 中已确认且可安全修复的 BIOS 问题均已完成。剩余项将做最终审计/记录（预期的非 bug、平台限制或低风险不修改项）：CPU 设备数量、TPM 描述、IORT1（运行时被过滤）、IORT2 命名组件、9 个 HID+ADR、低危 AML、SMBIOS "XXXX"、SAS `_PS0/_PR0`、静态 MADT 模板、PCCT 删除后的 CPPC 功能缺失、Windows 11 LRCPC（需引导侧 `undefshim`）。
