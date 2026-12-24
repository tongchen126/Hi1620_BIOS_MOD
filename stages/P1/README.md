# P1 阶段修复副本（Hi1620 / D920S10，BIOS T100_2.0.0_B009）

> 基线原镜像：`/mnt/wd18T_resources/tmp/hi1620/hi1620`（SHA-256 `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`，全程未修改）  
> P0 镜像：`stages/P0/hi1620_P0.bin`（SHA-256 `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818`，已上板验证 Windows 10 可启动）  
> **本阶段镜像：`stages/P1/hi1620_P1.bin`（16,777,216 字节，SHA-256 `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7`）**  
> 本阶段为累积镜像：包含全部 P0 修复 + P1 新修复。

## 本阶段新增修复（P1）

### P1-1：CppcInitDxe 共享内存分配类型修正

- 原问题：`CppcInitDxe` 把 PCC/CPPC 共享内存 `0x44000000..0x4400FFFF`（64 KiB）按 `EfiLoaderData (2)` 分配，而 GCD 能力却是 `EFI_MEMORY_UC|EFI_MEMORY_RUNTIME`；该区域可被 OS 当作普通内存回收/retype。
- 修复：CppcInitDxe PE 偏移 `0xd44` 的 4 字节：
  - 原 `e1 03 00 2a`（`mov w1, w0`，实际 `MemoryType=EfiLoaderData=2`）
  - 新 `41 01 80 52`（`mov w1, #0xa`，`MemoryType=EfiACPIMemoryNVS=10`）
- `AllocateType=AllocateAddress(2)`、Pages=`0x10`、基址 `0x44000000`、`AddMemorySpace(UC|RUNTIME)` 全部保持不变。
- 预期效果：Linux EFI memmap 将该 64 KiB 作为 ACPI NVS 保留（不再回收到 memblock），Windows 也不会把它当普通可用 RAM。`0x44000000` 初始化逻辑仍照旧执行（P0 删除 PCCT 后 CPPC/PCC 传输仍不可用）。

### P1-2：AcpiPptt 动态 PPTT 合规性修复

在 `AcpiPptt` PE 内修改 7 处同尺寸指令/数据（共 16 字节）：

1. PPTT 表头模板 revision `1 → 2`（与 rev2 的 processor flags 定义一致）。
2. 非叶 core/helper 节点：清除 `ID_VALID`（`orr w0,w0,#2` → NOP，flags 变为 `0x10`），并把节点 ACPI ID 写 0（`str w3` → `str wzr`）。
3. 叶子节点：flags `0x1e → 0x1a`（保留 `ID_VALID|LEAF|IDENTICAL`，移除 `IS_THREAD`）；每个 CPU 只由 leaf 拥有唯一 ACPI Processor ID。
4. L3 缓存几何修正：`NumberOfSets 0x800(2048) → 0x4000(16384)`、`Associativity 0x0f(15) → 0x10(16)`，保留 `Size=0x2000000(32MiB)`、`LineSize=0x80(128)`；`16384×16×128 = 32MiB` 自洽。
5. 零长度 MADT 子表处理：原来打印错误后仍安装部分 PPTT，现改为跳转到已有清理路径释放 buffer 并直接返回（不安装部分表）。

- 模拟生成 8 CPU（长度 `0x492`，与 dmesg 实测一致）和 16 CPU（`0x89a`）：层级 root→SCCL→cluster→core→leaf 连通；仅 leaf 有唯一 UID 0..N-1；无 `IS_THREAD`；L3 32MiB 几何自洽。
- 已知残留（非本次范围）：L2 的 `NextLevelOfCache` 未指向 L3（Linux 通过祖先遍历可找到 L3，部分解析器可能只看 NextLevel）；L1/L2 部分 CCSIDR 属性、helper OOM/Install 返回值未处理；L3 硅片真实容量未在硬件上复核。

### P1-3：IORT2 Root Complex `id_count` 差一修正

- 原问题（dmesg 新发现）：IORT2 RC 节点 6 个 ID mapping 的 `id_count` 填成“数量”而非“数量-1”，造成 0x7a00/0x7b00/0x7c00 边界重叠；Linux 对 `0x7c00` 两次报 `ACPI: IORT: [Firmware Bug]: conflicting mapping` 并应用 workaround。
- 修复：IORT2 表（file1 第 8 个 RAW section）6 个 `id_count`：
  - `0x4000/0x100/0x100/0x200/0x200/0x300`
  - → `0x3fff/0xff/0xff/0x1ff/0x1ff/0x2ff`
- 同时重算 IORT2 表校验和（byte9 `0xbf → 0xcb`，长度 `0x590` 总和为 0）。
- 修复后映射区间互不重叠，仍为 identity map，全部目标 RID 映射到同一 ITS 节点 `0x34`。
- 注：IORT1 段未改（运行时 `AcpiPlatform` 因含 SMMUv3 节点拒绝并跳过 IORT1，实际安装的只有 IORT2）。

### P1-4：SSDT4（隐藏假 UART + 保留 ECAM 区间）

在 file1（GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`）末尾追加新的 RAW section（第 11 个，index 10），内容为 402 字节 SSDT4（`HUAWEI` / OEM Table ID 由 `iasl` 生成，校验和有效）：

1. **隐藏假 UART**：
   - `Scope (\_SB.UART) { Name (_STA, Zero) }`
   - DSDT 中 `\_SB.UART` 是唯一的 PNP0501 伪设备（`_CRS` 含垃圾地址 `0x3F00003F8`）；加 `_STA=0` 后 Linux/Windows 枚举跳过，避免 PNPACPI/8250_PNP 探测垃圾地址。真实串口 `COM0`（ARMH0011, `0x94080000`, SPCR 一致）不受影响。
2. **保留 6 个 PCI ECAM 区间**：
   - 新增 `\_SB.ECAM`：`_HID "PNP0C02"`、`_UID 0`、`_STA 0x0F`，`_CRS` 包含 6 个 ResourceConsumer QWordMemory，精确覆盖 MCFG/根桥 ECAM：
     - `0xd0000000-0xd3ffffff`（64 MiB）
     - `0xd7b00000-0xd7bfffff`（1 MiB）
     - `0xd7a00000-0xd7afffff`（1 MiB）
     - `0xd7800000-0xd79fffff`（2 MiB）
     - `0xd7c00000-0xd7dfffff`（2 MiB）
     - `0xd7400000-0xd76fffff`（3 MiB）
   - Linux `acpi_resource_consumer()` 将找到 `PNP0C02` 的 `_CRS`，预期 dmesg 的 6 条 `[Firmware Bug]: ECAM area ... not reserved in ACPI namespace` 消失，变为 `reserved by PNP0C02:...`。

### 容器/布局变化（nested FV 扩容）

- P0 的 nested FV 尾部只有 `0x90` 字节空闲，SSDT4 402 字节放不下；因此 P1 将 nested FV 扩容并重建（结构合法、所有校验和/长度同步更新）：
  - nested FV：`0xa5c540 → 0xa5c680`（`FvLength`/block map/header checksum 更新）
  - 解压后缓冲区：`0xa5c5c0 → 0xa5c700`（`0x80` 前缀 + nested FV）
  - FV_IMAGE section size：`0xa5c544 → 0xa5c684`
  - LZMA 13 字节头 uncompressed size：`0xa5c5c0 → 0xa5c700`
  - 外层 FFS `0x95eb38`：size `0x18d98a → 0x18d3d2`，section size `0x18d972 → 0x18d3ba`，header checksum `0x47 → 0x05`，新结尾 `0xaebf0a`，之后至 `0xb80000` 填 `0xFF`。
- 外层 FV 仍有约 `0x940f6` 字节 FF 空闲；nested FV 尾部剩余 `0x38` 字节 FF（后续 P2 再添加内容需再次扩容/重压缩）。
- file1 从 `0xad76` 增长到 `0xaf0e`（10→11 RAW sections），header checksum `0x6d → 0xd3`；file2 与 P0 逐字节相同（仅 SSDT1/SSDT2，无 PCCT）。

## 验证结论（全部 PASS，静态）

- `verify/verify_p1_bin.md`：9 项独立二进制验证全部 PASS：
  - 外层/嵌套 FV、FFS、LZMA（Python FORMAT_ALONE、raw LZMA1、`xz -dc`、EDK2 `LzmaDecode`）全部可解析/解压到 `0xa5c700`；
  - 112 个嵌套 FFS 有效，109 个与 P0 完全相同，仅 file1、AcpiPptt、CppcInitDxe 变化；
  - IORT2 6 个 `id_count` 与校验和、SSDT4/UART/ECAM `acpiexec` 求值、CppcInitDxe 4 字节、AcpiPptt 16 字节均逐字节通过；
  - P1 差异仅在 `[0x95eb38,0xaec4c2)` 外层 FFS 区域；BL31 MPAM 与 FIP 逐字节同 P0。
- `verify/verify_p1_runtime.md`：运行时行为静态验证全部 PASS：
  - AcpiPlatform 动态遍历 file1 11 个 RAW section，无固定计数，SSDT4 会被校验并安装；
  - CppcInitDxe `NVS` 分配参数合法（EDK2 GCD/AllocatePages 约束满足），PCCT 缺失时仍安全返回成功；
  - PPTT 8/16 CPU 模拟、缓存/层级/ID/IS_THREAD 通过；ECAM `PNP0C02` 可被 Linux `acpi_resource_consumer` 匹配；IORT2 模拟无冲突；
  - EDK2 解码新 LZMA 流成功，FV 扩容后所有长度/块映射一致；
  - P0 修复（PCCT 删除、SSDT3、文件2、BL31 MPAM）保持有效。
- 注意：P1 独立镜像未单独上板；但最终 P2 累积镜像（包含 P1 修复）已由用户上板实测 **Windows 10 ARM64 可正常启动**。

## Windows 11 卡 logo 的结论（与 P1 的关系）

- 诊断报告：`findings/windows11_lrcpc_analysis.md`。
- 主要结论：Windows 11 24H2/25H2/26H2 需要 `FEAT_LRCPC`（`ldapr`），Hi1620 的 `ID_AA64ISAR1_EL1=0x11001`（LRCPC=0），`ntoskrnl` 执行 `ldapr` 触发 #UD → 卡 logo。**该问题无法由 BIOS 修复**；需在 bootmgfw 前加载 `undefshim_driver.efi`（UEFI Shell `load -nc`，不建议塞进 DXE FV），或使用 Windows 11 23H2（不需要 LRCPC）。
- P1 的 PPTT/IORT/ECAM/UART/内存类型修复属于 ACPI 合规与健壮性改进，**不解决 LRCPC**；若 23H2 卡 logo，可再用 P1 测试并排查 PPTT/显示/VBS 等次级原因。

## 测试建议

1. 备份原 SPI flash；刷入 `stages/P1/hi1620_P1.bin`，读回校验 SHA-256 `b8f57dd6…98a4d7`。
2. **Windows 10 ARM64**：确认仍能正常启动进入系统（P0 已验证，P1 预期不回归）。
   - 若能拿到 23H2 镜像，可测试 23H2 是否可启动；24H2+ 仍需 `undefshim`。
3. **Linux 测试**（≥6.13 内核且不带 `arm64.nompam`/旧 MPAM 补丁才可验证 P0-1；启用/加载 `hisi_uncore_ddrc_pmu` 才可验证 P0-4）：
   - `dmesg` 中 6 条 ECAM `not reserved` FW_BUG 应消失（出现 `reserved by PNP0C02`）；
   - 两条 IORT2 `conflicting mapping for input ID 0x7c00` 应消失；
   - 不应再出现 `PNP0501`/`UART` 相关探测（`\_SB.UART._STA=0`）；
   - `acpidump`/sysfs 应看到 PPTT 为 rev2、每个 CPU 一个 processor ID、无 SMT 标记、L3 32MiB；`MEMATTR`/EFI memmap 中 `0x44000000-0x4400FFFF` 应为 ACPI NVS 保留而非普通可用内存；
   - P0 的 MPAM/PCCT/RTC0/DDRC 行为保持。
4. 若 P1 合并镜像出现异常，可用 `stages/P0/hi1620_P0.bin` 回退；如需逐项定位，P1 三个组件脚本/输出在 `patches/` 可复现。

## 已知残留/后续 P2 候选

- FACS `HardwareSignature` 被 AcpiPlatform 通用校验和破坏（`0xa152 → 0x4f52`）→ P2 修复。
- GTDT flags 偏差（timer `0x6` 应为 `0x4`；watchdog `0x1` 应为 `0x0`）→ P2 修复。
- PPTT 残留：L2→L3 `NextLevelOfCache` 未链接、部分 L1/L2 属性/CCSIDR 假设、OOM/Install 返回值未检查。
- IORT1 旧 `id_count` 仍在（运行时跳过 IORT1，仅记录）。
- DSDT 256 CPU 设备、9 个 HID+ADR、TPM 描述、IORT2 命名组件路径、静态 MADT 模板、SMBIOS `"XXXX"`、SAS `_PS0`/`_PR0` 等低风险项按 ROADMAP 在 P2/P3 评估。
- PCCT 删除后 CPPC/PCC 不可用；P2 可评估是否重建合规 PCCT（需谨慎验证 Windows）。

## 文件清单

```
stages/P1/
├── hi1620_P1.bin                       # P1 累积修复镜像（16 MiB, SHA-256 b8f57dd6…98a4d7）
├── README.md                           # 本文件
├── patches/
│   ├── build_p1_combined.py            # P1 合并重建脚本（确定性）
│   ├── apply_pptt_fix.py               # P1-2 AcpiPptt 修补脚本
│   ├── verify_pptt.py                  # PPTT 模拟验证脚本
│   ├── apply_acpi_tables_fix.py        # P1-3/P1-4 IORT2 + SSDT4 修补脚本
│   ├── fix_ssdt4.asl / fix_ssdt4.aml   # SSDT4 源码/编译结果
│   ├── apply_cppc_mem_fix.py           # P1-1 CppcInitDxe 修补脚本
│   ├── verify_p1_combined.py           # 组合镜像验证脚本
│   └── verify_pptt_combined.py         # 组合镜像 PPTT 模拟脚本
└── verify/
    ├── verify_p1_bin.md                # 独立 verify：二进制/ACPI 表（9 项 PASS）
    ├── verify_p1_runtime.md            # 独立 verify：运行时行为/PPTT/ECAM/IORT（PASS）
    ├── P1_INTEGRATION.md               # 集成报告
    ├── PPTT_FIX.md                     # PPTT 实现报告
    ├── ACPI_TABLES_FIX.md              # ACPI 表/SSDT4 实现报告
    ├── CPPC_MEM_FIX.md                 # CppcInitDxe 实现报告
    └── pptt_verify_output.txt          # PPTT 组件模拟输出
```
