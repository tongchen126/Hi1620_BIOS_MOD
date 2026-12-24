# Windows 11 卡 Logo 诊断：FEAT_LRCPC、undefshim 与 BIOS 可修复边界

- 日期：2026-12-23
- 对象：Hi1620 / D920S10，原镜像 `/mnt/wd18T_resources/tmp/hi1620/hi1620`（只读未改），已上板 P0 镜像 `stages/P0/hi1620_P0.bin`
- 结论口径：`BIOS 可修` / `BIOS 不可修` / `需 OS 或引导侧` 分开写；所有“公开资料”和“本机镜像证据”均给出来源。

---

## 0. 结论速览

| 问题 | 结论 | 关键依据 |
|---|---|---|
| Win11 24H2+ 卡 Windows logo 的主因 | **CPU 不支持 FEAT_LRCPC（无 `ldapr`）**：`ID_AA64ISAR1_EL1[23:20].LRCPC=0`；24H2+ `ntoskrnl` 执行 `ldapr` 触发 #UD，早期启动挂死/停 logo | `dixyes/d920s10#6`；undefshim Readme/docs；`ID_AA64ISAR1_EL1=0x11001` |
| 该问题 BIOS 能否修 | **BIOS 不可修**（不能“开启”不存在的指令；ID 寄存器只读；EL3 不接管 EL1 的 #UD；ExitBootServices 后固件退出） | ARM 架构约束；见 §2.1 |
| 可行绕法 | **需 OS/引导侧**：`undefshim_driver.efi` 在 bootmgfw 前加载，改写/模拟 `ldapr`；或改用 Win11 23H2 / Win10 | undefshim README、源码；见 §2.2、§4 |
| 把 `undefshim_driver.efi` 当普通 DXE 驱动塞进 FV 能否自动生效 | **不自动、不建议**：它是 UEFI boot-service driver，依赖 ACPI MADT、SimpleFileSystem/`us.toml`，且需在 bootmgfw 前加载；无 Depex 时 DXE 过早调度会只剩 1 CPU/无配置/无串口 | undefshim `driver.c` / `session.c` / `acpi.c` / `config.c`；见 §3 |
| Win11 23H2 是否不需要 LRCPC | **是，23H2（22631）不要求 LRCPC**；P0（及后续 P1）下应可启动（高置信，待本机实测确认） | undefshim issue #1 评论；`d920s10#7`（TK630 23H2）；Microsoft 版本号 |
| Win11 25H2 | 与 24H2 同平台（26200，基于 26100 服务分支），**同样需要 LRCPC/undefshim** | Microsoft release information；issue #6 |
| P1 的作用 | P1（PPTT/IORT/ECAM/UART/CPPC 内存类型）是 ACPI 合规与 Linux/Windows 健壮性修复，**不解决 LRCPC**，但可排除 23H2 或 24H2+ 的次级 ACPI 严格校验问题 | `stages/ROADMAP.md` |

---

## 1. 任务 1：24H2+ 的 LRCPC 要求核实、寄存器解码、卡 logo 原因

### 1.1 公开证据

1. **`dixyes/d920s10` issue #6 “Windows 24H2+”**（https://github.com/dixyes/d920s10/issues/6）
   - 修复 MPAM 后 24H2 仍无法启动；调试确认：
     - `920 不支持lpcrc`
     - `id_aa64isar1_el1 0x0000000000011001`
     - `ntoskrnl没过脑子用了lpcrc`，`0x140a5a1cc  09 c1 bf b8  ldapr w9, [x8]`
   - 作者评论：认为 24H2 之后 Windows 处理器基线是 v8.3（“lpcrc 8.2 optional 8.3必选”）。
   - issue 关联调试博客：https://dixyes.dev/posts/2026/08/18/printf-kernel-debug/ （修好 MPAM 后 24H2 仍起不来；用 printf stub 二分定位 ntoskrnl）。
2. **`dixyes-digital-wastes/undefshim`**
   - README（https://github.com/dixyes-digital-wastes/undefshim）：明确写“Windows requires lrcpc and lse since 24h2 (26xxx), while my machine (Hi1620) does not support lrcpc (it is almost an a76 without lrcpc)”。
   - `docs/qemu.md`：QEMU 复现模型为 `-cpu cortex-a76-nolrcpc`，补丁把 `ID_AA64ISAR1` 的 LRCPC 字段清零；“A guest that reads it -- Windows does -- is told the instructions are absent, and traps when it runs one.”
   - `docs/configuration.md` / `config/us.toml.d920s10`：D920S10 示例配置（PL011 `0x94080000`，200 MHz，115200；`imageInplaceRewrite`/`driverInplaceRewrite` 默认 true）。
   - undefshim issue #1 评论（https://github.com/dixyes-digital-wastes/undefshim/issues/1）：
     - 作者：`undefshim只做一件事：shim掉lrcpc指令 因此并不能解决启动问题`；在 920 上跑 24H2+ 还需 1) `patch_bl` 修 MPAM，2) 修 ACPI 表；**“23h2不需要它”**。
     - 另一位用户 6DammK9 贴出在 TK630 上用 undefshim 进 **26H2** 的日志（`rewrite: ntoskrnl holds 444` 等）；但之后 WSL2 崩，作者回复：`wsl2是已知问题：hvaa64起不来`、**“undefshim是以不兼容hv/vbs为前提设计的”**。
     - 6DammK9 还提到对 23H2“先 load -nc 这个再 tablesfix 照样能进 windows，不 tablesfix 就照样 MEMORY_MANAGEMENT_ERROR”（即 23H2 不需要 undefshim，但仍需 tablesfix/PCCT 修复）。
3. **ARM 架构文档**
   - Arm ARM A2.2.4 “The Armv8.3 architecture extension”（https://support.arm.com/documentation/ddi0487/na/-Part-A-Arm-Architecture-Introduction-and-Overview/-Chapter-A2-A-profile-Architecture-Extensions/-A2-2-Armv8-A-architecture-extensions/-A2-2-4-The-Armv8-3-architecture-extension?lang=en）：
     **FEAT_LRCPC is OPTIONAL from Armv8.2. FEAT_LRCPC is mandatory from Armv8.3.** 由 `ID_AA64ISAR1_EL1.LRCPC` 字段标识。
   - Linux arm64 CPU feature registers 文档（https://docs.kernel.org/arch/arm64/cpu-feature-registers.html）给出 `ID_AA64ISAR1_EL1` 字段布局：`LRCPC [23:20]`。
4. **Microsoft 公开文档**
   - Microsoft 没有公开逐版本的“Windows 11 ARM64 需要 LRCPC”官方文档；但 Windows 11 版本/构建号是公开的（https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information）：23H2=22631、24H2=26100、25H2=26200、26H1=28000、26H2=26300。24H2+ 的 LRCPC 要求是公开 issue 的反汇编/调试实证 + undefshim 在 QEMU/真机的复现结论。
5. **本机证据**
   - `/mnt/wd18T_resources/tmp/hi1620/dmesg.log`：8 核启动成功；`CPU features: detected: LSE atomic instructions`（第 166 行）说明 Hi1620 有 LSE；没有 LRCPC 检测项。
   - 本镜像 P0 状态与上板记录见 `stages/ROADMAP.md`、`stages/P0/README.md`（P0 已修 MPAM3_EL3/PCCT/RTC0/DDRC；Win10 可进系统；Win11 卡 logo）。

### 1.2 `ID_AA64ISAR1_EL1 = 0x0000000000011001` 解码

按 Linux 文档字段表（`ID_AA64ISAR1_EL1`）：

| bits | 字段 | 值 | 含义 |
|---|---|---|---|
| [3:0] | DPB | 0x1 | FEAT_DPB（点积字节） |
| [7:4] | APA | 0x0 | 无 FEAT_PAuth（v8.3 地址认证） |
| [11:8] | API | 0x0 | 无 FEAT_PAuth（指令认证） |
| [15:12] | JSCVT | 0x1 | FEAT_JSCVT |
| [19:16] | FCMA | 0x1 | FEAT_FCMA |
| **[23:20]** | **LRCPC** | **0x0** | **无 FEAT_LRCPC：`LDAPR/LDAPRB/LDAPRH` 未实现** |
| [27:24] | GPA | 0x0 | 无 FEAT_PAuth（通用） |
| [31:28] | GPI | 0x0 | 无 FEAT_PAuth（通用） |
| [35:32] | FRINTTS | 0x0 | — |
| [39:36] | SB | 0x0 | — |
| [55:52] | I8MM | 0x0 | — |
| [63:60] | LS64 | 0x0 | — |

结论：`0x11001` 的非零 nibble 只有 DPB=1、JSCVT=1、FCMA=1，`LRCPC=0`。Hi1620/TaiShan v110 是“去掉 RCpc 的 A76 类核”：有 LSE（v8.1 原子）和 v8.2 的其他特性，但没有 FEAT_LRCPC（v8.2 可选、v8.3 必选）。这也与 issue #6 的反汇编 `ldapr w9, [x8]` 完全吻合。

### 1.3 为什么症状是“卡在 Windows logo”而不是蓝屏

- 公开调试只确认了根因（`ntoskrnl` 在启动早期执行 `ldapr`），没有公开 Windows 内部异常分发细节；以下是基于架构与启动时序的合理解释（推断，非 issue 原文）：
  - `ldapr` 是不支持指令，执行时产生 **Undefined Instruction（EC=0x00）同步异常**，在 Windows 拥有 EL1 后投递到当前 EL 的同步异常向量（`VBAR_EL1 + 0x200/0x000/0x400`）。
  - 该指令位于 `ntoskrnl` 很早期的初始化路径（作者是在修完 MPAM 后、内核刚启动阶段定位到的）；此时 Windows 的 bugcheck 显示路径（bootvid/显示驱动接管 bootmgfw 的 GOP 帧缓冲）、KD 调试通道可能尚未就绪；内核同步异常无法恢复时可能表现成**停在上一个画面（bootmgfw 画出的 Windows logo）**、异常重入/自旋，或自动重启，而不是完整渲染的蓝屏。
  - 本 BIOS 只有 SPCR（0x94080000），**没有 DBG2**，Windows 串口内核调试未配置，所以也看不到内核日志/蓝屏参数。
  - 与 ACPI PCCT/RTC0 问题不同：ACPI bugcheck（`MEMORY_MANAGEMENT`/`ACPI_BIOS_ERROR`）发生在 bugcheck 机制已可工作之后，所以会显示蓝屏；LRCPC 命中点更早。
- undefshim 的解决思路正好绕开 Windows 对 #UD 的处理：在 `ntoskrnl` 执行前把 `ldapr` 原地替换为 `ldar`（acquire 语义更强、同长度同寄存器）；未被替换到的（用户态/只读页/后加载驱动）再由其接管的 EL1 向量模拟，因此 Windows 不会看到未处理的 #UD。

---

## 2. 任务 2：BIOS/固件层面能否修？架构约束与 undefshim 机制

### 2.1 架构约束（为什么 BIOS 不能直接修）

1. **CPU 没有这条指令**：FEAT_LRCPC 是硬件指令集特性；Hi1620 硅片不实现 `LDAPR*`。`ID_AA64ISAR1_EL1` 是只读 ID 寄存器，报告的是固定硬件能力，不存在“打开 LRCPC”的控制位；不存在可写的 EL3/EL1 开关。
2. **伪造 ID 寄存器没有意义且不可行**：
   - ID 寄存器本身只读；即使在 EL3/EL2 用陷阱（如 `HCR_EL2.TID3`）拦截 EL1 对 ID 的读取并返回 LRCPC=1，Windows 会据此执行 `ldapr`，结果仍然是 #UD——问题只会从“按 v8.2 编译/分支”变成“直接执行不支持的指令”。
   - 反而保持 LRCPC=0 是如实报告；Windows 24H2 的代码路径并不拿它做安全回退（直接使用了 `ldapr`）。
3. **#UD 不会陷入 EL3**：同步异常默认投递到产生异常的当前 EL（Windows 内核为 EL1）；EL3 没有“把所有 EL1 未定义指令转发到 EL3 模拟”的通用控制位。即使有，EL3 也不了解 Windows 的页表、cache、PAN/UAO、寄存器上下文，无法安全模拟用户态/内核态 load。
4. **ExitBootServices 之后固件不再运行**：Windows 调用 `ExitBootServices` 后，boot services 失效，固件不再参与；Windows 自己设置 `VBAR_EL1`、MMU、异常向量。BIOS 预先写 EL1 向量会被 Windows 覆盖，固件代码页也可能被回收。
5. **BIOS 无法修改磁盘上的 `ntoskrnl.exe`**：Windows 在启动时从磁盘加载 `winload.efi`/`ntoskrnl.exe` 并做签名/完整性校验；BIOS 不知道也不应改写 Windows 分区文件。

因此，**“LRCPC 缺失”属于 BIOS 不可修**：不是 ACPI 表或配置问题，无法通过改 BIOS 寄存器/表来补出硬件指令。

### 2.2 undefshim 实际做了什么（源码级）

仓库：https://github.com/dixyes-digital-wastes/undefshim （AGPL-3.0；无预编译 Release，README 要求 `make`，依赖 `clang`/`lld-link`；有 submodule：posix-uefi、toml-c、musl、atarist-font、uACPI）。

| 阶段 | 行为 | 源码位置 |
|---|---|---|
| 构建形态 | `-Wl,-subsystem:efi_boot_service_driver`，入口 `uefi_init`/`main`；不是普通 DXE FFS 驱动 | `Makefile`、`config.mk`、`uefi/driver.c` |
| 配置 | 从加载它的卷（或第一个有 `us.toml` 的 SimpleFileSystem 卷）读 `us.toml`；默认值也实现完整机制 | `uefi/config.c`、`core/cfg.c`、`docs/configuration.md` |
| 准备 | uACPI 读取固件 `ST->ConfigurationTable` 里的 RSDP → 解析 MADT 得到 CPU 列表；每 CPU 分配栈/pool；把 payload 放进 `EfiRuntimeServicesCode`（OS 保留的运行时内存） | `uefi/acpi.c`、`uefi/session.c`、`uefi/payload_place.c` |
| 劫持 UEFI 服务 | 替换 `BS->LoadImage`（记录并检查每个加载镜像，重写 `ldapr*`→`ldar*`）、替换 `BS->GetMemoryMap`（扫描 `EfiLoaderCode/Data` 中已加载的 winload/ntoskrnl，生成 plan）；重算 boot services 表 CRC32 | `uefi/loadimage_hook.c`、`uefi/gmm_hook.c`、`uefi/service_hook.c` |
| 虚拟地址切换 | 用 `BS->CreateEvent(EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE)` 注册通知，在固件 `SetVirtualAddressMap` 期间更新 payload/pool 地址 | `uefi/vamap.c`、`payload/vamap.c` |
| 接管 EL1 向量 | 扫描/规划 winload/ntoskrnl 的 `VBAR_EL1` 写入点与 winload→kernel 交接点，在交接时把向量槽/代码洞（thunk）写入内核自己的向量表，让同步异常先进入 payload | `core/site.c`、`payload/early.c`、`payload/emulate.c` |
| #UD 模拟 | payload 解码故障指令：内核态用 `ldar/ldarb/ldarh`（对齐）或 `ldur*+dmb ishld`（不对齐）；EL0 用 `ldtr*+dmb ishld`；写回 Rt、ELR+=4 | `payload/emulate.c` |
| 驱动覆盖 | 接管内核的驱动加载调用，在驱动加载后、运行前重写其中的 `ldapr*` | `uefi/driver.c`、`payload/early.c`、`docs/configuration.md` |
| 完整性/CI | 默认 `el0RewriteReadOnlyPages=false`（不修改只读页，以启动 signed Windows）；提供 `usPatch/no-ci-break-<build>.txt` 等 patch list 机制（`[patch] dir`，由 `scripts/enumerate_sites.py` 生成；当前仓库 `config/usPatch/` 只有 `.gitignore`，list 不入库）；`[kernel] descriptorBaseRVA` 按内核 build 配置（D920S10 24H2 配置为 `0xE07368`） | `docs/configuration.md`、`config/us.toml.d920s10` |

关键点：**undefshim 不修改 CPU ID、不伪造 LRCPC 存在**；它是在 Windows 启动前/UEFI 阶段驻留的引导期 shim，靠“运行前二进制改写 + EL1 异常向量接管/模拟”让 24H2+ 内核能跑。它不是 BIOS/ACPI 修复；undefshim 作者明确说它**不兼容 Hyper-V/VBS**（WSL2 的 `hvaa64` 起不来）。

### 2.3 可修/不可修分类

| 类别 | 内容 | 结论 |
|---|---|---|
| **BIOS 可修（已完成/进行中）** | BL31 MPAM3_EL3 初始化（P0-1）；删 PCCT（P0-2）；RTC0 `_HID`（P0-3）；DDRC `_STA=0`（P0-4）；P1：CppcInitDxe 共享内存类型、PPTT 合规、UART PNP0501 垃圾 CRS、ECAM 资源、IORT2 id_count | **已修/在修**；这些解决 Win10 蓝屏、Linux MPAM/DDRC 与 ACPI 合规 |
| **BIOS 不可修（硬件/架构限制）** | CPU 缺 FEAT_LRCPC（`ldapr`） | **不可修**；改 BIOS/EL3/ID 寄存器都不可行 |
| **需 OS/引导侧** | `undefshim_driver.efi`（或等价引导期 shim）在 bootmgfw 前加载；或换用 Win11 23H2 / Win10 | **唯一可行路径**（除换系统版本外） |

---

## 3. 任务 3：能否把 `undefshim_driver.efi` 加入 BIOS DXE FV 当普通 DXE 驱动？

**结论：不能“放进去就自动生效”，不建议这样做；必须在 bootmgfw 之前由引导路径加载（UEFI Shell `load -nc` / `startup.nsh`，或等效 BDS 加载点）。**

依据（源码/构建层面）：

1. **它不是 DXE 驱动模型驱动**：`Makefile` 链接 `-Wl,-subsystem:efi_boot_service_driver -Wl,-entry:uefi_init`，入口是 `uefi/driver.c` 的 `main()`，靠 UEFI Shell `load -nc` / BDS 以 application/boot-service-driver 方式 `StartImage`，返回 `EFI_SUCCESS` 后驻留。它没有 FFS 文件头、DXE Depex、Driver Binding 协议。
2. **过早执行会破坏自身前提**（若直接作为无 Depex 的 FFS PE 在 DXE 早期调度）：
   - `main` → `usSessionInit` → `usACPIProbeCPUs()` → `usACPIFindRSDP()` 扫描 `ST->ConfigurationTable`（`uefi/acpi.c`）。DXE 早期 ACPI 表（尤其运行时 `AcpiPlatform` 安装的 MADT）尚未发布时，`cpus.count=0`，回退为 **只记录当前 1 个 CPU**（`uefi/session.c`），每 CPU 一个栈的 pool 也只按 1 个分配；本机 8 核，其他 CPU 后续无法找到栈/表项，启动会失败或挂死。
   - `usConfigLoad()` 枚举 `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` 句柄找 `us.toml`（`uefi/config.c`）。DXE 早期磁盘/分区/FAT 驱动未加载时找不到任何 SimpleFileSystem → 走默认配置（`uart type="acpi"`，此时 SPCR 也未安装 → 串口无输出；`descriptorBaseRVA` 未配置 → 后续无法原地改写，只能走较慢的异常路径）。
   - 即使 `LoadImage`/`GetMemoryMap` hook 本身可以安装，上述 CPU 列表/配置/串口已错，且 `usPayloadPlace` 写入的 `UsPayloadConfig` 只有 1 个 CPU 的映射。
3. **即使改造成 FFS `EFI_FV_FILETYPE_DRIVER` 并加 DXE_DEPEX**（例如等 ACPI Table Protocol + SimpleFileSystem 协议），理论上可延迟到 ACPI/文件系统就绪后运行，并赶在 BDS 加载 bootmgfw 前完成 hook；但这需要：
   - 重打包 PE 为 FFS 文件、加入 Depex section、重建嵌套 FV（P0/P1 的 GUIDed LZMA 外容器）、重算所有 FFS/FV/校验和；
   - 还需保证 dispatch 顺序在 `AcpiPlatform`/`CppcInitDxe` 安装运行时 MADT/ACPI 表之后（仅依赖标准 ACPI Table Protocol 不一定能保证，厂商驱动顺序需核对）；
   - 每次 Windows 新 build 都需要更新 undefshim/配置时，必须重新刷 BIOS 而不是替换 ESP 文件；
   - 它仍是 OS 侧内核内存 patch + EL1 向量接管，仍然有 HV/VBS/CI 兼容限制，不是“纯固件修复”。
4. **作者验证/文档化的路径**：README 明确要求 UEFI Shell：
   ```
   fsX:
   load -nc \undefshim_driver.efi
   fsY:
   \EFI\Microsoft\Boot\bootmgfw.efi
   ```
   `tests/deploy/startup.nsh` 也是循环 `load -nc` 后直接 chainload `bootmgfw.efi`；`tests/deploy/run24h2.sh` 用“ESP 第一启动（shell + startup.nsh 加载 driver 再 chainload），Windows 盘第二启动”的方式验证 24H2 安装。
5. **替代引导加载点**：EDK2 BDS 的 `Driver####`/`DriverOrder` 若本机固件支持，也可从 ESP 加载 `undefshim_driver.efi`（无需改 FV）；但本机厂商 BDS 是否支持 `Driver####` 未验证。最稳妥、已公开验证的是 **UEFI Shell（USB/ESP 上的 `BOOTAA64.EFI`）+ `startup.nsh` / 手动 `load -nc` + chainload `bootmgfw.efi`**，临时从启动菜单选择该 USB/ESP 即可，不必改 BIOS FV。

**建议**：不要把 undefshim 打进 SPI FV；把它和 `us.toml` 放在 ESP/USB，通过 UEFI Shell 在 bootmgfw 前加载。

---

## 4. 任务 4：Windows 11 23H2 / 24H2 / 25H2 / 26Hx 与 P0/P1

| 版本 | 构建号 | 是否要求 LRCPC | 在 P0/P1 BIOS 上预期 | 公开证据/备注 |
|---|---|---|---|---|
| Windows 10 22H2 | 19045 | 否 | **P0 已实测可启动进入系统** | `stages/ROADMAP.md`、`stages/P0/README.md` |
| Win11 22H2 | 22621 | 否（同 23H2 分支） | 预计可（未单独测） | 23H2 不需要 LRCPC；22H2 同内核基线 |
| **Win11 23H2** | **22631** | **否** | **高置信可启动（待本机 P0 上板确认）**；不加载 undefshim 也可 | undefshim issue #1 作者：“23h2不需要它”；6DammK9 在 TK630 上 23H2 只需 tablesfix（不需 undefshim）；`d920s10#7`（TK630 23H2） |
| **Win11 24H2** | **26100** | **是** | **P0 仍卡 logo**；需 undefshim 或不用 24H2 | issue #6；undefshim README；作者在 D920S10 + patch_bl + undefshim 跑通 24H2 |
| **Win11 25H2** | **26200** | **是（同 24H2 平台/服务分支）** | 预计与 24H2 相同：需 undefshim | Microsoft release info：25H2 基于 24H2 服务分支（enablement package 模式，26100→26200）；undefshim 面向 24H2+ |
| **Win11 26H2** | **26300** | **是（24H2+ 代际）** | 需 undefshim；公开真机评论称已进系统 | undefshim issue #1 评论（6DammK9，TK630）贴出 `rewrite: ntoskrnl holds 444` 日志并称进 26H2；WSL2/Hyper-V 不可用 |
| Win11 26H1 | 28000 | 未确认（新设备分支） | 不建议作为目标；未测试 | Microsoft release info：26H1 面向 2026 年初新设备，与 24H2/25H2 不同分支 |

说明：
- 23H2 对 Home/Pro 已过更新期（Microsoft release 页面标 End of updates；具体以授权版本为准），仅作为无 shim 的验证/临时方案；24H2/25H2 是当前仍受支持版本，需 undefshim。
- 本机尚未实测 23H2；上述“可启动”是基于“23H2 无 LRCPC 要求 + P0 已修 Win10 全部已确认阻塞项”的高置信推断。若 23H2 也卡 logo，见 §5。

---

## 5. 任务 5：若用户的 Win11 不是 24H2+，其它可能的卡 logo 原因排序与区分

### 5.1 若确认是 24H2/25H2/26H2（build ≥ 26100）

| 排名 | 可能原因 | 可能性 | 证据/机制 | 如何区分 |
|---|---|---|---|---|
| 1 | **CPU 缺 FEAT_LRCPC（`ldapr`）** | **极高（基本确定）** | issue #6 反汇编 `ntoskrnl+... ldapr`；`LRCPC=0`；undefshim 必需 | 查 build；UEFI Shell 加载 undefshim，串口应打印 `rewrite: ntoskrnl holds N` / `N in ntoskrnl` 并进系统；或换 23H2 验证 |
| 2 | VBS/HVCI/Hyper-V/WSL2 与 undefshim 冲突，或镜像默认启用 VBS | 中（若用过 undefshim 或镜像启用 VBS） | undefshim 作者：“以不兼容 hv/vbs 为前提设计”；hvaa64 起不来 | 离线/PE 查 `DeviceGuard` 注册表、`bcdedit /enum` hypervisorlaunchtype；关闭 VBS/HVCI/Hyper-V 重试；换纯净 23H2 |
| 3 | PPTT 畸形 / 重复 ACPI Processor ID / 256 CPU 设备 vs MADT 8 核 | 中低（若 Win11 24H2+ 校验更严；LRCPC 之后的次级问题） | `REPORT.md` §3.3、§3.6；P1-2 修 PPTT；Win10 可容忍但 24H2+ 不一定 | 等 P1 镜像（PPTT 修复）上板；对比 `plan`/串口日志停点 |
| 4 | 安装/镜像/BCD/显示驱动/基本显示驱动问题 | 低中 | 与 BIOS 无关；Windows 11 ARM64 一般用 UEFI GOP basic display；本机无 GPU 驱动 | 同一镜像换 23H2/另一台机/PE 启动；安全模式；查是否在 logo 后黑屏/无输出（串口/内核调试） |
| 5 | TPM 2.0/Secure Boot 安装要求 | 低（只影响安装/升级检查，不是 logo hang） | 本机 TPM ACPI 描述不完整（`REPORT.md` §3.7）；但 Win11 内核启动不强依赖 TPM | 看是否在安装器阶段报错，而不是已安装系统 boot 卡 logo；检查安装方式（bypass/预装 WIM） |
| 6 | 删除 PCCT 后 CPPC/PCC 不可用 | 低 | P0 已删 PCCT；Win10 正常；若 PCCT 畸形残留会蓝屏 `MEMORY_MANAGEMENT` 而非卡 logo | 确认 P0 镜像 SHA-256；`stages/P0/variants` 对比；不要恢复畸形 PCCT |
| 7 | GICv4/GICD Version=4、UART PNP0501 假 CRS、IORT2 等 ACPI 问题 | 低（Win10 已证不阻塞） | `REPORT.md` §3.4/§3.5/§3.12；公开 Windows 启动记录未修这些项也能启动 | 串口/内核调试；P1 合规修复后再测 |
| 8 | 缺 DBG2 | 不影响启动，仅影响 Windows 串口内核调试 | 本镜像有 SPCR（0x94080000，运行时由 AcpiPlatform 安装）但缺 DBG2 | 不是启动原因；如需 WinDbg 需补 DBG2（见 §6） |
| — | MPAM EL3 陷阱 | 在 P0 上已修；若刷回原镜像/未含 P0-1 的变体则 24H2+/Linux 会早期挂 | `stages/P0/README.md` P0-1；BL31 MPAM3_EL3=0x8000... | 确认在跑 P0；检查 `hi1620_P0.bin` SHA-256 |

### 5.2 若确认是 23H2（22631）或 22H2（22621）且仍卡 logo

此时 **LRCPC 不适用**，按可能性排序：

1. **镜像/VBS/HVCI/Hyper-V/BCD/驱动/显示问题**（最高，先排除）：关闭 VBS/HVCI/Hyper-V，换干净 23H2 镜像/换安装方式/看 BCD；确认不是把 24H2 的 install.wim 当成 23H2。
2. **PPTT/ACPI 严格校验（P1-2 等）**：Win10 可容忍的重复 Processor ID、`IS_THREAD`、rev1/flags 不匹配、L3 几何矛盾，Win11 可能更严格；等 P1 镜像测试，或临时用 P1 的 PPTT 修复候选。
3. **256 个 DSDT CPU 设备 vs 运行时 MADT 8 核 / PPTT 处理器数量不一致**：Windows 处理器枚举可能不一致；P1 只修 PPTT 重复 ID，若仍挂需评估 P2 裁剪 CPU 设备。
4. **Secure Boot/CI 与 undefshim（若误加载）**：23H2 不需要 undefshim；若同时加载了 undefshim/tablesfix，先去掉 undefshim 只保留 P0 ACPI 修复，排除干扰。
5. **P0 引入的回归（可能性低）**：P0 同一镜像 Win10 正常、Linux 也正常；可用 `variants/hi1620_P0_mpam_only.bin` / `hi1620_P0_acpi_only.bin` 二分，但注意 variants 本身缺另一部分修复。
6. **显示/GPU/基础显示驱动**：若串口/日志显示内核已启动而画面停 logo，考虑显示输出/分辨率切换；公开 D920S10 资料称用 GOP 分辨率调整，无 Win ARM64 GPU 驱动（2026 年 issue #5 提到新 GPU 驱动但不适用于此板）。

### 5.3 区分手段汇总

- **先查版本/构建号**：`winver`；或离线对 ISO 的 `install.wim` 执行 `dism /Get-WimInfo /WimFile:...`；或看 `C:\Windows\System32\ntoskrnl.exe` 文件版本；或离线注册表 `CurrentBuild`/`DisplayVersion`。22631=23H2，26100=24H2，26200=25H2，26300=26H2。
- **对照测试 23H2**：若有 23H2 镜像，P0 上直接启动；能进则基本坐实 24H2+ 的 LRCPC。
- **undefshim + 串口**：加载 undefshim 后，PL011 `0x94080000` 115200 8N1 应有里程碑日志；见 §6。
- **WinDbg/串口内核调试**：当前 BIOS 缺 DBG2，Windows 可能无法建立串口 KD 传输；公开 `dixyes/d920s10` 的 `tablesfix` 会补 DBG2+SPCR 用于调试。仅诊断时可加 DBG2（不要混入正式 P0/P1）；配置 `bcdedit /debug on` + 串口调试设置后抓取蓝屏/挂死点。
- **P1 镜像对比**：P1 修完 PPTT/IORT/ECAM/UART 后用同一 23H2 镜像复测，看是否变化。

---

## 6. 任务 6：给用户的具体下一步建议

按优先级：

### Step 0：先确认 Windows 11 build

- 在已安装系统里 `winver`；或对安装介质 `dism /Get-WimInfo /WimFile:<盘>:\sources\install.wim`；或检查 `ntoskrnl.exe` 文件版本。
- 记录当前 BIOS 镜像 SHA-256（P0 应为 `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818`）。

### 分支 A：如果是 24H2/25H2/26H2（26100/26200/26300）

1. **想立刻可用（不需要 shim）**：改用 **Windows 11 23H2（22631）**（或 Windows 10）。P0 已修 Win10 阻塞项，23H2 不要求 LRCPC；预期可直接启动（待实测）。注意 23H2 Home/Pro 已过更新期，长期用 24H2/25H2 + undefshim 更合适。
2. **保留 24H2/25H2：加载 undefshim**：
   - 构建：仓库无 Release，需要自行 `make`（需要 `clang`、`lld-link`、`llvm-objcopy` 等；确保 submodule 已拉取，产物 `build/undefshim_driver.efi`）。
   - 准备 ESP/USB（与 Windows 的 ESP 或单独 U 盘）：
     - 放 `undefshim_driver.efi`；
     - 放 `us.toml`（以仓库 `config/us.toml.d920s10` 为模板），至少：
       ```toml
       [uart]
       type = "pl011"
       baseAddr = 0x94080000
       width = 32
       clock = 200000000
       baud = 115200
       color = true
       [log]
       level = "debug"        # 或 "info"
       showLicenses = false
       [ldapr]
       imageInplaceRewrite = true
       el0InplaceRewrite = true
       driverInplaceRewrite = true
       [stats]
       enabled = true
       [kernel]
       descriptorBaseRVA = 0xE07368   # 24H2 内核；其他 build 见下
       [patch]
       dir = "usPatch"
       ```
       注：`config/us.toml.d920s10` 注释说该固件“无 SPCR/DBG2”，但**本镜像静态表含 SPCR（0x94080000，115200）且 AcpiPlatform 运行时会安装**；无论如何显式指定 PL011 最稳。若内核 build 与配置不匹配，日志会报 `descriptor base not located ... and none is configured`（此时仍可能靠异常路径启动，但慢）；用 `scripts/enumerate_sites.py` 或按日志调整 `descriptorBaseRVA`。
     - 可选 `usPatch/` 目录：若启用 Secure Boot/CI 且完整性检查报错，按 `docs/configuration.md` 生成 `no-ci-break-<build>.txt` 等 patch list（仓库 `config/usPatch/` 本身只有 `.gitignore`，list 不入库）。
   - 启动方式（二选一）：
     - UEFI Shell 手动：进入 shell → `fsX:`（放 driver 的卷）→ `load -nc \undefshim_driver.efi` → 切到 Windows ESP → `\EFI\Microsoft\Boot\bootmgfw.efi`；或
     - `startup.nsh` 自动（作者 `tests/deploy/startup.nsh`）：循环找 `undefshim_driver.efi` 后 `load -nc`，再找 `\EFI\Microsoft\Boot\bootmgfw.efi` chainload。把 UEFI Shell 作为该 USB/ESP 的 `\EFI\BOOT\BOOTAA64.EFI`（或从启动菜单选 USB），不刷 BIOS。
   - 串口抓日志：USB-TTL 接 UART0（PL011 `0x94080000`，115200 8N1，3.3V）；正常应看到：`undefshim ...`、`config: loaded`、`pool: ready`、`payload: ...`、`milestone: M2 setup`、`loadimage: hooked`、`gmm: armed`、`milestone: M4 setup`；启动 Windows 时：`gmm: winload leaf found`、`gmm: ntoskrnl found`、`plan: ...`、`milestone: M5 planned`、`milestone: M6.5 transfer done/armed`、`rewrite: ntoskrnl holds N`、`rewrite: N in ntoskrnl`、`milestone: M7 rewritten`。若停在某阶段，把完整串口日志保留给分析。
   - 兼容性注意：**关闭/不要启用 Secure Boot 的 CI 限制、VBS/HVCI、Hyper-V/WSL2**（undefshim 作者明确不兼容 HV/VBS）；每次 Windows 大版本/内核更新后可能需要更新 undefshim 或 `descriptorBaseRVA`。
3. **同时在后台继续 P1**：P1 的 PPTT/IORT/ECAM/UART/CPPC 内存类型修复按 `stages/ROADMAP.md` 推进；它们不解决 LRCPC，但能让 24H2+/23H2 的 ACPI 校验更干净。

### 分支 B：如果确认是 23H2 且仍卡 logo

1. 先排除 OS 侧：确认镜像是 22631 而不是 26100/26200；关闭 VBS/HVCI/Hyper-V；去掉任何 undefshim/tablesfix 叠加；用干净 23H2 镜像/换 U 盘/检查 BCD；尝试安全模式/基础显示。
2. 等/用 P1 镜像（PPTT 修复等）复测；观察是否由 ACPI 严格校验引起。
3. 抓 Windows 日志：
   - 当前 BIOS 缺 DBG2，Windows 串口内核调试可能不可用；诊断用临时镜像可参照公开 `dixyes/d920s10` `tablesfix` 增加 DBG2（仅调试，不改变 P0/P1 正式结论），再配 `bcdedit /debug on` 和串口设置，用 WinDbg 串口连接 PL011 0x94080000 115200。
   - 或用 P0 `variants/` 二分（mpam_only / acpi_only）判断是否 P0 某项副作用；但注意 P0 两项都已被证明为 Win10 所需。
4. 需要收集的日志/信息：
   - 镜像文件 SHA-256、BIOS 版本、`dmesg`（Linux 侧 P0/P1 回归确认）；
   - Windows build/edition、`bcdedit /enum all` 输出（hypervisorlaunchtype/debug/testsigning/nointegritychecks 等）、VBS/HVCI 状态；
   - undefshim 串口完整日志（含配置 dump、plan、rewrite 计数、trap/emu 统计）；
   - 若卡 logo：是“完全静止/转圈/自动重启/黑屏”及大概停留时间；是否可进安全模式；23H2 对照结果。

### 明确不要做

- 不要试图在 BIOS 里改 `ID_AA64ISAR1_EL1` 或通过 EL3 伪造 LRCPC；不可行且会误导 Windows 继续执行 `ldapr`。
- 不要把 `undefshim_driver.efi` 直接塞进 DXE FV 当普通 DXE 驱动（见 §3）；也不要在未验证前改 BIOS FV；不要把畸形 PCCT 恢复回去。
- 不要期望 P1 能修复 24H2 的 LRCPC 卡 logo。

---

## 7. 引用与本地证据

**公开来源**
- `dixyes/d920s10` issue #6（Windows 24H2+；`ID_AA64ISAR1_EL1=0x11001`、`ntoskrnl 0x140a5a1cc ldapr w9,[x8]`）：https://github.com/dixyes/d920s10/issues/6
- 调试博客：https://dixyes.dev/posts/2026/08/18/printf-kernel-debug/
- `dixyes/d920s10` issue #7（TK630 23H2 使用 tablesfix）：https://github.com/dixyes/d920s10/issues/7
- `dixyes/d920s10` Readme（tablesfix 细节：补 DBG2/SPCR、删 PCCT、RTC0 _HID、离线 DDRC、GOP 分辨率）：https://github.com/dixyes/d920s10
- `undefshim` 仓库：https://github.com/dixyes-digital-wastes/undefshim
  - Readme：https://github.com/dixyes-digital-wastes/undefshim/blob/latest/Readme.md
  - 配置文档：https://github.com/dixyes-digital-wastes/undefshim/blob/latest/docs/configuration.md
  - QEMU `cortex-a76-nolrcpc`：https://github.com/dixyes-digital-wastes/undefshim/blob/latest/docs/qemu.md
  - D920S10 配置：https://github.com/dixyes-digital-wastes/undefshim/blob/latest/config/us.toml.d920s10
  - 入口/机制：https://github.com/dixyes-digital-wastes/undefshim/blob/latest/uefi/driver.c 、`uefi/loadimage_hook.c`、`uefi/gmm_hook.c`、`uefi/acpi.c`、`uefi/config.c`、`uefi/payload_place.c`、`uefi/vamap.c`、`payload/emulate.c`、`payload/early.c`、`Makefile`
  - issue #1 评论（23H2 不需要它；26H2 真机日志；HV/VBS 不兼容）：https://github.com/dixyes-digital-wastes/undefshim/issues/1
- ARM 架构（FEAT_LRCPC 在 v8.2 可选、v8.3 必选）：https://support.arm.com/documentation/ddi0487/na/-Part-A-Arm-Architecture-Introduction-and-Overview/-Chapter-A2-A-profile-Architecture-Extensions/-A2-2-Armv8-A-architecture-extensions/-A2-2-4-The-Armv8-3-architecture-extension?lang=en
- Linux arm64 CPU feature registers 字段表：https://docs.kernel.org/arch/arm64/cpu-feature-registers.html
- Microsoft Windows 11 release information（构建号）：https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information

**本地证据/上下文**
- 原始镜像分析：`/home/user/workspace/hermes/2026-12-23_hi1620-bios-analysis/REPORT.md`
- 阶段路线图与 P0 上板结论：`stages/ROADMAP.md`、`stages/P0/README.md`
- 公开资料对照：`findings/REFERENCE.md`
- Linux 启动日志（8 核、LSE）：`/mnt/wd18T_resources/tmp/hi1620/dmesg.log`（第 166 行 LSE）
- ACPI 表证据：`evidence/acpi/SPCR.bin`（PL011 0x94080000、115200、IRQ141，长度 80 字节）
