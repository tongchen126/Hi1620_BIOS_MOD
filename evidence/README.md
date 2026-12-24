# Evidence / 提取产物目录（本地分析用，不随仓库分发）

本目录在原分析工作区包含从自有/已合法获取的 **Huawei D920S10 BIOS (`T100_2.0.0_B009`) 16 MiB dump** 中提取的产物：

- `acpi/*.bin`：ACPI 表二进制（FACS、FACP、GTDT、MCFG、SPCR、APIC、DSDT、IORT1、IORT2、PCCT、SSDT1、SSDT2）；
- `acpi/*.dsl`：`iasl` 反汇编的 DSDT/SSDT；
- `disasm/*.full.s`：AcpiPlatform×2、CppcInitDxe、AcpiPptt、AcpiTableDxe 的完整 AArch64 反汇编清单。

## 为什么仓库里没有这些文件

- 这些文件全部或部分源自华为专有 BIOS 固件/厂商 ACPI 表，**不适合随公开仓库再分发**；同时仓库也不包含任何原始或修复后的 16 MiB BIOS 镜像（`*.bin` 已由 `.gitignore` 排除）。
- 本仓库只公开**分析报告、补丁/重建脚本源码、SSDT ASL/AML 源码和独立验证记录**。要复现构建，需自备与你设备匹配的 16 MiB dump：

  - 原始镜像大小：`16,777,216` 字节
  - 原始镜像 SHA-256：`73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`
  - 版本字符串：`T100_2.0.0_B009` / `2019.09.05`

## 本地重新生成证据（可选）

拥有匹配 dump 的用户可以：

1. 用 `scripts/a64dis.py` 配合 Capstone 反汇编从 dump 解压/提取的 DXE PE；
2. 用 `stages/*/patches/` 中的脚本复现修复镜像并用 `stages/*/verify/` 中的报告交叉核对；
3. 用 ACPICA 工具（`iasl`/`acpiexec`）对提取的 DSDT/SSDT 做验证。

相关文件的精确偏移/结构在 `REPORT.md` 与各阶段 `README.md`/验证报告中有详细记录。
