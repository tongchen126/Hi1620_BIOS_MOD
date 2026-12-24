# P1-1 — CppcInitDxe CPPC/PCC SRAM Memory-Type Fix

**Date:** 2026-12-23 (HKT)
**Scope:** Static binary patch and verification only. No hardware, Linux, or Windows runtime boot was performed.

## Deliverables

| File | SHA-256 | Notes |
|------|---------|-------|
| `/tmp/opencode/hi1620/fix_work/p1/cppc/apply_cppc_mem_fix.py` | `241577f233f597df8ab5f17af8138d10c5e570c0ed20e7ba2800b06ec9dc0094` | Patch/rebuild/verify script; refuses input == output and existing output |
| `/tmp/opencode/hi1620/fix_work/p1/cppc/p1_cppc_mem.bin` | `99cb9871db691d54dc50feffb26a1c5373e586a875f2dd15cd342db0703f7b7e` | 16,777,216-byte patched image |
| `/tmp/opencode/hi1620/fix_work/p1/cppc/CPPC_MEM_FIX.md` | — | This report |

Usage:

```bash
python3 apply_cppc_mem_fix.py /tmp/opencode/hi1620/fix_work/p1/p0_input.bin \
        /tmp/opencode/hi1620/fix_work/p1/cppc/p1_cppc_mem.bin
```

### Read-only inputs / untouched hashes

| File | SHA-256 | Result |
|------|---------|--------|
| `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin` | `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` | Unchanged |
| `/tmp/opencode/hi1620/fix_work/original.bin` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` | Unchanged |
| `/mnt/wd18T_resources/tmp/hi1620/hi1620` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` | Unchanged |

## Verdict

**PASS (static).** Exactly one 4-byte AArch64 instruction inside `CppcInitDxe` was changed:

```text
PE offset 0xd44:  e1 03 00 2a  (mov w1, w0)  ->  41 01 80 52  (mov w1, #0xa)
```

`w1` is the `MemoryType` argument to `gBS->AllocatePages`. It changes from `EfiLoaderData` (`2`) to `EfiACPIMemoryNVS` (`0xA`). `AllocateAddress` (`w0 = 2`), page count (`x2 = 0x10` = 16 × 4 KiB = 64 KiB), base pointer (`x3 = &base` with `base = 0x44000000`), and the preceding `RemoveMemorySpace`/`AddMemorySpace` calls are unchanged. No later memory-type/attribute retype exists in the module path.

## 1. Target location

- Outer FV: offset `0x8a0000`, length `0x2e0000` (ends `0xb80000`), header/checksum valid and unchanged.
- Outer FFS file at `0x95eb38`, GUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`, type `0x0b` (FV_IMAGE), single GUIDed LZMA section GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf`, data offset `0x18`, attributes `0x0001`.
- LZMA payload offset `0x95eb68`; header `5d00000001c0c5a50000000000`; decompressed buffer length `0xa5c5c0` = `0x80`-byte prefix + nested FV length `0xa5c540` at decompressed offset `0x80`.
- Nested FV: 112 FFS files, all headers/checksums valid, trailing `0xff` free space `0xa5c4b0..0xa5c540`.

### CppcInitDxe FFS file

| Field | Value |
|-------|-------|
| GUID | `5f5439b1-0526-4eef-9be3-a77f95a91ced` |
| Separate same-prefix driver (untouched) | `5f5439b1-0526-4ffc-9be3-a77f95a91ced` (index 60, size `0x57e0`) — not the CPPC driver |
| Nested FV index / offset / size | 58 / `0x4cef68` / `0x82d0` (33,488 bytes) |
| FFS header (unchanged) | `b139545f2605ef4e9be3a77f95a91ced b7 aa 07 00 d0 82 00 f8` |
| Section 0 | file+`0x18`, size `0x16`, type `0x13` |
| Section 1 | file+`0x30`, size `0x8284`, type `0x10` (PE32) — PE payload at file+`0x34`, length `0x8280` |
| Section 2 | file+`0x82b4`, size `0x1c`, type `0x15` (UI string `CppcInit`) |

PE32+ AArch64 details: PE header at `0x80`, 3 sections `.text` (`va=0x240, raw=0x240, size=0x7d40`), `.data`, `.reloc`; entry RVA `0x288`; PE checksum field `0x0`; security data directory empty; 193 base relocations, none covering `0xd44..0xd47`. Because `.text` VA equals raw offset, file offset `0xd44` is both PE file offset and RVA.

## 2. Exact instruction change (Capstone 5.0.7 decode)

Before (`p0_input.bin`):

```text
00000d2c: 60090058  ldr  x0, #0xe58          ; global -> gBS
00000d30: 020280d2  mov  x2, #0x10           ; Pages = 16
00000d34: 000040f9  ldr  x0, [x0]            ; gBS
00000d38: a3a30091  add  x3, x29, #0x28      ; &base (base at [x29+0x28])
00000d3c: 041440f9  ldr  x4, [x0, #0x28]     ; gBS->AllocatePages
00000d40: 40008052  mov  w0, #2              ; Type = AllocateAddress
00000d44: e103002a  mov  w1, w0              ; MemoryType = 2 (EfiLoaderData)
00000d48: 80003fd6  blr  x4                  ; AllocatePages(2, 2, 0x10, &0x44000000)
```

After (`p1_cppc_mem.bin`):

```text
00000d2c: 60090058  ldr  x0, #0xe58
00000d30: 020280d2  mov  x2, #0x10
00000d34: 000040f9  ldr  x0, [x0]
00000d38: a3a30091  add  x3, x29, #0x28
00000d3c: 041440f9  ldr  x4, [x0, #0x28]
00000d40: 40008052  mov  w0, #2              ; Type = AllocateAddress (unchanged)
00000d44: 41018052  mov  w1, #0xa            ; MemoryType = 0xA (EfiACPIMemoryNVS)
00000d48: 80003fd6  blr  x4                  ; AllocatePages(2, 0xA, 0x10, &0x44000000)
```

Encoding check: `movz w1, #0xa` = `0x52800141` -> little-endian bytes `41 01 80 52`; it zero-extends `w1` into `x1` just like the old `mov w1, w0`. No branch in the PE targets `0xd44`; it is executed by fallthrough from `0xd40`. PE hash changed only by these 4 bytes (PE SHA-256 `d7bef70f...9820a9` -> `57d8dbb2...f762a`); PE checksum field remains 0.

### Surrounding memory setup (unchanged)

- `0xc90–0xca4`: `gDS->RemoveMemorySpace(0x44000000, 0x10000)` via `[gDS+0x30]`.
- `0xcdc–0xcf4`: `gDS->AddMemorySpace(GcdMemoryType=2 SystemMemory, Base=0x44000000, Length=0x10000, Capabilities=0x8000000000000001)` via `[gDS+0x18]`.
  - `0xcec`: `mov w0, #2`; `0xcf0`: `mov x3, #-0x7fffffffffffffff` = `0x8000000000000001` = `EFI_MEMORY_UC | EFI_MEMORY_RUNTIME`; `0xcf4`: `blr x4`. Both instructions unchanged.
- After allocation, `0xd84` zeroes 0x44000000..0x4400ffff, `0xd90–0xda0` writes `0x44000000` to SoC register `0x200a0f80330`, `0xdec` calls the CPPC SRAM initializer at `0x698`, and `0xdf4` installs ACPI tables from file 2. No `gDS->SetMemorySpaceAttributes` (offset `0x28`) call exists in this driver; no later memory-type change occurs.
- `0xab0` handles `PCCT` tables (would patch `+0x38` = `0x44000000`, `+0x40` = `0x10000`) and `SSDT` selection; with P0's PCCT removal this path only encounters SSDTs.

## 3. Why `EfiACPIMemoryNVS` and why keep `UC|RUNTIME`

- UEFI memory types: `EfiLoaderData = 2` is normal loader/boot-time data that is reclaimable by the OS after `ExitBootServices()`; `EfiACPIMemoryNVS = 0xA` is firmware-reserved ACPI NVS memory that the OS must preserve. `EfiACPIReclaimMemory (9)` was not chosen because it is explicitly reclaimable after ACPI table parsing; the CPPC shared SRAM must remain intact.
- `EfiACPIMemoryNVS` with `EFI_MEMORY_UC | EFI_MEMORY_RUNTIME` (`0x8000000000000001`) is consistent and spec-valid:
  - EDK2 `CoreConvertSpace(GCD_ADD_MEMORY_OPERATION)` always ORs `EFI_MEMORY_RUNTIME` into `Entry->Capabilities` for added memory; `CoreAddMemorySpace` then calls `CoreAddMemoryDescriptor(EfiConventionalMemory, ..., Capabilities)`, so the memory-map entry already inherits `UC|RUNTIME`.
  - `CoreInternalAllocatePages` accepts `EfiACPIMemoryNVS` (only conventional/persistent/out-of-range types are rejected). On AArch64, `RUNTIME_PAGE_ALLOCATION_GRANULARITY = 0x10000` (EDK2 `MdePkg/Include/AArch64/ProcessorBind.h`), so `EfiACPIMemoryNVS` requires 64 KiB alignment. `0x44000000 & 0xffff == 0`, and 16 × 4 KiB pages = `0x10000` is already a multiple of 64 KiB; the page count remains `0x10` (not rounded or changed). The existing conventional range is exactly `0x44000000..0x4400ffff`, so `CoreConvertPages` converts the whole range to NVS.
  - `CoreGetMemoryMap` emits `Type = EfiACPIMemoryNVS` and preserves the entry attribute `UC|RUNTIME`; it has no conflict with `EfiACPIMemoryNVS`. `InstallMemoryAttributesTableOnMemoryAllocation` only reacts to runtime code/data types; `ApplyMemoryProtectionPolicy` does not reject NVS.
- Changing the `AddMemorySpace` capabilities was deliberately avoided:
  - Dropping `EFI_MEMORY_RUNTIME` is ineffective (GCD adds it automatically).
  - Changing `UC` to `WB` or omitting it would require patching another 64-bit constant at `0xcf0` and would change the cacheability contract of SRAM shared with firmware. Keeping the firmware's original `UC|RUNTIME` is the minimal, least-risky, spec-valid change and keeps the EFI cacheability attribute unchanged (important for `acpi_os_ioremap` and any OS mapping of the shared region).

### EDK2 source basis (static, matching DxeCore 2019-era build)

Inspected EDK2 `edk2-stable201903` sources (strings in `DxeCore_d6a2cb7f` reference this tree): `MdeModulePkg/Core/Dxe/Mem/Page.c` (`CoreInternalAllocatePages`, `CoreConvertPagesEx`, `CoreGetMemoryMap`), `MdeModulePkg/Core/Dxe/Gcd/Gcd.c` (`CoreAddMemorySpace`, `CoreConvertSpace`), and `MdePkg/Include/AArch64/ProcessorBind.h`; values cross-checked against the DxeCore PE constants. This is static source/ABI confirmation, not runtime execution.

## 4. Container rebuild and verification

### Size/checksum changes

| Item | Input P0 | Output P1 |
|------|----------|-----------|
| Outer FV header | valid, unchanged (word sum 0) | valid, byte-identical |
| Target outer FFS offset | `0x95eb38` | `0x95eb38` (unchanged) |
| Target outer FFS size | `0x18d98a` | `0x18d69e` |
| Target FFS header checksum byte | `0x47` | `0x36` |
| FFS header bytes changed | — | `0x10: 47→36`, `0x14: 8a→9e`, `0x15: d9→d6` only; GUID/type/attr/state/0xAA marker/checksum valid |
| GUIDed section size | `0x18d972` | `0x18d686` |
| LZMA payload length | `0x18d95a` (raw stream `0x18d94d`) | `0x18d66e` (raw stream `0x18d661`) |
| LZMA payload SHA-256 | `9188e8983e4aae90efbc590e97b4b96dcb4bd5d12adf274a202efc3da2bd37ec` | `6c3f69f6e94261232c33eff9f42d7d512c5a21635fda7d7e8a8e6d0f7223431e` |
| Decompressed SHA-256 | `ea7374a067cf98b1c7e069613a445379e2eae1b2e65adcd15a6ddf18c22155dc` | `e64f6c3bbf6f975e73725ec40bd9d8b52ca2d37d811bdf796878169c81e59c1f` |
| Nested FV SHA-256 | `ef0aa4395c0087743bae0d2199f637e98665b27b2c690f992623db329061d1e2` | `9621609e4cdd72499adc1ee2018f5c7a7a57bc3f9c08420d8cb7cda66c218309` |
| Outer FFS end | `0xaec4c2` | `0xaec1d6` |
| Tail to `0xb80000` | all `0xff`, unchanged header | all `0xff` from new end; 2 alignment bytes + `0x93e28` free bytes |

The 13-byte LZMA header `5d00000001c0c5a50000000000` (lc=3, lp=0, pb=2, dict=`0x01000000`, uncompressed size=`0xa5c5c0`) is identical. Recompressing the unmodified decompressed input with the script's raw LZMA1 settings reproduced the input payload byte-for-byte; a second run of the script produced a byte-identical output (`99cb9871...`). Compression uses Python `lzma`/liblzma 5.4.1 with the same filters as the P0 rebuild.

Independent decoders on the new payload:

- Python `lzma.decompress(FORMAT_ALONE)` and raw `FILTER_LZMA1` round-trip: OK, length `0xa5c5c0`, SHA-256 `e64f6c3b...e59c1f`.
- `xz -dc`: rc 0, length `0xa5c5c0`, same SHA-256.
- EDK2 `LzmaDecode` (`test_lzma_own`, stable202102 harness): `res=0 status=1` (`LZMA_STATUS_FINISHED_WITH_MARK`), `destLen=0xa5c5c0`, `srcLen=0x18d661`, `in_avail=0`.

### Diff scope

- **Decompressed buffer:** 4 changed bytes only, at `0x4cfd60..0x4cfd63` (decompressed absolute), corresponding to nested FV `0x4cfce0..0x4cfce3` = CppcInitDxe raw file offset `0xd78..0xd7b` = PE offset `0xd44..0xd47`.
- **Nested FV:** 111 of 112 FFS files are byte-identical to `p0_input.bin`; every file offset, size, GUID, type, attribute, state, and header is identical (including the second `5f5439b1-...4ffc` driver). The only changed file is CppcInitDxe index 58, 4 bytes.
- **Full 16 MiB image:** 1,065,855 changed bytes in 4,062 contiguous ranges, all in `0x95eb48..0xaec4c1` (target outer FFS at `0x95eb38`, including its recompressed LZMA payload); zero changes outside the outer FV. In particular bytes `0x000000..0x8a0000` and `0xb80000..0xffffff` are byte-identical to P0.
- **Outer FV:** header unchanged; files before target unchanged; target FFS header/section header checksums valid; new tail all `0xff`.
- Output PE checksum field remains 0; no relocation references the patched instruction; FFS file header unchanged (same size, same header checksum `0xb7` for CppcInitDxe).

### P0 repairs preserved (verified in output)

- **PCCT absent:** 0 occurrences of `PCCT` in the decompressed output buffer and 0 in the nested FV.
- **ACPI file 1** `7e374e25-8e01-4fee-87f2-390c23c606cd` (nested `0x4b6978`, size `0xad76`, SHA-256 `901fad80...fed7d6`): byte-identical to P0 input; 10 RAW sections; first 9 unchanged; section 9 SSDT3 section size `0xda`, payload `0xd6` (214 bytes), SHA-256 `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb`, checksum 0, OEM ID `HUAWEI`, table ID `D920FIX `, rev 1. DSDT section 6 unchanged (SHA-256 `88a1a0f0...dbf954`).
- **ACPI file 2** `bdd079a1-d3e7-4427-a21a-caae62838919` (nested `0x4d7238`, size `0x1cbd6`, SHA-256 `54f9a252...0245d`): byte-identical to P0 input; 2 RAW sections only:
  - SSDT1: section `0xe64e`, payload `0xe64a` (58,954 bytes), SHA-256 `20625f00...83999f4`, checksum 0, OEM rev `0x18`.
  - SSDT2: section `0xe56e`, payload `0xe56a` (58,730 bytes), SHA-256 `65720b3a...3dcb101`, checksum 0, OEM rev `0x20`.
- **BL31 MPAM patch:** output bytes outside the outer FV are byte-identical to P0 input. BL31 region `0xba314c..0xbb1eb4` SHA-256 `c092c245549f0fe74d1f8168e2c7c3f3b83f65e51b3d7810978f3ee2b023ba8f` equals P0 input (original SHA `788dfdd9...264e8e`); patched bytes at `0xba314c` `543b0094`, `0xba32e4` `ee3a0094`, and 24-byte stub at `0xbb1e9c` `000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6` are intact.

## 5. Expected OS / memory-map effect (static reasoning)

Final EFI memory-map descriptor for `0x44000000..0x4400ffff` (assuming the allocation succeeds as analyzed):

| Field | Before | After |
|-------|--------|-------|
| Type | `EfiLoaderData` (2) | `EfiACPIMemoryNVS` (10) |
| Physical range | `0x44000000..0x4400ffff`, 16 pages | same |
| Attribute | `EFI_MEMORY_UC | EFI_MEMORY_RUNTIME` (`0x8000000000000001`) | same |

### Linux

- EFI memory map (`/sys/firmware/efi/memmap`, `efi_mem_type`): reports `EFI_ACPI_MEMORY_NVS` (reserved ACPI NVS) instead of `EFI_LOADER_DATA`. It is no longer classified as a reclaimable loader/boot-services region.
- `drivers/firmware/efi/efi-init.c` (`reserve_regions`, checked against Linux v5.10/v5.15/v6.1/v6.6):
  - `is_memory(md)` requires `EFI_MEMORY_WB|WT|WC`. Because the region's attribute is `UC` only, it was already not added to `memblock.memory` as normal RAM; with `EfiACPIMemoryNVS` it remains excluded from usable normal RAM. It does not become an allocator-usable normal-RAM range/hole; the EFI memmap now explicitly labels it reserved NVS. (Even if cacheability were WB, `EfiACPIMemoryNVS` is absent from `is_usable_memory()` and would be marked NOMAP, whereas `EfiLoaderData` is in the usable set.)
  - No later Linux page-allocator reuse or memblock normal-RAM conversion is possible from this descriptor; the 64 KiB CPPC shared SRAM is retained.
- If any ACPI consumer maps the region through `acpi_os_ioremap()` (e.g., a future PCC mailbox mapping), the `EfiLoaderData` branch treats loader/conventional memory specially (kernel-memory warning/refusal in newer kernels); the `EfiACPIMemoryNVS` default branch reads the `UC` attribute and maps with `PROT_DEVICE_nGnRnE`, matching the firmware's non-cacheable shared-memory declaration. With P0 PCCT removed, the Linux PCC driver does not probe a channel, so this is a latent compatibility improvement rather than a currently exercised path.
- No CPPC table/SSDT content changed; the region's initialization and register write are unchanged.

### Windows

- `EfiLoaderData` is boot/loader data that Windows may treat as reclaimable/available after `ExitBootServices()`; reuse or remapping of `0x44000000` can corrupt CPPC/PCC SRAM contents or conflict with firmware/OS accesses.
- `EfiACPIMemoryNVS` is firmware-reserved ACPI NVS memory; Windows preserves it as reserved memory instead of returning it to the general page allocator. Attributes are unchanged (`UC|RUNTIME`), so no new cacheability/attribute transition is introduced. Combined with P0's PCCT removal, the region is no longer exposed as ordinary reusable RAM.

## 6. Caveats / unverified items (adversarial self-check)

- **Static only:** No D920S10 hardware boot, Linux boot/dmesg, Windows boot/bugcheck test, or UEFI memory-map dump was performed. The exact Windows behavior and absence of Windows bugchecks are inferred from UEFI memory-type/attribute semantics and external D920S10 reports, not measured here.
- **EDK2 code-path verification is source/ABI static:** EDK2 201903 `CoreInternalAllocatePages`, GCD, and `CoreGetMemoryMap` logic was checked against the matching DxeCore strings/constants and AArch64 granularity header; runtime firmware execution was not traced. The allocation returns `EFI_SUCCESS` only if the existing `AddMemorySpace` succeeds and the `0x44000000` range is one contiguous conventional entry; these preconditions were true before and are unchanged by this patch.
- **`EfiACPIMemoryNVS` + `UC|RUNTIME`:** Spec-consistent and accepted by EDK2 source; Linux/Windows acceptance is inferred from the UEFI specification and inspected Linux source, not executed on Windows. If platform firmware actually requires write-back mapping, this patch intentionally preserves the original `UC` attribute and does not change cacheability.
- **P0 scope:** This P1 fix does not restore or fix PCCT (it remains absent), nor change SSDT selection/`_CPC` content, MADT/PPTT, or other P1 items. If PCCT were reintroduced later, its other malformed fields (Reserved/PlatformInterrupt/GAS access width) would still need separate treatment.
- **Reproducibility dependency:** `apply_cppc_mem_fix.py` requires Python `capstone` and uses the host's liblzma (5.4.1) with the P0 raw LZMA1 settings; it explicitly verifies that those settings reproduce the input P0 payload byte-for-byte before rebuilding. Refusal cases were tested: existing output path (no overwrite), and input == output (no in-place write) both exit nonzero without changing targets. A second run to a fresh path produced a byte-identical `p1_cppc_mem.bin`.
- **No runtime proof:** All statements about memory-map output, memblock reservation, and OS reuse are static analysis/expected behavior; only byte-level, structural, checksum, disassembly, and decoder checks were executed.
