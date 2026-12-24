# Hi1620/D920S10 P1-A ACPI Tables Fix Report

**Scope:** cumulative P1 ACPI table/namespace fixes on top of the verified P0 stage image
(`p0_input.bin`, SHA-256 `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818`).

**Result summary:** all functional ACPI fixes (IORT2 RC `id_count`, SSDT4 UART hide, SSDT4
ECAM PNP0C02 resource device), all file-payload preservation rules, file2 byte-identity,
nested FV 112-file preservation, FFS/FV/LZMA/ACPI checksums and `iasl`/`acpiexec`/LZMA
round-trip checks **PASS**. One explicitly requested invariant — **decompressed size
`0xa5c5c0` / nested FV length `0xa5c540`** — is **FAIL / necessarily changed** to
`0xa5c700` / `0xa5c680` because P0's nested FV has only `0x90` (144) bytes of trailing free
space while SSDT4 is `0x192` (402) bytes and the minimum 6-descriptor compressed variant
still exceeds 144 bytes. Details and proof are in §4.

Working directory (all deliverables here):
`/tmp/opencode/hi1620/fix_work/p1/acpi/`

Read-only inputs verified untouched:
- `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin` — SHA-256
  `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` (unchanged after runs)
- `/tmp/opencode/hi1620/hi1620` — never modified

## 0. Deliverables

| File | Size | SHA-256 |
|---|---:|---|
| `apply_acpi_tables_fix.py` | 42,307 | `0b528b05f93fe71d5d61bedaef6d4357e6d82ecaa00a3b38046f3436d2b1bcf8` |
| `fix_ssdt4.asl` | 3,926 | `aff60d64f60d8360d841cd7222d4dbdb0c983c1d469f5b5362d59b02c8b5fd80` |
| `fix_ssdt4.aml` | 402 (`0x192`) | `5d7d498c11cb8a3218d104360166b3f27a8455a97ed6410dddbbda58f61df553` |
| `p1_acpi_tables.bin` | 16,777,216 (`0x1000000`) | `1b59065dec04b115db8d92635f98fddd26a40bcc41274ca3e31446a2b1e580c8` |
| `ACPI_TABLES_FIX.md` | this report | — |

`verify/` contains the textual self-verification logs and small extracted tables (`bin_checks.txt`,
`ecam_descriptor_check.txt`, `iasl_compile_ssdt4.txt`, `iasl_disasm_ssdt4.txt`,
`acpiexec_before.log`, `acpiexec_after.log`, `acpiexec_load_only.log`,
`acpiexec_namespace.log`, `repro_build.log`).

Reproduction (defaults are `p0_input.bin` → `p1_acpi_tables.bin`, `fix_ssdt4.aml`):

```sh
cd /tmp/opencode/hi1620/fix_work/p1/acpi
python3 apply_acpi_tables_fix.py \
    --input ../p0_input.bin --output p1_acpi_tables.bin
```

The script also accepts positional `input output`, is deterministic (rerun to a new path
gives byte-identical output), refuses an existing output path (exit 1, existing file
unchanged), and refuses in-place input == output (exit 1, input unchanged). It never writes
to `p0_input.bin` or the original BIOS.

## 1. IORT2 RC `id_count` off-by-one fix (PASS)

IORT2 is file1 RAW section index 8 (nested section offset `0x4c1080`, raw size `0x594`,
payload `0x590` starting nested `0x4c1084`). Independent parse of the table:

- Header: signature `IORT`, length `0x590`, revision 0, checksum byte 9 `0xbf`, sum `= 0`.
- Offset 36: `NodeCount = 20` (`0x14`); offset 40: `NodeOffset = 0x34` (`52`); offset 44:
  reserved `0`.
- Node header layout verified: `type @0`, `length @1 (u16)`, `revision @3`, `identifier @4`,
  `mapping_count @8`, `mapping_offset @12`, node data at `+16`.
- RC node (type 2) is node index 1 at payload `0x4c`, length `0x9c`, mapping_count `6`,
  mapping_offset `0x24` → mapping base `0x70`; each IORT ID mapping is 20 bytes
  (`input_base +0`, `id_count +4`, `output_base +8`, `output_reference +12`, `flags +16`),
  6 × 20 = `0x78` bytes ending at `0xe8` = node end.

Patched fields (all `id_count` are 32-bit LE at mapping offset +4):

| map | mapping payload off | `input_base` | `id_count` old | `id_count` new | inclusive ID range after fix | `output_base` | `output_ref` | flags |
|---:|---:|---:|---:|---:|---|---:|---:|---:|
| 0 | `0x70` | `0x0` | `0x4000` | `0x3fff` | `0x0000..0x3fff` | `0x0` | `0x34` | 0 |
| 1 | `0x84` | `0x7b00` | `0x100` | `0xff` | `0x7b00..0x7bff` | `0x7b00` | `0x34` | 0 |
| 2 | `0x98` | `0x7a00` | `0x100` | `0xff` | `0x7a00..0x7aff` | `0x7a00` | `0x34` | 0 |
| 3 | `0xac` | `0x7800` | `0x200` | `0x1ff` | `0x7800..0x79ff` | `0x7800` | `0x34` | 0 |
| 4 | `0xc0` | `0x7c00` | `0x200` | `0x1ff` | `0x7c00..0x7dff` | `0x7c00` | `0x34` | 0 |
| 5 | `0xd4` | `0x7400` | `0x300` | `0x2ff` | `0x7400..0x76ff` | `0x7400` | `0x34` | 0 |

- `id_count` field byte offsets in IORT2 payload: `0x74`, `0x88`, `0x9c`, `0xb0`, `0xc4`, `0xd8`.
- Checksum byte 9 recomputed from `0xbf` to **`0xcb`**; sum over all `0x590` bytes = 0.
- Exactly 13 payload bytes changed: checksum byte `0x09` plus the two changed LE bytes of each
  of the 6 `id_count` fields (`0x74/75`, `0x88/89`, `0x9c/9d`, `0xb0/b1`, `0xc4/c5`, `0xd8/d9`);
  no other IORT2 field/byte changed.
- After patch all six inclusive ranges are pairwise disjoint; `0x7c00` belongs only to map 4,
  removing both Linux `conflicting mapping for input ID 0x7c00` / `applying workaround` messages.

## 2. SSDT4 content and namespace changes (PASS)

Source `fix_ssdt4.asl` compiled with ACPICA `iasl 20200925`:
`0 Errors, 0 Warnings, 0 Remarks, 0 Optimizations` → `fix_ssdt4.aml` 402 bytes.

Header: `SSDT`, length `0x192`, revision 2, checksum `0x96` (sum = 0), OEM ID `HUAWEI`,
OEM Table ID `D920FIX4`, OEM revision 1, creator `INTL 0x20200925`.

### 2a. Hide bogus `\_SB.UART` PNP0501

- DSDT defines `Scope (_SB) { Device (UART) { ... } }` → `\_SB.UART`; only `_HID = "PNP0501"`,
  `_UID = 0`, `_CCA = 1`, `_DSD`, bogus `_CRS` QWordMemory
  `0x00000003F00003F8-0x00000003F00003FF` + IRQ `0x1e4`. It has **no `_STA`** in DSDT,
  and UART is the only `PNP0501` device in DSDT.
- SSDT4 adds:
  ```asl
  External (\_SB.UART, DeviceObj)
  Scope (\_SB.UART) { Name (_STA, Zero) }
  ```
- After loading, `\_SB.UART._STA = 0`, so Linux/Windows skip the device; PNPACPI/8250_pnp
  no longer enumerate/probe the bogus `0x3f00003f8` serial port. Real console PL011 at
  `0x94080000` (`ttyAMA0`) is unaffected.
- Before-patch confirmation (acpiexec DSDT + SSDT3): `Evaluate \_SB.UART._STA` →
  `AE_NOT_FOUND`; UART subtree has 5 objects `_HID,_UID,_CCA,_DSD,_CRS` only.
  Caveat on wording: globally the DSDT has 328 Device objects but only 27 explicit `_STA`
  definitions (plus 4 `_STA` from P0 SSDT3); most devices rely on ACPI default-present.
  UART is the only pre-existing target device lacking `_STA`, and there is no pre-existing
  `\_SB.ECAM` / `ECAM` NameSeg anywhere in the nested FV. (If "only UART lacks `_STA`
  before" was intended globally over all 328 devices, that literal statement is not true;
  UART is not unique among non-`_STA` devices.)

### 2b. Reserve PCI ECAM regions with `\_SB.ECAM` (PNP0C02)

SSDT4 adds under `Scope (\_SB)`:

| ASL | Value |
|---|---|
| `Device (ECAM)` | new device, path `\_SB.ECAM`, no existing namespace collision |
| `_HID` | `"PNP0C02"` (standard motherboard resources / reserved resources) |
| `_UID` | `0` |
| `_STA` | `0x0F` (present, enabled, shown, functioning) |
| `_CRS` | ResourceTemplate buffer `0x116` (278) bytes = six 46-byte QWordMemory descriptors + EndTag |

Each descriptor: `QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable,
ReadWrite, Gr=0, Min, Max, Translation=0, Length, ..., AddressRangeMemory, TypeStatic)`.
ACPI binary descriptor fields verified both by AML parse and acpiexec `Resources \_SB.ECAM`:
`Resource Type=Memory Range`, `Write Protect=ReadWrite`, `Caching=NonCacheable`,
`Range Type=AddressRangeMemory`, `Translation=TypeStatic`, `Consumer/Producer=ResourceConsumer`,
`Address Decode=PosDecode`, `Min Relocatability=MinFixed`, `Max Relocatability=MaxFixed`,
`Granularity=0`, `Translation Offset=0`; flag bytes match DSDT UART's ResourceConsumer
QWordMemory template (`res_type=0x00, general_flags=0x0d, type_flags=0x01`).

Range derivation/verification (MCFG base `0xd0000000`, segment 0, bus `0x00..0xff`, 1 MiB/bus;
DSDT root bridges bus ranges; dmesg ECAM lines):

| Root bridge | DSDT bus range (length) | Derived ECAM range (length) | dmesg ECAM line | SSDT4 descriptor |
|---|---|---|---|---|
| PNP0A08:00 / PCI0 | `0x00-0x3f` (`0x40`) | `0xd0000000-0xd3ffffff` (`0x04000000`) | same | #0 `min=0xd0000000 max=0xd3ffffff len=0x4000000` |
| PNP0A08:01 / PCI1 | `0x7b-0x7b` (`0x1`) | `0xd7b00000-0xd7bfffff` (`0x00100000`) | same | #1 `min=0xd7b00000 max=0xd7bfffff len=0x100000` |
| PNP0A08:02 / PCI2 | `0x7a-0x7a` (`0x1`) | `0xd7a00000-0xd7afffff` (`0x00100000`) | same | #2 `min=0xd7a00000 max=0xd7afffff len=0x100000` |
| PNP0A08:03 / PCI3 | `0x78-0x79` (`0x2`) | `0xd7800000-0xd79fffff` (`0x00200000`) | same | #3 `min=0xd7800000 max=0xd79fffff len=0x200000` |
| PNP0A08:04 / PCI4 | `0x7c-0x7d` (`0x2`) | `0xd7c00000-0xd7dfffff` (`0x00200000`) | same | #4 `min=0xd7c00000 max=0xd7dfffff len=0x200000` |
| PNP0A08:05 / PCI5 | `0x74-0x76` (`0x3`) | `0xd7400000-0xd76fffff` (`0x00300000`) | same | #5 `min=0xd7400000 max=0xd76fffff len=0x300000` |

All six descriptors have `max - min + 1 == length`; the DSDT root-bridge PCI windows
(`PCI0 0xe0000000-0xeffeffff`, `PCI1 0x148800000-...`, etc.) do not overlap these ECAM ranges.
The set of six descriptors exactly equals the set of six derived/dmesg ranges, one-to-one.

**Why Linux `acpi_resource_consumer()` finds it (`resource_contains`):**
1. `pci_acpi_setup_ecam_mapping()` (Linux `drivers/pci/pci-acpi.c`) computes `cfgres` for each
   PNP0A08 root bridge from MCFG + root bus range, then calls
   `acpi_resource_consumer(&cfgres)`.
2. `acpi_resource_consumer()` calls `acpi_get_devices(NULL, acpi_res_consumer_cb, ...)`.
   ACPICA `acpi_ns_get_device_callback` walks all ACPI Device nodes, calls
   `acpi_ut_execute_STA`, and skips devices that are not present/functioning. Our ECAM device
   has `_STA = 0x0F` (also absent `_STA` would default to present, but explicit `0x0F` removes
   any ambiguity), so the callback is invoked.
3. `acpi_res_consumer_cb` calls `acpi_fetch_acpi_dev(handle)`. Linux ACPI scan creates
   `struct acpi_device` objects for namespace devices in its first pass
   (`acpi_bus_check_add`) before `acpi_bus_attach` enumerates/attaches PCI root handlers, so
   the ECAM device object exists when PCI root drivers query it; `PNP0C02` is in
   `acpi_pnp_device_ids` (case-insensitive match), so it is a normal present ACPI/PNP device.
4. `acpi_dev_consumes_res(adev, res)` evaluates `_CRS` via `acpi_dev_get_resources()` →
   `acpi_walk_resources()` → `acpi_dev_process_resource()`. Each QWordMemory AML descriptor
   (type `0x8A`, ACPI_RESOURCE_TYPE_ADDRESS64) is converted by
   `acpi_dev_resource_address_space()` → `acpi_resource_to_address64()` →
   `acpi_decode_space()`: `ACPI_MEMORY_RANGE` sets `res->flags = IORESOURCE_MEM` (+
   `IORESOURCE_MEM_WRITEABLE`), `ResourceConsumer` means translation offset is not added
   (`offset=0`), `MinFixed/MaxFixed` with nonzero length and `max>=min` avoids
   `IORESOURCE_DISABLED/IORESOURCE_UNSET`, and `res->start = min`, `res->end = max`.
5. `resource_contains(rentry->res, res)` checks same resource type (`IORESOURCE_MEM`), neither
   `IORESOURCE_UNSET`, and `rentry->start <= cfgres.start && rentry->end >= cfgres.end`.
   Our six ranges exactly satisfy this for PNP0A08:00..05. Therefore `acpi_resource_consumer`
   returns the `PNP0C02` device and Linux replaces the six
   `[Firmware Bug]: ECAM area ... not reserved in ACPI namespace` warnings with
   `ECAM area [mem ...] reserved by PNP0C02:00` (expected device name; UID 0).
6. PNP0C02 is a standard ACPI/Windows motherboard-resources ID; `_STA=0x0F` and the consumer
   memory descriptors are accepted by Windows ACPI/PNP resource enumeration; on Linux the PNP
   `system` driver can also reserve the six ranges as motherboard resources.

## 3. Binary layout, checksums and preservation (PASS)

### 3a. File1 (GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`, nested index 55)

| Item | P0 input | P1 output |
|---|---|---|
| Nested FFS offset | `0x4b6978` | `0x4b6978` (unchanged) |
| FFS size | `0xad76` (44,406) | **`0xaf0e` (44,814)** (+`0x198` = 408) |
| FFS header checksum | `0x6d` | **`0xd3`** |
| End | `0x4c16ee` | `0x4c1886` |
| RAW section count | 10 | **11** |
| Sections | FACS,FACP,GTDT,MCFG,SPCR,APIC,DSDT,IORT1,IORT2,SSDT3 | same 10 + SSDT4 |

Section layout in output file1 (all type `0x19`; nested absolute offsets):

| # | Signature | Nested offset | Raw size | Payload | Change vs P0 |
|---:|---|---:|---:|---:|---|
| 0 | FACS | `0x4b6990` | `0x164` | `0x160` | byte-identical |
| 1 | FACP | `0x4b6af4` | `0x224` | `0x220` | byte-identical |
| 2 | GTDT | `0x4b6d18` | `0x1a4` | `0x1a0` | byte-identical |
| 3 | MCFG | `0x4b6ebc` | `0x164` | `0x160` | byte-identical |
| 4 | SPCR | `0x4b7020` | `0x164` | `0x160` | byte-identical |
| 5 | APIC | `0x4b7184` | `0x29c4` | `0x29c0` | byte-identical |
| 6 | DSDT | `0x4b9b48` | `0x6d8a` | `0x6d86` | byte-identical |
| 7 | IORT1 | `0x4c08d4` | `0x7ac` | `0x7a8` | byte-identical |
| 8 | IORT2 | `0x4c1080` | `0x594` | `0x590` | only 6 `id_count` + checksum byte changed |
| 9 | SSDT3 | `0x4c1614` | `0xda` | `0xd6` | byte-identical (SHA-256 `45735389…43fb`) |
| — | 2-byte section alignment pad | `0x4c16ee` | 2 | — | `00 00` inserted between SSDT3 and SSDT4 |
| 10 | SSDT4 | **`0x4c16f0`** | **`0x196`** (406) | **`0x192`** (402) | new; payload `0x4c16f4..0x4c1886` = `fix_ssdt4.aml` |

- SSDT4 RAW section is at file-relative `+0xad78`, payload at file-relative `+0xad7c`.
- File1 FFS header size field updated at file+`0x14..0x16`; header checksum updated at file+`0x10`
  (fixed file checksum byte `0xaa`, state `0xf8`, type `0x02`, attr `0x00` preserved).

### 3b. File2 (GUID `bdd079a1-d3e7-4427-a21a-caae62838919`, nested index 59)

- Raw FFS bytes byte-identical to P0: SHA-256
  `54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d`.
- Size `0x1cbd6`, header checksum `0xd5`, 2 RAW sections only (SSDT1 `0xe64e`, SSDT2 `0xe56e`,
  both payloads byte-identical to P0; PCCT absent). Nested offset shifts `0x4d7238` →
  `0x4d73d0` (+`0x198`) because file1 grew.
- PCCT signature occurrences in output decompressed image/nested FV: **0**.

### 3c. Nested FV (112 FFS files) and prefix / LZMA container

Because SSDT4 exceeds P0 trailing free space, the nested FV was grown minimally to the next
`0x40` block boundary (see §4):

| Item | P0 input | P1 output |
|---|---|---|
| Prefix RAW section `0x00..0x7c` | `0x7c`/type `0x19`, `0x78` zero payload | byte-identical (same header/payload, nested FV still at `0x80`) |
| FV_IMAGE section header `@0x7c` | `44 c5 a5 17` (size `0xa5c544`, type `0x17`) | `84 c6 a5 17` (size `0xa5c684` = 4+`0xa5c680`) |
| Nested FV offset | `0x80` | `0x80` (unchanged) |
| Nested FV length / `FvLength` | `0xa5c540` | **`0xa5c680`** (+`0x140` = 320) |
| Block map (`@0x38`: count × `0x40`) | `0x29715 × 0x40` | `0x2971a × 0x40` |
| FV header checksum (`@0x32`) | `0x9990` (sum16=0) | **`0x984b`** (sum16=0) |
| Other FV header bytes | — | byte-identical (only header offsets `0x20,0x21,0x32,0x33,0x38` changed) |
| FFS files | 112, last end `0xa5c4b0`, free `0xa5c4b0..0xa5c540` = `0x90` `0xff` | 112, last end `0xa5c648`, free `0xa5c648..0xa5c680` = `0x38` `0xff` |
| Files changed (raw) | — | **only index 55 (file1)**; indices 56..111 shift +`0x198` (408), all raw bytes identical; index 59 = file2 raw identical |
| Decompressed size | `0xa5c5c0` (10,864,064) | **`0xa5c700`** (10,864,384) (+`0x140` = 320) |
| Decompressed SHA-256 | `ea7374a0…22155dc` | `49ed27bba6cb5a7f9c274a8b4683be2ab50b6fd1714de9a962988075ff6ca75f` |
| LZMA 13-byte header | `5d00000001c0c5a50000000000` | `5d0000000100c7a50000000000` (props `0x5d`, dict `0x01000000`, usize `0xa5c700`) |
| LZMA payload length | `0x18d95a` (1,628,506) | **`0x18d452`** (1,627,218; raw stream `0x18d445`) |
| LZMA payload SHA-256 | — | `b974182ab961d26cf3f762e9fb7e2df0792fda1fd3bf2a65cd7779d981718781` |

Outer container (outer FV `0x8a0000..0xb80000`, header/checksum unchanged valid):

| Item | P0 input | P1 output |
|---|---|---|
| Target outer FFS offset / GUID / type | `0x95eb38` / `93fd219e…d792` / `0x0b` | same offset/GUID/type, attr 0, state `0xf8`, fc byte `0xaa` |
| Outer FFS size | `0x18d98a` (1,628,554) | **`0x18d482`** (1,627,266; −1,288 vs P0 due LZMA compression) |
| Outer FFS header checksum | `0x47` | **`0x54`** |
| Outer FFS end | `0xaec4c2` | **`0xaebfba`** |
| GUIDed section `@0x95eb50` | size `0x18d972`, type `0x02`, GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf`, data offset `0x18`, attrs `1` | **size `0x18d46a`**; all other fields identical |
| LZMA payload `@0x95eb68` | `0x18d95a` | `0x18d452` |
| Outer FV tail after new FFS end | `0xaec4c2..0xb80000` all `0xff` | `0xaebfba..0xb80000` all `0xff` (`0x94046` = 606,278 bytes) |

### 3d. Diff scope vs `p0_input.bin`

- Bytes `0x000000..0x95eb47` are identical; bytes `0xaec4c2..0x1000000` are identical.
- All differing bytes lie inside the old target outer FFS region `0x95eb48..0xaec4c1`
  (1,621,994 differing bytes in 6,481 contiguous runs): FFS header checksum/size, GUIDed
  section size, recompressed LZMA payload, and `0xff` fill over the old payload tail
  `0xaebfba..0xaec4c2`. No bytes outside the outer FV (including BL31/FIP and all other outer
  FFS files, P0-1 MPAM stub included) changed.
- At the decompressed layer, only logical file1 content differs (IORT2 13 bytes + SSDT4
  section + 2-byte pad); plus the container metadata needed for the growth (FV_IMAGE section
  size at `0x7c..0x80`, nested FV `FvLength`/block count/checksum). All other 111 nested FFS
  files are byte-identical (file2 included).

## 4. Requested invariant mismatch: decompressed size `0xa5c5c0` (FAIL / unavoidable)

The task requested verification of `decompressed size 0xa5c5c0` and nested FV `112 files
preserved`. The 112 files are preserved, but **we cannot keep the decompressed size at
`0xa5c5c0` or the nested FV length at `0xa5c540`** without violating a more central
requirement (exact six-range ECAM `_CRS` and preservation of all existing payloads/file2):

- P0 nested FV trailing free space: `0xa5c4b0..0xa5c540` = **`0x90` = 144 bytes** (all `0xff`).
- File1 grows by: 2-byte 4-align pad + 4-byte RAW section header + `len(SSDT4)`.
  With `len(SSDT4)=0x192=402`, file1 grows `0x198=408` bytes (new file1 end `0x4c1886`,
  next-file aligned `0x4c1888`; old next file `0x4c16f0` → shift `0x198`), so the last nested
  file ends at `0xa5c4b0+0x198 = 0xa5c648`, exceeding old FV end `0xa5c540` by `0x108` bytes.
- Even the smallest alternative static SSDT4 containing the six exact `DWordMemory` ranges
  (26 bytes each instead of 46 bytes for `QWordMemory`) is 262–268 bytes (without/with
  `_UID`) plus pad+header → file1 growth 268–274, next-file shift 272 bytes, which still
  exceeds the 144-byte free space. A smaller table cannot represent six memory ranges without
  dropping descriptors
  or merging disjoint ranges (merging would not be "six exact ranges" and/or would reserve
  non-ECAM holes). Trimming existing section payload padding or removing the leading `0x7c`
  RAW section would violate "preserve all existing payloads byte-identical"/prefix layout and
  was rejected.
- Therefore `apply_acpi_tables_fix.py` grows the nested FV minimally to the next `0x40`
  block-aligned length: `align_up(0xa5c648, 0x40) = 0xa5c680` (+`0x140` = 320 bytes), giving
  decompressed size `0x80 + 0xa5c680 = 0xa5c700` (+320) and 0x38 bytes trailing `0xff`.
  It updates the nested FV `FvLength`/block count/header checksum, the FV_IMAGE section size,
  the LZMA uncompressed-size field, recompresses, and rebuilds the outer FFS/section/checksum.
  The outer FFS actually became 1,288 bytes smaller (better LZMA compression of the new
  bytes), so it still fits comfortably inside the outer FV (`0x94046` bytes tail free).
- **Verdict for this requested check: FAIL (expected `0xa5c5c0`, actual `0xa5c700`); nested FV
  length expected `0xa5c540`, actual `0xa5c680`.** Everything else in the task passes.
  Any merge/integration tooling that hard-codes `0xa5c5c0`/`0xa5c540` must be updated to use
  the new sizes or rebuild the nested FV as described.

## 5. Self-verification evidence

### 5a. `iasl` compile / disassemble

- `iasl 20200925` compile of `fix_ssdt4.asl`: `0 Errors, 0 Warnings, 0 Remarks,
  0 Optimizations`; output 402 bytes (`verify/iasl_compile_ssdt4.txt`).
- `iasl -d fix_ssdt4.aml`: parses/disassembles cleanly; ASL shows `Scope (\_SB.UART) {
  Name (_STA, Zero) }`, `Device (ECAM) { Name (_HID,"PNP0C02"); Name(_UID,Zero);
  Name(_STA,0x0F); Name(_CRS,...) }` with six `QWordMemory` entries (`verify/ssdt4.dsl`).

### 5b. `acpiexec` (ACPICA 20200925)

Before patch (DSDT + SSDT3, `verify/acpiexec_before.log`):
- 2 AML tables loaded, no namespace errors.
- `Evaluate \_SB.UART._STA` → **`AE_NOT_FOUND`** (no `_STA` in DSDT UART).
- `\_SB.UART._HID` = `"PNP0501"`; `\_SB.ECAM._HID` → `AE_NOT_FOUND` (no ECAM).

After patch (DSDT + SSDT3 + SSDT4, `verify/acpiexec_load_only.log`,
`verify/acpiexec_after.log`, `verify/acpiexec_namespace.log`):
- 3 tables loaded: DSDT 1566 objects/328 devices; SSDT3 5 objects; SSDT4 6 objects/1 device;
  namespace 1586 objects (+6), **no namespace/load errors**, load-only log ends
  `ACPI: No outstanding allocations`.
- `\_SB.UART._STA` = **`0`**; `\_SB.UART._HID` = `"PNP0501"`; UART namespace has 6 nodes
  (+`_STA`).
- `\_SB.ECAM._HID` = **`"PNP0C02"`**; `_UID` = **`0`**; `_STA` = **`0x0F`**; ECAM namespace
  has `_HID,_UID,_STA,_CRS`; `_CRS` Buffer length `0x116` (278) bytes.
- `Resources \_SB.ECAM` dumps 6 × `64-Bit QWORD Address Space Resource` + EndTag with the
  exact min/max/length and all flags listed in §2b (verified against `fix_ssdt4.aml`
  descriptor parse in `verify/ecam_descriptor_check.txt`).
- P0 fixes intact after adding SSDT4:
  `\_SB.I2C4.RTC0._HID` = `"DIXY0001"`, `_CID` = `["RX8900"]`, `_STA` = `0x0F`;
  `\_SB.DDR0._STA` = `\_SB.DDR1._STA` = `\_SB.DDR2._STA` = `\_SB.DDR3._STA` = `0`.
- Note: `acpiexec_after.log`/`acpiexec_namespace.log` show a debugger
  `utcache/uttrack ... Outstanding cache allocations` notice after evaluating string/package
  objects; this is an acpiexec debugger object-cache artifact (also present in P0's
  `verify_rev2_bin` logs), not an ACPI namespace/table error. The load-only run and every
  `_CRS`/integer evaluation show no namespace errors. `_SRS` evaluation reports
  `AE_NOT_FOUND` because no `_SRS` method exists (normal).

### 5c. LZMA round-trip (Python + xz + EDK2 decoder)

Payload extracted from output at `0x95eb68..0xaebfba` (1,627,218 bytes; header
`5d0000000100c7a50000000000`):
- Python `lzma.decompress(FORMAT_ALONE)` → `0xa5c700` bytes, SHA-256
  `49ed27bb…ca75f`; matches expected new decompressed buffer.
- Python raw `LZMADecompressor(FORMAT_RAW, FILTER_LZMA1, lc=3,lp=0,pb=2,dict=0x1000000)` →
  `0xa5c700`, `eof=True`, `unused_data=0`, `needs_input=False`.
- `xz -dc` (XZ Utils 5.4.1) → `rc=0`, 10,864,384 bytes, identical SHA-256.
- EDK2 `LzmaDecode` prebuilt harnesses (`stable201903`, `stable201911`, `stable202102`,
  plus freshly built `test_lzma_own`): `res=0`, `status=1` (`FINISHED_WITH_MARK`),
  `destLen=0xa5c700`, all input consumed (`in_avail=0`), FNV1a
  `0x840b436571a2c618` (matches Python computed FNV1a). With `LZMA_FINISH_ANY`:
  `status=2` (`NOT_FINISHED`), stops at declared size leaving 6-byte EOS marker
  (`srcLen=0x18d43f`), as expected.

### 5d. Script safety/determinism

- Rerun to a new output path (`verify/repro_flag.bin`, positional form tested too) produced
  byte-identical file with SHA-256 `1b59065d…e580c8`; temp files removed.
- Existing-output refusal: running with `--output p1_acpi_tables.bin` exited 1 with
  `ERROR: refusing to overwrite existing output`; existing output SHA-256 unchanged.
- In-place refusal: running with input `../p0_input.bin` and output `../p0_input.bin` exited 1
  with `ERROR: refusing to modify input in place`; `p0_input.bin` SHA-256 unchanged
  `72ec6a2c…497818`.

## 6. Caveats / expected Linux dmesg changes

- **ECAM `[Firmware Bug]` lines:** all six
  `acpi PNP0A08:00..05: [Firmware Bug]: ECAM area [mem ...] not reserved in ACPI namespace`
  messages are expected to disappear, replaced by
  `acpi PNP0A08:0x: ECAM area [mem ...] reserved by PNP0C02:00`. The PNPACPI device count may
  stay `found 1 devices` (previously the bogus UART PNP0501, now the ECAM PNP0C02
  resource device) or change; on Linux the PNP `system` driver can reserve the ECAM ranges as
  motherboard resources. `PNP0C02` is a standard Windows/Linux motherboard-resources ID.
  No boot test was performed; if a downstream kernel expects ECAM reserved before PCI host
  enumeration, Linux `acpi_bus_scan` creates all `acpi_device` objects in pass 1 before PCI
  root handlers query `acpi_resource_consumer`, so the lookup should succeed.
- **IORT2 messages:** the two `ACPI: IORT: [Firmware Bug]: ... conflicting mapping for input
  ID 0x7c00` and `applying workaround` pairs are expected to disappear; identity mappings and
  all other IORT2 fields are unchanged.
- **UART:** expected `PNP0501:00` ACPI device / 8250_pnp probe against
  `0x00000003f00003f8` and IRQ 0x1e4 to disappear (`\_SB.UART._STA=0`); real PL011 console
  `ttyAMA0` at `0x94080000` is unchanged. Windows ACPI skips non-present UART too.
- **Container size caveat:** see §4 — output decompressed buffer is `0xa5c700` (not
  `0xa5c5c0`), nested FV is `0xa5c680` (not `0xa5c540`), FV_IMAGE section size is `0xa5c684`,
  LZMA header/uncompressed size is `0xa5c700`. Outer image remains 16 MiB and valid; P0
  ACPI fixes, PCCT removal, SSDT3, BL31 MPAM patch and all other bytes outside the target
  outer FFS are preserved.
- **Out of scope (not touched):** no TPM/GTDT/FACS/CPPC/PPTT changes, no UART `_CRS`
  rewrite, no new devices beyond `ECAM`; DSDT and SSDT1/SSDT2/SSDT3 payloads unchanged.
