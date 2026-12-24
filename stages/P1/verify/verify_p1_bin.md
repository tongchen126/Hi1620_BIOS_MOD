# Independent Binary Verification — Hi1620/D920S10 BIOS P1 (Cumulative on P0)

Date: 2026-12-23
Role: independent verify subagent. All findings below were re-derived from raw bytes; implementation/integration reports were not trusted.
Inputs were treated read-only:

- Target: `/tmp/opencode/hi1620/fix_work/p1/integration/p1_combined.bin`
- P0 base: `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin`
- Original: `/mnt/wd18T_resources/tmp/hi1620/hi1620`
- Scratch/derived files: `/tmp/opencode/hi1620/fix_work/p1/verify_bin/`
- Tools: Python 3 (`lzma`), `xz`, Capstone 5.0.7, ACPICA `iasl`/`acpiexec` 20200925 (`/tmp/opencode/hi1620/root/usr/bin/`), EDK2 `LzmaDecode` harness (`/tmp/opencode/hi1620/fix_work/verify_acpi_bin/edk2_lzma/`).

**Overall verdict: PASS on all items 1–9.** Caveats are listed at the end (no hardware/runtime test, FV growth, untouched IORT1, etc.).

---

## Verdict summary

| # | Check | Verdict |
|---:|---|---|
| 1 | Inputs/original hashes unchanged; target SHA/size | **PASS** |
| 2 | Outer FV/FFS/LZMA/prefix/tail and growth structural validity | **PASS** |
| 3 | Nested FV, 112 FFS files, section/file preservation | **PASS** |
| 4 | IORT2 RC `id_count` fix, checksum, no remaining overlaps | **PASS** |
| 5 | SSDT4 header/content/namespace, acpiexec, DSDT/MCFG ECAM match | **PASS** |
| 6 | CppcInitDxe exact GUID + 4-byte PE patch + unchanged context | **PASS** |
| 7 | AcpiPptt exact GUID + 16-byte/7-site PE patch | **PASS** |
| 8 | Global diff confined; BL31 MPAM patch and FIP unchanged vs P0 | **PASS** |

---

## 1. Inputs and hashes — PASS

| File | Size | SHA-256 | Result |
|---|---:|---|---|
| `/mnt/wd18T_resources/tmp/hi1620/hi1620` (original) | 16,777,216 (`0x1000000`) | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` | matches original baseline; unchanged |
| `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin` | 16,777,216 (`0x1000000`) | `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` | matches expected P0; unchanged |
| `/tmp/opencode/hi1620/fix_work/p1/integration/p1_combined.bin` | 16,777,216 (`0x1000000`) | `b8f57dd67474e9d3d07e94c830379befd955e6c3bcb78578908bac6b3498a4d7` | **MATCH** expected target |

All hashes were re-read at the end of verification and remained identical (read-only respected).

---

## 2. Outer FV / target FFS / LZMA / prefix / tail — PASS

### 2.1 Outer FV header (FV at `0x8a0000`, contains target FFS)

- Signature at `0x8a0028`: `_FVH`
- File-system GUID (`0x8a0010`): `78e58c8c3d8a1c4f9935896185c32dd3`
- `FvLength` (`0x8a0020`): `0x2e0000`; Attributes `0x000cfeff`; `HeaderLength` `0x48`; Revision 2; `ExtHeaderOffset` 0
- Header checksum field `0x57e0`; 16-bit sum over header with checksum zeroed = `0xa820`; `0xa820 + 0x57e0 = 0x10000 ≡ 0 (mod 0x10000)` → **valid**
- Block map at `0x8a0038`: `0x2e` blocks × `0x10000` bytes, terminator `(0,0)`; `0x2e × 0x10000 = 0x2e0000 = FvLength` → **valid**
- Header is byte-identical to P0 (first global diff is at `0x95eb48`).

### 2.2 Target outer FFS at `0x95eb38`

- Name GUID bytes: `93fd219e729c154c8c4be77f1db2d792` = `7e374e25-8e01-4fee-87f2-390c23c606cd` (ACPI-tables FFS)
- `IntegrityCheck`: `0xaa05` (low byte `0x05`, high byte `0xaa` fixed-checksum marker). Header sum excluding bytes `0x10..0x11` and `0x17` = `0xfb`; `0xfb + 0x05 = 0x100` → **header checksum valid**
- Type `0x0b` (`EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE`), Attributes `0x00`, Size **`0x18d3d2`**, State `0xf8`
- File end: `0x95eb38 + 0x18d3d2 = 0xaebf0a`
- Section at `0x95eb50`: common header `ba d3 18 02` → **size `0x18d3ba`, type `0x02` (GUID_DEFINED)**. `0x18 + 0x18d3ba = 0x18d3d2` = FFS size (section fills file exactly).
- GUID_DEFINED header:
  - GUID `98584eee143959429d6edc7bd79403cf` = `ee4e5898-3914-4259-9d6e-dc7bd79403cf` (LZMA custom decompress)
  - `DataOffset = 0x18`, `Attributes = 0x0001` (PROCESSING_REQUIRED)
- LZMA stream starts at `0x95eb68` (`0x95eb50 + 0x18`), length `0x18d3a2`, ends exactly at `0xaebf0a`.
- LZMA-alone header 13 bytes: `5d 00000001 00c7a50000000000`
  - properties `0x5d` (lc=3, lp=0, pb=2)
  - dictionary size `0x01000000` (16 MiB)
  - **uncompressed size `0xa5c700`**

### 2.3 Decompression (exactly `0xa5c700` bytes)

All methods returned the same 10,864,384-byte (`0xa5c700`) payload, SHA-256 `c61b601a674f826407597ec80a7c7630412e44816a3229f75a33db1579ec56d7`:

| Method | Result |
|---|---|
| Python `lzma.LZMADecompressor(format=FORMAT_ALONE)` | len `0xa5c700`, `eof=True`, `unused_data=0`, SHA above |
| Python raw LZMA1 (`FORMAT_RAW`, `FILTER_LZMA1`, lc3/lp0/pb2, dict `0x1000000`, stream after 13-byte header) | len `0xa5c700`, identical bytes/SHA |
| `xz --format=lzma -dc p1_payload.lzma` | rc 0, 10,864,384 bytes, identical |
| `xz -dc p1_payload.lzma` (auto-detect) | rc 0, 10,864,384 bytes, identical |
| EDK2 `LzmaDecode` harness (202102, plus 201903 and 201911 builds) | `res=0`, `status=1` (`FINISHED_WITH_MARK`), `header_usize=0xa5c700`, `destLen=0xa5c700`, `srcLen=0x18d395` (= `0x18d3a2 - 13`), `in_avail=0x0`; FNV1a `0xb23348a21d6dcc4c` matches Python FNV1a of the output; extra tail bytes still `0xCC` |

### 2.4 Prefix `0x80` and tail

- Decompressed offset `0x00`: RAW section header `7c 00 00 19` → **size `0x7c`, type `0x19` (RAW)**; 0x78 bytes payload (`0x04..0x7b`) are all `0x00`.
- Decompressed offset `0x7c`: FV_IMAGE section header `84 c6 a5 17` → **size `0xa5c684`, type `0x17` (FIRMWARE_VOLUME_IMAGE)**; payload starts at `0x80`.
- `0x7c + 0xa5c684 = 0xa5c700` exactly; `0xa5c684 = 4 + 0xa5c680` (section header + nested FV length).
- New outer FFS end `0xaebf0a`; bytes `[0xaebf0a, 0xb80000)` are **all `0xFF`** (`0x940f6` bytes, includes the 6-byte alignment pad to `0xaebf10` and the old P0 stream/tail region).

### 2.5 Growth validity vs P0

| Field | P0 | P1 | Delta |
|---|---:|---:|---:|
| LZMA uncompressed size | `0xa5c5c0` | `0xa5c700` | `+0x140` (320) |
| Nested FV `FvLength` | `0xa5c540` | `0xa5c680` | `+0x140` |
| Nested FV block map | `0x29715 × 0x40` | `0x2971a × 0x40` | `+5` blocks |
| FV_IMAGE section size | `0xa5c544` | `0xa5c684` | `+0x140` |
| Outer FFS size | `0x18d98a` | `0x18d3d2` | `-0x5b8` (recompressed smaller) |
| Outer FFS section size | `0x18d972` | `0x18d3ba` | `-0x5b8` |
| LZMA stream length | `0x18d95a` | `0x18d3a2` | `-0x5b8` |

- Nested FV block map is exactly `0x2971a × 0x40 = 0xa5c680`.
- All size fields fit their encodings: FFS size `0x18d3d2 < 0x1000000` (24-bit), section size `0x18d3ba < 0x1000000`, FV_IMAGE section `0xa5c684 < 0x1000000`.
- File ends at `0xaebf0a < 0xb80000` (FV end), leaving ~594 KiB (`0x940f6`) FF free space in the outer FV.
- LZMA dictionary 16 MiB covers the stream; EDK2 decoder succeeded with all input consumed.
- Structural growth is valid and no loader limit is exceeded in the container/header fields.

---

## 3. Nested FV and 112 FFS files — PASS

### 3.1 Nested FV header at decompressed offset `0x80` (`p1_payload.bin`)

- `FvLength` = `0xa5c680`; Signature `_FVH`; FS GUID `78e58c8c3d8a1c4f9935896185c32dd3`; Attributes `0x0007feff`; HeaderLength `0x48`; ExtHeaderOffset `0`; Revision 2
- Block map: `0x2971a` blocks × `0x40` bytes = `0xa5c680`; terminator `(0,0)`
- Header checksum field `0x984b`; header sum with checksum zeroed = `0x67b5`; `0x67b5 + 0x984b = 0x10000` → **valid**
- Free tail: last file ends at `0xa5c6c8`; bytes `[0xa5c6c8, 0xa5c700)` = 0x38 bytes, all `0xFF`.

### 3.2 All 112 FFS files

- `112` FFS files parsed consecutively from `0x80 + 0x48 = 0xc8` to `0xa5c6c8`.
- All file starts 8-byte aligned; all inter-file gaps are FF-only and 0/2/4/6 bytes: 34×0, 28×2, 26×4, 23×6 (111 gaps, all `ff`).
- All 112 headers: State `0xf8`; IntegrityCheck high byte `0xaa`; low-byte header checksum valid (`sum(header bytes excluding 0x10..0x11 and 0x17) + lowbyte ≡ 0 mod 256`); zero bad headers.
- Types present: `0x02, 0x05, 0x06, 0x07, 0x09, 0xf0`; attributes `0x00, 0x10`.

### 3.3 Comparison to P0 decompressed payload (`p0_payload.bin`)

- GUID sets identical (112 vs 112).
- Exactly **3 FFS files differ in bytes**:
  1. `7e374e25-8e01-4fee-87f2-390c23c606cd` (ACPI tables, idx 55): size `0xad76 → 0xaf0e` (`+0x198`), header checksum `0xaa6d → 0xaad3`, payload sections changed as below.
  2. `65766562-49e7-11e8-817f-286ed489ee9b` (`AcpiPptt`, idx 57): 16 PE bytes changed, same size `0x706e`.
  3. `5f5439b1-0526-4eef-9be3-a77f95a91ced` (`CppcInitDxe`, idx 58): 4 PE bytes changed, same size `0x82d0`.
- All other **109 FFS files are byte-identical** to P0 (accounting for the `+0x198` offset shift after file1). This includes the decoy `5f5439b1-0526-4ffc-9be3-a77f95a91ced` ("PowerDownClusterDxe", 0 diffs).
- File2 `bdd079a1-d3e7-4427-a21a-caae62838919` (`idx 59`) is byte-identical to P0: SHA-256 `54f9a2520cb870dc87e410189a766cc10e59d8e051a08c37ca0ce766d480245d`, size `0x1cbd6`. It contains only 2 RAW sections: SSDT1 (`size 0xe64e`, payload `0xe64a`) and SSDT2 (`size 0xe56e`, payload `0xe56a`).
- **PCCT**: `b'PCCT'` occurs **0 times** in the whole decompressed payload (neither P0 nor P1 contains it).
- File2/SSDT1/SSDT2 payloads and DSDT/SSDT3/RTC/DDR definitions are otherwise untouched.

### 3.4 File1 (`7e374e25...`) sections — 10 → 11 RAW sections

All sections are type `0x19` (RAW). Offsets are file-relative (file1 starts at payload `0x4b69f8`, same as P0).

| Sec | Payload at rel off | Sec size | Table/sig | p1 status |
|---:|---:|---:|---|---|
| 0 | `0x18` | `0x0164` | FACS | byte-identical to P0 |
| 1 | `0x17c` | `0x0224` | FACP | byte-identical |
| 2 | `0x3a0` | `0x01a4` | GTDT | byte-identical |
| 3 | `0x544` | `0x0164` | MCFG | byte-identical |
| 4 | `0x6a8` | `0x0164` | SPCR | byte-identical |
| 5 | `0x80c` | `0x29c4` | APIC | byte-identical |
| 6 | `0x31d0` | `0x6d8a` | DSDT | byte-identical (payload len `0x6d86`, SHA `88a1a0f07d916cb2767ff28af9fbc8ca01b1007ecc1472231943099ededbf954`) |
| 7 | `0x9f5c` | `0x07ac` | IORT1 | byte-identical to P0 |
| 8 | `0xa708` | `0x0594` | IORT2 | **13 payload bytes changed** (sec §4) |
| 9 | `0xac9c` | `0x00da` | SSDT3 | byte-identical to P0 (payload len `0xd6`, SHA `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb`) |
| — | `0xad76` | 2 | pad `00 00` | 2-byte zero pad before section 10 |
| 10 | `0xad78` | `0x0196` | SSDT4 | **new**; payload len `0x192`, SHA `5d7d498c11cb8a3218d104360166b3f27a8455a97ed6410dddbbda58f61df553` |

- File1 common-length diff vs P0 is exactly 16 bytes: 3 header bytes (`0x10` checksum, `0x14..0x15` size) + 13 IORT2 payload bytes; plus the appended `0x198` bytes (2 pad + SSDT4 section).
- Sections 0..7 and 9 are byte-identical; a 2-byte zero inter-section pad follows section 6 (DSDT) before IORT1 (same in P0); section 9 has a 2-byte zero pad before new section 10.
- Section 10 is valid and its payload equals the component `fix_ssdt4.aml` (402 bytes) byte-for-byte.

---

## 4. IORT2 RC `id_count` fix — PASS

Location: file1 section 8, raw section size `0x594`; ACPI table payload is `0x590` bytes starting at section payload offset `0x04` (file1 relative `0xa70c`, decompressed payload `0x4b69f8 + 0xa70c = 0x4c1104`).

### 4.1 Header and node parse (p1)

- Signature `IORT`, length `0x590`, revision 0, checksum `0xcb`; byte sum over the `0x590` bytes = **0** → valid.
- OEM ID `HISI  `, OEM Table ID `HIP08   `, OEM Rev 0, creator `INTL` `0x20181213`.
- `NodeCount = 20` (offset 36), `NodeOffset = 0x34` (offset 40), reserved 0 (offset 44).
- Nodes walk exactly to `0x590` (last node ends at table length).
- RC node (type 2) is node index 1 at payload offset `0x4c`: length `0x9c`, `mapping_count = 6`, `mapping_offset = 0x24` → mappings start at `0x4c + 0x24 = 0x70`; 6 × 20 bytes end at `0xe8` = node end. `output_ref = 0x34` (points to node0 IIT node), flags 0.

### 4.2 Mappings (all `input_base == output_base`, `output_ref=0x34`, flags 0)

| Map | Mapping offset | `input_base` | `id_count` P0 → P1 | Inclusive range P1 |
|---:|---:|---:|---|---|
| 0 | `0x70` | `0x00000000` | `0x4000 → 0x3fff` | `0x00000000..0x00003fff` |
| 1 | `0x84` | `0x00007b00` | `0x100 → 0xff` | `0x00007b00..0x00007bff` |
| 2 | `0x98` | `0x00007a00` | `0x100 → 0xff` | `0x00007a00..0x00007aff` |
| 3 | `0xac` | `0x00007800` | `0x200 → 0x1ff` | `0x00007800..0x000079ff` |
| 4 | `0xc0` | `0x00007c00` | `0x200 → 0x1ff` | `0x00007c00..0x00007dff` |
| 5 | `0xd4` | `0x00007400` | `0x300 → 0x2ff` | `0x00007400..0x000076ff` |

Stored order values are exactly `0x3fff, 0xff, 0xff, 0x1ff, 0x1ff, 0x2ff`.

### 4.3 Byte diff and overlap check

- Exactly **13 payload bytes** differ vs P0:
  - payload `0x09`: `0xbf → 0xcb` (checksum)
  - `0x74..0x75`, `0x88..0x89`, `0x9c..0x9d`, `0xb0..0xb1`, `0xc4..0xc5`, `0xd8..0xd9` (the two changed bytes of each little-endian `id_count`); no other byte changed.
- P0 inclusive ranges overlap at `0x7a00` (map2/map3), `0x7b00` (map1/map2), `0x7c00` (map1/map4).
- P1 pairwise overlap check over the six inclusive ranges: **no overlaps** (adjacent boundaries are now disjoint: `...79ff | 7a00..7aff | 7b00..7bff | 7c00..7dff`).
- Section 8 payload SHA-256: `d8c22d5472655ce71a64fa130eb59d223dd1b418ab7a109e53d71127a1b45392` (table body); section-with-4-byte-header SHA `66e566bdf338a2ca21bc46aa3dd593605d9dc8983fc7fdf2ccd3a7ffff1a4146`.

---

## 5. SSDT4, namespace changes, acpiexec, DSDT/MCFG ECAM — PASS

### 5.1 SSDT4 table header / checksum

Extracted section 10 payload (402 bytes = `0x192`):
- Signature `SSDT`, Length `0x192`, Revision `0x02`, Checksum `0x96`; byte sum over length = **0**
- OEM ID `HUAWEI`, OEM Table ID `D920FIX4`, OEM Revision `1`, Creator ID `INTL`, Creator Revision `0x20200925`
- SHA-256 `5d7d498c11cb8a3218d104360166b3f27a8455a97ed6410dddbbda58f61df553`; identical to component `fix_ssdt4.aml`.

### 5.2 iasl 20200925 disassembly (exact namespace changes)

`iasl -p ssdt4_disasm SSDT4.aml` completed with no errors. The full resulting namespace content is:

- `External (_SB_.UART, DeviceObj)`
- `Scope (\_SB.UART) { Name (_STA, Zero) }` → overrides UART status to **0**
- `Scope (\_SB) { Device (ECAM) { ... } }` with exactly:
  - `Name (_HID, "PNP0C02")`
  - `Name (_UID, Zero)`
  - `Name (_STA, 0x0F)`
  - `Name (_CRS, ResourceTemplate () {` six `QWordMemory (ResourceConsumer, PosDecode, MinFixed, MaxFixed, NonCacheable, ReadWrite, Granularity 0, ...)` descriptors, all with Translation Offset `0x0000000000000000`, AddressRangeMemory, TypeStatic `}`

The six `_CRS` ranges in order:

| # | Range Minimum | Range Maximum | Length |
|---:|---:|---:|---:|
| 1 | `0x00000000D0000000` | `0x00000000D3FFFFFF` | `0x0000000004000000` (64 MiB) |
| 2 | `0x00000000D7B00000` | `0x00000000D7BFFFFF` | `0x0000000000100000` (1 MiB) |
| 3 | `0x00000000D7A00000` | `0x00000000D7AFFFFF` | `0x0000000000100000` (1 MiB) |
| 4 | `0x00000000D7800000` | `0x00000000D79FFFFF` | `0x0000000000200000` (2 MiB) |
| 5 | `0x00000000D7C00000` | `0x00000000D7DFFFFF` | `0x0000000000200000` (2 MiB) |
| 6 | `0x00000000D7400000` | `0x00000000D76FFFFF` | `0x0000000000300000` (3 MiB) |

No other devices, methods, names, or namespace modifications exist in SSDT4. acpiexec reports SSDT4 as 6 objects, 1 device, 0 regions, 0 methods.

### 5.3 acpiexec 20200925 load/evaluate (DSDT + SSDT3 + SSDT4)

Load output (`-l`, and also the eval run) shows no namespace/table errors:
- DSDT `1566 objects, 328 devices, 22 regions, 86 methods`
- SSDT3 (`D920FIX `) `5 objects`
- SSDT4 (`D920FIX4`) `6 objects, 1 device`
- `3 ACPI AML tables successfully acquired and loaded`; `Namespace contains 1586 (0x632) objects`
- Load-only ends with `ACPI: No outstanding allocations`.

Evaluations (`-dt` disables debug allocation tracking, rc=0, no errors/warnings):

| Expression | Result |
|---|---|
| `\_SB.UART._STA` | Integer `0x0000000000000000` |
| `\_SB.ECAM._HID` | String `"PNP0C02"` (length 7) |
| `\_SB.ECAM._UID` | Integer `0x0000000000000000` |
| `\_SB.ECAM._STA` | Integer `0x000000000000000F` |
| `\_SB.I2C4.RTC0._HID` | String `"DIXY0001"` (length 8) |
| `\_SB.DDR0._STA` | Integer `0x0000000000000000` |
| `\_SB.DDR1._STA` | Integer `0x0000000000000000` |
| `\_SB.DDR2._STA` | Integer `0x0000000000000000` |
| `\_SB.DDR3._STA` | Integer `0x0000000000000000` |

`evaluate \_SB.ECAM._CRS` returns a 0x116-byte resource buffer containing the six QWordMemory descriptors (tag `0x8A`, length byte `0x2B`), all with Translation 0. (Without `-dt`, acpiexec prints a benign exit-time `1 Outstanding cache allocations` after evaluating a returned string; load-only and `-dt` runs are clean.)

### 5.4 DSDT root bridges + MCFG → exactly these six ECAM ranges

- MCFG (file1 section 3): length `0x3c`, revision 1, checksum valid (sum 0), OEM `HISI  ` / `HIP08   `; one allocation entry: base `0xd0000000`, segment 0, bus start `0x00`, bus end `0xff`. Thus ECAM(bus) = `0xd0000000 + (bus << 20)`.
- DSDT root bridges always enabled (`Method _STA` returns `0x0F` unconditionally) and their `_CRS` `WordBusNumber` ranges:

| Device | `_BBN` | Bus range | ECAM range from MCFG | Matches SSDT4 |
|---|---:|---|---|---|
| PCI0 | 0 | `0x00..0x3f` | `0xd0000000..0xd3ffffff` | #1 |
| PCI1 | `0x7b` | `0x7b..0x7b` | `0xd7b00000..0xd7bfffff` | #2 |
| PCI2 | `0x7a` | `0x7a..0x7a` | `0xd7a00000..0xd7afffff` | #3 |
| PCI3 | `0x78` | `0x78..0x79` | `0xd7800000..0xd79fffff` | #4 |
| PCI4 | `0x7c` | `0x7c..0x7d` | `0xd7c00000..0xd7dfffff` | #5 |
| PCI5 | `0x74` | `0x74..0x76` | `0xd7400000..0xd76fffff` | #6 |

- DSDT also contains root bridges PCI6..PCIB (buses `0x80..0xbd`) whose `_STA` is gated by `MPBF == 0x55` (PCI8 always returns 0); they are not in the six declared ranges. Baseline `dmesg.log` only enumerates `PNP0A08:00..05` and reports exactly the same six ECAM ranges as "not reserved in ACPI namespace" (lines 228, 324, 337, 356, 388, 419), so the six SSDT4 ranges are precisely the six ECAM areas Linux requests.

---

## 6. CppcInitDxe exact PE patch — PASS

### 6.1 File identification (exact GUID, not decoy)

- Exact GUID `5f5439b1-0526-4eef-9be3-a77f95a91ced` found in nested FV at payload offset `0x4cf180`, FFS size `0x82d0` (unchanged from P0).
- UI section string: **"CppcInitDxe"**.
- Decoy GUID `5f5439b1-0526-4ffc-9be3-a77f95a91ced` at a different offset has UI **"PowerDownClusterDxe"**, size `0x57e0`, and **0 differing bytes** vs P0. So the patch definitely targets the exact requested GUID.

### 6.2 Structure

- FFS header: GUID above, type `0x07`, attr `0x00`, size `0x82d0`, state `0xf8`, checksum `0xaab7` (unchanged).
- Top-level sections: `0x18` DEPEX (`size 0x16`, type `0x13`, +2 zero pad), `0x30` PE32 (`size 0x8284`, type `0x10`), `0x82b4` UI (`size 0x1c`, type `0x15`).
- PE payload: 0x8280 bytes (33,408), PE32+ (`0x20b`), machine `0xaa64`, 3 sections `.text/.data/.reloc` (dumped in `pe_disasm.py`), entry `0x288`, **PE checksum field = 0**.

### 6.3 Diff vs P0

Exactly **4 bytes in the PE**, at PE file offset **`0xd44..0xd47`**:

| Byte offset | P0 | P1 |
|---|---|---|
| `0xd44` | `e1` | `41` |
| `0xd45` | `03` | `01` |
| `0xd46` | `00` | `80` |
| `0xd47` | `2a` | `52` |

Capstone AArch64:
- P0 `0xd44`: `e103002a` → `mov w1, w0` (with `0xd40: mov w0, #2` immediately before, so effective `w1 = 2`)
- P1 `0xd44`: `41018052` → **`mov w1, #0xa`**

Function context at the allocation call:

| PE offset | P0/P1 instruction | Meaning / changed? |
|---:|---|---|
| `0xcdc..0xcf4` | `ldr x0,[x20]`; `ldr x1,[x29,#0x28]`; `ldr x4,[x0,#0x18]`; `mov x2,#0x10000`; `mov w0,#2`; `mov x3,#0x8000000000000001`; `blr x4` | gDS->AddMemorySpace call, **unchanged byte-for-byte** |
| `0xd2c..0xd3c` | loads gBS; `mov x2,#0x10`; `ldr x0,[x0]`; `add x3,x29,#0x28`; `ldr x4,[x0,#0x28]` | gBS->AllocatePages pointer, **pages = x2 = 0x10 unchanged**, **base pointer = &[x29,#0x28] unchanged** |
| `0xd40` | `mov w0,#2` | **AllocateAddress type = 2 unchanged** |
| `0xd44` | P0 `mov w1,w0` (2) → P1 `mov w1,#0xa` | **only change**: MemoryType 2 (`EfiLoaderData`) → `0xa` (`EfiACPIMemoryNVS`) |
| `0xd48` | `blr x4` | same call |
| `0xd84..0xd8c` | `ldr x0,[x29,#0x28]`; `mov x1,#0x10000`; `bl #0xf58` | allocated base usage unchanged |

- Whole-PE diff = 4 bytes only; whole-FFS diff = same 4 bytes at FFS offset `0xd78..0xd7b`; FFS header/checksum/size and all other sections unchanged. PE checksum field is 0 in both (no checksum update required).

---

## 7. AcpiPptt exact PE patch — PASS

### 7.1 File identification / structure

- Exact GUID `65766562-49e7-11e8-817f-286ed489ee9b` at nested payload offset `0x4c8110`; FFS size **`0x706e` (unchanged from P0)**; header checksum `0xaad4` (unchanged); UI string **"AcpiPptt"**.
- Top-level sections: `0x18` DEPEX (`size 0x3a`, type `0x13`, +2 zero pad), `0x54` PE32 (`size 0x7004`, type `0x10`), `0x7058` UI (`size 0x16`, type `0x15`).
- PE payload: 0x7000 bytes (28,672), PE32+ (`0x20b`), machine `0xaa64`, 3 sections: `.text` `0x6500 @0x240`, `.data` `0x6c0 @0x6740`, `.reloc` `0x200 @0x6e00`; entry `0x288`; PE checksum field = 0.
- `.data` template at `0x6748` starts `"PPTT"` (length `0x24`).

### 7.2 Diff vs P0 — 16 changed bytes across 7 sites

| Site | PE offset(s) changed | P0 bytes / Capstone | P1 bytes / Capstone | Changed bytes | Intended semantic |
|---:|---|---|---|---:|---|
| 1 | `0x6750` (1) | `01` | `02` | 1 | Template ACPI header Revision 1 → 2 |
| 2 | `0x68c..0x68f` (4) | `00001f32` `orr w0,w0,#2` | `1f2003d5` `nop` | 4 | Helper node flags: stops forcing bit1 (with following `and #~0xc; orr #0x10`, effective flags 0x12 → 0x10; ACPI Processor ID-valid bit cleared) |
| 3 | `0x6b0` (1) | `830e00b9` `str w3,[x20,#0xc]` | `9f0e00b9` `str wzr,[x20,#0xc]` | 1 | Helper node `acpi_processor_id` at node+0xc becomes 0 (was incoming `w3`) |
| 4 | `0x93a` in instr `0x938` (1) | `00008152` `mov w0,#0x800` | `00008852` `mov w0,#0x4000` | 1 | L3 cache `NumberOfSets` (stored at node+0x10): 2048 → 16384 |
| 5 | `0x940..0x941` (2) | `e0018052` `mov w0,#0xf` | `00028052` `mov w0,#0x10` | 2 | L3 cache Associativity (stored at node+0x14): 15 → 16 ways |
| 6 | `0xa28..0xa2b` (3 changed: `a28,a29,a2b`) | `12040094` `bl #0x1a70` | `24010014` `b #0xeb8` | 3 | Zero-length node abort: when node length byte `[x20,#1]==0` at `0xa20/0xa24`, branch directly to epilogue `0xeb8` (skips helper feature check and error-log path) |
| 7 | `0xe28..0xe2b` (4) | `000c1f32` `orr w0,w0,#0x1e` | `40038052` `mov w0,#0x1a` | 4 | Leaf Processor Hierarchy Node flags 0x1e → 0x1a (clears bit2 0x04) |

- Total changed bytes: `1 + 4 + 1 + 1 + 2 + 3 + 4 = 16`; sites: 7.
- Whole-PE diff is exactly these 16 bytes; whole-FFS diff is the same 16 bytes shifted by PE section start (`+0x58`: FFS offsets `0x6e4..`, `0x708`, `0x992`, `0x998..0x999`, `0xa80..0xa81`, `0xa83`, `0xe80..0xe83`, `0x67a8`). No other PE/FFS byte differs; `.reloc`, DEPEX and UI unchanged; FFS size/checksum unchanged.
- Template site at `0x6750` is the ACPI revision byte (`PPTT` header offset 8); the rest of the template including checksum placeholder 0 is unchanged.

---

## 8. Global diff vs P0; BL31 MPAM patch and FIP — PASS

### 8.1 `p1_combined.bin` vs `p0_input.bin`

- Total: **6,272 contiguous ranges / 1,622,212 changed bytes**, min changed byte `0x95eb48`, max `0xaec4c1`. (The last compressed-stream diff at `0xaebf09` and first new-tail diff at `0xaebf0a` are adjacent and merge into one global range, so 4+6,265+4 segment ranges → 6,272 global ranges.)
- All changes are confined to the target outer ACPI FFS old extent `[0x95eb38, 0xaec4c2)` (the old file end); **zero changed bytes** in `[0x0, 0x95eb37]` and `[0xaec4c2, 0x1000000)`.
- Breakdown:
  - Outer FFS header + section header + LZMA header (`0x95eb38..0x95eb74`): 7 bytes in 4 ranges:
    - `0x95eb48`: `47 → 05` (FFS low checksum byte)
    - `0x95eb4c..0x95eb4d`: `8a d9 → d2 d3` (FFS size low bytes)
    - `0x95eb50..0x95eb51`: `72 d9 → ba d3` (section size low bytes)
    - `0x95eb6d..0x95eb6e`: `c0 c5 → 00 c7` (LZMA uncompressed size low bytes, `0xa5c5c0 → 0xa5c700`)
  - Compressed LZMA data region `[0x95eb75, 0xaebf0a)`: 1,620,744 changed bytes in 6,265 ranges (dense byte changes expected from recompression; the first 8 bytes of the raw stream are identical, first stream diff at `0x95eb7d`).
  - New tail `[0xaebf0a, 0xaec4c2)`: 1,461 changed bytes in 4 ranges — old compressed stream/data bytes replaced by `0xFF`; P1 bytes `[0xaebf0a, 0xb80000)` are all `0xFF`.
  - `[0xaec4c2, 0x1000000)`: 0 changed bytes.
- This exactly matches the expected change envelope: outer FFS header/section/LZMA + compressed stream + new FF tail, nothing else.

### 8.2 P0 vs original, and inherited BL31 MPAM patch

- `p0_input.bin` vs original: **6,340 ranges / 1,628,478 bytes**:
  - ACPI region `[0x95eb38, 0xaeddf4)` (original outer FFS extent to end): 6,337 ranges / 1,628,446 bytes
  - BL31 region: **3 ranges / 32 bytes**:
    - `0xba314c..0xba314f` (4)
    - `0xba32e4..0xba32e7` (4)
    - `0xbb1e9c..0xbb1eb3` (24)
- `p1_combined.bin` vs original: **6,373 ranges / 1,628,584 bytes** = ACPI region 1,628,552 bytes (P0 ACPI + P1 ACPI changes, confined to `[0x95eb38, 0xaeddf4)`) + the **same BL31 32 bytes** (3 ranges). So P1 adds no diff outside the ACPI region and preserves the P0 BL31 MPAM patch exactly.
- FIP at raw offset `0xba0000`:
  - FIP magic `0xaa640001`, serial `0x12345678`, flags `0`; 3 TOC entries; TOC ends `0xba00b0`; total FIP extent `0xba0000..0xbb3472` (`0x13472` bytes).
  - Entry 1: offset `0xb0`, size `0x3010`; Entry 2 (BL31): offset `0x30c0`, size `0x10230` (`0xba30c0..0xbb32f0`); Entry 3: offset `0x132f0`, size `0x182`.
  - FIP SHA-256 P0 = P1 = `f55e0dcced91793541638702aaf27524a88d4f41c7d6804db90134e004a6e1bd` → **FIP byte-identical P0 vs P1**.
  - FIP diff P0 vs original = exactly the 32 BL31 bytes; bytes `0xba0000..0xba30bf` (FIP header/TOC + entry 0) identical original/P0/P1.
- BL31 MPAM bytes present unchanged in P1 (equal P0):
  - `0xba314c`: `54 3b 00 94` = `bl #0xbb1e9c` (original `mov x0,#0`)
  - `0xba32e4`: `ee 3a 00 94` = `bl #0xbb1e9c` (original `mov x0,#0`)
  - `0xbb1e9c..0xbb1eb3` 24-byte stub (Capstone): `mov x0,#0x8000`; `lsl x0,x0,#0x30`; `msr mpam3_el3,x0`; `isb`; `mov x0,#0`; `ret` (replaces 24 bytes of prior rodata string `"handled Interrupt Except"`).
- P1 diff outside ACPI is 0, so BL31 MPAM and FIP are untouched vs P0.

---

## 9. Caveats / residual risks

1. **Static verification only.** No hardware boot, no UEFI runtime execution, no Linux/Windows runtime test was performed in this verification. All conclusions about ECAM reservation, UART suppression, PPTT/CPPC reporting, and IORT behavior are inferred from binary structure, ACPI namespace execution (`acpiexec`), and the existing baseline `dmesg.log`.
2. **FV growth is real and structurally valid, but leaves little nested headroom.** Decompressed payload grew `+0x140` (nested FV `0xa5c540 → 0xa5c680`), while recompression shrank the outer FFS by `0x5b8`. The nested FV free tail shrank from `0x90` bytes to `0x38` bytes; any further nested additions require another resize/reblockmap/checksum/recompress cycle. The outer FV still has `0x940f6` bytes FF free. The firmware loader must honor the updated LZMA uncompressed size, FV_IMAGE section size, nested `FvLength`/block map/checksum; all these fields are internally consistent and EDK2 LzmaDecode decodes the stream exactly, but actual loader execution is untested.
3. **IORT1 (section 7) is intentionally untouched and still contains the old RC `id_count` values** (`0x4000/0x100/0x100/0x200/0x200/0x300` with inclusive-range overlaps at `0x7a00`, `0x7b00`, `0x7c00`). P1's requested scope is IORT2 only. Baseline `dmesg.log` reports the OS-visible IORT table with length `0x590` (IORT2), so Linux appears to consume IORT2; if another loader/OS parsed IORT1's RC node, those overlaps would remain. This is out of P1 scope but worth noting.
4. **acpiexec noise.** With default allocation tracking, evaluating a string-returning object (`_HID`) produces an exit-time `ACPI Error: 1 (0x1) Outstanding cache allocations` from the debugger's cache tracker. With `-dt` (or load-only) there are no errors/warnings and all evaluated values are correct; this is not a namespace/table error.
5. **P0-inherited BL31 caveat.** The 24-byte MPAM stub overwrites 24 bytes of pre-existing rodata/string content at `0xbb1e9c`; this was already present in P0 and is unchanged by P1 (not a P1 regression). It sits inside the BL31 image and the two BL call sites are unchanged from P0.
6. **Compressed-stream diff density.** Almost the entire LZMA stream differs (`~1.62M` bytes) simply because recompression changes coding; the change envelope is strictly confined to the target outer FFS/new tail and is not indicative of unrelated corruption.
7. **Other DSDT root bridges.** PCI6..PCIB exist in DSDT with `_STA` gated on `MPBF == 0x55` (PCI8 disabled) and bus ranges `0x80..0xbd`; they are not in the six SSDT4 ECAM ranges. Baseline dmesg shows only `PNP0A08:00..05` (matching the six ranges), so this appears intentional for this board, but the six-range ECAM reservation assumes those extra bridges remain disabled.

---

## Artifacts in `/tmp/opencode/hi1620/fix_work/p1/verify_bin/`

Key derived files/logs (scratch):
- `p0_payload.bin`, `p1_payload.bin`, `p0_payload.lzma`, `p1_payload.lzma` — extracted/decompressed payloads and streams
- `p1_xz_out.bin`, `edk2_lzma_p1_*.log` — xz/EDK2 decode evidence
- `p0_fv.bin`, `p1_fv.bin`, `p0_files.json`, `p1_files.json`, `p0_fv.json`, `p1_fv.json` — parsed nested FV/file metadata
- `parse_nested.py`, `parse_sections.py`, `parse_ffs_pe.py`, `pe_disasm.py`, `disasm_sites.py`, `dump_range.py`
- `p0_7e374e25_s*.bin`, `p1_7e374e25_s*.bin`, `p0_bdd079a1_s*.bin`, `p1_bdd079a1_s*.bin` — extracted sections
- `DSDT.aml`, `SSDT3.aml`, `SSDT4.aml`, `dsdt_disasm.dsl`, `ssdt3_disasm.dsl`, `ssdt4_disasm.dsl`, `iasl_*.txt`
- `acpiexec_load_only.log`, `acpiexec_eval.log`, `acpiexec_eval_dt.log`, `acpiexec_crs_eval.log`
- `p0_cppc.pe`, `p1_cppc.pe`, `p0_pptt.pe`, `p1_pptt.pe`, `p0_cppc.ffs`, `p1_cppc.ffs`, `p0_pptt.ffs`, `p1_pptt.ffs`
- `p0_cppc_ca0.txt`, `p1_cppc_ca0.txt`, `p0_pptt_5c0.txt`, `p1_pptt_5c0.txt`, `p0_pptt_830.txt`, `p1_pptt_830.txt`, `p0_pptt_e90.txt`, `p1_pptt_e90.txt`

Final verdict: **PASS (all items 1–9)**, with the caveats above.
