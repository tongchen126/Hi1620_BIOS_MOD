# Hi1620/D920S10 ACPI P0 Fix Report (Revision 2) — P0-2/P0-3/P0-4

**Revision 2 (runtime placement fix):** Independent runtime verification found that
`AcpiPlatform` (cb933912) only locates/installs RAW sections from **ACPI storage file 1**
(GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`), while **file 2**
(GUID `bdd079a1-d3e7-4427-a21a-caae62838919`) is read only by `CppcInitDxe`. The `CppcInitDxe`
SSDT classifier (`0xab0 -> 0x988`) accepts only OEM revisions `0x10/0x18/0x20` and returns
`EFI_NOT_FOUND` for OEM revision 1, so the rev-1 SSDT3 in file 2 was skipped and never installed.
In this revision **SSDT3 is appended as the 10th RAW section of file 1**, where `AcpiPlatform`
installs it unconditionally regardless of core count. File 2 still has PCCT removed and now holds
only SSDT1 + SSDT2 (byte-identical to original), with no SSDT3.

## Deliverables (in `/tmp/opencode/hi1620/fix_work/`)

| File | Size | SHA-256 |
|---|---:|---|
| `original.bin` (read-only input copy) | 16,777,216 (0x1000000) | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` |
| `p0_acpi_only.bin` (output, rev 2) | 16,777,216 (0x1000000) | `4c2cf6ca33708c45790b307356656e9dbb5a3fbc63ce8f384309423d668c063c` |
| `build_acpi_p0.py` | 33,322 | `89eb40097e0f913c83bd234aefcbe335e00ae4fe45aaeb62118c1f34cf1c2c56` |
| `fix_ssdt.asl` | 846 | `91952ecba415b285e311330564cf704be0b087a2d235717d17b667a00ac7157e` |
| `fix_ssdt.aml` | 214 (0xd6) | `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb` |

`original.bin` and `/mnt/wd18T_resources/tmp/hi1620/hi1620` were not modified; the script
refuses in-place output (tested). Reruns produce the identical output SHA-256.

## Changes made

1. **P0-2**: Removed the malformed `PCCT` RAW section entirely from ACPI storage file 2
   (old PCCT at nested `0x4d7178`, size `0x164`, payload `0x160`; header length field `0x8a`,
   checksum byte 0, total sum `0xcb`, Reserved byte `0xcb`).
2. **P0-3**: New SSDT adds `Name (_HID, "DIXY0001")` to `\_SB.I2C4.RTC0` (existing `_CID "RX8900"`
   and `_STA 0x0F` remain in DSDT).
3. **P0-4**: Same SSDT adds `Name (_STA, Zero)` to `\_SB.DDR0..DDR3` (`HISI0233`), hiding all four
   DDRC PMU devices from Linux `hisi_ddrc_pmu`.

No bytes outside the target outer FFS file were changed; BL31/FIP (`>= 0xba0000`) is untouched.

## SSDT (`fix_ssdt.asl` -> `fix_ssdt.aml`)

- Compiled with iasl 20200925: 0 errors, 0 warnings, 0 remarks.
- Header: `SSDT`, length `0xd6` (214), revision 2, checksum `0xd4` (sum=0), OEM ID `"HUAWEI"`,
  OEM Table ID `"D920FIX "`, OEM revision `1`, compiler `INTL 0x20200925`.
- Payload: 5 named objects — `_HID` in `\_SB.I2C4.RTC0`, `_STA=0` in `\_SB.DDR0..DDR3`.

## Exact layout and offsets

### Outer FV / outer FFS

- Outer FV `0x8a0000..0xb80000` (length `0x2e0000`, header length `0x48`, checksum sum16=0,
  unchanged).
- Target outer FFS at `0x95eb38`, GUID raw `93fd219e729c154c8c4be77f1db2d792`
  (UUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`), type `0x0b`, state `0xf8`, fixed file checksum `0xaa`.
  - Old: FFS size `0x18f2bc`, FFS header checksum `0xfc`, end `0xaeddf4`; GUIDed section at
    `0x95eb50` size `0x18f2a4`, data offset `0x18`, attr `1`; LZMA payload `0x18f28c` at `0x95eb68`.
  - **New: section size `0x18d972`, LZMA payload `0x18d95a`** (`0x18d94d` raw stream + original
    13-byte header `5d00000001c0c5a50000000000`), **new FFS size `0x18d98a`**, **new FFS header
    checksum `0x47`**, **new file end `0xaec4c2`**. Tail `0xaec4c2..0xb80000` (`0x93b3e` bytes) = `0xff`.
  - Shrink vs original: `0x1932` (6,450) bytes.
- LZMA parameters: dict `0x01000000`, lc=3, lp=0, pb=2; uncompressed size `0xa5c5c0`.

### Decompressed buffer (`0xa5c5c0` bytes)

- Prefix `0x00..0x80` preserved byte-for-byte: RAW section `0x7c`/type `0x19` at `0x00..0x7c`,
  followed by FV_IMAGE section header `44 c5 a5 17` at `0x7c..0x80` (size `0xa5c544`, type `0x17`).
- Nested FV at `0x80`, length `0xa5c540`, header unchanged/valid, 112 FFS files,
  trailing `0xff` from `0xa5c4b0..0xa5c540` (`0x90` = 144 bytes).

### ACPI storage file 1 (SSDT3 now installed here)

- Nested FFS index 55, offset `0x4b6978`, GUID `7e374e25-8e01-4fee-87f2-390c23c606cd`, type `0x02`.
- Old size `0xac9c`, header checksum `0x48`, end `0x4c1614`, 9 RAW sections.
- **New size `0xad76`, header checksum `0x6d`, end `0x4c16ee`, 10 RAW sections.**
  - Sections 0..8 (RAW type `0x19`, byte-identical to original):
    FACS `0x4b6990/0x164`, FACP `0x4b6af4/0x224`, GTDT `0x4b6d18/0x1a4`,
    MCFG `0x4b6ebc/0x164`, SPCR `0x4b7020/0x164`, APIC `0x4b7184/0x29c4`,
    DSDT `0x4b9b48/0x6d8a`, IORT `0x4c08d4/0x7ac`, IORT `0x4c1080/0x594`.
  - **SSDT3 (new section 9): nested section offset `0x4c1614`, size `0xda` (type `0x19`),
    payload `0x4c1618..0x4c16ee` (214 bytes = `fix_ssdt.aml`).**
  - New file end `0x4c16ee` aligns to `0x4c16f0` (2 bytes `0xff` pad; old next file was
    `0x4c1618`, shift `+0xd8` for all following files).

### ACPI storage file 2 (PCCT removed; only SSDT1/SSDT2)

- Nested FFS index 59, GUID `bdd079a1-d3e7-4427-a21a-caae62838919`, type `0x02`.
- Old offset `0x4d7160`, size `0x1cd3a`, header checksum `0x6f`, end `0x4f3e9a`;
  sections PCCT/SSDT1/SSDT2.
- **New offset `0x4d7238` (shifted `+0xd8` with file 1 growth), size `0x1cbd6`,
  header checksum `0xd5`, end `0x4f3e0e`, 2 RAW sections only:**
  - SSDT1: nested section offset `0x4d7250`, size `0xe64e`, payload `0x4d7254..0x4e589e`
    (byte-identical to old SSDT1); 2 zero pad bytes `0x4e589e..0x4e58a0`.
  - SSDT2: nested section offset `0x4e58a0`, size `0xe56e`, payload `0x4e58a4..0x4f3e0e`
    (byte-identical to old SSDT2).
  - PCCT absent; SSDT3 absent.
- Next FFS file after file 2: old `0x4f3ea0` -> new `0x4f3e10` (8-byte aligned; 2-byte `0xff` pad
  after new file end, net `-0x90` vs original for all following files).
- All other 110 nested FFS files are byte-identical to original; only nested indices 55 and 59 changed.

## Diff summary vs original

- Bytes `0x000000..0x95eb38` identical.
- Bytes `0xaeddf4..0x1000000` identical (outer FV tail, `0xb80000+`, BL31/FIP `0xba0000+`).
- Only changed bytes are inside the target outer FFS region `0x95eb38..0xaeddf4`:
  - FFS header checksum at `0x95eb48` (`0xfc` -> `0x47`) and size field bytes at
    `0x95eb4c..0x95eb4e` (`0x18f2bc` -> `0x18d98a`; first two bytes differ);
  - GUIDed section size field bytes at `0x95eb50..0x95eb52` (`0x18f2a4` -> `0x18d972`;
    first two bytes differ);
  - recompressed payload `0x95eb68..0xaec4c2`;
  - old payload tail `0xaec4c2..0xaeddf4` replaced by `0xff`.
- New outer FV tail `0xaec4c2..0xb80000` verified all `0xff`.

## Verification results (independent of build script)

- Decompressed `p0_acpi_only.bin` payload with `lzma FORMAT_ALONE` -> `0xa5c5c0` bytes; prefix `0x80`
  unchanged; nested FV `0xa5c540`, header identical, sum16=0, 112 FFS files parsed.
- File 1: 10 RAW sections; original 9 payloads byte-identical; section 9 is SSDT3 size `0xda`,
  payload matches `fix_ssdt.aml`; FFS size `0xad76`, header checksum `0x6d` valid.
- File 2: 2 RAW sections (SSDT1/SSDT2 byte-identical to original); PCCT absent; no SSDT3;
  FFS size `0x1cbd6`, header checksum `0xd5` valid.
- All other 110 nested FFS files byte-identical; nested trailing `0x90` bytes all `0xff`.
- Output outer FFS header checksum valid (`0x47`), size `0x18d98a`, section size `0x18d972`,
  payload `0x18d95a`; `xz -dc` also decodes new payload to exact `0xa5c5c0` bytes.
- iasl disassembly of extracted SSDT3: 0 errors, shows expected 5 `Scope`/`Name` entries.
- `acpiexec` DSDT + extracted SSDT3: both tables loaded (DSDT 1566 objects, SSDT 5 objects);
  `RTC0._HID` = `"DIXY0001"`, `RTC0._CID` = `["RX8900"]`, `RTC0._STA` = `0x0F`,
  `DDR0._HID` = `"HISI0233"`, `DDR0..DDR3._STA` = `0` (all four).

## Assumptions / caveats

- Prefix bytes at decompressed `0x7c..0x80` are a valid FV_IMAGE section header (`0xa5c544`, type `0x17`),
  not zero padding; preserved and remains valid because nested FV length stays `0xa5c540`.
- Original static tables in file 1 have checksum byte 0 and extra payload padding beyond their ACPI
  header lengths; they are intentionally unchanged and only signature/sane-length checked.
- New LZMA stream from Python/libxz carries an EOS marker (`eof=True`) while original relied on known
  header size (`eof=False`); header retains size `0xa5c5c0` and output decodes correctly with Python
  `FORMAT_ALONE`, raw LZMA1 filters, and `xz -dc`. EDK2 decoder acceptance not boot-tested.
- Runtime placement rationale is based on the independent runtime verification reported above;
  no hardware boot test was performed here.
- All four `DDR0..DDR3` hidden intentionally for P0 safety (loses DDRC PMU counters; may narrow later).
- `_HID "DIXY0001"` is the 8-character string specified/public fix; existing RTC0 `_CID`/`_STA` intact.
