# Independent Binary Verification Report — Hi1620/D920S10 P0 BIOS Repair Rev 2

- **Date:** 2026-12-23 (HKT)
- **Verifier:** independent subagent (re-derived from raw bytes; implementation reports not trusted)
- **Inputs (read-only):**
  - `/tmp/opencode/hi1620/fix_work/p0_combined.bin`
  - `/tmp/opencode/hi1620/fix_work/original.bin`
  - `/tmp/opencode/hi1620/fix_work/p0_acpi_only.bin`
  - `/tmp/opencode/hi1620/fix_work/p0_mpam_only.bin`
  - `/mnt/wd18T_resources/tmp/hi1620/hi1620`
- **Scratch / evidence directory:** `/tmp/opencode/hi1620/fix_work/verify_rev2_bin/`
  (decompressed images, payloads, extracted DSDT/SSDT3, disassembly, acpiexec logs, freshly compiled EDK2 LZMA test harness)

## Overall verdict

**PASS — all checks 1–7 pass.** No byte-level or structural mismatch found.

| # | Check | Result |
|---|-------|--------|
| 1 | Combined image integrity / diff scope / sub-image equality | **PASS** |
| 2 | Outer FV / FFS / GUIDed LZMA section / 0x80 prefix / 0xFF tail | **PASS** |
| 3 | Nested FV header, 112 FFS files, file1/file2, other 110 files, PCCT removal | **PASS** |
| 4 | SSDT3 disassembly and acpiexec namespace evaluation with original DSDT | **PASS** |
| 5 | MPAM BL31 patch intact, stub bytes, FIP header unchanged, diff counts | **PASS** |
| 6 | LZMA stream decode (FORMAT_ALONE, raw LZMA1, xz, EDK2 LzmaDecode, EOS) | **PASS** |
| 7 | Consolidated PASS/FAIL + caveats | **PASS** |

## Input hashes

| File | SHA-256 | Expected | Result |
|------|---------|----------|--------|
| `p0_combined.bin` | `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` | `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` | **MATCH** |
| `original.bin` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` | **MATCH** |
| `/mnt/wd18T_resources/tmp/hi1620/hi1620` | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` | same as original | **UNCHANGED / MATCH** |
| `p0_acpi_only.bin` | `4c2cf6ca33708c45790b307356656e9dbb5a3fbc63ce8f384309423d668c063c` | — | recorded |
| `p0_mpam_only.bin` | `f7c0691fd87dffbd6695b871632abb2d3cec75ebc5f36b17f86929d51c64f19c` | — | recorded |

All images are 16,777,216 bytes (16 MiB).

---

## 1. Combined image integrity — PASS

### Diff vs original (full 16 MiB raw image)

`p0_combined.bin` vs `original.bin`:

- **6,340 contiguous changed-byte ranges, 1,628,478 changed bytes total.**
- All changed bytes lie in exactly two disjoint regions:

| Region | Bounds | Ranges | Changed bytes | Actual first/last changed bytes |
|--------|--------|--------|---------------|----------------------------------|
| ACPI / outer FFS | `0x95eb38..0xaeddf4` (exclusive end) | 6,337 | 1,628,446 | first `0x95eb48`, last `0xaeddf3` |
| BL31 patch | `0xba314c..0xbb1eb3` (inclusive; exclusive end `0xbb1eb4`) | 3 | 32 | `0xba314c..0xba314f`, `0xba32e4..0xba32e7`, `0xbb1e9c..0xbb1eb3` |
| **Total** | disjoint (gap `0xaeddf4..0xba314c`) | **6,340** | **1,628,478** | — |

BL31 patch ranges:
- `0xba314c..0xba3150` (4 bytes)
- `0xba32e4..0xba32e8` (4 bytes)
- `0xbb1e9c..0xbb1eb4` (24 bytes)

Complement checks against `original.bin`:
- `combined[0x000000:0x95eb38] == original[...]` — True
- `combined[0xaeddf4:0xba314c] == original[...]` — True
- `combined[0xbb1eb4:0x1000000] == original[...]` — True

No changed byte exists outside the two expected regions.

### Sub-image equality

Region SHA-256 values:

| Region | original | p0_combined | p0_acpi_only | p0_mpam_only |
|--------|----------|-------------|--------------|--------------|
| ACPI `0x95eb38..0xaeddf4` | `dc52ac49…c1cdec` | `669185d2…16c958` | `669185d2…16c958` | `dc52ac49…c1cdec` |
| BL31 `0xba314c..0xbb1eb4` | `788dfdd9…264e8e` | `c092c245…23ba8f` | `788dfdd9…264e8e` | `c092c245…23ba8f` |

Exact slice comparisons:
- `combined[0x95eb38:0xaeddf4] == p0_acpi_only[0x95eb38:0xaeddf4]` — **True**
- `combined[0xba314c:0xbb1eb4] == p0_mpam_only[0xba314c:0xbb1eb4]` — **True**
- All of `combined` outside the ACPI region equals `p0_mpam_only` — **True**
- All of `combined` outside the BL31 region equals `p0_acpi_only` — **True**
- `p0_acpi_only` differs from original only in ACPI (6,337 ranges / 1,628,446 bytes); `p0_mpam_only` differs only in BL31 (3 ranges / 32 bytes).

**Caveat (interpretation, not a failure):** "changed bytes are exactly the union of the two regions" holds in the sense that every changed byte is confined to the union and both regions contain changes. It is not a claim that every byte in those intervals changed: the ACPI region has 1,628,446 changed bytes out of 1,635,004, and the BL31 region has only 32 changed bytes across a 60,776-byte span. In particular the first 16 FFS-header GUID bytes (`0x95eb38..0x95eb47`) are unchanged, so the first changed byte is `0x95eb48`. This is normal and expected.

---

## 2. Outer FV / FFS / GUIDed LZMA section — PASS

### Outer FV at `0x8a0000`

- FileSystemGuid: `8c8ce578-8a3d-4f1c-9935-896185c32dd3` (FFS2)
- FvLength: `0x2e0000` (FV ends at `0xb80000`)
- Signature `_FVH` at `0x8a0028`; revision `0x02`; HeaderLength `0x48`
- Checksum field: `0x57e0`; 16-bit word sum of header = `0x0000` → **VALID**
- BlockMap: `0x2e × 0x10000` = `0x2e0000`; terminator present
- Header unchanged between original and combined (diff begins at `0x95eb48`)

### Target FFS file at `0x95eb38`

GUID: `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`, type `0x0b` (FV_IMAGE), attributes `0`, state `0xf8`, FileChecksum `0xaa`.

| Field | original | p0_combined |
|-------|----------|-------------|
| FFS size | `0x18f2bc` (end `0xaeddf4`) | `0x18d98a` (end `0xaec4c2`) |
| Header checksum byte | `0xfc` | `0x47` |
| Header checksum valid (`sum(header) - FileChecksum - State == 0 mod 256`) | yes | **yes** |

- New FFS size equals `24 + 0x18d972` (header + GUIDed section), consistent.
- FFS shrink vs original: `0x1932` = 6,450 bytes.

### GUIDed LZMA section at `0x95eb50`

- Section size: `0x18d972` (original `0x18f2a4`)
- Section type: `0x02` (EFI_SECTION_GUID_DEFINED)
- Section GUID: `ee4e5898-3914-4259-9d6e-dc7bd79403cf` (LZMA custom decompress)
- DataOffset: `0x18`; Attributes: `0x0001` (PROCESSING_REQUIRED)
- Payload starts `0x95eb68`; payload length `0x18d95a` = 1,628,506 bytes
- Section end `0x95eb50 + 0x18d972 = 0xaec4c2`, exactly FFS end.

### LZMA header and decode

- 13-byte header (identical original/new): `5d 00 00 00 01 c0 c5 a5 00 00 00 00 00`
  - properties `0x5d` → lc=3, lp=0, pb=2
  - dictionary size `0x01000000`
  - uncompressed size `0x00a5c5c0` = 10,864,064 bytes
- Decodes to **exactly `0xa5c5c0` bytes** (see §6 for all decoder evidence).
- New decompressed SHA-256: `ea7374a067cf98b1c7e069613a445379e2eae1b2e65adcd15a6ddf18c22155dc`
- Original decompressed SHA-256: `f81d96f8d6905ff874beef9da3a1e1e514370fdac55ecafed433371d2f9baf86`

### Preserved 0x80 prefix

Decompressed image begins with:
- `0x0000..0x007c`: RAW section, size `0x7c`, type `0x19` (0x78 bytes of zero payload)
- `0x007c..0x0080`: FV_IMAGE section header, size `0xa5c544`, type `0x17`; nested FV data starts at `0x0080`
- `0x0000..0x0080` prefix is byte-identical between original and combined — **True**

### Outer tail 0xFF

- New FFS end `0xaec4c2`; 6 alignment padding bytes `0xaec4c2..0xaec4c8` are `ff ff ff ff ff ff`
- Free space `0xaec4c8..0xb80000` length `0x93b38` is **all 0xFF**
- Entire tail from FFS end to FV end `0xaec4c2..0xb80000` (length `0x93b3e`) is **all 0xFF**
- Original tail `0xaeddf4..0xb80000` (length `0x9220c`) was also all 0xFF.

**PASS.**

---

## 3. Nested FV / 112 FFS files / changed files — PASS

Offsets below are given as **nested-relative** (from nested FV start) to match the task’s offsets (`0x4b6978`, `0x4d7238`), with **absolute** offsets in the decompressed image (`nested-relative + 0x80`) where useful.

### Nested FV header at decompressed `0x0080`

- FileSystemGuid: `8c8ce578-8a3d-4f1c-9935-896185c32dd3`
- FvLength: `0xa5c540` → ends at `0x80 + 0xa5c540 = 0xa5c5c0` (end of decompressed image)
- HeaderLength `0x48`, checksum field `0x9990`, 16-bit header word sum `0x0000` → **VALID**
- Revision `0x02`; BlockMap `0x29715 × 0x40` = `0xa5c540`
- Header identical original/new

### FFS file inventory

- **112 FFS files** parsed in both original and combined; same GUID set and same order.
- Every file: 8-byte aligned, state `0xf8`, header checksum valid, FileChecksum byte `0xaa`.
- 77 alignment gaps (all bytes `0xFF`), total 298 bytes in new (original: 77 gaps, 304 bytes, all `0xFF`).
- First FFS at nested-relative `0x48` (absolute `0xc8`).
- Trailing free space in new nested FV: absolute `0xa5c530..0xa5c5c0` = nested-relative `0xa5c4b0..0xa5c540`, length `0x90` = 144 bytes, **all 0xFF**. Original had no trailing free space (last file ended at `0xa5c5c0`).

### Exactly two modified files

Only 2 of 112 files differ from original (full-file byte comparison):

| Index | GUID | Original nested offset / size | New nested offset / size | Change |
|-------|------|-------------------------------|--------------------------|--------|
| 55 | `7e374e25-8e01-4fee-87f2-390c23c606cd` (file1) | `0x4b6978` / `0xac9c` | `0x4b6978` / `0xad76` | +1 section, size +0xda |
| 59 | `bdd079a1-d3e7-4427-a21a-caae62838919` (file2) | `0x4d7160` / `0x1cd3a` | `0x4d7238` / `0x1cbd6` | PCCT removed, size −0x164; shifted +0xd8 |

All other **110 files are byte-identical** to original (including their 24-byte FFS headers), accounting for offset shifts:

- indices 0–54 (before file1): shift 0
- file1 index 55: same offset, modified
- indices 56–58: shift **+0xd8** (+216)
- file2 index 59: modified, shifted **+0xd8**
- indices 60–111: shift **−0x90** (−144)

Supporting checks:
- Decompressed prefix `0x000000..0x4b69f8` (0x80 prefix, nested FV header, first 55 FFS files) is byte-identical original/new.
- File1 header differs only at absolute `0x4b6a08` (header checksum), `0x4b6a0c`, `0x4b6a0d` (size low bytes).
- File1 old content `0x4b6a10..0x4c1694` is byte-identical.
- New files idx60..111 from absolute `0x4f3e90` through `0xa5c530` equal original tail from `0x4f3f20` through `0xa5c5c0` (length `0x5686a0`) — **True**.

### File1 (`7e374e25…`) — PASS

- New size `0xad76`; header checksum field `0x6d`, valid.
- **10 RAW sections** (all type `0x19`); no trailing bytes inside file.
- First 9 sections are byte-identical to original file1’s 9 sections (headers, payloads, and alignment padding; section 6 has a preserved 2-byte `00 00` pad).
  - Sizes: `0x164, 0x224, 0x1a4, 0x164, 0x164, 0x29c4, 0x6d8a, 0x7ac, 0x594`
  - Section 6 payload is DSDT (28,038 bytes) — unchanged.
- 10th section: nested-relative `0x4c1614` (absolute `0x4c1694`), size `0xda` = 218, type `0x19`, payload length 214 bytes at absolute `0x4c1698`.
- 10th payload is **byte-identical to `/tmp/opencode/hi1620/fix_work/fix_ssdt.aml`** (214 bytes, SHA-256 `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb`).
- ACPI header: signature `SSDT`, length `0xd6` (214), revision `2`, checksum `0xd4`, sum of all bytes mod 256 = 0 → **checksum valid**; OEM ID `HUAWEI`; OEM Table ID `D920FIX ` (8 bytes, trailing space); OEM Revision `1`; creator ID `INTL`; creator revision `0x20200925`.

### File2 (`bdd079a1…`) — PASS

- New nested offset `0x4d7238` (absolute `0x4d72b8`), size `0x1cbd6`; header checksum field `0xd5`, valid.
- New file content (after 24-byte header) is **exactly** original file content with its first `0x164` bytes removed: `new_content == orig_content[0x164:]` — **True** (includes padding).
- Original had 3 RAW sections:
  1. `PCCT`, section size `0x164` (payload 352 bytes / `0x160`), payload starts `PCCT`
  2. `SSDT` (SSDT1), section size `0xe64e` (payload 58,954 bytes)
  3. `SSDT` (SSDT2), section size `0xe56e` (payload 58,730 bytes)
- New file has **exactly 2 RAW sections**:
  - sec0 size `0xe64e`, signature `SSDT` — byte-identical to original sec1
  - sec1 size `0xe56e`, signature `SSDT` — byte-identical to original sec2
- PCCT section completely absent; no SSDT3 in file2.
- PCCT signature occurrences:
  - original decompressed: 2 occurrences, at absolute `0x4d71fc` and `0x4d7340` (both inside the removed PCCT section)
  - new decompressed image: **0**
  - new nested FV (`0x80..0xa5c5c0`): **0**

**PASS.**

---

## 4. SSDT3 validation and namespace evaluation — PASS

- DSDT extracted directly from new file1 section 6: 28,038 bytes (`0x6d86`), SHA-256 `88a1a0f07d916cb2767ff28af9fbc8ca01b1007ecc1472231943099ededbf954`; **identical to original DSDT** (byte-for-byte and hash).
- SSDT3 extracted directly from new file1 section 9: identical to `fix_ssdt.aml` (see §3).

### iasl disassembly

- `iasl -d ssdt3.aml` (ACPICA 20200925) exits rc=0:
  - Recognized as valid ACPI table: `SSDT 0x0000D6 (v02 HUAWEI D920FIX  00000001 INTL 20200925)`
  - Disassembly has 5 `External` declarations and exactly 5 `Name` objects:
    - `Scope (\_SB.I2C4.RTC0) { Name (_HID, "DIXY0001") }`
    - `Scope (\_SB.DDR0..DDR3) { Name (_STA, Zero) }`
  - No parse/disassembly errors.

### acpiexec load + evaluation with original DSDT

`acpiexec -di -dt -b "<evaluate commands>" dsdt.bin ssdt3.aml` exits rc=0:

- `2 ACPI AML tables successfully acquired and loaded`
  - DSDT: 1566 objects, 328 devices, 22 regions, 86 methods
  - SSDT (`D920FIX `): 5 objects, 0 devices, 0 regions, 0 methods
- Namespace contains 1580 objects.

Evaluation results:

| Object | Expected | Observed |
|--------|----------|----------|
| `\_SB.I2C4.RTC0._HID` | `"DIXY0001"` | `[String] Length 08 = "DIXY0001"` |
| `\_SB.I2C4.RTC0._CID` | `{"RX8900"}` | `[Package] Contains 1 Elements: [String] Length 06 = "RX8900"` |
| `\_SB.I2C4.RTC0._STA` | `0x0F` | `[Integer] = 000000000000000F` |
| `\_SB.DDR0._HID` | `"HISI0233"` | `[String] Length 08 = "HISI0233"` |
| `\_SB.DDR0._STA` | `0` | `[Integer] = 0000000000000000` |
| `\_SB.DDR1._HID` | `"HISI0233"` | `[String] Length 08 = "HISI0233"` |
| `\_SB.DDR1._STA` | `0` | `[Integer] = 0000000000000000` |
| `\_SB.DDR2._HID` | `"HISI0233"` | `[String] Length 08 = "HISI0233"` |
| `\_SB.DDR2._STA` | `0` | `[Integer] = 0000000000000000` |
| `\_SB.DDR3._HID` | `"HISI0233"` | `[String] Length 08 = "HISI0233"` |
| `\_SB.DDR3._STA` | `0` | `[Integer] = 0000000000000000` |

- No `ACPI Error`, `AE_*` exception, namespace conflict, or warning in the DSDT+SSDT3 run.
- Baseline DSDT-only run confirms SSDT3 supplies only previously missing objects: `RTC0._HID` and `DDR0..DDR3._STA` return `AE_NOT_FOUND` without SSDT3, while `RTC0._CID`, `RTC0._STA`, and `DDR0..3._HID` already exist in DSDT. This also proves there is no duplicate-name/namespace conflict when both are loaded.
- **Caveat:** acpiexec prints one benign allocation-tracking line, `0x1 Outstanding allocations after evaluation of \_SB.I2C4.RTC0._CID`. It is not an ACPI namespace/status error (`AE_*`), exit code is 0, and all evaluations succeed. Earlier non-`-dt` logs may additionally show an exit-time “Outstanding cache allocations” tool message; that is acpiexec bookkeeping, not a namespace failure.

DSDT disassembly also confirms original definitions: `RTC0` has `_CID={"RX8900"}` and `Method(_STA){Return(0x0F)}` with no `_HID`; `DDR0..DDR3` have `_HID="HISI0233"` and no `_STA`.

**PASS.**

---

## 5. MPAM BL31 patch intact / FIP header unchanged — PASS

### FIP header

- FIP magic `0xAA640001` found at raw offset `0xba0000` (only occurrence).
- Header bytes (`0xba0000..0xba0010`): `01 00 64 aa 78 56 34 12 00 00 00 00 00 00 00 00`
  - magic `0xaa640001`, serial `0x12345678`, flags `0`
  - **identical original vs combined**
- TOC entries (`0xba0010..0xba00b0`) identical; all FIP bytes `0xba0000..0xba314c` identical original vs combined.
- BL31 entry (UUID `47d4086d-4cfe-9846-9b95-2950cbbd5a00`): offset `0x30c0`, size `0x10230` → raw `0xba30c0..0xbb32f0`; all patch locations fall inside this image.

### Two BL callsites

| Offset | Original word / instruction | New word / instruction | BL target |
|--------|-----------------------------|------------------------|-----------|
| `0xba314c` | `0xd2800000` `mov x0, #0` | `0x94003b54` `bl #0xbb1e9c` | `0xba314c + 0xed50 = 0xbb1e9c` |
| `0xba32e4` | `0xd2800000` `mov x0, #0` | `0x94003aee` `bl #0xbb1e9c` | `0xba32e4 + 0xebb8 = 0xbb1e9c` |

Both target the same stub at `0xbb1e9c`; imm26 values are `0x3b54` and `0x3aee`.

### Stub bytes at `0xbb1e9c..0xbb1eb4` (24 bytes)

New bytes: `00 00 90 d2 00 3c 50 d3 00 a5 1e d5 df 3f 03 d5 00 00 80 d2 c0 03 5f d6`

| Address | Word | Disassembly |
|---------|------|-------------|
| `0xbb1e9c` | `0xd2900000` | `mov x0, #0x8000` |
| `0xbb1ea0` | `0xd3503c00` | `lsl x0, x0, #0x30` (→ `0x8000000000000000`, bit 63) |
| `0xbb1ea4` | `0xd51ea500` | `msr mpam3_el3, x0` |
| `0xbb1ea8` | `0xd5033fdf` | `isb` |
| `0xbb1eac` | `0xd2800000` | `mov x0, #0` |
| `0xbb1eb0` | `0xd65f03c0` | `ret` |

- Stub restores `x0 = 0`, matching the original `mov x0,#0` before the following `msr cptr_el3, x0` at both callsites.
- Both callsites are in BL31 init sequences that make many `bl` calls; `x30` is not live across these points, so BL clobbering LR is not an issue.
- **Caveat:** the 24-byte stub overlays existing ASCII bytes at `0xbb1e9c` (`"handled Interrupt Except"`, original bytes `68 61 6e 64 6c 65 64 20 49 6e 74 65 72 72 75 70 74 20 45 78 63 65 70 74`), truncating that message-string fragment. This is a rodata/string region, not executable code; no other BL31 code is modified beyond the two callsites and stub.

### Diff ranges and total counts

- BL31 patch region changed bytes: 3 ranges / **32 bytes**:
  - `0xba314c..0xba3150` (4)
  - `0xba32e4..0xba32e8` (4)
  - `0xbb1e9c..0xbb1eb4` (24)
- Combined vs original total: **6,340 ranges / 1,628,478 bytes** (6,337 / 1,628,446 ACPI + 3 / 32 BL31).
- Combined vs `p0_acpi_only`: 3 ranges / 32 bytes (BL31 only).
- Combined vs `p0_mpam_only`: 6,337 ranges / 1,628,446 bytes (ACPI only).
- All ranges disjoint; FIP header unchanged.

**PASS.**

---

## 6. LZMA stream decode / EOS compatibility — PASS

New payload (`new_payload.lzma`, 1,628,506 bytes = `0x18d95a`) and original payload extracted from GUIDed sections.

| Decoder | Result | Output length | Notes |
|---------|--------|---------------|-------|
| Python `lzma.decompress(..., FORMAT_ALONE)` | OK | `0xa5c5c0` (10,864,064) | SHA-256 `ea7374a0…22155dc` |
| Python `LZMADecompressor(FORMAT_RAW, FILTER_LZMA1, lc=3, lp=0, pb=2, dict=0x1000000)` | OK | `0xa5c5c0` | `eof=True`, `unused=0`; consumed all `0x18d94d` stream bytes |
| `xz -dc` (XZ Utils 5.4.1) | rc=0 | `0xa5c5c0` (10,864,064) | identical SHA-256 to Python output |
| EDK2 `LzmaDecode` (`stable201903`, `stable201911`, `stable202102` prebuilt harnesses and freshly compiled `test_lzma_own`) | res=0, status=1 (`LZMA_STATUS_FINISHED_WITH_MARK`) | `0xa5c5c0` | `srcLen=0x18d94d`, `in_avail=0`; FNV1a `0xadc0d8748454a30b` matches decoded file |
| EDK2 `LzmaDecode` with `LZMA_FINISH_ANY` | res=0, status=2 (`NOT_FINISHED`) | `0xa5c5c0` | stops at declared output size leaving 6-byte EOS marker (`srcLen=0x18d947`, 6 bytes remaining) |

EOS marker compatibility:
- Original payload stream (`0x18f27f` bytes after header) has **no** end marker: EDK2 with `LZMA_FINISH_END` returns status=4 `MAYBE_FINISHED_WITHOUT_MARK`, res=0; Python raw `eof=False`.
- New payload stream (`0x18d94d` bytes after header) **does include a valid 6-byte EOS marker**: Python raw `eof=True`, `unused=0`; EDK2 with `LZMA_FINISH_END` returns status=1 `FINISHED_WITH_MARK`, res=0, all input consumed. EDK2 `LzmaDecompress` calls `LzmaDecode` with `LZMA_FINISH_END`, so the new stream hits the clean finished-with-mark path.
- 13-byte LZMA header is identical original vs new (`5d 00 00 00 01 c0 c5 a5 00 00 00 00 00`); declared uncompressed size `0xa5c5c0` is unchanged.

**PASS.**

---

## 7. Consolidated PASS/FAIL and caveats

1. **Combined integrity — PASS.** SHA-256 matches expected; original and `/mnt` image unchanged; 6,340 ranges / 1,628,478 bytes confined to ACPI `0x95eb38..0xaeddf4` (6,337/1,628,446) and BL31 `0xba314c..0xbb1eb3` (3/32); regions disjoint; ACPI slice equals `p0_acpi_only`; FIP/BL31 slice equals `p0_mpam_only`; complement equals original.
   - *Caveat:* “exactly the union” is true as containment/bounds, not every-byte-in-interval equality; first ACPI diff is `0x95eb48` because FFS GUID bytes are unchanged.
2. **Outer FV/FFS/LZMA — PASS.** FV `0x8a0000` header/checksum valid; FFS `0x95eb38` size `0x18d98a`, header checksum valid, end `0xaec4c2`; GUIDed section size `0x18d972`, data offset `0x18`, LZMA payload decodes to exactly `0xa5c5c0`; 0x80 RAW+FV_IMAGE prefix preserved byte-for-byte; tail `0xaec4c2..0xb80000` all 0xFF.
3. **Nested FV — PASS.** Header/checksum valid; 112 FFS files, all aligned, headers valid, state `0xf8`; trailing `0x90` bytes all 0xFF; only file1 (idx55) and file2 (idx59) modified; other 110 files byte-identical at expected shifts; file1 has 10 RAW sections with first 9 identical and 10th = `fix_ssdt.aml` (214 bytes, checksum 0); file2 has only 2 identical SSDT RAW sections, PCCT removed; 0 PCCT signature occurrences in new decompressed image/nested FV.
4. **SSDT3 / namespace — PASS.** iasl disassembly clean; acpiexec loads DSDT+SSDT3 with no namespace errors and returns `RTC0._HID="DIXY0001"`, `RTC0._CID={"RX8900"}`, `RTC0._STA=0x0F`, `DDR0..3._HID="HISI0233"`, `DDR0..3._STA=0`; DSDT unchanged vs original.
   - *Caveat:* acpiexec emits one benign internal allocation-tracking line after evaluating `RTC0._CID`; no `AE_*`/ACPI error and rc=0.
5. **MPAM BL31 / FIP — PASS.** FIP header and all bytes before `0xba314c` unchanged; two `BL` instructions at `0xba314c` and `0xba32e4` target `0xbb1e9c`; 24-byte stub bytes verified (`mov x0,#0x8000; lsl #48; msr mpam3_el3,x0; isb; mov x0,#0; ret`); diff range 3 ranges/32 bytes; combined totals 6,340 ranges/1,628,478 bytes.
   - *Caveat:* stub overwrites 24 bytes of existing ASCII string `"handled Interrupt Except"` at `0xbb1e9c`; it is rodata text, not code.
6. **LZMA decoders / EOS — PASS.** Python FORMAT_ALONE, raw LZMA1 filters, `xz -dc`, and EDK2 `LzmaDecode` (including freshly compiled harness) all decode to `0xa5c5c0`; new stream carries a valid EOS marker (`FINISHED_WITH_MARK`, all input consumed), whereas original lacked EOS (`MAYBE_FINISHED_WITHOUT_MARK`); header and uncompressed size identical.
7. **Report / verdict — PASS.** No mismatch requiring repair revision 3 identified.

### Evidence artifacts in `verify_rev2_bin/`

- `orig_payload.lzma`, `new_payload.lzma` — extracted GUIDed LZMA payloads
- `orig_decomp.bin`, `new_decomp.bin` — decoded `0xa5c5c0` images
- `dsdt.bin`, `dsdt_orig.bin`, `ssdt3.aml`, `dsdt.dsl`, `ssdt3.dsl` — extracted ACPI tables and iasl output
- `acpiexec_dsdt_ssdt3.log`, `acpiexec_dsdt_only.log` — independent acpiexec runs
- `test_lzma_own` — freshly compiled EDK2 stable202102 `LzmaDecode` harness
- `orig_nested_files.json`, `new_nested_files.json` — parsed 112-file inventories
- `iasl_standalone`, `iasl_ssdt3.out`, `iasl_dsdt.out` — tool copy and logs
