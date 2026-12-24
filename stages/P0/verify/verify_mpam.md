# Independent Verification — P0-1 MPAM Patch & `p0_combined.bin` Composition

Date: 2026-12-23
Verifier: independent verify agent (read-only on protected files; all analysis re-derived from raw bytes with independent Python + Capstone 5.0.7).
Scratch scripts: `/tmp/opencode/hi1620/fix_work/verify_mpam/` (`full.py`, `context.py`, `deep.py`, `refs2.py`, `panic_ctx.py`, `panic_trace.py`, `header.py`, `ffs2.py`, `final.py`).

## Verdict

| Item | Verdict |
|---|---|
| **P0-1 MPAM implementation (byte-level: sites, BL targets, stub decode, MSR encoding, x0 value, placement)** | **PASS** |
| **Combined image composition / integrity (`p0_combined.bin`)** | **PASS** |
| **Runtime execution on Hi1620 hardware (FEAT_MPAM presence, boot test)** | **UNVERIFIED** (cannot be proven from the image; see caveats) |

No byte-level, encoding-level, or composition-level failure was found. Two non-fatal caveats and one unverified hardware dependency are detailed below.

---

## 1. Inputs and reference integrity

| File | Size | SHA-256 |
|---|---:|---|
| `original.bin` | 16,777,216 (`0x1000000`) | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` |
| `/mnt/wd18T_resources/tmp/hi1620/hi1620` | 16,777,216 | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` (matches original; unchanged) |
| `p0_combined.bin` | 16,777,216 | `ec01992c1147fb9adf77af5ce95f6d2b55e047df5d262d26b40010e5d3c38ada` |
| `p0_mpam_only.bin` | 16,777,216 | `f7c0691fd87dffbd6695b871632abb2d3cec75ebc5f36b17f86929d51c64f19c` |
| `p0_acpi_only.bin` | 16,777,216 | `44746f0e50a555beb15d8deabfd66104373c45a75a9d26b6fe7edcf612088da4` |

Reference `original.bin` still matches the required SHA-256. `/mnt/wd18T_resources/tmp/hi1620/hi1620` is byte-identical to it. No protected file was modified.

---

## 2. FIP at `0xba0000` (independently parsed)

64-bit LE magic at `0xba0000` = `0x12345678aa640001` (header fields: `name=0xaa640001`, `serial_number=0x12345678`, `flags=0`). TOC entries start at `+0x10`, stride 40 bytes (`16-byte uuid + 3×u64`), terminated by zero UUID + size 0.

| # | Entry offset | Raw UUID bytes | TF-A UUID identity | `offset` | `size` | `flags` |
|---|---|---|---:|---:|---:|---:|
| 0 | `0xba0010` | `5ff9ec0b4d223e4da544c39d81c73f0a` | `UUID_TRUSTED_BOOT_FIRMWARE_BL2` | `0xb0` | `0x3010` | `0` |
| 1 | `0xba0038` | `47d4086d4cfe98469b952950cbbd5a00` | **BL31**, UUID string `6d08d447-fe4c-4698-9b95-2950cbbd5a00` | `0x30c0` | `0x10230` | `0` |
| 2 | `0xba0060` | `d6d0eea7fcead54b97829934f234b6e4` | `UUID_NON_TRUSTED_FIRMWARE_BL33` | `0x132f0` | `0x182` | `0` |
| 3 | `0xba0088` | all zero | TOC terminator | `0x13472` | `0` | `0` |

- The raw UUID bytes for entry 1 exactly match TF-A's `UUID_EL3_RUNTIME_FIRMWARE_BL31` byte macro; interpreting those bytes as a GUID gives the required UUID `6d08d447-fe4c-4698-9b95-2950cbbd5a00`.
- **BL31 absolute range: `0xba30c0 .. 0xbb32f0`** (`size 0x10230`). All three patched ranges lie inside it.
- **FIP header + TOC (`0xba0000..0xba00b0`) is byte-identical between original and combined**, and every entry field parses identically. FIP end = `0xba0000 + 0x13472 = 0xbb3472`, followed by `0xff` padding.
- No FIP entry has hash/signature flags (`flags=0` for header and all entries; no certificate entries).
- Observation (pre-existing, unchanged): entry 2 labeled BL33 is 0x182 bytes of ASCII text (`# Ignore miscellaneous files...`, a `.gitignore` blob), not executable code. It is identical to original and unrelated to the patch.

---

## 3. Init-pattern occurrences

Pattern: `ff 44 03 d5 00 00 80 d2 40 11 1e d5`
(Actual decode of the original sequence, see §4: `msr daifclr,#4; mov x0,#0; msr cptr_el3,x0`.)

| Image | Occurrences |
|---|---|
| `original.bin` (whole image) | `0xb90084`, `0xba3148` (BL31 rel `0x88`), `0xba32e0` (BL31 rel `0x220`) |
| `p0_combined.bin` (whole image) | `0xb90084` only |
| BL31 only (combined) | **0 remaining** |

- Both BL31 occurrences were patched.
- `0xb90084` is outside BL31 and outside the FIP. It lies in the **BL1** image at `0xb90000..0xba0000` (identified by its own entrypoint code at `0xb90000`, vector at `0xb93000`, and BL1 strings `"Booting Trusted Firmware"`, `"BL1: Booting BL2"`, `"bl1_init_bl2_mem_layout"`, TF-A `v1.4(release):3eef59d-dirty`). It is byte-identical to original, i.e. intentionally unchanged/out of scope. Since the original sequence only writes `CPTR_EL3` and not `MPAM3_EL3`, leaving BL1 unchanged does not undo the MPAM write; BL31 executes later and sets `MPAM3_EL3` on both its cold and warm entry blocks.

---

## 4. Patched call sites and original sequence semantics

Both sites are the middle `mov x0,#0` of identical early-init sequences inside BL31's two entry blocks (cold entry at `0xba30c0`, second/warm entry block at `0xba3258`; the sequence is at +0x88 in each block).

Original 12-byte pattern at site 1 (`0xba3148`) and site 2 (`0xba32e0`) decodes as:

```
0xba3148: ff4403d5  msr daifclr, #4
0xba314c: 000080d2  mov x0, #0        <-- replaced by BL
0xba3150: 40111ed5  msr cptr_el3, x0  <-- unchanged; requires x0 == 0
```

(and identically at `0xba32e0/0xba32e4/0xba32e8`).

Important semantic finding: this is **not** an MPAM-specific sequence; it is generic early EL3 init that ends by writing `CPTR_EL3 = 0`. Therefore the stub's trailing `mov x0,#0` is essential so the following `msr cptr_el3, x0` still writes 0. The stub does restore x0=0 before returning, so the original `CPTR_EL3` write is preserved.

| Site | Original word | Patched word | Patched bytes | Opcode `[31:26]` | `imm26` | Computed target | Capstone decode |
|---|---|---|---|---:|---:|---:|---|
| `0xba314c` (BL31 rel `0x8c`) | `0xd2800000` (`mov x0,#0`) | `0x94003b54` | `54 3b 00 94` | `0x25` = **BL** | 15188 (`0x3b54`) | `0xba314c + 4*15188 = 0xbb1e9c` | `bl #0xbb1e9c` |
| `0xba32e4` (BL31 rel `0x224`) | `0xd2800000` (`mov x0,#0`) | `0x94003aee` | `ee 3a 00 94` | `0x25` = **BL** | 15086 (`0x3aee`) | `0xba32e4 + 4*15086 = 0xbb1e9c` | `bl #0xbb1e9c` |

Both are `BL` (sets `x30` to `site+4`), not `B`; both targets equal the stub start `0xbb1e9c` exactly.

Control-flow/register safety:
- The stub's `ret` returns to `site+4` (`0xba3150` / `0xba32e8`), where `msr cptr_el3, x0` executes with x0=0 (as restored by the stub).
- `x30` is clobbered by the `BL`, but in both entry blocks x30 is already dead: a prior `bl #0xbae938` at `0xba3130` (cold) / `0xba32c8` (warm) already clobbered x30, and the entry paths tail-branch to `0xbaeb34` rather than returning via x30.
- The stub touches only `x0` (restored to 0, identical to the original `mov x0,#0`) and does not alter NZCV or other registers. `movz`/`lsl`/`msr`/`isb`/`mov`/`ret` do not set condition flags.

---

## 5. Stub decode and MPAM3_EL3 semantics

Stub at `0xbb1e9c` (BL31 relative `0xeddc`), bytes `00 00 90 d2 00 3c 50 d3 00 a5 1e d5 df 3f 03 d5 00 00 80 d2 c0 03 5f d6`:

| Address | Word | Bytes | Decode |
|---|---|---|---|
| `0xbb1e9c` | `0xd2900000` | `000090d2` | `mov x0, #0x8000` |
| `0xbb1ea0` | `0xd3503c00` | `003c50d3` | `lsl x0, x0, #0x30` |
| `0xbb1ea4` | `0xd51ea500` | `00a51ed5` | `msr mpam3_el3, x0` |
| `0xbb1ea8` | `0xd5033fdf` | `df3f03d5` | `isb` |
| `0xbb1eac` | `0xd2800000` | `000080d2` | `mov x0, #0` |
| `0xbb1eb0` | `0xd65f03c0` | `c0035fd6` | `ret` |

- Value computation: `0x8000 << 48 = 0x8000000000000000` (bit 63 = 1, bit 62 = 0, all other bits 0). This sets `MPAM3_EL3.MPAMEN = 1`, `TRAPLOWER = 0` (and zeroes any other writable fields). Matches requirement.
- MSR word `0xd51ea500`: `o0=1` (op0=3), `op1=6`, `CRn=10`, `CRm=5`, `op2=0`, `Rt=0 (x0)` → system register `S3_6_C10_C5_0` = **MPAM3_EL3**. Capstone independently decodes it as `msr mpam3_el3, x0`. Encoding fields are correct.
- `isb` follows the MSR; final `mov x0,#0; ret` restores x0 and returns correctly.
- Whole-image scan for `msr/mrs S3_6_C10_C5_0`: original 0 hits; combined 1 hit, exactly at `0xbb1ea4` (the stub). No other code in the image writes or clears `MPAM3_EL3` later, so once set at BL31 entry it is not subsequently overwritten by firmware.

**Hardware caveat (UNVERIFIED):** the original 16 MiB image contains zero `MPAM` strings and zero `MPAM3_EL3` accesses; this stub is the sole MPAM3_EL3 access in the patched image. If the Hi1620 CPU does not implement FEAT_MPAM / `MPAM3_EL3`, executing this MSR at EL3 raises an Undefined Instruction exception on both boot paths. Hardware support cannot be established from the image; no boot/hardware test was performed.

---

## 6. Stub location, overwritten panic string, and references

- Stub start `0xbb1e9c`: 4-byte aligned (`%4 == 0`), BL31 relative `0xeddc`, range `0xbb1e9c..0xbb1eb4` (24 bytes), entirely within BL31 `[0xba30c0, 0xbb32f0)`.
- Original bytes at stub location: `68 61 6e 64 6c 65 64 20 49 6e 74 65 72 72 75 70 74 20 45 78 63 65 70 74` = ASCII `"handled Interrupt Except"`.
- These are bytes 2..25 of the 38-byte panic string **`"Unhandled Interrupt Exception in EL3.\n"`** at `0xbb1e9a..0xbb1ebf`. The overwrite leaves `"Un"` at `0xbb1e9a..0xbb1e9b` and `"ion in EL3.\n"` at `0xbb1eb4..0xbb1ebf`, with the stub in between. No adjacent string/data is touched.
- Reference scan (ADR/ADRP targets into `0xbb1e9a..0xbb1ebf` across all of BL31, plus 64-bit literal pointer search):
  - **Only one reference:** `0xbae718: adr x0, #0xbb1e9a` (BL31 rel `0xb658`), followed by `mov sp, x0; b #0xbae750`.
  - Context: this is the EL3 unhandled-interrupt crash-report path. `0xbae750` saves registers, calls `0xbae1f8`, then at `0xbae768` does `mov x4, sp` and `bl 0xbaeb58`; `0xbaeb58` (`asm_print_str`) does `ldrb w0,[x4],#1; cbz w0,done; ...` — i.e. it prints the NUL-terminated string at SP.
  - Because the stub's first byte at `0xbb1e9c` is `0x00`, the printed message is now **`"Un"`** (truncated) instead of `"Unhandled Interrupt Exception in EL3.\n"`. Impact: diagnostic-only degradation on the fatal unhandled-interrupt-in-EL3 crash path; no functional/boot-path impact. (Also, SP = `0xbb1e9a` points into rodata and the crash stack grows downward below `0xbb1e9a`, so stack writes do not overwrite the stub at `0xbb1e9c..0xbb1eb3`.)
  - No other ADR/ADRP or literal pointer references to the string or its interior were found.
- Executability concern: the stub is placed in BL31 `.rodata` (string area), not `.text`. At both call sites the MMU is off: the cold entry only ORs `0x100a` (A/SA/I bits) into `SCTLR_EL3` (does not set M/C; architectural reset M=0), the warm entry writes `SCTLR_EL3 = 0x30c50830` (M=0, C=0) at `0xba326c` and then ORs `0x100a` at `0xba32c0`, and the intervening `bl #0xbae938` chain (`0xbae180`/`0xbae950`) performs no `SCTLR_EL3` write. An exhaustive scan of all `msr sctlr_el3` instructions in BL31 confirms no MMU enable occurs before either call site. With translation off, instruction fetch from the rodata address is permitted, and the bytes are part of the loaded image (I-cache coherent). So execution from this region works on these two early paths. Caveat: placing code in `.rodata` is non-standard and would fault if any future/alternate path called these sites after MMU enable with that page mapped XN.

---

## 7. Diff enumeration and composition integrity

Independent diff (`orig` vs `comb`): **1,628,454 differing bytes** in 6,364 raw ranges; coarse structure:

| Region | Diff bytes | Exact ranges (outside huge ACPI payload) |
|---|---:|---|
| BL31/FIP (`>= 0xba0000`) | **32** | `0xba314c..0xba3150` (4): `000080d2` → `543b0094`<br>`0xba32e4..0xba32e8` (4): `000080d2` → `ee3a0094`<br>`0xbb1e9c..0xbb1eb4` (24): `68616e646c656420496e7465727275707420457863657074` → `000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6` |
| ACPI/FV window `[0x95eb38, 0xaeddf4)` | **1,628,422** | min diff `0x95eb48`, max diff `0xaeddf3` (outer FFS header checksum/size fields at `0x95eb48..0x95eb52` + recompressed LZMA payload `0x95ebff..0xaeddf3`) |
| Anywhere else | **0** | — |

Composition checks:
- `orig` vs `p0_mpam_only.bin`: exactly **32** diff bytes in the three ranges above; all inside BL31 `[0xba30c0, 0xbb32f0)`.
- `orig` vs `p0_acpi_only.bin`: **1,628,422** diff bytes; all inside `[0x95eb38, 0xaeddf4)`.
- Diff-set overlap between MPAM and ACPI patches: **0 bytes** (ACPI max `0xaeddf3`; MPAM min `0xba314c`, gap > 0x4b0000).
- `combined diff set == mpam diff set ∪ acpi diff set`: **True**; bytes differing outside the union: **0**.
- `p0_combined` ACPI window `[0x95eb38, 0xaeddf4)` == `p0_acpi_only` same window: **True**.
- `p0_combined` FIP region `[0xba0000, 0x1000000)` == `p0_mpam_only` same region: **True**.
- `p0_combined` outside MPAM diff bytes == `p0_acpi_only`: **True**; outside ACPI diff bytes == `p0_mpam_only`: **True**.
- Bytes `0x0..0x95eb38` identical to original; bytes `0xaeddf4..0xba0000` identical to original; bytes `0xbb32f0..0x1000000` identical to original (all BL2/BL33/FIP-header/padding/tail untouched).
- BL31 diff count = 32, min `0xba314c`, max `0xbb1eb3`; no other FIP bytes changed.
- FIP header+entries `0xba0000..0xba00b0` identical; BL2 payload `0xba00b0..0xba30c0` identical; BL33 payload `0xbb32f0..0xbb3472` identical.

ACPI region sanity (supplementary; P0-2/3/4 semantics not re-verified here):
- Outer FV at `0x8a0000..0xb80000`: header unchanged, header checksum `0x57e0` valid (`sum16 = 0`), all 28 FFS file header checksums valid in both original and combined.
- Changed file is the single outer FFS file @ `0x95eb38` (GUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`, type `0x0b`, state `0xf8`): size `0x18f2bc` → `0x18d8b7`, header checksum `0xfc` → `0x1b` (both pass PI header checksum rule), new end `0xaec3ef`; tail `0xaec3ef..0xb80000` is all `0xff` in combined. Its GUIDed section size `0x18f2a4` → `0x18d89f`; LZMA payload at `0x95eb68` decompresses (Python `lzma`, FORMAT_ALONE) to exactly `0xa5c5c0` bytes with a valid nested FV header (`_FVH`, len `0xa5c540`, header checksum valid). No outer file-data checksum attributes (`attr & 0x40`) are set in this FV.

---

## 8. Checksums / signatures

- **FIP:** no hash/signature fields populated. Header flags = 0, all three TOC entry flags = 0, no certificate entries. FIP header/entries unchanged. No FIP-internal checksum is invalidated.
- **Image header at `0x0`:** this is not a whole-image header — it is an IMU/T100 firmware header (`word0 = 0x14004000` = ARM64 `b #0x10000`; followed by header fields and a 32-byte blob at `0x2c`). It is mirrored at `0x5000` and duplicated identically at `0x200000`/`0x205000` (the whole `0x0..0x200000` bank equals the `0x200000..0x400000` bank). The 32-byte blob at `0x2c` does not match SHA-256/SHA-1/MD5 of the whole image (with/without zeroing the field) nor of tested candidate regions; it is unchanged in all four copies. The entire IMU region is untouched by both patch sets. No global image hash/signature covering the ACPI or FIP regions was found in this header.
- **UEFI FV headers:** at `0x800000`, `0x8a0000`, `0xb80000`, `0xbd0000`: all have header length `0x48` and valid 16-bit header checksums (`sum16 = 0`), and all headers are byte-identical to original. (The non-standard file header at `0xbd0048` fails strict PI header checksum in both original and combined; pre-existing and unchanged.)
- **FFS headers:** all files in FV `0x8a0000` have valid PI header checksums in both original and combined; the modified target file's checksum was updated correctly (`0xfc` → `0x1b`). No file-data checksum attribute is enabled in this FV, so no file-data checksum was invalidated.
- **External verification:** secure-boot / BIOS-guard / ROM-level signature verification (if any exists outside this image) cannot be assessed from the raw 16 MiB image; no such global signature field was found within it.

---

## 9. Caveats and risks

1. **Hardware FEAT_MPAM support is unverified.** The patched image's only MPAM3_EL3 access is the new stub (original image has none, and no `MPAM` strings). On a core without FEAT_MPAM, the `msr mpam3_el3, x0` would UNDEF at EL3 on both cold and warm BL31 entry paths. This is the main runtime risk.
2. **Overwritten panic string:** the "Unhandled Interrupt Exception in EL3.\n" crash message is truncated to `"Un"` because the stub's first byte is `0x00` at `0xbb1e9c`. Only the fatal EL3 unhandled-interrupt diagnostic path is affected; one ADR reference at `0xbae718`; no other references. No functional boot impact.
3. **Stub executes from `.rodata`:** safe at both call sites because MMU translation is off there (verified SCTLR_EL3 writes); non-standard placement is fragile if code paths or memory mappings change later.
4. **BL1 occurrence at `0xb90084` left unpatched (as scoped).** It is BL1, not BL31. It does not clear MPAM3_EL3 (the sequence is `msr daifclr; mov x0,#0; msr cptr_el3,x0`), and BL31 later sets MPAM3_EL3 on both entries. If any requirement needed MPAM enabled before BL31/lower-EL handoff, BL1 would not do it; lower ELs only run after BL31.
5. **Runtime behavior not tested:** no hardware boot or emulation test was performed; ACPI P0-2/3/4 table semantics were not re-verified (only composition/region equality and container/LZMA/FV/FFS header consistency were checked).
6. **Pattern semantics note:** the patched 12-byte sequence is generic `CPTR_EL3` init, not an MPAM init sequence; the stub correctly restores x0=0 so the following `msr cptr_el3, x0` remains correct. Do not "simplify" the stub by removing its trailing `mov x0,#0`.

---

## 10. Conclusion

- **P0-1:** PASS at the implementation/encoding level. Both BL31 entry-block occurrences are replaced by `BL` instructions whose computed targets are exactly `0xbb1e9c`; the stub decodes exactly to the required 6 instructions; x0 computes to `0x8000000000000000` (MPAMEN=1, TRAPLOWER=0); the MSR encodes `S3_6_C10_C5_0` (MPAM3_EL3); x0 is restored to 0 for the following `CPTR_EL3` write; all 32 changed bytes are inside BL31.
- **Combined image:** PASS for composition integrity. `p0_combined.bin` is the exact disjoint union of `p0_mpam_only.bin` (32 bytes, FIP/BL31) and `p0_acpi_only.bin` (1,628,422 bytes, ACPI/FV window), with zero overlap, zero unexpected changed bytes, unchanged FIP header/TOC, and valid outer FV/FFS header checksums.
- **Unverified:** hardware MPAM support / actual boot behavior (and external secure-boot signatures, if any).
