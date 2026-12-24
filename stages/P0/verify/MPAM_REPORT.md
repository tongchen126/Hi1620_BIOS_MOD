# P0-1 MPAM Fix Report (D920S10 / Hi1620 TF-A v1.4 BL31)

## Deliverables

| File | SHA-256 | Size |
|---|---|---|
| `original.bin` (read-only source, unchanged) | `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3` | 16777216 (`0x1000000`) |
| `p0_mpam_only.bin` (patched output) | `f7c0691fd87dffbd6695b871632abb2d3cec75ebc5f36b17f86929d51c64f19c` | 16777216 (`0x1000000`) |
| `patch_mpam.py` | reproducible patcher (refuses in-place / existing output / unexpected layout) | — |

Only `p0_mpam_only.bin`, `patch_mpam.py`, and this report were produced by this
task; no workspace/final-stage copy was created.

## Method

Matches `dixyes/d920s10` `patch_bl.c`:

1. Parse the FIP at image offset `0xba0000` (magic, serial, 40-byte entries
   terminated by a zero-UUID entry) and locate the BL31 entry by UUID
   `47d4086d4cfe98469b952950cbbd5a00`.
2. Find **every** occurrence in BL31 of the 12-byte init sequence
   `ff 44 03 d5 00 00 80 d2 40 11 1e d5`
   (`msr daifclr,#4; mov x0,#0; msr cptr_el3,x0`).
3. Find the unique string `Unhandled Interrupt Exception in EL3.\n` in BL31 and
   align its address up to 4 bytes to place a 24-byte stub.
4. Replace each middle `mov x0,#0` (`00 00 80 d2`) with a PC-relative `BL` to
   the stub and write the stub bytes over the aligned panic-string location.
5. Verify in memory that only the intended BL words and stub bytes changed, and
   that every changed byte lies inside BL31, before exclusively creating output.

## FIP / BL31 Layout (unchanged by patch)

- FIP base: `0xba0000`, magic `0x12345678aa640001`, serial `0x0`.
- FIP entry table at `0xba0010`, stride `0x28` (16-byte UUID + 3×u64):
  - `[0]` UUID `5ff9ec0b4d223e4da544c39d81c73f0a`, file_offset `0xb0`, size `0x3010`, flags `0`
  - `[1]` **BL31** UUID `47d4086d4cfe98469b952950cbbd5a00`, file_offset `0x30c0`, size `0x10230`, flags `0`
  - `[2]` UUID `d6d0eea7fcead54b97829934f234b6e4`, file_offset `0x132f0`, size `0x182`, flags `0`
  - `[3]` zero-UUID terminator at `0xba0088` (file_offset `0x13472`, size `0`)
- BL31 absolute range: `0xba30c0..0xbb32f0` (`file_offset 0x30c0`, `size 0x10230`).
- FIP header bytes `0xba0000..0xba00b0` are byte-identical between input and output.

## Patched Sites

All init-pattern occurrences in BL31 (exactly **2** found; 0 remain after patch):

| # | Init pattern abs (BL31 rel) | BL site abs (BL31 rel) | Original word / bytes | Patched word / bytes | imm26 | Target |
|---|---|---|---|---|---|---|
| 1 | `0xba3148` (`0x88`) | `0xba314c` (`0x8c`) | `0xd2800000` / `00 00 80 d2` | `0x94003b54` / `54 3b 00 94` | `15188` (`0x3b54`) | `0xbb1e9c` |
| 2 | `0xba32e0` (`0x220`) | `0xba32e4` (`0x224`) | `0xd2800000` / `00 00 80 d2` | `0x94003aee` / `ee 3a 00 94` | `15086` (`0x3aee`) | `0xbb1e9c` |

Both `BL` instructions decode as `bl #0xbb1e9c` and their computed targets equal
the stub start exactly.

## Stub

- Panic string occurrence in original BL31: rel `0xedda`, abs `0xbb1e9a`, length 38.
- Stub start (4-byte aligned): rel `0xeddc`, abs `0xbb1e9c`.
- Stub range: `0xbb1e9c..0xbb1eb4` (24 bytes), entirely inside the 38-byte string.
- Original bytes overwritten: `68616e646c656420496e7465727275707420457863657074`
  (`b"handled Interrupt Except"`).
- Stub bytes: `000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6`

Disassembly at `0xbb1e9c`:

```
0x00bb1e9c: 000090d2  mov   x0, #0x8000
0x00bb1ea0: 003c50d3  lsl   x0, x0, #0x30        ; x0 = 0x8000000000000000
0x00bb1ea4: 00a51ed5  msr   mpam3_el3, x0        ; S3_6_C10_C5_0
0x00bb1ea8: df3f03d5  isb
0x00bb1eac: 000080d2  mov   x0, #0
0x00bb1eb0: c0035fd6  ret
```

`msr` word `0xd51ea500` decodes to `o0=1 op1=6 CRn=10 CRm=5 op2=0 Rt=x0`,
i.e. system register `S3_6_C10_C5_0` (`MPAM3_EL3`), with `x0 =
0x8000000000000000`: bit 63 `MPAMEN=1`, bit 62 `TRAPLOWER=0`, all other bits 0.

## Byte Diff Summary

**32 bytes changed in 3 contiguous ranges**, all inside BL31
(`0xba30c0..0xbb32f0`); **0 bytes changed outside BL31**:

```
0x00ba314c..0x00ba3150 (len 4):  000080d2 -> 543b0094
0x00ba32e4..0x00ba32e8 (len 4):  000080d2 -> ee3a0094
0x00bb1e9c..0x00bb1eb4 (len 24): 68616e646c656420496e7465727275707420457863657074 -> 000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6
```

## Independent Verification Output

Verification was performed by a separate inline Python script (did not import
`patch_mpam.py`), parsing the FIP independently and using Capstone for AArch64
decode:

```
== hashes/sizes ==
input  size: 16777216 (0x1000000) sha256: 73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3
output size: 16777216 (0x1000000) sha256: f7c0691fd87dffbd6695b871632abb2d3cec75ebc5f36b17f86929d51c64f19c
original hash matches expected: True

== FIP header/entries (independent parse) ==
original: magic=0x12345678aa640001 serial=0x0 entries=3 term_pos=0xba0088 term_off=0x13472 term_size=0x0
  [0] uuid=5ff9ec0b4d223e4da544c39d81c73f0a offset=0xb0 size=0x3010 flags=0x0
  [1] uuid=47d4086d4cfe98469b952950cbbd5a00 offset=0x30c0 size=0x10230 flags=0x0
  [2] uuid=d6d0eea7fcead54b97829934f234b6e4 offset=0x132f0 size=0x182 flags=0x0
patched: magic=0x12345678aa640001 serial=0x0 entries=3 term_pos=0xba0088 term_off=0x13472 term_size=0x0
  [0] uuid=5ff9ec0b4d223e4da544c39d81c73f0a offset=0xb0 size=0x3010 flags=0x0
  [1] uuid=47d4086d4cfe98469b952950cbbd5a00 offset=0x30c0 size=0x10230 flags=0x0
  [2] uuid=d6d0eea7fcead54b97829934f234b6e4 offset=0x132f0 size=0x182 flags=0x0
FIP header bytes 0xba0000..0xba00b0 identical in original and patched: True
BL31 absolute range: 0xba30c0..0xbb32f0 (size 0x10230)

== byte diff original vs patched ==
total changed bytes: 32 in 3 contiguous ranges
  0x00ba314c..0x00ba3150 (len 4): 000080d2 -> 543b0094
  0x00ba32e4..0x00ba32e8 (len 4): 000080d2 -> ee3a0094
  0x00bb1e9c..0x00bb1eb4 (len 24): 68616e646c656420496e7465727275707420457863657074 -> 000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6
changed bytes outside BL31: 0

== init pattern occurrences in original BL31 ==
BL31-relative matches: ['0x88', '0x220']
absolute matches: ['0xba3148', '0xba32e0']
init pattern occurrences remaining in patched BL31: 0
whole-image init pattern original: ['0xb90084', '0xba3148', '0xba32e0']
whole-image init pattern patched : ['0xb90084']

== stub location & string ==
string occurrences in original BL31: ['0xedda']
string abs=0xbb1e9a len=38
stub start rel=0xeddc abs=0xbb1e9c aligned_mod4=0
patched bytes at stub start match expected stub: True
overwritten original string segment: 68616e646c656420496e7465727275707420457863657074 = b'handled Interrupt Except'
surviving string prefix: b'Un'
surviving string suffix: b'ion in EL3.\n'
whole-image full string occurrences original/patched: 1 0

== BL instruction decode & target check ==
BL @ abs 0xba314c (rel 0x8c): word=0x94003b54 raw=543b0094 capstone="bl #0xbb1e9c" imm26=15188 target=0xbb1e9c
BL @ abs 0xba32e4 (rel 0x224): word=0x94003aee raw=ee3a0094 capstone="bl #0xbb1e9c" imm26=15086 target=0xbb1e9c

== stub disassembly & semantics ==
  0x00bb1e9c: 000090d2 mov      x0, #0x8000
  0x00bb1ea0: 003c50d3 lsl      x0, x0, #0x30
  0x00bb1ea4: 00a51ed5 msr      mpam3_el3, x0
  0x00bb1ea8: df3f03d5 isb      
  0x00bb1eac: 000080d2 mov      x0, #0
  0x00bb1eb0: c0035fd6 ret      
x0 after mov+lsl = 0x8000000000000000; MPAMEN(bit63)=1, TRAPLOWER(bit62)=0
MSR encoding fields: o0=1 op1=6 CRn=10 CRm=5 op2=0 Rt=x0 -> S3_6_C10_C5_0 (MPAM3_EL3)

== references to overwritten string in BL31 ==
  ADR ref at abs 0xbae718 (BL31 rel 0xb658): adr x0, #0xbb1e9a -> 0xbb1e9a
64-bit literal pointers equal to string address in BL31: []

ALL INDEPENDENT CHECKS PASSED
```

Negative checks on `patch_mpam.py` (no files created):

```
$ python3 patch_mpam.py original.bin p0_mpam_only.bin   -> ERROR: output file already exists (exit 1)
$ python3 patch_mpam.py original.bin original.bin      -> ERROR: output file already exists (exit 1; in-place refused)
$ python3 patch_mpam.py p0_mpam_only.bin already_patched_test.bin -> ERROR: init pattern not found in BL31 (exit 1; already-patched image refused)
```

## Caveats / Notes

1. **Other identical init pattern outside BL31:** the whole 16 MiB image
   contains a third match of the 12-byte init sequence at file offset
   `0xb90084` (before the FIP at `0xba0000`, i.e. in an earlier firmware
   component). It is intentionally left untouched per P0-1 scope (BL31 only)
   and remains in `p0_mpam_only.bin`. It may warrant separate analysis if that
   component also configures MPAM/CPTR state.
2. **Stub execution from string/rodata region:** the stub is placed at
   `0xbb1e9c` inside the BL31 image's panic-string data. This is the same
   approach as the public `dixyes/d920s10` patch and relies on BL31 mapping
   that portion of its image as executable (TF-A normally maps the BL31 image
   region RX). The raw FIP BL31 has no ELF section headers, so NX/RX mapping
   cannot be proven from the image alone; this should be validated on hardware.
3. **Overwritten panic string reference:** the string at `0xbb1e9a` is directly
   referenced once in BL31 by `adr x0, #0xbb1e9a` at absolute `0xbae718`
   (BL31 rel `0xb658`), in EL3 exception/panic reporting code. No other direct
   ADR/ADRP reference into the string or 64-bit literal pointer was found. If
   that panic path is ever taken, its diagnostic message will be garbled
   (`"Un"` + stub bytes + `"ion in EL3.\n"`), but there is no control-flow or
   functional impact.
4. **Two boot-path sites:** both init-pattern sites (`0xba3148` and `0xba32e0`)
   are patched, covering the two BL31 cold/warm (or resume) init paths present
   in this image. After patching, no init-pattern match remains in BL31, and the
   patcher correctly refuses to run again on the already-patched image.
5. **Scope:** only BL31 in the FIP was modified. ACPI/DXE areas are untouched.
   `p0_mpam_only.bin` is relative to `original.bin` and does not include any
   ACPI/DXE fixes handled by the other agent.
