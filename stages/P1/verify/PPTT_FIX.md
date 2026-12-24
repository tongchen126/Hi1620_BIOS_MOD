# Hi1620/D920S10 AcpiPptt Dynamic PPTT Fix (P1-A)

## Deliverables

All files are in `/tmp/opencode/hi1620/fix_work/p1/pptt/`.

| File | Size | SHA-256 |
|---|---:|---|
| `p1_pptt.bin` | 16,777,216 (`0x1000000`) | `1e47be4bcacd3109d6ac42a1eb61a5b6e83b86ab33cd19b09e6985ccbc01f330` |
| `apply_pptt_fix.py` | 35,300 | `26107dd8a64aa5cfc7903f2efa83487a8df7a06dc3c7053648cb3396299d9ee2` |
| `verify_pptt.py` | 40,760 | `282250af950ecaec1dc276695c7fb07a78ed081186b36e044185a905930a2533` |
| `verify_output.txt` (full independent verifier log) | 10,515 | `3b6b852b1025563dc3af3cd74325e86259725401e7e788f5105f82506f04a5a2` |
| `PPTT_FIX.md` | this report | — |

- Read-only input `/tmp/opencode/hi1620/fix_work/p1/p0_input.bin` was **never modified**:
  size 16,777,216, SHA-256 `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818`
  (still matches before/after).
- Original source `/mnt/wd18T_resources/tmp/hi1620/hi1620` was **never modified**:
  SHA-256 `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`.
- Determinism: a second run to a different path produced the identical output
  SHA-256 `1e47be4b...01f330` and `cmp` reported identical bytes.
- The script refuses in-place output and refuses to overwrite an existing output
  (both tested; exit 1 with explicit error).

## What was wrong and what was changed

`AcpiPptt.efi` is a PE32+ AArch64 driver (image base 0, entry RVA `0x288`). Its
`ReadyToBoot` callback at PE `0x798` builds the PPTT in a `0x8000`-byte pool,
copies the 0x24-byte header template at PE `.data` offset `0x6748`, and uses
helper `0x640` to emit core/leaf processor nodes with private cache resources.

All patches below are **same-size byte patches inside the PE**, so the FFS file
size, section sizes, nested FV file offsets, and every other FFS file are
unchanged.

### Exact patch table

PE section layout: `.text` raw `0x240` size `0x6500` (VA `0x240`); `.data` raw
`0x6740` size `0x6c0` (VA `0x6740`); `.reloc` raw `0x6e00` size `0x200`.
The PE32 section occupies AcpiPptt FFS file offset `0x54`, payload at file
`0x58`, nested FV offset `0x4c7f50`, decompressed-buffer (redec) offset
`0x4c7fd0`. AcpiPptt FFS itself is at nested `0x4c7ef8` (redec `0x4c7f78`).

| PE file offset | Nested offset | Redec offset | Old bytes (word) / instruction | New bytes (word) / instruction | Changed bytes |
|---:|---:|---:|---|---|---:|
| `0x6750` (`.data`, template `0x6748+8`) | `0x4ce6a0` | `0x4ce720` | `01` (header revision 1) | `02` (header revision 2) | 1 |
| `0x068c` (`.text`) | `0x4c85dc` | `0x4c865c` | `00001f32` (`0x321f0000`) `orr w0,w0,#2` | `1f2003d5` (`0xd503201f`) `nop` | 4 |
| `0x06b0` (`.text`) | `0x4c8600` | `0x4c8680` | `830e00b9` (`0xb9000e83`) `str w3,[x20,#0xc]` | `9f0e00b9` (`0xb9000e9f`) `str wzr,[x20,#0xc]` | 1 |
| `0x0938` (`.text`) | `0x4c8888` | `0x4c8908` | `00008152` (`0x52810000`) `mov w0,#0x800` | `00008852` (`0x52880000`) `mov w0,#0x4000` | 1 |
| `0x0940` (`.text`) | `0x4c8890` | `0x4c8910` | `e0018052` (`0x528001e0`) `mov w0,#0xf` | `00028052` (`0x52800200`) `mov w0,#0x10` | 2 |
| `0x0e28` (`.text`) | `0x4c8d78` | `0x4c8df8` | `000c1f32` (`0x321f0c00`) `orr w0,w0,#0x1e` | `40038052` (`0x52800340`) `mov w0,#0x1a` | 4 |
| `0x0a28` (`.text`) | `0x4c8978` | `0x4c89f8` | `12040094` (`0x94000412`) `bl #0x1a70` | `24010014` (`0x14000124`) `b #0xeb8` | 3 |

Total **16 changed bytes** in the decompressed buffer (8 contiguous ranges;
some patch words have bytes equal to the original). Capstone AArch64 decoded
the new instructions as shown; the new branch at `0x0a28` targets `0xeb8`
exactly. PE checksum field remains 0; `.reloc` is byte-identical; no patch
site is covered by a base relocation. The original 0x24-byte template at PE
`0x6748` was verified as `PPTT`, length `0x24`, rev 1, OEM `HISI  ` /
`HIP08   `, rev 0, creator `HISI` `0x20151124`; only revision byte changed.

### Why each patch fixes the defect

1. **Header revision (`PE+0x6750`: 1 -> 2).** The builder emits ACPI 6.3
   processor flags (`IS_THREAD` bit 2, `LEAF` bit 3, `IDENTICAL` bit 4), which
   Linux only interprets when PPTT revision >= 2 (e.g. `acpi_pptt_leaf_node()`
   and `flag_identical()`). Revision 1 contradicted the flags in the table.
2. **Duplicate ACPI Processor ID (`PE+0x68c` and `PE+0x6b0`).** Helper `0x640`
   built the non-leaf cache-bearing processor node with flags `0x12`
   (`ID_VALID=0x2 | IDENTICAL=0x10`) and stored the GICC UID at offset `0xc`;
   the child leaf also stored the same UID. NOPing the `orr #2` leaves flags
   `0x10` (only `IDENTICAL`; `and ~0xc` has already cleared bits 2/3), and
   `str wzr` makes the node's ACPI ID field 0. Now only the leaf has
   `ID_VALID` and a UID.
3. **Wrong `IS_THREAD` and flag set on leaves (`PE+0xe28`).** Leaves had flags
   `0x1e` = `ID_VALID(2) | IS_THREAD(4) | LEAF(8) | IDENTICAL(0x10)`, claiming
   SMT on an 8-core single-thread machine. Setting `mov w0,#0x1a` gives
   `ID_VALID | LEAF | IDENTICAL = 0x1a`; flags field bytes 4..7 were zeroed by
   the preceding memset, and the leaf stores the unique GICC UID at offset
   `0xc`, parent at offset `8`.
4. **L3 cache geometry (`PE+0x938` and `PE+0x940`).** The L3 hardcoded path
   wrote `Size=0x02000000` (32 MiB), `Sets=0x800` (2048), `Associativity=0x0f`
   (15), `LineSize=0x80` (128), i.e. `2048*15*128 = 0x3c0000` = 3.75 MiB,
   contradicting the declared 32 MiB. Patched values are `Sets=0x4000`
   (16384), `Associativity=0x10` (16), retained `LineSize=0x80` (128) and
   `Size=0x02000000`: `16384*16*128 = 0x2000000` = exactly 32 MiB. The L3
   attributes stay `0x0a` (allocation bits `10b` = RW allocate, type bits
   `10b` = unified, write-policy bit 0 = write-back) and cache flags stay
   `0x7f` (all seven fields valid, all populated). No other code references
   the old 0x800/0xf constants (they exist only in this L3 emission block).
5. **Optional zero-length MADT entry hardening (`PE+0xa28`).** Previously a
   zero-length MADT entry fell through the debug-check block and jumped to
   `0xe88` (compute checksum and call `InstallAcpiTable`) with a partial PPTT.
   Now `b #0xeb8` goes to the existing cleanup path: `mov x0,x19;
   bl #0x1cf8` (gBS->FreePool of the PPTT buffer) and return without calling
   `InstallAcpiTable`. This skips the old debug log line for malformed input.
   The ignored `EFI_OUT_OF_RESOURCES` return from helper `0x640` at callers
   `0xde0`/`0xe78` was **not** changed (see caveats).

### L1/L2 cache flags/attributes inspection

For L1I, L1D and L2 the builder reads `CCSIDR_EL1` via CSSELR values 1, 0, 2
(L1I, L1D, L2) and emits cache type structure type 1, length `0x18`, flags
`0x7f`. `cache flags 0x7f` = size, sets, associativity, allocation type,
cache type, write policy, line size all valid; all seven fields are indeed
populated: size = sets * associativity * line_size, line_size = `1 << ((CCSIDR[2:0])+4)`,
sets = `CCSIDR[27:13]+1`, associativity = `(CCSIDR[12:3]+1)` truncated to 8
bits (PPTT field is 1 byte), attributes bits [1:0] allocation, [3:2] type,
[4] write policy.

Attribute derivation from CCSIDR bits [31:28] (WT, WB, RA, WA):
- WA=1, RA=0 -> allocation `01` write-allocate; WA=1, RA=1 -> `10` RW-allocate;
  WA=0 (either RA) -> `00` read-allocate (the code's `cbz` skips the RA update
  when WA=0). This matches the ACPI encodings (`0`=read, `1`=write, `2/3`=RW).
- WT=1 -> write policy bit 4 = 1 (write-through); WT=0 -> 0 (write-back).
- Type bits are set by level/iteration: L1I `01` instruction, L1D `00` data,
  L2 unified `10`.
No clear logic bug was found here for normal CCSIDR inputs; no patch was made.
The L3 hardcoded attributes `0x0a` match the same unified/RW-allocate/WB
encoding. Caveats for hardware-dependent CCSIDR bits are listed below.

## Layer validation and byte-diff evidence

### Outer image / LZMA container

Outer FV `0x8a0000..0xb80000` (length `0x2e0000`, header length `0x48`) header
unchanged and checksum valid. Target outer FFS at `0x95eb38`, GUID
`93fd219e729c154c8c4be77f1db2d792`, type `0x0b`, attr 0, state `0xf8`, fixed
file-checksum marker `0xaa` unchanged; it is the last outer FFS file.

| Field | Input `p0_input.bin` | Output `p1_pptt.bin` |
|---|---:|---:|
| Outer FFS size at `0x95eb38` | `0x18d98a` | `0x18d786` |
| Outer FFS header checksum (file+16) | `0x47` | `0x4d` |
| Outer FFS fixed file checksum / state | `0xaa` / `0xf8` | `0xaa` / `0xf8` |
| GUIDed section at `0x95eb50`, size | `0x18d972` | `0x18d76e` |
| Section header rest (type `0x02`, GUID, data offset `0x18`, attrs `1`) | — | byte-identical |
| LZMA payload start | `0x95eb68` | `0x95eb68` |
| LZMA payload length (raw stream + 13-byte header) | `0x18d95a` | `0x18d756` |
| Outer FFS / section end | `0xaec4c2` | `0xaec2be` |
| Tail `0xff` to `0xb80000` | `0x93b3e` bytes | `0x93d42` bytes |

The outer FFS shrank by `0x204` (516) bytes solely due to LZMA recompression;
the free tail grew by `0x204`. The 13-byte LZMA header
`5d 00 00 00 01 c0 c5 a5 00 00 00 00 00` (dict 16 MiB, lc=3, lp=0, pb=2,
uncompressed size `0xa5c5c0`) is unchanged. Recompression used raw LZMA1 with
those parameters (same approach as `build_acpi_p0.py`); both Python
`FORMAT_ALONE`/`FORMAT_RAW` and system `xz -dc` decode the new payload to
exactly `0xa5c5c0` bytes (new redec SHA-256
`c8286a2f4a1354f52faf73e5bfc4e67a1579891c7dd55e5e0ea17ce13f48bd8a`;
original redec SHA-256
`ea7374a067cf98b1c7e069613a445379e2eae1b2e65adcd15a6ddf18c22155dc`).

Exact output-vs-input outer diff checks:
- **0 bytes changed outside** the target outer FFS region
  `0x95eb38..0xb80000`; bytes `0x000000..0x95eb38` and `0xb80000..0x1000000`
  are byte-identical (BL31/FIP region included).
- Header changes are exactly: `0x95eb48` checksum `47 -> 4d`; size bytes
  `0x95eb4c..0x95eb4e` `8a d9 -> 86 d7` (third byte `0x18` same); section size
  bytes `0x95eb50..0x95eb52` `72 d9 -> 6e d7` (third byte `0x18` same);
  then the LZMA payload/tail region `0x95eb68..0xaec4c2` (compressed bytes
  differ, and the last 0x204 bytes become `0xff` as the new tail extends to
  `0xb80000`). All tail bytes from new end to `0xb80000` are `0xff`.
- Outer FV header/checksum valid and unchanged; all non-target outer FFS files
  byte-identical; outer FFS parser reaches FV end with only 0xff free space.

### Decompressed nested FV / FFS / AcpiPptt

- Decompressed buffer unchanged length `0xa5c5c0`: 0x80-byte prefix (RAW
  section `0x7c`/type `0x19` + FV_IMAGE section header `0xa5c544`/type `0x17`)
  byte-identical; nested FV at `0x80`, length `0xa5c540`, header and checksum
  identical/valid; 112 FFS files parsed; trailing `0x90` bytes all `0xff`,
  identical.
- **Only nested FFS index 57 (AcpiPptt)** changed; the other **111 nested FFS
  files are byte-identical** (raw + headers + sizes + offsets). All nested FFS
  headers pass header-checksum validation and keep fixed file marker `0xaa`
  and state `0xf8`.
- AcpiPptt FFS at nested `0x4c7ef8` (redec `0x4c7f78`), GUID
  `65766562-49e7-11e8-817f-286ed489ee9b`, type `0x07`, size **`0x706e`
  unchanged**, header checksum `0xd4` unchanged/valid, fixed `0xaa`/state
  `0xf8` unchanged. Its three sections are unchanged in type/size/offset:
  DXE_DEPEX type `0x13` at file `0x18` size `0x3a`; PE32 type `0x10` at file
  `0x54` size `0x7004` (payload file `0x58`, size `0x7000`); UI type `0x15` at
  file `0x7058` size `0x16`.
- AcpiPptt FFS diff = exactly **16 bytes**, all inside the PE payload and
  exactly the seven patch sites above. The rest of the PE is byte-identical;
  PE checksum remains 0; `.reloc` unchanged.

## P0 regressions confirmed untouched (input vs output)

- **ACPI storage file 1** at nested `0x4b6978`, GUID
  `7e374e25-8e01-4fee-87f2-390c23c606cd`, size `0xad76`, header checksum
  `0x6d`: raw bytes identical input/output; 10 RAW sections in order
  `FACS, FACP, GTDT, MCFG, SPCR, APIC, DSDT, IORT, IORT, SSDT`. The last
  section is the P0 SSDT3 payload (section size `0xda`, payload `0xd6`,
  checksum valid, rev 2, OEM `HUAWEI`, table ID `D920FIX `, OEM rev 1),
  SHA-256 `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb`,
  byte-identical to `fix_ssdt.aml`.
- **ACPI storage file 2** at nested `0x4d7238`, GUID
  `bdd079a1-d3e7-4427-a21a-caae62838919`, size `0x1cbd6`, header checksum
  `0xd5`: raw bytes identical input/output; exactly 2 RAW sections, both
  `SSDT` (SSDT1 OEM rev `0x18`, SSDT2 OEM rev `0x20`), each length-exact and
  checksum-valid. The string `PCCT` is **absent** from file2; PCCT remains
  removed.
- **BL31 MPAM fix (P0-1)** in `0xba0000..0x1000000` is untouched:
  output bytes `0xba0000..` are byte-identical to `p0_input.bin`. Comparing
  the output against the original source `/mnt/wd18T_resources/tmp/hi1620/hi1620`
  in `0xba0000..0x1000000` shows exactly the expected **32 changed bytes in
  3 ranges**:
  - `0xba314c..0xba3150` (4 B): `000080d2 -> 543b0094`
  - `0xba32e4..0xba32e8` (4 B): `000080d2 -> ee3a0094`
  - `0xbb1e9c..0xbb1eb4` (24 B):
    `68616e646c656420496e7465727275707420457863657074 ->
     000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6`

## PPTT builder simulation (patched vs original)

`verify_pptt.py` mirrors the builder at `0x798` and helper `0x640` at a high
level, including its exact cache-node packing/offset rules and all array keys
(package `(Aff2>>5)&3`, cluster `(Aff2>>3)&0xf`, core `cluster*8+(Aff2&7)`,
helper `core*4+Aff1`), and parses the generated table independently. Since
CCSIDR registers cannot be read offline, representative CCSIDR values were
used (consistent with 64 KiB 4-way 64 B L1I/L1D and 512 KiB 8-way 64 B L2):
`L1I=0x601fe01a`, `L1D=0x701fe01a`, `L2=0x707fe03a` (`WT=0,WB=1,RA=1`;
`WA=0` for L1I and `WA=1` for L1D/L2). The 8-CPU topology uses the runtime
MPIDRs reported by `dmesg.log` (`0x180000,0x180100,...,0x190300`, GICC UIDs
0..7); 16 CPUs use four `Aff2` slots `0x18..0x1b` x `Aff1=0..3`, UIDs 0..15.

Fidelity check: the **old** builder simulation on the 8-CPU topology produces
length **`0x492`**, exactly the runtime PPTT length `000492` reported in
`dmesg.log`. Both old and new tables have the same total size (`0x492`),
because only flags/IDs/L3 fields change; the old defects are:

| Old 8-CPU table (simulated) | Value |
|---|---:|
| Total length | `0x492` (matches dmesg) |
| Header revision | 1 |
| `ID_VALID` processor nodes | 16 for 8 CPUs, IDs `[0,0,1,1,...,7,7]` (helper + leaf duplicate) |
| Leaves with `IS_THREAD` | 8 |
| L3 `(size, sets, assoc, line)` | `(0x2000000, 0x800, 15, 0x80)`, product `0x3c0000` = 3.75 MiB != 32 MiB |

### Patched 8-CPU generated PPTT

`len=0x492`, revision **2**, checksum sum `0x00`, 46 structures:
20 processor nodes (package 1, cluster 1, intermediate core-group 2, helper 8,
leaf 8), 25 cache nodes (L1I 8, L1D 8, L2 8, L3 1), 1 ID structure (type 2,
vendor `HISI`, length 30). All parent pointers are valid, precede their
children, reach the single root package node, and no cycles exist.

- Exactly **8 `ID_VALID` nodes**, all leaves with flags **`0x1a`**
  (`ID_VALID|LEAF|IDENTICAL`), unique ACPI UIDs **0..7**, no `IS_THREAD` bit
  anywhere. All non-`ID_VALID` processor nodes have ACPI ID field 0; root
  flags `0x11` (physical package + identical), cluster/core/helper flags
  `0x10` (identical only).
- Every leaf chain: `leaf(0x1a) -> helper(0x10, 3 priv: L1I,L1D,L2) ->
  core-group(0x10, no priv) -> cluster(0x10, 1 priv: L3) -> package root
  (0x11, 1 priv: type-2 ID struct)`. L1I/L1D `next_level_cache` both point to
  the leaf's L2 node; L2 and L3 next-level are 0.
- Cache nodes all have length `0x18`, flags `0x7f` (size, sets, assoc,
  allocation type, cache type, write policy, line size all valid) and
  satisfy `Size == Sets * Associativity * LineSize`:

| Cache | Sets | Assoc | Line | Size | Attributes |
|---|---:|---:|---:|---:|---|
| L1I | 256 | 4 | 64 | `0x10000` (64 KiB) | `0x04` instruction, read-allocate, WB |
| L1D | 256 | 4 | 64 | `0x10000` (64 KiB) | `0x02` data, RW-allocate, WB |
| L2 | 1024 | 8 | 64 | `0x80000` (512 KiB) | `0x0a` unified, RW-allocate, WB |
| **L3 (patched)** | **16384 (`0x4000`)** | **16 (`0x10`)** | **128 (`0x80`)** | **`0x2000000` (32 MiB)** | **`0x0a` unified, RW-allocate, WB** |

Structure offsets/lengths (all contiguous from `0x24` to `0x492`; header
`0x24` + sum of structure lengths = `0x492`):

| Structure group | Type | Count | Length each | Offsets |
|---|---:|---:|---:|---|
| Package root node | 0 | 1 | `0x18` | `0x024` |
| ID struct (vendor `HISI`) | 2 | 1 | `0x1e` | `0x03c` |
| Cluster node (L3 owner) | 0 | 1 | `0x18` | `0x05a` |
| L3 cache | 1 | 1 | `0x18` | `0x072` |
| Core-group nodes | 0 | 2 | `0x14` | `0x08a`, `0x28e` |
| Helper nodes (L1/L2 owner) | 0 | 8 | `0x20` | `0x09e`, `0x11a`, ..., `0x416` |
| L1I caches | 1 | 8 | `0x18` | `0x0be`, `0x13a`, ..., `0x436` |
| L1D caches | 1 | 8 | `0x18` | `0x0d6`, `0x152`, ..., `0x44e` |
| L2 caches | 1 | 8 | `0x18` | `0x0ee`, `0x16a`, ..., `0x466` |
| Leaf nodes (`ID_VALID=0x1a`) | 0 | 8 | `0x14` | `0x106`, `0x182`, ..., `0x47e` |

Leaf chains (UID: leaf -> helper -> core-group -> cluster -> root; caches
L1I/L1D/L2/L3):

```
CPU 0: leaf 0x106 -> helper 0x09e -> core 0x08a -> cluster 0x05a -> root 0x024; caches 0x0be/0x0d6/0x0ee/0x072
CPU 1: leaf 0x182 -> helper 0x11a -> core 0x08a -> cluster 0x05a -> root 0x024; caches 0x13a/0x152/0x16a/0x072
CPU 2: leaf 0x1fe -> helper 0x196 -> core 0x08a -> cluster 0x05a -> root 0x024; caches 0x1b6/0x1ce/0x1e6/0x072
CPU 3: leaf 0x27a -> helper 0x212 -> core 0x08a -> cluster 0x05a -> root 0x024; caches 0x232/0x24a/0x262/0x072
CPU 4: leaf 0x30a -> helper 0x2a2 -> core 0x28e -> cluster 0x05a -> root 0x024; caches 0x2c2/0x2da/0x2f2/0x072
CPU 5: leaf 0x386 -> helper 0x31e -> core 0x28e -> cluster 0x05a -> root 0x024; caches 0x33e/0x356/0x36e/0x072
CPU 6: leaf 0x402 -> helper 0x39a -> core 0x28e -> cluster 0x05a -> root 0x024; caches 0x3ba/0x3d2/0x3ea/0x072
CPU 7: leaf 0x47e -> helper 0x416 -> core 0x28e -> cluster 0x05a -> root 0x024; caches 0x436/0x44e/0x466/0x072
```

### Patched 16-CPU generated PPTT

`len=0x89a`, revision **2**, checksum sum 0, 88 structures: 38 processor
nodes (package 1, cluster 1, core-group 4, helper 16, leaf 16), 49 caches
(16 L1I, 16 L1D, 16 L2, 1 shared L3), 1 ID struct. Exactly **16 `ID_VALID`
leaves**, flags `0x1a`, unique UIDs **0..15**, no `IS_THREAD`, all non-leaf
IDs 0, all parent links connected/valid, all cache flags `0x7f`, all cache
products consistent, L3 `0x2000000 = 16384*16*128` (32 MiB), header `0x24` +
sum structure lengths = `0x89a`. Full per-CPU chain output is in
`verify_output.txt`.

### Zero-length MADT entry hardening check

Simulated malformed MADT with 4 valid GICCs followed by a zero-length entry:
- old builder: installs a partial PPTT of length `0x28e`;
- patched builder: returns no table (abort/free path); all main 8/16-CPU checks
  still pass. This is a byte-decoded branch to the existing cleanup path, not
  hardware boot-tested.

## How to reproduce verification

```
cd /tmp/opencode/hi1620/fix_work/p1/pptt
python3 apply_pptt_fix.py \
    /tmp/opencode/hi1620/fix_work/p1/p0_input.bin \
    /tmp/opencode/hi1620/fix_work/p1/pptt/p1_pptt.bin   # refuses if output exists
python3 verify_pptt.py
```

`verify_pptt.py` independently parses every layer (does not import the
patcher), rechecks hashes/checksums/FFS headers, diffs the image/decompressed
buffers, decodes old/new instructions with Capstone, verifies P0 regressions
against both `p0_input.bin` and the original source, and runs the 8/16-CPU
builder simulations. It exits 0 with `ALL INDEPENDENT VERIFICATION CHECKS
PASSED`; full output is saved in `verify_output.txt`.

## Remaining caveats

- **Actual hardware CCSIDR values**: offline image analysis cannot read the
  Hi1620 L1/L2 CCSIDR registers. The 8/16-CPU simulation used representative
  64 KiB 4-way L1 and 512 KiB 8-way L2 values with 64 B lines. The derivation
  logic itself was audited and is internally consistent, but actual Linux
  cache sizes/attributes will depend on runtime CCSIDR values. For L1I,
  ARM allows some CCSIDR write/allocate bits to be UNKNOWN/zero for
  instruction caches; the vendor code then defaults to read-allocate +
  write-back with type bits `01` (instruction). This was left unchanged
  because no definite logic bug could be established without hardware.
- **L3 hardcoded geometry**: the fix makes the declared 32 MiB size and
  sets/assoc/line product exactly consistent (`16384*16*128 = 32 MiB`),
  retaining the vendor's hardcoded 128 B line and 32 MiB size. Actual Hi1620
  L3 line/way/set values were not measured on hardware; if the real line size
  were different, the PPTT would still be internally consistent but might
  misdescribe that hardware field. No code elsewhere in the driver uses the
  old `0x800`/`0xf` constants.
- **Ignored helper 0x640 OOM return**: callers at PE `0xde0` and `0xe78`
  still ignore the `EFI_OUT_OF_RESOURCES` return from helper `0x640`. For
  8/16 CPUs the 0x8000 buffer is ample (tables are 0x492/0x89a), but a very
  large CPU count or truncated buffer could still yield a partial table.
  Not fixed (would require adding error checks/register spills beyond
  same-size simple patches).
- **Zero-length MADT hardening scope**: the patch handles only zero-length
  entries by taking the existing free-and-return cleanup path; it skips the
  old debug message and does not add validation for other malformed MADT
  entry shapes (e.g. nonzero length shorter than the GICC fields read). It is
  branch-level verified, not hardware boot-tested.
- **No hardware boot test** was performed in this environment. The outer LZMA
  payload was recompressed with Python liblzma raw LZMA1 (with EOS marker,
  same pattern as the P0 build) and decoded successfully with Python
  `FORMAT_ALONE`, raw filter decode, and `xz -dc`; EDK2 decoder acceptance
  remains to be confirmed on hardware. FFS/PE structural checksums are valid;
  PE checksum is 0 as in the original and the FFS header checksum/`0xaa`
  marker/state are valid.
- **Type-2 ID structure** (length `0x1e`, vendor `HISI`) attached to the
  package root remains as the vendor emitted it; it is valid for PPTT
  revision 2 / ACPI 6.3 and deprecated in later specs. Its 30-byte length
  makes subsequent subtable offsets 2 mod 4; all references are byte offsets
  and Linux's packed PPTT walker handles this. Unchanged.
- **UID uniqueness depends on MADT**: the patched builder marks only leaves
  with `ID_VALID` and stores their GICC UIDs; it does not add a uniqueness
  check. Current runtime topology (8 CPUs) has UIDs 0..7 and the 16-CPU
  simulation uses UIDs 0..15; duplicates in a future MADT would still produce
  duplicate ACPI IDs.
