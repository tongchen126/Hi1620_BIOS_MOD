# Independent Runtime Verification — Hi1620/D920S10 P0 BIOS, Revision 2

Date: 2026-12-23
Target: `/tmp/opencode/hi1620/fix_work/p0_combined.bin`
SHA-256: `72ec6a2c9e44d43f18d60fdbc89345da5f57a1b2a84b76bf726745d30b497818` (matches expected)
Original: `/tmp/opencode/hi1620/fix_work/original.bin`
SHA-256: `73bb39b05ae0afd4a1acf971cddb991dec5190b48860dc46e64916d6b45345a3`
Scratch: `/tmp/opencode/hi1620/fix_work/verify_rev2_runtime/`

Method: read-only re-derivation from the raw image. I independently parsed the outer FV/FFS/section structures by GUID, decompressed the LZMA payload with Python `lzma`, extracted and parsed all 112 nested FFS files, disassembled the actual AArch64 PE binaries with Capstone 5.0.7 (no reliance on implementation addresses/claims), ran `iasl`/`acpiexec` 20200925 on the embedded AML, and re-checked the BL31 diff/disassembly against the original image.

## Verdicts (revision 2)

| Item | Verdict | Basis |
|---|---|---|
| **P0-1** MPAM BL31 fix (`MPAM3_EL3=0x8000000000000000`) | **PASS (static; hardware untested)** | Both BL31 entry paths patched with `bl 0xbb1e9c`; stub decodes to `mov x0,#0x8000; lsl x0,x0,#0x30; msr mpam3_el3,x0; isb; mov x0,#0; ret`; only MPAM sysreg in BL1/BL2/BL31 is that stub; no later reset. BL31 bytes identical to `p0_mpam_only.bin`. |
| **P0-2** malformed PCCT removed | **PASS** | Zero `PCCT` occurrences in decompressed nested FV and full 16 MiB image; file2 now has only SSDT1/SSDT2. CppcInitDxe never requires PCCT; loop terminates with `EFI_SUCCESS`; no assert/failure path taken. Only CppcInitDxe contains the `0x54434350` signature compare, and it only patches a PCCT section if present. |
| **P0-3** RTC0 `_HID="DIXY0001"` via SSDT3 | **PASS** | SSDT3 is now a 10th RAW section in file1. AcpiPlatform reads only file1, walks RAW section indices dynamically until `ReadSection` errors, returns 0 for `SSDT` in its updater dispatch, recomputes checksum, and calls `InstallAcpiTable`; DSDT (section 6) is installed before SSDT3 (section 9). CppcInitDxe reads only file2 and never sees/touches SSDT3. acpiexec confirms `\_SB.I2C4.RTC0._HID="DIXY0001"`, `_CID={"RX8900"}`, `_STA=0x0F`; RTC0 was the only one of 328 DSDT devices missing both `_HID` and `_ADR`. |
| **P0-4** DDR0..DDR3 `_STA=0` via SSDT3 | **PASS** | acpiexec confirms `\_SB.DDR0..DDR3._STA=0`, `_HID="HISI0233"` preserved. Linux `acpi_bus_attach()` checks `_STA`; `acpi_device_is_present()` is `present || functional`, both false for 0, so `acpi_dev_ready_for_enumeration()` fails and the device is not enumerated/attached; `hisi_uncore_ddrc_pmu` (ACPI match `HISI0233`) cannot probe any of the four DDRCs. Trade-off: all DDRC PMU counters are hidden. |

**Revision-2 correction is real and effective:** file1 (`7e374e25…`) is the only ACPI storage file read by AcpiPlatform; file2 (`bdd079a1…`) is read only by CppcInitDxe. Moving SSDT3 from file2 to file1 bypasses CppcInitDxe's OEM-revision filter (`0x988`) completely. I verified both PEs contain no cross-reference to the other file's GUID.

---

## 1. Container / FV / section re-extraction (no prior offsets used)

### 1.1 Outer FV and LZMA payload

- Outer FV at **`0x8a0000`**, `FvLength=0x2e0000`, `HeaderLength=0x48`, signature `_FVH`, FS GUID `8c8ce578-8a3d-4f1c-9935-896185c32dd3`, header checksum `0x57e0`; header sum16 with checksum field zeroed = `0xa820`, `0xa820+0x57e0=0x10000` → valid.
- FFS walk yields **28 files**; every 24-byte FFS header validates (sum of header with header-checksum/file-checksum/state fields zeroed + stored header checksum == 0; file checksum byte `0xAA`; state `0xF8`). Last real file is the FV image at **`0x95eb38`**, GUID `9e21fd93-9c72-4c15-8c4b-e77f1db2d792`, size `0x18d98a`; header bytes:
  `93fd219e729c154c8c4be77f1db2d792 47 aa 0b 00 8a d9 18 f8`.
  File ends `0xaec4c2`, 8-byte aligned next `0xaec4c8`; `0xaec4c8..0xb80000` is all `0xFF`.
- Section at **`0x95eb50`**: size `0x18d972`, type `0x02` (GUID_DEFINED), GUID `ee4e5898-3914-4259-9d6e-dc7bd79403cf` (LZMA), `DataOffset=0x18`, `Attributes=0x0001`. LZMA stream begins at `0x95eb50+0x18 = 0x95eb68`, length `0x18d956`, properties `5d 00 00 00 01 c0 c5 a5` (16 MiB dictionary).
- Python `lzma.FORMAT_ALONE` decompresses to **`0xa5c5c0` bytes**, SHA-256 `ea7374a067cf98b1c7e069613a445379e2eae1b2e65adcd15a6ddf18c22155dc`.
- Decompressed prefix is the same 0x80-byte wrapper: RAW section `0x7c` at 0, FV_IMAGE section at `0x7c` size `0xa5c544`; nested FV starts at **`0x80`**, `FvLength=0xa5c540`, `HeaderLength=0x48`, header checksum valid, **112 FFS files**, all headers/checksums valid.

### 1.2 Nested FV changes vs original

Only two nested FFS files differ from `original.bin` (by GUID and content; all other 110 files are byte-identical by GUID, though later files shift by −0x8a after file2 shrinks):

| Nested idx | GUID | Type | Orig size | Rev2 size | Rev2 offset |
|---:|---|---|---:|---:|---:|
| 55 | `7e374e25-8e01-4fee-87f2-390c23c606cd` (file1) | 0x02 | 0xac9c | **0xad76** | `0x4b69f8` |
| 59 | `bdd079a1-d3e7-4427-a21a-caae62838919` (file2) | 0x02 | 0x1cd3a | **0x1cbd6** | `0x4d72b8` |

### 1.3 File1 — 10 RAW sections (9 original + SSDT3)

File1 at **`0x4b69f8`**, size `0xad76`, header:
`254e377e018eee4f87f2390c23c606cd 6d aa 02 00 76 ad 00 f8`.
Sections start at `0x4b6a10`; all 10 are type **`0x19` RAW**:

| # | Section off | Sec size | Payload off | Payload len | Table | Notes |
|---:|---:|---:|---:|---:|---|---|
| 0 | `0x4b6a10` | `0x164` | `0x4b6a14` | `0x160` | FACS | byte-identical to original |
| 1 | `0x4b6b74` | `0x224` | `0x4b6b78` | `0x220` | FACP | declared len `0x114`; identical to original |
| 2 | `0x4b6d98` | `0x1a4` | `0x4b6d9c` | `0x1a0` | GTDT | declared len `0x7c`; identical |
| 3 | `0x4b6f3c` | `0x164` | `0x4b6f40` | `0x160` | MCFG | declared len `0x3c`; identical |
| 4 | `0x4b70a0` | `0x164` | `0x4b70a4` | `0x160` | SPCR | declared len `0x50`; identical |
| 5 | `0x4b7204` | `0x29c4` | `0x4b7208` | `0x29c0` | APIC | declared len `0x2894`; identical |
| 6 | `0x4b9bc8` | `0x6d8a` | `0x4b9bcc` | `0x6d86` | DSDT | SHA-256 `88a1a0f0…bf954`; identical |
| 7 | `0x4c0954` | `0x7ac` | `0x4c0958` | `0x7a8` | IORT #1 | identical |
| 8 | `0x4c1100` | `0x594` | `0x4c1104` | `0x590` | IORT #2 | identical |
| 9 | **`0x4c1694`** | `0xda` | **`0x4c1698`** | **`0xd6`** | **SSDT3** | new; SHA-256 `4573538911eb2deb1937201f147ea56beed378ca89f2e6ff7c47476b443b43fb` |

Section 9 ends at `0x4c1694+0xda = 0x4c176e = 0x4b69f8+0xad76`. SSDT3 is byte-identical to `fix_ssdt.aml`; header `SSDT`, length `0xd6`, revision 2, checksum `0xd4` (sum over `0xd6` = 0), OEM ID `HUAWEI`, OEM Table ID `D920FIX `, OEM revision 1, creator `INTL 0x20200925`. `iasl -d` yields exactly the 5 `Name` objects: `\_SB.I2C4.RTC0._HID = "DIXY0001"` and `\_SB.DDR0..3._STA = 0`.

### 1.4 File2 — only SSDT1 / SSDT2 (PCCT removed)

File2 at **`0x4d72b8`**, size `0x1cbd6`, header:
`a179d0bde7d32744a21acaae62838919 d5 aa 02 00 d6 cb 01 f8`.
Sections start `0x4d72d0`; **2 sections**, both type `0x19` RAW:

| # | Section off | Sec size | Payload off | Payload len | Table | OEM rev | SHA-256 |
|---:|---:|---:|---:|---:|---|---:|---|
| 0 | `0x4d72d0` | `0xe64e` | `0x4d72d4` | `0xe64a` | SSDT1 | `0x18` | `20625f00…99f4` |
| 1 | `0x4e5920` | `0xe56e` | `0x4e5924` | `0xe56a` | SSDT2 | `0x20` | `65720b3a…dcb101` |

Both payloads are byte-identical to the corresponding original file2 sections (original file2 had 3 sections: PCCT at `0x4d71f8` size `0x164`, then SSDT1 and SSDT2). New file2 ends at `0x4d72b8+0x1cbd6 = 0x4f3e8e`. No PCCT bytes exist anywhere in the decompressed nested FV or the full 16 MiB image.

---

## 2. AcpiPlatform (GUID `cb933912-df8f-4305-b1f9-7b44fa11395c`) — independent disassembly

Extracted nested file index 54 @ `0x4ac120`, size `0xa8d6`, PE32+ AArch64 imagebase 0, entry RVA `0x288`, PE SHA-256 `b89838ba62c96224b83fc286e9534b1bb086fb27e13ce98d5c837fc68c4bd5f8` (identical original/rev2).

### 2.1 It reads ONLY file1 (`7e374e25…`)

- PE data contains the file1 GUID exactly once at RVA **`0x6610`**; the file2 GUID (`bdd079a1…`) does not occur in the PE at all.
- `0x640` (`LocateFvInstanceWithFile1Guid`): calls `gBS->LocateHandleBuffer(ByProtocol, FV2_GUID=220e73b6-6bdb-4413-8405-b974b108619a @0xa420, NULL, &count, &handles)`, then for each handle `HandleProtocol` and `FV2->ReadFile` (`[FV2+0x10]`) with `NameGuid = 0x6610` (file1). It hardcodes the file1 GUID pointer (`ldr x27, #0x7c0` → `0x6610` at `0x6a4`); it does not read file2.
- `0x7f0` (`AcpiPlatformEntryPoint`, reached from PE entry `0x288` via `0x634 b 0x7f0`): calls `LocateProtocol(ACPI_TABLE_PROTOCOL_GUID=ffe06bdd-6107-46a6-7bb2-5a9c7ec5275c @0xa410)` at `0x848`, then `0xa20 bl 0x640`; if no file1 FV/file, returns `EFI_NOT_FOUND` (`0x8ac`).
- Only one `ReadSection` call exists, in this loop at `0xa40..0xa60`: `x1 = 0x6610` (file1), `w2 = 0x19` (RAW), `x3 = x20` (index), `x4=&buffer`, `x5=&size`, `x6=&auth`, call `[FV2+0x18]`.

### 2.2 Dynamic section loop — no hardcoded count/index/whitelist

Loop at `0xa3c..0xb1c`:

- `x20` (section index) initialized `0` at `0xa38`; `0xa40` reads section index `x20`.
- `0xa68 tbnz x0,#63,0xa3c`; on error `x19` is nonzero and `0xa3c cbnz x19,0xb20` returns `EFI_SUCCESS` (`x0=0`). Thus the loop runs until `ReadSection` returns an error, with no hardcoded count.
- On each successful section: `0xa6c x23=[x29+0x68]` (buffer); `0xa74 bl 0x1ba8` (per-signature updater); result in `x22`.
- `0xa7c..0xa88`: `0x3aa8` is a constant stub (`mov w0,#1; ret`); `0xa88 cbnz w0,#0xaa0` always branches to `0xaa0`. Therefore the `SPCR` comparison at `0xa8c..0xa9c` is dead code in this binary; it does not skip SPCR or anything else.
- `0xaa0 cbnz x22,#0xb00`: only skips install if the updater returned nonzero (e.g., IORT1 rejection); it frees buffer and continues with next section. `x19` remains the `ReadSection` status (0), so skipping does not abort the loop.
- `0xaa4 ldr w19,[x0,#4]` = table's declared length. `0xaa8..0xad4` is a debug-only size check: `0x41f0` returns `[0x6620]&1`; byte at `0x6620` is `0x0e` → returns 0, so the debug print is skipped. Even if debug were enabled, this is a `DebugPrint` (`Size >= TableSize`), not a rejection/return path.
- `0xad8 x0=buffer; x1=x19; bl 0x7c8` — generic checksum recompute: `0x7c8` stores `buffer`, writes `0` to `[buffer+9]`, calls `0x2f08` → `0x2e68` sums `x1` bytes mod 256, returns `-sum`, writes it to `[buffer+9]`.
- `0xae4..0xaf8`: `x0=[x29+0x58]` (ACPI table protocol), `x1=buffer`, `x2=x19` (declared length), `x3=&key`; calls `[x0]` = `InstallAcpiTable`. If install returns error, `0xafc x19=x0`, then `0xb10 tbnz x19,#63,0x8ac` aborts; on success `0xb00` frees buffer, `0xb14 add x20,x20,#1`, `0xb18 buffer=NULL`, loops.

### 2.3 Per-signature updater dispatch at `0x1ba8`

`0x1ba8` loads `w1=[x0]` (table signature) and dispatches:
- `DSDT` (`0x54445344`) → tail branch `0x1b48`; returns 0 at `0x1b98`.
- `APIC` (`0x43495041`) → tail branch `0x1b18`; returns 0 at `0x1b34`.
- `SRAT` (`0x54415253`) → `0x1c4c`.
- `SLIT` (`0x54494c53`) → `0x1e3c`.
- `IORT` (`0x54524f49`) → tail branch `0xef0` (may return `EFI_NOT_FOUND` for IORT1; AcpiPlatform skips that table and continues).
- **Default at `0x1e88`: `mov x0,#0; ret`** — all other signatures, including `SSDT` (`0x54445353`), `FACS`, `FACP`, `GTDT`, `MCFG`, `SPCR`, return 0 untouched.

Trace for `SSDT`: at `0x1bc4` w1=`0x54445353`; not `DSDT`; `0x1be8 b.hi 0x1c10` because SSDT > DSDT; at `0x1c10` compare SLIT fails; at `0x1c20` compare IORT fails and `b.ne 0x1e88` → returns 0. So SSDT3 goes through generic checksum + `InstallAcpiTable`.

### 2.4 Order, size/header checks

- Section order is processed strictly index 0→9: **DSDT is index 6, installed before SSDT3 at index 9**, in the same loop.
- SSDT3 raw payload size = `0xd6`; declared table length `[buffer+4] = 0xd6`. AcpiPlatform passes `0xd6` to `InstallAcpiTable`; no size/header rejection exists in AcpiPlatform (debug-only print disabled), and `0xd6 == 0xd6`.
- AcpiPlatform installs the tables whose updater returns 0: FACS, FADT, GTDT, MCFG, SPCR, APIC, DSDT, IORT2, SSDT3 (IORT1 is rejected by the IORT updater and skipped). It then makes the 11th `ReadSection` call (index 10), gets an error, and returns `EFI_SUCCESS`.

---

## 3. CppcInitDxe (GUID `5f5439b1-0526-4eef-9be3-a77f95a91ced`) — independent disassembly

Note: there is a second file with a similar GUID prefix, `5f5439b1-0526-4ffc-9be3-a77f95a91ced`, which is `PowerDownClusterDxe` (PE strings `PowerDownClusterDxe`, size `0x5780`). The CppcInitDxe file is nested index 58 @ `0x4cefe8`, size `0x82d0`, PE size `0x8280`, entry `0x288`, PE SHA-256 `d7bef70f8f3ebdbff0023edb8d030e1e609e79229b9271ad230da6805a9820a9` (identical original/rev2).

### 3.1 It reads ONLY file2 (`bdd079a1…`)

- PE contains the file2 GUID exactly once at RVA **`0x7f28`**; the file1 GUID (`7e374e25…`) does not occur in the PE at all.
- `0x830` (`LocateFvInstanceWithGuid(out, FileGuid)`): calls `LocateHandleBuffer(ByProtocol, FV2_GUID @0x7f18, …)`, `HandleProtocol`, and `FV2->ReadFile` (`[FV2+0x10]`) with `NameGuid = x1` argument. Its only caller is `0xb50` with `x1 = 0x7f28` (file2 GUID).
- `0xaf8` (`InstallAcpiTableForCppc`): `LocateProtocol(ACPI_TABLE_PROTOCOL_GUID @0x7f38)` via `[gBS+0x140]`; then `0xb50 bl 0x830` with file2 GUID; loop `ReadSection` (`[FV2+0x18]`) with `x1 = x22 = 0x7f28`, `w2 = 0x19`, `x3 = x20` index, at `0xbb0..0xbd0`.
- There is no reference to file1, no enumeration of installed ACPI tables, no uninstall call, and no use of the ACPI table protocol other than `InstallAcpiTable` for file2 sections. **SSDT3 (installed from file1 by AcpiPlatform) is never touched by CppcInitDxe.**

### 3.2 Loop behavior with file2 = SSDT1, SSDT2 only

- `x20=0`; loop termination: `ReadSection` returns error (`x19` bit63 set) → `0xbd8 tbnz x0,#63,0xbac`; `0xbac cbnz x19,#0xc40` → `0xc40 mov x0,#0; ret` → **`EFI_SUCCESS`**. No hardcoded section count.
- Classifier `0xab0`:
  - `PCCT` (`0x54434350`): writes `[table+0x38]=0x44000000`, `[table+0x40]=0x10000`, returns 0 (would install). With PCCT removed this branch is simply never taken.
  - `SSDT` (`0x54445353`): branches to `0x988`.
  - Any other signature: returns 0 (would install).
- For a classifier result `x0 != 0` (e.g., SSDT3/SSDT1/SSDT2 mismatch): `0xbe4 cbnz x0,0xb90` frees buffer, `x19` remains `ReadSection` status 0, increments index, and continues; does not abort.
- For classifier result 0: `0xbf0` checks raw size `[x29+0x68] >= [table+4]`; if smaller returns `EFI_NOT_FOUND` (only after debug print; `SSDT1/2` sizes equal declared length). `0x808` recomputes checksum: zero `[table+9]`, `0x1290` sum over declared length, store negative. Then `InstallAcpiTable(protocol, buffer, declared_len, &key)` at `0xb74..0xb88`; on success free + increment + continue; on failure return `EFI_NOT_FOUND`.
- With PCCT absent: the loop simply sees SSDT1 (index 0), SSDT2 (index 1), then ReadSection error (index 2) → returns `EFI_SUCCESS`. No crash, assert, or failure path depends on PCCT.
- Driver entry `0x288` → `0x68c b 0xc80`; `0xc80` unconditionally removes/adds memory space `0x44000000/0x10000`, allocates pages, builds CPPC SRAM at `0x44000000` (`0x698`), then calls `0xaf8` at `0xdf4`. After `0xaf8`, `0xdf8..0xe2c` always sets `x19=0` and returns `EFI_SUCCESS` (even a hypothetical `0xaf8` error is non-fatal at driver level; only earlier allocation failure returns error). No PCCT dependency anywhere in `0xc80`/`0x698`.

### 3.3 OEM-revision filter at `0x988` — which SSDT is installed

- `0x998` loads the dword at RVA `0x45a4`; in this PE it is **0** (bytes at `0x45a4` are `00000000`; `.text` is read-only, flags `0x60000020`, and no store to `0x45a4` exists). Therefore `0x9a0 cbz w0,0xa2c` always takes the direct hardware path; the `0x10` branch at `0xa20` is unreachable in this binary.
- `0xa2c..0xa44`: builds address `0x200a0fe8000` (`mov x1,#0x8000; movk x1,#0xa0fe,lsl#16; movk x1,#0x200,lsl#32`), reads byte `[x1+0x85]` = **`0x200a0fe8085`**; compares with 1:
  - if byte == 1 → `w19 = 0x20` (`0xa44`);
  - else → `w19 = 0x18` (`0xa00`).
- `0xa48`: `w1 = [x20+0x18]` (ACPI header OEM revision). `x0 = 0x8000000000000015` (`EFI_NOT_FOUND`). `0xa50 cmp w1,w19`; `0xa58 b.ne 0xa90` → returns `EFI_NOT_FOUND` (skip).
- On match: debug print `"Select %d cores SSDT"`, `0xa88 str wzr,[x20,#0x18]` (clears OEM rev in the table), `0xa8c mov x0,#0; ret` → install.
- Consequently, with file2 containing SSDT1 OEM rev `0x18`, SSDT2 OEM rev `0x20`, SSDT3 no longer present:
  - if `byte[0x200a0fe8085] == 1`: **SSDT2 (0x20) is installed**; SSDT1 is skipped;
  - else: **SSDT1 (0x18) is installed**; SSDT2 is skipped.
  - In both cases exactly one of SSDT1/SSDT2 is installed (the board strap decides which; cannot be determined statically from the image), and OEM rev filtering still works. SSDT3 (rev 1) is not in file2 and would have been rejected anyway; it is never passed to CppcInitDxe.
- The `0x10` branch is dead because `[0x45a4]=0`; no `rev 0x10` table exists in file2.

---

## 4. AcpiTableDxe / XSDT / FADT

AcpiTableDxe FFS file GUID `9622e42c-8e38-4a08-9e8f-54f784652f6b` at nested index 53, file @ `0x4a05c8` size `0xbb52`; PE section type `0x10` size `0xbb00`, entry `0x288`, PE SHA-256 `1bc108697cf0a2a768a3e9e9f86a6228e895e8c200f7484e245443bdd38b7051` (identical original/rev2). Standard EDK2 AcpiTableDxe.

- **InstallAcpiTable at `0x1918`**:
  - `0x1938 cbz x1` / `0x193c cbz x3` → NULL buffer or key returns `EFI_INVALID_PARAMETER` (`0x8000000000000002`).
  - `0x1940 w23=[x1+4]` (header Length); `0x1948 cmp w23,x2` (AcpiTableBufferSize); `0x1950 b.ne` → `EFI_INVALID_PARAMETER`. AcpiPlatform passes `x2 = [buffer+4] = 0xd6`, so SSDT3 passes.
  - Allocates a copy, calls **`AddTableToList` at `0x11b0`** with `w2=1` (`Checksum=TRUE`, `0x19b0`), version `w3 = [0x7ba0] = 0x20`, key pointer; then calls **`PublishTables` at `0x1018`** (`0x19d0`) and frees the temporary copy (`0x19dc`).
- **AddTableToList at `0x11b0`**:
  - `0x11d4 uxtb w25,w2` (checksum flag), `0x11d8 w21=w3` (version = `0x20`), `0x126c w26=[table+4]` (length), `0x1274 w24=[table]` (signature).
  - Special signatures: `FACS` (`0x53434146`) → `0x1554`; `DSDT` (`0x54445344`) → `0x1608`; `FACP` (`0x50434146`) → `0x1384`; **default → `0x16e4`** (SSDT, GTDT, MCFG, SPCR, APIC, IORT).
  - Default path `0x16e4`: `w22=1`; if `w25 != 0` (`Checksum=TRUE`), calls checksum routine **`0xa00`** at `0x16f8` with `x0=table`, `w1=[table+4]=0xd6`, `w2=9`: `0xa00` zeroes byte 9, sums `w1` bytes mod 256, stores two's complement at `[table+9]`. (SSDT3 already has `0xd4`; recomputation yields `0xd4`.) Adds table to list (`0x16fc bl 0x49e8`).
  - XSDT append at `0x17ac..0x1894`: version `0x20` & `0x3c` nonzero; `w22=1`; compares XSDT entry count `[x19+0x78]` with max `[0xa208]=0x14` (20), calls grow function `0x758` if full; writes the **64-bit table pointer** at `XSDT + 0x24 + 8*count` (`0x1878` memcpy 8 bytes), increments XSDT header length `[XSDT+4]` by 8 (`0x1880..0x1888`), increments count (`0x188c..0x1894`). Then `0x189c bl 0xf78`.
  - **`0xf78`** recomputes checksum at `[instance+0x28]` (XSDT) offset 9 over its current length `[XSDT+4]` via `0xa00` (`0xfec..0xff8`), plus RSDP checksums. So the new XSDT entry and XSDT checksum are valid.
  - Grow function `0x758`: allocates a new block with `old_max + 0x14` entries, copies old RSDT/XSDT contents, updates pointers, frees old, stores new max at `[0xa208]`. No fixed slot/index limit.
- **Initial XSDT state**: initialization at `0x1a48` sets count `[x19+0x78]=1` (`0x1de0`) and length `0x24+8=0x2c` (`0x1e58..0x1e60`), reserving entry 0 for FADT. `PublishTables` at `0x1018` copies FADT pointer `[x19+0x38]` into `XSDT+0x24` (`0x1054..0x106c`) and recomputes checksums. Adding SSDT3 appends at the next dynamic index (not a fixed slot); current max 20 is far above the expected 7 entries (FADT + GTDT + MCFG + SPCR + APIC + IORT2 + SSDT3; IORT1 is rejected by AcpiPlatform's IORT updater).
- **FADT/DSDT wiring**:
  - FADT (`FACP` section 1) is installed before DSDT; AddTableToList `0x1384..` stores FADT at `[x19+0x38]` and fills its FirmwareCtrl/Dsdt fields from `[x19+0x48]` (FACS) / `[x19+0x58]` (DSDT, initially NULL), checksums it.
  - DSDT (section 6) branch `0x1608..0x16d4`: stores DSDT at `[x19+0x58]`; with version `0x20` updates FADT `Dsdt` at offset `0x28` (32-bit) and `XDsdt` at offset `0x8c` (64-bit) and recomputes FADT checksum (`0x16c8..0x16d4`). DSDT sets `w22=0` so it is **not** appended to XSDT (correct per ACPI: DSDT is found through FADT Dsdt/XDsdt).
  - ACPI/ACPICA loads DSDT from FADT before loading XSDT SSDTs; `acpiexec` output confirms DSDT is acquired/loaded before SSDT3. Also AcpiPlatform installs DSDT before SSDT3 in the same loop, so even the install order is correct.
- Conclusion: SSDT3 via AcpiPlatform's `InstallAcpiTable` gets a valid 64-bit XSDT entry, XSDT length/count/checksum updated dynamically; FADT continues to point to DSDT (Dsdt/XDsdt), and DSDT loads before SSDT3.

---

## 5. Runtime ACPI semantics (iasl / acpiexec, independent extraction)

Extracted from revision 2 nested FV:
- DSDT: `0x4b9bcc` len `0x6d86`, SHA-256 `88a1a0f0…bf954` (byte-identical original)
- SSDT3: `0x4c1698` len `0xd6`, SHA-256 `4573538911eb2deb…b43fb` (matches `fix_ssdt.aml`)
- SSDT1: `0x4d72d4` len `0xe64a`, OEM rev `0x18`, SHA-256 `20625f00…99f4`
- SSDT2: `0x4e5924` len `0xe56a`, OEM rev `0x20`, SHA-256 `65720b3a…dcb101`

### 5.1 iasl / acpiexec results

- `iasl -d ssdt3.aml` succeeds with no errors/warnings; 5 `Name` objects, 0 devices/methods/regions.
- `acpiexec -b "evaluate …" dsdt.aml ssdt3.aml`:
  - DSDT `HIP08`: 1566 objects, 328 devices, 22 regions, 86 methods.
  - SSDT3 `D920FIX`: 5 objects, 0 devices, 0 regions, 0 methods.
  - “2 ACPI AML tables successfully acquired and loaded” — no namespace/parse errors.
  - `\_SB.I2C4.RTC0._HID` → String length 8 `"DIXY0001"`
  - `\_SB.I2C4.RTC0._CID` → Package(1) `{"RX8900"}`
  - `\_SB.I2C4.RTC0._STA` → Integer `0x000000000000000F`
  - `\_SB.DDR0._STA`, `DDR1._STA`, `DDR2._STA`, `DDR3._STA` → Integer `0`
  - `\_SB.DDR0._HID` → `"HISI0233"`
- Loading `dsdt.aml + ssdt1.aml + ssdt3.aml` and `dsdt.aml + ssdt2.aml + ssdt3.aml` both succeed: 3 tables acquired/loaded, no namespace conflicts; SSDT1/2 add 256 objects (128 CPU scopes with `_CPC` only; no `_HID`/`_STA`/`Device`/`RTC0`/`DDR` names), SSDT3 adds 5 objects. (The single `Outstanding cache allocations` line is acpiexec's memory-tracker diagnostic, not a namespace/evaluation error.)
- Independent brace-depth parse of all **328 DSDT Device objects**: exactly **1** lacks both `_HID` and `_ADR` directly in its scope: `\_SB.I2C4.RTC0` (DSDT line 5421 in `dsdt.dsl`; only `_CID {"RX8900"}`, `_CRS`, `_STA` method returning `0x0F`). All others have `_HID` (315) or `_ADR` (21, some overlap). After SSDT3, RTC0 gains a valid 8-character ACPI HID `"DIXY0001"` (4 uppercase letters + 4 digits, valid 7/8-char ACPI ID form), while `_CID` and `_STA` are preserved. Note `_CID "RX8900"` remains a non-conforming 6-character string; it is a compatible-ID supplement, not the primary `_HID`.
- DDR0..DDR3 in DSDT: `_HID "HISI0233"`, `_UID 0..3`, `_CRS` 64 KiB at `0x94D20000/0x94D30000/0x94D40000/0x94D50000`, `_DSD` `hisilicon,scl-id=3`, `ch-id=0..3`, no original `_STA`; SSDT3 adds `Name(_STA, Zero)` to each.

### 5.2 Linux enumeration impact (source-checked)

- `drivers/acpi/scan.c`:
  - `acpi_device_is_present()` (`scan.c:1911`): `adev->status.present || adev->status.functional`.
  - `acpi_bus_attach()` (`scan.c:2190`): `acpi_bus_get_status(device); if (!acpi_dev_ready_for_enumeration(device)) { device->flags.initialized = false; acpi_device_clear_enumerated(device); … return 0; }`.
  - `acpi_dev_ready_for_enumeration()` (`scan.c:2382`): returns `acpi_device_is_present(device)` (unless unmet deps).
- `drivers/acpi/bus.c:95` `acpi_bus_get_status()` evaluates `_STA`; `acpi_set_device_status()` sets `present` from bit0 and `functional` from bit3. `_STA=0` ⇒ both false ⇒ device skipped for enumeration/attach; no platform device is created for `DDR0..DDR3`.
- `drivers/perf/hisilicon/hisi_uncore_ddrc_pmu.c` (local v5.11/v5.12): `hisi_ddrc_pmu_acpi_match[] = {{"HISI0233"}, {}}` (lines ~238), platform driver `.acpi_match_table` (line ~437), probe `hisi_ddrc_pmu_init_data()` does `devm_platform_ioremap_resource()` then `readl(base + DDRC_VERSION)` where `DDRC_VERSION=0x710` (line ~271). With all four `HISI0233` devices not enumerated, the driver probes none, so the offline-DDRC `readl` hang is avoided for any DIMM population.
- **Cost/caveat:** because SSDT3 sets `_STA=0` on all four DDR0..DDR3, even online DDRC channels are hidden; Linux loses all `hisi_sccl3_ddrc0..3` PMU counters/events. This is a deliberate functional trade-off, not a boot blocker.

### 5.3 RTC0/Windows caveats

- Windows requires `_HID` or `_ADR`; RTC0 previously lacked both (the documented `ACPI_BIOS_ERROR` 0xA5/0x0D class of failure). Adding valid `_HID="DIXY0001"` should satisfy that requirement; `_CID`/`_STA`/`_CRS` remain. This is spec/doc-based inference, **not boot-tested on Windows**.
- Linux I2C ACPI enumeration uses the ACPI device's IDs/modalias (i2c-core-acpi `acpi_set_modalias(adev, dev_name(&adev->dev), …)`); adding `_HID` may change the I2C client name/modalias compared with the old CID-only node. `_CID "RX8900"` remains available, but RTC driver binding was not hardware-tested; `"DIXY0001"` has no known Linux driver. No crash expected.

---

## 6. P0-1 MPAM BL31 fix re-verification

- Diff `p0_combined.bin` vs `original.bin`: total changed bytes only in the outer ACPI FV region (`0x95eb48..0xaeddf4`) and **32 bytes** in the BL31 region:
  - `0xba314c..0xba3150` (4 bytes): `000080d2` → `543b0094`
  - `0xba32e4..0xba32e8` (4 bytes): `000080d2` → `ee3a0094`
  - `0xbb1e9c..0xbb1eb4` (24 bytes): original ASCII panic string bytes → `000090d2003c50d300a51ed5df3f03d5000080d2c0035fd6`
- FIP at `0xba0000` magic `0x12345678aa640001`; ToC entry 0: BL2 offset `0xb0`, size `0x3010`; entry 1: BL31 UUID `47d4086d-fe4c-4698-9b95-2950cbbd5a00`, offset `0x30c0`, size `0x10230` → **BL31 = `0xba30c0..0xbb32f0`**.
- Capstone disassembly:
  - Site 1 (`0xba314c`, BL31 offset `0x8c`, cold BL31 entrypoint): `bl #0xbb1e9c` (encoded immediate `0x3b54<<2 = 0xed50`; `0xba314c+0xed50 = 0xbb1e9c`), between `msr daifclr,#4` and `msr cptr_el3,x0`.
  - Site 2 (`0xba32e4`, BL31 offset `0x224`, second/warm entry path, same TF-A entry sequence): `bl #0xbb1e9c` (immediate `0x3aee<<2 = 0xebb8`; `0xba32e4+0xebb8 = 0xbb1e9c`).
  - Stub at `0xbb1e9c` (BL31 offset `0xeddc`, inside BL31 image):
    ```
    0xbb1e9c: mov x0, #0x8000
    0xbb1ea0: lsl x0, x0, #0x30       ; x0 = 0x8000000000000000
    0xbb1ea4: msr mpam3_el3, x0       ; encoding 0xd51ea500 (S3_6_C10_C5_0)
    0xbb1ea8: isb
    0xbb1eac: mov x0, #0
    0xbb1eb0: ret
    ```
    Stub returns `x0=0`, so the following `msr cptr_el3,x0` still writes 0 as in original. `MPAM3_EL3=0x8000000000000000` sets bit63 `MPAMEN=1`, clears bit62 `TRAPLOWER=0`.
- Exhaustive aligned-word scan of `0xb80000..0xbd0000` (BL1 `0xb90000..0xba0000`, BL2, BL31) for `msr`/`mrs` with `mpam` sysreg: **exactly 1 hit**, the stub `0xbb1ea4 msr mpam3_el3,x0`. No `MPAM2_EL2`/`MPAM1_EL1`/`MPAMIDR_EL1`/`MPAMHCR_EL2`, and no later reset/trap write anywhere in BL1/BL2/BL31.
- The 24-byte stub overwrites part of the EL3 panic string at `0xbb1e9c` (`"Unhandled Interrupt Exception in EL3.\n"`); only effect is a garbled panic message if that path is taken.
- PCCT removal is independent: `p0_combined.bin` BL region `0xb80000..0xbc0000` is byte-identical to `p0_mpam_only.bin` (0 diffs), and its ACPI outer FV `0x8a0000..0xb80000` is byte-identical to `p0_acpi_only.bin` (0 diffs).

---

## 7. P0-2 PCCT removal — completeness and CppcInitDxe safety

- Original PCCT RAW section in original file2 (`0x4d71f8`, size `0x164`, payload `0x160`): signature `PCCT`, declared length `0x8a` vs 0x160-byte payload, revision 1, checksum byte 0 but sum over declared `0x8a` = `0x16` (invalid), first subtable at +0x28 type `0xCB`, length `0`; payload contains leaked build path `/home/huawei/CI_T100HQ/BIOS/output/.../PCCT.dll` starting at offset 0xbc. It is malformed.
- Revision 2 nested FV and full 16 MiB image contain **0** occurrences of `PCCT`/`Pcct`/`pcct`. File2 has only SSDT1/SSDT2. No other file contains a PCCT payload.
- All nested PE files were scanned: only CppcInitDxe contains the `0x54434350` signature comparison (`mov w3,#0x4350; movk w3,#0x5443,lsl#16` at PE `0xab4`); no other PE contains `PCCT` ASCII or that signature-building sequence. CppcInitDxe's PCCT branch only patches a PCCT table it reads from file2 (`[table+0x38]=0x44000000`, `[table+0x40]=0x10000`); with no PCCT section it is never reached. No other PCCT copy or installer exists.
- CppcInitDxe with file2 = SSDT1/SSDT2 returns `EFI_SUCCESS`; no PCCT check/assert/failure path exists. It still unconditionally reserves/zeros `0x44000000/0x10000` and builds the CPPC SRAM data at `0x44000000` (`0xc80`/`0x698`), independent of PCCT.
- **CPPC/PCCT caveat:** SSDT1/2 `_CPC` packages use PCC GAS registers (space `0x0A`, offsets 0..0x40, subspace 0). With PCCT removed, the OS has no PCC subspace descriptor, so Linux `cppc_acpi` cannot register the PCC channel / CPPC CPUFreq for those CPUs (non-fatal; CPPC-based frequency control/telemetry disabled). Windows CPPC behavior is unverified. Boot itself is not blocked.

---

## 8. Remaining risks / caveats

1. **Hardware untested.** All conclusions are static/binary + AML evaluation; no actual D920S10 boot on Linux/Windows was performed.
2. **Windows/other-OS behavior is inference.** RTC0 `_HID` should resolve the missing `_HID`/`_ADR` requirement (ACPI spec / Windows ACPI_BIOS_ERROR 0xA5/0x0D class), but not boot-tested. `_CID "RX8900"` remains a non-conforming 6-character ID; Windows may ignore/log it. `"DIXY0001"` has no known in-box Windows driver, so the RTC may still be non-functional, but the device is identifiable. No AMD-specific firmware path exists in this Hi1620 image; any AMD/Windows platform interpretation of these tables is out-of-image inference and untested.
3. **RTC0 Linux modalias/binding.** Adding `_HID` changes the ACPI device ID/modalias from CID-only to `DIXY0001` (with `RX8900` still in `_CID`); I2C client naming/driver matching could differ from the old behavior. No crash expected; RTC functionality not hardware-tested.
4. **CPPC without PCCT.** PCCT removal eliminates the malformed table but also removes the PCC transport descriptor required by the SSDT1/2 `_CPC` PCC registers. OS CPPC/cpufreq registration will likely fail/disable (non-fatal); CppcInitDxe still reserves 64 KiB at `0x44000000` and builds unused CPPC SRAM.
5. **DDRC PMU loss.** `_STA=0` hides all four DDR0..DDR3, including online channels; Linux `hisi_uncore_ddrc_pmu` cannot probe any DDRC and all `hisi_sccl3_ddrc0..3` PMU counters disappear. Accepted trade-off to prevent offline-DDRC `readl(DDRC_VERSION)` hangs.
6. **SSDT3 placement is essential.** SSDT3 OEM rev is 1 and would be rejected by CppcInitDxe's `0x988` filter; it must remain in file1 (installed by AcpiPlatform) and must not be moved back to file2 unless the filter is changed. File1's 10th section works because AcpiPlatform's loop is dynamic; any future change that hardcodes 9 sections or filters signatures could break it.
7. **CppcInitDxe SSDT1/SSDT2 selection is strap-dependent.** On this image, `byte[0x200a0fe8085] == 1` installs SSDT2 (OEM rev 0x20); otherwise SSDT1 (0x18). Exactly one is installed. The `0x10` branch is unreachable because `[0x45a4]=0` in the PE image; if a future build makes that global nonzero and the strap byte neither 0 nor 1, no CPU SSDT would match (latent firmware bug, not present in this binary's reachable path).
8. **Pre-existing FACS checksum quirk (unchanged).** AcpiPlatform's generic checksum rewrite at `0x7c8` also runs on FACS (RAW section 0 in file1): it zeroes byte 9 and writes a checksum over the FACS length field (`0x40`), corrupting byte 9 of FACS `HardwareSignature`/fields. This is present in the original firmware's design, not introduced by revision 2, and does not affect SSDT3/XSDT installation.
9. **AcpiPlatform debug/size check.** The `Size >= TableSize` check is a debug-only print (disabled because `[0x6620]&1 == 0`); it never rejects SSDT3. SSDT3 raw size equals declared length (`0xd6`).
