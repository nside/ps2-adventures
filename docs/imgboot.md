# `IMGBOOT` v2.0: Universal 8086 DOS HDD-Backed Floppy Chainloader & Multi-OS Boot Menu

`IMGBOOT.COM` ([src/imgboot.asm](../src/imgboot.asm)) is a pure-8086 (`CPU 8086`, `7,557` bytes) DOS utility that boots **any** raw floppy disk image stored as an ordinary file on `C:`—contiguous or fragmented—without repartitioning the hard drive, modifying the MBR, or touching IBM PC-DOS 3.30.

Version 2.0 adds an interactive text-mode **multi-OS boot menu** (`/MENU` + `IMGBOOT.CFG`) with keyboard navigation, quick-boot digits `1`–`8`, a BIOS-tick countdown timer (`TIMEOUT=`), and clean `ESC` / `EXIT` return to DOS without modifying the IVT or BDA.

It was built for the **IBM PS/2 Model 25 (`8525-004`)** whose physical 3.5" floppy drive is broken, but works on any 8086/XT/AT/PS/2-compatible PC running PC-DOS / MS-DOS 3.30+ with a FAT12 or FAT16 `C:` partition. Any real-mode OS that boots via BIOS `INT 13h` on drive `A:` (`DL=00h`)—including **ELKS (Linux-8086)**, **MINIX**, **FreeDOS**, **PC-DOS**, or custom bare-metal boot sectors—can be dropped onto `C:` as a `.IMG` file and booted on demand.

## Usage

```text
IMGBOOT <IMAGE_PATH> [/RO] [/LOCK] [/DRY]
IMGBOOT /MENU[=<CFG_PATH>] [/RO] [/LOCK] [/DRY]
IMGBOOT                          (auto-launches menu if IMGBOOT.CFG exists)
```

| Argument / Switch | Behavior |
|---|---|
| `<IMAGE_PATH>` | Path to a raw floppy image on `C:` (`C:\ELKS\ELKS.IMG`, `\ELKS.IMG`, or a relative path resolved via `INT 21h AH=47h`). |
| `/MENU[=<CFG>]` | Displays an interactive multi-OS boot menu parsed from `IMGBOOT.CFG` (or `<CFG>`). Supports `Up`/`Down`, `Enter`, quick-boot digits `1`–`8`, `TIMEOUT=` countdown (cancelled on any keypress), and `ESC` to return cleanly to DOS (`errorlevel 0`). Any CLI flags (`/RO`, `/LOCK`, `/DRY`) are inherited by the selected entry. |
| `/RO` | Write-protects the virtual floppy `A:` (`DL=00h`), returning BIOS status `AH=03h, CF=1` on writes (`AH=03h`/`05h`). |
| `/LOCK` | Write-protects the physical hard disk `C:` (`DL=80h`) against direct guest writes (`AH=03h`/`05h`/`0Bh` -> `AH=03h, CF=1`), while still permitting mapped reads/writes inside the virtual floppy image's extents on `A:`. |
| `/DRY` | Dry-run mode: resolves the FAT12/FAT16 directory path and cluster chain, verifies geometry and the `0xAA55` boot signature, prints full diagnostics, and exits cleanly to DOS (`errorlevel 0`). |
| `/?` | Prints usage help and exits with code `1`. |

### Example `IMGBOOT.CFG`

```ini
# IBM PS/2 Model 25 Multi-OS Boot Menu (up to 8 entries)
DEFAULT=1
TIMEOUT=5

ELKS Linux-8086 (SLIP + web86)|C:\ELKS\ELKS.IMG|/LOCK
ELKS Linux-8086 (Read-Only)|C:\ELKS\ELKS.IMG|/RO /LOCK
FreeDOS Rescue Floppy|C:\BOOT\FREEDOS.IMG|/RO /LOCK
Return to IBM PC-DOS 3.30|EXIT|
```

### Example Dry-Run Output (IBM PC-DOS 3.30 in 86Box)

```text
C:\ASSIST2>IMGBOOT C:\ELKS\ELKS.IMG /LOCK /DRY
IMGBOOT 1.0 - DOS HDD-Backed Floppy Chainloader
Image   : C:\ELKS\ELKS.IMG (1474560 bytes, CHS 80/2/18)
Extents : 1 (first LBA 2912, boot sig 0xAA55 OK)
ROM 13h : C800:0251 (HDD 80h: 4H/17S)
Reserved: 9F00:0000 (4 KB EBDA, base RAM -> 636 KB)
Flags   : /LOCK
Dry run OK - exiting cleanly to DOS.
```

## Supported Disk Geometries

`IMGBOOT` inspects the image size and the boot sector's BPB (`SectorsPerTrack` / `NumHeads`) to support all standard IBM floppy formats:

| Format | Byte Size | CHS (`C/H/S`) | CMOS Type (`AH=08h BL`) |
|---|---|---|---|
| 360 KB (5.25" DD) | `368,640` | `40 / 2 / 9` | `1` |
| 720 KB (3.5" DD) | `737,280` | `80 / 2 / 9` | `3` |
| 1.2 MB (5.25" HD) | `1,228,800` | `80 / 2 / 15` | `2` |
| 1.44 MB (3.5" HD) | `1,474,560` | `80 / 2 / 18` | `4` |
| 2.88 MB (3.5" ED) | `2,949,120` | `80 / 2 / 36` | `6` |

## Architecture

Because the guest OS overwrites DOS in low memory as soon as it boots, `IMGBOOT` cannot rely on any DOS interrupt or low-RAM TSR after handoff:

1. **Pre-DOS ROM `INT 13h` Recovery:** Invokes the DOS 3.30+ `INT 2Fh AH=13h` double-call trick to extract the original pre-DOS BIOS/HDD option ROM `INT 13h` entry point (e.g., `C800:0251` on the PS/2 / XT fixed-disk option ROM), restoring DOS's internal vectors untouched. Falls back to the live IVT if already in ROM (`>= C000h`) or the IBM PS/2 Model 25 ROM entry `F000:EC59`.
2. **Self-Contained FAT12/FAT16 Extent Resolution:** Reads the MBR (`LBA 0`) and active FAT12/FAT16 VBR directly via ROM `INT 13h`, traverses directory paths (`8.3` short names), walks the FAT cluster chain with a 512-byte sector cache, and coalesces contiguous clusters into up to **256** compact 6-byte extents (`(phys_lba_u32, sec_count_u16)`).
3. **4 KB EBDA-Style High-RAM Reservation:** Decrements the BIOS Data Area conventional memory counter (`[0040:0013] -= 4`, e.g. `640 KB -> 636 KB`), sets BDA equipment bit 0 (floppy drive 0 present), and relocates the resident shim to `res_seg:0000..0FFF` (e.g. `9F00:0000`):
   - `0x0000..0x05FF`: Resident `INT 13h` handler (`~821` bytes), 11-byte Diskette Parameter Table (`INT 1Eh`), IRET stub, and high-memory boot trampoline.
   - `0x0600..0x0BFF`: Coalesced extent table (`256 * 6 = 1,536` bytes).
   - `0x0C00..0x0DFF`: 512-byte DMA-safe bounce buffer (prevents ISA 64 KB DMA boundary errors and normalizes caller `ES:BX` across 64 KB segment wraps).
4. **Clean IVT & Hardware Teardown:** Before chainloading, `IMGBOOT` disables `COM1` UART interrupts (`0x3F9 = 0`), masks `IRQ4` in the 8259 PIC (`0x21 |= 0x10`), redirects `INT 0Ch`/`1Bh`/`1Ch` to its resident `IRET` stub, and restores any low-RAM-hooked `INT 08h`/`09h`/`10h`/`16h` vectors to confirmed IBM PS/2 Model 25 ROM entry points so resident DOS TSRs (`MON25`, `VFD25`, `SK.COM`, `ANSI.SYS`) cannot crash the guest OS.
5. **High-Memory Boot Trampoline:** Jumps into `res_seg:r_boot_trampoline`, reads virtual sector 0 (`CHS 0/0/1`, `DL=00h`) to `0000:7C00` through the installed shim, and transfers control to `0000:7C00` with canonical BIOS boot state (`DL=00h`, `SS:SP=0000:7C00`).

### Resident `INT 13h` Coverage (`DL=00h`)

Supports `AH = 00h` (reset), `01h` (last status), `02h` (read sectors, multi-sector + 64 KB wrap safe), `03h` (write sectors, honoring `/RO`), `04h` (verify), `05h` (format), `08h` (get drive parameters + `ES:DI -> DPT`), `15h` (DASD type `01h`), `16h` (disk change line = unchanged), and `17h`/`18h` (set media type). All calls for `DL=80h` chain directly to the recovered ROM `INT 13h` handler unless blocked by `/LOCK`.

## Build & Automated Verification

```sh
make imgboot        # assemble build/imgboot.com (7,557 bytes)
make test-imgboot   # run all 8 Unicorn 8086 test suites (scripts/test_imgboot.py)
```

The Unicorn suite (`scripts/test_imgboot.py`) exercises CLI validation, `/DRY` with absolute and relative paths, fragmented multi-sector chainloading across 64 KB segment boundaries, `/LOCK` physical HDD write rejection, `/RO` virtual floppy write rejection, FAT12 sector-straddling 12-bit cluster chains, `/MENU` & `/MENU=<cfg>` keyboard/timeout/auto-menu selection, and clean `ESC`/`EXIT` return to DOS with zero IVT/BDA/HDD modification.
