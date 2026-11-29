#!/usr/bin/env python3
"""
test_imgboot.py - Comprehensive Unicorn 8086 verification suite for src/imgboot.asm.

Run offline via:
    uv run --offline --with unicorn python3 scripts/test_imgboot.py

Covers:
  1. CLI usage / error exit codes (no args, /?)
  2. /DRY mode on a deliberately fragmented 1.44 MB image in C:\\ELKS\\TEST.IMG
     on a PS/2 Model 25 geometry (615/4/17) FAT16 HDD (5 out-of-order fragments)
  3. /DRY mode with relative path resolution via DOS INT 21h AH=47h (CWD=ELKS)
  4. Full chainload boot with /LOCK:
       - INT 2Fh AH=13h ROM INT 13h recovery past low-RAM IBMBIO + VFD25 hooks
         (and restoration of DOS's internal vectors untouched)
       - 4 KB EBDA reservation ([0040:0013] 640 -> 636 KB, shim at 9F00:0000)
       - COM1 UART IER=0 & PIC IMR IRQ4 masked
       - Low-RAM TSR IVT cleanup (INT 08/09/10/16 -> ROM, 0C/1B/1C -> IRET, 1E -> DPT)
       - Guest boot sector at 0000:7C00 with DL=00h
       - INT 13h AH=08h, AH=15h, AH=16h on DL=00h
       - Multi-sector INT 13h AH=02h spanning fragment boundaries
       - Multi-sector INT 13h AH=02h spanning backwards fragment jump AND 64 KB
         segment wrap (2000:FC00 -> 3000:0000)
       - INT 13h AH=03h write-back to virtual A: persists to exact physical HDD sector
       - /LOCK rejects direct INT 13h AH=03h to physical HDD DL=80h (AH=03h, CF=1)
         while permitting direct INT 13h AH=02h reads from DL=80h
  5. Full chainload boot with /RO /LOCK:
       - Rejects virtual A: writes (AH=03h, CF=1), updates AH=01h status, HDD untouched
       - Still rejects direct physical HDD DL=80h writes
  6. FAT12 partitioned disk with fragmented 360 KB image (40/2/9) crossing
     sector-straddling 12-bit FAT entry (cluster 341 at byte 511..512)!
  7. IMGBOOT /MENU /DRY (and /MENU=<cfgfile>, no-args IMGBOOT.CFG auto-launch,
     TIMEOUT auto-boot) parsing multi-entry IMGBOOT.CFG with comments, DEFAULT=,
     TIMEOUT=, /LOCK, /RO, feeding Down+Enter and digit '2' via BIOS INT 16h!
  8. IMGBOOT /MENU pressing ESC and selecting EXIT entry exits cleanly to DOS
     with exit code 0 without hooking INT 13h or modifying memory!
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from unicorn import UC_ARCH_X86, UC_HOOK_INSN, UC_HOOK_INTR, UC_MODE_16, Uc, UcError
from unicorn.x86_const import (
    UC_X86_INS_IN,
    UC_X86_INS_OUT,
    UC_X86_REG_AH,
    UC_X86_REG_AL,
    UC_X86_REG_AX,
    UC_X86_REG_BX,
    UC_X86_REG_CH,
    UC_X86_REG_CL,
    UC_X86_REG_CS,
    UC_X86_REG_CX,
    UC_X86_REG_DH,
    UC_X86_REG_DL,
    UC_X86_REG_DS,
    UC_X86_REG_DX,
    UC_X86_REG_EFLAGS,
    UC_X86_REG_ES,
    UC_X86_REG_IP,
    UC_X86_REG_SI,
    UC_X86_REG_SP,
    UC_X86_REG_SS,
)

ROOT = Path(__file__).resolve().parents[1]
IMGBOOT_ASM = ROOT / "src/imgboot.asm"
IMGBOOT_COM = ROOT / "build/imgboot.com"

# PS/2 Model 25 ROM entry points
ROM_SEG = 0xF000
ROM_INT08_OFF = 0xFEA5
ROM_INT09_OFF = 0xE987
ROM_INT10_OFF = 0xF065
ROM_INT13_OFF = 0xEC59
ROM_INT16_OFF = 0xE82E
ROM_IRET_OFF = 0xFF53

# Synthetic Unicorn callback trap interrupts (only placed inside ROM/DOS stubs)
TRAP_ROM_INT13 = 0xF3
TRAP_BIOS_INT10 = 0xF4
TRAP_BIOS_INT16 = 0xF5
TRAP_DOS_INT21 = 0xF1
TRAP_DOS_INT2F = 0xF2
TRAP_GUEST_DONE = 0xF9

# Fixed results scratchpad written by the guest boot sector at 0000:0500
GUEST_RES_ADDR = 0x0500


def find_nasm() -> str:
    nasm = shutil.which("nasm") or "/opt/homebrew/bin/nasm"
    if not Path(nasm).is_file():
        raise FileNotFoundError("nasm not found")
    return nasm


def assemble_snippet(asm_src: str) -> bytes:
    nasm = find_nasm()
    with tempfile.TemporaryDirectory() as td:
        src_p = Path(td) / "snip.asm"
        bin_p = Path(td) / "snip.bin"
        src_p.write_text(asm_src, encoding="utf-8")
        subprocess.run([nasm, "-f", "bin", str(src_p), "-o", str(bin_p)], check=True)
        return bin_p.read_bytes()


def build_imgboot_com() -> bytes:
    IMGBOOT_COM.parent.mkdir(parents=True, exist_ok=True)
    nasm = find_nasm()
    subprocess.run([nasm, "-f", "bin", str(IMGBOOT_ASM), "-o", str(IMGBOOT_COM)], check=True)
    return IMGBOOT_COM.read_bytes()


# ============================================================================
# Guest Boot Sector (assembled for 8086 @ 0000:7C00)
# Exercises INT 13h thoroughly and records results at 0000:0500..053F!
# ============================================================================
GUEST_BOOT_1440_ASM = r"""
BITS 16
CPU 8086
ORG 0x7C00

RES equ 0x0500

start:
    ; Record initial boot handoff state before touching registers
    mov  [cs:RES + 0x00], dl        ; boot drive (expect 0x00)
    mov  [cs:RES + 0x01], al        ; expect 0x00
    mov  [cs:RES + 0x02], cs        ; expect 0x0000
    mov  [cs:RES + 0x04], sp        ; expect 0x7C00

    xor  ax, ax
    mov  ds, ax
    mov  es, ax

    ; Check BDA [0040:0013] (base RAM KB) and [0040:0010] (equip word)
    mov  ax, [0x0413]
    mov  [RES + 0x06], ax           ; expect 636
    mov  ax, [0x0410]
    mov  [RES + 0x08], ax           ; bit 0 must be 1

    ; 1. INT 13h AH=08h (Get Drive Parameters for DL=00h)
    mov  ah, 0x08
    mov  dl, 0x00
    int  0x13
    sbb  bp, bp                     ; BP = 0 if CF=0, -1 if CF=1
    mov  [RES + 0x0A], bp
    mov  [RES + 0x0C], ax           ; AH=0
    mov  [RES + 0x0E], bx           ; BL=4 (1.44M)
    mov  [RES + 0x10], cx           ; CH=79, CL=18
    mov  [RES + 0x12], dx           ; DH=1, DL=1
    mov  [RES + 0x14], es           ; res_seg (0x9F00)
    mov  al, [es:di + 4]            ; DPT spt byte (expect 18)
    mov  [RES + 0x16], al

    ; 2. INT 13h AH=15h (DASD type) & AH=16h (change line)
    mov  ah, 0x15
    mov  dl, 0x00
    int  0x13
    mov  [RES + 0x17], ah           ; expect 0x01
    mov  ah, 0x16
    mov  dl, 0x00
    int  0x13
    mov  [RES + 0x18], ah           ; expect 0x00

    ; 3. Multi-sector read across Fragment 0 -> Fragment 1 boundary!
    ;    Fragment 0 = 20 clusters = 80 sectors (LBA 0..79)
    ;    LBA 78 = cyl 2, head 0, sec 7 -> read 6 sectors (LBA 78..83) to 2000:0000
    mov  ax, 0x2000
    mov  es, ax
    xor  bx, bx
    mov  ax, 0x0206                 ; AH=02h Read, AL=6 sectors
    mov  ch, 2                      ; cyl 2
    mov  cl, 7                      ; sec 7
    mov  dh, 0                      ; head 0
    mov  dl, 0x00                   ; virtual A:
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x1A], bp           ; expect 0 (CF=0)
    mov  [RES + 0x1C], ax           ; expect 0x0006 (AH=0, AL=6)

    ; 4. Multi-sector read across Fragment 1 -> Fragment 2 backwards jump
    ;    AND crossing 64 KB segment boundary (2000:FC00 -> 3000:0000)!
    ;    Fragment 0+1 = 220 clusters = 880 sectors (LBA 0..879).
    ;    LBA 878 = 878 / 18 = track 48 rem 14 -> cyl 24, head 0, sec 15.
    ;    Read 4 sectors (LBA 878, 879, 880, 881) into 2000:FC00!
    mov  ax, 0x2000
    mov  es, ax
    mov  bx, 0xFC00
    mov  ax, 0x0204                 ; AH=02h Read, AL=4 sectors
    mov  ch, 24                     ; cyl 24
    mov  cl, 15                     ; sec 15
    mov  dh, 0                      ; head 0
    mov  dl, 0x00
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x1E], bp           ; expect 0 (CF=0)
    mov  [RES + 0x20], ax           ; expect 0x0004

    ; 5. Write-back test to virtual A: LBA 80 (start of Fragment 1!)
    ;    LBA 80 = track 4 rem 8 -> cyl 2, head 0, sec 9
    xor  ax, ax
    mov  es, ax
    mov  bx, write_payload
    mov  ax, 0x0301                 ; AH=03h Write, AL=1 sector
    mov  ch, 2
    mov  cl, 9
    mov  dh, 0
    mov  dl, 0x00
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x22], bp           ; 0 in R/W, -1 in /RO
    mov  [RES + 0x24], ax           ; 0x0001 in R/W, 0x0300 in /RO

    ; Check AH=01h last status immediately after write!
    mov  ah, 0x01
    mov  dl, 0x00
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x26], bp           ; 0 in R/W, -1 in /RO
    mov  [RES + 0x28], ax           ; 0x0000 in R/W, 0x0303 in /RO

    ; Read back LBA 80 into 2000:2000 to verify persistence
    mov  ax, 0x2000
    mov  es, ax
    mov  bx, 0x2000
    mov  ax, 0x0201
    mov  ch, 2
    mov  cl, 9
    mov  dh, 0
    mov  dl, 0x00
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x2A], bp
    mov  [RES + 0x2C], ax

    ; 6. Attempt direct write to physical HDD DL=80h (C=0, H=0, S=2 -> LBA 1)
    ;    With /LOCK, MUST fail with AH=03h, CF=1!
    xor  ax, ax
    mov  es, ax
    mov  bx, hdd_bad_payload
    mov  ax, 0x0301
    mov  ch, 0
    mov  cl, 2
    mov  dh, 0
    mov  dl, 0x80
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x2E], bp           ; expect -1 (CF=1) with /LOCK
    mov  [RES + 0x30], ax           ; expect AH=0x03 with /LOCK

    ; 7. Direct read from physical HDD DL=80h (MBR at C=0, H=0, S=1 -> LBA 0)
    ;    MUST still succeed even with /LOCK!
    mov  ax, 0x2000
    mov  es, ax
    mov  bx, 0x3000
    mov  ax, 0x0201
    mov  ch, 0
    mov  cl, 1
    mov  dh, 0
    mov  dl, 0x80
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x32], bp           ; expect 0 (CF=0)
    mov  [RES + 0x34], ax           ; expect 0x0001

    ; Done! Trap back to Unicorn test harness
    int  0xF9
.halt:
    hlt
    jmp  short .halt

write_payload:
    db "WRITTEN_BY_GUEST_8086!"
hdd_bad_payload:
    db "SHOULD_NEVER_HIT_HDD!!"

times 510 - ($ - $$) db 0
dw 0xAA55
"""

GUEST_BOOT_FAT12_ASM = r"""
BITS 16
CPU 8086
ORG 0x7C00

RES equ 0x0500

start:
    xor  ax, ax
    mov  ds, ax
    mov  [RES + 0x00], dl

    ; Verify geometry 40/2/9, drive_type=1 via AH=08h
    mov  ah, 0x08
    mov  dl, 0x00
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x02], bp
    mov  [RES + 0x04], bx           ; BL=1 (360K)
    mov  [RES + 0x06], cx           ; CH=39, CL=9
    mov  [RES + 0x08], dx           ; DH=1, DL=1

    ; Read across the sector-straddling FAT12 cluster boundary!
    ; Fragment 0 = clusters 340..342 (3 clusters * 2 sec/clus = 6 sectors, LBA 0..5)
    ; Fragment 1 = clusters 50..59 (10 clusters * 2 = 20 sectors, LBA 6..25)
    ; LBA 4 = C=0, H=0, S=5 -> read 4 sectors (LBA 4, 5, 6, 7) to 2000:0000
    mov  ax, 0x2000
    mov  es, ax
    xor  bx, bx
    mov  ax, 0x0204
    mov  ch, 0
    mov  cl, 5
    mov  dh, 0
    mov  dl, 0x00
    int  0x13
    sbb  bp, bp
    mov  [RES + 0x0A], bp
    mov  [RES + 0x0C], ax

    int  0xF9
.halt:
    hlt
    jmp  short .halt

times 510 - ($ - $$) db 0
dw 0xAA55
"""


# ============================================================================
# Synthetic Partitioned HDD Image Builders (FAT16 & FAT12)
# ============================================================================
@dataclass
class SyntheticHDD:
    data: bytearray
    cyls: int
    heads: int
    spt: int
    files: dict[str, bytes]          # canonical uppercase DOS path -> content (for DOS INT 21h)
    img_first_lba: int               # physical LBA of image sector 0
    img_frag1_lba: int               # physical LBA of image sector 80 (start of fragment 1)
    expected_extents: int


def make_sector_marker(lba: int) -> bytes:
    hdr = b"SEC" + struct.pack("<HH", lba, (lba * 0x1337) & 0xFFFF)
    return hdr + bytes(((lba + i) & 0xFF) for i in range(512 - len(hdr)))


def make_fat_dir_entry(name83: bytes, attr: int, first_cluster: int, size: int) -> bytes:
    assert len(name83) == 11
    ent = bytearray(32)
    ent[0:11] = name83
    ent[11] = attr
    struct.pack_into("<H", ent, 26, first_cluster)
    struct.pack_into("<I", ent, 28, size)
    return bytes(ent)


def build_fat16_hdd(guest_boot: bytes) -> SyntheticHDD:
    """Build a 20 MB PS/2 Model 25 (615/4/17) FAT16 HDD with fragmented C:\\ELKS\\TEST.IMG."""
    cyls, heads, spt = 615, 4, 17
    total_secs = cyls * heads * spt  # 41,820 sectors = 21,411,840 bytes
    hdd = bytearray(total_secs * 512)

    part_lba = 17
    part_secs = 41531
    spc = 4
    rsvd = 1
    nfats = 2
    root_ent = 512
    spf = 41
    fat_lba = part_lba + rsvd                  # 18
    root_lba = fat_lba + nfats * spf           # 100
    root_secs = (root_ent * 32) // 512         # 32
    data_lba = root_lba + root_secs            # 132

    # Put a recognizable sentinel in unused sector LBA 1 (to verify /LOCK never alters it!)
    hdd[512:1024] = b"HDD_LBA1_ORIGINAL_UNTOUCHED" + b"\xA5" * (512 - 27)

    # 1. MBR at LBA 0
    struct.pack_into("<B3sB3sII", hdd, 0x1BE, 0x80, b"\x01\x01\x00", 0x04, b"\x03\xD1\x62", part_lba, part_secs)
    struct.pack_into("<H", hdd, 0x1FE, 0xAA55)

    # 2. VBR / BPB at part_lba
    vbr_off = part_lba * 512
    hdd[vbr_off : vbr_off + 3] = b"\xEB\x3C\x90"
    hdd[vbr_off + 3 : vbr_off + 11] = b"IBM  3.3"
    struct.pack_into("<H", hdd, vbr_off + 0x0B, 512)        # bytes/sec
    hdd[vbr_off + 0x0D] = spc                               # sec/cluster
    struct.pack_into("<H", hdd, vbr_off + 0x0E, rsvd)       # reserved secs
    hdd[vbr_off + 0x10] = nfats                             # num FATs
    struct.pack_into("<H", hdd, vbr_off + 0x11, root_ent)   # root entries
    struct.pack_into("<H", hdd, vbr_off + 0x13, part_secs)  # total sectors 16
    hdd[vbr_off + 0x15] = 0xF8                              # media
    struct.pack_into("<H", hdd, vbr_off + 0x16, spf)        # secs/FAT
    struct.pack_into("<H", hdd, vbr_off + 0x18, spt)        # spt
    struct.pack_into("<H", hdd, vbr_off + 0x1A, heads)      # heads
    struct.pack_into("<I", hdd, vbr_off + 0x1C, part_lba)   # hidden sectors
    struct.pack_into("<H", hdd, vbr_off + 0x1FE, 0xAA55)

    def set_fat16(clus: int, val: int) -> None:
        for f in range(nfats):
            off = (fat_lba + f * spf) * 512 + clus * 2
            struct.pack_into("<H", hdd, off, val)

    def clus_lba(clus: int) -> int:
        return data_lba + (clus - 2) * spc

    set_fat16(0, 0xFFF8)
    set_fat16(1, 0xFFFF)

    # 3. Root directory: volume label + deleted entry + ELKS subdir at cluster 2
    root_off = root_lba * 512
    # Volume label entry (should be skipped by directory scanner!)
    hdd[root_off : root_off + 32] = make_fat_dir_entry(b"PS2_M25    ", 0x08, 0, 0)
    # Deleted entry (should be skipped!)
    deleted = bytearray(make_fat_dir_entry(b"ELKS       ", 0x10, 99, 0))
    deleted[0] = 0xE5
    hdd[root_off + 32 : root_off + 64] = deleted
    # Real ELKS directory at cluster 2
    hdd[root_off + 64 : root_off + 96] = make_fat_dir_entry(b"ELKS       ", 0x10, 2, 0)
    set_fat16(2, 0xFFFF)

    # 4. Build 1.44 MB (2880 sectors = 720 clusters) test floppy image
    img_bytes = bytearray(2880 * 512)
    img_bytes[0:512] = guest_boot
    for lba in range(1, 2880):
        img_bytes[lba * 512 : (lba + 1) * 512] = make_sector_marker(lba)

    # 5. Scatter across 5 deliberately non-contiguous & out-of-order fragments!
    #    Total = 20 + 200 + 20 + 300 + 180 = 720 clusters = 2880 sectors = 1,474,560 bytes
    fragments = [
        list(range(10, 30)),      # 20 clusters -> virt LBA 0..79
        list(range(100, 300)),    # 200 clusters -> virt LBA 80..879
        list(range(50, 70)),      # 20 clusters (backwards jump!) -> virt LBA 880..959
        list(range(500, 800)),    # 300 clusters -> virt LBA 960..2159
        list(range(900, 1080)),   # 180 clusters -> virt LBA 2160..2879
    ]
    chain = [c for frag in fragments for c in frag]
    assert len(chain) == 720

    for i, c in enumerate(chain):
        nxt = chain[i + 1] if i + 1 < len(chain) else 0xFFFF
        set_fat16(c, nxt)
        dst_off = clus_lba(c) * 512
        src_off = i * spc * 512
        hdd[dst_off : dst_off + spc * 512] = img_bytes[src_off : src_off + spc * 512]

    # Put TEST.IMG inside C:\ELKS\ (cluster 2)
    elks_dir_off = clus_lba(2) * 512
    hdd[elks_dir_off : elks_dir_off + 32] = make_fat_dir_entry(b".          ", 0x10, 2, 0)
    hdd[elks_dir_off + 32 : elks_dir_off + 64] = make_fat_dir_entry(b"..         ", 0x10, 0, 0)
    hdd[elks_dir_off + 64 : elks_dir_off + 96] = make_fat_dir_entry(b"TEST    IMG", 0x20, chain[0], len(img_bytes))

    return SyntheticHDD(
        data=hdd,
        cyls=cyls,
        heads=heads,
        spt=spt,
        files={"C:\\ELKS\\TEST.IMG": bytes(img_bytes)},
        img_first_lba=clus_lba(chain[0]),
        img_frag1_lba=clus_lba(fragments[1][0]),
        expected_extents=len(fragments),
    )


def build_fat12_hdd(guest_boot: bytes) -> SyntheticHDD:
    """Build a small FAT12 partitioned HDD (<4085 clusters) with a 360 KB image
    crossing FAT12 cluster 341 (whose 12-bit entry straddles FAT sector 0/1 at byte 511..512!)."""
    cyls, heads, spt = 40, 4, 17
    total_secs = cyls * heads * spt  # 2,720 sectors
    hdd = bytearray(total_secs * 512)

    part_lba = 17
    part_secs = total_secs - part_lba  # 2,703 sectors
    spc = 2                            # 1024 B/cluster -> ~1330 clusters (<4085 -> FAT12!)
    rsvd = 1
    nfats = 2
    root_ent = 224                     # 14 root sectors
    spf = 4                            # 4 sectors/FAT = 2048 B -> 1365 FAT12 entries
    fat_lba = part_lba + rsvd
    root_lba = fat_lba + nfats * spf
    root_secs = (root_ent * 32) // 512
    data_lba = root_lba + root_secs

    # MBR with FAT12 partition type 0x01
    struct.pack_into("<B3sB3sII", hdd, 0x1BE, 0x80, b"\x01\x01\x00", 0x01, b"\x03\x11\x27", part_lba, part_secs)
    struct.pack_into("<H", hdd, 0x1FE, 0xAA55)

    vbr_off = part_lba * 512
    hdd[vbr_off : vbr_off + 3] = b"\xEB\x3C\x90"
    struct.pack_into("<H", hdd, vbr_off + 0x0B, 512)
    hdd[vbr_off + 0x0D] = spc
    struct.pack_into("<H", hdd, vbr_off + 0x0E, rsvd)
    hdd[vbr_off + 0x10] = nfats
    struct.pack_into("<H", hdd, vbr_off + 0x11, root_ent)
    struct.pack_into("<H", hdd, vbr_off + 0x13, part_secs)
    hdd[vbr_off + 0x15] = 0xF8
    struct.pack_into("<H", hdd, vbr_off + 0x16, spf)
    struct.pack_into("<H", hdd, vbr_off + 0x18, spt)
    struct.pack_into("<H", hdd, vbr_off + 0x1A, heads)
    struct.pack_into("<I", hdd, vbr_off + 0x1C, part_lba)
    struct.pack_into("<H", hdd, vbr_off + 0x1FE, 0xAA55)

    def set_fat12(clus: int, val: int) -> None:
        val &= 0x0FFF
        byte_pos = clus + (clus >> 1)
        for f in range(nfats):
            base = (fat_lba + f * spf) * 512
            if clus & 1:
                hdd[base + byte_pos] = (hdd[base + byte_pos] & 0x0F) | ((val & 0x0F) << 4)
                hdd[base + byte_pos + 1] = (val >> 4) & 0xFF
            else:
                hdd[base + byte_pos] = val & 0xFF
                hdd[base + byte_pos + 1] = (hdd[base + byte_pos + 1] & 0xF0) | ((val >> 8) & 0x0F)

    def clus_lba(clus: int) -> int:
        return data_lba + (clus - 2) * spc

    set_fat12(0, 0xFF8)
    set_fat12(1, 0xFFF)

    # 360 KB floppy image = 720 sectors = 360 clusters (at 2 sec/cluster)
    img_bytes = bytearray(720 * 512)
    img_bytes[0:512] = guest_boot
    for lba in range(1, 720):
        img_bytes[lba * 512 : (lba + 1) * 512] = make_sector_marker(lba)

    # Fragment 0: clusters 340, 341, 342 (note: 341 * 1.5 = 511.5 -> byte 511 & 512 straddle!)
    # Fragment 1: clusters 50..249 (200 clusters)
    # Fragment 2: clusters 400..556 (157 clusters) -> total = 360 clusters = 720 sectors = 360 KB
    fragments = [
        [340, 341, 342],
        list(range(50, 250)),
        list(range(400, 400 + 157)),
    ]
    chain = [c for frag in fragments for c in frag]
    assert len(chain) == 360 and len(set(chain)) == 360

    for i, c in enumerate(chain):
        nxt = chain[i + 1] if i + 1 < len(chain) else 0xFFF
        set_fat12(c, nxt)
        dst_off = clus_lba(c) * 512
        src_off = i * spc * 512
        hdd[dst_off : dst_off + spc * 512] = img_bytes[src_off : src_off + spc * 512]

    # Put F360.IMG in root directory
    root_off = root_lba * 512
    hdd[root_off : root_off + 32] = make_fat_dir_entry(b"F360    IMG", 0x20, chain[0], len(img_bytes))

    return SyntheticHDD(
        data=hdd,
        cyls=cyls,
        heads=heads,
        spt=spt,
        files={"C:\\F360.IMG": bytes(img_bytes)},
        img_first_lba=clus_lba(chain[0]),
        img_frag1_lba=clus_lba(fragments[1][0]),
        expected_extents=len(fragments),
    )


# ============================================================================
# Unicorn 8086 DOS + BIOS Harness
# ============================================================================
@dataclass
class RunResult:
    exited_dos: bool
    exit_code: int
    guest_completed: bool
    console: str
    uc: Uc
    hdd: bytearray
    dos_int2f_dos_vec: tuple[int, int]
    dos_int2f_boot_vec: tuple[int, int]
    com1_ier: int
    pic_imr: int


def run_imgboot(
    com_bytes: bytes,
    cmdline: str,
    hdd: SyntheticHDD,
    *,
    cwd: str = "",
    com_seg: int = 0x1200,
    max_insns: int = 10_000_000,
    extra_files: dict[str, bytes] | None = None,
    keys: list[tuple[int, int]] | None = None,
    tick_on_poll: int = 0,
    populate_rom_table: bool = False,
) -> RunResult:
    disk_buf = bytearray(hdd.data)  # mutable per-run copy
    dos_files = dict(hdd.files)
    if extra_files:
        for k, v in extra_files.items():
            dos_files[k.replace("/", "\\").upper()] = v
    uc = Uc(UC_ARCH_X86, UC_MODE_16)
    uc.mem_map(0, 1024 * 1024)

    def phys(seg: int, off: int) -> int:
        return ((seg & 0xFFFF) << 4) + (off & 0xFFFF)

    def write_ivt(vec: int, seg: int, off: int) -> None:
        uc.mem_write(vec * 4, struct.pack("<HH", off & 0xFFFF, seg & 0xFFFF))

    def read_ivt(vec: int) -> tuple[int, int]:
        off, seg = struct.unpack("<HH", bytes(uc.mem_read(vec * 4, 4)))
        return seg, off

    # 1. Populate BDA at 0040:0000
    #    [0040:0010] = equipment word (bit 0 = 0 initially to verify IMGBOOT sets it!)
    #    [0040:0013] = 640 KB conventional RAM
    #    [0040:006C] = BIOS 18.2 Hz tick counter (32-bit)
    uc.mem_write(0x0410, struct.pack("<H", 0x0020))  # 80x25 color, floppy bit 0 initially clear!
    uc.mem_write(0x0413, struct.pack("<H", 640))
    uc.mem_write(0x046C, struct.pack("<I", 0))

    # 2. Populate ROM stubs at F000:xxxx
    #    ROM INT 13h at F000:EC59: INT 0xF3; IRET (3 bytes)
    uc.mem_write(phys(ROM_SEG, ROM_INT13_OFF), bytes([0xCD, TRAP_ROM_INT13, 0xCF]))
    for rom_off in (ROM_INT08_OFF, ROM_INT09_OFF, ROM_INT10_OFF, ROM_INT16_OFF, ROM_IRET_OFF):
        uc.mem_write(phys(ROM_SEG, rom_off), bytes([0xCF]))  # IRET
    if populate_rom_table:
        # Populate standard IBM ROM vector table at F000:FEF3 (INT 08h..1Ah)
        # Use distinct offset 0xF609 for INT 0Dh to prove live ROM table lookup!
        rom_tbl = [
            ROM_INT08_OFF, ROM_INT09_OFF, 0x104C, 0x104C, 0x104C, 0xF609, 0xEF57, 0x104C,
            ROM_INT10_OFF, 0xF84D, 0xF841, ROM_INT13_OFF, 0xE739, 0xF859, ROM_INT16_OFF,
            0xEFD2, 0x0000, 0xE6F2, 0xFE6E,
        ]
        uc.mem_write(phys(ROM_SEG, 0xFEF3), struct.pack(f"<{len(rom_tbl)}H", *rom_tbl))

    # 3. Populate fake DOS/TSR low-RAM hooks (simulating IBMBIO + VFD25 + MON25!)
    #    INT 08/09/0C/1B/1C -> low-RAM TSR at 0200:0100
    #    INT 10h -> low-RAM stub at 0200:0110 (BIOS video trap, still < C000h!)
    #    INT 16h -> low-RAM stub at 0200:0120 (BIOS keyboard trap, still < C000h!)
    #    INT 13h -> low-RAM VFD25 hook at 0300:0112 (MUST be bypassed via INT 2Fh!)
    #    INT 21h -> DOS at 0070:0200, INT 2Fh -> DOS at 0070:0210
    uc.mem_write(phys(0x0200, 0x0100), bytes([0xCF]))
    uc.mem_write(phys(0x0200, 0x0110), bytes([0xCD, TRAP_BIOS_INT10, 0xCF]))
    uc.mem_write(phys(0x0200, 0x0120), bytes([0xCD, TRAP_BIOS_INT16, 0xCF]))
    uc.mem_write(phys(0x0300, 0x0112), bytes([0xCF]))
    uc.mem_write(phys(0x0070, 0x0200), bytes([0xCD, TRAP_DOS_INT21, 0xCF]))
    uc.mem_write(phys(0x0070, 0x0210), bytes([0xCD, TRAP_DOS_INT2F, 0xCF]))

    for vec in (0x08, 0x09, 0x0C, 0x1B, 0x1C):
        write_ivt(vec, 0x0200, 0x0100)
    # Simulate PC-DOS 3.30 STACKS=9,128 hooking IRQs 2/3/5/6/7 and INT 15h in IBMBIO
    for vec in (0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x15):
        write_ivt(vec, 0x0070, 0x0400)
    write_ivt(0x10, 0x0200, 0x0110)
    write_ivt(0x16, 0x0200, 0x0120)
    write_ivt(0x13, 0x0300, 0x0112)   # Low-RAM VFD25/IBMBIO hook!
    write_ivt(0x1E, 0x0070, 0x0300)   # Low-RAM IBMBIO DPT!
    write_ivt(0x21, 0x0070, 0x0200)
    write_ivt(0x2F, 0x0070, 0x0210)

    # 4. Load IMGBOOT.COM + PSP command tail at com_seg:0000
    tail = (" " + cmdline if cmdline else "")
    tail_bytes = tail.encode("ascii")
    assert len(tail_bytes) <= 126
    psp = bytearray(256)
    psp[0x80] = len(tail_bytes)
    psp[0x81 : 0x81 + len(tail_bytes)] = tail_bytes
    psp[0x81 + len(tail_bytes)] = 0x0D
    uc.mem_write(phys(com_seg, 0x0000), bytes(psp))
    uc.mem_write(phys(com_seg, 0x0100), com_bytes)

    uc.reg_write(UC_X86_REG_CS, com_seg)
    uc.reg_write(UC_X86_REG_DS, com_seg)
    uc.reg_write(UC_X86_REG_ES, com_seg)
    uc.reg_write(UC_X86_REG_SS, com_seg)
    uc.reg_write(UC_X86_REG_SP, 0xFFFE)
    uc.reg_write(UC_X86_REG_IP, 0x0100)

    # Mutable state tracked by emulated hardware & DOS
    state = {
        "console": bytearray(),
        "exited_dos": False,
        "exit_code": -1,
        "guest_done": False,
        "dos_int2f_dos": (0x0070, 0x0150),             # IBMBIO's DOS INT 13h
        "dos_int2f_boot": (ROM_SEG, ROM_INT13_OFF),    # Original ROM INT 13h!
        "handles": {},
        "next_handle": 5,
        "com1_ier": 0x01,    # MON25 leaves COM1 RX IRQ armed!
        "pic_imr": 0x00,     # IRQ4 initially unmasked!
        "key_queue": list(keys) if keys else [],
        "cursor": (0, 0),
    }

    def set_stack_flag(mask: int, set_bit: bool) -> None:
        """Update a flag bit in FLAGS saved on guest stack at [SS:SP+4] (before IRET)."""
        ss = uc.reg_read(UC_X86_REG_SS)
        sp = uc.reg_read(UC_X86_REG_SP)
        f_addr = phys(ss, (sp + 4) & 0xFFFF)
        flags = struct.unpack("<H", bytes(uc.mem_read(f_addr, 2)))[0]
        flags = (flags | mask) if set_bit else (flags & ~mask)
        uc.mem_write(f_addr, struct.pack("<H", flags))

    def set_stack_cf(carry: bool) -> None:
        set_stack_flag(0x0001, carry)

    def set_stack_zf(zero: bool) -> None:
        set_stack_flag(0x0040, zero)

    def read_asciiz(seg: int, off: int) -> str:
        raw = bytes(uc.mem_read(phys(seg, off), 128))
        return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")

    def resolve_dos_path(path: str) -> str:
        p = path.replace("/", "\\").upper()
        if len(p) >= 2 and p[1] == ":":
            drv = p[:2]
            rest = p[2:]
        else:
            drv = "C:"
            rest = p
        if not rest.startswith("\\"):
            prefix = f"\\{cwd.upper()}\\" if cwd else "\\"
            rest = prefix + rest
        return drv + rest

    def handle_rom_int13() -> None:
        ah = uc.reg_read(UC_X86_REG_AH)
        al = uc.reg_read(UC_X86_REG_AL)
        ch = uc.reg_read(UC_X86_REG_CH)
        cl = uc.reg_read(UC_X86_REG_CL)
        dh = uc.reg_read(UC_X86_REG_DH)
        dl = uc.reg_read(UC_X86_REG_DL)

        if dl != 0x80:
            uc.reg_write(UC_X86_REG_AH, 0x80)
            set_stack_cf(True)
            return

        if ah == 0x00:  # Reset
            uc.reg_write(UC_X86_REG_AH, 0x00)
            set_stack_cf(False)
            return

        if ah == 0x08:  # Get HDD Drive Parameters
            max_cyl = hdd.cyls - 1
            uc.reg_write(UC_X86_REG_AX, 0x0000)
            uc.reg_write(UC_X86_REG_CH, max_cyl & 0xFF)
            uc.reg_write(UC_X86_REG_CL, (hdd.spt & 0x3F) | ((max_cyl >> 2) & 0xC0))
            uc.reg_write(UC_X86_REG_DH, hdd.heads - 1)
            uc.reg_write(UC_X86_REG_DL, 1)
            set_stack_cf(False)
            return

        if ah in (0x02, 0x03):  # Read / Write Sectors on physical HDD 80h
            cyl = ch | ((cl & 0xC0) << 2)
            sec = cl & 0x3F
            head = dh
            if sec == 0 or sec > hdd.spt or head >= hdd.heads or cyl >= hdd.cyls:
                uc.reg_write(UC_X86_REG_AH, 0x04)
                set_stack_cf(True)
                return
            lba = ((cyl * hdd.heads) + head) * hdd.spt + (sec - 1)
            es = uc.reg_read(UC_X86_REG_ES)
            bx = uc.reg_read(UC_X86_REG_BX)
            nbytes = al * 512
            disk_off = lba * 512
            if disk_off + nbytes > len(disk_buf):
                uc.reg_write(UC_X86_REG_AH, 0x04)
                set_stack_cf(True)
                return
            if ah == 0x02:
                uc.mem_write(phys(es, bx), bytes(disk_buf[disk_off : disk_off + nbytes]))
            else:
                disk_buf[disk_off : disk_off + nbytes] = bytes(uc.mem_read(phys(es, bx), nbytes))
            uc.reg_write(UC_X86_REG_AH, 0x00)
            uc.reg_write(UC_X86_REG_AL, al)
            set_stack_cf(False)
            return

        raise AssertionError(f"Unexpected ROM INT 13h call: AH=0x{ah:02X} DL=0x{dl:02X}")

    def handle_dos_int21() -> None:
        ah = uc.reg_read(UC_X86_REG_AH)
        al = uc.reg_read(UC_X86_REG_AL)

        if ah == 0x02:  # Print single char in DL
            state["console"].append(uc.reg_read(UC_X86_REG_DL))
            return

        if ah == 0x09:  # Print '$'-terminated string at DS:DX
            ds = uc.reg_read(UC_X86_REG_DS)
            dx = uc.reg_read(UC_X86_REG_DX)
            addr = phys(ds, dx)
            while True:
                b = bytes(uc.mem_read(addr, 1))[0]
                if b == ord("$"):
                    break
                state["console"].append(b)
                addr += 1
            return

        if ah == 0x3D:  # Open file (DS:DX)
            raw = read_asciiz(uc.reg_read(UC_X86_REG_DS), uc.reg_read(UC_X86_REG_DX))
            key = resolve_dos_path(raw)
            if key not in dos_files:
                uc.reg_write(UC_X86_REG_AX, 2)  # file not found
                set_stack_cf(True)
                return
            h = state["next_handle"]
            state["next_handle"] += 1
            state["handles"][h] = [dos_files[key], 0]
            uc.reg_write(UC_X86_REG_AX, h)
            set_stack_cf(False)
            return

        if ah == 0x3E:  # Close file (BX)
            h = uc.reg_read(UC_X86_REG_BX)
            state["handles"].pop(h, None)
            set_stack_cf(False)
            return

        if ah == 0x3F:  # Read file (BX=handle, CX=count, DS:DX=buffer)
            h = uc.reg_read(UC_X86_REG_BX)
            if h not in state["handles"]:
                uc.reg_write(UC_X86_REG_AX, 6)
                set_stack_cf(True)
                return
            blob, pos = state["handles"][h]
            cnt = uc.reg_read(UC_X86_REG_CX)
            chunk = blob[pos : pos + cnt]
            ds = uc.reg_read(UC_X86_REG_DS)
            dx = uc.reg_read(UC_X86_REG_DX)
            if chunk:
                uc.mem_write(phys(ds, dx), chunk)
            state["handles"][h][1] = pos + len(chunk)
            uc.reg_write(UC_X86_REG_AX, len(chunk))
            set_stack_cf(False)
            return

        if ah == 0x42:  # LSEEK (BX=handle, AL=origin, CX:DX=offset)
            h = uc.reg_read(UC_X86_REG_BX)
            if h not in state["handles"]:
                uc.reg_write(UC_X86_REG_AX, 6)
                set_stack_cf(True)
                return
            blob, pos = state["handles"][h]
            off = (uc.reg_read(UC_X86_REG_CX) << 16) | uc.reg_read(UC_X86_REG_DX)
            if off & 0x80000000:
                off -= 0x100000000
            if al == 0:
                pos = off
            elif al == 1:
                pos += off
            elif al == 2:
                pos = len(blob) + off
            state["handles"][h][1] = pos
            uc.reg_write(UC_X86_REG_AX, pos & 0xFFFF)
            uc.reg_write(UC_X86_REG_DX, (pos >> 16) & 0xFFFF)
            set_stack_cf(False)
            return

        if ah == 0x47:  # Get Current Directory (DL=drive, DS:SI=64-byte buffer)
            ds = uc.reg_read(UC_X86_REG_DS)
            si = uc.reg_read(UC_X86_REG_SI)
            uc.mem_write(phys(ds, si), cwd.encode("ascii") + b"\x00")
            set_stack_cf(False)
            return

        if ah == 0x4C:  # Terminate with exit code AL
            state["exited_dos"] = True
            state["exit_code"] = al
            uc.emu_stop()
            return

        raise AssertionError(f"Unexpected DOS INT 21h call: AH=0x{ah:02X}")

    def handle_dos_int2f() -> None:
        ah = uc.reg_read(UC_X86_REG_AH)
        if ah == 0x13:
            # Swap DOS internal (dos_vec, boot_vec) with caller's (DS:DX, ES:BX)
            new_dos = (uc.reg_read(UC_X86_REG_DS), uc.reg_read(UC_X86_REG_DX))
            new_boot = (uc.reg_read(UC_X86_REG_ES), uc.reg_read(UC_X86_REG_BX))
            old_dos = state["dos_int2f_dos"]
            old_boot = state["dos_int2f_boot"]
            state["dos_int2f_dos"] = new_dos
            state["dos_int2f_boot"] = new_boot
            uc.reg_write(UC_X86_REG_DS, old_dos[0])
            uc.reg_write(UC_X86_REG_DX, old_dos[1])
            uc.reg_write(UC_X86_REG_ES, old_boot[0])
            uc.reg_write(UC_X86_REG_BX, old_boot[1])
            return
        raise AssertionError(f"Unexpected INT 2Fh call: AH=0x{ah:02X}")

    def handle_bios_int10() -> None:
        ah = uc.reg_read(UC_X86_REG_AH)
        if ah == 0x02:  # Set cursor position (DH=row, DL=col)
            state["cursor"] = (uc.reg_read(UC_X86_REG_DH), uc.reg_read(UC_X86_REG_DL))
            return
        if ah == 0x06:  # Scroll / clear window
            return
        if ah == 0x09:  # Write char + attr at cursor
            return
        if ah == 0x0E:  # Teletype output
            state["console"].append(uc.reg_read(UC_X86_REG_AL))
            return
        raise AssertionError(f"Unexpected BIOS INT 10h call: AH=0x{ah:02X}")

    def handle_bios_int16() -> None:
        ah = uc.reg_read(UC_X86_REG_AH)
        q = state["key_queue"]
        if ah == 0x00:  # Blocking read keystroke -> AH=scan, AL=ascii
            if not q:
                raise AssertionError("BIOS INT 16h AH=00h called with empty key queue")
            scan, ch = q.pop(0)
            uc.reg_write(UC_X86_REG_AX, ((scan & 0xFF) << 8) | (ch & 0xFF))
            return
        if ah == 0x01:  # Check keystroke -> ZF=1 if empty, ZF=0 + AX if waiting
            if q:
                scan, ch = q[0]
                uc.reg_write(UC_X86_REG_AX, ((scan & 0xFF) << 8) | (ch & 0xFF))
                set_stack_zf(False)
            else:
                set_stack_zf(True)
                if tick_on_poll > 0:
                    cur = struct.unpack("<I", bytes(uc.mem_read(0x046C, 4)))[0]
                    uc.mem_write(0x046C, struct.pack("<I", (cur + tick_on_poll) & 0xFFFFFFFF))
            return
        raise AssertionError(f"Unexpected BIOS INT 16h call: AH=0x{ah:02X}")

    def dispatch_ivt(intno: int) -> None:
        """Emulate true 8086 real-mode software INT dispatch via IVT at 0000:0000."""
        cs = uc.reg_read(UC_X86_REG_CS)
        ip = uc.reg_read(UC_X86_REG_IP)
        ss = uc.reg_read(UC_X86_REG_SS)
        sp = uc.reg_read(UC_X86_REG_SP)
        flags = uc.reg_read(UC_X86_REG_EFLAGS) & 0xFFFF

        sp = (sp - 2) & 0xFFFF
        uc.mem_write(phys(ss, sp), struct.pack("<H", flags))
        sp = (sp - 2) & 0xFFFF
        uc.mem_write(phys(ss, sp), struct.pack("<H", cs))
        sp = (sp - 2) & 0xFFFF
        uc.mem_write(phys(ss, sp), struct.pack("<H", ip))
        uc.reg_write(UC_X86_REG_SP, sp)
        uc.reg_write(UC_X86_REG_EFLAGS, flags & ~0x0300)  # clear IF, TF

        seg, off = read_ivt(intno)
        uc.reg_write(UC_X86_REG_CS, seg)
        uc.reg_write(UC_X86_REG_IP, off)

    def on_intr(_uc: Uc, intno: int, _ud: object) -> None:
        if intno == TRAP_ROM_INT13:
            handle_rom_int13()
        elif intno == TRAP_BIOS_INT10:
            handle_bios_int10()
        elif intno == TRAP_BIOS_INT16:
            handle_bios_int16()
        elif intno == TRAP_DOS_INT21:
            handle_dos_int21()
        elif intno == TRAP_DOS_INT2F:
            handle_dos_int2f()
        elif intno == TRAP_GUEST_DONE:
            state["guest_done"] = True
            uc.emu_stop()
        elif intno in (0x10, 0x13, 0x16, 0x21, 0x2F):
            dispatch_ivt(intno)
        else:
            cs = uc.reg_read(UC_X86_REG_CS)
            ip = uc.reg_read(UC_X86_REG_IP)
            raise AssertionError(f"Unexpected interrupt 0x{intno:02X} at {cs:04X}:{ip:04X}")

    def on_in(_uc: Uc, port: int, _size: int, _ud: object) -> int:
        if port == 0x21:
            return state["pic_imr"]
        if port == 0x3F9:
            return state["com1_ier"]
        if port in (0x3F8, 0x3FA, 0x3FD):
            return 0x60 if port == 0x3FD else 0x00
        return 0xFF

    def on_out(_uc: Uc, port: int, _size: int, value: int, _ud: object) -> None:
        if port == 0x21:
            state["pic_imr"] = value & 0xFF
        elif port == 0x3F9:
            state["com1_ier"] = value & 0xFF

    uc.hook_add(UC_HOOK_INTR, on_intr)
    uc.hook_add(UC_HOOK_INSN, on_in, None, 1, 0, UC_X86_INS_IN)
    uc.hook_add(UC_HOOK_INSN, on_out, None, 1, 0, UC_X86_INS_OUT)

    try:
        uc.emu_start(phys(com_seg, 0x0100), 0xFFFFF, count=max_insns)
    except UcError as exc:
        cs = uc.reg_read(UC_X86_REG_CS)
        ip = uc.reg_read(UC_X86_REG_IP)
        code = bytes(uc.mem_read(phys(cs, ip), 8)).hex(" ")
        raise AssertionError(f"Unicorn error at {cs:04X}:{ip:04X} ({code}): {exc}") from exc

    return RunResult(
        exited_dos=state["exited_dos"],
        exit_code=state["exit_code"],
        guest_completed=state["guest_done"],
        console=state["console"].decode("ascii", errors="replace"),
        uc=uc,
        hdd=disk_buf,
        dos_int2f_dos_vec=state["dos_int2f_dos"],
        dos_int2f_boot_vec=state["dos_int2f_boot"],
        com1_ier=state["com1_ier"],
        pic_imr=state["pic_imr"],
    )


# ============================================================================
# Test Cases
# ============================================================================
def main() -> None:
    com_bytes = build_imgboot_com()
    print(f"[BUILD] build/imgboot.com assembled cleanly ({len(com_bytes)} bytes)")
    assert len(com_bytes) <= 8192, f"build/imgboot.com exceeds 8 KB budget ({len(com_bytes)} bytes)"

    guest_1440 = assemble_snippet(GUEST_BOOT_1440_ASM)
    assert len(guest_1440) == 512 and guest_1440[510:512] == b"\x55\xAA"
    hdd16 = build_fat16_hdd(guest_1440)

    # ---- Test 1: No args and /? print usage & exit code 1 ----
    for arg in ("", "/?", "/INVALID"):
        res = run_imgboot(com_bytes, arg, hdd16)
        assert res.exited_dos and res.exit_code == 1, f"arg={arg!r}: expected exit 1, got {res.exit_code}"
        assert "Usage: IMGBOOT" in res.console, f"missing usage for arg={arg!r}"
    print("PASS 1: CLI usage & error exit codes (no args, /?, invalid switch)")

    # ---- Test 2: /DRY with absolute path on fragmented FAT16 image ----
    res = run_imgboot(com_bytes, r"C:\ELKS\TEST.IMG /DRY /LOCK", hdd16)
    assert res.exited_dos and res.exit_code == 0, f"/DRY failed:\n{res.console}"
    assert "1474560 bytes, CHS 80/2/18" in res.console, res.console
    assert f"Extents : {hdd16.expected_extents} (first LBA {hdd16.img_first_lba}" in res.console, res.console
    assert "F000:EC59" in res.console, res.console
    assert "9F00:0000" in res.console, res.console
    assert "Dry run OK" in res.console, res.console
    # Verify [0040:0013] untouched in /DRY mode AND INT 2Fh vectors restored untouched!
    assert struct.unpack("<H", bytes(res.uc.mem_read(0x0413, 2)))[0] == 640
    assert res.dos_int2f_dos_vec == (0x0070, 0x0150)
    assert res.dos_int2f_boot_vec == (ROM_SEG, ROM_INT13_OFF)
    print("PASS 2: /DRY absolute path (1474560 B, 80/2/18, 5 extents, F000:EC59, 9F00:0000, INT 2Fh restored)")

    # ---- Test 3: /DRY with relative path via DOS INT 21h AH=47h (CWD=ELKS) ----
    res = run_imgboot(com_bytes, "TEST.IMG /dry", hdd16, cwd="ELKS")
    assert res.exited_dos and res.exit_code == 0, f"relative /DRY failed:\n{res.console}"
    assert f"Extents : {hdd16.expected_extents} (first LBA {hdd16.img_first_lba}" in res.console, res.console
    print("PASS 3: /DRY relative path resolution via INT 21h AH=47h (CWD=ELKS)")

    # ---- Test 4: Full chainload boot with /LOCK (R/W virtual A:, write-protected HDD 80h) ----
    res = run_imgboot(com_bytes, r"C:\ELKS\TEST.IMG /LOCK", hdd16)
    assert res.guest_completed, f"Guest boot sector did not complete! Console:\n{res.console}"
    assert not res.exited_dos

    # Verify COM1 IER disarmed & PIC IRQ4 masked
    assert res.com1_ier == 0x00, f"COM1 IER not cleared: 0x{res.com1_ier:02X}"
    assert (res.pic_imr & 0x10) == 0x10, f"PIC IRQ4 not masked: 0x{res.pic_imr:02X}"

    # Verify IVT cleanup & resident shim installation
    def ivt(v: int) -> tuple[int, int]:
        off, seg = struct.unpack("<HH", bytes(res.uc.mem_read(v * 4, 4)))
        return seg, off

    assert ivt(0x08) == (ROM_SEG, ROM_INT08_OFF)
    assert ivt(0x09) == (ROM_SEG, ROM_INT09_OFF)
    assert ivt(0x0A) == (ROM_SEG, 0x104C)
    assert ivt(0x0B) == (ROM_SEG, 0x104C)
    assert ivt(0x0D) == (ROM_SEG, 0xF607)
    assert ivt(0x0E) == (ROM_SEG, 0xEF57)
    assert ivt(0x0F) == (ROM_SEG, 0x104C)
    assert ivt(0x10) == (ROM_SEG, ROM_INT10_OFF)
    assert ivt(0x15) == (ROM_SEG, 0xF859)
    assert ivt(0x16) == (ROM_SEG, ROM_INT16_OFF)
    assert ivt(0x13)[0] == 0x9F00
    assert ivt(0x1C)[0] == 0x9F00
    assert ivt(0x0C)[0] == 0x9F00
    assert ivt(0x1B)[0] == 0x9F00
    assert ivt(0x1E)[0] == 0x9F00

    # Inspect guest self-test results block at 0000:0500
    r = bytes(res.uc.mem_read(GUEST_RES_ADDR, 0x38))
    boot_dl, boot_al, boot_cs, boot_sp = struct.unpack_from("<BBHH", r, 0x00)
    base_kb, equip = struct.unpack_from("<HH", r, 0x06)
    assert boot_dl == 0x00 and boot_al == 0x00
    assert boot_cs == 0x0000 and boot_sp == 0x7C00
    assert base_kb == 636, f"Expected 636 KB base RAM, got {base_kb}"
    assert (equip & 1) == 1, "BDA floppy-present bit 0 not set"

    # AH=08h, 15h, 16h checks
    cf08, ax08, bx08, cx08, dx08, es08, dpt_spt = struct.unpack_from("<hHHHHHB", r, 0x0A)
    ah15, ah16 = struct.unpack_from("<BB", r, 0x17)
    assert cf08 == 0 and ax08 == 0x0000
    assert (bx08 & 0xFF) == 4          # 1.44 MB CMOS drive type
    assert cx08 == ((79 << 8) | 18)    # max_cyl=79, spt=18
    assert dx08 == ((1 << 8) | 1)      # max_head=1, 1 drive
    assert es08 == 0x9F00 and dpt_spt == 18
    assert ah15 == 0x01 and ah16 == 0x00

    # Multi-sector read across Fragment 0 -> Fragment 1 (LBA 78..83 at 2000:0000)
    cf_r1, ax_r1 = struct.unpack_from("<hH", r, 0x1A)
    assert cf_r1 == 0 and ax_r1 == 0x0006
    buf1 = bytes(res.uc.mem_read(0x20000, 6 * 512))
    for i, lba in enumerate(range(78, 84)):
        assert buf1[i * 512 : (i + 1) * 512] == make_sector_marker(lba), f"Mismatch at LBA {lba}"

    # Multi-sector read across Fragment 1 -> Fragment 2 backwards jump AND 64 KB wrap (2000:FC00 -> 3000:0000)
    cf_r2, ax_r2 = struct.unpack_from("<hH", r, 0x1E)
    assert cf_r2 == 0 and ax_r2 == 0x0004
    buf2 = bytes(res.uc.mem_read(0x2FC00, 4 * 512))
    for i, lba in enumerate(range(878, 882)):
        assert buf2[i * 512 : (i + 1) * 512] == make_sector_marker(lba), f"Wrap mismatch at LBA {lba}"

    # Virtual A: write-back to LBA 80 (start of Fragment 1) succeeded & persisted to HDD!
    cf_w, ax_w = struct.unpack_from("<hH", r, 0x22)
    cf_st, ax_st = struct.unpack_from("<hH", r, 0x26)
    cf_rb, ax_rb = struct.unpack_from("<hH", r, 0x2A)
    assert cf_w == 0 and ax_w == 0x0001, f"Virtual A: write failed: cf={cf_w} ax=0x{ax_w:04X}"
    assert cf_st == 0 and ax_st == 0x0000
    assert cf_rb == 0 and ax_rb == 0x0001
    readback = bytes(res.uc.mem_read(0x22000, 22))
    assert readback == b"WRITTEN_BY_GUEST_8086!", f"Readback mismatch: {readback!r}"
    phys_written = bytes(res.hdd[hdd16.img_frag1_lba * 512 : hdd16.img_frag1_lba * 512 + 22])
    assert phys_written == b"WRITTEN_BY_GUEST_8086!", "Write did not land in exact Fragment 1 physical sector!"

    # /LOCK direct physical HDD write MUST be rejected (AH=03h, CF=1) and LBA 1 untouched!
    cf_hw, ax_hw = struct.unpack_from("<hH", r, 0x2E)
    assert cf_hw == -1 and (ax_hw >> 8) == 0x03, f"/LOCK failed: cf={cf_hw} ax=0x{ax_hw:04X}"
    assert res.hdd[512 : 512 + 27] == b"HDD_LBA1_ORIGINAL_UNTOUCHED", "/LOCK failed to protect HDD LBA 1!"

    # Direct physical HDD read (MBR) MUST still succeed under /LOCK!
    cf_hr, ax_hr = struct.unpack_from("<hH", r, 0x32)
    assert cf_hr == 0 and ax_hr == 0x0001
    mbr_read = bytes(res.uc.mem_read(0x23000, 512))
    assert mbr_read[510:512] == b"\x55\xAA"

    print("PASS 4: Full chainload + /LOCK (EBDA 636 KB, IVT/COM1/PIC cleanup, fragmented & 64 KB-wrap reads, A: write-back, HDD /LOCK)")

    # ---- Test 5: Full chainload with /RO /LOCK (virtual A: write rejected + F000:FEF3 ROM table!) ----
    res_ro = run_imgboot(com_bytes, r"C:\ELKS\TEST.IMG /RO /LOCK", hdd16, populate_rom_table=True)
    assert res_ro.guest_completed
    def ivt_ro(v: int) -> tuple[int, int]:
        off, seg = struct.unpack("<HH", bytes(res_ro.uc.mem_read(v * 4, 4)))
        return seg, off
    assert ivt_ro(0x0D) == (ROM_SEG, 0xF609), f"F000:FEF3 lookup failed for INT 0Dh: {ivt_ro(0x0D)}"
    assert ivt_ro(0x15) == (ROM_SEG, 0xF859), f"F000:FEF3 lookup failed for INT 15h: {ivt_ro(0x15)}"
    r_ro = bytes(res_ro.uc.mem_read(GUEST_RES_ADDR, 0x38))
    cf_w, ax_w = struct.unpack_from("<hH", r_ro, 0x22)
    cf_st, ax_st = struct.unpack_from("<hH", r_ro, 0x26)
    cf_hw, ax_hw = struct.unpack_from("<hH", r_ro, 0x2E)
    assert cf_w == -1 and ax_w == 0x0300, f"/RO write should fail AH=03h AL=0: cf={cf_w} ax=0x{ax_w:04X}"
    assert cf_st == -1 and ax_st == 0x0303, f"AH=01h after /RO error expected 0x0303: cf={cf_st} ax=0x{ax_st:04X}"
    assert cf_hw == -1 and (ax_hw >> 8) == 0x03
    # Fragment 1 physical sector must still hold original marker, untouched!
    assert bytes(res_ro.hdd[hdd16.img_frag1_lba * 512 : (hdd16.img_frag1_lba + 1) * 512]) == make_sector_marker(80)
    print("PASS 5: Full chainload + /RO /LOCK (virtual A: write rejected AH=03h/CF=1, AH=01h status, HDD untouched)")

    # ---- Test 6: FAT12 partitioned disk + sector-straddling 12-bit entry (cluster 341) + 360 KB image ----
    guest_360 = assemble_snippet(GUEST_BOOT_FAT12_ASM)
    assert len(guest_360) == 512 and guest_360[510:512] == b"\x55\xAA"
    hdd12 = build_fat12_hdd(guest_360)

    res12_dry = run_imgboot(com_bytes, r"\F360.IMG /DRY", hdd12)
    assert res12_dry.exited_dos and res12_dry.exit_code == 0, res12_dry.console
    assert "368640 bytes, CHS 40/2/9" in res12_dry.console, res12_dry.console
    assert f"Extents : {hdd12.expected_extents} (first LBA {hdd12.img_first_lba}" in res12_dry.console, res12_dry.console

    res12 = run_imgboot(com_bytes, r"\F360.IMG /RO", hdd12)
    assert res12.guest_completed
    r12 = bytes(res12.uc.mem_read(GUEST_RES_ADDR, 0x10))
    dl12, _, cf08_12, bx08_12, cx08_12, dx08_12, cf_rd12, ax_rd12 = struct.unpack_from("<BBhHHHhH", r12, 0)
    assert dl12 == 0x00 and cf08_12 == 0
    assert (bx08_12 & 0xFF) == 1          # 360 KB CMOS type
    assert cx08_12 == ((39 << 8) | 9)     # 40/2/9
    assert dx08_12 == ((1 << 8) | 1)
    assert cf_rd12 == 0 and ax_rd12 == 0x0004
    buf12 = bytes(res12.uc.mem_read(0x20000, 4 * 512))
    for i, lba in enumerate(range(4, 8)):
        assert buf12[i * 512 : (i + 1) * 512] == make_sector_marker(lba), f"FAT12 mismatch at LBA {lba}"
    print("PASS 6: FAT12 partitioned HDD + sector-straddling 12-bit entry (cluster 341) + 360 KB boot & read")

    # ---- Test 7: IMGBOOT /MENU /DRY (Down+Enter, digit '2', /MENU=<file>, TIMEOUT, auto-detect) ----
    menu_cfg = (
        "# IMGBOOT v2 multi-OS boot menu\r\n"
        "; Blank lines and both # and ; comments are ignored\n"
        "\r\n"
        "DEFAULT=1\r\n"
        "TIMEOUT=0\n"
        "\n"
        "FreeDOS 1.3 (RO)|C:\\IMG\\FREEDOS.IMG|/RO\r\n"
        "ELKS Linux-8086|C:\\ELKS\\TEST.IMG|/LOCK\n"
        "PC-DOS 3.30 (Exit)|EXIT|\r\n"
    ).encode("ascii")

    # 7a: Down (48h/50h) + Enter (0Dh) picks Entry 2 (ELKS Linux-8086, /LOCK) + inherits /DRY
    res7a = run_imgboot(
        com_bytes,
        "/MENU /DRY",
        hdd16,
        extra_files={"C:\\IMGBOOT.CFG": menu_cfg},
        keys=[(0x50, 0x00), (0x1C, 0x0D)],
    )
    assert res7a.exited_dos and res7a.exit_code == 0, f"Suite 7a failed:\n{res7a.console}"
    assert "Multi-OS Boot Menu" in res7a.console, res7a.console
    assert "FreeDOS 1.3 (RO)" in res7a.console, res7a.console
    assert "ELKS Linux-8086" in res7a.console, res7a.console
    assert "PC-DOS 3.30 (Exit)" in res7a.console, res7a.console
    assert "Image   : C:\\ELKS\\TEST.IMG (1474560 bytes, CHS 80/2/18)" in res7a.console, res7a.console
    assert f"Extents : {hdd16.expected_extents} (first LBA {hdd16.img_first_lba}" in res7a.console, res7a.console
    assert "Flags   : /LOCK /DRY" in res7a.console, res7a.console
    assert "Dry run OK" in res7a.console, res7a.console
    assert struct.unpack("<H", bytes(res7a.uc.mem_read(0x0413, 2)))[0] == 640

    # 7b: Quick-boot digit '2' picks Entry 2 immediately with /LOCK + inherited /DRY
    res7b = run_imgboot(
        com_bytes,
        "/MENU /DRY",
        hdd16,
        extra_files={"C:\\IMGBOOT.CFG": menu_cfg},
        keys=[(0x03, ord("2"))],
    )
    assert res7b.exited_dos and res7b.exit_code == 0, f"Suite 7b failed:\n{res7b.console}"
    assert "Image   : C:\\ELKS\\TEST.IMG (1474560 bytes, CHS 80/2/18)" in res7b.console, res7b.console
    assert "Flags   : /LOCK /DRY" in res7b.console, res7b.console
    assert "Dry run OK" in res7b.console, res7b.console

    # 7c: Custom /MENU=<cfgfile> with DEFAULT=2 and TIMEOUT=2 auto-booting via BIOS 0040:006C ticks
    custom_cfg = (
        "; Custom config with countdown\r\n"
        "DEFAULT=2\r\n"
        "TIMEOUT=2\r\n"
        "First Entry|C:\\NOPE.IMG|/RO\r\n"
        "Auto ELKS|C:\\ELKS\\TEST.IMG|/RO /LOCK\r\n"
    ).encode("ascii")
    res7c = run_imgboot(
        com_bytes,
        r"/MENU=C:\BOOT\CUSTOM.CFG /DRY",
        hdd16,
        extra_files={"C:\\BOOT\\CUSTOM.CFG": custom_cfg},
        keys=[],
        tick_on_poll=6,
    )
    assert res7c.exited_dos and res7c.exit_code == 0, f"Suite 7c failed:\n{res7c.console}"
    assert "Auto-booting #2 in 2s" in res7c.console, res7c.console
    assert "Image   : C:\\ELKS\\TEST.IMG (1474560 bytes, CHS 80/2/18)" in res7c.console, res7c.console
    assert "Flags   : /RO /LOCK /DRY" in res7c.console, res7c.console
    assert "Dry run OK" in res7c.console, res7c.console

    # 7d: Auto-launch menu when invoked with no filename and IMGBOOT.CFG exists in CWD (full boot!)
    res7d = run_imgboot(
        com_bytes,
        "",
        hdd16,
        extra_files={"C:\\IMGBOOT.CFG": menu_cfg},
        keys=[(0x48, 0x00), (0x48, 0x00), (0x1C, 0x0D)],  # Up (wraps to 3), Up (to 2), Enter -> boot!
    )
    assert res7d.guest_completed and not res7d.exited_dos, f"Suite 7d boot failed:\n{res7d.console}"
    r7d = bytes(res7d.uc.mem_read(GUEST_RES_ADDR, 0x38))
    cf_hw7d, ax_hw7d = struct.unpack_from("<hH", r7d, 0x2E)
    assert cf_hw7d == -1 and (ax_hw7d >> 8) == 0x03, "/LOCK from IMGBOOT.CFG was not enforced on boot!"
    print("PASS 7: /MENU /DRY (Down+Enter, digit '2', /MENU=<cfgfile> + TIMEOUT auto-boot, no-arg auto-menu boot)")

    # ---- Test 8: IMGBOOT /MENU ESC and EXIT entry exit cleanly (rc=0) with zero side effects ----
    def assert_clean_menu_exit(res: RunResult, label: str) -> None:
        assert res.exited_dos and res.exit_code == 0, f"{label}: expected exit 0, got {res.exit_code}\n{res.console}"
        assert not res.guest_completed, f"{label}: guest should not boot!"
        assert "Multi-OS Boot Menu" in res.console, f"{label}: menu not rendered"
        assert "Returning to DOS." in res.console, f"{label}: missing clean exit message"
        # Verify INT 13h and all other IVT vectors remain completely unhooked
        def get_ivt(v: int) -> tuple[int, int]:
            off, seg = struct.unpack("<HH", bytes(res.uc.mem_read(v * 4, 4)))
            return seg, off
        assert get_ivt(0x13) == (0x0300, 0x0112), f"{label}: INT 13h was modified!"
        assert get_ivt(0x08) == (0x0200, 0x0100), f"{label}: INT 08h was modified!"
        assert get_ivt(0x10) == (0x0200, 0x0110), f"{label}: INT 10h was modified!"
        assert get_ivt(0x16) == (0x0200, 0x0120), f"{label}: INT 16h was modified!"
        assert get_ivt(0x1E) == (0x0070, 0x0300), f"{label}: INT 1Eh was modified!"
        # Verify BDA memory size, equipment word, INT 2Fh, COM1, PIC, and HDD untouched
        assert struct.unpack("<H", bytes(res.uc.mem_read(0x0413, 2)))[0] == 640
        assert struct.unpack("<H", bytes(res.uc.mem_read(0x0410, 2)))[0] == 0x0020
        assert res.dos_int2f_dos_vec == (0x0070, 0x0150)
        assert res.dos_int2f_boot_vec == (ROM_SEG, ROM_INT13_OFF)
        assert res.com1_ier == 0x01 and res.pic_imr == 0x00
        assert res.hdd == hdd16.data

    # 8a: Pressing ESC exits cleanly to DOS (rc=0)
    res8a = run_imgboot(
        com_bytes,
        "/MENU",
        hdd16,
        extra_files={"C:\\IMGBOOT.CFG": menu_cfg},
        keys=[(0x01, 0x1B)],
    )
    assert_clean_menu_exit(res8a, "Suite 8a (ESC)")

    # 8b: Selecting EXIT entry via digit '3' exits cleanly to DOS (rc=0)
    res8b = run_imgboot(
        com_bytes,
        "/MENU",
        hdd16,
        extra_files={"C:\\IMGBOOT.CFG": menu_cfg},
        keys=[(0x04, ord("3"))],
    )
    assert_clean_menu_exit(res8b, "Suite 8b (EXIT digit '3')")

    # 8c: Selecting EXIT entry via Down+Down+Enter exits cleanly to DOS (rc=0)
    res8c = run_imgboot(
        com_bytes,
        "/MENU",
        hdd16,
        extra_files={"C:\\IMGBOOT.CFG": menu_cfg},
        keys=[(0x50, 0x00), (0x50, 0x00), (0x1C, 0x0D)],
    )
    assert_clean_menu_exit(res8c, "Suite 8c (EXIT Down+Down+Enter)")

    # 8d: Explicit /MENU=<missing> exits cleanly with error code 1 and no hooks
    res8d = run_imgboot(com_bytes, "/MENU=MISSING.CFG", hdd16)
    assert res8d.exited_dos and res8d.exit_code == 1
    assert "cannot open menu config" in res8d.console
    assert struct.unpack("<HH", bytes(res8d.uc.mem_read(0x13 * 4, 4))) == (0x0112, 0x0300)
    print("PASS 8: /MENU ESC & EXIT entries exit cleanly (rc=0, INT 13h/IVT/BDA/HDD untouched) + missing cfg error")

    print("\nALL 8 TEST SUITES PASSED 100%!")


if __name__ == "__main__":
    main()
