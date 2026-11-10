#!/usr/bin/env python3
r"""
Builds a bootable 20 MB IBM PC-DOS 3.30 hard disk image (vm/ps2_20mb.img)
matching the physical IBM PS/2 Model 25 (8525-004) setup:
- Geometry: 615 cylinders, 4 heads, 17 sectors/track (20 MB MFM/XTIDE)
- Active DOS 3.30 FAT16 partition (611 cylinders -> 21,204,992 bytes total disk space)
- Full IBM PC-DOS 3.30 utilities in C:\DOS
- ANSI.SYS color prompt ("Current Directory is ---> C:\ASSIST2" / "C>")
- Pre-populated C:\ASSIST2 directory with compiled payloads (HELLO.COM)
"""

import os
import struct
import subprocess
import tempfile

MTOOLS_BIN = "/opt/homebrew/bin"
DISK1_IMG = "vm/pcdos330_disk1.img"
DISK2_IMG = "vm/pcdos330_disk2.img"
HDD_IMG = "vm/ps2_20mb.img"

# 20 MB Drive Geometry (CHS 615, 4, 17)
CYLINDERS = 615
HEADS = 4
SECTORS_PER_TRACK = 17
BYTES_PER_SECTOR = 512

# Partition 1: Starts at C=0, H=1, S=1 (LBA 17), spans 611 cylinders (C=0..610)
# 611 * 4 * 17 - 17 = 41,531 sectors -> 10,354 clusters * 2048 B = 21,204,992 bytes!
PART_START_LBA = 17
PART_SECTORS = 41531
PART_OFFSET = PART_START_LBA * BYTES_PER_SECTOR


def run(cmd):
    subprocess.run(cmd, check=True)


def extract_file(disk_img, dos_name, dest_path):
    run([f"{MTOOLS_BIN}/mcopy", "-n", "-i", disk_img, f"::/{dos_name}", dest_path])


def list_files(disk_img):
    out = subprocess.check_output([f"{MTOOLS_BIN}/mdir", "-b", "-i", disk_img]).decode("utf-8")
    files = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("::/"):
            files.append(line[3:])
    return files


def encode_chs(cyl, head, sec):
    return bytes([
        head & 0xFF,
        (sec & 0x3F) | ((cyl >> 2) & 0xC0),
        cyl & 0xFF,
    ])


def main():
    with tempfile.TemporaryDirectory() as tmpdir:
        # 1. Extract FDISK.COM and SYS.COM from Disk 1 to obtain genuine IBM 3.30 MBR & VBR
        fdisk_path = os.path.join(tmpdir, "FDISK.COM")
        sys_path = os.path.join(tmpdir, "SYS.COM")
        extract_file(DISK1_IMG, "FDISK.COM", fdisk_path)
        extract_file(DISK1_IMG, "SYS.COM", sys_path)

        fdisk_bytes = open(fdisk_path, "rb").read()
        mbr_idx = fdisk_bytes.find(b"\xfa\x33\xc0\x8e\xd0\xbc\x00\x7c")
        if mbr_idx < 0:
            raise RuntimeError("Could not find MBR template in FDISK.COM")
        mbr = bytearray(fdisk_bytes[mbr_idx : mbr_idx + 512])

        sys_bytes = open(sys_path, "rb").read()
        vbr_idx = sys_bytes.find(b"IBM  3.3") - 3
        if vbr_idx < 0:
            raise RuntimeError("Could not find IBM 3.3 VBR template in SYS.COM")
        vbr_template = bytearray(sys_bytes[vbr_idx : vbr_idx + 512])

        # 2. Construct Partition Entry 1 in MBR (offset 0x1BE)
        part_entry = bytearray(16)
        part_entry[0] = 0x80  # Active/Bootable
        part_entry[1:4] = encode_chs(0, 1, 1)  # Start CHS (0, 1, 1)
        part_entry[4] = 0x04  # Type 0x04: DOS 3.0+ 16-bit FAT (<32MB)
        part_entry[5:8] = encode_chs(610, 3, 17)  # End CHS (610, 3, 17)
        struct.pack_into("<I", part_entry, 8, PART_START_LBA)
        struct.pack_into("<I", part_entry, 12, PART_SECTORS)
        mbr[0x1BE : 0x1BE + 16] = part_entry
        mbr[0x1CE : 0x1FE] = b"\x00" * 48
        mbr[0x1FE : 0x200] = b"\x55\xaa"

        # 3. Create blank 20MB disk image (615 * 4 * 17 * 512 = 21,411,840 bytes)
        total_bytes = CYLINDERS * HEADS * SECTORS_PER_TRACK * BYTES_PER_SECTOR
        with open(HDD_IMG, "wb") as f:
            f.truncate(total_bytes)
            f.seek(0)
            f.write(mbr)

        part_spec = f"{HDD_IMG}@@{PART_OFFSET}"

        # 4. Format Partition 1 as FAT16 using mformat matching exact BPB
        # -c 4 (4 sectors/cluster = 2048B), -r 32 (512 root entries = 32 sectors),
        # -L 41 (41 sectors/FAT), -H 17 (17 hidden sectors), -M 512, -t 611 -h 4 -s 17
        run([
            f"{MTOOLS_BIN}/mformat",
            "-i", part_spec,
            "-T", str(PART_SECTORS),
            "-h", "4",
            "-s", "17",
            "-H", str(PART_START_LBA),
            "-c", "4",
            "-r", "32",
            "-L", "41",
        ])

        # 5. Patch the Volume Boot Record (VBR) at PART_OFFSET with genuine IBM 3.30 boot code
        # while preserving the exact BPB parameters (bytes 11..30)
        with open(HDD_IMG, "r+b") as f:
            f.seek(PART_OFFSET)
            current_vbr = bytearray(f.read(512))
            # Configure BPB in vbr_template
            struct.pack_into("<H", vbr_template, 11, 512)          # Bytes/sector
            vbr_template[13] = 4                                    # Sectors/cluster
            struct.pack_into("<H", vbr_template, 14, 1)            # Reserved sectors
            vbr_template[16] = 2                                    # Number of FATs
            struct.pack_into("<H", vbr_template, 17, 512)          # Root dir entries (512)
            struct.pack_into("<H", vbr_template, 19, PART_SECTORS) # Total sectors (41,531)
            vbr_template[21] = 0xF8                                 # Media descriptor (Fixed Disk)
            struct.pack_into("<H", vbr_template, 22, 41)           # Sectors/FAT (41)
            struct.pack_into("<H", vbr_template, 24, 17)           # Sectors/track (17)
            struct.pack_into("<H", vbr_template, 26, 4)            # Heads (4)
            struct.pack_into("<I", vbr_template, 28, PART_START_LBA) # Hidden sectors (17)
            vbr_template[509] = 0x80                                # BIOS Drive 0x80 (Hard Disk C:)
            f.seek(PART_OFFSET)
            f.write(vbr_template)

            # Ensure FAT1 and FAT2 media descriptor bytes start with F8 FF FF FF
            for fat_idx in range(2):
                fat_off = PART_OFFSET + (1 + fat_idx * 41) * 512
                f.seek(fat_off)
                f.write(b"\xf8\xff\xff\xff")

        # 6. Copy IBMBIO.COM and IBMDOS.COM FIRST so they occupy Root Entries 0 & 1
        # and contiguous starting clusters (Cluster 2..12 and 13..27)!
        for sys_file in ["IBMBIO.COM", "IBMDOS.COM", "COMMAND.COM"]:
            src = os.path.join(tmpdir, sys_file)
            extract_file(DISK1_IMG, sys_file, src)
            run([f"{MTOOLS_BIN}/mcopy", "-i", part_spec, src, f"::/{sys_file}"])

        # Mark IBMBIO.COM and IBMDOS.COM as Hidden + System + Read-Only (0x27)
        run([f"{MTOOLS_BIN}/mattrib", "-i", part_spec, "+h", "+s", "+r", "::/IBMBIO.COM", "::/IBMDOS.COM"])

        # 7. Create C:\DOS and C:\ASSIST2 directories
        run([f"{MTOOLS_BIN}/mmd", "-i", part_spec, "::/DOS", "::/ASSIST2"])

        # 8. Copy all DOS 3.30 files from Disk 1 and Disk 2 into C:\DOS
        seen = {"IBMBIO.COM", "IBMDOS.COM", "VENDOR-#.DO1"}
        for disk_img in [DISK1_IMG, DISK2_IMG]:
            for fname in list_files(disk_img):
                if fname in seen:
                    continue
                seen.add(fname)
                local_f = os.path.join(tmpdir, fname)
                extract_file(disk_img, fname, local_f)
                run([f"{MTOOLS_BIN}/mcopy", "-i", part_spec, local_f, f"::/DOS/{fname}"])

        # 9. Create CONFIG.SYS and AUTOEXEC.BAT matching the user's PS/2 Model 25 CRT photo!
        config_sys = os.path.join(tmpdir, "CONFIG.SYS")
        with open(config_sys, "wb") as f:
            f.write(b"FILES=20\r\nBUFFERS=20\r\nDEVICE=C:\\DOS\\ANSI.SYS\r\n")
        run([f"{MTOOLS_BIN}/mcopy", "-i", part_spec, config_sys, "::/CONFIG.SYS"])

        # ANSI prompt matching the CRT photo:
        # Blue background, Magenta/Red "Current Directory is ---> C:\ASSIST2",
        # newline, Bright Yellow/White "C>" and bright white/cyan command text!
        autoexec_bat = os.path.join(tmpdir, "AUTOEXEC.BAT")
        with open(autoexec_bat, "wb") as f:
            f.write(
                b"@ECHO OFF\r\n"
                b"PATH C:\\DOS;C:\\ASSIST2\r\n"
                b"PROMPT $e[0;35;44mCurrent Directory is ---$g $p$_$e[1;33;44m$n$g$e[1;37;44m \r\n"
                b"CLS\r\n"
                b"CD \\ASSIST2\r\n"
            )
        run([f"{MTOOLS_BIN}/mcopy", "-i", part_spec, autoexec_bat, "::/AUTOEXEC.BAT"])

        # 10. Copy compiled payloads (build/hello.com) into C:\ASSIST2\HELLO.COM
        if os.path.exists("build/hello.com"):
            run([f"{MTOOLS_BIN}/mcopy", "-i", part_spec, "build/hello.com", "::/ASSIST2/HELLO.COM"])

        print("Successfully built 20 MB IBM PC-DOS 3.30 Hard Disk:", HDD_IMG)


if __name__ == "__main__":
    main()
