# Virtual Floppy Drive (`A:`) Over Serial (`VFD25` & `ps2-vfd`)

Replaces the inoperable physical 3.5" 720 KB floppy drive on the IBM PS/2 Model 25 (`8525-004`) by hooking BIOS `INT 13h` (`DL=00h`) and serving `.img` floppy images (360 KB, 720 KB, 1.2 MB, 1.44 MB) over `COM1` at `115,200` baud—while keeping `MON25 /R` active on the **same** serial cable.

## Quick Start on the Real PS/2

1. **Build `VFD25.COM` and `ps2-vfd`:**
   ```sh
   /opt/homebrew/bin/nasm -f bin src/vfd25.asm -o build/vfd25.com
   cargo build --release --manifest-path vfd/Cargo.toml
   ```

2. **Install `VFD25 /R` onto the PS/2** (using `ps2-mon` while `MON25 /R` is running):
   ```sh
   export PS2_PORT=/dev/cu.usbserial-XXXXXXXX
   uplink/target/release/ps2-mon put build/vfd25.com 'C:\ASSIST2\VFD25.COM'
   uplink/target/release/ps2-mon run 'C:\ASSIST2\VFD25 /R'
   ```

3. **Start the `ps2-vfd` daemon on macOS** (optionally mounting an initial `.img`):
   ```sh
   vfd/target/release/ps2-vfd serve vm/pcdos330_disk1.img --port /dev/cu.usbserial-XXXXXXXX --read-only
   ```

4. **Operate `A:` and `MON25` together without stopping `ps2-vfd`:**
   ```sh
   VFD=vfd/target/release/ps2-vfd

   $VFD status                                      # mounted image, geometry, sector stats
   $VFD run 'DIR A:'                                # list A: via multiplexed MON25 + VFD25!
   $VFD swap vm/pcdos330_disk2.img --read-only      # live hot-swap to Disk 2 (bumps media_seq)
   $VFD run 'DIR A:'                                # PC-DOS sees change-line (AH=16h) & reloads FAT
   $VFD mkdisk build/work720.img --size 720k --label PS2WORK
   $VFD mount build/work720.img                     # mount read-write 720 KB disk
   $VFD run 'COPY C:\ASSIST2\HELLO.COM A:\HELLO.COM'
   $VFD run 'A:\HELLO'                              # execute directly from virtual A:!
   $VFD eject                                       # eject disk
   $VFD stop                                        # stop daemon and release COM1
   ```

## Against the 86Box Emulator

```sh
make emu-start    # wait ~15 s for DOS & MON25 /R
uplink/target/release/ps2-mon --emulator put build/vfd25.com 'C:\ASSIST2\VFD25.COM'
uplink/target/release/ps2-mon --emulator run 'C:\ASSIST2\VFD25 /R'

vfd/target/release/ps2-vfd serve vm/pcdos330_disk1.img --emulator --read-only &
vfd/target/release/ps2-vfd run 'DIR A:'
vfd/target/release/ps2-vfd stop
make emu-stop
```

## How Coexistence & Wire Multiplexing Work

- **`VFD25.COM` (`2,452` bytes on disk, `1.5 KB` resident):**
  - Hooks `INT 13h` via a fixed header jump (`0x0112`) for `DL == 0x00` (`A:`), chaining all hard-disk (`DL == 0x80`) calls straight to the BIOS.
  - Before each 1-sector (`512`-byte) serial frame, `VFD25` saves and masks `IRQ4` in the 8259 PIC (`0x21` bit 4) and clears `UART_IER` (`0x3F9`) so `MON25`'s `IRQ4` handler never steals incoming floppy bytes, then restores both on return.
  - Implements `INT 13h` `AH = 00h, 01h, 02h, 03h, 04h, 05h, 08h, 15h, 16h, 17h, 18h` with CRC-16/XMODEM framing (`0xA6 0x6A` sync prefix, distinct from `MON25`'s `0xA5` / `0x55`) and automatic retries + `(cmd, seq)` write deduplication.
  - Reports diskette change-line activity (`AH=16h` -> `AH=06h, CF=1`) whenever `media_seq` increments on the Mac, so PC-DOS 3.30 invalidates cached FAT/directory buffers immediately on hot-swap.
- **`ps2-vfd serve`:**
  - Listens continuously for `0xA6 0x6A` floppy frames on `COM1` while accepting control & multiplexed `MON25` commands (`mount`, `swap`, `eject`, `status`, `run`, `screen`, `info`, `put`, `stop`) over `/tmp/ps2-vfd.sock`.
