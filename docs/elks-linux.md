# Running ELKS (Linux-8086) with SLIP Networking on the IBM PS/2 Model 25

This guide describes our reusable, non-destructive stack for booting native 16-bit Linux (**[ELKS v0.9.2](https://github.com/ghaerr/elks)**) on an **IBM PS/2 Model 25 (`8525-004`: 8 MHz 8086, 640 KB RAM, MCGA, 20 MB MFM HDD, PC-DOS 3.30)**—or our 86Box replica—and bridging it onto macOS/Linux TCP/IP over `COM1` with **zero `sudo`** and **zero repartitioning**.

## Stack Architecture

```text
  IBM PS/2 Model 25 (8 MHz 8086, 640 KB RAM)                 macOS / Linux Host
  +----------------------------------------+                 +------------------------------+
  | PC-DOS 3.30 on C:\ (untouched)         |                 |                              |
  |  `-> IMGBOOT C:\ELKS\ELKS.IMG /LOCK    |                 |                              |
  |       |  (4 KB EBDA INT 13h shim at    |                 |                              |
  |       |   9F00:0000; HDD C: locked)    |                 |                              |
  |       v                                |                 |                              |
  | ELKS v0.9.2 (Linux-8086, root=/dev/fd0)|   COM1 RS-232   | serial-nat (userspace Rust)    |
  |  - /bin/init (tty1..tty3)              |   38,400 8N1    |  - RFC 1055 SLIP framing     |
  |  - ktcp (10.0.2.15, GW 10.0.2.2)       |<===============>|  - IPv4 + ICMP Echo responder|
  |  - httpd (:80), telnetd (:23), ftpd    |  tx-gap 1500us  |  - UDP NAT + DNS :53 proxy   |
  |  - /dev/hda1 readable (PC-DOS 20 MB)   |                 |  - TCP NAT + -L port forward |
  +----------------------------------------+                 +------------------------------+
                                                                |  127.0.0.1:8086 -> :80
                                                                |  127.0.0.1:2323 -> :23
```

The three components are independently reusable:

1. **[`IMGBOOT.COM` v2.0](imgboot.md)** (`src/imgboot.asm`): Boots any floppy image from `C:` via a 4 KB EBDA `INT 13h` shim with `/LOCK` write protection and an interactive `/MENU` + `IMGBOOT.CFG` multi-OS boot menu.
2. **[`scripts/prep_elks.py`](../scripts/prep_elks.py)**: Reproducibly customizes an official ELKS FAT12 floppy image (`fd1440-fat.img`) without altering the original download (including `DNSIP=` for TCP DNS and `--web` / `--install` to pre-install on-device Rust binaries).
3. **[`serial-nat`](../slip/)**: Standalone, zero-`sudo`, zero-external-network-crate Rust userspace **SLIP (RFC 1055)** and **PPP (RFC 1661/1662/1332)** IPv4/ICMP/UDP(DNS)/TCP(incl. `:53` DNS) NAT & port-forwarding daemon (depends only on `std` + `libc`).

## PPP Mode (`--ppp`, RFC 1661 / RFC 1662 / RFC 1332)

Pass `--ppp` to `serial-nat` to speak standard asynchronous PPP (HDLC framing + 16-bit CCITT FCS, LCP negotiation with MRU/ACCM/Magic-Number/PFC/ACFC/Echo, IPCP IPv4 + primary/secondary DNS assignment, and Protocol-Reject) over RS-232 or emulator PTY—allowing DOS (`mTCP`/Trumpet), Windows 3.1/95, classic Mac, Amiga, or vintage Unix PPP clients to connect with zero `sudo`:

```sh
slip/target/release/serial-nat --port "$PS2_PORT" --ppp -L 2323:23 --verbose
```

## On-Device 8086 Rust Internet & AI Suite

Using [`wasm86 --format elks`](../wasm86/README.md), this repo builds four standalone `#![no_std]` Rust binaries that run 100% natively on ELKS Linux-8086:

- **`/bin/web` ([`web86`](web86.md))**: Full on-device 8086 web browser (`http://`, native TLS 1.3 `https://`, `gemini://` + persistent TOFU pins, `gopher://`, `file://`, streaming `gzip`, HTML forms, 80×25 ANSI TUI).
- **`/bin/ssh86` ([`ssh86`](ssh86.md))**: Native 8086 SSH-2 client (`curve25519-sha256`, `ssh-ed25519` host verification + TOFU, `chacha20-poly1305@openssh.com`, password & Ed25519 pubkey auth, `exec` + interactive `pty-req` shell).
- **`/bin/chat86` (`web86/chat86/`)**: Native 8086 HTTPS streaming AI terminal (OpenAI-compatible `/v1/chat/completions` over native TLS 1.3 with live SSE token streaming and multi-turn REPL).
- **`/bin/gpt` (`wasm86/examples/elks_gpt/`)**: Native ELKS port of the Q4_0/Q8_0 Mini-GPT Transformer using hardware-accelerated 8086 LUT matmul kernels.

## 1. Build the Components

```sh
make imgboot       # assemble build/imgboot.com (5,232 bytes)
make slip          # build slip/target/release/serial-nat
make test-imgboot  # run 6 Unicorn 8086 bootloader test suites
make test-slip     # run 27 SLIP framing, IPv4/ICMP/UDP/TCP, and PTY tests
```

## 2. Prepare `ELKS.IMG`

Download `fd1440-fat.img` from the official [ELKS v0.9.2 release](https://github.com/ghaerr/elks/releases/tag/v0.9.2) (uses BIOS `INT 13h` `fd0` and FAT12 so `mtools` can patch it directly on macOS/Linux):

```sh
python3 scripts/prep_elks.py \
  --input /path/to/fd1440-fat.img \
  --output build/elks/ELKS.IMG
```

What `prep_elks.py` patches inside `build/elks/ELKS.IMG`:

- `/bootopts`: Sets `LOCALIP=10.0.2.15`, `GATEWAY=10.0.2.2`, `NETMASK=255.255.255.0`, `dmesg=1`, and **zeros the unused FAT12 cluster slack bytes** after `file_size` (ELKS's FAT12 bootloader reads full 512-byte sectors of `/bootopts`; without zeroing slack after `mcopy -o` shortens the file, stale tail text such as `ne\n` leaks into `/bin/init`'s `argv` and triggers its `n` flag to skip `/etc/rc.sys`).
- `/etc/net.cfg`: Configures `link=slip`, `device=/dev/ttyS0`, `baud=38400`, and `netstart="telnetd httpd ftpd"`.
- `/etc/inittab`: Sets `id:5:initdefault:` (local consoles `tty1`..`tty3`, leaving `ttyS0` free for SLIP) and comments out `t4` (`/dev/tty4` does not exist in the 3-VC kernel and would otherwise spin `init` in a respawn loop).
- `/etc/rc.sys`: Starts `net start slip` automatically on boot.
- `/var/www/index.html`: Installs a custom retro IBM PS/2 Model 25 + ELKS welcome page.

To build an alternative **serial-console** image (interactive login shell directly on `COM1` instead of SLIP):

```sh
python3 scripts/prep_elks.py \
  --input /path/to/fd1440-fat.img \
  --output build/elks/ELKS_SER.IMG \
  --no-slip --serial-console --baud 38400 --runlevel 3
```

## 3. Deploy to the Physical IBM PS/2 Model 25

While `MON25 /R` is running on the PS/2 (`export PS2_PORT=/dev/cu.usbserial-XXXX`):

```sh
# Upload IMGBOOT.COM (and demos) plus build/elks/ELKS.IMG to C:\ELKS\ELKS.IMG
# (1.44 MB transfer takes ~2.5 min at 115,200 baud over COM1):
scripts/deploy_ps2.sh --port "$PS2_PORT" --elks build/elks/ELKS.IMG
```

Or upload just the ELKS stack manually:

```sh
uplink/target/release/ps2-mon --port "$PS2_PORT" put build/imgboot.com 'C:\ASSIST2\IMGBOOT.COM'
uplink/target/release/ps2-mon --port "$PS2_PORT" run 'MKDIR C:\ELKS'
uplink/target/release/ps2-mon --port "$PS2_PORT" put build/elks/ELKS.IMG 'C:\ELKS\ELKS.IMG'
```

## 4. Boot ELKS and Start `serial-nat`

1. **Dry-run first (optional, safe check without leaving DOS):**
   ```text
   C:\ASSIST2>IMGBOOT C:\ELKS\ELKS.IMG /LOCK /DRY
   ```
2. **Boot ELKS with physical HDD write protection (`/LOCK`):**
   ```text
   C:\ASSIST2>IMGBOOT C:\ELKS\ELKS.IMG /LOCK
   ```
   *(You can also trigger this remotely via `ps2-mon --port "$PS2_PORT" type 'C:\ASSIST2\IMGBOOT C:\ELKS\ELKS.IMG /LOCK\n'`, which exits immediately and frees `COM1`.)*
3. **Start the host SLIP bridge (`serial-nat`) on macOS/Linux:**
   ```sh
   slip/target/release/serial-nat --port "$PS2_PORT" -L 2323:23 -L 8086:80 --verbose
   ```
   Wait ~25 seconds for ELKS to finish `/etc/rc.sys` and launch `ktcp`, `telnetd`, `httpd`, and `ftpd`.
4. **Connect from macOS/Linux:**
   ```sh
   # Fetch the live web page served by ELKS httpd on the 8086:
   curl http://127.0.0.1:8086/

   # Open a remote Linux shell over SLIP (user: root, empty password):
   nc 127.0.0.1 2323    # or: telnet 127.0.0.1 2323
   ```
5. **Explore inside ELKS:**
   ```sh
   uname -a
   ps
   meminfo
   df
   net show
   ping -c 3 10.0.2.2                     # ICMP Echo against serial-nat gateway
   mount -t msdos /dev/hda1 /mnt          # Read-only view of PC-DOS 3.30 C:\ (/LOCK blocks writes!)
   ls /mnt/assist2
   umount /mnt
   ```
   To return to IBM PC-DOS 3.30, run `sync` and press `Ctrl+Alt+Del` (or power-cycle). `C:\` is completely untouched.

## 5. Running Against 86Box

```sh
make emu-start          # wait ~15 s for PC-DOS 3.30 + MON25 /R
mcopy -o -i "build/emu/ps2_20mb.img@@8704" build/imgboot.com ::/ASSIST2/IMGBOOT.COM
mmd   -i "build/emu/ps2_20mb.img@@8704" ::/ELKS 2>/dev/null || true
mcopy -o -i "build/emu/ps2_20mb.img@@8704" build/elks/ELKS.IMG ::/ELKS/ELKS.IMG

uplink/target/release/ps2-mon --emulator type 'C:\ASSIST2\IMGBOOT C:\ELKS\ELKS.IMG /LOCK\n'
slip/target/release/serial-nat --emulator -L 2323:23 -L 8086:80 --verbose
```

## Hardware Notes: 8250 UART Pacing (`--tx-gap-us`)

The IBM PS/2 Model 25 (and 86Box's XT/PS2 emulation) uses a **non-FIFO 8250/16450 UART** with a 1-byte receive holding register on an **8 MHz 8086**. During empirical testing on 86Box:

- At `--tx-gap-us 0` or `--tx-gap-us 500`, bursts from the host at 38,400 baud overrun the 8250 RX register while ELKS services `IRQ4`, causing `ktcp` to drop incoming SLIP frames.
- At **`--tx-gap-us 1500`** (now the default in `serial-nat`), SLIP operates with **0% packet loss**. On faster machines equipped with a 16550A FIFO UART, pass `--tx-gap-us 0` for full line rate.

## Verified 86Box Run (Unattended Single-`COM1` Cold Boot)

- **Boot path:** `IMGBOOT C:\ELKS\ELKS.IMG /LOCK` -> `ELKS 0.9.2 (commit e7a56a43) ibmpc i8086`, `635K ram` reported (`top 9ec0`, preserving our 4 KB EBDA shim at `9F00:0000`), `fd0: 1440K CHS 80/2/18`, `hda1: 20M FAT16`.
- **`/LOCK` protection:** Mounted `/dev/hda1` on `/mnt`, listed `/mnt/assist2`, attempted `echo test > /mnt/locktest` -> `bioshd: I/O write error /dev/hda1` on unmount; `mdir` confirmed zero disk modifications.
- **Live HTTP (`curl http://127.0.0.1:8086/`):** `HTTP 200` (`950` bytes in `1.54 s`).
- **Live Telnet (`127.0.0.1:2323`):** Logged in as `root`; `ping -c 3 10.0.2.2` returned `3/3` replies (`0%` loss, `100/150/250 ms` RTT); `meminfo` reported `286/476K used, 190K free` with `ktcp`, `httpd`, `telnetd`, `ftpd`, 3 virtual consoles, and `/bin/sh` all running concurrently.
