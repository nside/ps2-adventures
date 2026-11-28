# serial-nat

Zero-`sudo`, zero-TUN/TAP userspace **SLIP (RFC 1055)** and **PPP (RFC 1661 / RFC 1662 / RFC 1332)** IPv4/ICMP/UDP(DNS)/TCP NAT & port-forwarding router for macOS and Linux.

Connect any vintage computer, retro emulator, or serial embedded device (ELKS Linux-8086, MS-DOS / PC-DOS, Windows 3.1/95, Classic Mac, Amiga, Sun/BSD, 86Box, QEMU) to the modern internet and host `localhost` over an RS-232 serial port or PTY—using only unprivileged standard sockets (`std` + `libc`).

## Features

- **Auto-Detect Mode (`--auto`):** Passively sniffs incoming serial framing (`0xC0` → SLIP, `0x7E` → PPP) without dropping the first packet—great when switching between SLIP and PPP guests on the same serial cable.
- **SLIP (RFC 1055):** Default framing mode (plug-and-play with ELKS `ktcp`, DOS SLIP drivers, etc.).
- **Async PPP (`--ppp`, RFC 1661 / RFC 1662 / RFC 1332):** HDLC async framing + 16-bit CCITT FCS, full LCP negotiation (MRU, ACCM, Magic-Number, PFC, ACFC, Echo-Request/Reply, Protocol-Reject), and IPCP IPv4 + primary/secondary DNS assignment.
- **Userspace IPv4 NAT & Port Forwarding:**
  - Outbound TCP & UDP NAT over standard OS sockets (no `root`, no kernel `slattach`/`pppd`, no TUN/TAP).
  - Virtual gateway ICMP Echo (ping) + TCP/UDP `:53` DNS proxy forwarding to an upstream resolver (`--dns`).
  - Inbound port forwarding (`-L HOST_PORT:GUEST_PORT`) so your host can `telnet`, `ftp`, or browse a guest web server on `127.0.0.1`.
  - Automatic TCP MSS clamping (`<= 512`) and configurable inter-byte TX pacing (`--tx-gap-us`) for non-FIFO 8250/16450 UARTs.

## Install

```sh
cargo install serial-nat
```

## Quick Start

```sh
# SLIP over USB-to-RS232 serial port (e.g., ELKS Linux-8086 @ 38,400 bps)
serial-nat --port /dev/cu.usbserial-XXXX --baud 38400 -L 2323:23 -L 8086:80

# PPP over serial or emulator PTY (DOS, Windows 3.1/95, Mac, Amiga, Unix)
serial-nat --port /dev/cu.usbserial-XXXX --ppp --baud 38400 --tx-gap-us 0 -v

# Connect to an emulator PTY (e.g. 86Box COM1 PTY)
serial-nat --emulator-pty /tmp/com1.pty -L 2323:23 -L 8086:80
```

Set `SERIAL_NAT_PORT` (or `PS2_PORT`) to avoid passing `--port` on every invocation.

## License

Dual-licensed under [Apache-2.0](https://github.com/nside/ps2-adventures/blob/main/wasm86/LICENSE-APACHE) or [MIT](https://github.com/nside/ps2-adventures/blob/main/wasm86/LICENSE-MIT), at your option.
