# PS/2 Adventures — Reusable 8086 / DOS / ELKS Linux Toolkit

```text
     .--------------------------------------.
    / .------------------------------------. \       ____  ____    ______
   |  | Current Directory ---> C:\ASSIST2  |  |     |  _ \/ ___|  / /___ \
   |  | C>MON25 /R                         |  |     | |_) \___ \ / /  __) |
   |  | MON25 1.0 resident on COM1.        |  |     |  __/ ___) / /  / __/
   |  |                                    |  |     |_|   |____/_/  |_____|
   |  | C>_                                |  |      8 0 8 6  *  T O O L K I T
   |  '------------------------------------'  |
   |  [IBM]    [=== 3.5" ===]   [:: 20MB ::]  |   COM1   .-------------------.
   |                    [==]     o hdd   [I]  |<========>|  Rust / SLIP /    |
    \________________________________________/  115,200  |  MCP / VFD Host   |
            \________________________/           8-N-1   '-------------------'
     .--------------------------------------.
    / [Esc] [][][][][][][][][][][][] [Enter] \
   '------------------------------------------'
```

**Generic, reusable systems software for real-mode Intel 8086/8088 PCs** — built and hardware-verified on a 1987 **IBM PS/2 Model 25 (8 MHz 8086, 640 KB RAM, MCGA)** and **86Box**, and designed to work on any IBM PC / XT / AT / PS/2 running DOS 2.0+ or **ELKS Linux-8086**.

## Reusable Components

Every core component below is standalone (minimal or zero cross-dependencies) and applicable to any 8086-class retro PC or emulator:

| Component | What it is | Works on |
|---|---|---|
| **[`wasm86`](wasm86/README.md)** | `#![no_std]` **Rust → Intel 8086 compiler** (via `wasm32v1-none` + NASM) emitting DOS `.COM`, **multi-segment DOS MZ `.EXE` (up to 512 KB code)**, and **ELKS Linux-8086** (`a.out` 32 B, medium `a.out` 128 KB, OS/2 `NE` 256 KB) — plus `wasm86-sdk` (DOS/BIOS/MCGA `gfx`, portable `io`, pure-8086 asm `crypto` intrinsics, Q4/Q8 LUT matmul, ELKS POSIX/BSD sockets), `wasm86 run`, and Unicorn DOS/ELKS harnesses | Any 8086/8088 under DOS 2.0+ or ELKS Linux-8086 (zero external C cross-compiler) |
| **[`IMGBOOT.COM` v2.0](docs/imgboot.md)** (`src/imgboot.asm`) | **Universal 8086 DOS HDD-backed floppy chainloader & interactive multi-OS boot menu** (`7.5 KB`). Resolves a raw `.IMG` file on a FAT12/FAT16 hard drive, hooks `INT 13h` via a 4 KB EBDA resident shim, and boots alternate OSes (ELKS Linux, MINIX, FreeDOS, custom boot sectors) without a working floppy drive or repartitioning. Includes `/MENU` + `IMGBOOT.CFG` countdown menu, `/RO`, `/LOCK`, and `/DRY`. | Any 8086+ PC with DOS 2.0+ and a FAT12/FAT16 HDD |
| **[`ps2-slip`](docs/elks-linux.md)** (`slip/`) | **Zero-`sudo` userspace SLIP (RFC 1055) + PPP (RFC 1661/1662/1332) IPv4/ICMP/UDP(DNS)/TCP NAT & port-forwarding bridge** in Rust. Connects any serial SLIP or PPP guest (ELKS `ktcp`, DOS, Windows 3.1/95, vintage Unix) to the real internet and host localhost over RS-232 or an emulator PTY with no root privileges or TUN/TAP drivers. | Any SLIP or PPP guest ↔ macOS / Linux host |
| **[`web86` + `tls86`](docs/web86.md)** (`web86/`) | **100% on-device 8086 web browser & `#![no_std]` TLS 1.3 + Ed25519 library** compiled from Rust via `wasm86 --format elks`. Speaks `http://`, native 8086 **`https://` (TLS 1.3: X25519 + ChaCha20-Poly1305 + SHA-256/HKDF, 8.6× accelerated via 8086 asm crypto)**, **`gemini://` + persistent TOFU pins (`/root/.web86.pins`)**, `gopher://`, and `file://`, with streaming `gzip`, HTML/forms/tables, and an 80×25 ANSI TUI. | ELKS Linux-8086 (`tls86` & `browser` crates are also generic `#![no_std]` Rust) |
| **[`ssh86`, `chat86`, `gpt`](docs/ssh86.md)** (`web86/ssh86/`, `web86/chat86/`, `wasm86/examples/elks_gpt/`) | **Native 8086 SSH-2 client** (`curve25519-sha256`, `ssh-ed25519` verify/sign + TOFU, `chacha20-poly1305@openssh.com`, `exec` + `vt100` shell), **native 8086 HTTPS streaming AI terminal** (OpenAI-compatible SSE over TLS 1.3), and **ELKS Mini-GPT** (Q4_0/Q8_0 Transformer with 8086 LUT matmul). | ELKS Linux-8086 (verified live on emulated 16-bit 8086 under Unicorn) |
| **[`MON25` + `ps2-link` + `ps2-mcp`](docs/ps2-mcp.md)** (`src/mon25.asm`, `uplink/`) | **2.4 KB resident 8086 DOS serial monitor (`MON25.COM`)**, host protocol client/CLI (`ps2-mon`), CP437/PNG screen capture, and a **22-tool MCP server (`ps2-mcp`)** (18 DOS + 4 ELKS remote-control tools) with system-file & raw-disk safety gates. | Any 8086/DOS or ELKS PC / 86Box over `COM1` |
| **[`VFD25` + `ps2-vfd`](docs/ps2-vfd.md)** (`src/vfd25.asm`, `vfd/`) | **Virtual floppy drive (`A:`) over RS-232 `COM1`** — a tiny `INT 13h` TSR paired with a host daemon serving raw floppy images sector-by-sector over serial. | Any DOS PC with broken or missing floppy hardware |

---

## Quick Start

Requires [NASM](https://www.nasm.us/), Rust (1.84+), [mtools](https://www.gnu.org/software/mtools/) (for disk image prep), and optionally [86Box](https://86box.net/) + Python [`unicorn`](https://www.unicorn-engine.org/) for off-hardware emulation & testing.

### 1. Compile `#![no_std]` Rust to 8086 DOS & ELKS (`wasm86`)

```sh
rustup target add wasm32v1-none
make rust-demos                                # DOS .COM demos: hello, fire, snake, chip8, gpt, train86, raycast, mandel, selftest
make rust-selftest UNICORN_PY=python3          # verify 8086 codegen bit-for-bit against native Rust under Unicorn
wasm86/target/release/wasm86 --format elks wasm86/examples/elks_hello -o build/elks/rhello
```

### 2. Boot ELKS Linux-8086 from DOS + Connect to the Internet over `COM1`

```sh
make imgboot slip test-imgboot test-slip       # build + test IMGBOOT.COM (6 Unicorn suites) and ps2-slip (27 tests)
python3 scripts/prep_elks.py --input fd1440-fat.img --output build/elks/ELKS.IMG
scripts/deploy_ps2.sh --port "$PS2_PORT" --elks build/elks/ELKS.IMG
# On the DOS prompt: IMGBOOT C:\ELKS\ELKS.IMG /LOCK
slip/target/release/ps2-slip --port "$PS2_PORT" -L 2323:23 -L 8086:80
# Now telnet localhost 2323, open http://localhost:8086/, or run `web` inside ELKS!
```

### 3. Remote-Control a DOS PC or 86Box via CLI / MCP (`MON25` + `ps2-mcp`)

```sh
make mcp test     # assemble MON25, build Rust workspace, run unit & protocol tests
make emu-start    # boot 86Box with MON25 resident on COM1 (allow ~15s for PC-DOS)
make e2e          # run 20 end-to-end checks through the MCP server
make emu-stop
```

---

## Documentation

- **[Project Roadmap (`ROADMAP.md`)](ROADMAP.md)** — Stacked milestones from physical IBM PS/2 bring-up and 8086 asm crypto intrinsics through DOS multi-segment `.EXE`, `ssh86`, `embedded-io`/`embedded-graphics`, PPP, and hardware-in-the-loop ELKS MCP.
- **[`wasm86` Compiler & SDK (`wasm86/README.md`)](wasm86/README.md)** — Compiling `#![no_std]` Rust to 8086 DOS `.COM`, MZ `.EXE`, and ELKS Linux-8086 `a.out`; architecture ([`wasm86/docs/design.md`](wasm86/docs/design.md)) and ABI ([`wasm86/docs/abi.md`](wasm86/docs/abi.md)).
- **[Universal Floppy Chainloader (`docs/imgboot.md`)](docs/imgboot.md)** — `IMGBOOT.COM` EBDA `INT 13h` shim, FAT12/FAT16 extent resolution, `/RO`, `/LOCK`, `/DRY`.
- **[ELKS Linux-8086 + SLIP Networking (`docs/elks-linux.md`)](docs/elks-linux.md)** — Customizing `ELKS.IMG` via `scripts/prep_elks.py`, booting via `IMGBOOT /LOCK`, and running `ps2-slip` for live HTTP, Telnet, ICMP, and DNS over `COM1`.
- **[On-Device 8086 Web Browser & TLS 1.3 (`docs/web86.md`)](docs/web86.md)** — `web86` (`/bin/web`: HTTP/1.1, TLS 1.3, Gemini, TOFU pins, Gopher, gzip, TUI) and standalone `#![no_std]` `tls86`.
- **[Native 8086 SSH-2, HTTPS AI Terminal & ELKS Mini-GPT (`docs/ssh86.md`)](docs/ssh86.md)** — `ssh86`, `chat86`, and `/bin/gpt` running natively on ELKS Linux-8086.
- **[Serial Monitor & MCP Guide (`docs/ps2-mcp.md`)](docs/ps2-mcp.md)** — Using `ps2-mon` and `ps2-mcp`, bootstrapping `MON25.COM` via `DEBUG < COM1`, ROM/HDD backups, and protocol spec ([`docs/ps2-mcp-plan.md`](docs/ps2-mcp-plan.md)).
- **[Virtual Floppy over Serial (`docs/ps2-vfd.md`)](docs/ps2-vfd.md)** — Serving `A:` over `COM1` with `VFD25.COM` and `ps2-vfd`.

---

## Repository Layout

| Path | Purpose |
|---|---|
| `wasm86/` | Standalone `#![no_std]` Rust → 8086 compiler (`.COM`, `.EXE`, ELKS `a.out`), `wasm86-sdk`, 11 examples (incl. on-device GPT, neural trainer, raycaster, ELKS demo), and Unicorn harness |
| `web86/` | On-device 8086 web browser (`web86/elks-bin`), standalone `#![no_std]` TLS 1.3 + streaming gzip (`web86/tls86`), and `#![no_std]` HTTP/Gopher/HTML/TUI engine (`web86/browser`) |
| `slip/` | Standalone zero-`sudo` userspace RFC 1055 SLIP IPv4/ICMP/UDP(DNS)/TCP NAT & port-forwarding bridge (`ps2-slip`) |
| `src/imgboot.asm` | Universal 8086 DOS HDD-backed floppy chainloader (`IMGBOOT.COM`, 5.2 KB) |
| `src/mon25.asm` | Resident 8086 DOS serial monitor (`MON25.COM`, 2.4 KB on disk / 8.0 KB TSR) |
| `src/vfd25.asm`, `vfd/` | Virtual floppy (`INT 13h` `A:`) over `COM1` TSR and `ps2-vfd` host daemon |
| `uplink/ps2-link/`, `uplink/ps2-mcp/` | Rust protocol client, CP437/PNG screen decoder, `ps2-mon` CLI, and 18-tool `ps2-mcp` MCP server |
| `src/demos/` | Real-mode 8086 assembly demos (`banner.asm`, `plasma.asm`) |
| `scripts/` | `prep_elks.py`, `test_imgboot.py`, `deploy_ps2.sh`, `emu.sh`, `mcp_e2e.py`, `build_hdd.py` |
| `vm/` | 86Box 8 MHz 8086 / 640 KB / 20 MB MFM replica configuration |

---

## Reference Hardware (IBM PS/2 Model 25 `8525-004`)

- **CPU / RAM / Video:** Intel 8086 @ 8 MHz, 640 KB RAM, integrated MCGA (640×480 mono / 320×200 256-color).
- **Storage:** 20 MB IBM fixed disk (`CHS 615/4/17`, PC-DOS 3.30 on `C:\`; original 3.5" 720 KB floppy drive inoperable).
- **Serial Interconnect (`115,200` 8N1):** Rear DB25 **Male** `COM1` (`0x03F8`, IRQ4) → DB25 F-F gender changer → C2G 03019 DB25M–DB9F null-modem cable → FTDI USB-to-RS232 (`/dev/cu.usbserial-*`). *(Adjacent DB25 **Female** is `LPT1`.)*
