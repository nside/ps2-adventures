# PS/2 Adventures — Reusable 8086 / DOS / ELKS Linux Toolkit

[![CI](https://github.com/nside/ps2-adventures/actions/workflows/ci.yml/badge.svg)](https://github.com/nside/ps2-adventures/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nside/ps2-adventures)](https://github.com/nside/ps2-adventures/releases)
[![wasm86](https://img.shields.io/crates/v/wasm86?label=wasm86)](https://crates.io/crates/wasm86)
[![wasm86-sdk](https://img.shields.io/crates/v/wasm86-sdk?label=wasm86-sdk)](https://crates.io/crates/wasm86-sdk)
[![tls86](https://img.shields.io/crates/v/tls86?label=tls86)](https://crates.io/crates/tls86)
[![serial-nat](https://img.shields.io/crates/v/serial-nat?label=serial-nat)](https://crates.io/crates/serial-nat)

```text
     .--------------------------------------.
    / .------------------------------------. \       ____  ____    ______
   |  | ELKS Linux-8086  |  8086 @ 8 MHz   |  |     |  _ \/ ___|  / /___ \
   |  | # web https://text.npr.org/        |  |     | |_) \___ \ / /  __) |
   |  | # ssh86 user@server                |  |     |  __/ ___) / /  / __/
   |  | # chat86 --once "Hi from 1987"     |  |     |_|   |____/_/  |_____|
   |  | # gpt -n 32                        |  |      8 0 8 6  *  T O O L K I T
   |  '------------------------------------'  |
   |  [IBM]    [=== 3.5" ===]   [:: 20MB ::]  |   COM1   .-------------------.
   |                    [==]     o hdd   [I]  |<========>|  Rust / SLIP+PPP  |
    \________________________________________/  38.4-115k|  MCP / VFD Host   |
            \________________________/           8-N-1   '-------------------'
     .--------------------------------------.
    / [Esc] [][][][][][][][][][][][] [Enter] \
   '------------------------------------------'
```

**Generic, reusable systems software for real-mode Intel 8086/8088 PCs** — compile `#![no_std]` Rust directly to DOS and **ELKS Linux-8086**, run **100% on-device TLS 1.3 web browsing, SSH-2, streaming AI chat, and a Q4/Q8 Transformer** on a 16-bit 8086 with zero host crypto or web proxies, boot alternate OSes from a hard drive without a working floppy drive, bridge SLIP/PPP to the internet without `sudo`, and remote-control DOS or ELKS over MCP.

Built for a 1987 **IBM PS/2 Model 25 (8 MHz 8086, 640 KB RAM, MCGA)** and **86Box**, and designed to work on any IBM PC / XT / AT / PS/2 or 8086 emulator.

---

## Reusable Components

Every core component is standalone with minimal or zero cross-dependencies:

| Component | What it is | Works on |
|---|---|---|
| **[`wasm86`](wasm86/README.md)** | `#![no_std]` **Rust → Intel 8086 compiler** (`wasm32v1-none` + NASM) emitting DOS `.COM`, **multi-segment DOS MZ `.EXE` (up to 512 KB code)**, and **ELKS Linux-8086** (`a.out` 32 B, medium `a.out` 128 KB, OS/2 `NE` 256 KB) — plus `wasm86-sdk` (DOS/BIOS, ELKS POSIX/BSD sockets, zero-dep `io` traits, MCGA/VGA 2D `gfx`, **8.56× pure-8086 asm `crypto` intrinsics**, Q4/Q8 LUT matmul), `wasm86 run`, and Unicorn DOS & ELKS emulators | Any 8086/8088 under DOS 2.0+ or ELKS Linux-8086 (no C cross-compiler required) |
| **[`web86` + `tls86`](docs/web86.md)** (`web86/`) | **100% on-device 8086 web browser (`/bin/web`)** and standalone `#![no_std]` **TLS 1.3 + Ed25519 + streaming `gzip`** crate (`tls86`). Speaks `http://`, native 8086 **`https://` (TLS 1.3: X25519 + ChaCha20-Poly1305 + SHA-256/HKDF)**, **`gemini://` + persistent TOFU pins (`/root/.web86.pins`)**, `gopher://`, and `file://`, with DNS-over-TCP, HTML/forms/tables, far-RAM page & gzip ring buffers, `--dump`, and an 80×25 ANSI TUI | ELKS Linux-8086 (`tls86` & `browser` crates are also generic `#![no_std]` Rust) |
| **[`ssh86`, `chat86`, `gpt`, `dash86`](docs/ssh86.md)** (`web86/ssh86/`, `web86/chat86/`, `wasm86/examples/elks_*`) | **Native 8086 SSH-2 client (`/bin/ssh86`)** (`curve25519-sha256`, `kex-strict`, accelerated Shamir/windowed `ssh-ed25519` verify/sign + TOFU, `chacha20-poly1305@openssh.com`, `exec` + `vt100` shell), **native 8086 HTTPS streaming AI terminal (`/bin/chat86`)**, **ELKS Mini-GPT (`/bin/gpt`)**, and **networked MCGA Mode `13h` telemetry dashboard (`/bin/dash86`)** | ELKS Linux-8086 (all verified live on emulated 16-bit 8086 under Unicorn) |
| **[`IMGBOOT.COM` v2.0](docs/imgboot.md)** (`src/imgboot.asm`) | **Universal 8086 DOS HDD-backed floppy chainloader & interactive multi-OS boot menu** (`7.5 KB`). Resolves a raw `.IMG` file on a FAT12/FAT16 hard drive, hooks `INT 13h` via a 4 KB EBDA resident shim, and boots alternate OSes (ELKS Linux, MINIX, FreeDOS, custom boot sectors) with no floppy drive or repartitioning. Supports `/MENU` + `IMGBOOT.CFG` countdown menu, `/RO`, `/LOCK`, and `/DRY` | Any 8086+ PC with DOS 2.0+ and a FAT12/FAT16 HDD |
| **[`serial-nat`](slip/README.md)** (`slip/`, `cargo install serial-nat`) | **Zero-`sudo` userspace SLIP (RFC 1055) + PPP (RFC 1661/1662/1332) IPv4/ICMP/UDP(DNS)/TCP NAT & port-forwarding bridge** in Rust with `--auto` framing detection (`0xC0` SLIP vs `0x7E` PPP). Connects any serial guest to the real internet and host localhost over RS-232 or an emulator PTY with no root privileges or TUN/TAP drivers | Any SLIP or PPP guest ↔ macOS / Linux host |
| **[`MON25` + `ps2-link` + `ps2-mcp`](docs/ps2-mcp.md)** (`src/mon25.asm`, `uplink/`) | **2.4 KB resident 8086 DOS serial monitor (`MON25.COM`)**, host protocol client/CLI (`ps2-mon`), CP437/PNG screen capture, and a **22-tool MCP server (`ps2-mcp`)** (18 DOS + 4 ELKS remote-control tools) with system-file & raw-device safety gates | Any 8086/DOS or ELKS PC / 86Box over `COM1` or TCP |
| **[`VFD25` + `ps2-vfd`](docs/ps2-vfd.md)** (`src/vfd25.asm`, `vfd/`) | **Virtual floppy drive (`A:`) over RS-232 `COM1`** — a tiny `INT 13h` TSR paired with a host daemon serving raw floppy images sector-by-sector over serial | Any DOS PC with broken or missing floppy hardware |

---

## On-Device 8086 Internet & AI Suite (ELKS Linux-8086)

All four standalone `#![no_std]` Rust binaries execute 100% natively on real-mode 16-bit 8086 (zero Mac/host web, TLS, or SSH proxies) and **all four fit simultaneously onto a single 1.44 MB `ELKS.IMG` floppy** (`scripts/prep_elks.py --trim-demos`, 18 KB spare):

| Binary | Format | On-Disk Size | Peak ELKS RAM | Verified Suite (Live 16-bit 8086 Unicorn) |
|---|---|---:|---:|---|
| `/bin/web` | OS/2 `NE` (4 code + 1 data seg) | `278,834 B` (`272 KB`) | `419,680 B` (`410 KB`) | **9/9 PASS** — `about:home`, `file://`, `http://` (302+cookie+gzip), DNS-over-TCP, live OpenSSL TLS 1.3 `https://`+gzip (`76.3M` insns), `gemini://` TLS 1.3, TOFU pin/MITM rejection, `gopher://`, interactive TUI |
| `/bin/ssh86` | OS/2 `NE` (3 code + 1 data seg) | `176,762 B` (`173 KB`) | `252,096 B` (`246 KB`) | **5/5 PASS** — OpenSSL SSH-2 password auth (`122.5M` insns, **1.73× faster**), Ed25519 pubkey auth (`209.4M` insns, **2.03× faster**), MITM pre-`NEWKEYS` abort (`rc=2`), remote exit status + `/bootopts` DNS, interactive `vt100` shell + raw `termios` |
| `/bin/chat86` | OS/2 `NE` (3 code + 1 data seg) | `151,110 B` (`148 KB`) | `226,448 B` (`221 KB`) | **6/6 PASS** — live OpenSSL TLS 1.3 + DNS + SSE streaming (`76.1M` insns), multi-turn HTTP REPL (`/clear`, `/model`, `/quit`), non-streaming JSON + `GATEWAY`, HTTP 401/500 error reporting |
| `/bin/gpt` | Minix `a.out` (1 code seg) | `50,950 B` (`50 KB`) | `160,240 B` (`156 KB`) | **PASS** — Q4_0/Q8_0 BPE-256 Transformer using ELKS `fmemalloc` + 8086 LUT matmul (`13.4M` insns for 16 tokens) |
| `/bin/dash86` | Minix `a.out` (1 code seg) | `33,488 B` (`33 KB`) | `108,992 B` (`106 KB`) | **2/2 PASS** — Live ELKS BSD TCP HTTP `/metrics` → direct IBM MCGA Mode `13h` (`320×200×256`, 14-color dashboard, analog dial, 24-sample sparkline, `1.68M` insns) + `[R]` refresh / `[Q]` Mode `03h` restore |

---

## Quick Start

Requires [NASM](https://www.nasm.us/), Rust (1.84+), [mtools](https://www.gnu.org/software/mtools/) (for disk image prep), and optionally [86Box](https://86box.net/) + Python [`unicorn`](https://www.unicorn-engine.org/) (`cryptography` for live OpenSSL TLS/SSH tests).

### 1. Install Published Crates or Compile `#![no_std]` Rust on 8086 (`wasm86`)

```sh
cargo install wasm86 serial-nat                # published on crates.io (alongside wasm86-sdk & tls86)
rustup target add wasm32v1-none
make rust-demos                                # 11 DOS .COM demos (hello, fire, snake, chip8, gpt, train86, raycast, mandel, gfx_demo, ...)
make rust-selftest UNICORN_PY=python3          # verify 8086 codegen bit-for-bit against native Rust under Unicorn
wasm86/target/release/wasm86 run wasm86/examples/hello
wasm86/target/release/wasm86 run --format elks wasm86/examples/elks_hello
```

### 2. Build & Test the On-Device 8086 Internet & AI Suite

```sh
make elks-bins                                 # builds build/elks/{web, ssh86, chat86, gpt, dash86}
make test-elks UNICORN_PY=python3              # runs live 16-bit 8086 Unicorn suites for web86, ssh86, chat86, dash86, and gpt
```

### 3. Boot ELKS Linux-8086 from DOS + Connect over `COM1` (SLIP or PPP)

```sh
make imgboot slip test-imgboot test-slip       # IMGBOOT v2.0 (8 Unicorn suites) + serial-nat SLIP/PPP (30 tests)
python3 scripts/prep_elks.py --input fd1440-fat.img --output build/elks/ELKS.IMG \
  --trim-demos --web build/elks/web \
  --install build/elks/ssh86:/bin/ssh86 \
  --install build/elks/chat86:/bin/chat86 \
  --install build/elks/gpt:/bin/gpt
scripts/deploy_ps2.sh --port "$PS2_PORT" --elks build/elks/ELKS.IMG
# On DOS:   IMGBOOT C:\ELKS\ELKS.IMG /LOCK   (or IMGBOOT /MENU with IMGBOOT.CFG)
# On host:  slip/target/release/serial-nat --port "$PS2_PORT" -L 2323:23 -L 8086:80   (add --ppp for PPP guests)
# On ELKS:  web https://text.npr.org/   |   ssh86 user@host   |   chat86 --once "Hello from 1987"   |   gpt -n 32
```

### 4. Remote-Control DOS or ELKS via CLI / MCP (`MON25` + `ps2-mcp`)

```sh
make mcp test     # assemble MON25, build Rust workspace, run 59 uplink/MCP + 30 slip tests
make emu-start    # boot 86Box with MON25 resident on COM1 (allow ~15s for PC-DOS)
make e2e          # run 20 end-to-end checks through the 22-tool MCP server
make emu-stop
```

---

## Documentation

- **[Project Roadmap (`ROADMAP.md`)](ROADMAP.md)** — Completed Phases 0, 1B, 2, 3, 4, and 5 plus remaining physical IBM PS/2 bring-up (Phase 1A) and release packaging (Phase 6).
- **[`wasm86` Compiler & SDK (`wasm86/README.md`)](wasm86/README.md)** — Compiling `#![no_std]` Rust to DOS `.COM`, multi-segment DOS MZ `.EXE` (up to 512 KB), and ELKS Linux-8086 (`a.out` & OS/2 `NE` up to 256 KB); architecture ([`wasm86/docs/design.md`](wasm86/docs/design.md)) and ABI ([`wasm86/docs/abi.md`](wasm86/docs/abi.md)).
- **[On-Device 8086 Web Browser & TLS 1.3 (`docs/web86.md`)](docs/web86.md)** — `web86` (`/bin/web`: HTTP/1.1, TLS 1.3, Gemini, TOFU pins, Gopher, gzip, TUI) and standalone `#![no_std]` `tls86`.
- **[Native 8086 SSH-2, HTTPS AI Terminal & ELKS Mini-GPT (`docs/ssh86.md`)](docs/ssh86.md)** — `ssh86`, `chat86`, and `/bin/gpt` running natively on ELKS Linux-8086.
- **[Universal Floppy Chainloader (`docs/imgboot.md`)](docs/imgboot.md)** — `IMGBOOT.COM` v2.0 EBDA `INT 13h` shim, FAT12/FAT16 extent resolution, `/MENU` + `IMGBOOT.CFG`, `/RO`, `/LOCK`, `/DRY`.
- **[ELKS Linux-8086 + SLIP/PPP Networking (`docs/elks-linux.md`)](docs/elks-linux.md)** — Customizing `ELKS.IMG` via `scripts/prep_elks.py`, booting via `IMGBOOT /LOCK`, and running `serial-nat` (SLIP & `--ppp`) for live TCP/UDP/ICMP/DNS over `COM1`.
- **[Serial Monitor & MCP Guide (`docs/ps2-mcp.md`)](docs/ps2-mcp.md)** — Using `ps2-mon` and the 22-tool `ps2-mcp` (18 DOS + 4 ELKS tools), bootstrapping `MON25.COM` via `DEBUG < COM1`, ROM/HDD backups, and protocol spec ([`docs/ps2-mcp-plan.md`](docs/ps2-mcp-plan.md)).
- **[Virtual Floppy over Serial (`docs/ps2-vfd.md`)](docs/ps2-vfd.md)** — Serving `A:` over `COM1` with `VFD25.COM` and `ps2-vfd`.

---

## Repository Layout

| Path | Purpose |
|---|---|
| `wasm86/` | Standalone `#![no_std]` Rust → 8086 compiler (`.COM`, multi-segment `.EXE`, ELKS `a.out`/medium `a.out`/OS/2 `NE`), `wasm86-sdk` (`dos`, `elks`, `crypto`, `io`, `gfx`, `far`), 14 examples (incl. DOS & ELKS Mini-GPT, `elks_dash`, `train86`, `raycast`, `mandel`, `gfx_demo`, `elks_hello`), `wasm86 run`, and Unicorn DOS/ELKS emulators (`tools/dosemu.py`, `tools/elks-emu.py`) |
| `web86/` | On-device 8086 Internet & AI apps: `web86/tls86` (TLS 1.3 + Ed25519 + SHA-512 + streaming gzip), `web86/browser` (`#![no_std]` HTTP/Gemini/Gopher/HTML/TUI), `web86/elks-bin` (`/bin/web`), `web86/ssh86` (`/bin/ssh86`), and `web86/chat86` (`/bin/chat86`) |
| `slip/` | Standalone zero-`sudo` userspace SLIP (RFC 1055) + PPP (RFC 1661/1662/1332) IPv4/ICMP/UDP(DNS)/TCP NAT & port-forwarding bridge (`serial-nat`) |
| `src/imgboot.asm` | Universal 8086 DOS HDD-backed floppy chainloader & `/MENU` multi-OS boot menu (`IMGBOOT.COM` v2.0, `7.5 KB`) |
| `src/mon25.asm` | Resident 8086 DOS serial monitor (`MON25.COM`, `2.4 KB` on disk / `8.0 KB` TSR) |
| `src/vfd25.asm`, `vfd/` | Virtual floppy (`INT 13h` `A:`) over `COM1` TSR and `ps2-vfd` host daemon |
| `uplink/ps2-link/`, `uplink/ps2-mcp/` | Rust DOS/ELKS protocol client, CP437/PNG screen decoder, `ps2-mon` CLI, and 22-tool `ps2-mcp` MCP server |
| `src/demos/` | Real-mode 8086 assembly demos (`banner.asm`, `plasma.asm`) |
| `scripts/` | `prep_elks.py`, `dash86_server.py`, `test_web86_elks.py`, `test_ssh86_elks.py`, `test_chat86_elks.py`, `test_elks_dash.py`, `test_imgboot.py`, `deploy_ps2.sh`, `emu.sh`, `mcp_e2e.py`, `build_hdd.py` |
| `.github/workflows/` | GitHub Actions CI (`ci.yml`, `wasm86.yml`), automated multi-platform + 8086 DOS/ELKS binary releases (`release.yml`), and crates.io OIDC publishing (`publish-crates.yml`) |
| `vm/` | 86Box 8 MHz 8086 / 640 KB / 20 MB MFM replica configuration |

---

## Reference Hardware (IBM PS/2 Model 25 `8525-004`)

- **CPU / RAM / Video:** Intel 8086 @ 8 MHz, 640 KB RAM, integrated MCGA (640×480 mono / 320×200 256-color).
- **Storage:** 20 MB IBM fixed disk (`CHS 615/4/17`, PC-DOS 3.30 on `C:\`; original 3.5" 720 KB floppy drive inoperable).
- **Serial Interconnect (`115,200` 8N1):** Rear DB25 **Male** `COM1` (`0x03F8`, IRQ4) → DB25 F-F gender changer → C2G 03019 DB25M–DB9F null-modem cable → FTDI USB-to-RS232 (`/dev/cu.usbserial-*`). *(Adjacent DB25 **Female** is `LPT1`.)*
