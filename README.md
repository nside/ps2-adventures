# PS/2 Adventures

```text
     .--------------------------------------.
    / .------------------------------------. \       ____  ____    ______
   |  | Current Directory ---> C:\ASSIST2  |  |     |  _ \/ ___|  / /___ \
   |  | C>MON25 /R                         |  |     | |_) \___ \ / /  __) |
   |  | MON25 1.0 resident on COM1.        |  |     |  __/ ___) / /  / __/
   |  |                                    |  |     |_|   |____/_/  |_____|
   |  | C>_                                |  |      M O D E L  2 5  *  M C P
   |  '------------------------------------'  |
   |  [IBM]    [=== 3.5" ===]   [:: 20MB ::]  |   COM1   .-------------------.
   |                    [==]     o hdd   [I]  |<========>|  ps2-mcp / CLI    |
    \________________________________________/  115,200  |  macOS <-> 8086   |
            \________________________/           8-N-1   '-------------------'
     .--------------------------------------.
    / [Esc] [][][][][][][][][][][][] [Enter] \
   '------------------------------------------'
```

Serial monitor (`MON25`), host link library (`ps2-link`), CLI (`ps2-mon`), and MCP server (`ps2-mcp`) for operating a physical **IBM PS/2 Model 25 (8525-004)**—or an **86Box** replica—from macOS over RS-232 (`COM1`).

## Quick Start (Emulator)

Requires [NASM](https://www.nasm.us/), [mtools](https://www.gnu.org/software/mtools/), Rust, and [86Box](https://86box.net/) at `/Applications/86Box.app`.

```sh
make mcp test     # assemble MON25, build Rust workspace, run unit & protocol tests
make emu-start    # boot 86Box with MON25 resident on COM1 (allow ~15s for PC-DOS)
make e2e          # run 20 end-to-end checks through the MCP server
make emu-stop
```

## WASM-86: `#![no_std]` Rust on the 8086

[`wasm86/`](wasm86/README.md) compiles `#![no_std]` Rust to plain 8086 DOS `.COM` and multi-segment MZ `.EXE` files by way of WebAssembly, with an SDK for DOS, BIOS, keyboard, PC speaker, MCGA graphics, far conventional memory, and 8086-accelerated `Fix16` / Q4_0 / Q8_0 math. It is a self-contained package (its own Cargo workspaces, docs, tests and license) that does not depend on the rest of this repository.

```sh
rustup target add wasm32v1-none
make rust-demos                        # build/wasm86/{hello,sysinfo,fire,snake,chip8,gpt,train86,raycast,mandel,selftest}.com
make rust-selftest UNICORN_PY=python3  # selftest under Unicorn must match a native run (pip install unicorn)
scripts/deploy_ps2.sh --port $PS2_PORT # upload Rust demos + IMGBOOT.COM (+ optional --elks) over COM1
```

## Reusable OS Boot (`IMGBOOT`) & SLIP Networking (`ps2-slip`)

Boot any raw floppy image (ELKS Linux-8086, MINIX, FreeDOS, or custom boot sectors) directly from a file on `C:\` without repartitioning PC-DOS 3.30, and give 16-bit guests zero-`sudo` IPv4/ICMP/UDP(DNS)/TCP NAT & port forwarding over `COM1`:

```sh
make imgboot slip test-imgboot test-slip
python3 scripts/prep_elks.py --input fd1440-fat.img --output build/elks/ELKS.IMG
scripts/deploy_ps2.sh --port "$PS2_PORT" --elks build/elks/ELKS.IMG
# On PS/2 DOS prompt: IMGBOOT C:\ELKS\ELKS.IMG /LOCK
slip/target/release/ps2-slip --port "$PS2_PORT" -L 2323:23 -L 8086:80
```

## Documentation

- **[How-To Guide (`docs/ps2-mcp.md`)](docs/ps2-mcp.md)** — Running against 86Box, using `ps2-mon` and Claude Code MCP tools, bootstrapping `MON25.COM` onto the physical PS/2 via `DEBUG < COM1`, taking ROM/disk backups, and troubleshooting.
- **[Architecture & Protocol Spec (`docs/ps2-mcp-plan.md`)](docs/ps2-mcp-plan.md)** — Design constraints, `MON25` wire format and DOS reentrancy handling, MCP tool safety gates, test coverage, and open hardware questions.
- **[Universal Floppy Chainloader (`docs/imgboot.md`)](docs/imgboot.md)** — Architecture and usage of `IMGBOOT.COM` (EBDA `INT 13h` shim, FAT12/FAT16 extent resolution, `/RO`, `/LOCK`, `/DRY`).
- **[ELKS Linux-8086 + SLIP Networking (`docs/elks-linux.md`)](docs/elks-linux.md)** — Preparing `ELKS.IMG` via `scripts/prep_elks.py`, booting via `IMGBOOT /LOCK`, and running `ps2-slip` for live HTTP, Telnet, ICMP, and DNS over `COM1`.

## Repository Layout

| Path | Purpose |
|---|---|
| `src/mon25.asm` | Resident 8086 serial monitor (`MON25.COM`, 2.4 KB on disk / 8.0 KB TSR) |
| `src/imgboot.asm` | Universal 8086 DOS HDD-backed floppy chainloader (`IMGBOOT.COM`, 5.2 KB; [docs/imgboot.md](docs/imgboot.md)) |
| `src/demos/` | Real-mode 8086 demos (`banner.asm`: 16-color CP437 splash & live sysinfo; `plasma.asm`: Mode `13h` plasma) |
| `src/hello.asm`, `boot.asm`, `backup25.asm`, `lpt_*.asm` | Standalone test payloads, bare-metal floppy harness, legacy backup & `LPT1` bit-bang loaders |
| `uplink/ps2-link/` | Rust protocol client, CP437/PNG screen decoder, 8086 scratch helpers, mock monitor, and `ps2-mon` CLI |
| `uplink/ps2-mcp/` | Stdio JSON-RPC MCP server exposing 18 tools with system-file & raw-disk safety gates |
| `slip/` | Zero-`sudo` userspace RFC 1055 SLIP IPv4/ICMP/UDP/TCP NAT & port-forwarding bridge (`ps2-slip`; [docs/elks-linux.md](docs/elks-linux.md)) |
| `wasm86/` | WASM-86: `#![no_std]` Rust to 8086 `.COM`/`.EXE` compiler, `wasm86-sdk`, examples, and the Unicorn DOS harness |
| `src/vfd25.asm`, `vfd/` | Virtual floppy: `INT 13h` drive `A:` served over `COM1` by the `ps2-vfd` daemon ([docs/ps2-vfd.md](docs/ps2-vfd.md)) |
| `uplink/src/main.rs` | Original `ps2-uplink` serial/LPT diagnostic and standalone backup utility |
| `scripts/prep_elks.py`, `scripts/test_imgboot.py` | Reproducible ELKS v0.9.2 FAT12 image customizer and 6-suite Unicorn 8086 test harness for `IMGBOOT.COM` |
| `scripts/emu.sh` | Non-destructive 86Box launcher with `COM1` exposed on `build/emu/com1` |
| `scripts/mcp_e2e.py` | End-to-end MCP regression suite against the booted emulator |
| `scripts/build_hdd.py` | Builds the bootable 20 MB IBM PC-DOS 3.30 replica image (`vm/ps2_20mb.img`) |
| `vm/86box.cfg` | 8 MHz 8086 / 640 KB / 20 MB MFM 86Box machine configuration |
| `backup/` | Target directory for physical BIOS ROM, option ROM, and 20 MB HDD images |

## Target Hardware & Cable Reference

- **Machine:** IBM Personal System/2 Model 25 (`8525-004`) — Intel 8086 @ 8 MHz, 640 KB RAM, integrated MCGA video.
- **Storage:** Operational 20 MB IBM fixed disk (`CHS 615/4/17`; `21,204,992` bytes formatted, `13,928,448` bytes free, 0 bad sectors). 3.5" 720 KB floppy drive (`A:`) is inoperable.
- **OS Environment:** IBM PC-DOS 3.30 on `C:\` with `ANSI.SYS`, Borland SideKick 1.52A (`SK.COM`), and working directory `C:\ASSIST2`.
- **Serial Interconnect (`115,200` 8N1):**
  - **PS/2 Port:** Rear DB25 **Male** `COM1` (`0x03F8`, IRQ4). *(Adjacent DB25 **Female** is `LPT1`—do not plug the null-modem cable directly into it.)*
  - **Cable:** **DB25 Female-to-Female mini gender changer** on `COM1` -> **C2G 03019** DB25 Male-to-DB9 Female null-modem cable -> **FTDI USB-to-RS232** adapter (`/dev/cu.usbserial-*` on macOS).
