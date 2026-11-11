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

`wasm86` compiles `#![no_std]` Rust to a plain 8086 DOS `.COM`: `rustc` targets `wasm32v1-none`, then `wasm86` translates the WebAssembly to NASM (32-bit integers as register pairs, the 64 KB linear memory in its own DOS segment) and assembles it. Programs use the `wasm86-sdk` crate (`rust-dos/wasm86-sdk`) for `println!`, Mode `13h` video, the keyboard, BIOS ticks, ports and far memory. Floating point is rejected; use `wasm86_sdk::fixed::Fix16`.

```sh
rustup target add wasm32v1-none
make rust-demos                        # build/rusthi.com, fire.com, selftest.com
uplink/target/release/wasm86 rust-dos --bin fire -o build/fire.com --emit-asm build/fire.asm
pip install unicorn                    # once, for the off-hardware harness
make rust-selftest UNICORN_PY=python3  # SELFTEST.COM must match the same checks run on the Mac
```

`tools/dosemu.py` runs a `.COM` under Unicorn with just enough DOS and BIOS to profile it (`--profile`) or dump the Mode `13h` screen (`--vram-png`). Set `WASM86_NO_PEEPHOLE=1` to bisect a suspected optimizer miscompile. Generated code is correct but not fast yet: `FIRE.COM` (80x50 cells) runs at about 0.5 fps on 86Box's 8 MHz 8086.

## Documentation

- **[How-To Guide (`docs/ps2-mcp.md`)](docs/ps2-mcp.md)** — Running against 86Box, using `ps2-mon` and Claude Code MCP tools, bootstrapping `MON25.COM` onto the physical PS/2 via `DEBUG < COM1`, taking ROM/disk backups, and troubleshooting.
- **[Architecture & Protocol Spec (`docs/ps2-mcp-plan.md`)](docs/ps2-mcp-plan.md)** — Design constraints, `MON25` wire format and DOS reentrancy handling, MCP tool safety gates, test coverage, and open hardware questions.

## Repository Layout

| Path | Purpose |
|---|---|
| `src/mon25.asm` | Resident 8086 serial monitor (`MON25.COM`, 2.4 KB on disk / 8.0 KB TSR) |
| `src/demos/` | Real-mode 8086 demos (`banner.asm`: 16-color CP437 splash & live sysinfo; `plasma.asm`: Mode `13h` plasma) |
| `src/hello.asm`, `boot.asm`, `backup25.asm`, `lpt_*.asm` | Standalone test payloads, bare-metal floppy harness, legacy backup & `LPT1` bit-bang loaders |
| `uplink/ps2-link/` | Rust protocol client, CP437/PNG screen decoder, 8086 scratch helpers, mock monitor, and `ps2-mon` CLI |
| `uplink/ps2-mcp/` | Stdio JSON-RPC MCP server exposing 18 tools with system-file & raw-disk safety gates |
| `uplink/wasm86/` | `#![no_std]` Rust (`wasm32v1-none`) to 8086 `.COM` compiler: WebAssembly parser, code generator, peephole optimizer, runtime |
| `rust-dos/` | `wasm86-sdk` crate and Rust demos (`rusthi`, `fire`, compiler `selftest`) |
| `tools/dosemu.py`, `tools/selftest-host.rs` | Unicorn-based DOS harness and the host reference for `make rust-selftest` |
| `src/vfd25.asm`, `vfd/` | Virtual floppy: `INT 13h` drive `A:` served over `COM1` by the `ps2-vfd` daemon ([docs/ps2-vfd.md](docs/ps2-vfd.md)) |
| `uplink/src/main.rs` | Original `ps2-uplink` serial/LPT diagnostic and standalone backup utility |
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
