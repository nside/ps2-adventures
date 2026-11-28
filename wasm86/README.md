# wasm86

Compile `#![no_std]` Rust to pure Intel 8086 executables for **MS-DOS / PC-DOS** (`.COM` and multi-segment MZ `.EXE`) and **ELKS Linux-8086** (separate I&D Minix `a.out`).

`rustc` builds your program for `wasm32v1-none`, `wasm86` translates the
WebAssembly into pure 8086 assembly, and NASM assembles a native binary that
runs on any IBM PC compatible (original 4.77 MHz 8088, PS/2 Model 25, DOSBox,
86Box, or ELKS Linux-8086) with zero external C cross-compiler.

```rust
#![no_std]
#![no_main]

use wasm86_sdk::{dos, entry, println};

entry!(main);

fn main() {
    let (major, minor) = dos::version();
    println!("Hello from Rust on DOS {major}.{minor:02}!");
}
```

The `wasm86-sdk` crate provides the entry point, `println!`, and wrappers for:
- **DOS / BIOS:** file I/O, keyboard, video (text and MCGA/VGA mode `13h`), PC speaker, I/O ports, far conventional memory, and `Fix16` / Q4_0 / Q8_0 math.
- **ELKS Linux-8086 (`wasm86_sdk::elks`):** `INT 80h` POSIX files, `termios` raw TTY, `select()`, `gettimeofday()`, `argc`/`argv`/`getenv()`, `fmemalloc` far RAM segments, and BSD TCP sockets (`AF_INET`, `SOCK_STREAM`).

## Getting started

You need Rust 1.84 or later and [NASM](https://www.nasm.us/).

1. Install the WebAssembly target and the compiler:

   ```sh
   rustup target add wasm32v1-none
   cargo install --path wasm86/compiler    # from a checkout of this repository
   ```

2. Outside the checkout, create a binary crate and add the SDK:

   ```sh
   cargo new --bin hello && cd hello
   cargo add wasm86-sdk --path /path/to/checkout/wasm86/sdk
   ```

3. Replace `src/main.rs` with the program above. Optionally, add a release
   profile to `Cargo.toml`; it shrinks this program from 11 KB to 7 KB:

   ```toml
   [profile.release]
   opt-level = "z"
   lto = true
   panic = "abort"
   ```

4. Compile:

   ```sh
   wasm86 . -o HELLO.COM
   ```

   `wasm86` runs `cargo build --release --target wasm32v1-none` with the
   flags the backend needs, then translates and assembles the result.

5. Copy `HELLO.COM` to a DOS machine, floppy image or DOSBox directory and run
   `HELLO`.

## How-to guides

**Compile a single file** without a Cargo project: `wasm86 main.rs -o MAIN.COM`.
Without the SDK, declare the host functions yourself (see [docs/abi.md](docs/abi.md)).

**Pick a binary** from a package with several: `wasm86 . --bin fire -o FIRE.COM`.

**Read the generated assembly**: add `-S out.asm`. Use `-S` alone to skip NASM.

**Compile an existing `.wasm` module**: `wasm86 prog.wasm -o PROG.COM`. It
must have been linked with the flags from `wasm86::rustc_codegen_flags`.

**Give the Rust stack more room** when a program traps at startup with deep or
large stack frames: `--stack-size 32768`, or in `Cargo.toml`:

```toml
[package.metadata.wasm86]
stack-size = 32768
```

The stack and statics share the 64 KB linear memory, so a bigger stack leaves
less for everything else.

**Use `alloc`** (`Box`, `Vec`, `format!`) by declaring a heap:

```rust
extern crate alloc;

#[global_allocator]
static HEAP: wasm86_sdk::heap::BumpHeap<{ 16 * 1024 }> = wasm86_sdk::heap::BumpHeap::new();
```

`BumpHeap` reclaims memory only when every allocation has been freed, so it
suits programs that allocate up front.

**Build a DOS MZ `.EXE` past the 64 KB `.COM` limit**: use an `.exe` output
path (`wasm86 . -o APP.EXE`) or pass `--format exe`. The `.EXE` layout puts
compiled code (up to 64 KB), initialized WASM data (up to 64 KB), and the 8 KB
hardware stack in separate segments, so data-heavy programs easily exceed 64 KB.

**Build an ELKS Linux-8086 executable**: pass `--format elks` (or use a `.elks`
output extension, e.g. `wasm86 --format elks examples/elks_hello -o rhello`).
Small programs (`<= 64 KB` code) emit a 32-byte separate I&D Minix `a.out`
binary (`CS` code, `DS = SS` data + 8 KB stack + syscall bounce buffer, `ES` =
64 KB linear RAM allocated via `SYS_fmemalloc`). Larger programs automatically
upgrade to multi-segment far-call code: **ELKS medium-model `a.out`** (64-byte
header, 2 code segments up to 128 KB) or **ELKS OS/2 `NE`** (3–4 code segments
up to 256 KB, matching ELKS `MAX_SEGS = 5`), using ELKS's native `INT 80h`
POSIX/socket ABI via `wasm86_sdk::elks`.

**Investigate a suspected miscompile**: rebuild with `--no-peephole`. If the
program then behaves, the optimizer is at fault; otherwise reduce the program
and compare `-S` output. `tools/dosemu.py` runs a `.COM` or `.EXE` under
[Unicorn](https://www.unicorn-engine.org/) with just enough DOS and BIOS to
trace it (`--trace`), estimate 8088 clock cycles per address (`--profile`), save the
mode `13h` screen (`--vram-png`), or feed it keys (`--keys`, `--scan`) and a
command line.

**Use a specific tool**: set `NASM`, `CARGO` or `RUSTC`.

## Limits

| | |
|---|---|
| CPU | 8086/8088 instructions only; no FPU |
| Program image | 65,024 bytes as `.COM`; up to 64 KB code + 64 KB initialized data + dedicated stack as DOS MZ `.EXE` or ELKS Linux-8086 separate I&D `a.out` |
| Linear memory | One 64 KB WebAssembly page: statics, heap, and a 16 KB Rust stack (configurable) |
| RAM needed | The image size plus 72 KB of free conventional memory |
| Floating point | Rejected at compile time; use `wasm86_sdk::fixed::Fix16` |
| `std` | Not available |
| `alloc` | Available with a `#[global_allocator]` such as `wasm86_sdk::heap::BumpHeap` |
| Imports | Only the `wasm86` host functions |
| Panics | Print the message in text mode and exit with code 255 |
| Traps (out-of-bounds access, `unreachable`, divide by zero) | Print a message and exit with code 255 |

Generated code is correct but not fast: 32-bit values are register pairs, and
all but one local per function live in memory. The `fire` example (an 80x50 cell simulation) runs at
about 0.5 frames per second on an 8 MHz 8086.

## Examples

`examples/` is a separate Cargo workspace:

| Example | Shows |
|---|---|
| `hello` | Console output and keyboard input |
| `sysinfo` | DOS and BIOS queries, 64-bit math, `Fix16` |
| `fire` | Mode `13h` graphics, palette, timing |
| `snake` | A text-mode game: keyboard, timing, PC speaker |
| `chip8` | The [`chip8_core`](https://crates.io/crates/chip8_core) crate from crates.io as a DOS CHIP-8 emulator: `alloc`, file I/O, command line, port `60h` keyboard |
| `gpt` | Transformer (Mini-GPT) with byte-level BPE-256 (or raw-byte v1), Q4_0/Q8_0 weights, `Fix16` math (`exp`/`sqrt`), 8086 LUT Q4_0/Q8_0 matmul (`far::q4_matmul`, `far::q8_matmul`) and quantization kernels, built-in 14 KB TinyShakespeare model, and optional external `.gpt8` models loaded into DOS conventional RAM; includes `train.py` |
| `train86` | On-device 8086 neural language model trainer: pure `Fix16` forward/backprop/SGD with momentum, live MCGA Mode `13h` loss curve & text generation dashboard, plus `/T` text mode |
| `raycast` | Wolf3D-style textured MCGA Mode `13h` `Fix16` DDA raycaster with 4 procedural wall textures, distance/side shading, mini-map, and PC speaker feedback |
| `mandel` | Interactive progressive MCGA Mode `13h` Mandelbrot & Julia fractal explorer in `Fix16` with 4 color palettes, 70 Hz palette cycling, zoom/pan, and bookmarks |
| `elks_hello` | Native ELKS Linux-8086 (`--format elks`) demo exercising `argc`/`argv`/`getenv`, POSIX file I/O, `fmemalloc` far RAM, `gettimeofday`, and BSD TCP sockets |
| `selftest` | Hashes of integer operations, compared with a native run by the test suite |

```sh
make examples          # target/dos/*.com
```

## Development

```sh
make test              # unit and end-to-end tests (needs nasm and the wasm32v1-none target)
make selftest          # run the selftest example under Unicorn (pip install unicorn)
make emulated          # run all Unicorn emulation tests (.COM, .EXE, Q4_0, GPT, train86)
make lint              # rustfmt, clippy and rustdoc with warnings denied
```

[docs/design.md](docs/design.md) explains how the translation works.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.
