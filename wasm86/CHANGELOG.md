# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Compiler (`wasm86`)

- Configurable Rust stack size: `--stack-size`, `[package.metadata.wasm86]
  stack-size`, and `BuildOptions` in the library API.
- `build_cargo_bin` and `build_rs_file` take `&BuildOptions`;
  `RUSTC_CODEGEN_FLAGS` is replaced by `rustc_codegen_flags(stack_size)`.
- Host functions `cmdline`, `file_open`, `file_read`, `file_close`.
- Each function keeps its most used `i32` local in `DI:SI`.
- Branches whose targets are in reach become single short jumps
  (`shorten_branches`, run by `assemble`).

### Fixed

- The peephole pass could hoist a `pop` across `add sp, N`, miscompiling
  `select` after 64-bit arithmetic (for example `saturating_mul`).

### SDK (`wasm86-sdk`)

- `heap::BumpHeap`, a global allocator for `alloc`.
- `dos::command_line`, `dos::File` and `dos::Error`.
- `bios::FineClock`, a microsecond clock from PIT channel 0.

### Examples

- `snake`, a text-mode game.
- `chip8`, a CHIP-8 emulator built on the `chip8_core` crate, with CC0 ROMs
  from the Chip8 Community Archive.

## [0.1.0]

First release.

### Compiler (`wasm86`)

- Translates `wasm32v1-none` modules to 8086 NASM: `i32` and `i64` arithmetic,
  control flow, direct and indirect calls, globals, data segments, bulk memory.
- Peephole optimizer for operand-stack traffic, constants, shifts and dead stores.
- Builds Cargo packages, single `.rs` files, or existing `.wasm` modules.
- Library API: `translate`, `assemble`, `build_cargo_bin`, `build_rs_file`.
- Rejects floating point, foreign imports, and modules needing more than 64 KB.

### SDK (`wasm86-sdk`)

- `entry!`, `print!`, `println!` and a panic handler.
- Modules for DOS, BIOS, keyboard, video, PC speaker, I/O ports and far memory.
- `Fix16` Q16.16 fixed-point type.
