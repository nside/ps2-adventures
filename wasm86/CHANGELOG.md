# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
