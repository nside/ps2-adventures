# wasm86-sdk

`#![no_std]` runtime for Rust programs compiled to Intel 8086 **MS-DOS / PC-DOS** (`.COM` and multi-segment MZ `.EXE`) and **ELKS Linux-8086** (`a.out` and multi-segment OS/2 `NE`) by [`wasm86`](https://github.com/nside/ps2-adventures/tree/main/wasm86).

```rust
#![no_std]
#![no_main]

use wasm86_sdk::{entry, keyboard, println, video};

entry!(main);

fn main() {
    video::enter_mode13();
    for x in 0..256 {
        video::put_pixel(x + 32, 100, x as u8);
    }
    keyboard::wait();
    video::enter_text_mode();
    println!("bye");
}
```

| Module | Provides |
|---|---|
| `console` | `Console` writer behind `print!` and `println!` |
| `process` | `exit` |
| `dos` | DOS version, command line, file reading, and conventional far-memory blocks (`FarBlock`) |
| `elks` | ELKS Linux-8086 `INT 80h` POSIX files, `termios`, `select`, `gettimeofday`, `argc`/`argv`/`getenv`, `fmemalloc` far RAM, and BSD TCP sockets (`TcpStream`) |
| `crypto` | Pure-8086 assembly crypto intrinsics (`sha256_compress`, `chacha20_block`, `x25519_gf_mul`; **8.56× faster** on 8086) |
| `io` | Zero-dependency `embedded-io`-style `Read`/`Write`/`ErrorType` traits for `elks::TcpStream`, `ElksFd`, `dos::File`, and slices |
| `gfx` | 2D `DrawTarget`, `Mcga13h` (320×200×256), `Mcga11h` (640×480 mono), `MemoryCanvas`, integer lines/rects/circles, and built-in 5×7 ASCII bitmap font |
| `bios` | Timer ticks, conventional memory size, model byte, ROM date |
| `keyboard` | Non-blocking and blocking key reads |
| `video` | BIOS modes, text cells and cursor, vertical retrace, palette, mode `13h` pixels and blits |
| `speaker` | PC speaker tones |
| `port` | 8-bit `IN`/`OUT` |
| `far` | Byte, word, bulk read/write, and Q8_0/Q4_0 quantized vector/matrix kernels over `segment:offset` (DOS & ELKS) |
| `fixed` | `Fix16` Q16.16 fixed-point numbers (`sqrt`, `exp`, `ln`, table-based sine and cosine) |
| `raw` | The host function declarations the other modules wrap |

Programs must be built for `wasm32v1-none` and translated by `wasm86`; the crate links on other targets for its host-side unit tests.

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
