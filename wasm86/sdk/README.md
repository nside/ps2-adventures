# wasm86-sdk

Runtime for `#![no_std]` Rust programs compiled to 8086 DOS `.COM` files by
[`wasm86`](../README.md).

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
| `bios` | Timer ticks, conventional memory size, model byte, ROM date |
| `keyboard` | Non-blocking and blocking key reads |
| `video` | BIOS modes, text cells and cursor, vertical retrace, palette, mode `13h` pixels and blits |
| `speaker` | PC speaker tones |
| `port` | 8-bit `IN`/`OUT` |
| `far` | Byte, word, bulk read/write, and Q8_0/Q4_0 quantized vector/matrix kernels over `segment:offset` |
| `fixed` | `Fix16` Q16.16 fixed-point numbers (`sqrt`, `exp`, `ln`, table-based sine and cosine) |
| `raw` | The host function declarations the other modules wrap |

Programs must be built for `wasm32v1-none` and translated by `wasm86`; the
crate links on other targets only for its host-side unit tests.

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
