# wasm86 ABI reference

How a compiled program is laid out in memory and how it calls the host
functions the runtime provides.

## Required build settings

| Setting | Value | Why |
|---|---|---|
| Target | `wasm32v1-none` | WebAssembly 1.0 without post-MVP features the backend does not handle |
| `-C target-feature` | `+bulk-memory` | `memcpy`/`memset` become `memory.copy`/`memory.fill` (`REP MOVSB`/`STOSB`) |
| `-C link-arg` | `-zstack-size=16384` | 16 KB Rust stack by default, leaving room for statics; set with `--stack-size` or `[package.metadata.wasm86] stack-size` |
| `-C link-arg` | `--initial-memory=65536`, `--max-memory=65536` | Exactly one 64 KB page, which is one 8086 segment |

`wasm86` adds these when it runs `cargo` or `rustc`. They are also available
from `wasm86::rustc_codegen_flags(stack_size)`.

## Memory layout

| Region | Segment | Contents |
|---|---|---|
| PSP | program, `0000h-00FFh` | DOS program segment prefix |
| Image | program, from `0100h` | Startup code, runtime helpers, host functions, compiled functions, globals, data segment images |
| Hardware stack | program, 8 KB after the image | Return addresses, WebAssembly operand stack, function frames |
| Linear memory | separate 64 KB block from `INT 21h AH=48h` | WebAssembly memory: Rust stack (`0000h-3FFFh` by default), then statics |

At startup the program shrinks its own memory block, allocates and zeroes the
linear memory segment, copies the data segments into it, and calls `_start`.
Returning from `_start` exits with code 0.

Throughout compiled code `CS = DS = SS` = the program segment and
`ES` = the linear memory segment. Its segment address is stored at
`[cs:__mem_seg]`.

## Values

| WebAssembly | 8086 |
|---|---|
| `i32` | Two words, low word first; in registers `DX:AX` (or `CX:BX` for a second operand) |
| `i64` | Four words, lowest word first |
| Pointer | `i32` whose low word is an offset into the linear memory segment; a non-zero high word traps |

## Host functions

Imports must come from the module `wasm86`. Declare them with:

```rust
#[link(wasm_import_module = "wasm86")]
extern "C" {
    fn print_bytes(ptr: *const u8, len: usize);
}
```

Calling convention:

- The caller pushes each argument as two words (high word first), left to
  right, then executes `CALL NEAR`. After `PUSH BP; MOV BP, SP` the last
  argument's low word is at `[BP+4]`, the one before it at `[BP+8]`, and so on.
- The caller removes the arguments.
- An `i32` result is returned in `DX:AX`.
- `AX`, `BX`, `CX` and `DX` are scratch. `SI`, `DI`, `BP`, `DS`, `ES` and `SS`
  are preserved, and the direction flag is clear on return.

| Function | Signature | Effect |
|---|---|---|
| `exit` | `(code) -> !` | `INT 21h AH=4Ch` |
| `print_bytes` | `(ptr, len)` | Each byte through `INT 21h AH=02h`; `0Ah` is preceded by `0Dh` |
| `video_mode` | `(mode)` | `INT 10h AH=00h` |
| `set_cursor` | `(row, col)` | `INT 10h AH=02h`, page 0 |
| `clear_text` | `(attr)` | `INT 10h AH=06h` over 80x25, then cursor to 0,0 |
| `wait_vsync` | `()` | Waits for the end, then the start, of vertical retrace on port `3DAh` |
| `set_palette` | `(idx, r, g, b)` | One DAC entry through ports `3C8h`/`3C9h` |
| `set_palette_block` | `(ptr, first, count)` | `count` RGB triples from linear memory |
| `blit_vram` | `(seg, dst_off, src_ptr, len)` | `REP MOVSW` from linear memory to `seg:dst_off` |
| `blit_x4` | `(dst_off, src_ptr, w, h)` | Each source byte becomes a 4x4 block at `A000h`, rows 320 bytes apart |
| `poke_far8`, `poke_far16` | `(seg, off, val)` | Store byte/word at `seg:off` |
| `peek_far8`, `peek_far16` | `(seg, off) -> val` | Load byte/word from `seg:off` |
| `port_in8` | `(port) -> val` | `IN AL, DX` |
| `port_out8` | `(port, val)` | `OUT DX, AL` |
| `key_poll` | `() -> key` | `INT 16h AH=01h`; if a key is waiting, removes it and returns `scancode << 8 \| ascii`, else -1 |
| `key_wait` | `() -> key` | `INT 16h AH=00h`; returns `scancode << 8 \| ascii` |
| `ticks` | `() -> ticks` | 32-bit BIOS tick count at `0040:006Ch` |
| `speaker_on` | `(divisor)` | PIT channel 2 square wave, speaker gate on |
| `speaker_off` | `()` | Speaker gate off |
| `dos_version` | `() -> ver` | `INT 21h AH=30h`; returns `major << 8 \| minor` |
| `mem_kb` | `() -> kb` | `INT 12h` |
| `cmdline` | `(ptr, cap) -> len` | Copies up to `cap` bytes of the command tail at `PSP:81h` |
| `file_open` | `(path) -> handle` | `INT 21h AX=3D00h` on a NUL-terminated path; returns the handle, or minus the DOS error code |
| `file_read` | `(handle, ptr, len) -> n` | `INT 21h AH=3Fh`; returns the bytes read, or minus the DOS error code |
| `file_read_far` | `(handle, seg, off, len) -> n` | `INT 21h AH=3Fh` directly into `seg:off` |
| `file_close` | `(handle)` | `INT 21h AH=3Eh` |
| `dos_alloc` | `(paragraphs) -> seg` | `INT 21h AH=48h`; returns the allocated segment, or minus the DOS error code |
| `dos_free` | `(seg)` | `INT 21h AH=49h` |
| `linear_seg` | `() -> seg` | Returns `[cs:__mem_seg]`, the 64 KB linear memory segment |
| `dot_i8_far` | `(seg, off, x_ptr, len) -> sum` | Signed 8-bit dot product of `len` bytes at `seg:off` with `x_ptr` in linear memory |
| `fix16_mul` | `(a, b) -> prod` | Exact Q16.16 fixed-point multiply `((a as i64 * b as i64) >> 16) as i32` |
| `i8_saxpy_far` | `(seg, off, scale, acc_ptr, len)` | `acc[i] += scale * ((seg:off)[i] as i8)` for `len` elements |
| `q8_matmul_far` | `(params_ptr)` | Row-split Q8_0 matrix-vector multiply (`k <= 512`, `[-127, 127]`) described by an 8-word parameter block in linear memory |
| `q4_matmul_far` | `(params_ptr)` | Row-split Q4_0 matrix-vector multiply (`k <= 512`, packed nibbles `w + 8` for `w` in `[-7, 7]`, Q0.16 scales) described by an 8-word parameter block in linear memory |
| `q8_quantize` | `(src, dst, len) -> (exp << 16) \| mant` | Symmetric Q8_0 quantization of `len` Q16.16 `i32`s into `[-127, 127]` `i8`s |
| `read_bytes_far` | `(seg, off, dst_ptr, len)` | Copies `len` bytes from `seg:off` into `dst_ptr` in linear memory |

## Traps

Out-of-bounds memory access, `unreachable`, integer division by zero, signed
division overflow, and `call_indirect` type mismatches restore text mode, print
`wasm86: panic / unreachable trap in Rust program`, and exit with code 255.
If DOS cannot provide the linear memory segment, the program prints an
out-of-memory message and exits with code 1.
