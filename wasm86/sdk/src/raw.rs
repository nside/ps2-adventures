//! Host functions implemented by the `wasm86` runtime.
//!
//! These are the only imports a program may use: the compiler rejects any
//! other import module and any name not listed here. Every parameter and
//! return value is an `i32`; pointers are offsets into the program's 64 KB
//! linear memory. Prefer the safe wrappers in the other modules.
//!
//! See `docs/abi.md` in the repository for how each call maps to 8086 code.

#[link(wasm_import_module = "wasm86")]
extern "C" {
    /// Terminates the program with an exit code (`INT 21h AH=4Ch`).
    pub fn exit(code: i32) -> !;
    /// Writes `len` bytes to standard output, translating `\n` to CR LF.
    pub fn print_bytes(ptr: *const u8, len: usize);
    /// Sets the BIOS video mode (`INT 10h AH=00h`).
    pub fn video_mode(mode: i32);
    /// Moves the text cursor on page 0 (`INT 10h AH=02h`).
    pub fn set_cursor(row: i32, col: i32);
    /// Clears the 80x25 text screen to `attr` and homes the cursor.
    pub fn clear_text(attr: i32);
    /// Waits for the start of the next vertical retrace (port `3DAh`).
    pub fn wait_vsync();
    /// Sets one VGA/MCGA DAC entry to 6-bit `r, g, b`.
    pub fn set_palette(idx: i32, r: i32, g: i32, b: i32);
    /// Loads `count` consecutive DAC entries from RGB triples at `ptr`.
    pub fn set_palette_block(ptr: *const u8, first: i32, count: i32);
    /// Copies `byte_len` bytes from linear memory to `seg:dst_off`.
    pub fn blit_vram(seg: i32, dst_off: i32, src_ptr: *const u8, byte_len: i32);
    /// Draws a `w x h` byte image to `A000h` as 4x4 blocks starting at `dst_off`.
    pub fn blit_x4(dst_off: i32, src_ptr: *const u8, w: i32, h: i32);
    /// Writes a byte to `seg:off`.
    pub fn poke_far8(seg: i32, off: i32, val: i32);
    /// Writes a word to `seg:off`.
    pub fn poke_far16(seg: i32, off: i32, val: i32);
    /// Reads a byte from `seg:off`.
    pub fn peek_far8(seg: i32, off: i32) -> i32;
    /// Reads a word from `seg:off`.
    pub fn peek_far16(seg: i32, off: i32) -> i32;
    /// Reads an 8-bit I/O port.
    pub fn port_in8(port: i32) -> i32;
    /// Writes an 8-bit I/O port.
    pub fn port_out8(port: i32, val: i32);
    /// Returns `scancode << 8 | ascii` for a waiting key, or -1 (`INT 16h`).
    pub fn key_poll() -> i32;
    /// Blocks for a key and returns `scancode << 8 | ascii` (`INT 16h AH=00h`).
    pub fn key_wait() -> i32;
    /// Returns the BIOS tick counter at `0040:006C`.
    pub fn ticks() -> i32;
    /// Starts a PC speaker tone with PIT channel 2 divisor `divisor`.
    pub fn speaker_on(divisor: i32);
    /// Silences the PC speaker.
    pub fn speaker_off();
    /// Returns `major << 8 | minor` DOS version (`INT 21h AH=30h`).
    pub fn dos_version() -> i32;
    /// Returns conventional memory in KB (`INT 12h`).
    pub fn mem_kb() -> i32;
    /// Copies up to `cap` bytes of the command tail to `ptr`; returns the count.
    pub fn cmdline(ptr: *mut u8, cap: i32) -> i32;
    /// Opens the NUL-terminated `path` for reading; returns a handle or a negated DOS error.
    pub fn file_open(path: *const u8) -> i32;
    /// Reads up to `len` bytes into `ptr`; returns the count or a negated DOS error.
    pub fn file_read(handle: i32, ptr: *mut u8, len: i32) -> i32;
    /// Closes a file handle.
    pub fn file_close(handle: i32);
    /// Reads up to `len` bytes from `handle` directly into `seg:off`; returns the count or a negated DOS error.
    pub fn file_read_far(handle: i32, seg: i32, off: i32, len: i32) -> i32;
    /// Allocates `paragraphs` (16-byte units) of DOS conventional memory (`INT 21h AH=48h`); returns segment or negated error.
    pub fn dos_alloc(paragraphs: i32) -> i32;
    /// Frees a DOS conventional memory block allocated by [`dos_alloc`] (`INT 21h AH=49h`).
    pub fn dos_free(seg: i32);
    /// Returns the 16-bit segment address of the program's 64 KB linear memory.
    pub fn linear_seg() -> i32;
    /// Signed 8-bit dot product of `len` bytes at `seg:off` with `len` bytes at `x_ptr` in linear memory.
    pub fn dot_i8_far(seg: i32, off: i32, x_ptr: *const i8, len: i32) -> i32;
    /// Exact Q16.16 fixed-point multiply `((a as i64 * b as i64) >> 16) as i32`.
    pub fn fix16_mul(a: i32, b: i32) -> i32;
    /// Accumulates `acc[i] += scale * ((seg:off)[i] as i8)` for `i in 0..len`.
    pub fn i8_saxpy_far(seg: i32, off: i32, scale: i32, acc_ptr: *mut i32, len: i32);
    /// Row-split Q8_0 matrix-vector multiply using an 8-word parameter block in linear memory.
    pub fn q8_matmul_far(params_ptr: *const u16);
    /// Row-split Q4_0 matrix-vector multiply using an 8-word parameter block in linear memory.
    pub fn q4_matmul_far(params_ptr: *const u16);
    /// Quantizes `len` `Q16.16` `i32` values at `src` into symmetric `i8` (`[-127, 127]`) at `dst`,
    /// returning `(exp << 16) | mant`.
    pub fn q8_quantize(src: *const i32, dst: *mut i8, len: i32) -> i32;
    /// Copies `len` bytes from far address `seg:off` into `dst_ptr` in linear memory.
    pub fn read_bytes_far(seg: i32, off: i32, dst_ptr: *mut u8, len: i32);
    /// Copies `len` bytes from `src_ptr` in linear memory into far address `seg:off`.
    pub fn write_bytes_far(seg: i32, off: i32, src_ptr: *const u8, len: i32);
    /// Pure-8086 SHA-256 block compression (`state: [u32; 8]`, `block: [u8; 64]`).
    pub fn sha256_compress_asm(state_ptr: *mut u32, block_ptr: *const u8);
    /// Pure-8086 RFC 8439 ChaCha20 20-round block (`state: [u32; 16]`, `out: [u8; 64]`).
    pub fn chacha20_block_asm(state_ptr: *const u32, out_ptr: *mut u8);
    /// Pure-8086 GF(2^255-19) field multiply + reduce + 2x carry (`[i64; 16]`).
    pub fn x25519_gf_mul_asm(o_ptr: *mut i64, a_ptr: *const i64, b_ptr: *const i64);

    // ---- ELKS Linux-8086 POSIX INT 80h imports (--format elks only) ----

    /// ELKS `read(fd, ptr, len)` (single call, clamped to 512 bytes); returns count or `-errno`.
    pub fn elks_read(fd: i32, ptr: *mut u8, len: i32) -> i32;
    /// ELKS `write(fd, ptr, len)` (single call, clamped to 512 bytes); returns count or `-errno`.
    pub fn elks_write(fd: i32, ptr: *const u8, len: i32) -> i32;
    /// ELKS `open(path, flags, mode)`; returns fd or `-errno`.
    pub fn elks_open(path: *const u8, flags: i32, mode: i32) -> i32;
    /// ELKS `close(fd)`; returns 0 or `-errno`.
    pub fn elks_close(fd: i32) -> i32;
    /// ELKS `ioctl(fd, req, arg_ptr, arg_len)`; copies `arg_len` bytes in/out via bounce buffer.
    pub fn elks_ioctl(fd: i32, req: i32, arg_ptr: *mut u8, arg_len: i32) -> i32;
    /// ELKS `socket(family, sock_type, proto)`; returns fd or `-errno`.
    pub fn elks_socket(family: i32, sock_type: i32, proto: i32) -> i32;
    /// ELKS `bind(fd, addr_ptr, addr_len)`; returns 0 or `-errno`.
    pub fn elks_bind(fd: i32, addr_ptr: *const u8, addr_len: i32) -> i32;
    /// ELKS `connect(fd, addr_ptr, addr_len)`; returns 0 or `-errno`.
    pub fn elks_connect(fd: i32, addr_ptr: *const u8, addr_len: i32) -> i32;
    /// ELKS `setsockopt(fd, level, optname, val_ptr, val_len)`; returns 0 or `-errno`.
    pub fn elks_setsockopt(fd: i32, level: i32, optname: i32, val_ptr: *const u8, val_len: i32) -> i32;
    /// ELKS `select(nfds, rfds_ptr, wfds_ptr, tv_sec, tv_usec)` (`tv_sec < 0` for infinite wait).
    pub fn elks_select(nfds: i32, rfds_ptr: *mut u32, wfds_ptr: *mut u32, tv_sec: i32, tv_usec: i32) -> i32;
    /// ELKS `gettimeofday` writing `[tv_sec, tv_usec]` into `out_sec_usec`.
    pub fn elks_gettime(out_sec_usec: *mut u32) -> i32;
    /// Returns ELKS `argc` from the initial process stack.
    pub fn elks_argc() -> i32;
    /// Copies `argv[idx]` into `dst[..cap]`; returns byte length or `-1` if out of range.
    pub fn elks_argv(idx: i32, dst: *mut u8, cap: i32) -> i32;
    /// Looks up NUL-terminated environment variable `name` into `dst[..cap]`; returns length or `-1`.
    pub fn elks_getenv(name: *const u8, dst: *mut u8, cap: i32) -> i32;
    /// Allocates `paragraphs` (16-byte units) of ELKS far RAM via `sys_fmemalloc`; returns segment or `-errno`.
    pub fn elks_fmemalloc(paras: i32) -> i32;
    /// Frees an ELKS far RAM segment allocated by [`elks_fmemalloc`].
    pub fn elks_fmemfree(seg: i32) -> i32;
}
