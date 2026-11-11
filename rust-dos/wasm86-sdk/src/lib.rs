//! `#![no_std]` SDK for the IBM PS/2 Model 25 (`8525-004`, Intel 8086 @ 8 MHz,
//! MCGA, PC-DOS 3.30), compiled to pure 16-bit DOS `.COM` binaries by `wasm86`.

#![no_std]

pub mod fixed;

use core::fmt::{self, Write};

pub mod raw {
    #[link(wasm_import_module = "ps2")]
    extern "C" {
        pub fn exit(code: i32) -> !;
        pub fn print_bytes(ptr: *const u8, len: usize);
        pub fn video_mode(mode: i32);
        pub fn set_cursor(row: i32, col: i32);
        pub fn clear_text(attr: i32);
        pub fn wait_vsync();
        pub fn set_palette(idx: i32, r: i32, g: i32, b: i32);
        pub fn set_palette_block(ptr: *const u8, first: i32, count: i32);
        pub fn blit_vram(seg: i32, dst_off: i32, src_ptr: *const u8, byte_len: i32);
        pub fn blit_x4(dst_off: i32, src_ptr: *const u8, w: i32, h: i32);
        pub fn poke_far8(seg: i32, off: i32, val: i32);
        pub fn poke_far16(seg: i32, off: i32, val: i32);
        pub fn peek_far8(seg: i32, off: i32) -> i32;
        pub fn peek_far16(seg: i32, off: i32) -> i32;
        pub fn port_in8(port: i32) -> i32;
        pub fn port_out8(port: i32, val: i32);
        pub fn key_poll() -> i32;
        pub fn key_wait() -> i32;
        pub fn ticks() -> i32;
        pub fn speaker_on(divisor: i32);
        pub fn speaker_off();
        pub fn dos_version() -> i32;
        pub fn mem_kb() -> i32;
    }
}

/// Declares the `.COM` entry point and installs a clean DOS panic handler that
/// restores `80x25` text mode before printing the panic message.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[no_mangle]
        pub extern "C" fn _start() {
            let f: fn() = $main;
            f();
        }

        #[panic_handler]
        fn __ps2_panic(info: &core::panic::PanicInfo) -> ! {
            $crate::video::enter_text_mode();
            $crate::println!("\n[PANIC] {}", info);
            $crate::sys::exit(0xFF)
        }
    };
}

/// Zero-sized `core::fmt::Write` handle targeting PC-DOS standard output (`INT 21h AH=02h`).
pub struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        unsafe {
            raw::print_bytes(s.as_ptr(), s.len());
        }
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    let _ = Console.write_fmt(args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::_print(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! println {
    () => {
        $crate::print!("\n")
    };
    ($($arg:tt)*) => {
        $crate::_print(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}

pub mod video {
    use crate::raw;

    pub const TEXT_SEG: u16 = 0xB800;
    pub const MCGA_SEG: u16 = 0xA000;
    pub const MODE13_WIDTH: usize = 320;
    pub const MODE13_HEIGHT: usize = 200;

    #[inline]
    pub fn set_mode(mode: u8) {
        unsafe { raw::video_mode(mode as i32) }
    }

    #[inline]
    pub fn enter_mode13() {
        set_mode(0x13);
    }

    #[inline]
    pub fn enter_mode11() {
        set_mode(0x11);
    }

    #[inline]
    pub fn enter_text_mode() {
        set_mode(0x03);
    }

    #[inline]
    pub fn clear_text(attr: u8) {
        unsafe { raw::clear_text(attr as i32) }
    }

    #[inline]
    pub fn set_cursor(row: u8, col: u8) {
        unsafe { raw::set_cursor(row as i32, col as i32) }
    }

    #[inline]
    pub fn wait_vsync() {
        unsafe { raw::wait_vsync() }
    }

    /// Sets one 6-bit DAC palette entry (`r, g, b` in `0..=63`).
    #[inline]
    pub fn set_palette(idx: u8, r: u8, g: u8, b: u8) {
        unsafe {
            raw::set_palette(
                idx as i32,
                (r & 63) as i32,
                (g & 63) as i32,
                (b & 63) as i32,
            )
        }
    }

    /// Uploads `rgb_triples.len() / 3` consecutive 6-bit DAC entries starting at `first`.
    #[inline]
    pub fn set_palette_block(first: u8, rgb_triples: &[u8]) {
        let count = rgb_triples.len() / 3;
        if count > 0 {
            unsafe {
                raw::set_palette_block(rgb_triples.as_ptr(), first as i32, count as i32);
            }
        }
    }

    #[inline]
    pub fn put_pixel(x: usize, y: usize, color: u8) {
        if x < MODE13_WIDTH && y < MODE13_HEIGHT {
            let off = (y * MODE13_WIDTH + x) as u16;
            unsafe {
                raw::poke_far8(MCGA_SEG as i32, off as i32, color as i32);
            }
        }
    }

    /// Word-aligned `rep movsw` blit from Rust memory to MCGA `A000h` at `dst_offset`.
    #[inline]
    pub fn blit_vram(dst_offset: u16, bytes: &[u8]) {
        let max_len = (65536usize).saturating_sub(dst_offset as usize);
        let n = bytes.len().min(max_len);
        if n > 0 {
            unsafe {
                raw::blit_vram(
                    MCGA_SEG as i32,
                    dst_offset as i32,
                    bytes.as_ptr(),
                    n as i32,
                );
            }
        }
    }

    /// Draws a `w x h` byte image to mode `13h` as `4x4` pixel blocks, top-left
    /// at screen row `y4 * 4`. `w` is clamped to 80 and rows to the screen.
    #[inline]
    pub fn blit_x4(y4: usize, w: usize, h: usize, pixels: &[u8]) {
        let w = w.min(80);
        let h = h.min(50usize.saturating_sub(y4));
        if w == 0 || h == 0 || pixels.len() < w * h {
            return;
        }
        unsafe {
            raw::blit_x4((y4 * 4 * 320) as i32, pixels.as_ptr(), w as i32, h as i32);
        }
    }

    /// Writes a character + color attribute directly to `B800:0000` text video RAM.
    #[inline]
    pub fn put_text_cell(row: usize, col: usize, ch: u8, attr: u8) {
        if row < 25 && col < 80 {
            let off = ((row * 80 + col) * 2) as u16;
            let word = (ch as u16) | ((attr as u16) << 8);
            unsafe {
                raw::poke_far16(TEXT_SEG as i32, off as i32, word as i32);
            }
        }
    }
}

pub mod input {
    use crate::raw;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct KeyEvent {
        pub ascii: u8,
        pub scancode: u8,
    }

    impl KeyEvent {
        pub fn is_esc(self) -> bool {
            self.ascii == 0x1B || self.scancode == 0x01
        }
    }

    #[inline]
    pub fn poll_key() -> Option<KeyEvent> {
        let v = unsafe { raw::key_poll() };
        if v < 0 {
            None
        } else {
            Some(KeyEvent {
                ascii: (v & 0xFF) as u8,
                scancode: ((v >> 8) & 0xFF) as u8,
            })
        }
    }

    #[inline]
    pub fn wait_key() -> KeyEvent {
        let v = unsafe { raw::key_wait() };
        KeyEvent {
            ascii: (v & 0xFF) as u8,
            scancode: ((v >> 8) & 0xFF) as u8,
        }
    }
}

pub mod sys {
    use crate::raw;

    #[inline]
    pub fn exit(code: u8) -> ! {
        unsafe { raw::exit(code as i32) }
    }

    /// BIOS 18.2065 Hz tick counter (`0040:006C`).
    #[inline]
    pub fn ticks() -> u32 {
        unsafe { raw::ticks() as u32 }
    }

    pub fn sleep_ticks(count: u32) {
        let start = ticks();
        while ticks().wrapping_sub(start) < count {}
    }

    /// Returns `(major, minor)` PC-DOS version (e.g. `(3, 30)`).
    #[inline]
    pub fn dos_version() -> (u8, u8) {
        let v = unsafe { raw::dos_version() as u16 };
        ((v >> 8) as u8, (v & 0xFF) as u8)
    }

    /// Conventional RAM in KB reported by BIOS `INT 12h`.
    #[inline]
    pub fn mem_kb() -> u16 {
        unsafe { raw::mem_kb() as u16 }
    }

    #[inline]
    pub fn peek_far8(seg: u16, off: u16) -> u8 {
        unsafe { raw::peek_far8(seg as i32, off as i32) as u8 }
    }

    #[inline]
    pub fn peek_far16(seg: u16, off: u16) -> u16 {
        unsafe { raw::peek_far16(seg as i32, off as i32) as u16 }
    }

    #[inline]
    pub fn poke_far8(seg: u16, off: u16, val: u8) {
        unsafe { raw::poke_far8(seg as i32, off as i32, val as i32) }
    }

    #[inline]
    pub fn poke_far16(seg: u16, off: u16, val: u16) {
        unsafe { raw::poke_far16(seg as i32, off as i32, val as i32) }
    }

    #[inline]
    pub fn port_in8(port: u16) -> u8 {
        unsafe { raw::port_in8(port as i32) as u8 }
    }

    #[inline]
    pub fn port_out8(port: u16, val: u8) {
        unsafe { raw::port_out8(port as i32, val as i32) }
    }

    /// Plays a square wave on the PC speaker (`hz` in `19..=20000`).
    #[inline]
    pub fn speaker_on(hz: u16) {
        let hz = hz.max(19) as u32;
        let div = (1_193_182u32 / hz).min(0xFFFF) as i32;
        unsafe { raw::speaker_on(div) }
    }

    #[inline]
    pub fn speaker_off() {
        unsafe { raw::speaker_off() }
    }

    pub fn beep(hz: u16, duration_ticks: u32) {
        speaker_on(hz);
        sleep_ticks(duration_ticks);
        speaker_off();
    }
}
