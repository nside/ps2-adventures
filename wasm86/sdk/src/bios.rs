//! BIOS services and machine identification.

use crate::{far, raw};

/// BIOS timer ticks per 10 seconds (the timer runs at about 18.2 Hz).
pub const TICKS_PER_10_SECONDS: u32 = 182;

/// The BIOS tick counter at `0040:006C`, incremented about 18.2 times a second.
///
/// It resets at midnight; compare readings with `wrapping_sub`.
pub fn ticks() -> u32 {
    // SAFETY: no arguments; returns a plain value.
    unsafe { raw::ticks() as u32 }
}

/// Busy-waits for `count` timer ticks.
pub fn sleep_ticks(count: u32) {
    let start = ticks();
    while ticks().wrapping_sub(start) < count {}
}

/// Conventional memory in KB as reported by `INT 12h` (640 on most machines).
pub fn conventional_memory_kb() -> u16 {
    // SAFETY: no arguments; returns a plain value.
    unsafe { raw::mem_kb() as u16 }
}

/// The IBM model byte at `F000:FFFE`: `FF` PC, `FE`/`FB` XT, `FC` AT,
/// `FA` PS/2 Model 25 or 30, `F8` PS/2 Model 70/80. Clones vary.
pub fn model_id() -> u8 {
    far::peek8(0xF000, 0xFFFE)
}

/// The ROM BIOS date string at `F000:FFF5` (`MM/DD/YY`), with any
/// non-printable byte shown as `?`.
pub fn rom_date(buf: &mut [u8; 8]) -> &str {
    for (i, slot) in buf.iter_mut().enumerate() {
        let b = far::peek8(0xF000, 0xFFF5 + i as u16);
        *slot = if (0x20..=0x7E).contains(&b) { b } else { b'?' };
    }
    core::str::from_utf8(buf).unwrap_or("????????")
}
