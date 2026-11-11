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

/// Frequency of the PIT input clock that drives the BIOS timer.
pub const PIT_HZ: u32 = 1_193_182;

/// A clock with about 1 µs resolution, read from PIT channel 0.
///
/// Starting it switches channel 0 from square-wave mode to rate-generator
/// mode, which keeps the 18.2 Hz BIOS tick but makes the counter readable as a
/// single countdown. Dropping it restores square-wave mode.
#[derive(Debug)]
pub struct FineClock(());

impl FineClock {
    /// Reprograms PIT channel 0 and returns the clock.
    pub fn start() -> FineClock {
        crate::port::out8(0x43, 0x34);
        crate::port::out8(0x40, 0);
        crate::port::out8(0x40, 0);
        FineClock(())
    }

    /// The time in PIT clock cycles ([`PIT_HZ`] per second). Wraps about once
    /// an hour; compare readings with `wrapping_sub`.
    pub fn now(&self) -> u32 {
        loop {
            let before = ticks();
            crate::port::out8(0x43, 0x00);
            let lo = crate::port::in8(0x40);
            let hi = crate::port::in8(0x40);
            if ticks() == before {
                let elapsed = 0xFFFF - u16::from_le_bytes([lo, hi]);
                return (before << 16) | elapsed as u32;
            }
        }
    }

    /// Converts a span in PIT clock cycles of up to about an hour to microseconds.
    pub fn to_micros(cycles: u32) -> u32 {
        ((cycles as u64 * 1_000_000) / PIT_HZ as u64) as u32
    }
}

impl Drop for FineClock {
    fn drop(&mut self) {
        crate::port::out8(0x43, 0x36);
        crate::port::out8(0x40, 0);
        crate::port::out8(0x40, 0);
    }
}
