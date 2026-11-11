//! PC speaker tones (PIT channel 2).

use crate::{bios, raw};

const PIT_HZ: u32 = 1_193_182;

/// Starts a square-wave tone; `hz` is clamped to `19..=20_000`.
pub fn tone(hz: u16) {
    let hz = (hz as u32).clamp(19, 20_000);
    // SAFETY: plain value; only programs the PIT and port 61h.
    unsafe { raw::speaker_on((PIT_HZ / hz) as i32) }
}

/// Silences the speaker.
pub fn off() {
    // SAFETY: no arguments.
    unsafe { raw::speaker_off() }
}

/// Plays `hz` for `duration_ticks` BIOS ticks (about 55 ms each), then stops.
pub fn beep(hz: u16, duration_ticks: u32) {
    tone(hz);
    bios::sleep_ticks(duration_ticks);
    off();
}
