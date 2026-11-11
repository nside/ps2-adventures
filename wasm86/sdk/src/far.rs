//! Access to memory outside the program's linear memory by `segment:offset`.

use crate::raw;

/// Reads the byte at `seg:off`.
pub fn peek8(seg: u16, off: u16) -> u8 {
    // SAFETY: reads never affect the program's state.
    unsafe { raw::peek_far8(seg as i32, off as i32) as u8 }
}

/// Reads the word at `seg:off`.
pub fn peek16(seg: u16, off: u16) -> u16 {
    // SAFETY: reads never affect the program's state.
    unsafe { raw::peek_far16(seg as i32, off as i32) as u16 }
}

/// Writes the byte at `seg:off`.
///
/// # Safety
///
/// `seg:off` must not overlap the program image, its stack, or its linear
/// memory segment, and must not corrupt DOS or BIOS data the program relies on.
/// Video memory (`A000h`, `B800h`) is always fine.
pub unsafe fn poke8(seg: u16, off: u16, val: u8) {
    // SAFETY: upheld by the caller.
    unsafe { raw::poke_far8(seg as i32, off as i32, val as i32) }
}

/// Writes the word at `seg:off`.
///
/// # Safety
///
/// Same requirements as [`poke8`].
pub unsafe fn poke16(seg: u16, off: u16, val: u16) {
    // SAFETY: upheld by the caller.
    unsafe { raw::poke_far16(seg as i32, off as i32, val as i32) }
}
