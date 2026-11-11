//! 8-bit I/O port access (`IN`/`OUT`).
//!
//! Real mode has no protection: writing the wrong port can hang the machine,
//! but cannot corrupt the program's own memory.

use crate::raw;

/// Reads an 8-bit I/O port.
pub fn in8(port: u16) -> u8 {
    // SAFETY: plain values; port reads cannot touch linear memory.
    unsafe { raw::port_in8(port as i32) as u8 }
}

/// Writes an 8-bit I/O port.
pub fn out8(port: u16, val: u8) {
    // SAFETY: plain values; port writes cannot touch linear memory.
    unsafe { raw::port_out8(port as i32, val as i32) }
}
