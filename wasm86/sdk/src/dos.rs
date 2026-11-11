//! DOS services.

use crate::raw;

/// The DOS version as `(major, minor)`, e.g. `(3, 30)` for PC-DOS 3.30.
pub fn version() -> (u8, u8) {
    // SAFETY: no arguments; returns a plain value.
    let v = unsafe { raw::dos_version() } as u16;
    ((v >> 8) as u8, v as u8)
}
