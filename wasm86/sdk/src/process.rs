//! Program termination.

use crate::raw;

/// Exits to DOS with `code` as the errorlevel (`INT 21h AH=4Ch`).
///
/// Returning from `main` exits with code 0.
pub fn exit(code: u8) -> ! {
    // SAFETY: the host function takes any code and never returns.
    unsafe { raw::exit(code as i32) }
}
