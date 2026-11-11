//! DOS standard output.

use core::fmt::{self, Write};

use crate::raw;

/// A [`core::fmt::Write`] sink for DOS standard output (`INT 21h AH=02h`).
///
/// Honors redirection (`PROG > FILE`) and translates `\n` to CR LF.
#[derive(Clone, Copy, Debug, Default)]
pub struct Console;

impl Console {
    /// Writes raw bytes, translating `\n` to CR LF.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            // SAFETY: the pointer and length describe a live slice in linear memory.
            unsafe { raw::print_bytes(bytes.as_ptr(), bytes.len()) }
        }
    }
}

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    let _ = Console.write_fmt(args);
}
