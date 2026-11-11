//! Keyboard input through the BIOS (`INT 16h`).

use crate::raw;

/// A key press: the ASCII code (0 for keys without one) and the scan code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    /// ASCII character, or 0 for function and cursor keys.
    pub ascii: u8,
    /// Hardware scan code (e.g. `0x01` Esc, `0x48` Up).
    pub scancode: u8,
}

impl Key {
    fn from_raw(v: i32) -> Self {
        Key { ascii: v as u8, scancode: (v >> 8) as u8 }
    }

    /// True for the Esc key.
    pub fn is_esc(self) -> bool {
        self.ascii == 0x1B || self.scancode == 0x01
    }
}

/// Takes the next key from the BIOS buffer, or `None` if no key is waiting.
pub fn poll() -> Option<Key> {
    // SAFETY: no arguments; returns a plain value.
    let v = unsafe { raw::key_poll() };
    (v >= 0).then(|| Key::from_raw(v))
}

/// Waits for and returns the next key.
pub fn wait() -> Key {
    // SAFETY: no arguments; returns a plain value.
    Key::from_raw(unsafe { raw::key_wait() })
}
