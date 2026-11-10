//! Keyboard buffer entries (ASCII code, scan code) for a US layout.

/// Scan codes for the printable keys, unshifted then shifted.
const ROWS: [(&str, &str, u8); 4] = [
    ("1234567890-=", "!@#$%^&*()_+", 0x02),
    ("qwertyuiop[]", "QWERTYUIOP{}", 0x10),
    ("asdfghjkl;'", "ASDFGHJKL:\"", 0x1E),
    ("zxcvbnm,./", "ZXCVBNM<>?", 0x2C),
];

fn scan_for_char(c: char) -> Option<u8> {
    for (plain, shifted, first) in ROWS {
        for row in [plain, shifted] {
            if let Some(i) = row.chars().position(|k| k == c) {
                return Some(first + i as u8);
            }
        }
    }
    match c {
        ' ' => Some(0x39),
        '`' | '~' => Some(0x29),
        '\\' | '|' => Some(0x2B),
        _ => None,
    }
}

/// The key that types `c`. Newline is Enter.
pub fn key_for_char(c: char) -> Option<(u8, u8)> {
    match c {
        '\n' | '\r' => Some((0x0D, 0x1C)),
        '\t' => Some((0x09, 0x0F)),
        '\u{8}' => Some((0x08, 0x0E)),
        '\u{1b}' => Some((0x1B, 0x01)),
        ' '..='~' => scan_for_char(c).map(|s| (c as u8, s)),
        _ => None,
    }
}

/// Keys by name: `Enter`, `Esc`, `F1`..`F10`, arrows, `Ctrl+C`, `Alt+X`, ...
/// Names are case-insensitive. A single printable character names itself.
pub fn key_by_name(name: &str) -> Option<(u8, u8)> {
    let lower = name.trim().to_ascii_lowercase();
    let extended = |scan: u8| Some((0u8, scan));
    match lower.as_str() {
        "enter" | "return" => return Some((0x0D, 0x1C)),
        "esc" | "escape" => return Some((0x1B, 0x01)),
        "tab" => return Some((0x09, 0x0F)),
        "shift+tab" => return extended(0x0F),
        "backspace" | "bksp" => return Some((0x08, 0x0E)),
        "space" => return Some((0x20, 0x39)),
        "up" => return extended(0x48),
        "down" => return extended(0x50),
        "left" => return extended(0x4B),
        "right" => return extended(0x4D),
        "home" => return extended(0x47),
        "end" => return extended(0x4F),
        "pgup" | "pageup" => return extended(0x49),
        "pgdn" | "pagedown" => return extended(0x51),
        "ins" | "insert" => return extended(0x52),
        "del" | "delete" => return extended(0x53),
        "ctrl+break" => return Some((0x00, 0x00)),
        _ => {}
    }
    if let Some(n) = lower.strip_prefix('f').and_then(|n| n.parse::<u8>().ok()) {
        return match n {
            1..=10 => extended(0x3A + n),
            11 => extended(0x85),
            12 => extended(0x86),
            _ => None,
        };
    }
    if let Some(rest) = lower.strip_prefix("ctrl+") {
        let c = single_char(rest)?;
        if c.is_ascii_alphabetic() {
            return Some(((c as u8) & 0x1F, scan_for_char(c)?));
        }
        return None;
    }
    if let Some(rest) = lower.strip_prefix("alt+") {
        let c = single_char(rest)?;
        if c.is_ascii_alphabetic() {
            return extended(scan_for_char(c)?);
        }
        if let Some(d) = c.to_digit(10) {
            // Alt+1..Alt+9 are 0x78..0x80, Alt+0 is 0x81.
            return extended(if d == 0 { 0x81 } else { 0x77 + d as u8 });
        }
        return None;
    }
    // The original spelling matters for a bare character ("A" is not "a").
    key_for_char(single_char(name.trim())?)
}

fn single_char(s: &str) -> Option<char> {
    let mut it = s.chars();
    let c = it.next()?;
    it.next().is_none().then_some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_characters() {
        assert_eq!(key_for_char('a'), Some((b'a', 0x1E)));
        assert_eq!(key_for_char('A'), Some((b'A', 0x1E)));
        assert_eq!(key_for_char('1'), Some((b'1', 0x02)));
        assert_eq!(key_for_char('!'), Some((b'!', 0x02)));
        assert_eq!(key_for_char('/'), Some((b'/', 0x35)));
        assert_eq!(key_for_char('\\'), Some((b'\\', 0x2B)));
        assert_eq!(key_for_char('\n'), Some((0x0D, 0x1C)));
        assert_eq!(key_for_char('é'), None);
        for c in ' '..='~' {
            assert!(key_for_char(c).is_some(), "no key for {c:?}");
        }
    }

    #[test]
    fn named_keys() {
        assert_eq!(key_by_name("Enter"), Some((0x0D, 0x1C)));
        assert_eq!(key_by_name("F1"), Some((0, 0x3B)));
        assert_eq!(key_by_name("f10"), Some((0, 0x44)));
        assert_eq!(key_by_name("Ctrl+C"), Some((0x03, 0x2E)));
        assert_eq!(key_by_name("Alt+X"), Some((0, 0x2D)));
        assert_eq!(key_by_name("Alt+1"), Some((0, 0x78)));
        assert_eq!(key_by_name("Up"), Some((0, 0x48)));
        assert_eq!(key_by_name("A"), Some((b'A', 0x1E)));
        assert_eq!(key_by_name("F13"), None);
        assert_eq!(key_by_name("nonsense"), None);
    }
}
