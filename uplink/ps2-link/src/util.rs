//! Parsing and formatting shared by the command-line tool and the MCP server.

/// A number in decimal, `0x` hex, or hex with an `h` suffix.
pub fn parse_number(text: &str) -> Option<u32> {
    let t = text.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if let Some(hex) = t.strip_suffix('h').or_else(|| t.strip_suffix('H')) {
        return u32::from_str_radix(hex, 16).ok();
    }
    t.parse().ok()
}

/// A real-mode address `SEG:OFF`, both parts in hex (`F000:FFF5`).
pub fn parse_address(text: &str) -> Option<(u16, u16)> {
    let (seg, off) = text.trim().split_once(':')?;
    let part = |p: &str| {
        let p = p.trim();
        let p = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")).unwrap_or(p);
        u16::from_str_radix(p, 16).ok()
    };
    Some((part(seg)?, part(off)?))
}

/// Bytes from hex text; spaces, commas and `0x` prefixes are ignored.
pub fn parse_hex(text: &str) -> Option<Vec<u8>> {
    let digits: String = text
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|tok| tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")).unwrap_or(tok))
        .collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(digits.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Classic 16-bytes-per-line dump with an ASCII column.
pub fn hexdump(seg: u16, off: u16, data: &[u8]) -> String {
    let mut out = String::new();
    for (i, row) in data.chunks(16).enumerate() {
        let at = off.wrapping_add((i * 16) as u16);
        let hex: Vec<String> = row.iter().map(|b| format!("{b:02X}")).collect();
        let ascii: String = row
            .iter()
            .map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '.' })
            .collect();
        out.push_str(&format!("{seg:04X}:{at:04X}  {:<47}  {ascii}\n", hex.join(" ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(parse_number("1016"), Some(1016));
        assert_eq!(parse_number("0x3F8"), Some(0x3F8));
        assert_eq!(parse_number("3F8h"), Some(0x3F8));
        assert_eq!(parse_number("zz"), None);
    }

    #[test]
    fn addresses() {
        assert_eq!(parse_address("F000:FFF5"), Some((0xF000, 0xFFF5)));
        assert_eq!(parse_address("0xb800:0"), Some((0xB800, 0)));
        assert_eq!(parse_address("B800"), None);
        assert_eq!(parse_address("12345:0"), None);
    }

    #[test]
    fn hex_bytes() {
        assert_eq!(parse_hex("B8 00 4C CD 21"), Some(vec![0xB8, 0x00, 0x4C, 0xCD, 0x21]));
        assert_eq!(parse_hex("0xB8,0x00"), Some(vec![0xB8, 0x00]));
        assert_eq!(parse_hex("b8004c"), Some(vec![0xB8, 0x00, 0x4C]));
        assert_eq!(parse_hex("b80"), None);
        assert_eq!(parse_hex("xyz1"), None);
    }

    #[test]
    fn dump_format() {
        let d = hexdump(0xF000, 0xFFF5, b"07/17/25");
        assert!(d.starts_with("F000:FFF5  30 37 2F 31 37 2F 32 35"));
        assert!(d.trim_end().ends_with("07/17/25"));
    }
}
