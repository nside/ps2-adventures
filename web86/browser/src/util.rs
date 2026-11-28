//! Minimal `#![no_std]` ASCII, integer, UTF-8, and slice helpers (zero `core::fmt`).

#[inline]
pub const fn to_ascii_lower(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}
#[inline]
pub const fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C)
}
#[inline]
pub const fn is_ascii_alpha(b: u8) -> bool {
    (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z')
}
#[inline]
pub const fn is_ascii_digit(b: u8) -> bool {
    b >= b'0' && b <= b'9'
}
#[inline]
pub const fn is_ascii_alnum(b: u8) -> bool {
    is_ascii_alpha(b) || is_ascii_digit(b)
}

#[inline(never)]
pub fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (x, y) in a.iter().zip(b.iter()) {
        if to_ascii_lower(*x) != to_ascii_lower(*y) {
            return false;
        }
    }
    true
}

pub fn starts_with_ignore_ascii_case(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && eq_ignore_ascii_case(&hay[..needle.len()], needle)
}

#[inline(never)]
pub fn find_byte(hay: &[u8], b: u8) -> Option<usize> {
    hay.iter().position(|&x| x == b)
}

pub fn rfind_byte(hay: &[u8], b: u8) -> Option<usize> {
    hay.iter().rposition(|&x| x == b)
}

#[inline(never)]
pub fn split_once_byte(s: &[u8], delim: u8) -> (&[u8], &[u8]) {
    match find_byte(s, delim) {
        Some(p) => (&s[..p], &s[p + 1..]),
        None => (s, &[]),
    }
}

pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    find_sub_impl(hay, needle, false)
}

pub fn find_subslice_icase(hay: &[u8], needle: &[u8]) -> Option<usize> {
    find_sub_impl(hay, needle, true)
}

#[inline(never)]
fn find_sub_impl(hay: &[u8], needle: &[u8], icase: bool) -> Option<usize> {
    let nl = needle.len();
    if nl == 0 {
        return Some(0);
    }
    if hay.len() < nl {
        return None;
    }
    for i in 0..=hay.len() - nl {
        let ok = if icase {
            eq_ignore_ascii_case(&hay[i..i + nl], needle)
        } else {
            &hay[i..i + nl] == needle
        };
        if ok {
            return Some(i);
        }
    }
    None
}

#[inline(never)]
pub fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&b, r)) = s.split_first() {
        if is_ascii_ws(b) {
            s = r;
        } else {
            break;
        }
    }
    while let Some((&b, r)) = s.split_last() {
        if is_ascii_ws(b) {
            s = r;
        } else {
            break;
        }
    }
    s
}

pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline(never)]
pub fn parse_u32_radix(s: &[u8], radix: u32) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in s {
        let d = hex_nibble(b)? as u32;
        if d >= radix {
            return None;
        }
        val = val.checked_mul(radix)?.checked_add(d)?;
    }
    Some(val)
}

pub fn parse_u32_dec(s: &[u8]) -> Option<u32> {
    parse_u32_radix(s, 10)
}
pub fn parse_u16_dec(s: &[u8]) -> Option<u16> {
    let v = parse_u32_radix(s, 10)?;
    (v <= u16::MAX as u32).then_some(v as u16)
}
pub fn parse_u32_hex(s: &[u8]) -> Option<u32> {
    parse_u32_radix(s, 16)
}

#[inline]
pub fn hex_char_upper(nibble: u8) -> u8 {
    let n = nibble & 0x0F;
    if n < 10 {
        b'0' + n
    } else {
        b'A' + (n - 10)
    }
}

#[inline(never)]
pub fn fmt_u32(mut val: u32, out: &mut [u8]) -> usize {
    let mut tmp = [0u8; 10];
    let mut n = 0;
    loop {
        tmp[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
        if val == 0 {
            break;
        }
    }
    let count = n.min(out.len());
    for (i, slot) in out[..count].iter_mut().enumerate() {
        *slot = tmp[n - 1 - i];
    }
    count
}

pub fn fmt_u16(val: u16, out: &mut [u8]) -> usize {
    fmt_u32(val as u32, out)
}

#[inline(never)]
pub fn copy_truncated(dst: &mut [u8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

#[inline(never)]
pub fn copy_lower_truncated(dst: &mut [u8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    for (d, &s) in dst[..n].iter_mut().zip(src[..n].iter()) {
        *d = to_ascii_lower(s);
    }
    n
}

pub fn append_byte(dst: &mut [u8], pos: &mut usize, b: u8) {
    append_bytes(dst, pos, &[b]);
}

#[inline(never)]
pub fn append_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = dst.len().saturating_sub(*pos);
    let n = src.len().min(avail);
    if n > 0 {
        dst[*pos..*pos + n].copy_from_slice(&src[..n]);
        *pos += n;
    }
}

#[inline(never)]
pub fn append_u32(dst: &mut [u8], pos: &mut usize, val: u32) {
    let mut tmp = [0u8; 10];
    let n = fmt_u32(val, &mut tmp);
    append_bytes(dst, pos, &tmp[..n]);
}

/// Compact streaming UTF-8 decoder shared by HTML and plain-text renderers.
#[derive(Clone, Copy)]
pub struct Utf8Decoder {
    cp: u32,
    rem: u8,
}

impl Default for Utf8Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Utf8Decoder {
    pub const fn new() -> Self {
        Self { cp: 0, rem: 0 }
    }

    #[inline(never)]
    pub fn feed(&mut self, b: u8) -> Option<u32> {
        if self.rem > 0 {
            if (b & 0xC0) == 0x80 {
                self.cp = (self.cp << 6) | (b & 0x3F) as u32;
                self.rem -= 1;
                return (self.rem == 0).then_some(self.cp);
            }
            self.rem = 0;
        }
        if b < 0x80 {
            Some(b as u32)
        } else {
            let (mask, rem) = if (b & 0xE0) == 0xC0 {
                (0x1F, 1)
            } else if (b & 0xF0) == 0xE0 {
                (0x0F, 2)
            } else if (b & 0xF8) == 0xF0 {
                (0x07, 3)
            } else {
                return None;
            };
            self.cp = (b & mask) as u32;
            self.rem = rem;
            None
        }
    }
}
