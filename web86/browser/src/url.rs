//! Compact `#![no_std]` URL parser, RFC 3986 relative resolver, formatter, and percent-encoder.

use crate::util::{
    append_byte, append_bytes, append_u32, copy_lower_truncated, copy_truncated, find_byte,
    hex_char_upper, is_ascii_alnum, is_ascii_alpha, is_ascii_digit, parse_u16_dec, rfind_byte,
    split_once_byte, starts_with_ignore_ascii_case, trim_ascii,
};

pub const MAX_HOST_LEN: usize = 96;
pub const MAX_PATH_LEN: usize = 192;
pub const MAX_FRAG_LEN: usize = 48;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Scheme {
    Http,
    Https,
    Gopher,
    Gemini,
    File,
    About,
}

impl Scheme {
    #[inline]
    pub const fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
            Scheme::Gopher => 70,
            Scheme::Gemini => 1965,
            Scheme::File | Scheme::About => 0,
        }
    }

    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Scheme::Http => b"http",
            Scheme::Https => b"https",
            Scheme::Gopher => b"gopher",
            Scheme::Gemini => b"gemini",
            Scheme::File => b"file",
            Scheme::About => b"about",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Url {
    pub scheme: Scheme,
    pub host: [u8; MAX_HOST_LEN],
    pub host_len: u8,
    pub port: u16,
    pub path: [u8; MAX_PATH_LEN],
    pub path_len: u8,
    pub fragment: [u8; MAX_FRAG_LEN],
    pub fragment_len: u8,
}

impl Url {
    pub const fn empty() -> Self {
        Self {
            scheme: Scheme::Http,
            host: [0; MAX_HOST_LEN],
            host_len: 0,
            port: 0,
            path: [0; MAX_PATH_LEN],
            path_len: 0,
            fragment: [0; MAX_FRAG_LEN],
            fragment_len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.scheme = Scheme::Http;
        self.host_len = 0;
        self.port = 0;
        self.path_len = 0;
        self.fragment_len = 0;
    }

    #[inline]
    pub fn host(&self) -> &[u8] {
        &self.host[..(self.host_len as usize).min(MAX_HOST_LEN)]
    }
    #[inline]
    pub fn path(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(MAX_PATH_LEN)]
    }
    #[inline]
    pub fn fragment(&self) -> &[u8] {
        &self.fragment[..(self.fragment_len as usize).min(MAX_FRAG_LEN)]
    }
    #[inline]
    pub fn is_default_port(&self) -> bool {
        self.port == self.scheme.default_port()
    }

    pub fn parse(input: &[u8]) -> Option<Url> {
        let mut out = Url::empty();
        Self::parse_into(input, &mut out).then_some(out)
    }

    #[inline(never)]
    pub fn parse_into(input: &[u8], out: &mut Url) -> bool {
        out.clear();
        let s = trim_ascii(input);
        if s.is_empty() || s.iter().any(|&b| b < 0x21 || b == 0x7F) {
            return false;
        }
        const PREFIXES: &[(&[u8], Scheme)] = &[
            (b"http://", Scheme::Http),
            (b"https://", Scheme::Https),
            (b"gopher://", Scheme::Gopher),
            (b"gemini://", Scheme::Gemini),
            (b"file://", Scheme::File),
            (b"about:", Scheme::About),
        ];
        for &(pfx, scheme) in PREFIXES {
            if starts_with_ignore_ascii_case(s, pfx) {
                let rest = &s[pfx.len()..];
                if matches!(scheme, Scheme::About | Scheme::File) {
                    out.scheme = scheme;
                    let (main, frag) = split_once_byte(rest, b'#');
                    out.fragment_len = copy_truncated(&mut out.fragment, frag) as u8;
                    if scheme == Scheme::File {
                        if let Some(sl) = find_byte(main, b'/') {
                            out.host_len = copy_lower_truncated(&mut out.host, &main[..sl]) as u8;
                            out.path_len = copy_truncated(&mut out.path, &main[sl..]) as u8;
                            return out.path_len > 0;
                        }
                    }
                    out.path_len = copy_truncated(&mut out.path, main) as u8;
                    return out.path_len > 0;
                }
                return parse_net_url_into(scheme, rest, out);
            }
        }
        // Reject unknown schemes (like ftp://, mailto:, javascript:), allow bare host[:port][/path]
        if let Some(colon) = find_byte(s, b':') {
            let before = &s[..colon];
            if !before.iter().any(|&b| matches!(b, b'/' | b'?' | b'#')) {
                let after = &s[colon + 1..];
                let port_end = after
                    .iter()
                    .position(|&b| matches!(b, b'/' | b'?' | b'#'))
                    .unwrap_or(after.len());
                if port_end == 0 || !after[..port_end].iter().all(|&b| is_ascii_digit(b)) {
                    return false;
                }
            }
        }
        parse_net_url_into(Scheme::Http, s, out)
    }

    pub fn resolve_relative(&self, rel: &[u8]) -> Option<Url> {
        let mut out = Url::empty();
        self.resolve_relative_into(rel, &mut out).then_some(out)
    }

    #[inline(never)]
    pub fn resolve_relative_into(&self, rel: &[u8], out: &mut Url) -> bool {
        let r = trim_ascii(rel);
        if r.is_empty() {
            copy_url(self, out);
            return true;
        }
        if r[0] == b'#' {
            copy_url(self, out);
            out.fragment_len = copy_truncated(&mut out.fragment, &r[1..]) as u8;
            return true;
        }
        if r.starts_with(b"//") {
            let sc = match self.scheme {
                Scheme::Http | Scheme::Https | Scheme::Gopher | Scheme::Gemini => self.scheme,
                _ => Scheme::Http,
            };
            return parse_net_url_into(sc, &r[2..], out);
        }
        if has_scheme_prefix(r) {
            return Self::parse_into(r, out);
        }
        if self.scheme == Scheme::About {
            return false;
        }
        copy_url(self, out);
        let (main, frag) = split_once_byte(r, b'#');
        out.fragment_len = copy_truncated(&mut out.fragment, frag) as u8;
        if main.is_empty() {
            return true;
        }
        if main[0] == b'?' {
            let mut pos = copy_truncated(&mut out.path, split_once_byte(self.path(), b'?').0);
            append_bytes(&mut out.path, &mut pos, main);
            out.path_len = pos as u8;
            return true;
        }
        let (rel_p, rel_q) = split_query(main);
        let mut joined = [0u8; 256];
        let mut jlen = 0;
        if rel_p[0] == b'/' {
            append_bytes(&mut joined, &mut jlen, rel_p);
        } else {
            let base_no_q = split_once_byte(self.path(), b'?').0;
            if let Some(sl) = rfind_byte(base_no_q, b'/') {
                append_bytes(&mut joined, &mut jlen, &base_no_q[..=sl]);
            } else {
                append_byte(&mut joined, &mut jlen, b'/');
            }
            append_bytes(&mut joined, &mut jlen, rel_p);
        }
        let mut pos = normalize_path(&joined[..jlen], &mut out.path);
        append_bytes(&mut out.path, &mut pos, rel_q);
        out.path_len = pos as u8;
        true
    }

    #[inline(never)]
    pub fn format(&self, out: &mut [u8]) -> usize {
        let mut pos = 0;
        append_bytes(out, &mut pos, self.scheme.as_bytes());
        append_bytes(
            out,
            &mut pos,
            if self.scheme == Scheme::About {
                b":"
            } else {
                b"://"
            },
        );
        if self.scheme != Scheme::About {
            append_bytes(out, &mut pos, self.host());
            if !self.is_default_port() && self.port != 0 {
                append_byte(out, &mut pos, b':');
                append_u32(out, &mut pos, self.port as u32);
            }
        }
        append_bytes(out, &mut pos, self.path());
        if self.fragment_len > 0 {
            append_byte(out, &mut pos, b'#');
            append_bytes(out, &mut pos, self.fragment());
        }
        pos
    }
}

fn copy_url(src: &Url, dst: &mut Url) {
    dst.scheme = src.scheme;
    dst.port = src.port;
    dst.host_len = copy_truncated(&mut dst.host, src.host()) as u8;
    dst.path_len = copy_truncated(&mut dst.path, src.path()) as u8;
    dst.fragment_len = copy_truncated(&mut dst.fragment, src.fragment()) as u8;
}

fn split_query(s: &[u8]) -> (&[u8], &[u8]) {
    match find_byte(s, b'?') {
        Some(p) => (&s[..p], &s[p..]),
        None => (s, &[]),
    }
}

fn has_scheme_prefix(s: &[u8]) -> bool {
    if s.is_empty() || !is_ascii_alpha(s[0]) {
        return false;
    }
    for &b in &s[1..] {
        if b == b':' {
            return true;
        }
        if !(is_ascii_alnum(b) || matches!(b, b'+' | b'-' | b'.')) {
            return false;
        }
    }
    false
}

#[inline(never)]
fn parse_net_url_into(scheme: Scheme, rest: &[u8], out: &mut Url) -> bool {
    out.scheme = scheme;
    out.port = scheme.default_port();
    let (main, frag) = split_once_byte(rest, b'#');
    out.fragment_len = copy_truncated(&mut out.fragment, frag) as u8;

    let auth_end = main
        .iter()
        .position(|&b| b == b'/' || b == b'?')
        .unwrap_or(main.len());
    let mut auth = &main[..auth_end];
    let path_part = &main[auth_end..];
    if let Some(at) = find_byte(auth, b'@') {
        auth = &auth[at + 1..];
    }
    let (host_part, port_part) = split_once_byte(auth, b':');
    if host_part.is_empty()
        || host_part.len() > MAX_HOST_LEN
        || host_part
            .iter()
            .any(|&b| b <= 0x20 || b == b'/' || b == b'\\')
    {
        return false;
    }
    if find_byte(auth, b':').is_some() {
        match parse_u16_dec(port_part) {
            Some(p) if p > 0 => out.port = p,
            _ => return false,
        }
    }
    out.host_len = copy_lower_truncated(&mut out.host, host_part) as u8;

    if path_part.is_empty() {
        out.path[0] = b'/';
        out.path_len = 1;
    } else if path_part[0] == b'?' {
        let mut pos = 0;
        append_byte(&mut out.path, &mut pos, b'/');
        append_bytes(&mut out.path, &mut pos, path_part);
        out.path_len = pos as u8;
    } else {
        let (p_only, q_only) = split_query(path_part);
        let mut pos = normalize_path(p_only, &mut out.path);
        append_bytes(&mut out.path, &mut pos, q_only);
        out.path_len = pos as u8;
    }
    true
}

#[inline(never)]
fn normalize_path(src: &[u8], dst: &mut [u8]) -> usize {
    if dst.is_empty() {
        return 0;
    }
    dst[0] = b'/';
    let mut out_len = 1usize;
    let mut segs = [0u8; 32];
    let mut nseg = 0usize;
    let mut i = usize::from(src.first() == Some(&b'/'));

    while i < src.len() {
        let start = i;
        while i < src.len() && src[i] != b'/' {
            i += 1;
        }
        let seg = &src[start..i];
        let slash = i < src.len();
        if slash {
            i += 1;
        }
        if seg == b"." {
            continue;
        } else if seg == b".." {
            if nseg > 0 {
                nseg -= 1;
                out_len = segs[nseg] as usize;
            } else {
                out_len = 1;
            }
        } else {
            if nseg < segs.len() && out_len <= 255 {
                segs[nseg] = out_len as u8;
                nseg += 1;
            }
            append_bytes(dst, &mut out_len, seg);
            if slash {
                append_byte(dst, &mut out_len, b'/');
            }
        }
    }
    out_len
}

pub fn percent_encode(src: &[u8], dst: &mut [u8]) -> usize {
    encode_impl(src, dst, false)
}
pub fn form_urlencode(src: &[u8], dst: &mut [u8]) -> usize {
    encode_impl(src, dst, true)
}

#[inline(never)]
fn encode_impl(src: &[u8], dst: &mut [u8], plus_space: bool) -> usize {
    let mut pos = 0;
    for &b in src {
        if is_ascii_alnum(b) || matches!(b, b'-' | b'_' | b'.' | b'~') {
            append_byte(dst, &mut pos, b);
        } else if plus_space && b == b' ' {
            append_byte(dst, &mut pos, b'+');
        } else if pos + 3 <= dst.len() {
            append_bytes(
                dst,
                &mut pos,
                &[b'%', hex_char_upper(b >> 4), hex_char_upper(b & 0x0F)],
            );
        } else {
            break;
        }
    }
    pos
}
