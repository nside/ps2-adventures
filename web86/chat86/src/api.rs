//! Pure `#![no_std]` OpenAI-compatible Chat Completions protocol engine for Intel 8086 / ELKS.
//!
//! Zero heap allocation, zero `core::fmt`, designed to run inside a 64 KB 8086 linear segment:
//! - CLI / URL configuration parsing (`--url`, `--host`, `--port`, `--path`, `--http`/`--https`,
//!   `--key`, `--model`, `--system`, `--once`)
//! - `/bootopts` (`DNSIP=` / `GATEWAY=`), `/etc/hosts`, IPv4, and RFC 1035 DNS-over-TCP resolver
//! - Rolling ~4 KB multi-turn conversation history with clean oldest-turn eviction
//! - RFC 8259 JSON request builder with full string escaping (`\"`, `\\`, `\n`, `\r`, `\t`, `\u00XX`)
//! - HTTP/1.1 POST sender + response header parser + `Transfer-Encoding: chunked` / `Content-Length`
//!   / close-delimited body reader
//! - Streaming Server-Sent Events (`data: {...}` / `data: [DONE]`) and non-streaming JSON parser
//!   with full JSON unescaping (`\n`, `\t`, `\"`, `\\`, `\uXXXX` + UTF-16 surrogates -> UTF-8)

use tls86::ByteStream;

pub const MAX_HOST_LEN: usize = 128;
pub const MAX_PATH_LEN: usize = 128;
pub const MAX_KEY_LEN: usize = 128;
pub const MAX_MODEL_LEN: usize = 64;
pub const MAX_SYSTEM_LEN: usize = 512;
pub const MAX_ONCE_LEN: usize = 512;

pub const HISTORY_BYTES: usize = 4096;
pub const HISTORY_MAX_TURNS: usize = 32;
pub const HISTORY_MAX_SINGLE_MSG: usize = 2048;

pub const DNS_CACHE_CAP: usize = 4;
const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;

// ---------------------------------------------------------------------------
// Compact ASCII / byte / integer utilities (zero `core::fmt`)
// ---------------------------------------------------------------------------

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
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
pub const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
pub const fn hex_char_lower(nibble: u8) -> u8 {
    let n = nibble & 0x0F;
    if n < 10 {
        b'0' + n
    } else {
        b'a' + (n - 10)
    }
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

#[inline(never)]
pub fn find_byte(hay: &[u8], needle: u8) -> Option<usize> {
    hay.iter().position(|&b| b == needle)
}

#[inline(never)]
pub fn split_once_byte(s: &[u8], delim: u8) -> (&[u8], &[u8]) {
    match find_byte(s, delim) {
        Some(idx) => (&s[..idx], &s[idx + 1..]),
        None => (s, &[]),
    }
}

#[inline(never)]
pub fn find_subslice_icase(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let nl = needle.len();
    if nl == 0 {
        return Some(0);
    }
    if hay.len() < nl {
        return None;
    }
    for i in 0..=hay.len() - nl {
        if eq_ignore_ascii_case(&hay[i..i + nl], needle) {
            return Some(i);
        }
    }
    None
}

#[inline(never)]
pub fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if is_ascii_ws(b) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if is_ascii_ws(b) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[inline(never)]
pub fn parse_u32_dec(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

pub fn parse_u16_dec(s: &[u8]) -> Option<u16> {
    let v = parse_u32_dec(s)?;
    (v <= u16::MAX as u32).then_some(v as u16)
}

#[inline(never)]
pub fn copy_truncated(dst: &mut [u8], src: &[u8]) -> usize {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    n
}

#[inline(never)]
pub fn append_bytes(dst: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    if src.len() > dst.len().saturating_sub(*pos) {
        return false;
    }
    dst[*pos..*pos + src.len()].copy_from_slice(src);
    *pos += src.len();
    true
}

#[inline]
pub fn append_byte(dst: &mut [u8], pos: &mut usize, b: u8) -> bool {
    if *pos >= dst.len() {
        return false;
    }
    dst[*pos] = b;
    *pos += 1;
    true
}

#[inline(never)]
pub fn append_u32(dst: &mut [u8], pos: &mut usize, mut val: u32) -> bool {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    loop {
        tmp[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
        if val == 0 {
            break;
        }
    }
    if n > dst.len().saturating_sub(*pos) {
        return false;
    }
    for i in 0..n {
        dst[*pos + i] = tmp[n - 1 - i];
    }
    *pos += n;
    true
}

// ---------------------------------------------------------------------------
// IPv4, `/bootopts`, `/etc/hosts`, and RFC 1035 DNS-over-TCP
// ---------------------------------------------------------------------------

/// Parses a strict dotted-quad IPv4 address (e.g. `10.0.2.2`).
#[inline(never)]
pub fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut rem = trim_ascii(s);
    let mut out = [0u8; 4];
    for (idx, slot) in out.iter_mut().enumerate() {
        let tok = if idx < 3 {
            let (a, b) = split_once_byte(rem, b'.');
            if b.is_empty() && a.len() == rem.len() {
                return None;
            }
            rem = b;
            a
        } else {
            rem
        };
        if tok.is_empty() || tok.len() > 3 {
            return None;
        }
        let v = parse_u16_dec(tok)?;
        if v > 255 {
            return None;
        }
        *slot = v as u8;
    }
    Some(out)
}

/// Parses an ELKS `/bootopts` file for `DNSIP=<ip>` (preferred) or `GATEWAY=<ip>` fallback.
/// Ignores `#` comments and blank lines.
#[inline(never)]
pub fn parse_bootopts_dns(contents: &[u8]) -> Option<[u8; 4]> {
    let mut dns_ip: Option<[u8; 4]> = None;
    let mut gw_ip: Option<[u8; 4]> = None;
    for raw_line in contents.split(|&b| b == b'\n') {
        let line = trim_ascii(split_once_byte(raw_line, b'#').0);
        if line.is_empty() {
            continue;
        }
        // Handle both one-entry-per-line and whitespace-separated `KEY=VAL` tokens.
        for tok in line.split(|&b| b == b' ' || b == b'\t' || b == b'\r') {
            if tok.is_empty() {
                continue;
            }
            let (k, v) = split_once_byte(tok, b'=');
            if k.len() == tok.len() {
                continue;
            }
            if eq_ignore_ascii_case(k, b"DNSIP") {
                if let Some(ip) = parse_ipv4(v) {
                    dns_ip = Some(ip);
                }
            } else if eq_ignore_ascii_case(k, b"GATEWAY") {
                if let Some(ip) = parse_ipv4(v) {
                    gw_ip = Some(ip);
                }
            }
        }
    }
    dns_ip.or(gw_ip)
}

/// Scans an `/etc/hosts` buffer for `host`.
#[inline(never)]
pub fn lookup_hosts(contents: &[u8], host: &[u8]) -> Option<[u8; 4]> {
    if host.is_empty() {
        return None;
    }
    for raw_line in contents.split(|&b| b == b'\n') {
        let line = trim_ascii(split_once_byte(raw_line, b'#').0);
        let mut i = 0usize;
        while i < line.len() && !is_ascii_ws(line[i]) {
            i += 1;
        }
        let Some(ip) = parse_ipv4(&line[..i]) else {
            continue;
        };
        while i < line.len() {
            while i < line.len() && is_ascii_ws(line[i]) {
                i += 1;
            }
            let start = i;
            while i < line.len() && !is_ascii_ws(line[i]) {
                i += 1;
            }
            if i > start && eq_ignore_ascii_case(&line[start..i], host) {
                return Some(ip);
            }
        }
    }
    None
}

/// Builds a 2-byte length-prefixed RFC 1035 DNS-over-TCP A/IN query.
#[inline(never)]
pub fn build_tcp_dns_query(host: &[u8], id: u16, out: &mut [u8]) -> Option<usize> {
    let mut h = trim_ascii(host);
    if h.last() == Some(&b'.') {
        h = &h[..h.len() - 1];
    }
    let needed = 2 + 12 + h.len() + 2 + 4;
    if h.is_empty() || h.len() > 253 || out.len() < needed {
        return None;
    }
    out[2..14].fill(0);
    out[2] = (id >> 8) as u8;
    out[3] = id as u8;
    out[4] = 0x01; // RD=1
    out[7] = 0x01; // QDCOUNT=1

    let mut pos = 14usize;
    for label in h.split(|&b| b == b'.') {
        let n = label.len();
        if n == 0 || n > 63 || pos + 1 + n >= out.len() {
            return None;
        }
        out[pos] = n as u8;
        pos += 1;
        out[pos..pos + n].copy_from_slice(label);
        pos += n;
    }
    if pos + 5 > out.len() {
        return None;
    }
    out[pos..pos + 5].copy_from_slice(&[0, 0, 1, 0, 1]);
    pos += 5;
    let mlen = (pos - 2) as u16;
    out[0] = (mlen >> 8) as u8;
    out[1] = mlen as u8;
    Some(pos)
}

#[inline(never)]
fn skip_dns_name(msg: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..128 {
        let b = *msg.get(off)?;
        if b == 0 {
            return Some(off + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return (off + 2 <= msg.len()).then_some(off + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        off += 1 + b as usize;
        if off > msg.len() {
            return None;
        }
    }
    None
}

/// Parses a length-prefixed RFC 1035 DNS-over-TCP response message and extracts the first A record.
#[inline(never)]
pub fn parse_tcp_dns_response(pkt: &[u8]) -> Option<[u8; 4]> {
    if pkt.len() < 14 {
        return None;
    }
    let mlen = u16::from_be_bytes([pkt[0], pkt[1]]) as usize;
    if mlen < 12 || 2 + mlen > pkt.len() {
        return None;
    }
    let msg = &pkt[2..2 + mlen];
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_dns_name(msg, off)? + 4;
        if off > msg.len() {
            return None;
        }
    }
    for _ in 0..an {
        off = skip_dns_name(msg, off)?;
        if off + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rclass = u16::from_be_bytes([msg[off + 2], msg[off + 3]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return None;
        }
        if rtype == DNS_TYPE_A && rclass == DNS_CLASS_IN && rdlen == 4 {
            return Some([msg[off], msg[off + 1], msg[off + 2], msg[off + 3]]);
        }
        off += rdlen;
    }
    None
}

#[inline(never)]
fn read_exact_stream(stream: &mut dyn ByteStream, mut dst: &mut [u8]) -> Result<(), i32> {
    while !dst.is_empty() {
        let n = stream.read(dst)?;
        if n == 0 {
            return Err(-4);
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

/// Resolves `host` via RFC 1035 DNS-over-TCP using caller-provided scratch buffer `pkt` (>= 514 B).
#[inline(never)]
pub fn resolve_via_tcp(
    stream: &mut dyn ByteStream,
    host: &[u8],
    txid: u16,
    pkt: &mut [u8],
) -> Result<[u8; 4], i32> {
    if pkt.len() < 514 {
        return Err(-1);
    }
    let qlen = build_tcp_dns_query(host, txid, pkt).ok_or(-1)?;
    stream.write_all(&pkt[..qlen])?;
    read_exact_stream(stream, &mut pkt[..2])?;
    let rlen = u16::from_be_bytes([pkt[0], pkt[1]]) as usize;
    if rlen < 12 || 2 + rlen > pkt.len() {
        return Err(-2);
    }
    read_exact_stream(stream, &mut pkt[2..2 + rlen])?;
    parse_tcp_dns_response(&pkt[..2 + rlen]).ok_or(-3)
}

#[derive(Clone, Copy)]
struct DnsCacheEntry {
    host: [u8; MAX_HOST_LEN],
    host_len: u8,
    ip: [u8; 4],
    valid: bool,
}

impl DnsCacheEntry {
    const fn empty() -> Self {
        Self {
            host: [0; MAX_HOST_LEN],
            host_len: 0,
            ip: [0; 4],
            valid: false,
        }
    }
}

/// Compact 4-entry DNS cache stored in static `.bss`.
pub struct DnsCache {
    entries: [DnsCacheEntry; DNS_CACHE_CAP],
    next_slot: usize,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    pub const fn new() -> Self {
        Self {
            entries: [DnsCacheEntry::empty(); DNS_CACHE_CAP],
            next_slot: 0,
        }
    }

    #[inline(never)]
    pub fn lookup(&self, host: &[u8]) -> Option<[u8; 4]> {
        for e in &self.entries {
            if e.valid
                && eq_ignore_ascii_case(&e.host[..(e.host_len as usize).min(MAX_HOST_LEN)], host)
            {
                return Some(e.ip);
            }
        }
        None
    }

    #[inline(never)]
    pub fn insert(&mut self, host: &[u8], ip: [u8; 4]) {
        if host.is_empty() || host.len() > MAX_HOST_LEN {
            return;
        }
        for e in &mut self.entries {
            if e.valid
                && eq_ignore_ascii_case(&e.host[..(e.host_len as usize).min(MAX_HOST_LEN)], host)
            {
                e.ip = ip;
                return;
            }
        }
        let slot = self.next_slot % DNS_CACHE_CAP;
        self.next_slot = self.next_slot.wrapping_add(1);
        let e = &mut self.entries[slot];
        e.host_len = copy_truncated(&mut e.host, host) as u8;
        e.ip = ip;
        e.valid = true;
    }
}

// ---------------------------------------------------------------------------
// CLI Configuration & URL Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum ArgError {
    MissingValue,
    InvalidUrl,
    InvalidPort,
    UnknownFlag,
    HelpRequested,
}

/// Pending CLI flag awaiting its value in the next argv token.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum PendingFlag {
    None,
    Url,
    Host,
    Port,
    Path,
    Key,
    Model,
    System,
    Once,
}

/// Complete runtime configuration for `chat86` (lives in static `.bss`).
pub struct Config {
    pub https: bool,
    pub port: u16,
    port_explicit: bool,
    pub host: [u8; MAX_HOST_LEN],
    pub host_len: usize,
    pub path: [u8; MAX_PATH_LEN],
    pub path_len: usize,
    pub key: [u8; MAX_KEY_LEN],
    pub key_len: usize,
    pub model: [u8; MAX_MODEL_LEN],
    pub model_len: usize,
    pub system: [u8; MAX_SYSTEM_LEN],
    pub system_len: usize,
    pub once: [u8; MAX_ONCE_LEN],
    pub once_len: usize,
    pub has_once: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl Config {
    pub const fn new() -> Self {
        Self {
            https: true,
            port: 443,
            port_explicit: false,
            host: [0; MAX_HOST_LEN],
            host_len: 0,
            path: [0; MAX_PATH_LEN],
            path_len: 0,
            key: [0; MAX_KEY_LEN],
            key_len: 0,
            model: [0; MAX_MODEL_LEN],
            model_len: 0,
            system: [0; MAX_SYSTEM_LEN],
            system_len: 0,
            once: [0; MAX_ONCE_LEN],
            once_len: 0,
            has_once: false,
        }
    }

    /// Initializes defaults (`https://api.openai.com/v1/chat/completions`, model `gpt-4o-mini`).
    #[inline(never)]
    pub fn reset_defaults(&mut self) {
        self.https = true;
        self.port = 443;
        self.port_explicit = false;
        self.host_len = copy_truncated(&mut self.host, b"api.openai.com");
        self.path_len = copy_truncated(&mut self.path, b"/v1/chat/completions");
        self.key_len = 0;
        self.model_len = copy_truncated(&mut self.model, b"gpt-4o-mini");
        self.system_len = 0;
        self.once_len = 0;
        self.has_once = false;
    }

    pub fn host(&self) -> &[u8] {
        &self.host[..self.host_len.min(MAX_HOST_LEN)]
    }

    pub fn path(&self) -> &[u8] {
        if self.path_len == 0 {
            b"/"
        } else {
            &self.path[..self.path_len.min(MAX_PATH_LEN)]
        }
    }

    pub fn key(&self) -> &[u8] {
        &self.key[..self.key_len.min(MAX_KEY_LEN)]
    }

    pub fn model(&self) -> &[u8] {
        &self.model[..self.model_len.min(MAX_MODEL_LEN)]
    }

    pub fn system(&self) -> &[u8] {
        &self.system[..self.system_len.min(MAX_SYSTEM_LEN)]
    }

    pub fn once_prompt(&self) -> Option<&[u8]> {
        self.has_once
            .then(|| &self.once[..self.once_len.min(MAX_ONCE_LEN)])
    }

    pub fn is_default_port(&self) -> bool {
        (self.https && self.port == 443) || (!self.https && self.port == 80)
    }

    pub fn set_key(&mut self, v: &[u8]) {
        self.key_len = copy_truncated(&mut self.key, v);
    }

    pub fn set_model(&mut self, v: &[u8]) {
        let t = trim_ascii(v);
        if !t.is_empty() {
            self.model_len = copy_truncated(&mut self.model, t);
        }
    }

    /// Parses `http://host[:port][/path]` or `https://host[:port][/path]` into `self`.
    #[inline(never)]
    pub fn apply_url(&mut self, raw: &[u8]) -> Result<(), ArgError> {
        let s = trim_ascii(raw);
        let (is_https, rest) = if s.len() >= 8 && eq_ignore_ascii_case(&s[..8], b"https://") {
            (true, &s[8..])
        } else if s.len() >= 7 && eq_ignore_ascii_case(&s[..7], b"http://") {
            (false, &s[7..])
        } else {
            return Err(ArgError::InvalidUrl);
        };
        let (authority, path_part) = match find_byte(rest, b'/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, b"/".as_slice()),
        };
        if authority.is_empty() {
            return Err(ArgError::InvalidUrl);
        }
        let (host, port, explicit_port) = match find_byte(authority, b':') {
            Some(c) => {
                let h = &authority[..c];
                let p = parse_u16_dec(&authority[c + 1..]).ok_or(ArgError::InvalidPort)?;
                if h.is_empty() || p == 0 {
                    return Err(ArgError::InvalidUrl);
                }
                (h, p, true)
            }
            None => (authority, if is_https { 443 } else { 80 }, false),
        };
        if host.len() > MAX_HOST_LEN || path_part.len() > MAX_PATH_LEN {
            return Err(ArgError::InvalidUrl);
        }
        self.https = is_https;
        self.port = port;
        self.port_explicit = explicit_port;
        self.host_len = copy_truncated(&mut self.host, host);
        self.path_len = copy_truncated(&mut self.path, path_part);
        Ok(())
    }

    #[inline(never)]
    fn apply_flag_value(&mut self, flag: PendingFlag, val: &[u8]) -> Result<(), ArgError> {
        match flag {
            PendingFlag::None => Ok(()),
            PendingFlag::Url => self.apply_url(val),
            PendingFlag::Host => {
                if val.is_empty() || val.len() > MAX_HOST_LEN {
                    return Err(ArgError::InvalidUrl);
                }
                self.host_len = copy_truncated(&mut self.host, val);
                Ok(())
            }
            PendingFlag::Port => {
                let p = parse_u16_dec(val).ok_or(ArgError::InvalidPort)?;
                if p == 0 {
                    return Err(ArgError::InvalidPort);
                }
                self.port = p;
                self.port_explicit = true;
                Ok(())
            }
            PendingFlag::Path => {
                if val.is_empty() || val.len() > MAX_PATH_LEN {
                    return Err(ArgError::InvalidUrl);
                }
                if val[0] == b'/' {
                    self.path_len = copy_truncated(&mut self.path, val);
                } else {
                    self.path[0] = b'/';
                    self.path_len = 1 + copy_truncated(&mut self.path[1..], val);
                }
                Ok(())
            }
            PendingFlag::Key => {
                self.set_key(val);
                Ok(())
            }
            PendingFlag::Model => {
                self.set_model(val);
                Ok(())
            }
            PendingFlag::System => {
                self.system_len = copy_truncated(&mut self.system, val);
                Ok(())
            }
            PendingFlag::Once => {
                self.once_len = copy_truncated(&mut self.once, val);
                self.has_once = true;
                Ok(())
            }
        }
    }

    /// Feeds one argv token into the streaming CLI argument parser.
    #[inline(never)]
    pub fn feed_arg(&mut self, pending: &mut PendingFlag, arg: &[u8]) -> Result<(), ArgError> {
        if *pending != PendingFlag::None {
            let f = *pending;
            *pending = PendingFlag::None;
            return self.apply_flag_value(f, arg);
        }

        // Handle `--flag=value` syntax as well as `--flag value`.
        let (flag, inline) = if arg.len() > 2 && arg[0] == b'-' && arg[1] == b'-' {
            match find_byte(arg, b'=') {
                Some(eq) => (&arg[..eq], Some(&arg[eq + 1..])),
                None => (arg, None),
            }
        } else {
            (arg, None)
        };

        let next = match flag {
            b"-h" | b"--help" => return Err(ArgError::HelpRequested),
            b"--http" => {
                self.https = false;
                if !self.port_explicit {
                    self.port = 80;
                }
                return Ok(());
            }
            b"--https" => {
                self.https = true;
                if !self.port_explicit {
                    self.port = 443;
                }
                return Ok(());
            }
            b"--url" => PendingFlag::Url,
            b"--host" => PendingFlag::Host,
            b"--port" => PendingFlag::Port,
            b"--path" => PendingFlag::Path,
            b"--key" | b"-k" => PendingFlag::Key,
            b"--model" | b"-m" => PendingFlag::Model,
            b"--system" | b"-s" => PendingFlag::System,
            b"--once" | b"-o" => PendingFlag::Once,
            _ => return Err(ArgError::UnknownFlag),
        };

        if let Some(v) = inline {
            self.apply_flag_value(next, v)
        } else {
            *pending = next;
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Rolling Multi-Turn Conversation History (~4 KB buffer in static `.bss`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Role {
    User,
    Assistant,
}

impl Role {
    pub const fn as_json_str(self) -> &'static [u8] {
        match self {
            Role::User => b"user",
            Role::Assistant => b"assistant",
        }
    }
}

#[derive(Clone, Copy)]
struct TurnMeta {
    role: Role,
    start: u16,
    len: u16,
}

impl TurnMeta {
    const fn empty() -> Self {
        Self {
            role: Role::User,
            start: 0,
            len: 0,
        }
    }
}

/// Fixed-capacity (~4 KB) rolling conversation history stored in static `.bss`.
///
/// When capacity is exceeded, evicts the oldest turn(s) and compacts remaining bytes so every
/// turn remains a single contiguous slice with zero heap allocation.
pub struct History {
    buf: [u8; HISTORY_BYTES],
    used: usize,
    turns: [TurnMeta; HISTORY_MAX_TURNS],
    count: usize,
}

impl Default for History {
    fn default() -> Self {
        Self::new()
    }
}

impl History {
    pub const fn new() -> Self {
        Self {
            buf: [0; HISTORY_BYTES],
            used: 0,
            turns: [TurnMeta::empty(); HISTORY_MAX_TURNS],
            count: 0,
        }
    }

    pub fn clear(&mut self) {
        self.used = 0;
        self.count = 0;
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn used_bytes(&self) -> usize {
        self.used
    }

    pub fn get(&self, idx: usize) -> Option<(Role, &[u8])> {
        if idx >= self.count {
            return None;
        }
        let m = self.turns[idx];
        let s = m.start as usize;
        let e = s + m.len as usize;
        Some((m.role, &self.buf[s..e]))
    }

    /// Removes the most recent turn (used to roll back an unanswered user prompt on HTTP error).
    pub fn pop_last(&mut self) {
        if self.count == 0 {
            return;
        }
        self.count -= 1;
        self.used = self.turns[self.count].start as usize;
    }

    /// Evicts the oldest turn (and any immediately orphaned assistant reply following an evicted
    /// user turn when more turns remain) and compacts `self.buf`.
    #[inline(never)]
    pub fn evict_oldest(&mut self) -> bool {
        if self.count == 0 {
            return false;
        }
        let drop_n = if self.count >= 2
            && self.turns[0].role == Role::User
            && self.turns[1].role == Role::Assistant
        {
            2
        } else {
            1
        };
        if drop_n >= self.count {
            self.clear();
            return true;
        }
        let shift_start = self.turns[drop_n].start as usize;
        let remaining = self.used.saturating_sub(shift_start);
        if remaining > 0 && shift_start > 0 {
            self.buf.copy_within(shift_start..self.used, 0);
        }
        let new_count = self.count - drop_n;
        for i in 0..new_count {
            let mut m = self.turns[i + drop_n];
            m.start = (m.start as usize - shift_start) as u16;
            self.turns[i] = m;
        }
        self.count = new_count;
        self.used = remaining;
        true
    }

    /// Appends a message to the rolling history, truncating oversized single messages to
    /// `HISTORY_MAX_SINGLE_MSG` and evicting oldest turns as needed to fit.
    #[inline(never)]
    pub fn push(&mut self, role: Role, msg: &[u8]) {
        let take = msg.len().min(HISTORY_MAX_SINGLE_MSG).min(HISTORY_BYTES);
        while self.count >= HISTORY_MAX_TURNS || self.used + take > HISTORY_BYTES {
            if !self.evict_oldest() {
                break;
            }
        }
        let start = self.used;
        self.buf[start..start + take].copy_from_slice(&msg[..take]);
        self.turns[self.count] = TurnMeta {
            role,
            start: start as u16,
            len: take as u16,
        };
        self.used = start + take;
        self.count += 1;
    }
}

// ---------------------------------------------------------------------------
// JSON Escaping & Chat Completions Request Builder
// ---------------------------------------------------------------------------

/// Writes `src` into `dst[*pos..]` with RFC 8259 JSON string escaping (without surrounding quotes).
/// Returns `false` if `dst` ran out of space.
#[inline(never)]
pub fn write_json_escaped(dst: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    for &b in src {
        let ok = match b {
            b'"' => append_bytes(dst, pos, b"\\\""),
            b'\\' => append_bytes(dst, pos, b"\\\\"),
            b'\n' => append_bytes(dst, pos, b"\\n"),
            b'\r' => append_bytes(dst, pos, b"\\r"),
            b'\t' => append_bytes(dst, pos, b"\\t"),
            0x08 => append_bytes(dst, pos, b"\\b"),
            0x0C => append_bytes(dst, pos, b"\\f"),
            0x00..=0x1F => {
                let esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    hex_char_lower(b >> 4),
                    hex_char_lower(b & 0x0F),
                ];
                append_bytes(dst, pos, &esc)
            }
            _ => append_byte(dst, pos, b),
        };
        if !ok {
            return false;
        }
    }
    true
}

#[inline(never)]
fn encode_chat_json_from_idx(
    model: &[u8],
    system: &[u8],
    history: &History,
    start_turn: usize,
    stream: bool,
    out: &mut [u8],
) -> Option<usize> {
    let mut pos = 0usize;
    if !append_bytes(out, &mut pos, b"{\"model\":\"")
        || !write_json_escaped(out, &mut pos, model)
        || !append_bytes(
            out,
            &mut pos,
            if stream {
                b"\",\"stream\":true,\"messages\":["
            } else {
                b"\",\"stream\":false,\"messages\":["
            },
        )
    {
        return None;
    }

    let mut need_comma = false;
    if !system.is_empty() {
        if !append_bytes(out, &mut pos, b"{\"role\":\"system\",\"content\":\"")
            || !write_json_escaped(out, &mut pos, system)
            || !append_bytes(out, &mut pos, b"\"}")
        {
            return None;
        }
        need_comma = true;
    }

    let mut idx = start_turn;
    while idx < history.len() {
        if let Some((role, text)) = history.get(idx) {
            if need_comma && !append_byte(out, &mut pos, b',') {
                return None;
            }
            if !append_bytes(out, &mut pos, b"{\"role\":\"")
                || !append_bytes(out, &mut pos, role.as_json_str())
                || !append_bytes(out, &mut pos, b"\",\"content\":\"")
                || !write_json_escaped(out, &mut pos, text)
                || !append_bytes(out, &mut pos, b"\"}")
            {
                return None;
            }
            need_comma = true;
        }
        idx += 1;
    }

    if !append_bytes(out, &mut pos, b"]}") {
        return None;
    }
    Some(pos)
}

/// Serializes an OpenAI-compatible `/v1/chat/completions` JSON request body into `out`.
///
/// If JSON escaping causes the full history to exceed `out.len()`, older turns are skipped from the
/// front until the request fits as valid JSON.
#[inline(never)]
pub fn build_chat_request_json(cfg: &Config, history: &History, out: &mut [u8]) -> Option<usize> {
    let mut start = 0usize;
    loop {
        if let Some(len) =
            encode_chat_json_from_idx(cfg.model(), cfg.system(), history, start, true, out)
        {
            return Some(len);
        }
        if start + 1 >= history.len() {
            return None;
        }
        // Skip oldest turn (preferring user+assistant pair when available).
        if start + 2 < history.len()
            && matches!(history.get(start), Some((Role::User, _)))
            && matches!(history.get(start + 1), Some((Role::Assistant, _)))
        {
            start += 2;
        } else {
            start += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// JSON String Unescaper & Structural Cursor (Zero Alloc, Bounded Stack Depth)
// ---------------------------------------------------------------------------

#[inline(never)]
fn encode_utf8_scalar(cp: u32, dst: &mut [u8], pos: &mut usize) -> bool {
    if cp < 0x80 {
        append_byte(dst, pos, cp as u8)
    } else if cp < 0x800 {
        append_bytes(
            dst,
            pos,
            &[(0xC0 | (cp >> 6)) as u8, (0x80 | (cp & 0x3F)) as u8],
        )
    } else if cp < 0x10000 {
        append_bytes(
            dst,
            pos,
            &[
                (0xE0 | (cp >> 12)) as u8,
                (0x80 | ((cp >> 6) & 0x3F)) as u8,
                (0x80 | (cp & 0x3F)) as u8,
            ],
        )
    } else if cp <= 0x10FFFF {
        append_bytes(
            dst,
            pos,
            &[
                (0xF0 | (cp >> 18)) as u8,
                (0x80 | ((cp >> 12) & 0x3F)) as u8,
                (0x80 | ((cp >> 6) & 0x3F)) as u8,
                (0x80 | (cp & 0x3F)) as u8,
            ],
        )
    } else {
        append_byte(dst, pos, b'?')
    }
}

fn parse_hex4(s: &[u8]) -> Option<u16> {
    if s.len() < 4 {
        return None;
    }
    let a = hex_nibble(s[0])? as u16;
    let b = hex_nibble(s[1])? as u16;
    let c = hex_nibble(s[2])? as u16;
    let d = hex_nibble(s[3])? as u16;
    Some((a << 12) | (b << 8) | (c << 4) | d)
}

/// Decodes raw JSON string contents (without outer quotes) into UTF-8 bytes inside `out`.
/// Handles `\"`, `\\`, `\/`, `\n`, `\r`, `\t`, `\b`, `\f`, and `\uXXXX` (including UTF-16
/// surrogate pairs).
#[inline(never)]
pub fn unescape_json_bytes(raw: &[u8], out: &mut [u8]) -> usize {
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b != b'\\' {
            if !append_byte(out, &mut pos, b) {
                break;
            }
            i += 1;
            continue;
        }
        i += 1;
        if i >= raw.len() {
            break;
        }
        let esc = raw[i];
        i += 1;
        let ok = match esc {
            b'"' => append_byte(out, &mut pos, b'"'),
            b'\\' => append_byte(out, &mut pos, b'\\'),
            b'/' => append_byte(out, &mut pos, b'/'),
            b'n' => append_byte(out, &mut pos, b'\n'),
            b'r' => append_byte(out, &mut pos, b'\r'),
            b't' => append_byte(out, &mut pos, b'\t'),
            b'b' => append_byte(out, &mut pos, 0x08),
            b'f' => append_byte(out, &mut pos, 0x0C),
            b'u' => {
                if let Some(u1) = parse_hex4(&raw[i..]) {
                    i += 4;
                    let cp = if (0xD800..=0xDBFF).contains(&u1)
                        && i + 6 <= raw.len()
                        && raw[i] == b'\\'
                        && raw[i + 1] == b'u'
                    {
                        if let Some(u2) = parse_hex4(&raw[i + 2..]) {
                            if (0xDC00..=0xDFFF).contains(&u2) {
                                i += 6;
                                0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00))
                            } else {
                                0xFFFD
                            }
                        } else {
                            0xFFFD
                        }
                    } else {
                        u1 as u32
                    };
                    encode_utf8_scalar(cp, out, &mut pos)
                } else {
                    append_byte(out, &mut pos, b'?')
                }
            }
            other => append_byte(out, &mut pos, other),
        };
        if !ok {
            break;
        }
    }
    pos
}

#[derive(Clone, Copy)]
struct JsonCursor<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(src: &'a [u8]) -> Self {
        let mut c = Self { src, pos: 0 };
        c.skip_ws();
        c
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && is_ascii_ws(self.src[self.pos]) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    /// Reads a JSON string token starting at `"` and returns the raw inner bytes (excluding quotes).
    #[inline(never)]
    fn read_raw_string(&mut self) -> Option<&'a [u8]> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'\\' {
                self.pos += 2;
                if self.pos > self.src.len() {
                    return None;
                }
            } else if b == b'"' {
                let slice = &self.src[start..self.pos];
                self.pos += 1;
                return Some(slice);
            } else {
                self.pos += 1;
            }
        }
        None
    }

    /// Skips any JSON value iteratively using a fixed depth counter (zero recursion!).
    #[inline(never)]
    fn skip_value(&mut self) -> bool {
        self.skip_ws();
        let Some(first) = self.peek() else {
            return false;
        };
        match first {
            b'"' => self.read_raw_string().is_some(),
            b'{' | b'[' => {
                let mut depth = 0u16;
                while self.pos < self.src.len() {
                    let b = self.src[self.pos];
                    if b == b'"' {
                        if self.read_raw_string().is_none() {
                            return false;
                        }
                        continue;
                    }
                    self.pos += 1;
                    if b == b'{' || b == b'[' {
                        depth += 1;
                    } else if b == b'}' || b == b']' {
                        if depth == 0 {
                            return false;
                        }
                        depth -= 1;
                        if depth == 0 {
                            return true;
                        }
                    }
                }
                false
            }
            _ => {
                // Number, true, false, null.
                let start = self.pos;
                while self.pos < self.src.len() {
                    let b = self.src[self.pos];
                    if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                        break;
                    }
                    self.pos += 1;
                }
                self.pos > start
            }
        }
    }

    /// Assuming `self` points to `{`, finds `key` at the current object level and returns a cursor
    /// positioned at its value.
    #[inline(never)]
    fn find_field(&self, key: &[u8]) -> Option<JsonCursor<'a>> {
        let mut c = *self;
        c.skip_ws();
        if c.peek() != Some(b'{') {
            return None;
        }
        c.pos += 1;
        loop {
            c.skip_ws();
            if c.peek() == Some(b'}') {
                return None;
            }
            let k = c.read_raw_string()?;
            c.skip_ws();
            if c.peek() != Some(b':') {
                return None;
            }
            c.pos += 1;
            c.skip_ws();
            if k == key {
                return Some(c);
            }
            if !c.skip_value() {
                return None;
            }
            c.skip_ws();
            if c.peek() == Some(b',') {
                c.pos += 1;
            } else {
                return None;
            }
        }
    }

    /// Assuming `self` points to `[`, returns a cursor at element 0.
    #[inline(never)]
    fn first_element(&self) -> Option<JsonCursor<'a>> {
        let mut c = *self;
        c.skip_ws();
        if c.peek() != Some(b'[') {
            return None;
        }
        c.pos += 1;
        c.skip_ws();
        if c.peek() == Some(b']') {
            return None;
        }
        Some(c)
    }
}

/// Extracts raw JSON string content from `choices[0].delta.content` (or fallback `message.content`)
/// in an SSE `data:` JSON object. Returns `None` for null/absent content.
#[inline(never)]
pub fn extract_sse_delta_raw(json: &[u8]) -> Option<&[u8]> {
    let root = JsonCursor::new(json);
    let choice0 = root.find_field(b"choices")?.first_element()?;
    let container = choice0
        .find_field(b"delta")
        .or_else(|| choice0.find_field(b"message"))?;
    let mut content = container.find_field(b"content")?;
    content.read_raw_string()
}

/// Extracts raw JSON string content from `choices[0].message.content` (or `delta.content`)
/// in a non-streaming Chat Completions JSON response.
#[inline(never)]
pub fn extract_chat_message_raw(json: &[u8]) -> Option<&[u8]> {
    let root = JsonCursor::new(json);
    let choice0 = root.find_field(b"choices")?.first_element()?;
    let container = choice0
        .find_field(b"message")
        .or_else(|| choice0.find_field(b"delta"))?;
    let mut content = container.find_field(b"content")?;
    content.read_raw_string()
}

/// Extracts an error message string from an OpenAI-style JSON error object
/// (`{"error":{"message":"..."}}`, `{"error":"..."}`, `{"message":"..."}`, or `{"detail":"..."}`).
#[inline(never)]
pub fn extract_json_error_raw(json: &[u8]) -> Option<&[u8]> {
    let root = JsonCursor::new(json);
    if let Some(mut err_val) = root.find_field(b"error") {
        if err_val.peek() == Some(b'"') {
            return err_val.read_raw_string();
        }
        if let Some(mut msg) = err_val.find_field(b"message") {
            return msg.read_raw_string();
        }
    }
    if let Some(mut msg) = root.find_field(b"message") {
        return msg.read_raw_string();
    }
    if let Some(mut det) = root.find_field(b"detail") {
        return det.read_raw_string();
    }
    None
}

// ---------------------------------------------------------------------------
// Buffered ByteStream, HTTP/1.1 POST Request, Response Head, & Chunked Reader
// ---------------------------------------------------------------------------

/// Streaming buffered reader backed by a caller-provided static slice (reduces syscalls while
/// preserving zero-latency streaming on incoming chunks).
pub struct BufReader<'a, 'b> {
    inner: &'a mut dyn ByteStream,
    buf: &'b mut [u8],
    pos: usize,
    end: usize,
}

impl<'a, 'b> BufReader<'a, 'b> {
    pub fn new(inner: &'a mut dyn ByteStream, buf: &'b mut [u8]) -> Self {
        Self {
            inner,
            buf,
            pos: 0,
            end: 0,
        }
    }

    #[inline(never)]
    pub fn read_byte(&mut self) -> Result<Option<u8>, i32> {
        if self.pos >= self.end {
            let n = self.inner.read(self.buf)?;
            if n == 0 {
                return Ok(None);
            }
            self.pos = 0;
            self.end = n;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }

    #[inline(never)]
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, i32> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos < self.end {
            let avail = self.end - self.pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            return Ok(take);
        }
        self.inner.read(out)
    }
}

/// Sends an HTTP/1.1 `POST` request with JSON body and optional `Authorization: Bearer` header.
#[inline(never)]
pub fn send_chat_http_request(
    stream: &mut dyn ByteStream,
    cfg: &Config,
    json_body: &[u8],
    hdr_scratch: &mut [u8],
) -> Result<(), i32> {
    let mut pos = 0usize;
    let _ = append_bytes(hdr_scratch, &mut pos, b"POST ");
    let _ = append_bytes(hdr_scratch, &mut pos, cfg.path());
    let _ = append_bytes(hdr_scratch, &mut pos, b" HTTP/1.1\r\nHost: ");
    let _ = append_bytes(hdr_scratch, &mut pos, cfg.host());
    if !cfg.is_default_port() && cfg.port != 0 {
        let _ = append_byte(hdr_scratch, &mut pos, b':');
        let _ = append_u32(hdr_scratch, &mut pos, cfg.port as u32);
    }
    let _ = append_bytes(
        hdr_scratch,
        &mut pos,
        b"\r\nUser-Agent: chat86/0.1 (ELKS 8086)\r\n\
          Accept: text/event-stream, application/json\r\n\
          Content-Type: application/json\r\n\
          Connection: close\r\n",
    );
    stream.write_all(&hdr_scratch[..pos])?;

    if !cfg.key().is_empty() {
        pos = 0;
        let _ = append_bytes(hdr_scratch, &mut pos, b"Authorization: Bearer ");
        let _ = append_bytes(hdr_scratch, &mut pos, cfg.key());
        let _ = append_bytes(hdr_scratch, &mut pos, b"\r\n");
        stream.write_all(&hdr_scratch[..pos])?;
    }

    pos = 0;
    let _ = append_bytes(hdr_scratch, &mut pos, b"Content-Length: ");
    let _ = append_u32(hdr_scratch, &mut pos, json_body.len() as u32);
    let _ = append_bytes(hdr_scratch, &mut pos, b"\r\n\r\n");
    stream.write_all(&hdr_scratch[..pos])?;
    stream.write_all(json_body)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum ResponseKind {
    Sse,
    Json,
    Other,
}

#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug))]
pub struct HttpHead {
    pub status: u16,
    pub chunked: bool,
    pub content_len: Option<u32>,
    pub kind: ResponseKind,
}

impl HttpHead {
    pub const fn new() -> Self {
        Self {
            status: 0,
            chunked: false,
            content_len: None,
            kind: ResponseKind::Other,
        }
    }
}

impl Default for HttpHead {
    fn default() -> Self {
        Self::new()
    }
}

#[inline(never)]
fn read_header_line(reader: &mut BufReader<'_, '_>, buf: &mut [u8]) -> Result<usize, i32> {
    let mut len = 0usize;
    for _ in 0..4096 {
        let Some(b) = reader.read_byte()? else {
            break;
        };
        if b == b'\n' {
            break;
        }
        if b != b'\r' && len < buf.len() {
            buf[len] = b;
            len += 1;
        }
    }
    Ok(len)
}

/// Parses HTTP/1.1 response status line and headers using caller-supplied `line_buf`.
#[inline(never)]
pub fn read_http_head(
    reader: &mut BufReader<'_, '_>,
    line_buf: &mut [u8],
) -> Result<HttpHead, i32> {
    let mut head = HttpHead::new();
    let n = read_header_line(reader, line_buf)?;
    if n == 0 {
        return Err(-10);
    }
    let after_sp = trim_ascii(split_once_byte(&line_buf[..n], b' ').1);
    if after_sp.len() < 3 {
        return Err(-11);
    }
    head.status = parse_u16_dec(&after_sp[..3]).ok_or(-11)?;

    for _ in 0..128 {
        let n = read_header_line(reader, line_buf)?;
        if n == 0 {
            break;
        }
        let (raw_k, raw_v) = split_once_byte(&line_buf[..n], b':');
        if raw_k.len() == n {
            continue;
        }
        let k = trim_ascii(raw_k);
        let v = trim_ascii(raw_v);
        if eq_ignore_ascii_case(k, b"transfer-encoding") {
            if find_subslice_icase(v, b"chunked").is_some() {
                head.chunked = true;
            }
        } else if eq_ignore_ascii_case(k, b"content-length") {
            head.content_len = parse_u32_dec(v);
        } else if eq_ignore_ascii_case(k, b"content-type") {
            if find_subslice_icase(v, b"text/event-stream").is_some() {
                head.kind = ResponseKind::Sse;
            } else if find_subslice_icase(v, b"application/json").is_some()
                || find_subslice_icase(v, b"+json").is_some()
            {
                head.kind = ResponseKind::Json;
            }
        }
    }
    Ok(head)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Size,
    SizeExt,
    Data,
    DataLf,
    Trailers,
    Done,
}

/// Streaming decoder for HTTP/1.1 `Transfer-Encoding: chunked`.
pub struct ChunkedReader {
    state: ChunkState,
    rem: u32,
    acc: u32,
    saw_digit: bool,
    empty_line: bool,
}

impl Default for ChunkedReader {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedReader {
    pub const fn new() -> Self {
        Self {
            state: ChunkState::Size,
            rem: 0,
            acc: 0,
            saw_digit: false,
            empty_line: true,
        }
    }

    #[inline(never)]
    pub fn read(&mut self, reader: &mut BufReader<'_, '_>, out: &mut [u8]) -> Result<usize, i32> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                ChunkState::Done => return Ok(0),
                ChunkState::Data => {
                    let want = (self.rem as usize).min(out.len());
                    let n = reader.read(&mut out[..want])?;
                    if n == 0 {
                        self.state = ChunkState::Done;
                        return Ok(0);
                    }
                    self.rem -= n as u32;
                    if self.rem == 0 {
                        self.state = ChunkState::DataLf;
                    }
                    return Ok(n);
                }
                _ => {
                    let Some(b) = reader.read_byte()? else {
                        self.state = ChunkState::Done;
                        return Ok(0);
                    };
                    match self.state {
                        ChunkState::DataLf => {
                            if b == b'\n' {
                                self.state = ChunkState::Size;
                                self.acc = 0;
                                self.saw_digit = false;
                            } else if b != b'\r' {
                                return Err(-20);
                            }
                        }
                        ChunkState::Size => {
                            if let Some(d) = hex_nibble(b) {
                                self.acc = self
                                    .acc
                                    .checked_mul(16)
                                    .and_then(|v| v.checked_add(d as u32))
                                    .ok_or(-22)?;
                                self.saw_digit = true;
                            } else if b == b'\n' {
                                if self.saw_digit {
                                    self.finish_size();
                                }
                            } else if matches!(b, b';' | b' ' | b'\t' | b'\r') {
                                if self.saw_digit {
                                    self.state = ChunkState::SizeExt;
                                }
                            } else {
                                return Err(-23);
                            }
                        }
                        ChunkState::SizeExt => {
                            if b == b'\n' {
                                self.finish_size();
                            }
                        }
                        ChunkState::Trailers => {
                            if b == b'\n' {
                                if self.empty_line {
                                    self.state = ChunkState::Done;
                                    return Ok(0);
                                }
                                self.empty_line = true;
                            } else if b != b'\r' {
                                self.empty_line = false;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn finish_size(&mut self) {
        if self.acc == 0 {
            self.state = ChunkState::Trailers;
            self.empty_line = true;
        } else {
            self.rem = self.acc;
            self.state = ChunkState::Data;
        }
    }
}

/// Unified HTTP/1.1 body reader supporting chunked, `Content-Length`, and close-delimited streams.
pub struct BodyReader {
    chunked: bool,
    chunk_dec: ChunkedReader,
    remaining: Option<u32>,
}

impl BodyReader {
    pub const fn from_head(head: &HttpHead) -> Self {
        Self {
            chunked: head.chunked,
            chunk_dec: ChunkedReader::new(),
            remaining: head.content_len,
        }
    }

    #[inline(never)]
    pub fn read(&mut self, reader: &mut BufReader<'_, '_>, out: &mut [u8]) -> Result<usize, i32> {
        if self.chunked {
            self.chunk_dec.read(reader, out)
        } else if let Some(rem) = &mut self.remaining {
            if *rem == 0 {
                return Ok(0);
            }
            let want = (*rem as usize).min(out.len());
            let n = reader.read(&mut out[..want])?;
            *rem = rem.saturating_sub(n as u32);
            Ok(n)
        } else {
            reader.read(out)
        }
    }
}

// ---------------------------------------------------------------------------
// Streaming SSE + Non-Streaming JSON + HTTP Error Processor
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum ChatOutcome {
    /// HTTP 2xx completed cleanly; `last_byte` is the final emitted token byte (if any).
    Ok {
        status: u16,
        bytes_emitted: usize,
        last_byte: u8,
    },
    /// HTTP 4xx/5xx or API-level JSON error; message bytes written into `decode_buf[..err_len]`.
    HttpError { status: u16, err_len: usize },
    /// Transport / HTTP framing error.
    IoError(i32),
}

/// Processes a single completed SSE line (`data: ...`).
/// Returns `Ok(true)` if `[DONE]` was received, `Ok(false)` to continue, or `Err(err_len)`
/// if an inline JSON error object was returned (decoded into `decode_buf[..err_len]`).
#[inline(never)]
pub fn handle_sse_line(
    line: &[u8],
    decode_buf: &mut [u8],
    bytes_emitted: &mut usize,
    last_byte: &mut u8,
    on_token: &mut dyn FnMut(&[u8]),
) -> Result<bool, usize> {
    let trimmed = if let Some(stripped) = line.strip_suffix(b"\r") {
        stripped
    } else {
        line
    };
    if trimmed.is_empty() || trimmed[0] == b':' {
        return Ok(false);
    }
    let Some(rest) = trimmed.strip_prefix(b"data:") else {
        return Ok(false);
    };
    let payload = if let Some(after_sp) = rest.strip_prefix(b" ") {
        after_sp
    } else {
        rest
    };
    let check = trim_ascii(payload);
    if check.is_empty() {
        return Ok(false);
    }
    if check == b"[DONE]" {
        return Ok(true);
    }
    if let Some(raw) = extract_sse_delta_raw(check) {
        let n = unescape_json_bytes(raw, decode_buf);
        if n > 0 {
            on_token(&decode_buf[..n]);
            *bytes_emitted += n;
            *last_byte = decode_buf[n - 1];
        }
        return Ok(false);
    }
    if let Some(raw_err) = extract_json_error_raw(check) {
        let n = unescape_json_bytes(raw_err, decode_buf);
        return Err(n);
    }
    Ok(false)
}

#[inline(never)]
fn extract_error_into(raw_body: &[u8], decode_buf: &mut [u8]) -> usize {
    let trimmed = trim_ascii(raw_body);
    if let Some(raw_err) = extract_json_error_raw(trimmed) {
        let n = unescape_json_bytes(raw_err, decode_buf);
        if n > 0 {
            return n;
        }
    }
    let take = trimmed.len().min(decode_buf.len()).min(240);
    let mut out = 0usize;
    for &b in &trimmed[..take] {
        decode_buf[out] = if b == b'\n' || b == b'\r' || b == b'\t' {
            b' '
        } else {
            b
        };
        out += 1;
    }
    out
}

/// Reads and processes an entire HTTP/1.1 response from `stream` (headers + body).
///
/// - `rx_buf`: network read buffer (e.g. 512 B static).
/// - `line_buf`: SSE line / non-streaming JSON / error body buffer (e.g. 6144 B static).
/// - `decode_buf`: decoded UTF-8 token / error message staging buffer (e.g. 1024 B static).
/// - `on_token`: invoked immediately as each SSE token (or non-streaming message) is decoded.
#[inline(never)]
pub fn read_chat_http_response(
    stream: &mut dyn ByteStream,
    rx_buf: &mut [u8],
    line_buf: &mut [u8],
    decode_buf: &mut [u8],
    on_token: &mut dyn FnMut(&[u8]),
) -> ChatOutcome {
    let mut reader = BufReader::new(stream, rx_buf);
    let head = match read_http_head(&mut reader, line_buf) {
        Ok(h) => h,
        Err(e) => return ChatOutcome::IoError(e),
    };
    let mut body = BodyReader::from_head(&head);

    // Non-2xx status: accumulate body into `line_buf` and extract error message.
    if !(200..300).contains(&head.status) {
        let mut len = 0usize;
        let mut tmp = [0u8; 128];
        loop {
            match body.read(&mut reader, &mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    let avail = line_buf.len().saturating_sub(len);
                    let take = n.min(avail);
                    if take > 0 {
                        line_buf[len..len + take].copy_from_slice(&tmp[..take]);
                        len += take;
                    }
                }
                Err(_) => break,
            }
        }
        let err_len = extract_error_into(&line_buf[..len], decode_buf);
        return ChatOutcome::HttpError {
            status: head.status,
            err_len,
        };
    }

    // Decide SSE vs non-streaming JSON (auto-detecting if Content-Type was omitted/ambiguous).
    let mut mode = head.kind;
    let mut line_len = 0usize;
    let mut line_overflow = false;
    let mut bytes_emitted = 0usize;
    let mut last_byte = 0u8;
    let mut done = false;
    let mut chunk = [0u8; 128];

    while !done {
        let n = match body.read(&mut reader, &mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if bytes_emitted > 0 {
                    break;
                }
                return ChatOutcome::IoError(e);
            }
        };

        // If ResponseKind::Other, inspect first non-whitespace byte (`{` => JSON, else => SSE).
        if mode == ResponseKind::Other {
            for &b in &chunk[..n] {
                if !is_ascii_ws(b) {
                    mode = if b == b'{' {
                        ResponseKind::Json
                    } else {
                        ResponseKind::Sse
                    };
                    break;
                }
            }
        }

        if mode == ResponseKind::Json {
            let avail = line_buf.len().saturating_sub(line_len);
            let take = n.min(avail);
            if take > 0 {
                line_buf[line_len..line_len + take].copy_from_slice(&chunk[..take]);
                line_len += take;
            }
            continue;
        }

        // Streaming SSE mode: split on `\n` and immediately emit decoded tokens!
        for &b in &chunk[..n] {
            if b == b'\n' {
                if !line_overflow {
                    match handle_sse_line(
                        &line_buf[..line_len],
                        decode_buf,
                        &mut bytes_emitted,
                        &mut last_byte,
                        on_token,
                    ) {
                        Ok(true) => {
                            done = true;
                            break;
                        }
                        Ok(false) => {}
                        Err(err_len) => {
                            return ChatOutcome::HttpError {
                                status: head.status,
                                err_len,
                            };
                        }
                    }
                }
                line_len = 0;
                line_overflow = false;
            } else if line_len < line_buf.len() {
                line_buf[line_len] = b;
                line_len += 1;
            } else {
                line_overflow = true;
            }
        }
    }

    if mode == ResponseKind::Json {
        let raw_json = trim_ascii(&line_buf[..line_len]);
        if let Some(raw_msg) = extract_chat_message_raw(raw_json) {
            let n = unescape_json_bytes(raw_msg, decode_buf);
            if n > 0 {
                on_token(&decode_buf[..n]);
                bytes_emitted += n;
                last_byte = decode_buf[n - 1];
            }
        } else if let Some(raw_err) = extract_json_error_raw(raw_json) {
            let err_len = unescape_json_bytes(raw_err, decode_buf);
            return ChatOutcome::HttpError {
                status: head.status,
                err_len,
            };
        }
    } else if !done && line_len > 0 && !line_overflow {
        // Flush any final SSE line without trailing `\n`.
        if let Err(err_len) = handle_sse_line(
            &line_buf[..line_len],
            decode_buf,
            &mut bytes_emitted,
            &mut last_byte,
            on_token,
        ) {
            return ChatOutcome::HttpError {
                status: head.status,
                err_len,
            };
        }
    }

    ChatOutcome::Ok {
        status: head.status,
        bytes_emitted,
        last_byte,
    }
}

// ---------------------------------------------------------------------------
// REPL Command Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum ReplAction {
    Empty,
    Quit,
    Cleared,
    ModelUpdated,
    ShowModel,
    SendPrompt,
}

/// Handles a trimmed REPL input line (slash commands `/clear`, `/model <m>`, `/quit`, or prompt).
#[inline(never)]
pub fn handle_repl_input(line: &[u8], cfg: &mut Config, hist: &mut History) -> ReplAction {
    let t = trim_ascii(line);
    if t.is_empty() {
        return ReplAction::Empty;
    }
    if t == b"/quit" || t == b"/exit" {
        return ReplAction::Quit;
    }
    if t == b"/clear" {
        hist.clear();
        return ReplAction::Cleared;
    }
    if t == b"/model" {
        return ReplAction::ShowModel;
    }
    if let Some(rest) = t.strip_prefix(b"/model ") {
        let m = trim_ascii(rest);
        if m.is_empty() {
            return ReplAction::ShowModel;
        }
        cfg.set_model(m);
        return ReplAction::ModelUpdated;
    }
    hist.push(Role::User, t);
    ReplAction::SendPrompt
}

// ---------------------------------------------------------------------------
// Host Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    struct MockStream {
        tx: Vec<u8>,
        rx: Vec<u8>,
        rx_pos: usize,
        max_read: usize,
    }

    impl MockStream {
        fn new(rx: &[u8], max_read: usize) -> Self {
            Self {
                tx: Vec::new(),
                rx: rx.to_vec(),
                rx_pos: 0,
                max_read,
            }
        }
    }

    impl ByteStream for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            let rem = self.rx.len().saturating_sub(self.rx_pos);
            if rem == 0 {
                return Ok(0);
            }
            let take = rem.min(buf.len()).min(self.max_read);
            buf[..take].copy_from_slice(&self.rx[self.rx_pos..self.rx_pos + take]);
            self.rx_pos += take;
            Ok(take)
        }

        fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
            self.tx.extend_from_slice(buf);
            Ok(())
        }
    }

    #[test]
    fn test_bootopts_and_ipv4_and_hosts() {
        assert_eq!(parse_ipv4(b"10.0.2.2"), Some([10, 0, 2, 2]));
        assert_eq!(parse_ipv4(b"255.255.255.0"), Some([255, 255, 255, 0]));
        assert_eq!(parse_ipv4(b"256.0.0.1"), None);
        assert_eq!(parse_ipv4(b"api.openai.com"), None);

        let bootopts = b"# ELKS bootopts\n#DNSIP=1.1.1.1\nLOCALIP=10.0.2.15\nGATEWAY=10.0.2.2\nDNSIP=10.0.2.53 # dns\n";
        assert_eq!(parse_bootopts_dns(bootopts), Some([10, 0, 2, 53]));

        let bootopts_gw_only = b"LOCALIP=10.0.2.15\nGATEWAY=10.0.2.9\n";
        assert_eq!(parse_bootopts_dns(bootopts_gw_only), Some([10, 0, 2, 9]));

        let hosts = b"# comment\n127.0.0.1 localhost\n10.0.2.2 api.local.test llm\n";
        assert_eq!(lookup_hosts(hosts, b"API.LOCAL.TEST"), Some([10, 0, 2, 2]));
        assert_eq!(lookup_hosts(hosts, b"llm"), Some([10, 0, 2, 2]));
        assert_eq!(lookup_hosts(hosts, b"unknown"), None);
    }

    #[test]
    fn test_dns_tcp_roundtrip() {
        let mut q = [0u8; 514];
        let qlen = build_tcp_dns_query(b"api.openai.com", 0x1234, &mut q).unwrap();
        assert_eq!(u16::from_be_bytes([q[0], q[1]]) as usize, qlen - 2);
        assert_eq!(&q[2..4], &[0x12, 0x34]);

        // Craft matching RFC 1035 response with compression pointer 0xC00C.
        let mut resp = Vec::new();
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        msg.extend_from_slice(&q[14..qlen]);
        msg.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 104, 18, 7, 192]);
        resp.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        resp.extend_from_slice(&msg);

        let mut stream = MockStream::new(&resp, 7);
        let mut scratch = [0u8; 514];
        let ip = resolve_via_tcp(&mut stream, b"api.openai.com", 0x1234, &mut scratch).unwrap();
        assert_eq!(ip, [104, 18, 7, 192]);
    }

    #[test]
    fn test_cli_and_url_parsing() {
        let mut cfg = Config::new();
        cfg.reset_defaults();
        let mut pending = PendingFlag::None;
        let args: &[&[u8]] = &[
            b"--url",
            b"http://10.0.2.15:8080/v1/chat/completions",
            b"--key=sk-test-123",
            b"--model",
            b"gpt-4.1-mini",
            b"--system",
            b"Be brief.",
            b"--once",
            b"Hello!",
        ];
        for a in args {
            cfg.feed_arg(&mut pending, a).unwrap();
        }
        assert_eq!(pending, PendingFlag::None);
        assert!(!cfg.https);
        assert_eq!(cfg.host(), b"10.0.2.15");
        assert_eq!(cfg.port, 8080);
        assert_eq!(cfg.path(), b"/v1/chat/completions");
        assert_eq!(cfg.key(), b"sk-test-123");
        assert_eq!(cfg.model(), b"gpt-4.1-mini");
        assert_eq!(cfg.system(), b"Be brief.");
        assert_eq!(cfg.once_prompt(), Some(b"Hello!".as_slice()));

        // Verify `--port` before `--http` keeps the explicit port!
        let mut cfg2 = Config::new();
        cfg2.reset_defaults();
        let mut p2 = PendingFlag::None;
        for a in [
            b"--host".as_slice(),
            b"10.0.2.15",
            b"--port",
            b"9000",
            b"--http",
        ] {
            cfg2.feed_arg(&mut p2, a).unwrap();
        }
        assert!(!cfg2.https);
        assert_eq!(cfg2.port, 9000);

        // Verify `--http` alone updates default port to 80.
        let mut cfg3 = Config::new();
        cfg3.reset_defaults();
        let mut p3 = PendingFlag::None;
        cfg3.feed_arg(&mut p3, b"--http").unwrap();
        assert!(!cfg3.https);
        assert_eq!(cfg3.port, 80);
    }

    #[test]
    fn test_json_escape_and_unescape() {
        let mut out = [0u8; 128];
        let mut pos = 0usize;
        assert!(write_json_escaped(
            &mut out,
            &mut pos,
            b"hi \"8086\" \\\n\r\t\x01\x1f"
        ));
        assert_eq!(&out[..pos], br#"hi \"8086\" \\\n\r\t\u0001\u001f"#);

        let mut dec = [0u8; 128];
        let n = unescape_json_bytes(
            br#"A\nB\t\"C\"\\D\/E \u0041\u00e9\u2713 \ud83d\ude00"#,
            &mut dec,
        );
        let s = core::str::from_utf8(&dec[..n]).unwrap();
        assert_eq!(s, "A\nB\t\"C\"\\D/E Aé✓ 😀");
    }

    #[test]
    fn test_history_ring_and_json_builder() {
        let mut cfg = Config::new();
        cfg.reset_defaults();
        cfg.system_len = copy_truncated(&mut cfg.system, b"Sys \"prompt\"");

        let mut hist = History::new();
        hist.push(Role::User, b"Hello\nworld");
        hist.push(Role::Assistant, b"Hi there!");
        hist.push(Role::User, b"Second?");

        let mut json = [0u8; 1024];
        let len = build_chat_request_json(&cfg, &hist, &mut json).unwrap();
        let s = core::str::from_utf8(&json[..len]).unwrap();
        assert_eq!(
            s,
            r#"{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"system","content":"Sys \"prompt\""},{"role":"user","content":"Hello\nworld"},{"role":"assistant","content":"Hi there!"},{"role":"user","content":"Second?"}]}"#
        );

        // Overflow 4 KB history buffer and verify oldest pairs evict cleanly.
        let big = [b'x'; 1200];
        hist.clear();
        for i in 0..6u8 {
            let mut msg = big;
            msg[0] = b'A' + i;
            hist.push(
                if i % 2 == 0 {
                    Role::User
                } else {
                    Role::Assistant
                },
                &msg,
            );
        }
        assert!(hist.used_bytes() <= HISTORY_BYTES);
        assert!(hist.len() >= 2);
        let (first_role, first_msg) = hist.get(0).unwrap();
        assert_eq!(first_role, Role::User);
        assert_eq!(first_msg[0], b'E');
    }

    #[test]
    fn test_chunked_sse_streaming_response() {
        let sse = concat!(
            ": keep-alive\n\n",
            "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":null}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\" \\\"8086\\\"!\\n\\u0026 OK\"}}]}\n\n",
            "data: [DONE]\n\n",
        );
        // Break SSE across awkward chunk boundaries (including mid-line and mid-JSON!).
        let mut body = Vec::new();
        for c in sse.as_bytes().chunks(19) {
            body.extend_from_slice(std::format!("{:x}\r\n", c.len()).as_bytes());
            body.extend_from_slice(c);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(b"0\r\n\r\n");

        let mut raw_resp = Vec::new();
        raw_resp.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        raw_resp.extend_from_slice(&body);

        // Force tiny 5-byte reads to exercise BufReader + ChunkedReader + SseParser boundaries.
        let mut stream = MockStream::new(&raw_resp, 5);
        let mut rx_buf = [0u8; 32];
        let mut line_buf = [0u8; 512];
        let mut dec_buf = [0u8; 256];
        let mut tokens: Vec<Vec<u8>> = Vec::new();
        let outcome = read_chat_http_response(
            &mut stream,
            &mut rx_buf,
            &mut line_buf,
            &mut dec_buf,
            &mut |tok| {
                tokens.push(tok.to_vec());
            },
        );

        assert_eq!(
            outcome,
            ChatOutcome::Ok {
                status: 200,
                bytes_emitted: 18,
                last_byte: b'K',
            }
        );
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0], b"Hello");
        assert_eq!(tokens[1], b" \"8086\"!\n& OK");
    }

    #[test]
    fn test_non_streaming_json_and_http_errors() {
        let json_body =
            br#"{"id":"1","choices":[{"index":0,"message":{"role":"assistant","content":"Plain JSON reply\n"}}]}"#;
        let resp = std::format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            json_body.len()
        );
        let mut full = resp.into_bytes();
        full.extend_from_slice(json_body);

        let mut stream = MockStream::new(&full, 11);
        let mut rx_buf = [0u8; 64];
        let mut line_buf = [0u8; 512];
        let mut dec_buf = [0u8; 256];
        let mut got = Vec::new();
        let outcome = read_chat_http_response(
            &mut stream,
            &mut rx_buf,
            &mut line_buf,
            &mut dec_buf,
            &mut |t| {
                got.extend_from_slice(t);
            },
        );
        assert_eq!(
            outcome,
            ChatOutcome::Ok {
                status: 200,
                bytes_emitted: 17,
                last_byte: b'\n',
            }
        );
        assert_eq!(got, b"Plain JSON reply\n");

        // HTTP 401 JSON error
        let err_json = br#"{"error":{"message":"Invalid API key provided","type":"auth_error"}}"#;
        let err_resp = std::format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            err_json.len()
        );
        let mut full_err = err_resp.into_bytes();
        full_err.extend_from_slice(err_json);

        let mut estream = MockStream::new(&full_err, 13);
        let eout = read_chat_http_response(
            &mut estream,
            &mut rx_buf,
            &mut line_buf,
            &mut dec_buf,
            &mut |_| panic!("should not emit tokens on 401"),
        );
        match eout {
            ChatOutcome::HttpError { status, err_len } => {
                assert_eq!(status, 401);
                assert_eq!(&dec_buf[..err_len], b"Invalid API key provided");
            }
            other => panic!("expected HttpError, got {:?}", other),
        }

        // HTTP 500 plain-text close-delimited error
        let plain_err = b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\nupstream timeout\n";
        let mut pstream = MockStream::new(plain_err, 9);
        match read_chat_http_response(
            &mut pstream,
            &mut rx_buf,
            &mut line_buf,
            &mut dec_buf,
            &mut |_| panic!("should not emit tokens on 500"),
        ) {
            ChatOutcome::HttpError { status, err_len } => {
                assert_eq!(status, 500);
                assert_eq!(&dec_buf[..err_len], b"upstream timeout");
            }
            other => panic!("expected HttpError, got {:?}", other),
        }
    }

    #[test]
    fn test_send_http_request_and_close_delimited_sse() {
        let mut cfg = Config::new();
        cfg.reset_defaults();
        cfg.apply_url(b"http://10.0.2.15:8080/v1/chat/completions")
            .unwrap();
        cfg.set_key(b"sk-secret");

        let body = br#"{"model":"gpt-4o-mini","stream":true,"messages":[]}"#;
        let resp = concat!(
            "HTTP/1.1 200 OK\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"close-delim\"}}]}\n\n",
        );
        let mut stream = MockStream::new(resp.as_bytes(), 7);
        let mut scratch = [0u8; 512];
        send_chat_http_request(&mut stream, &cfg, body, &mut scratch).unwrap();
        let sent = core::str::from_utf8(&stream.tx).unwrap();
        assert!(sent.starts_with("POST /v1/chat/completions HTTP/1.1\r\nHost: 10.0.2.15:8080\r\n"));
        assert!(sent.contains("Authorization: Bearer sk-secret\r\n"));
        assert!(sent.contains("Content-Type: application/json\r\n"));
        assert!(sent.ends_with(core::str::from_utf8(body).unwrap()));

        let mut line_buf = [0u8; 512];
        let mut dec_buf = [0u8; 256];
        let mut out = Vec::new();
        let outcome = read_chat_http_response(
            &mut stream,
            &mut scratch,
            &mut line_buf,
            &mut dec_buf,
            &mut |tok| out.extend_from_slice(tok),
        );
        assert_eq!(
            outcome,
            ChatOutcome::Ok {
                status: 200,
                bytes_emitted: 11,
                last_byte: b'm',
            }
        );
        assert_eq!(out, b"close-delim");
    }

    #[test]
    fn test_repl_commands() {
        let mut cfg = Config::new();
        cfg.reset_defaults();
        let mut hist = History::new();

        assert_eq!(
            handle_repl_input(b"   ", &mut cfg, &mut hist),
            ReplAction::Empty
        );
        assert_eq!(
            handle_repl_input(b"hello 8086", &mut cfg, &mut hist),
            ReplAction::SendPrompt
        );
        assert_eq!(hist.len(), 1);
        assert_eq!(
            handle_repl_input(b"/model llama-3", &mut cfg, &mut hist),
            ReplAction::ModelUpdated
        );
        assert_eq!(cfg.model(), b"llama-3");
        assert_eq!(
            handle_repl_input(b"/model", &mut cfg, &mut hist),
            ReplAction::ShowModel
        );
        assert_eq!(
            handle_repl_input(b"/clear", &mut cfg, &mut hist),
            ReplAction::Cleared
        );
        assert!(hist.is_empty());
        assert_eq!(
            handle_repl_input(b"/quit", &mut cfg, &mut hist),
            ReplAction::Quit
        );
    }
}
