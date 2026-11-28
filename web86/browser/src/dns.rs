//! Compact `#![no_std]` DNS-over-TCP (RFC 1035 Section 4.2.2), IPv4 parser, `/etc/hosts` lookup,
//! and 8-entry LRU cache.

use crate::http::NetStream;
use crate::url::MAX_HOST_LEN;
use crate::util::{
    copy_lower_truncated, eq_ignore_ascii_case, is_ascii_ws, parse_u16_dec, split_once_byte,
    trim_ascii,
};

pub const DNS_CACHE_CAP: usize = 8;
pub const DNS_TYPE_A: u16 = 1;
pub const DNS_CLASS_IN: u16 = 1;

/// Parses a strict dotted-quad IPv4 address.
#[inline(never)]
pub fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut rem = trim_ascii(s);
    let mut out = [0u8; 4];
    for (idx, slot) in out.iter_mut().enumerate() {
        let tok = if idx < 3 {
            let (a, b) = split_once_byte(rem, b'.');
            if b.is_empty() && rem.len() == a.len() {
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

/// Checks one `/etc/hosts` line (ignoring `#` comments) for `host`.
#[inline(never)]
pub fn lookup_hosts_line(line: &[u8], host: &[u8]) -> Option<[u8; 4]> {
    if host.is_empty() {
        return None;
    }
    let line = trim_ascii(split_once_byte(line, b'#').0);
    let mut i = 0;
    while i < line.len() && !is_ascii_ws(line[i]) {
        i += 1;
    }
    let ip = parse_ipv4(&line[..i])?;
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
    None
}

/// Scans an entire `/etc/hosts` buffer line by line for `host`.
#[inline(never)]
pub fn lookup_hosts(contents: &[u8], host: &[u8]) -> Option<[u8; 4]> {
    for line in contents.split(|&b| b == b'\n') {
        if let Some(ip) = lookup_hosts_line(line, host) {
            return Some(ip);
        }
    }
    None
}

/// Builds a DNS-over-TCP query (2-byte big-endian length prefix + RFC 1035 A/IN query).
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

    let mut pos = 14;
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

/// Parses a DNS-over-TCP response (2-byte length prefix + RFC 1035 message).
#[inline(never)]
pub fn parse_tcp_dns_response(pkt: &[u8]) -> Option<[u8; 4]> {
    if pkt.len() < 14 {
        return None;
    }
    let mlen = u16::from_be_bytes([pkt[0], pkt[1]]) as usize;
    if mlen < 12 || 2 + mlen > pkt.len() {
        return None;
    }
    parse_dns_message(&pkt[2..2 + mlen])
}

/// Parses a raw RFC 1035 DNS response message, skipping compression pointers and non-A records.
#[inline(never)]
pub fn parse_dns_message(msg: &[u8]) -> Option<[u8; 4]> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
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

/// Performs a DNS-over-TCP lookup over an already-connected TCP stream to port 53.
pub fn resolve_via_tcp<S: NetStream + ?Sized>(
    stream: &mut S,
    host: &[u8],
    txid: u16,
) -> Result<[u8; 4], i32> {
    struct Dyn<'a, S: NetStream + ?Sized>(&'a mut S);
    impl<S: NetStream + ?Sized> NetStream for Dyn<'_, S> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.0.read(buf)
        }
        fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
            self.0.write_all(buf)
        }
    }
    let mut d = Dyn(stream);
    resolve_via_tcp_dyn(&mut d, host, txid)
}

#[inline(never)]
fn resolve_via_tcp_dyn(stream: &mut dyn NetStream, host: &[u8], txid: u16) -> Result<[u8; 4], i32> {
    let mut pkt = [0u8; 514];
    let qlen = build_tcp_dns_query(host, txid, &mut pkt).ok_or(-1)?;
    stream.write_all(&pkt[..qlen])?;
    read_exact(stream, &mut pkt[..2])?;
    let rlen = u16::from_be_bytes([pkt[0], pkt[1]]) as usize;
    if rlen < 12 || 2 + rlen > pkt.len() {
        return Err(-2);
    }
    read_exact(stream, &mut pkt[2..2 + rlen])?;
    parse_tcp_dns_response(&pkt[..2 + rlen]).ok_or(-3)
}

#[inline(never)]
fn read_exact(stream: &mut dyn NetStream, mut dst: &mut [u8]) -> Result<(), i32> {
    while !dst.is_empty() {
        let n = stream.read(dst)?;
        if n == 0 {
            return Err(-4);
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct DnsCacheEntry {
    host: [u8; MAX_HOST_LEN],
    host_len: u8,
    ip: [u8; 4],
    valid: bool,
    stamp: u32,
}

impl DnsCacheEntry {
    const fn empty() -> Self {
        Self {
            host: [0; MAX_HOST_LEN],
            host_len: 0,
            ip: [0; 4],
            valid: false,
            stamp: 0,
        }
    }
}

/// 8-entry LRU DNS cache.
pub struct DnsCache {
    entries: [DnsCacheEntry; DNS_CACHE_CAP],
    clock: u32,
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
            clock: 0,
        }
    }

    pub fn clear(&mut self) {
        for e in &mut self.entries {
            e.valid = false;
        }
        self.clock = 0;
    }

    #[inline(never)]
    pub fn lookup(&mut self, host: &[u8]) -> Option<[u8; 4]> {
        for e in &mut self.entries {
            if e.valid
                && eq_ignore_ascii_case(&e.host[..(e.host_len as usize).min(MAX_HOST_LEN)], host)
            {
                self.clock = self.clock.wrapping_add(1);
                e.stamp = self.clock;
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
        self.clock = self.clock.wrapping_add(1);
        let stamp = self.clock;
        let mut target = 0;
        let mut empty_slot: Option<usize> = None;
        let mut oldest = u32::MAX;
        for (i, e) in self.entries.iter_mut().enumerate() {
            if e.valid
                && eq_ignore_ascii_case(&e.host[..(e.host_len as usize).min(MAX_HOST_LEN)], host)
            {
                e.ip = ip;
                e.stamp = stamp;
                return;
            }
            if !e.valid {
                if empty_slot.is_none() {
                    empty_slot = Some(i);
                }
            } else if e.stamp < oldest {
                oldest = e.stamp;
                target = i;
            }
        }
        let slot = empty_slot.unwrap_or(target);
        let e = &mut self.entries[slot];
        e.host_len = copy_lower_truncated(&mut e.host, host) as u8;
        e.ip = ip;
        e.valid = true;
        e.stamp = stamp;
    }
}
