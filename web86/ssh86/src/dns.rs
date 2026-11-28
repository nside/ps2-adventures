//! Compact `#![no_std]` IPv4 parser, `/bootopts` + `/etc/hosts` lookup, and RFC 1035 DNS-over-TCP.

use crate::proto::SshTransport;

const DNS_TYPE_A: u16 = 1;
const DNS_CLASS_IN: u16 = 1;

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if is_ws(b) {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if is_ws(b) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn eq_icase(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Parses an unsigned decimal `u16`.
#[inline(never)]
pub fn parse_u16(s: &[u8]) -> Option<u16> {
    if s.is_empty() || s.len() > 5 {
        return None;
    }
    let mut v: u32 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
        if v > 65535 {
            return None;
        }
    }
    Some(v as u16)
}

/// Parses a strict dotted-quad IPv4 address (`a.b.c.d`).
#[inline(never)]
pub fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let s = trim(s);
    let mut out = [0u8; 4];
    let mut parts = s.split(|&b| b == b'.');
    for slot in &mut out {
        let tok = parts.next()?;
        if tok.is_empty() || tok.len() > 3 {
            return None;
        }
        let v = parse_u16(tok)?;
        if v > 255 {
            return None;
        }
        *slot = v as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Parses `KEY=value` from an ELKS `/bootopts` file (whitespace- or newline-delimited tokens).
#[inline(never)]
pub fn lookup_bootopts_ip(contents: &[u8], key: &[u8]) -> Option<[u8; 4]> {
    let mut i = 0usize;
    while i < contents.len() {
        while i < contents.len() && is_ws(contents[i]) {
            i += 1;
        }
        if i >= contents.len() {
            break;
        }
        if contents[i] == b'#' {
            while i < contents.len() && contents[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < contents.len() && !is_ws(contents[i]) {
            i += 1;
        }
        let tok = &contents[start..i];
        if tok.len() > key.len() + 1 && tok[key.len()] == b'=' && eq_icase(&tok[..key.len()], key) {
            if let Some(ip) = parse_ipv4(&tok[key.len() + 1..]) {
                return Some(ip);
            }
        }
    }
    None
}

/// Looks up `host` in `/etc/hosts` contents.
#[inline(never)]
pub fn lookup_etc_hosts(contents: &[u8], host: &[u8]) -> Option<[u8; 4]> {
    if host.is_empty() {
        return None;
    }
    for raw_line in contents.split(|&b| b == b'\n') {
        let mut end = raw_line.len();
        for (idx, &b) in raw_line.iter().enumerate() {
            if b == b'#' {
                end = idx;
                break;
            }
        }
        let line = trim(&raw_line[..end]);
        if line.is_empty() {
            continue;
        }
        let mut i = 0usize;
        while i < line.len() && !is_ws(line[i]) {
            i += 1;
        }
        let Some(ip) = parse_ipv4(&line[..i]) else {
            continue;
        };
        while i < line.len() {
            while i < line.len() && is_ws(line[i]) {
                i += 1;
            }
            let start = i;
            while i < line.len() && !is_ws(line[i]) {
                i += 1;
            }
            if i > start && eq_icase(&line[start..i], host) {
                return Some(ip);
            }
        }
    }
    None
}

/// Builds a 2-byte-length-prefixed RFC 1035 DNS-over-TCP A/IN query.
#[inline(never)]
pub fn build_tcp_dns_query(host: &[u8], txid: u16, out: &mut [u8]) -> Option<usize> {
    let mut h = trim(host);
    if h.last() == Some(&b'.') {
        h = &h[..h.len() - 1];
    }
    let needed = 2 + 12 + h.len() + 2 + 4;
    if h.is_empty() || h.len() > 253 || out.len() < needed {
        return None;
    }
    out[2..14].fill(0);
    out[2] = (txid >> 8) as u8;
    out[3] = txid as u8;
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
        if (b & 0xc0) == 0xc0 {
            return (off + 2 <= msg.len()).then_some(off + 2);
        }
        if (b & 0xc0) != 0 {
            return None;
        }
        off += 1 + b as usize;
        if off > msg.len() {
            return None;
        }
    }
    None
}

/// Parses an RFC 1035 DNS message body (without TCP 2-byte prefix) for the first A/IN record.
#[inline(never)]
pub fn parse_dns_message(msg: &[u8]) -> Option<[u8; 4]> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000f) != 0 {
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
fn read_exact_dns(io: &mut dyn SshTransport, mut dst: &mut [u8]) -> Result<(), i32> {
    while !dst.is_empty() {
        let n = io.read(dst)?;
        if n == 0 {
            return Err(-4);
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

/// Resolves `host` via DNS-over-TCP on an already connected port-53 stream.
#[inline(never)]
pub fn resolve_via_tcp(io: &mut dyn SshTransport, host: &[u8], txid: u16) -> Result<[u8; 4], i32> {
    let mut pkt = [0u8; 514];
    let qlen = build_tcp_dns_query(host, txid, &mut pkt).ok_or(-1)?;
    io.write_all(&pkt[..qlen])?;
    read_exact_dns(io, &mut pkt[..2])?;
    let rlen = u16::from_be_bytes([pkt[0], pkt[1]]) as usize;
    if rlen < 12 || 2 + rlen > pkt.len() {
        return Err(-2);
    }
    read_exact_dns(io, &mut pkt[2..2 + rlen])?;
    parse_dns_message(&pkt[2..2 + rlen]).ok_or(-3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv4_bootopts_and_etc_hosts() {
        assert_eq!(parse_ipv4(b"10.0.2.2"), Some([10, 0, 2, 2]));
        assert_eq!(parse_ipv4(b"256.0.0.1"), None);
        assert_eq!(parse_ipv4(b"ssh.example.test"), None);

        let bootopts = b"LOCALIP=10.0.2.15\n# comment\nGATEWAY=10.0.2.1 DNSIP=10.0.2.53\n";
        assert_eq!(lookup_bootopts_ip(bootopts, b"DNSIP"), Some([10, 0, 2, 53]));
        assert_eq!(
            lookup_bootopts_ip(bootopts, b"GATEWAY"),
            Some([10, 0, 2, 1])
        );

        let hosts = b"127.0.0.1 localhost\n10.0.2.2 bastion.local bastion\n";
        assert_eq!(lookup_etc_hosts(hosts, b"BASTION"), Some([10, 0, 2, 2]));
        assert_eq!(lookup_etc_hosts(hosts, b"missing"), None);
    }

    #[test]
    fn test_dns_query_and_parse() {
        let mut q = [0u8; 128];
        let qlen = build_tcp_dns_query(b"ssh.test", 0x1234, &mut q).unwrap();
        assert_eq!(u16::from_be_bytes([q[0], q[1]]) as usize, qlen - 2);
        assert_eq!(&q[2..4], &[0x12, 0x34]);

        // Craft minimal A response
        let mut resp = [0u8; 64];
        let hdr = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        let qsec = &q[14..qlen];
        let ans = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42];
        let mut p = 0;
        resp[p..p + hdr.len()].copy_from_slice(&hdr);
        p += hdr.len();
        resp[p..p + qsec.len()].copy_from_slice(qsec);
        p += qsec.len();
        resp[p..p + ans.len()].copy_from_slice(&ans);
        p += ans.len();
        assert_eq!(parse_dns_message(&resp[..p]), Some([192, 0, 2, 42]));
    }
}
