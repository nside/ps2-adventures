//! Persistent TOFU host-key pinning (`/root/.ssh86.hosts`).
//!
//! File format: one entry per line:
//! ```text
//! host:port <64-lowercase-hex-sha256-of-host-key-blob>
//! ```

/// Default ELKS known-hosts pin file path.
pub const DEFAULT_HOSTS_PATH: &[u8] = b"/root/.ssh86.hosts";

/// Result of verifying a server's SHA-256 host key fingerprint against known hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKeyStatus {
    /// Host key matches existing pin.
    Matched,
    /// Host not yet seen; caller should persist the new pin.
    New,
    /// Host is pinned to a DIFFERENT fingerprint (possible MITM!).
    Mismatch {
        /// The 64-byte lowercase hex fingerprint currently pinned on disk.
        expected_hex: [u8; 64],
    },
}

/// Encodes a 32-byte digest into 64 lowercase ASCII hex bytes.
#[inline(never)]
pub fn encode_hex32(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for i in 0..32 {
        out[i * 2] = HEX[(digest[i] >> 4) as usize];
        out[i * 2 + 1] = HEX[(digest[i] & 0x0f) as usize];
    }
    out
}

/// Decodes a 64-byte ASCII hex string into 32 raw bytes.
#[inline(never)]
pub fn decode_hex32(hex: &[u8]) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(hex[i * 2])?;
        let lo = hex_nibble(hex[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' || first == b'\r' || first == b'\n' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' || last == b'\r' || last == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// Formats `host:port` into `out`, returning the slice length (or `None` if too long).
#[inline(never)]
pub fn format_host_port(host: &[u8], port: u16, out: &mut [u8]) -> Option<usize> {
    let mut pbuf = [0u8; 5];
    let plen = format_u16(port, &mut pbuf);
    let total = host.len() + 1 + plen;
    if host.is_empty() || total > out.len() {
        return None;
    }
    out[..host.len()].copy_from_slice(host);
    out[host.len()] = b':';
    out[host.len() + 1..total].copy_from_slice(&pbuf[..plen]);
    Some(total)
}

/// Formats `val` as decimal ASCII into `out`, returning length.
#[inline(never)]
pub fn format_u16(mut val: u16, out: &mut [u8; 5]) -> usize {
    if val == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 5];
    let mut n = 0usize;
    while val > 0 {
        tmp[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    n
}

/// Checks `host_port` (`host:port`) and `fp_hex` (64 lowercase hex chars) against `contents`.
#[inline(never)]
pub fn check_known_hosts(contents: &[u8], host_port: &[u8], fp_hex: &[u8; 64]) -> HostKeyStatus {
    for raw_line in contents.split(|&b| b == b'\n') {
        let line = trim_ascii(raw_line);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let mut sep = 0usize;
        while sep < line.len() && line[sep] != b' ' && line[sep] != b'\t' {
            sep += 1;
        }
        let entry_hp = &line[..sep];
        let rest = trim_ascii(&line[sep..]);
        if rest.len() < 64 || !eq_ignore_ascii_case(entry_hp, host_port) {
            continue;
        }
        // Take first whitespace-delimited token as fingerprint.
        let mut fend = 0usize;
        while fend < rest.len() && rest[fend] != b' ' && rest[fend] != b'\t' {
            fend += 1;
        }
        let entry_fp = &rest[..fend];
        if entry_fp.len() != 64 {
            continue;
        }
        if eq_ignore_ascii_case(entry_fp, fp_hex) {
            return HostKeyStatus::Matched;
        }
        let mut expected_hex = [0u8; 64];
        for i in 0..64 {
            expected_hex[i] = entry_fp[i].to_ascii_lowercase();
        }
        return HostKeyStatus::Mismatch { expected_hex };
    }
    HostKeyStatus::New
}

/// Formats a known-hosts line (`host:port <hex64>\n`) into `out`, returning its length.
#[inline(never)]
pub fn format_host_entry(host_port: &[u8], fp_hex: &[u8; 64], out: &mut [u8]) -> Option<usize> {
    let need = host_port.len() + 1 + 64 + 1;
    if host_port.is_empty() || need > out.len() {
        return None;
    }
    let mut pos = 0usize;
    out[pos..pos + host_port.len()].copy_from_slice(host_port);
    pos += host_port.len();
    out[pos] = b' ';
    pos += 1;
    out[pos..pos + 64].copy_from_slice(fp_hex);
    pos += 64;
    out[pos] = b'\n';
    pos += 1;
    Some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_roundtrip_and_tofu_states() {
        let digest = [0xab; 32];
        let fp = encode_hex32(&digest);
        assert_eq!(&fp[..4], b"abab");
        assert_eq!(decode_hex32(&fp), Some(digest));
        assert_eq!(decode_hex32(b"short"), None);

        let mut hp = [0u8; 64];
        let hplen = format_host_port(b"10.0.2.2", 22, &mut hp).unwrap();
        assert_eq!(&hp[..hplen], b"10.0.2.2:22");

        // New host
        assert_eq!(
            check_known_hosts(b"", &hp[..hplen], &fp),
            HostKeyStatus::New
        );

        // Save line & match
        let mut line = [0u8; 160];
        let llen = format_host_entry(&hp[..hplen], &fp, &mut line).unwrap();
        assert_eq!(
            check_known_hosts(&line[..llen], &hp[..hplen], &fp),
            HostKeyStatus::Matched
        );

        // Different key -> mismatch
        let other = encode_hex32(&[0xcd; 32]);
        assert_eq!(
            check_known_hosts(&line[..llen], &hp[..hplen], &other),
            HostKeyStatus::Mismatch { expected_hex: fp }
        );
    }
}
