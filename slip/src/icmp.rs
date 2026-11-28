//! ICMP Echo Request/Reply handling (RFC 792).

use crate::ip::internet_checksum;

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_ECHO_REQUEST: u8 = 8;
pub const ICMP_HDR_LEN: usize = 8;

/// Parsed ICMP Echo message (Request or Reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpEcho<'a> {
    pub icmp_type: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
    pub payload: &'a [u8],
}

impl<'a> IcmpEcho<'a> {
    /// Parses and validates an ICMP message with checksum verification.
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < ICMP_HDR_LEN {
            return None;
        }
        if internet_checksum(raw) != 0 {
            return None;
        }
        Some(Self {
            icmp_type: raw[0],
            code: raw[1],
            id: u16::from_be_bytes([raw[4], raw[5]]),
            seq: u16::from_be_bytes([raw[6], raw[7]]),
            payload: &raw[ICMP_HDR_LEN..],
        })
    }
}

/// Builds a checksummed ICMP Echo message (Request or Reply).
pub fn build_icmp_echo(icmp_type: u8, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(ICMP_HDR_LEN + payload.len());
    pkt.push(icmp_type);
    pkt.push(0); // code = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);
    let cksum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&cksum.to_be_bytes());
    pkt
}

/// Handles an incoming ICMP payload from the guest.
///
/// If it is a valid ICMP Echo Request (type 8, code 0), returns the encoded
/// ICMP Echo Reply (type 0, code 0) preserving identifier, sequence number,
/// and payload.
pub fn handle_icmp_request(raw: &[u8]) -> Option<(Vec<u8>, u16, u16)> {
    let msg = IcmpEcho::parse(raw)?;
    if msg.icmp_type != ICMP_ECHO_REQUEST || msg.code != 0 {
        return None;
    }
    let reply = build_icmp_echo(ICMP_ECHO_REPLY, msg.id, msg.seq, msg.payload);
    Some((reply, msg.id, msg.seq))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_echo_request_to_reply() {
        let req = build_icmp_echo(ICMP_ECHO_REQUEST, 0x1337, 42, b"ELKS ping payload!");
        assert_eq!(internet_checksum(&req), 0);

        let (reply, id, seq) = handle_icmp_request(&req).expect("should reply to echo request");
        assert_eq!(id, 0x1337);
        assert_eq!(seq, 42);
        assert_eq!(internet_checksum(&reply), 0);

        let parsed = IcmpEcho::parse(&reply).unwrap();
        assert_eq!(parsed.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(parsed.code, 0);
        assert_eq!(parsed.id, 0x1337);
        assert_eq!(parsed.seq, 42);
        assert_eq!(parsed.payload, b"ELKS ping payload!");
    }

    #[test]
    fn rejects_corrupt_icmp_checksum() {
        let mut req = build_icmp_echo(ICMP_ECHO_REQUEST, 1, 1, b"abc");
        req[8] ^= 0xFF;
        assert!(handle_icmp_request(&req).is_none());
    }
}
