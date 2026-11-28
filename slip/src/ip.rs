//! IPv4 packet parsing/building and RFC 1071 ones'-complement checksums.

use std::net::Ipv4Addr;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const IPV4_MIN_HDR_LEN: usize = 20;
pub const DEFAULT_TTL: u8 = 64;

/// Accumulates big-endian 16-bit words from `data` into `sum` (RFC 1071).
pub fn checksum_add(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    sum
}

/// Folds carries and returns the ones'-complement checksum.
pub fn checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 1071 internet checksum over `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    checksum_finish(checksum_add(0, data))
}

/// Accumulates the IPv4 pseudo-header sum for TCP or UDP checksums.
pub fn pseudo_header_sum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, len: u16) -> u32 {
    let s = src.octets();
    let d = dst.octets();
    let mut sum = 0u32;
    sum += u32::from(u16::from_be_bytes([s[0], s[1]]));
    sum += u32::from(u16::from_be_bytes([s[2], s[3]]));
    sum += u32::from(u16::from_be_bytes([d[0], d[1]]));
    sum += u32::from(u16::from_be_bytes([d[2], d[3]]));
    sum += u32::from(protocol);
    sum += u32::from(len);
    sum
}

/// Computes the IPv4 transport (TCP/UDP) checksum including pseudo-header.
pub fn transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, segment: &[u8]) -> u16 {
    let len = u16::try_from(segment.len()).unwrap_or(u16::MAX);
    let sum = pseudo_header_sum(src, dst, protocol, len);
    checksum_finish(checksum_add(sum, segment))
}

/// Parsed view of a validated IPv4 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Packet<'a> {
    pub ihl: usize,
    pub total_len: usize,
    pub id: u16,
    pub flags_frag: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv4Error {
    TooShort,
    NotIpv4(u8),
    BadIhl(usize),
    BadTotalLen {
        total_len: usize,
        ihl: usize,
        frame_len: usize,
    },
    BadChecksum,
    Fragmented,
}

impl std::fmt::Display for Ipv4Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "IPv4 packet shorter than 20 bytes"),
            Self::NotIpv4(v) => write!(f, "unsupported IP version {v}"),
            Self::BadIhl(ihl) => write!(f, "invalid IPv4 header length {ihl}"),
            Self::BadTotalLen {
                total_len,
                ihl,
                frame_len,
            } => write!(
                f,
                "invalid IPv4 total_len {total_len} (ihl={ihl}, frame_len={frame_len})"
            ),
            Self::BadChecksum => write!(f, "IPv4 header checksum mismatch"),
            Self::Fragmented => write!(f, "fragmented IPv4 packet unsupported"),
        }
    }
}

impl<'a> Ipv4Packet<'a> {
    /// Parses and validates an IPv4 packet (version, IHL, length, header checksum,
    /// and non-fragmented).
    pub fn parse(raw: &'a [u8]) -> Result<Self, Ipv4Error> {
        if raw.len() < IPV4_MIN_HDR_LEN {
            return Err(Ipv4Error::TooShort);
        }
        let version = raw[0] >> 4;
        if version != 4 {
            return Err(Ipv4Error::NotIpv4(version));
        }
        let ihl = usize::from(raw[0] & 0x0F) * 4;
        if ihl < IPV4_MIN_HDR_LEN || ihl > raw.len() {
            return Err(Ipv4Error::BadIhl(ihl));
        }
        let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if total_len < ihl || total_len > raw.len() {
            return Err(Ipv4Error::BadTotalLen {
                total_len,
                ihl,
                frame_len: raw.len(),
            });
        }
        if internet_checksum(&raw[..ihl]) != 0 {
            return Err(Ipv4Error::BadChecksum);
        }
        let flags_frag = u16::from_be_bytes([raw[6], raw[7]]);
        let more_frags = (flags_frag & 0x2000) != 0;
        let frag_offset = flags_frag & 0x1FFF;
        if more_frags || frag_offset != 0 {
            return Err(Ipv4Error::Fragmented);
        }
        let id = u16::from_be_bytes([raw[4], raw[5]]);
        let ttl = raw[8];
        let protocol = raw[9];
        let src = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
        let dst = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
        let payload = &raw[ihl..total_len];

        Ok(Self {
            ihl,
            total_len,
            id,
            flags_frag,
            ttl,
            protocol,
            src,
            dst,
            payload,
        })
    }
}

/// Builds a 20-byte-header IPv4 packet with computed header checksum.
pub fn build_ipv4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    id: u16,
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = IPV4_MIN_HDR_LEN + payload.len();
    assert!(
        total_len <= usize::from(u16::MAX),
        "IPv4 packet exceeds 65535 bytes"
    );
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0x45); // Version 4, IHL 5 (20 bytes)
    pkt.push(0x00); // DSCP/ECN
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Flags/Fragment offset = 0
    pkt.push(ttl);
    pkt.push(protocol);
    pkt.extend_from_slice(&0u16.to_be_bytes()); // Header checksum placeholder
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());

    let cksum = internet_checksum(&pkt[..IPV4_MIN_HDR_LEN]);
    pkt[10..12].copy_from_slice(&cksum.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_checksum_vector() {
        // RFC 1071 Section 3 example:
        // 00 01 f2 03 f4 f5 f6 f7 -> sum = 0x2ddf0 -> folded = 0xddf2 -> ~ = 0x220d
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn rfc791_ipv4_header_checksum_vector() {
        // Classic Wikipedia/RFC IPv4 header example:
        // 4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7
        let mut hdr = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(internet_checksum(&hdr), 0xb861);
        hdr[10] = 0xb8;
        hdr[11] = 0x61;
        assert_eq!(internet_checksum(&hdr), 0);
    }

    #[test]
    fn odd_length_checksum_round_trip() {
        let mut buf = vec![0x08, 0x00, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01, 0xAB];
        let cksum = internet_checksum(&buf);
        buf[2..4].copy_from_slice(&cksum.to_be_bytes());
        assert_eq!(internet_checksum(&buf), 0);
    }

    #[test]
    fn ipv4_build_and_parse_round_trip() {
        let src = Ipv4Addr::new(10, 0, 2, 15);
        let dst = Ipv4Addr::new(10, 0, 2, 2);
        let payload = b"test-payload";
        let raw = build_ipv4_packet(src, dst, PROTO_ICMP, 0x1234, DEFAULT_TTL, payload);
        let parsed = Ipv4Packet::parse(&raw).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.ttl, DEFAULT_TTL);
        assert_eq!(parsed.protocol, PROTO_ICMP);
        assert_eq!(parsed.payload, payload);

        // Corrupt a byte -> checksum must fail.
        let mut bad = raw.clone();
        bad[19] ^= 0x01;
        assert_eq!(Ipv4Packet::parse(&bad), Err(Ipv4Error::BadChecksum));
    }

    #[test]
    fn rejects_non_ipv4_and_fragmented() {
        let mut v6 = [0u8; 20];
        v6[0] = 0x60;
        assert_eq!(Ipv4Packet::parse(&v6), Err(Ipv4Error::NotIpv4(6)));

        let mut pkt = build_ipv4_packet(
            Ipv4Addr::new(10, 0, 2, 15),
            Ipv4Addr::new(10, 0, 2, 2),
            PROTO_ICMP,
            1,
            64,
            b"hi",
        );
        // Set MF bit and recompute header checksum
        pkt[6] = 0x20;
        pkt[10] = 0;
        pkt[11] = 0;
        let ck = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        assert_eq!(Ipv4Packet::parse(&pkt), Err(Ipv4Error::Fragmented));
    }
}
