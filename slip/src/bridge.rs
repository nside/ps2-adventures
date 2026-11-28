//! Core SLIP / PPP <-> IPv4/ICMP/UDP/TCP bridge engine.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Instant;

use crate::icmp::handle_icmp_request;
use crate::ip::{build_ipv4_packet, Ipv4Packet, DEFAULT_TTL, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::ppp::{PppConfig, PppSession, PppStats, DEFAULT_PPP_MRU};
use crate::slip::{encode_into, SlipDecoder, DEFAULT_MAX_FRAME_LEN};
use crate::tcp::{PortForward, TcpProxy};
use crate::udp::{UdpProxy, DNS_PORT};

/// Serial link framing protocol.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    /// RFC 1055 Serial Line IP (default; ELKS `ktcp -p slip` and vintage SLIP).
    #[default]
    Slip,
    /// RFC 1661 / RFC 1662 / RFC 1332 Point-to-Point Protocol
    /// (MS-DOS, Windows 3.1/95, classic Mac, Amiga, and vintage Unix).
    Ppp,
    /// Passively sniff incoming serial bytes to auto-detect SLIP (`0xC0`) vs PPP (`0x7E`).
    Auto,
}

/// Configuration for the userspace SLIP/PPP IPv4/ICMP/UDP/TCP bridge.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub guest_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub dns_target: SocketAddrV4,
    pub mtu: usize,
    pub link_mode: LinkMode,
    pub forwards: Vec<PortForward>,
    pub verbose: bool,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            guest_ip: Ipv4Addr::new(10, 0, 2, 15),
            gateway_ip: Ipv4Addr::new(10, 0, 2, 2),
            dns_target: SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), DNS_PORT),
            mtu: 1024,
            link_mode: LinkMode::Slip,
            forwards: Vec::new(),
            verbose: false,
        }
    }
}

/// Diagnostic packet/frame counters.
#[derive(Debug, Default, Clone, Copy)]
pub struct BridgeStats {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub bad_ip_packets: u64,
    pub icmp_replies: u64,
}

enum LinkLayer {
    Auto(Vec<u8>),
    Slip(SlipDecoder),
    Ppp(Box<PppSession>),
}

const AUTO_SNIFF_CAP: usize = 2048;

/// Inspects buffered wire bytes for the first unambiguous SLIP (`0xC0`) or PPP (`0x7E`) frame marker.
/// Returns `Some((LinkMode::Ppp, offset_of_0x7e))` or `Some((LinkMode::Slip, 0))`.
fn detect_link_mode(buf: &[u8]) -> Option<(LinkMode, usize)> {
    let mut i = 0;
    while i < buf.len() {
        match buf[i] {
            0x7E => {
                // Confirm the byte following `0x7E` looks like a PPP frame header
                // (HDLC address `0xFF`, escape `0x7D`, flag `0x7E`, or ACFC protocol
                // prefix `0xC0` LCP / `0x80` IPCP / `0x00`/`0x21` IPv4). Wait if at end.
                if i + 1 >= buf.len() {
                    return None;
                }
                let next = buf[i + 1];
                if matches!(next, 0xFF | 0x7D | 0x7E | 0xC0 | 0x80 | 0x00 | 0x21) {
                    return Some((LinkMode::Ppp, i));
                }
            }
            0xC0 => return Some((LinkMode::Slip, 0)),
            _ => {}
        }
        i += 1;
    }
    None
}

fn encode_link_ipv4(link: &mut LinkLayer, ip: &[u8], tx_out: &mut Vec<u8>, tx_frames: &mut u64) {
    match link {
        LinkLayer::Auto(_) => {}
        LinkLayer::Slip(_) => {
            encode_into(ip, tx_out);
            *tx_frames += 1;
        }
        LinkLayer::Ppp(ppp) => {
            if ppp.encode_ipv4_into(ip, tx_out) {
                *tx_frames = ppp.stats().frames_tx;
            }
        }
    }
}

/// Userspace RFC 1055 SLIP & RFC 1661 PPP TCP/IP NAT & port-forwarding bridge engine.
pub struct Bridge {
    config: BridgeConfig,
    link: LinkLayer,
    udp: UdpProxy,
    tcp: TcpProxy,
    next_ip_id: u16,
    tx_out: Vec<u8>,
    pub stats: BridgeStats,
}

impl Bridge {
    pub fn new(config: BridgeConfig) -> io::Result<Self> {
        let tcp = TcpProxy::new(
            config.guest_ip,
            config.gateway_ip,
            config.dns_target,
            config.mtu,
            &config.forwards,
            config.verbose,
        )?;
        let udp = UdpProxy::new(
            config.gateway_ip,
            config.dns_target,
            config.mtu,
            config.verbose,
        );
        let link = match config.link_mode {
            LinkMode::Auto => LinkLayer::Auto(Vec::new()),
            LinkMode::Slip => LinkLayer::Slip(SlipDecoder::new(DEFAULT_MAX_FRAME_LEN)),
            LinkMode::Ppp => LinkLayer::Ppp(Box::new(PppSession::new(PppConfig {
                guest_ip: config.guest_ip,
                gateway_ip: config.gateway_ip,
                dns_ip: config.gateway_ip,
                mru: DEFAULT_PPP_MRU,
                verbose: config.verbose,
            }))),
        };
        Ok(Self {
            config,
            link,
            udp,
            tcp,
            next_ip_id: 1,
            tx_out: Vec::new(),
            stats: BridgeStats::default(),
        })
    }

    pub fn config(&self) -> &BridgeConfig {
        &self.config
    }

    pub fn our_mss(&self) -> u16 {
        self.tcp.our_mss()
    }

    pub fn active_tcp_connections(&self) -> usize {
        self.tcp.active_connections()
    }

    pub fn active_udp_sessions(&self) -> usize {
        self.udp.active_sessions()
    }

    pub fn bound_forwards(&self) -> Vec<(SocketAddr, u16)> {
        self.tcp.bound_forwards()
    }

    /// Returns the resolved link protocol (`Slip` or `Ppp`), or `None` while
    /// `LinkMode::Auto` is still waiting for the first framing delimiter.
    pub fn resolved_link_mode(&self) -> Option<LinkMode> {
        match &self.link {
            LinkLayer::Auto(_) => None,
            LinkLayer::Slip(_) => Some(LinkMode::Slip),
            LinkLayer::Ppp(_) => Some(LinkMode::Ppp),
        }
    }

    /// Returns the active PPP session when configured with (or auto-detected as) `LinkMode::Ppp`.
    pub fn ppp(&self) -> Option<&PppSession> {
        match &self.link {
            LinkLayer::Ppp(ppp) => Some(ppp),
            LinkLayer::Auto(_) | LinkLayer::Slip(_) => None,
        }
    }

    /// Returns PPP diagnostic counters when configured with (or auto-detected as) `LinkMode::Ppp`.
    pub fn ppp_stats(&self) -> Option<PppStats> {
        self.ppp().map(PppSession::stats)
    }

    /// Populates `pollfd` entries for all TCP listeners, active TCP streams, and UDP sockets.
    pub fn collect_poll_fds(&self, out: &mut Vec<libc::pollfd>) {
        self.tcp.collect_poll_fds(out);
        self.udp.collect_poll_fds(out);
    }

    /// Feeds raw wire bytes received from the serial port or PTY (SLIP, PPP, or Auto).
    pub fn feed_serial_bytes(&mut self, bytes: &[u8], now: Instant) {
        if let LinkLayer::Auto(buf) = &mut self.link {
            buf.extend_from_slice(bytes);
            if let Some((detected, offset)) = detect_link_mode(buf) {
                let pending = std::mem::take(buf);
                match detected {
                    LinkMode::Slip => {
                        if self.config.verbose {
                            eprintln!("[serial-nat] auto-detected SLIP framing (0xC0)");
                        }
                        self.link = LinkLayer::Slip(SlipDecoder::new(DEFAULT_MAX_FRAME_LEN));
                        self.feed_serial_bytes(&pending[offset..], now);
                    }
                    LinkMode::Ppp => {
                        if self.config.verbose {
                            eprintln!("[serial-nat] auto-detected PPP framing (0x7E)");
                        }
                        self.link = LinkLayer::Ppp(Box::new(PppSession::new(PppConfig {
                            guest_ip: self.config.guest_ip,
                            gateway_ip: self.config.gateway_ip,
                            dns_ip: self.config.gateway_ip,
                            mru: DEFAULT_PPP_MRU,
                            verbose: self.config.verbose,
                        })));
                        self.feed_serial_bytes(&pending[offset..], now);
                    }
                    LinkMode::Auto => unreachable!(),
                }
            } else if buf.len() > AUTO_SNIFF_CAP {
                // Keep only the trailing byte in case it was a lone `0x7E` waiting for its header.
                let keep = buf.last().copied().filter(|&b| b == 0x7E);
                buf.clear();
                if let Some(b) = keep {
                    buf.push(b);
                }
            }
            return;
        }

        let ipv4_packets = match &mut self.link {
            LinkLayer::Auto(_) => unreachable!(),
            LinkLayer::Slip(decoder) => {
                let frames = decoder.push_bytes(bytes);
                self.stats.rx_frames += frames.len() as u64;
                frames
            }
            LinkLayer::Ppp(ppp) => {
                let pkts = ppp.feed_bytes(bytes, now, &mut self.tx_out);
                let pst = ppp.stats();
                self.stats.rx_frames = pst.frames_rx;
                self.stats.tx_frames = pst.frames_tx;
                pkts
            }
        };
        for frame in ipv4_packets {
            self.handle_guest_ipv4(&frame, now);
        }
    }

    /// Backwards-compatible alias for [`Bridge::feed_serial_bytes`].
    pub fn feed_slip_bytes(&mut self, bytes: &[u8], now: Instant) {
        self.feed_serial_bytes(bytes, now);
    }

    /// Advances link-layer control timers (PPP LCP/IPCP) and host-side networking:
    /// accepts inbound TCP forwards, completes non-blocking connects, proxies
    /// TCP/UDP data, and fires TCP/UDP timers.
    pub fn poll_network(&mut self, now: Instant) {
        match &mut self.link {
            LinkLayer::Auto(_) => return,
            LinkLayer::Ppp(ppp) => {
                ppp.poll(now, &mut self.tx_out);
                self.stats.tx_frames = ppp.stats().frames_tx;
                if !ppp.is_ip_up() {
                    return;
                }
            }
            LinkLayer::Slip(_) => {}
        }

        let next_ip_id = &mut self.next_ip_id;
        let link = &mut self.link;
        let tx_out = &mut self.tx_out;
        let tx_frames = &mut self.stats.tx_frames;

        let mut emit = |src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]| {
            let id = *next_ip_id;
            *next_ip_id = next_ip_id.wrapping_add(1);
            let ip = build_ipv4_packet(src, dst, proto, id, DEFAULT_TTL, payload);
            encode_link_ipv4(link, &ip, tx_out, tx_frames);
        };

        self.tcp.poll(now, &mut emit);
        self.udp.poll(now, &mut emit);
    }

    /// Takes all queued wire-encoded (SLIP or PPP) bytes ready for serial transmission.
    pub fn take_tx_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx_out)
    }

    /// Returns true if any wire-encoded bytes are queued for transmission.
    pub fn has_tx_bytes(&self) -> bool {
        !self.tx_out.is_empty()
    }

    fn emit_ip_packet(&mut self, src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) {
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        let ip = build_ipv4_packet(src, dst, proto, id, DEFAULT_TTL, payload);
        encode_link_ipv4(
            &mut self.link,
            &ip,
            &mut self.tx_out,
            &mut self.stats.tx_frames,
        );
    }

    /// Dispatches a decoded IPv4 packet from the guest into ICMP, UDP, or TCP handling.
    pub fn handle_guest_ipv4(&mut self, frame: &[u8], now: Instant) {
        let pkt = match Ipv4Packet::parse(frame) {
            Ok(p) => p,
            Err(e) => {
                self.stats.bad_ip_packets += 1;
                if self.config.verbose {
                    eprintln!("[serial-nat] drop bad IPv4 frame ({} B): {e}", frame.len());
                }
                return;
            }
        };

        match pkt.protocol {
            PROTO_ICMP => {
                if let Some((reply, id, seq)) = handle_icmp_request(pkt.payload) {
                    if self.config.verbose {
                        eprintln!(
                            "[serial-nat] ICMP Echo {} -> {} id=0x{:04x} seq={} ({} B)",
                            pkt.src,
                            pkt.dst,
                            id,
                            seq,
                            pkt.payload.len()
                        );
                    }
                    self.stats.icmp_replies += 1;
                    self.emit_ip_packet(pkt.dst, pkt.src, PROTO_ICMP, &reply);
                }
            }
            PROTO_UDP => {
                self.udp
                    .handle_guest_udp(pkt.src, pkt.dst, pkt.payload, now);
            }
            PROTO_TCP => {
                let next_ip_id = &mut self.next_ip_id;
                let link = &mut self.link;
                let tx_out = &mut self.tx_out;
                let tx_frames = &mut self.stats.tx_frames;
                let mut emit = |src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]| {
                    let id = *next_ip_id;
                    *next_ip_id = next_ip_id.wrapping_add(1);
                    let ip = build_ipv4_packet(src, dst, proto, id, DEFAULT_TTL, payload);
                    encode_link_ipv4(link, &ip, tx_out, tx_frames);
                };
                self.tcp
                    .handle_guest_tcp(pkt.src, pkt.dst, pkt.payload, now, &mut emit);
            }
            other => {
                if self.config.verbose {
                    eprintln!(
                        "[serial-nat] ignore unsupported IPv4 protocol {other} ({} -> {})",
                        pkt.src, pkt.dst
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::icmp::{build_icmp_echo, ICMP_ECHO_REQUEST};
    use crate::ppp::{encode_frame, EncodeOptions, PROTO_LCP};
    use crate::slip::encode as slip_encode;

    #[test]
    fn auto_detect_slip_leading_and_unprefixed_without_dropping_first_packet() {
        let now = Instant::now();
        let icmp = build_icmp_echo(ICMP_ECHO_REQUEST, 0x1234, 1, b"auto-slip");
        let ip = build_ipv4_packet(
            Ipv4Addr::new(10, 0, 2, 15),
            Ipv4Addr::new(10, 0, 2, 2),
            PROTO_ICMP,
            1,
            DEFAULT_TTL,
            &icmp,
        );
        let wire = slip_encode(&ip);

        // 1. Standard RFC 1055 SLIP frame with leading 0xC0.
        let mut b1 = Bridge::new(BridgeConfig {
            link_mode: LinkMode::Auto,
            ..BridgeConfig::default()
        })
        .unwrap();
        assert_eq!(b1.resolved_link_mode(), None);
        b1.poll_network(now);
        assert!(
            !b1.has_tx_bytes(),
            "auto mode must stay silent until peer speaks"
        );
        b1.feed_serial_bytes(&wire, now);
        assert_eq!(b1.resolved_link_mode(), Some(LinkMode::Slip));
        assert_eq!(b1.stats.icmp_replies, 1);
        assert!(b1.has_tx_bytes());

        // 2. Unprefixed SLIP frame (only trailing 0xC0) still decodes the very first packet.
        let mut b2 = Bridge::new(BridgeConfig {
            link_mode: LinkMode::Auto,
            ..BridgeConfig::default()
        })
        .unwrap();
        b2.feed_serial_bytes(&wire[1..], now);
        assert_eq!(b2.resolved_link_mode(), Some(LinkMode::Slip));
        assert_eq!(b2.stats.icmp_replies, 1);
    }

    #[test]
    fn auto_detect_ppp_with_banner_noise_and_split_flag_byte() {
        let now = Instant::now();
        let mut bridge = Bridge::new(BridgeConfig {
            link_mode: LinkMode::Auto,
            ..BridgeConfig::default()
        })
        .unwrap();

        // Build a valid guest LCP Configure-Request (code=1, id=1, len=4).
        let lcp_req = [1u8, 1, 0, 4];
        let ppp_wire = encode_frame(PROTO_LCP, &lcp_req, EncodeOptions::default());

        // Feed leading modem banner + just the first 0x7E byte (must wait for header byte).
        bridge.feed_serial_bytes(b"CONNECT 38400\r\n", now);
        assert_eq!(bridge.resolved_link_mode(), None);
        bridge.feed_serial_bytes(&ppp_wire[..1], now);
        assert_eq!(bridge.resolved_link_mode(), None);

        // Feed the rest of the LCP Configure-Request; must lock PPP and answer immediately.
        bridge.feed_serial_bytes(&ppp_wire[1..], now);
        assert_eq!(bridge.resolved_link_mode(), Some(LinkMode::Ppp));
        assert!(bridge.ppp().is_some());
        assert!(
            bridge.has_tx_bytes(),
            "PPP must transmit LCP reply immediately"
        );
        assert!(bridge.ppp_stats().unwrap().frames_rx >= 1);
    }
}
