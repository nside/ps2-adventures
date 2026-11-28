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
    Slip(SlipDecoder),
    Ppp(Box<PppSession>),
}

fn encode_link_ipv4(link: &mut LinkLayer, ip: &[u8], tx_out: &mut Vec<u8>, tx_frames: &mut u64) {
    match link {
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

    /// Returns the active PPP session when configured with `LinkMode::Ppp`.
    pub fn ppp(&self) -> Option<&PppSession> {
        match &self.link {
            LinkLayer::Ppp(ppp) => Some(ppp),
            LinkLayer::Slip(_) => None,
        }
    }

    /// Returns PPP diagnostic counters when configured with `LinkMode::Ppp`.
    pub fn ppp_stats(&self) -> Option<PppStats> {
        self.ppp().map(PppSession::stats)
    }

    /// Populates `pollfd` entries for all TCP listeners, active TCP streams, and UDP sockets.
    pub fn collect_poll_fds(&self, out: &mut Vec<libc::pollfd>) {
        self.tcp.collect_poll_fds(out);
        self.udp.collect_poll_fds(out);
    }

    /// Feeds raw wire bytes received from the serial port or PTY (SLIP or PPP).
    pub fn feed_serial_bytes(&mut self, bytes: &[u8], now: Instant) {
        let ipv4_packets = match &mut self.link {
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
        if let LinkLayer::Ppp(ppp) = &mut self.link {
            ppp.poll(now, &mut self.tx_out);
            self.stats.tx_frames = ppp.stats().frames_tx;
            if !ppp.is_ip_up() {
                return;
            }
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
