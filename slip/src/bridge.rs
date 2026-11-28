//! Core SLIP <-> IPv4/ICMP/UDP/TCP bridge engine.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Instant;

use crate::icmp::handle_icmp_request;
use crate::ip::{build_ipv4_packet, Ipv4Packet, DEFAULT_TTL, PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::slip::{encode_into, SlipDecoder, DEFAULT_MAX_FRAME_LEN};
use crate::tcp::{PortForward, TcpProxy};
use crate::udp::{UdpProxy, DNS_PORT};

/// Configuration for the userspace SLIP IPv4/ICMP/UDP/TCP bridge.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub guest_ip: Ipv4Addr,
    pub gateway_ip: Ipv4Addr,
    pub dns_target: SocketAddrV4,
    pub mtu: usize,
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

/// Userspace RFC 1055 SLIP TCP/IP NAT & port-forwarding bridge engine.
pub struct Bridge {
    config: BridgeConfig,
    decoder: SlipDecoder,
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
        Ok(Self {
            config,
            decoder: SlipDecoder::new(DEFAULT_MAX_FRAME_LEN),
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

    /// Populates `pollfd` entries for all TCP listeners, active TCP streams, and UDP sockets.
    pub fn collect_poll_fds(&self, out: &mut Vec<libc::pollfd>) {
        self.tcp.collect_poll_fds(out);
        self.udp.collect_poll_fds(out);
    }

    /// Feeds raw SLIP wire bytes received from the serial port or PTY.
    pub fn feed_slip_bytes(&mut self, bytes: &[u8], now: Instant) {
        let frames = self.decoder.push_bytes(bytes);
        for frame in frames {
            self.stats.rx_frames += 1;
            self.handle_ip_frame(&frame, now);
        }
    }

    /// Advances host-side networking: accepts inbound TCP forwards, completes
    /// non-blocking connects, proxies TCP/UDP data, and fires TCP/UDP timers.
    pub fn poll_network(&mut self, now: Instant) {
        let next_ip_id = &mut self.next_ip_id;
        let tx_out = &mut self.tx_out;
        let tx_frames = &mut self.stats.tx_frames;

        let mut emit = |src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]| {
            let id = *next_ip_id;
            *next_ip_id = next_ip_id.wrapping_add(1);
            let ip = build_ipv4_packet(src, dst, proto, id, DEFAULT_TTL, payload);
            encode_into(&ip, tx_out);
            *tx_frames += 1;
        };

        self.tcp.poll(now, &mut emit);
        self.udp.poll(now, &mut emit);
    }

    /// Takes all queued SLIP-encoded bytes ready for serial transmission.
    pub fn take_tx_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx_out)
    }

    /// Returns true if any SLIP-encoded bytes are queued for transmission.
    pub fn has_tx_bytes(&self) -> bool {
        !self.tx_out.is_empty()
    }

    fn emit_ip_packet(&mut self, src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) {
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        let ip = build_ipv4_packet(src, dst, proto, id, DEFAULT_TTL, payload);
        encode_into(&ip, &mut self.tx_out);
        self.stats.tx_frames += 1;
    }

    fn handle_ip_frame(&mut self, frame: &[u8], now: Instant) {
        let pkt = match Ipv4Packet::parse(frame) {
            Ok(p) => p,
            Err(e) => {
                self.stats.bad_ip_packets += 1;
                if self.config.verbose {
                    eprintln!("[ps2-slip] drop bad IPv4 frame ({} B): {e}", frame.len());
                }
                return;
            }
        };

        match pkt.protocol {
            PROTO_ICMP => {
                if let Some((reply, id, seq)) = handle_icmp_request(pkt.payload) {
                    if self.config.verbose {
                        eprintln!(
                            "[ps2-slip] ICMP Echo {} -> {} id=0x{:04x} seq={} ({} B)",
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
                let tx_out = &mut self.tx_out;
                let tx_frames = &mut self.stats.tx_frames;
                let mut emit = |src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]| {
                    let id = *next_ip_id;
                    *next_ip_id = next_ip_id.wrapping_add(1);
                    let ip = build_ipv4_packet(src, dst, proto, id, DEFAULT_TTL, payload);
                    encode_into(&ip, tx_out);
                    *tx_frames += 1;
                };
                self.tcp
                    .handle_guest_tcp(pkt.src, pkt.dst, pkt.payload, now, &mut emit);
            }
            other => {
                if self.config.verbose {
                    eprintln!(
                        "[ps2-slip] ignore unsupported IPv4 protocol {other} ({} -> {})",
                        pkt.src, pkt.dst
                    );
                }
            }
        }
    }
}
