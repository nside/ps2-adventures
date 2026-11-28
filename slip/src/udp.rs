//! UDP parsing/building and non-blocking UDP NAT / DNS proxy.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

use crate::ip::{transport_checksum, IPV4_MIN_HDR_LEN, PROTO_UDP};

pub const UDP_HDR_LEN: usize = 8;
pub const DNS_PORT: u16 = 53;
const MAX_UDP_SESSIONS: usize = 64;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Parsed UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    /// Parses and validates a UDP datagram (including optional IPv4 checksum).
    pub fn parse(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, raw: &'a [u8]) -> Option<Self> {
        if raw.len() < UDP_HDR_LEN {
            return None;
        }
        let src_port = u16::from_be_bytes([raw[0], raw[1]]);
        let dst_port = u16::from_be_bytes([raw[2], raw[3]]);
        let udp_len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
        let cksum = u16::from_be_bytes([raw[6], raw[7]]);
        if udp_len < UDP_HDR_LEN || udp_len > raw.len() {
            return None;
        }
        // RFC 768: 0x0000 means checksum disabled in IPv4 UDP.
        if cksum != 0 && transport_checksum(src_ip, dst_ip, PROTO_UDP, &raw[..udp_len]) != 0 {
            return None;
        }
        Some(Self {
            src_port,
            dst_port,
            payload: &raw[UDP_HDR_LEN..udp_len],
        })
    }
}

/// Builds a UDP datagram with IPv4 pseudo-header checksum (RFC 768: 0 -> 0xFFFF).
pub fn build_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = UDP_HDR_LEN + payload.len();
    assert!(
        total_len <= usize::from(u16::MAX),
        "UDP packet exceeds 65535 bytes"
    );
    let mut pkt = Vec::with_capacity(total_len);
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);

    let mut cksum = transport_checksum(src_ip, dst_ip, PROTO_UDP, &pkt);
    if cksum == 0 {
        cksum = 0xFFFF;
    }
    pkt[6..8].copy_from_slice(&cksum.to_be_bytes());
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpKey {
    guest_ip: Ipv4Addr,
    guest_port: u16,
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
}

struct UdpSession {
    socket: UdpSocket,
    host_target: SocketAddrV4,
    last_active: Instant,
}

/// Non-blocking userspace UDP NAT & DNS proxy.
pub struct UdpProxy {
    gateway_ip: Ipv4Addr,
    dns_target: SocketAddrV4,
    mtu: usize,
    verbose: bool,
    sessions: HashMap<UdpKey, UdpSession>,
}

impl UdpProxy {
    pub fn new(gateway_ip: Ipv4Addr, dns_target: SocketAddrV4, mtu: usize, verbose: bool) -> Self {
        Self {
            gateway_ip,
            dns_target,
            mtu,
            verbose,
            sessions: HashMap::new(),
        }
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Collects non-blocking socket descriptors for `poll(2)`.
    pub fn collect_poll_fds(&self, out: &mut Vec<libc::pollfd>) {
        for sess in self.sessions.values() {
            out.push(libc::pollfd {
                fd: sess.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
    }

    /// Forwards an outbound UDP packet from the guest via a host `UdpSocket`.
    pub fn handle_guest_udp(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        raw_udp: &[u8],
        now: Instant,
    ) {
        let Some(dgram) = UdpDatagram::parse(src_ip, dst_ip, raw_udp) else {
            if self.verbose {
                eprintln!("[serial-nat] drop malformed/bad-checksum UDP from {src_ip} -> {dst_ip}");
            }
            return;
        };

        let host_target = if dst_ip == self.gateway_ip && dgram.dst_port == DNS_PORT {
            self.dns_target
        } else if dst_ip == self.gateway_ip {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, dgram.dst_port)
        } else {
            SocketAddrV4::new(dst_ip, dgram.dst_port)
        };

        let key = UdpKey {
            guest_ip: src_ip,
            guest_port: dgram.src_port,
            orig_dst_ip: dst_ip,
            orig_dst_port: dgram.dst_port,
        };

        if !self.sessions.contains_key(&key) {
            if self.sessions.len() >= MAX_UDP_SESSIONS {
                if let Some((&oldest_key, _)) =
                    self.sessions.iter().min_by_key(|(_, s)| s.last_active)
                {
                    self.sessions.remove(&oldest_key);
                }
            }
            let bind_ip = if host_target.ip().is_loopback() {
                Ipv4Addr::LOCALHOST
            } else {
                Ipv4Addr::UNSPECIFIED
            };
            match UdpSocket::bind(SocketAddr::from((bind_ip, 0))) {
                Ok(sock) => {
                    if let Err(e) = sock.set_nonblocking(true) {
                        if self.verbose {
                            eprintln!("[serial-nat] UDP set_nonblocking failed: {e}");
                        }
                        return;
                    }
                    self.sessions.insert(
                        key,
                        UdpSession {
                            socket: sock,
                            host_target,
                            last_active: now,
                        },
                    );
                }
                Err(e) => {
                    if self.verbose {
                        eprintln!("[serial-nat] UDP bind failed: {e}");
                    }
                    return;
                }
            }
        }

        if let Some(sess) = self.sessions.get_mut(&key) {
            sess.last_active = now;
            if self.verbose {
                eprintln!(
                    "[serial-nat] UDP TX {src_ip}:{} -> {dst_ip}:{} (via {}) {} B",
                    dgram.src_port,
                    dgram.dst_port,
                    sess.host_target,
                    dgram.payload.len()
                );
            }
            if let Err(e) = sess.socket.send_to(dgram.payload, sess.host_target) {
                if self.verbose {
                    eprintln!("[serial-nat] UDP send_to {} failed: {e}", sess.host_target);
                }
            }
        }
    }

    /// Polls all active host UDP sockets for replies and expires idle NAT entries.
    pub fn poll<F>(&mut self, now: Instant, mut emit_ip: F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        let max_udp_payload = self.mtu.saturating_sub(IPV4_MIN_HDR_LEN + UDP_HDR_LEN);
        let mut buf = [0u8; 2048];
        let mut dead_keys = Vec::new();

        for (&key, sess) in &mut self.sessions {
            loop {
                match sess.socket.recv_from(&mut buf) {
                    Ok((n, _from)) => {
                        sess.last_active = now;
                        if n > max_udp_payload {
                            if self.verbose {
                                eprintln!(
                                    "[serial-nat] drop oversized UDP reply ({n} B > max {max_udp_payload} B)"
                                );
                            }
                            continue;
                        }
                        let udp = build_udp_packet(
                            key.orig_dst_ip,
                            key.guest_ip,
                            key.orig_dst_port,
                            key.guest_port,
                            &buf[..n],
                        );
                        if self.verbose {
                            eprintln!(
                                "[serial-nat] UDP RX {}:{} -> {}:{} {n} B",
                                key.orig_dst_ip, key.orig_dst_port, key.guest_ip, key.guest_port
                            );
                        }
                        emit_ip(key.orig_dst_ip, key.guest_ip, PROTO_UDP, &udp);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if self.verbose {
                            eprintln!("[serial-nat] UDP recv_from error: {e}");
                        }
                        dead_keys.push(key);
                        break;
                    }
                }
            }
            if now.duration_since(sess.last_active) >= UDP_IDLE_TIMEOUT {
                dead_keys.push(key);
            }
        }

        for k in dead_keys {
            self.sessions.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_checksum_round_trip_and_zero_handling() {
        let src = Ipv4Addr::new(10, 0, 2, 15);
        let dst = Ipv4Addr::new(10, 0, 2, 2);
        let payload = b"hello DNS";
        let raw = build_udp_packet(src, dst, 54321, 53, payload);
        assert_eq!(transport_checksum(src, dst, PROTO_UDP, &raw), 0);

        let parsed = UdpDatagram::parse(src, dst, &raw).unwrap();
        assert_eq!(parsed.src_port, 54321);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.payload, payload);

        // Zero checksum in IPv4 UDP is allowed per RFC 768.
        let mut no_cksum = raw.clone();
        no_cksum[6] = 0;
        no_cksum[7] = 0;
        assert_eq!(UdpDatagram::parse(src, dst, &no_cksum).unwrap(), parsed);

        // Non-zero corrupt checksum must be rejected.
        let mut bad = raw;
        bad[8] ^= 0x01;
        assert!(UdpDatagram::parse(src, dst, &bad).is_none());
    }

    #[test]
    fn udp_dns_proxy_remaps_gateway_port_53() {
        let mock_dns = UdpSocket::bind("127.0.0.1:0").unwrap();
        mock_dns.set_nonblocking(true).unwrap();
        let dns_addr = match mock_dns.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!(),
        };

        let guest_ip = Ipv4Addr::new(10, 0, 2, 15);
        let gw_ip = Ipv4Addr::new(10, 0, 2, 2);
        let mut proxy = UdpProxy::new(gw_ip, dns_addr, 1024, false);

        let query = b"\x12\x34\x01\x00query-example";
        let raw_udp = build_udp_packet(guest_ip, gw_ip, 40001, 53, query);
        let now = Instant::now();
        proxy.handle_guest_udp(guest_ip, gw_ip, &raw_udp, now);
        assert_eq!(proxy.active_sessions(), 1);

        // Mock DNS server receives query and sends reply.
        let mut rx = [0u8; 256];
        let mut client = None;
        for _ in 0..100 {
            if let Ok((n, from)) = mock_dns.recv_from(&mut rx) {
                assert_eq!(&rx[..n], query);
                client = Some(from);
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let client = client.expect("mock DNS did not receive query");
        let answer = b"\x12\x34\x81\x80answer-1.2.3.4";
        mock_dns.send_to(answer, client).unwrap();

        let mut replies = Vec::new();
        for _ in 0..100 {
            proxy.poll(Instant::now(), |s, d, proto, payload| {
                replies.push((s, d, proto, payload.to_vec()));
            });
            if !replies.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(replies.len(), 1);
        let (s, d, proto, udp_bytes) = &replies[0];
        assert_eq!(*s, gw_ip);
        assert_eq!(*d, guest_ip);
        assert_eq!(*proto, PROTO_UDP);
        let parsed = UdpDatagram::parse(*s, *d, udp_bytes).unwrap();
        assert_eq!(parsed.src_port, 53);
        assert_eq!(parsed.dst_port, 40001);
        assert_eq!(parsed.payload, answer);
    }
}
