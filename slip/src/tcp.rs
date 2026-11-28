//! Userspace bidirectional TCP proxy (inbound port-forwarding + outbound NAT)
//! tuned for vintage 16-bit TCP/IP stacks such as ELKS `ktcp`.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ip::{transport_checksum, IPV4_MIN_HDR_LEN, PROTO_TCP};

pub const TCP_MIN_HDR_LEN: usize = 20;

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_SYN: u8 = 0x02;
pub const FLAG_RST: u8 = 0x04;
pub const FLAG_PSH: u8 = 0x08;
pub const FLAG_ACK: u8 = 0x10;
pub const FLAG_URG: u8 = 0x20;

/// Maximum TCP segment payload size we advertise and transmit (friendly to 8086 / ELKS).
pub const MAX_BRIDGE_MSS: u16 = 512;
const DEFAULT_PEER_MSS: u16 = 536;
const MIN_MSS: u16 = 64;

const OUR_RCV_BUF_CAP: usize = 8192;
const MAX_SND_BUF: usize = 16384;
/// Limit unacked bytes in flight so we don't overrun non-FIFO serial RX rings.
const MAX_IN_FLIGHT_SEGS: usize = 4;

pub const INITIAL_RTO: Duration = Duration::from_millis(1000);
const MAX_RTO: Duration = Duration::from_secs(16);
const MAX_RETRIES: u32 = 6;
const PERSIST_INTERVAL: Duration = Duration::from_millis(1000);
const TIME_WAIT_DURATION: Duration = Duration::from_secs(4);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HALF_CLOSED_TIMEOUT: Duration = Duration::from_secs(30);
const ESTABLISHED_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

const EPHEMERAL_PORT_START: u16 = 40_000;
const EPHEMERAL_PORT_END: u16 = 60_000;

/// Port forwarding rule (`127.0.0.1:host_port` -> `guest_ip:guest_port`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortForward {
    pub bind_ip: Ipv4Addr,
    pub host_port: u16,
    pub guest_port: u16,
}

/// Parsed TCP segment with validated checksum and MSS option extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    /// Parses and validates a TCP segment (header length, options, and RFC 1071 checksum).
    pub fn parse(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, raw: &'a [u8]) -> Option<Self> {
        if raw.len() < TCP_MIN_HDR_LEN {
            return None;
        }
        let data_offset = usize::from(raw[12] >> 4) * 4;
        if data_offset < TCP_MIN_HDR_LEN || data_offset > raw.len() {
            return None;
        }
        if transport_checksum(src_ip, dst_ip, PROTO_TCP, raw) != 0 {
            return None;
        }

        let src_port = u16::from_be_bytes([raw[0], raw[1]]);
        let dst_port = u16::from_be_bytes([raw[2], raw[3]]);
        let seq = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let ack = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let flags = raw[13] & 0x3F;
        let window = u16::from_be_bytes([raw[14], raw[15]]);

        // Parse TCP options for MSS (kind=2, len=4).
        let mut mss = None;
        let opts = &raw[TCP_MIN_HDR_LEN..data_offset];
        let mut i = 0;
        while i < opts.len() {
            match opts[i] {
                0 => break, // End of Option List
                1 => {
                    i += 1; // NOP
                }
                kind => {
                    if i + 1 >= opts.len() {
                        break;
                    }
                    let opt_len = usize::from(opts[i + 1]);
                    if opt_len < 2 || i + opt_len > opts.len() {
                        break;
                    }
                    if kind == 2 && opt_len == 4 {
                        mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                    }
                    i += opt_len;
                }
            }
        }

        Some(Self {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window,
            mss,
            payload: &raw[data_offset..],
        })
    }
}

/// Parameters for building a TCP segment.
#[derive(Debug, Clone, Copy)]
pub struct TcpBuildArgs<'a> {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub payload: &'a [u8],
}

/// Builds a TCP segment with optional 4-byte MSS option and computed checksum.
pub fn build_tcp_segment(args: TcpBuildArgs<'_>) -> Vec<u8> {
    let hdr_len = if args.mss.is_some() {
        24
    } else {
        TCP_MIN_HDR_LEN
    };
    let mut seg = Vec::with_capacity(hdr_len + args.payload.len());
    seg.extend_from_slice(&args.src_port.to_be_bytes());
    seg.extend_from_slice(&args.dst_port.to_be_bytes());
    seg.extend_from_slice(&args.seq.to_be_bytes());
    seg.extend_from_slice(&args.ack.to_be_bytes());
    seg.push(((hdr_len / 4) as u8) << 4);
    seg.push(args.flags);
    seg.extend_from_slice(&args.window.to_be_bytes());
    seg.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    seg.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
    if let Some(mss) = args.mss {
        seg.push(2); // MSS option kind
        seg.push(4); // MSS option length
        seg.extend_from_slice(&mss.to_be_bytes());
    }
    seg.extend_from_slice(args.payload);

    let cksum = transport_checksum(args.src_ip, args.dst_ip, PROTO_TCP, &seg);
    seg[16..18].copy_from_slice(&cksum.to_be_bytes());
    seg
}

#[cfg(test)]
#[inline]
fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnKey {
    guest_ip: Ipv4Addr,
    guest_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    /// Outbound NAT: waiting for host non-blocking `connect()` to finish.
    HostConnecting,
    /// Inbound port-forward: sent `SYN` to guest, awaiting guest `SYN-ACK`.
    SynSent,
    /// Outbound NAT: sent `SYN-ACK` to guest, awaiting guest `ACK`.
    SynReceived,
    /// Bidirectional data transfer.
    Established,
    /// Guest sent `FIN`; still delivering remaining host->guest data.
    CloseWait,
    /// Host hit EOF and we sent `FIN`; waiting for guest `ACK` and `FIN`.
    FinWait1,
    /// Our `FIN` was ACKed; waiting for guest `FIN`.
    FinWait2,
    /// Simultaneous close: received guest `FIN` before our `FIN` was ACKed.
    Closing,
    /// Guest sent `FIN`, then we sent `FIN`; waiting for final `ACK`.
    LastAck,
    /// Waiting briefly to ACK any retransmitted guest `FIN`.
    TimeWait(Instant),
}

struct TcpConn {
    key: ConnKey,
    state: TcpState,
    stream: Option<TcpStream>,

    // Sequence tracking (our side = remote -> guest, peer side = guest -> remote).
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    peer_wnd: u16,
    eff_mss: usize,

    // Buffers.
    /// Bytes read from host `TcpStream`, starting at `snd_una`.
    snd_buf: VecDeque<u8>,
    /// Bytes received from guest, waiting to be written to host `TcpStream`.
    to_host: VecDeque<u8>,

    // Half-close & flow-control bookkeeping.
    host_eof: bool,
    fin_sent: bool,
    fin_acked: bool,
    guest_fin_rcvd: bool,
    host_write_shutdown: bool,
    last_adv_wnd: u16,

    // Timers and retransmission state.
    rto: Duration,
    retries: u32,
    rtx_deadline: Option<Instant>,
    persist_deadline: Option<Instant>,
    dup_acks: u32,
    created_at: Instant,
    last_active: Instant,
}

impl TcpConn {
    fn our_window(&self) -> u16 {
        let free = OUR_RCV_BUF_CAP.saturating_sub(self.to_host.len());
        u16::try_from(free).unwrap_or(u16::MAX)
    }

    fn build_seg(&mut self, flags: u8, seq: u32, mss: Option<u16>, payload: &[u8]) -> Vec<u8> {
        let wnd = self.our_window();
        self.last_adv_wnd = wnd;
        build_tcp_segment(TcpBuildArgs {
            src_ip: self.key.remote_ip,
            dst_ip: self.key.guest_ip,
            src_port: self.key.remote_port,
            dst_port: self.key.guest_port,
            seq,
            ack: if flags & FLAG_ACK != 0 {
                self.rcv_nxt
            } else {
                0
            },
            flags,
            window: wnd,
            mss,
            payload,
        })
    }

    fn send_ack<F>(&mut self, emit_ip: &mut F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        let seg = self.build_seg(FLAG_ACK, self.snd_nxt, None, &[]);
        emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
    }

    fn send_rst<F>(&mut self, emit_ip: &mut F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        let flags = if self.state == TcpState::SynSent {
            FLAG_RST
        } else {
            FLAG_RST | FLAG_ACK
        };
        let seg = self.build_seg(flags, self.snd_nxt, None, &[]);
        emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
    }

    fn arm_rtx_if_needed(&mut self, now: Instant) {
        if self.rtx_deadline.is_none() && self.snd_una != self.snd_nxt {
            self.rtx_deadline = Some(now + self.rto);
        }
    }

    /// Flushes any guest->host buffered bytes to the host `TcpStream`.
    /// Returns `Err` if the host stream broke and connection should be reset.
    fn flush_to_host(&mut self, emit_ip: &mut impl FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8])) -> bool {
        let Some(ref mut stream) = self.stream else {
            return true;
        };

        while !self.to_host.is_empty() {
            let (front, _) = self.to_host.as_slices();
            match stream.write(front) {
                Ok(0) => {
                    return false;
                }
                Ok(n) => {
                    self.to_host.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }

        if self.to_host.is_empty() && self.guest_fin_rcvd && !self.host_write_shutdown {
            let _ = stream.shutdown(Shutdown::Write);
            self.host_write_shutdown = true;
        }

        // If we previously advertised a closed/tiny window and now have room, update guest.
        if self.last_adv_wnd < self.eff_mss as u16
            && self.our_window() >= self.eff_mss as u16
            && matches!(
                self.state,
                TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
            )
        {
            self.send_ack(emit_ip);
        }

        true
    }

    /// Reads available bytes from host `TcpStream` into `snd_buf`.
    /// Returns `false` if the host connection reset unexpectedly.
    fn read_from_host(&mut self, now: Instant) -> bool {
        if self.host_eof || !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return true;
        }
        let Some(ref mut stream) = self.stream else {
            return true;
        };

        let mut tmp = [0u8; 2048];
        while self.snd_buf.len() < MAX_SND_BUF {
            let want = (MAX_SND_BUF - self.snd_buf.len()).min(tmp.len());
            match stream.read(&mut tmp[..want]) {
                Ok(0) => {
                    self.host_eof = true;
                    self.last_active = now;
                    break;
                }
                Ok(n) => {
                    self.snd_buf.extend(&tmp[..n]);
                    self.last_active = now;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        true
    }

    /// Transmits newly queued data or `FIN` to the guest respecting `peer_wnd` and `eff_mss`.
    fn transmit_pending<F>(&mut self, now: Instant, emit_ip: &mut F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        if !matches!(self.state, TcpState::Established | TcpState::CloseWait) {
            return;
        }

        let max_in_flight = self.eff_mss * MAX_IN_FLIGHT_SEGS;

        loop {
            if self.fin_sent {
                break;
            }
            let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
            let unsent_len = self.snd_buf.len().saturating_sub(in_flight);

            if unsent_len == 0 {
                if self.host_eof {
                    // All buffered host data has been transmitted; send clean FIN|ACK.
                    let seg = self.build_seg(FLAG_FIN | FLAG_ACK, self.snd_nxt, None, &[]);
                    emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
                    self.snd_nxt = self.snd_nxt.wrapping_add(1);
                    self.fin_sent = true;
                    self.state = match self.state {
                        TcpState::Established => TcpState::FinWait1,
                        TcpState::CloseWait => TcpState::LastAck,
                        other => other,
                    };
                    self.persist_deadline = None;
                    self.last_active = now;
                    self.arm_rtx_if_needed(now);
                }
                break;
            }

            let wnd_end = self.snd_una.wrapping_add(u32::from(self.peer_wnd));
            let wnd_avail = if seq_gt(wnd_end, self.snd_nxt) {
                wnd_end.wrapping_sub(self.snd_nxt) as usize
            } else {
                0
            };
            let pipe_avail = max_in_flight.saturating_sub(in_flight);
            let can_send = unsent_len.min(wnd_avail).min(pipe_avail);

            if can_send == 0 {
                // Zero-window persist timer when peer_wnd == 0 and nothing in flight.
                if self.peer_wnd == 0 && in_flight == 0 {
                    if let Some(deadline) = self.persist_deadline {
                        if now >= deadline {
                            let b = [self.snd_buf[0]];
                            let seg = self.build_seg(FLAG_PSH | FLAG_ACK, self.snd_nxt, None, &b);
                            emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
                            self.snd_nxt = self.snd_nxt.wrapping_add(1);
                            self.persist_deadline = Some(now + PERSIST_INTERVAL);
                            self.arm_rtx_if_needed(now);
                        }
                    } else {
                        self.persist_deadline = Some(now + PERSIST_INTERVAL);
                    }
                }
                break;
            }

            self.persist_deadline = None;
            let chunk_len = can_send.min(self.eff_mss);
            let mut payload = Vec::with_capacity(chunk_len);
            payload.extend(
                self.snd_buf
                    .range(in_flight..(in_flight + chunk_len))
                    .copied(),
            );
            let flags = if in_flight + chunk_len == self.snd_buf.len() {
                FLAG_PSH | FLAG_ACK
            } else {
                FLAG_ACK
            };
            let seg = self.build_seg(flags, self.snd_nxt, None, &payload);
            emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
            self.snd_nxt = self.snd_nxt.wrapping_add(chunk_len as u32);
            self.last_active = now;
            self.arm_rtx_if_needed(now);
        }
    }

    /// Retransmits the earliest unacknowledged segment (used by both RTO and fast retransmit).
    fn retransmit_earliest<F>(&mut self, our_mss: u16, emit_ip: &mut F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        match self.state {
            TcpState::SynSent => {
                let seg = self.build_seg(FLAG_SYN, self.snd_una, Some(our_mss), &[]);
                emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
            }
            TcpState::SynReceived => {
                let seg = self.build_seg(FLAG_SYN | FLAG_ACK, self.snd_una, Some(our_mss), &[]);
                emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
            }
            _ => {
                let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
                if in_flight == 0 {
                    return;
                }
                if !self.snd_buf.is_empty() {
                    let len = self.snd_buf.len().min(self.eff_mss).min(in_flight);
                    let mut payload = Vec::with_capacity(len);
                    payload.extend(self.snd_buf.range(..len).copied());
                    let flags = if len == self.snd_buf.len() {
                        FLAG_PSH | FLAG_ACK
                    } else {
                        FLAG_ACK
                    };
                    let seg = self.build_seg(flags, self.snd_una, None, &payload);
                    emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
                } else if self.fin_sent && !self.fin_acked {
                    let seg = self.build_seg(FLAG_FIN | FLAG_ACK, self.snd_una, None, &[]);
                    emit_ip(self.key.remote_ip, self.key.guest_ip, PROTO_TCP, &seg);
                }
            }
        }
    }
}

struct BoundForward {
    listener: TcpListener,
    local_addr: SocketAddr,
    guest_port: u16,
}

/// Userspace bidirectional TCP proxy managing inbound port-forwards and outbound NAT.
pub struct TcpProxy {
    guest_ip: Ipv4Addr,
    gateway_ip: Ipv4Addr,
    dns_target: SocketAddrV4,
    our_mss: u16,
    verbose: bool,
    forwards: Vec<BoundForward>,
    conns: HashMap<ConnKey, TcpConn>,
    next_ephemeral: u16,
    isn_counter: u32,
}

impl TcpProxy {
    pub fn new(
        guest_ip: Ipv4Addr,
        gateway_ip: Ipv4Addr,
        dns_target: SocketAddrV4,
        mtu: usize,
        forwards: &[PortForward],
        verbose: bool,
    ) -> io::Result<Self> {
        let mtu_mss = mtu.saturating_sub(IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN);
        let our_mss = u16::try_from(mtu_mss)
            .unwrap_or(MAX_BRIDGE_MSS)
            .clamp(MIN_MSS, MAX_BRIDGE_MSS);

        let mut bound = Vec::with_capacity(forwards.len());
        for fwd in forwards {
            let bind_addr = SocketAddr::from((fwd.bind_ip, fwd.host_port));
            let listener = TcpListener::bind(bind_addr)?;
            listener.set_nonblocking(true)?;
            let local_addr = listener.local_addr()?;
            bound.push(BoundForward {
                listener,
                local_addr,
                guest_port: fwd.guest_port,
            });
        }

        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_nanos() & 0xFFFF_FFFF) as u32)
            .unwrap_or(0x1987_0806);

        Ok(Self {
            guest_ip,
            gateway_ip,
            dns_target,
            our_mss,
            verbose,
            forwards: bound,
            conns: HashMap::new(),
            next_ephemeral: EPHEMERAL_PORT_START,
            isn_counter: seed,
        })
    }

    pub fn our_mss(&self) -> u16 {
        self.our_mss
    }

    pub fn active_connections(&self) -> usize {
        self.conns.len()
    }

    /// Returns `(bound_local_addr, guest_port)` for all active inbound port forwards.
    pub fn bound_forwards(&self) -> Vec<(SocketAddr, u16)> {
        self.forwards
            .iter()
            .map(|f| (f.local_addr, f.guest_port))
            .collect()
    }

    /// Populates `pollfd` entries for all listeners and active host TCP sockets.
    pub fn collect_poll_fds(&self, out: &mut Vec<libc::pollfd>) {
        for fwd in &self.forwards {
            out.push(libc::pollfd {
                fd: fwd.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        for conn in self.conns.values() {
            let Some(ref stream) = conn.stream else {
                continue;
            };
            let mut events: libc::c_short = 0;
            match conn.state {
                TcpState::HostConnecting => {
                    events |= libc::POLLOUT;
                }
                TcpState::Established | TcpState::CloseWait => {
                    if !conn.host_eof && conn.snd_buf.len() < MAX_SND_BUF {
                        events |= libc::POLLIN;
                    }
                    if !conn.to_host.is_empty() {
                        events |= libc::POLLOUT;
                    }
                }
                TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck => {
                    if !conn.to_host.is_empty() {
                        events |= libc::POLLOUT;
                    }
                }
                TcpState::SynSent | TcpState::SynReceived | TcpState::TimeWait(_) => {}
            }
            if events != 0 {
                out.push(libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events,
                    revents: 0,
                });
            }
        }
    }

    fn next_isn(&mut self) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(64_001);
        self.isn_counter
    }

    fn allocate_ephemeral_port(&mut self, guest_port: u16) -> Option<u16> {
        let range = usize::from(EPHEMERAL_PORT_END - EPHEMERAL_PORT_START + 1);
        for _ in 0..range {
            let port = self.next_ephemeral;
            self.next_ephemeral = if port >= EPHEMERAL_PORT_END {
                EPHEMERAL_PORT_START
            } else {
                port + 1
            };
            let key = ConnKey {
                guest_ip: self.guest_ip,
                guest_port,
                remote_ip: self.gateway_ip,
                remote_port: port,
            };
            if !self.conns.contains_key(&key) {
                return Some(port);
            }
        }
        None
    }

    /// Processes an incoming TCP segment from the SLIP guest.
    pub fn handle_guest_tcp<F>(
        &mut self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        raw_tcp: &[u8],
        now: Instant,
        emit_ip: &mut F,
    ) where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        let Some(seg) = TcpSegment::parse(src_ip, dst_ip, raw_tcp) else {
            if self.verbose {
                eprintln!("[serial-nat] drop malformed/bad-checksum TCP {src_ip} -> {dst_ip}");
            }
            return;
        };

        let key = ConnKey {
            guest_ip: src_ip,
            guest_port: seg.src_port,
            remote_ip: dst_ip,
            remote_port: seg.dst_port,
        };

        // Allow immediate reuse of a TimeWait entry when guest initiates a fresh SYN.
        if seg.flags & FLAG_SYN != 0
            && seg.flags & FLAG_ACK == 0
            && matches!(
                self.conns.get(&key).map(|c| c.state),
                Some(TcpState::TimeWait(_))
            )
        {
            self.conns.remove(&key);
        }

        if !self.conns.contains_key(&key) {
            if seg.flags & FLAG_RST != 0 {
                return;
            }
            if seg.flags & FLAG_SYN != 0 && seg.flags & FLAG_ACK == 0 {
                self.handle_outbound_syn(key, seg, now, emit_ip);
            } else {
                // Unknown connection: send RFC 793 RST so guest cleans up stale sockets.
                self.send_stateless_rst(key, seg, emit_ip);
            }
            return;
        }

        let mut remove = false;
        let our_mss = self.our_mss;
        if let Some(conn) = self.conns.get_mut(&key) {
            conn.last_active = now;

            // Handle RST first.
            if seg.flags & FLAG_RST != 0 {
                let valid_rst = match conn.state {
                    TcpState::SynSent => seg.flags & FLAG_ACK == 0 || seg.ack == conn.snd_nxt,
                    TcpState::HostConnecting => true,
                    _ => {
                        let wnd = u32::from(conn.our_window().max(1));
                        seq_ge(seg.seq, conn.rcv_nxt)
                            && seq_le(seg.seq, conn.rcv_nxt.wrapping_add(wnd))
                    }
                };
                if valid_rst {
                    if self.verbose {
                        eprintln!(
                            "[serial-nat] TCP RST from guest {}:{} <-> {}:{}",
                            key.guest_ip, key.guest_port, key.remote_ip, key.remote_port
                        );
                    }
                    remove = true;
                }
            } else {
                match conn.state {
                    TcpState::HostConnecting => {
                        // Duplicate SYN while host connect is still in flight: ignore.
                    }
                    TcpState::SynSent => {
                        if seg.flags & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK) {
                            if seg.ack == conn.snd_nxt {
                                conn.snd_una = seg.ack;
                                conn.rcv_nxt = seg.seq.wrapping_add(1);
                                conn.peer_wnd = seg.window;
                                let peer_mss = seg.mss.unwrap_or(DEFAULT_PEER_MSS);
                                conn.eff_mss = usize::from(our_mss.min(peer_mss).max(MIN_MSS));
                                conn.state = TcpState::Established;
                                conn.rto = INITIAL_RTO;
                                conn.retries = 0;
                                conn.rtx_deadline = None;
                                conn.send_ack(emit_ip);
                                if self.verbose {
                                    eprintln!(
                                        "[serial-nat] TCP inbound ESTABLISHED {}:{} -> {}:{} (mss={}, wnd={})",
                                        key.remote_ip,
                                        key.remote_port,
                                        key.guest_ip,
                                        key.guest_port,
                                        conn.eff_mss,
                                        conn.peer_wnd
                                    );
                                }
                                // Immediately read any queued host data (e.g. HTTP request).
                                if !conn.read_from_host(now) {
                                    conn.send_rst(emit_ip);
                                    remove = true;
                                } else {
                                    conn.transmit_pending(now, emit_ip);
                                }
                            } else {
                                // Unexpected ACK in SynSent -> RST per RFC 793.
                                let rst = build_tcp_segment(TcpBuildArgs {
                                    src_ip: key.remote_ip,
                                    dst_ip: key.guest_ip,
                                    src_port: key.remote_port,
                                    dst_port: key.guest_port,
                                    seq: seg.ack,
                                    ack: 0,
                                    flags: FLAG_RST,
                                    window: 0,
                                    mss: None,
                                    payload: &[],
                                });
                                emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &rst);
                            }
                        }
                    }
                    TcpState::SynReceived => {
                        if seg.flags & FLAG_SYN != 0 && seg.flags & FLAG_ACK == 0 {
                            // Retransmitted SYN from guest: resend SYN-ACK.
                            conn.retransmit_earliest(our_mss, emit_ip);
                        } else if seg.flags & FLAG_ACK != 0 && seg.ack == conn.snd_nxt {
                            conn.snd_una = seg.ack;
                            conn.peer_wnd = seg.window;
                            conn.state = TcpState::Established;
                            conn.rto = INITIAL_RTO;
                            conn.retries = 0;
                            conn.rtx_deadline = None;
                            if self.verbose {
                                eprintln!(
                                    "[serial-nat] TCP outbound ESTABLISHED {}:{} -> {}:{} (mss={}, wnd={})",
                                    key.guest_ip,
                                    key.guest_port,
                                    key.remote_ip,
                                    key.remote_port,
                                    conn.eff_mss,
                                    conn.peer_wnd
                                );
                            }
                            // Process any data/FIN piggybacked on the 3rd-handshake ACK.
                            if !process_established_segment(conn, seg, our_mss, now, emit_ip) {
                                remove = true;
                            }
                        }
                    }
                    TcpState::TimeWait(_) => {
                        if seg.flags & FLAG_FIN != 0 {
                            // Guest retransmitted FIN because it missed our ACK.
                            conn.send_ack(emit_ip);
                            conn.state = TcpState::TimeWait(now + TIME_WAIT_DURATION);
                        }
                    }
                    TcpState::Established
                    | TcpState::CloseWait
                    | TcpState::FinWait1
                    | TcpState::FinWait2
                    | TcpState::Closing
                    | TcpState::LastAck => {
                        if !process_established_segment(conn, seg, our_mss, now, emit_ip) {
                            remove = true;
                        }
                    }
                }
            }
        }

        if remove {
            self.conns.remove(&key);
        }
    }

    fn handle_outbound_syn<F>(
        &mut self,
        key: ConnKey,
        seg: TcpSegment<'_>,
        now: Instant,
        emit_ip: &mut F,
    ) where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        // ELKS ktcp resolves DNS over TCP port 53 (`in_resolv.c`): remap
        // gateway_ip:53 to the configured upstream DNS target just like UDP.
        let target = if key.remote_ip == self.gateway_ip && key.remote_port == 53 {
            self.dns_target
        } else if key.remote_ip == self.gateway_ip {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, key.remote_port)
        } else {
            SocketAddrV4::new(key.remote_ip, key.remote_port)
        };

        let (stream, connected_now) = match connect_nonblocking(target) {
            Ok(pair) => pair,
            Err(e) => {
                if self.verbose {
                    eprintln!(
                        "[serial-nat] TCP outbound connect {} failed immediately: {e}",
                        target
                    );
                }
                self.send_syn_rst_ack(key, seg.seq, emit_ip);
                return;
            }
        };

        let iss = self.next_isn();
        let peer_mss = seg.mss.unwrap_or(DEFAULT_PEER_MSS);
        let eff_mss = usize::from(self.our_mss.min(peer_mss).max(MIN_MSS));

        let mut conn = TcpConn {
            key,
            state: if connected_now {
                TcpState::SynReceived
            } else {
                TcpState::HostConnecting
            },
            stream: Some(stream),
            snd_una: iss,
            snd_nxt: iss,
            rcv_nxt: seg.seq.wrapping_add(1),
            peer_wnd: seg.window,
            eff_mss,
            snd_buf: VecDeque::new(),
            to_host: VecDeque::new(),
            host_eof: false,
            fin_sent: false,
            fin_acked: false,
            guest_fin_rcvd: false,
            host_write_shutdown: false,
            last_adv_wnd: OUR_RCV_BUF_CAP as u16,
            rto: INITIAL_RTO,
            retries: 0,
            rtx_deadline: None,
            persist_deadline: None,
            dup_acks: 0,
            created_at: now,
            last_active: now,
        };

        if connected_now {
            let syn_ack = conn.build_seg(FLAG_SYN | FLAG_ACK, iss, Some(self.our_mss), &[]);
            conn.snd_nxt = iss.wrapping_add(1);
            conn.rtx_deadline = Some(now + INITIAL_RTO);
            emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &syn_ack);
        }

        if self.verbose {
            eprintln!(
                "[serial-nat] TCP outbound SYN {}:{} -> {}:{} (host={}, connected={})",
                key.guest_ip, key.guest_port, key.remote_ip, key.remote_port, target, connected_now
            );
        }

        self.conns.insert(key, conn);
    }

    fn send_syn_rst_ack<F>(&self, key: ConnKey, guest_syn_seq: u32, emit_ip: &mut F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        let rst = build_tcp_segment(TcpBuildArgs {
            src_ip: key.remote_ip,
            dst_ip: key.guest_ip,
            src_port: key.remote_port,
            dst_port: key.guest_port,
            seq: 0,
            ack: guest_syn_seq.wrapping_add(1),
            flags: FLAG_RST | FLAG_ACK,
            window: 0,
            mss: None,
            payload: &[],
        });
        emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &rst);
    }

    fn send_stateless_rst<F>(&self, key: ConnKey, seg: TcpSegment<'_>, emit_ip: &mut F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        let (seq, ack, flags) = if seg.flags & FLAG_ACK != 0 {
            (seg.ack, 0, FLAG_RST)
        } else {
            let seg_len = seg.payload.len() as u32
                + u32::from(seg.flags & FLAG_SYN != 0)
                + u32::from(seg.flags & FLAG_FIN != 0);
            (0, seg.seq.wrapping_add(seg_len), FLAG_RST | FLAG_ACK)
        };
        let rst = build_tcp_segment(TcpBuildArgs {
            src_ip: key.remote_ip,
            dst_ip: key.guest_ip,
            src_port: key.remote_port,
            dst_port: key.guest_port,
            seq,
            ack,
            flags,
            window: 0,
            mss: None,
            payload: &[],
        });
        emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &rst);
    }

    /// Drives inbound listener accepts, host socket I/O, non-blocking connect
    /// completion, and TCP retransmission/persist/cleanup timers.
    pub fn poll<F>(&mut self, now: Instant, mut emit_ip: F)
    where
        F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
    {
        // 1. Accept any new inbound port-forward connections.
        let mut accepted = Vec::new();
        for fwd in &self.forwards {
            loop {
                match fwd.listener.accept() {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nonblocking(true);
                        let _ = stream.set_nodelay(true);
                        accepted.push((stream, peer, fwd.guest_port));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        if self.verbose {
                            eprintln!("[serial-nat] listener accept error: {e}");
                        }
                        break;
                    }
                }
            }
        }

        for (stream, peer, guest_port) in accepted {
            let Some(remote_port) = self.allocate_ephemeral_port(guest_port) else {
                if self.verbose {
                    eprintln!("[serial-nat] no free ephemeral ports for inbound {peer}");
                }
                continue;
            };
            let key = ConnKey {
                guest_ip: self.guest_ip,
                guest_port,
                remote_ip: self.gateway_ip,
                remote_port,
            };
            let iss = self.next_isn();
            let mut conn = TcpConn {
                key,
                state: TcpState::SynSent,
                stream: Some(stream),
                snd_una: iss,
                snd_nxt: iss.wrapping_add(1),
                rcv_nxt: 0,
                peer_wnd: 0,
                eff_mss: usize::from(self.our_mss),
                snd_buf: VecDeque::new(),
                to_host: VecDeque::new(),
                host_eof: false,
                fin_sent: false,
                fin_acked: false,
                guest_fin_rcvd: false,
                host_write_shutdown: false,
                last_adv_wnd: OUR_RCV_BUF_CAP as u16,
                rto: INITIAL_RTO,
                retries: 0,
                rtx_deadline: Some(now + INITIAL_RTO),
                persist_deadline: None,
                dup_acks: 0,
                created_at: now,
                last_active: now,
            };
            let syn = conn.build_seg(FLAG_SYN, iss, Some(self.our_mss), &[]);
            emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &syn);
            if self.verbose {
                eprintln!(
                    "[serial-nat] TCP inbound SYN {peer} -> {}:{} (src {}:{})",
                    key.guest_ip, key.guest_port, key.remote_ip, key.remote_port
                );
            }
            self.conns.insert(key, conn);
        }

        // 2. Service all active connections: connect progress, host I/O, timers.
        let our_mss = self.our_mss;
        let verbose = self.verbose;
        let mut dead = Vec::new();

        for (&key, conn) in &mut self.conns {
            match conn.state {
                TcpState::HostConnecting => {
                    if now.duration_since(conn.created_at) >= CONNECT_TIMEOUT {
                        if verbose {
                            eprintln!(
                                "[serial-nat] TCP outbound connect timeout {}:{}",
                                key.remote_ip, key.remote_port
                            );
                        }
                        let rst = build_tcp_segment(TcpBuildArgs {
                            src_ip: key.remote_ip,
                            dst_ip: key.guest_ip,
                            src_port: key.remote_port,
                            dst_port: key.guest_port,
                            seq: 0,
                            ack: conn.rcv_nxt,
                            flags: FLAG_RST | FLAG_ACK,
                            window: 0,
                            mss: None,
                            payload: &[],
                        });
                        emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &rst);
                        dead.push(key);
                        continue;
                    }
                    if let Some(ref stream) = conn.stream {
                        match check_nonblocking_connect(stream) {
                            ConnectStatus::Pending => {}
                            ConnectStatus::Connected => {
                                conn.state = TcpState::SynReceived;
                                let iss = conn.snd_una;
                                let syn_ack =
                                    conn.build_seg(FLAG_SYN | FLAG_ACK, iss, Some(our_mss), &[]);
                                conn.snd_nxt = iss.wrapping_add(1);
                                conn.rtx_deadline = Some(now + INITIAL_RTO);
                                conn.last_active = now;
                                emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &syn_ack);
                            }
                            ConnectStatus::Failed(e) => {
                                if verbose {
                                    eprintln!(
                                        "[serial-nat] TCP outbound connect {}:{} failed: {e}",
                                        key.remote_ip, key.remote_port
                                    );
                                }
                                let rst = build_tcp_segment(TcpBuildArgs {
                                    src_ip: key.remote_ip,
                                    dst_ip: key.guest_ip,
                                    src_port: key.remote_port,
                                    dst_port: key.guest_port,
                                    seq: 0,
                                    ack: conn.rcv_nxt,
                                    flags: FLAG_RST | FLAG_ACK,
                                    window: 0,
                                    mss: None,
                                    payload: &[],
                                });
                                emit_ip(key.remote_ip, key.guest_ip, PROTO_TCP, &rst);
                                dead.push(key);
                            }
                        }
                    }
                    continue;
                }
                TcpState::TimeWait(until) => {
                    if now >= until {
                        dead.push(key);
                    }
                    continue;
                }
                _ => {}
            }

            // Flush buffered guest->host data.
            if !conn.flush_to_host(&mut emit_ip) {
                conn.send_rst(&mut emit_ip);
                dead.push(key);
                continue;
            }

            // Read new host->guest data and transmit within window.
            if !conn.read_from_host(now) {
                conn.send_rst(&mut emit_ip);
                dead.push(key);
                continue;
            }
            conn.transmit_pending(now, &mut emit_ip);

            // Check retransmit timeout.
            if let Some(deadline) = conn.rtx_deadline {
                if now >= deadline {
                    if conn.retries >= MAX_RETRIES {
                        if verbose {
                            eprintln!(
                                "[serial-nat] TCP retransmit limit reached {}:{} <-> {}:{}",
                                key.guest_ip, key.guest_port, key.remote_ip, key.remote_port
                            );
                        }
                        conn.send_rst(&mut emit_ip);
                        dead.push(key);
                        continue;
                    }
                    conn.retries += 1;
                    conn.rto = (conn.rto * 2).min(MAX_RTO);
                    conn.rtx_deadline = Some(now + conn.rto);
                    conn.retransmit_earliest(our_mss, &mut emit_ip);
                }
            }

            // Check idle timeout.
            let idle_limit = match conn.state {
                TcpState::Established => ESTABLISHED_IDLE_TIMEOUT,
                _ => HALF_CLOSED_TIMEOUT,
            };
            if now.duration_since(conn.last_active) >= idle_limit {
                if verbose {
                    eprintln!(
                        "[serial-nat] TCP idle timeout {}:{} <-> {}:{}",
                        key.guest_ip, key.guest_port, key.remote_ip, key.remote_port
                    );
                }
                conn.send_rst(&mut emit_ip);
                dead.push(key);
            }
        }

        for k in dead {
            self.conns.remove(&k);
        }
    }
}

/// Handles a TCP segment for an established or closing connection.
/// Returns `false` if the connection is now `Closed` and should be removed.
fn process_established_segment<F>(
    conn: &mut TcpConn,
    seg: TcpSegment<'_>,
    our_mss: u16,
    now: Instant,
    emit_ip: &mut F,
) -> bool
where
    F: FnMut(Ipv4Addr, Ipv4Addr, u8, &[u8]),
{
    let old_peer_wnd = conn.peer_wnd;

    // 1. Process ACK field.
    if seg.flags & FLAG_ACK != 0 {
        conn.peer_wnd = seg.window;
        if seq_gt(seg.ack, conn.snd_una) && seq_le(seg.ack, conn.snd_nxt) {
            let acked = seg.ack.wrapping_sub(conn.snd_una) as usize;
            let data_acked = acked.min(conn.snd_buf.len());
            conn.snd_buf.drain(..data_acked);
            conn.snd_una = seg.ack;

            if conn.fin_sent && acked > data_acked {
                conn.fin_acked = true;
                match conn.state {
                    TcpState::FinWait1 => {
                        conn.state = if conn.guest_fin_rcvd {
                            TcpState::TimeWait(now + TIME_WAIT_DURATION)
                        } else {
                            TcpState::FinWait2
                        };
                    }
                    TcpState::Closing => {
                        conn.state = TcpState::TimeWait(now + TIME_WAIT_DURATION);
                    }
                    TcpState::LastAck => {
                        return false; // Closed cleanly!
                    }
                    _ => {}
                }
            }

            conn.rto = INITIAL_RTO;
            conn.retries = 0;
            conn.dup_acks = 0;
            conn.rtx_deadline = if conn.snd_una != conn.snd_nxt {
                Some(now + conn.rto)
            } else {
                None
            };
        } else if seg.ack == conn.snd_una
            && conn.snd_una != conn.snd_nxt
            && seg.payload.is_empty()
            && (seg.flags & FLAG_FIN == 0)
            && seg.window == old_peer_wnd
        {
            conn.dup_acks += 1;
            if conn.dup_acks == 3 {
                // Fast retransmit earliest unacked segment.
                conn.retransmit_earliest(our_mss, emit_ip);
                conn.rtx_deadline = Some(now + conn.rto);
            }
        }
    }

    // 2. Process incoming payload and FIN from guest.
    let seg_has_fin = (seg.flags & FLAG_FIN) != 0;
    let mut need_ack = false;

    if !seg.payload.is_empty() || seg_has_fin {
        let seg_end = seg.seq.wrapping_add(seg.payload.len() as u32);

        if seq_le(seg.seq, conn.rcv_nxt) {
            let overlap = conn.rcv_nxt.wrapping_sub(seg.seq) as usize;
            if overlap <= seg.payload.len() {
                let fresh = &seg.payload[overlap..];
                let space = OUR_RCV_BUF_CAP.saturating_sub(conn.to_host.len());
                let take = fresh.len().min(space);
                if take > 0 {
                    conn.to_host.extend(&fresh[..take]);
                    conn.rcv_nxt = conn.rcv_nxt.wrapping_add(take as u32);
                }

                // Accept FIN only if we accepted the entire payload up to FIN.
                if seg_has_fin && take == fresh.len() && !conn.guest_fin_rcvd {
                    conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                    conn.guest_fin_rcvd = true;
                    conn.state = match conn.state {
                        TcpState::Established => TcpState::CloseWait,
                        TcpState::FinWait1 => {
                            if conn.fin_acked {
                                TcpState::TimeWait(now + TIME_WAIT_DURATION)
                            } else {
                                TcpState::Closing
                            }
                        }
                        TcpState::FinWait2 => TcpState::TimeWait(now + TIME_WAIT_DURATION),
                        other => other,
                    };
                }
                need_ack = true;
            } else if seq_le(seg_end, conn.rcv_nxt) {
                // Pure duplicate segment (or keepalive probe): ACK our current rcv_nxt.
                need_ack = true;
            }
        } else {
            // Out-of-order gap: send duplicate ACK so guest retransmits missing segment.
            need_ack = true;
        }
    }

    // Flush any newly received guest data to host stream right away.
    if !conn.flush_to_host(emit_ip) {
        conn.send_rst(emit_ip);
        return false;
    }

    if need_ack {
        conn.send_ack(emit_ip);
    }

    // Read/send any further host->guest data now that peer_wnd or snd_una may have advanced.
    if !conn.read_from_host(now) {
        conn.send_rst(emit_ip);
        return false;
    }
    conn.transmit_pending(now, emit_ip);

    true
}

enum ConnectStatus {
    Pending,
    Connected,
    Failed(io::Error),
}

fn connect_nonblocking(addr: SocketAddrV4) -> io::Result<(TcpStream, bool)> {
    // SAFETY: Standard POSIX non-blocking IPv4 TCP socket creation and connect.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            let err = io::Error::last_os_error();
            libc::close(fd);
            return Err(err);
        }
        let stream = TcpStream::from_raw_fd(fd);
        let _ = stream.set_nodelay(true);

        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        {
            sa.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = addr.port().to_be();
        sa.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(addr.ip().octets()),
        };

        let rc = libc::connect(
            stream.as_raw_fd(),
            (&sa as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if rc == 0 {
            return Ok((stream, true));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINPROGRESS) {
            return Ok((stream, false));
        }
        Err(err)
    }
}

fn check_nonblocking_connect(stream: &TcpStream) -> ConnectStatus {
    let fd = stream.as_raw_fd();
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: valid pollfd pointer and getsockopt buffer.
    unsafe {
        let rc = libc::poll(&mut pfd, 1, 0);
        if rc <= 0 {
            return ConnectStatus::Pending;
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut so_err as *mut libc::c_int).cast(),
            &mut len,
        ) != 0
        {
            return ConnectStatus::Failed(io::Error::last_os_error());
        }
        if so_err != 0 {
            return ConnectStatus::Failed(io::Error::from_raw_os_error(so_err));
        }
    }
    match stream.peer_addr() {
        Ok(_) => ConnectStatus::Connected,
        Err(e) => ConnectStatus::Failed(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_checksum_and_mss_option_round_trip() {
        let src = Ipv4Addr::new(10, 0, 2, 2);
        let dst = Ipv4Addr::new(10, 0, 2, 15);
        let raw = build_tcp_segment(TcpBuildArgs {
            src_ip: src,
            dst_ip: dst,
            src_port: 41000,
            dst_port: 80,
            seq: 0x0102_0304,
            ack: 0,
            flags: FLAG_SYN,
            window: 4096,
            mss: Some(512),
            payload: &[],
        });
        assert_eq!(raw.len(), 24);
        assert_eq!(transport_checksum(src, dst, PROTO_TCP, &raw), 0);

        let parsed = TcpSegment::parse(src, dst, &raw).unwrap();
        assert_eq!(parsed.src_port, 41000);
        assert_eq!(parsed.dst_port, 80);
        assert_eq!(parsed.seq, 0x0102_0304);
        assert_eq!(parsed.flags, FLAG_SYN);
        assert_eq!(parsed.window, 4096);
        assert_eq!(parsed.mss, Some(512));
        assert!(parsed.payload.is_empty());

        // Flip a payload/header bit -> checksum must fail.
        let mut bad = raw;
        bad[15] ^= 0x01;
        assert!(TcpSegment::parse(src, dst, &bad).is_none());
    }

    #[test]
    fn seq_wrapping_arithmetic() {
        let near_max = u32::MAX - 10;
        let wrapped = near_max.wrapping_add(50);
        assert!(seq_lt(near_max, wrapped));
        assert!(seq_gt(wrapped, near_max));
        assert!(seq_le(near_max, near_max));
        assert!(seq_ge(wrapped, wrapped));
    }
}
