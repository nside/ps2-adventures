//! RFC 1661 / RFC 1662 / RFC 1332 Point-to-Point Protocol (PPP) framing and
//! control-protocol engine (HDLC-like async framing, LCP, IPCP, and IPv4).
//!
//! Enables `serial-nat --ppp` to act as a zero-`sudo` userspace PPP server for
//! MS-DOS (`mTCP`/`EPPPD`/Trumpet), Windows 3.1/95, classic Mac, Amiga, and
//! vintage Unix guests over RS-232 or an emulator PTY.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

// --- RFC 1662 Async HDLC-like framing constants ---

/// HDLC Flag Sequence (`0x7E`).
pub const FLAG: u8 = 0x7E;
/// HDLC Control Escape (`0x7D`).
pub const ESCAPE: u8 = 0x7D;
/// Bit 5 XOR complement mask used for escaping (`0x20`).
pub const ESCAPE_XOR: u8 = 0x20;
/// HDLC All-Stations Address (`0xFF`).
pub const ADDR_ALL_STATIONS: u8 = 0xFF;
/// HDLC Unnumbered Information (UI) Control (`0x03`).
pub const CTRL_UI: u8 = 0x03;

/// Initial 16-bit PPP FCS value (RFC 1662 Appendix C.2).
pub const PPP_INIT_FCS16: u16 = 0xFFFF;
/// Good final 16-bit PPP FCS residual value (RFC 1662 Appendix C.2).
pub const PPP_GOOD_FCS16: u16 = 0xF0B8;

/// Default Async-Control-Character-Map escaping all ASCII control chars `0x00..=0x1F`.
pub const DEFAULT_ACCM: u32 = 0xFFFF_FFFF;
/// Default PPP Maximum-Receive-Unit (RFC 1661 §6.1).
pub const DEFAULT_PPP_MRU: u16 = 1500;
/// Minimum MRU accepted from a peer (RFC 791 minimum IPv4 MTU).
pub const MIN_PPP_MRU: u16 = 68;
/// Maximum MRU accepted for local receive buffer sizing.
pub const MAX_PPP_MRU: u16 = 2048;
/// Default maximum decoded (unescaped) PPP frame buffer size including header and FCS.
pub const DEFAULT_MAX_PPP_FRAME_LEN: usize = 2064;
/// Default restart timeout for retransmitting unacknowledged Configure-Requests.
pub const RESTART_TIMEOUT: Duration = Duration::from_secs(3);

// --- PPP Protocol Numbers (RFC 1661 / RFC 1332 / IANA) ---

/// Internet Protocol version 4 (`0x0021`).
pub const PROTO_IPV4: u16 = 0x0021;
/// IPv4 Control Protocol (`0x8021`).
pub const PROTO_IPCP: u16 = 0x8021;
/// IPv6 Control Protocol (`0x8057`).
pub const PROTO_IPV6CP: u16 = 0x8057;
/// Compression Control Protocol (`0x80FD`).
pub const PROTO_CCP: u16 = 0x80FD;
/// Link Control Protocol (`0xC021`).
pub const PROTO_LCP: u16 = 0xC021;

// --- RFC 1661 Control Protocol Packet Codes ---

pub const CODE_CONF_REQ: u8 = 1;
pub const CODE_CONF_ACK: u8 = 2;
pub const CODE_CONF_NAK: u8 = 3;
pub const CODE_CONF_REJ: u8 = 4;
pub const CODE_TERM_REQ: u8 = 5;
pub const CODE_TERM_ACK: u8 = 6;
pub const CODE_CODE_REJ: u8 = 7;
pub const CODE_PROTO_REJ: u8 = 8;
pub const CODE_ECHO_REQ: u8 = 9;
pub const CODE_ECHO_REPLY: u8 = 10;
pub const CODE_DISCARD_REQ: u8 = 11;

// --- LCP Configuration Option Types (RFC 1661 §6 / RFC 1662 §7.1) ---

pub const LCP_OPT_MRU: u8 = 1;
pub const LCP_OPT_ACCM: u8 = 2;
pub const LCP_OPT_AUTH_PROTO: u8 = 3;
pub const LCP_OPT_QUALITY_PROTO: u8 = 4;
pub const LCP_OPT_MAGIC_NUMBER: u8 = 5;
pub const LCP_OPT_PFC: u8 = 7;
pub const LCP_OPT_ACFC: u8 = 8;

// --- IPCP Configuration Option Types (RFC 1332 / RFC 1877) ---

pub const IPCP_OPT_IP_COMPRESSION: u8 = 2;
pub const IPCP_OPT_IP_ADDR: u8 = 3;
pub const IPCP_OPT_PRIMARY_DNS: u8 = 129;
pub const IPCP_OPT_PRIMARY_NBNS: u8 = 130;
pub const IPCP_OPT_SECONDARY_DNS: u8 = 131;
pub const IPCP_OPT_SECONDARY_NBNS: u8 = 132;

// --- RFC 1662 Appendix C.2 16-bit CCITT PPP FCS ---

const fn make_fcs16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut b = 0usize;
    while b < 256 {
        let mut v = b as u16;
        let mut bit = 0;
        while bit < 8 {
            if (v & 1) != 0 {
                v = (v >> 1) ^ 0x8408;
            } else {
                v >>= 1;
            }
            bit += 1;
        }
        table[b] = v;
        b += 1;
    }
    table
}

const FCS16_TABLE: [u16; 256] = make_fcs16_table();

/// Updates a running 16-bit CCITT PPP FCS over `data` (polynomial `0x8408`).
pub fn ppp_fcs16(mut fcs: u16, data: &[u8]) -> u16 {
    for &byte in data {
        fcs = (fcs >> 8) ^ FCS16_TABLE[((fcs ^ u16::from(byte)) & 0xFF) as usize];
    }
    fcs
}

/// Computes the ones'-complement 16-bit PPP FCS to append (LSB first) to a frame.
pub fn compute_fcs16(data: &[u8]) -> u16 {
    ppp_fcs16(PPP_INIT_FCS16, data) ^ 0xFFFF
}

/// Verifies a raw unescaped PPP frame including its trailing 2-byte FCS against
/// the RFC 1662 good residual (`0xF0B8`).
pub fn verify_fcs16(frame_with_fcs: &[u8]) -> bool {
    frame_with_fcs.len() >= 3 && ppp_fcs16(PPP_INIT_FCS16, frame_with_fcs) == PPP_GOOD_FCS16
}

// --- RFC 1662 Frame Encoding & Streaming Decoding ---

/// Framing options applied when transmitting a PPP frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Async-Control-Character-Map: bit `b` set escapes control byte `b < 0x20`.
    pub accm: u32,
    /// Omit `0xFF 0x03` Address/Control header on non-LCP frames.
    pub acfc: bool,
    /// Compress 2-byte protocol `< 0x0100` (with odd LSB) to 1 byte on non-LCP frames.
    pub pfc: bool,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            accm: DEFAULT_ACCM,
            acfc: false,
            pfc: false,
        }
    }
}

#[inline]
fn push_escaped(byte: u8, accm: u32, out: &mut Vec<u8>) {
    if byte == FLAG || byte == ESCAPE || (byte < 0x20 && (accm & (1u32 << byte)) != 0) {
        out.push(ESCAPE);
        out.push(byte ^ ESCAPE_XOR);
    } else {
        out.push(byte);
    }
}

/// Encodes a PPP frame (`protocol` + `payload`) using RFC 1662 HDLC-like
/// async framing with 16-bit FCS, appending directly to `out`.
///
/// Per RFC 1662 §7.1 and RFC 1661 §6.5–6.6, LCP (`0xC021`) frames always use
/// the default ACCM (`0xFFFF_FFFF`) and uncompressed Address/Control/Protocol
/// headers regardless of `opts`.
pub fn encode_frame_into(protocol: u16, payload: &[u8], opts: EncodeOptions, out: &mut Vec<u8>) {
    let is_lcp = protocol == PROTO_LCP;
    let eff_accm = if is_lcp { DEFAULT_ACCM } else { opts.accm };
    let eff_acfc = !is_lcp && opts.acfc;
    let eff_pfc = !is_lcp && opts.pfc && protocol < 0x0100 && (protocol & 1) == 1;

    let mut hdr = [0u8; 4];
    let mut hdr_len = 0usize;
    if !eff_acfc {
        hdr[hdr_len] = ADDR_ALL_STATIONS;
        hdr[hdr_len + 1] = CTRL_UI;
        hdr_len += 2;
    }
    if eff_pfc {
        hdr[hdr_len] = (protocol & 0xFF) as u8;
        hdr_len += 1;
    } else {
        let pb = protocol.to_be_bytes();
        hdr[hdr_len] = pb[0];
        hdr[hdr_len + 1] = pb[1];
        hdr_len += 2;
    }

    let hdr_slice = &hdr[..hdr_len];
    let mut fcs = ppp_fcs16(PPP_INIT_FCS16, hdr_slice);
    fcs = ppp_fcs16(fcs, payload);
    fcs ^= 0xFFFF;
    let fcs_bytes = fcs.to_le_bytes();

    out.reserve(payload.len() + 16);
    out.push(FLAG);
    for &b in hdr_slice {
        push_escaped(b, eff_accm, out);
    }
    for &b in payload {
        push_escaped(b, eff_accm, out);
    }
    for &b in &fcs_bytes {
        push_escaped(b, eff_accm, out);
    }
    out.push(FLAG);
}

/// Encodes a PPP frame into a newly allocated buffer.
pub fn encode_frame(protocol: u16, payload: &[u8], opts: EncodeOptions) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 16);
    encode_frame_into(protocol, payload, opts, &mut out);
    out
}

/// Decoded, FCS-verified PPP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppFrame {
    pub protocol: u16,
    pub payload: Vec<u8>,
}

/// Streaming RFC 1662 HDLC-like async PPP frame decoder.
///
/// Validates the 16-bit CCITT FCS (`0xF0B8` residual), supports both standard
/// (`0xFF 0x03`) and ACFC-compressed headers as well as 1-byte (PFC) and
/// 2-byte protocols, strips flagged RX ACCM control characters, and recovers
/// cleanly from line noise, abort sequences (`0x7D 0x7E`), bad FCS, and
/// oversized frames.
#[derive(Debug, Clone)]
pub struct PppDecoder {
    buf: Vec<u8>,
    max_frame_len: usize,
    rx_accm: u32,
    escaped: bool,
    oversized: bool,
    pub frames_ok: u64,
    pub bad_fcs_drops: u64,
    pub oversized_drops: u64,
    pub aborted_frames: u64,
    pub short_frames: u64,
}

impl Default for PppDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PPP_FRAME_LEN)
    }
}

impl PppDecoder {
    pub fn new(max_frame_len: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_frame_len.min(DEFAULT_MAX_PPP_FRAME_LEN)),
            max_frame_len,
            rx_accm: 0,
            escaped: false,
            oversized: false,
            frames_ok: 0,
            bad_fcs_drops: 0,
            oversized_drops: 0,
            aborted_frames: 0,
            short_frames: 0,
        }
    }

    /// Sets the receiving Async-Control-Character-Map (RFC 1662 §4.2).
    /// Unescaped bytes `< 0x20` with their bit set in `accm` are silently discarded.
    pub fn set_rx_accm(&mut self, accm: u32) {
        self.rx_accm = accm;
    }

    /// Returns the currently active RX ACCM.
    pub fn rx_accm(&self) -> u32 {
        self.rx_accm
    }

    /// Feeds a single raw wire byte into the decoder, returning a verified
    /// `PppFrame` when a valid frame completes on a `0x7E` flag.
    pub fn push_byte(&mut self, byte: u8) -> Option<PppFrame> {
        if byte == FLAG {
            if self.escaped {
                // RFC 1662 §4.2: 0x7D 0x7E is an abort sequence.
                self.escaped = false;
                self.oversized = false;
                self.buf.clear();
                self.aborted_frames += 1;
                return None;
            }
            if self.oversized {
                self.oversized = false;
                self.buf.clear();
                self.oversized_drops += 1;
                return None;
            }
            if self.buf.is_empty() {
                return None;
            }
            return self.finish_frame();
        }

        // RFC 1662 §4.2: discard unescaped control characters flagged in RX ACCM
        // prior to escape processing and FCS computation.
        if byte < 0x20 && (self.rx_accm & (1u32 << byte)) != 0 {
            return None;
        }

        if self.oversized {
            return None;
        }

        if self.escaped {
            self.escaped = false;
            self.push_raw(byte ^ ESCAPE_XOR);
            return None;
        }

        if byte == ESCAPE {
            self.escaped = true;
            return None;
        }

        self.push_raw(byte);
        None
    }

    /// Feeds a slice of raw wire bytes into the decoder, returning all valid frames.
    pub fn push_bytes(&mut self, data: &[u8]) -> Vec<PppFrame> {
        let mut frames = Vec::new();
        for &b in data {
            if let Some(frame) = self.push_byte(b) {
                frames.push(frame);
            }
        }
        frames
    }

    fn push_raw(&mut self, byte: u8) {
        if self.buf.len() >= self.max_frame_len {
            self.oversized = true;
            self.escaped = false;
            self.buf.clear();
            return;
        }
        self.buf.push(byte);
    }

    fn finish_frame(&mut self) -> Option<PppFrame> {
        // Minimum valid frame: 1-byte compressed protocol + 2-byte FCS = 3 bytes.
        if self.buf.len() < 3 {
            self.buf.clear();
            self.short_frames += 1;
            return None;
        }

        if ppp_fcs16(PPP_INIT_FCS16, &self.buf) != PPP_GOOD_FCS16 {
            self.buf.clear();
            self.bad_fcs_drops += 1;
            return None;
        }

        let body_len = self.buf.len() - 2;
        let body = &self.buf[..body_len];

        // Optional HDLC Address/Control field (`0xFF 0x03`).
        let offset = if body.len() >= 2 && body[0] == ADDR_ALL_STATIONS && body[1] == CTRL_UI {
            2
        } else if body[0] == ADDR_ALL_STATIONS {
            // 0xFF is never a valid compressed PPP protocol; invalid Address/Control.
            self.buf.clear();
            self.short_frames += 1;
            return None;
        } else {
            0
        };

        if offset >= body.len() {
            self.buf.clear();
            self.short_frames += 1;
            return None;
        }

        // ISO 3309 Protocol field: odd first byte => 1-byte compressed (PFC);
        // even first byte => 2-byte protocol with odd second byte.
        let (protocol, payload_start) = if (body[offset] & 0x01) != 0 {
            (u16::from(body[offset]), offset + 1)
        } else {
            if offset + 2 > body.len() || (body[offset + 1] & 0x01) == 0 {
                self.buf.clear();
                self.short_frames += 1;
                return None;
            }
            (
                u16::from_be_bytes([body[offset], body[offset + 1]]),
                offset + 2,
            )
        };

        let payload = body[payload_start..].to_vec();
        self.buf.clear();
        self.frames_ok += 1;
        Some(PppFrame { protocol, payload })
    }
}

// --- RFC 1661 Control Protocol Helpers ---

/// RFC 1661 §4.1 negotiation automaton state for LCP and IPCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpState {
    /// Layer closed or terminated.
    Closed,
    /// Ready to initiate; initial Configure-Request not yet sent.
    Starting,
    /// Our Configure-Request sent; awaiting peer Ack and peer Request.
    ReqSent,
    /// Our Configure-Request was Acked; awaiting acceptable peer Request.
    AckRcvd,
    /// We Acked peer's Configure-Request; awaiting peer Ack to ours.
    AckSent,
    /// Both directions negotiated and Acked — protocol is open.
    Opened,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CpPacket<'a> {
    code: u8,
    id: u8,
    data: &'a [u8],
    raw: &'a [u8],
}

fn parse_cp_packet(payload: &[u8]) -> Option<CpPacket<'_>> {
    if payload.len() < 4 {
        return None;
    }
    let code = payload[0];
    let id = payload[1];
    let length = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    if length < 4 || length > payload.len() {
        return None;
    }
    Some(CpPacket {
        code,
        id,
        data: &payload[4..length],
        raw: &payload[..length],
    })
}

fn build_cp_packet(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let total_len = 4 + data.len();
    debug_assert!(total_len <= usize::from(u16::MAX));
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(code);
    pkt.push(id);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(data);
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CpOption<'a> {
    opt_type: u8,
    data: &'a [u8],
    raw: &'a [u8],
}

/// Parses TLV configuration options (`[type, len, data...]`).
/// Returns `None` if any option is malformed (`len < 2` or truncated).
fn parse_options(mut bytes: &[u8]) -> Option<Vec<CpOption<'_>>> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 2 {
            return None;
        }
        let opt_type = bytes[0];
        let opt_len = usize::from(bytes[1]);
        if opt_len < 2 || opt_len > bytes.len() {
            return None;
        }
        let raw = &bytes[..opt_len];
        let data = &bytes[2..opt_len];
        out.push(CpOption {
            opt_type,
            data,
            raw,
        });
        bytes = &bytes[opt_len..];
    }
    Some(out)
}

// --- PPP Session Configuration, Counters, and State Machine ---

/// Configuration for a userspace PPP server session.
#[derive(Debug, Clone)]
pub struct PppConfig {
    /// IPv4 address assigned to the guest via IPCP (default `10.0.2.15`).
    pub guest_ip: Ipv4Addr,
    /// Local gateway IPv4 address advertised to the guest via IPCP (default `10.0.2.2`).
    pub gateway_ip: Ipv4Addr,
    /// DNS server IPv4 address returned for RFC 1877 options 129/131 (default `10.0.2.2`).
    pub dns_ip: Ipv4Addr,
    /// Our advertised local LCP MRU (default `1500`).
    pub mru: u16,
    /// Log LCP/IPCP state transitions, options, and errors to stderr.
    pub verbose: bool,
}

impl Default for PppConfig {
    fn default() -> Self {
        let gateway_ip = Ipv4Addr::new(10, 0, 2, 2);
        Self {
            guest_ip: Ipv4Addr::new(10, 0, 2, 15),
            gateway_ip,
            dns_ip: gateway_ip,
            mru: DEFAULT_PPP_MRU,
            verbose: false,
        }
    }
}

/// Diagnostic counters for a PPP session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PppStats {
    pub frames_rx: u64,
    pub frames_tx: u64,
    pub ipv4_rx: u64,
    pub ipv4_tx: u64,
    pub lcp_rx: u64,
    pub lcp_tx: u64,
    pub ipcp_rx: u64,
    pub ipcp_tx: u64,
    pub echo_replies_tx: u64,
    pub protocol_rejects_tx: u64,
    pub bad_fcs_drops: u64,
    pub oversized_drops: u64,
    pub aborted_frames: u64,
    pub short_frames: u64,
}

#[derive(Debug, Clone, Copy)]
struct PeerLcpParams {
    mru: u16,
    tx_accm: u32,
    magic: u32,
    pfc: bool,
    acfc: bool,
}

impl Default for PeerLcpParams {
    fn default() -> Self {
        Self {
            mru: DEFAULT_PPP_MRU,
            tx_accm: DEFAULT_ACCM,
            magic: 0,
            pfc: false,
            acfc: false,
        }
    }
}

/// RFC 1661 / RFC 1662 / RFC 1332 PPP session managing HDLC framing, LCP,
/// IPCP, and IPv4 packet encapsulation.
pub struct PppSession {
    config: PppConfig,
    decoder: PppDecoder,
    // LCP state
    lcp_state: CpState,
    lcp_next_id: u8,
    lcp_conf_req_id: u8,
    lcp_last_tx: Option<Instant>,
    lcp_offer_mru: bool,
    lcp_offer_accm: bool,
    local_mru: u16,
    local_rx_accm: u32,
    local_magic: u32,
    pending_peer_lcp: PeerLcpParams,
    active_peer_lcp: PeerLcpParams,
    // IPCP state
    ipcp_state: CpState,
    ipcp_next_id: u8,
    ipcp_conf_req_id: u8,
    ipcp_last_tx: Option<Instant>,
    ipcp_offer_ip: bool,
    assigned_guest_ip: Option<Ipv4Addr>,
    // Counters
    stats: PppStats,
}

impl PppSession {
    pub fn new(config: PppConfig) -> Self {
        let local_mru = config.mru.clamp(MIN_PPP_MRU, MAX_PPP_MRU);
        let max_frame = usize::from(local_mru).max(usize::from(DEFAULT_PPP_MRU)) + 64;
        Self {
            config,
            decoder: PppDecoder::new(max_frame),
            lcp_state: CpState::Starting,
            lcp_next_id: 1,
            lcp_conf_req_id: 0,
            lcp_last_tx: None,
            lcp_offer_mru: true,
            lcp_offer_accm: true,
            local_mru,
            local_rx_accm: 0,
            local_magic: 0,
            pending_peer_lcp: PeerLcpParams::default(),
            active_peer_lcp: PeerLcpParams::default(),
            ipcp_state: CpState::Closed,
            ipcp_next_id: 1,
            ipcp_conf_req_id: 0,
            ipcp_last_tx: None,
            ipcp_offer_ip: true,
            assigned_guest_ip: None,
            stats: PppStats::default(),
        }
    }

    pub fn config(&self) -> &PppConfig {
        &self.config
    }

    pub fn lcp_state(&self) -> CpState {
        self.lcp_state
    }

    pub fn ipcp_state(&self) -> CpState {
        self.ipcp_state
    }

    pub fn is_lcp_up(&self) -> bool {
        self.lcp_state == CpState::Opened
    }

    /// Returns `true` when both LCP and IPCP are `Opened` and IPv4 forwarding is active.
    pub fn is_ip_up(&self) -> bool {
        self.lcp_state == CpState::Opened && self.ipcp_state == CpState::Opened
    }

    pub fn peer_mru(&self) -> u16 {
        self.active_peer_lcp.mru
    }

    pub fn peer_tx_accm(&self) -> u32 {
        self.active_peer_lcp.tx_accm
    }

    pub fn peer_pfc(&self) -> bool {
        self.active_peer_lcp.pfc
    }

    pub fn peer_acfc(&self) -> bool {
        self.active_peer_lcp.acfc
    }

    pub fn peer_magic(&self) -> u32 {
        self.active_peer_lcp.magic
    }

    pub fn assigned_guest_ip(&self) -> Option<Ipv4Addr> {
        self.assigned_guest_ip
    }

    /// Returns current session and decoder statistics.
    pub fn stats(&self) -> PppStats {
        PppStats {
            bad_fcs_drops: self.decoder.bad_fcs_drops,
            oversized_drops: self.decoder.oversized_drops,
            aborted_frames: self.decoder.aborted_frames,
            short_frames: self.decoder.short_frames,
            ..self.stats
        }
    }

    /// Drives LCP and IPCP startup and Configure-Request retransmission timers.
    pub fn poll(&mut self, now: Instant, tx_out: &mut Vec<u8>) {
        match self.lcp_state {
            CpState::Starting => {
                self.send_lcp_conf_req(now, tx_out, true);
                self.set_lcp_state(CpState::ReqSent);
            }
            CpState::ReqSent | CpState::AckSent => {
                if self
                    .lcp_last_tx
                    .is_none_or(|t| now.saturating_duration_since(t) >= RESTART_TIMEOUT)
                {
                    self.send_lcp_conf_req(now, tx_out, false);
                }
            }
            CpState::Opened => match self.ipcp_state {
                CpState::Starting => {
                    self.send_ipcp_conf_req(now, tx_out, true);
                    self.set_ipcp_state(CpState::ReqSent);
                }
                CpState::ReqSent | CpState::AckSent => {
                    if self
                        .ipcp_last_tx
                        .is_none_or(|t| now.saturating_duration_since(t) >= RESTART_TIMEOUT)
                    {
                        self.send_ipcp_conf_req(now, tx_out, false);
                    }
                }
                CpState::Closed | CpState::AckRcvd | CpState::Opened => {}
            },
            CpState::Closed | CpState::AckRcvd => {}
        }
    }

    /// Feeds raw serial bytes from the peer into the PPP decoder and state machine.
    ///
    /// Writes any generated PPP control frames (LCP/IPCP/Echo-Reply/Protocol-Reject)
    /// into `tx_out`, and returns any inbound IPv4 packets received while both
    /// LCP and IPCP are `Opened`.
    pub fn feed_bytes(&mut self, bytes: &[u8], now: Instant, tx_out: &mut Vec<u8>) -> Vec<Vec<u8>> {
        let prev_bad_fcs = self.decoder.bad_fcs_drops;
        let frames = self.decoder.push_bytes(bytes);
        if self.config.verbose && self.decoder.bad_fcs_drops > prev_bad_fcs {
            eprintln!(
                "[serial-nat:ppp] dropped {} frame(s) with bad FCS (total={})",
                self.decoder.bad_fcs_drops - prev_bad_fcs,
                self.decoder.bad_fcs_drops
            );
        }

        let mut ipv4_out = Vec::new();
        for frame in frames {
            self.stats.frames_rx += 1;
            self.handle_frame(frame, now, tx_out, &mut ipv4_out);
        }
        ipv4_out
    }

    /// Frames an outbound IPv4 packet as PPP protocol `0x0021`, appending to `tx_out`.
    ///
    /// Returns `false` (without writing) if LCP or IPCP is not yet `Opened`.
    pub fn encode_ipv4_into(&mut self, ipv4_packet: &[u8], tx_out: &mut Vec<u8>) -> bool {
        if !self.is_ip_up() {
            return false;
        }
        let opts = self.tx_encode_options();
        encode_frame_into(PROTO_IPV4, ipv4_packet, opts, tx_out);
        self.stats.ipv4_tx += 1;
        self.stats.frames_tx += 1;
        true
    }

    fn tx_encode_options(&self) -> EncodeOptions {
        if self.lcp_state == CpState::Opened {
            EncodeOptions {
                accm: self.active_peer_lcp.tx_accm,
                acfc: self.active_peer_lcp.acfc,
                pfc: self.active_peer_lcp.pfc,
            }
        } else {
            EncodeOptions::default()
        }
    }

    fn alloc_lcp_id(&mut self) -> u8 {
        let id = self.lcp_next_id;
        self.lcp_next_id = self.lcp_next_id.wrapping_add(1);
        if self.lcp_next_id == 0 {
            self.lcp_next_id = 1;
        }
        id
    }

    fn alloc_ipcp_id(&mut self) -> u8 {
        let id = self.ipcp_next_id;
        self.ipcp_next_id = self.ipcp_next_id.wrapping_add(1);
        if self.ipcp_next_id == 0 {
            self.ipcp_next_id = 1;
        }
        id
    }

    fn set_lcp_state(&mut self, next: CpState) {
        if self.lcp_state != next {
            if self.config.verbose {
                eprintln!("[serial-nat:ppp] LCP {:?} -> {:?}", self.lcp_state, next);
            }
            self.lcp_state = next;
        }
    }

    fn set_ipcp_state(&mut self, next: CpState) {
        if self.ipcp_state != next {
            if self.config.verbose {
                eprintln!("[serial-nat:ppp] IPCP {:?} -> {:?}", self.ipcp_state, next);
            }
            self.ipcp_state = next;
        }
    }

    fn send_lcp(&mut self, code: u8, id: u8, data: &[u8], tx_out: &mut Vec<u8>) {
        let pkt = build_cp_packet(code, id, data);
        encode_frame_into(PROTO_LCP, &pkt, EncodeOptions::default(), tx_out);
        self.stats.lcp_tx += 1;
        self.stats.frames_tx += 1;
    }

    fn send_ipcp(&mut self, code: u8, id: u8, data: &[u8], tx_out: &mut Vec<u8>) {
        let pkt = build_cp_packet(code, id, data);
        let opts = self.tx_encode_options();
        encode_frame_into(PROTO_IPCP, &pkt, opts, tx_out);
        self.stats.ipcp_tx += 1;
        self.stats.frames_tx += 1;
    }

    fn send_lcp_conf_req(&mut self, now: Instant, tx_out: &mut Vec<u8>, fresh_id: bool) {
        if fresh_id || self.lcp_conf_req_id == 0 {
            self.lcp_conf_req_id = self.alloc_lcp_id();
        }
        let mut opts = Vec::with_capacity(12);
        if self.lcp_offer_mru {
            opts.push(LCP_OPT_MRU);
            opts.push(4);
            opts.extend_from_slice(&self.local_mru.to_be_bytes());
        }
        if self.lcp_offer_accm {
            opts.push(LCP_OPT_ACCM);
            opts.push(6);
            opts.extend_from_slice(&self.local_rx_accm.to_be_bytes());
        }
        if self.config.verbose {
            eprintln!(
                "[serial-nat:ppp] TX LCP Conf-Req id={} (mru={:?}, accm={:?})",
                self.lcp_conf_req_id,
                self.lcp_offer_mru.then_some(self.local_mru),
                self.lcp_offer_accm
                    .then(|| format!("0x{:08x}", self.local_rx_accm))
            );
        }
        self.lcp_last_tx = Some(now);
        self.send_lcp(CODE_CONF_REQ, self.lcp_conf_req_id, &opts, tx_out);
    }

    fn send_ipcp_conf_req(&mut self, now: Instant, tx_out: &mut Vec<u8>, fresh_id: bool) {
        if fresh_id || self.ipcp_conf_req_id == 0 {
            self.ipcp_conf_req_id = self.alloc_ipcp_id();
        }
        let mut opts = Vec::with_capacity(6);
        if self.ipcp_offer_ip {
            opts.push(IPCP_OPT_IP_ADDR);
            opts.push(6);
            opts.extend_from_slice(&self.config.gateway_ip.octets());
        }
        if self.config.verbose {
            eprintln!(
                "[serial-nat:ppp] TX IPCP Conf-Req id={} (ip={:?})",
                self.ipcp_conf_req_id,
                self.ipcp_offer_ip.then_some(self.config.gateway_ip)
            );
        }
        self.ipcp_last_tx = Some(now);
        self.send_ipcp(CODE_CONF_REQ, self.ipcp_conf_req_id, &opts, tx_out);
    }

    fn on_lcp_opened(&mut self, now: Instant, tx_out: &mut Vec<u8>) {
        self.active_peer_lcp = self.pending_peer_lcp;
        self.decoder.set_rx_accm(self.local_rx_accm);
        self.set_lcp_state(CpState::Opened);
        if self.config.verbose {
            eprintln!(
                "[serial-nat:ppp] LCP OPENED (peer_mru={}, tx_accm=0x{:08x}, pfc={}, acfc={})",
                self.active_peer_lcp.mru,
                self.active_peer_lcp.tx_accm,
                self.active_peer_lcp.pfc,
                self.active_peer_lcp.acfc
            );
        }
        // Start IPCP immediately upon LCP reaching Opened.
        self.ipcp_offer_ip = true;
        self.assigned_guest_ip = None;
        self.send_ipcp_conf_req(now, tx_out, true);
        self.set_ipcp_state(CpState::ReqSent);
    }

    fn on_lcp_down(&mut self) {
        self.active_peer_lcp = PeerLcpParams::default();
        self.pending_peer_lcp = PeerLcpParams::default();
        self.decoder.set_rx_accm(0);
        self.ipcp_last_tx = None;
        self.ipcp_offer_ip = true;
        self.assigned_guest_ip = None;
        self.set_ipcp_state(CpState::Closed);
    }

    fn reset_local_lcp_offers(&mut self) {
        self.lcp_offer_mru = true;
        self.lcp_offer_accm = true;
        self.local_mru = self.config.mru.clamp(MIN_PPP_MRU, MAX_PPP_MRU);
        self.local_rx_accm = 0;
    }

    fn handle_frame(
        &mut self,
        frame: PppFrame,
        now: Instant,
        tx_out: &mut Vec<u8>,
        ipv4_out: &mut Vec<Vec<u8>>,
    ) {
        match frame.protocol {
            PROTO_LCP => {
                self.stats.lcp_rx += 1;
                self.handle_lcp(&frame.payload, now, tx_out);
            }
            PROTO_IPCP => {
                if self.lcp_state != CpState::Opened {
                    // RFC 1661 §3.6: discard non-LCP frames before LCP is Opened.
                    return;
                }
                self.stats.ipcp_rx += 1;
                self.handle_ipcp(&frame.payload, now, tx_out);
            }
            PROTO_IPV4 => {
                if !self.is_ip_up() {
                    return;
                }
                self.stats.ipv4_rx += 1;
                ipv4_out.push(frame.payload);
            }
            unknown_proto => {
                if self.lcp_state != CpState::Opened {
                    return;
                }
                self.send_protocol_reject(unknown_proto, &frame.payload, tx_out);
            }
        }
    }

    fn send_protocol_reject(&mut self, proto: u16, info: &[u8], tx_out: &mut Vec<u8>) {
        // RFC 1661 §5.7: total LCP packet length <= peer's established MRU.
        // LCP header = 4 bytes, Rejected-Protocol = 2 bytes.
        let max_info = usize::from(self.active_peer_lcp.mru).saturating_sub(6);
        let trunc_len = info.len().min(max_info);
        let mut data = Vec::with_capacity(2 + trunc_len);
        data.extend_from_slice(&proto.to_be_bytes());
        data.extend_from_slice(&info[..trunc_len]);
        let id = self.alloc_lcp_id();
        if self.config.verbose {
            eprintln!(
                "[serial-nat:ppp] TX LCP Protocol-Reject id={} proto=0x{:04x} ({} B)",
                id,
                proto,
                info.len()
            );
        }
        self.stats.protocol_rejects_tx += 1;
        self.send_lcp(CODE_PROTO_REJ, id, &data, tx_out);
    }

    fn handle_lcp(&mut self, payload: &[u8], now: Instant, tx_out: &mut Vec<u8>) {
        let Some(pkt) = parse_cp_packet(payload) else {
            return;
        };
        match pkt.code {
            CODE_CONF_REQ => self.handle_lcp_conf_req(pkt, now, tx_out),
            CODE_CONF_ACK => self.handle_lcp_conf_ack(pkt, now, tx_out),
            CODE_CONF_NAK => self.handle_lcp_conf_nak(pkt, now, tx_out),
            CODE_CONF_REJ => self.handle_lcp_conf_rej(pkt, now, tx_out),
            CODE_TERM_REQ => {
                if self.config.verbose {
                    eprintln!("[serial-nat:ppp] RX LCP Term-Req id={} -> Term-Ack", pkt.id);
                }
                self.send_lcp(CODE_TERM_ACK, pkt.id, pkt.data, tx_out);
                self.on_lcp_down();
                self.lcp_last_tx = None;
                self.set_lcp_state(CpState::Closed);
            }
            CODE_TERM_ACK => {
                if self.lcp_state == CpState::Opened {
                    self.on_lcp_down();
                    self.send_lcp_conf_req(now, tx_out, true);
                    self.set_lcp_state(CpState::ReqSent);
                }
            }
            CODE_CODE_REJ => {
                if self.config.verbose {
                    eprintln!("[serial-nat:ppp] RX LCP Code-Reject id={}", pkt.id);
                }
            }
            CODE_PROTO_REJ => {
                if pkt.data.len() >= 2 {
                    let rejected = u16::from_be_bytes([pkt.data[0], pkt.data[1]]);
                    if self.config.verbose {
                        eprintln!(
                            "[serial-nat:ppp] RX LCP Protocol-Reject for 0x{:04x}",
                            rejected
                        );
                    }
                    if rejected == PROTO_IPCP {
                        self.set_ipcp_state(CpState::Closed);
                    }
                }
            }
            CODE_ECHO_REQ => {
                // RFC 1661 §5.8: only valid when LCP is Opened; minimum 4-byte magic number.
                if self.lcp_state != CpState::Opened || pkt.data.len() < 4 {
                    return;
                }
                let mut reply = Vec::with_capacity(pkt.data.len());
                reply.extend_from_slice(&self.local_magic.to_be_bytes());
                reply.extend_from_slice(&pkt.data[4..]);
                if self.config.verbose {
                    eprintln!(
                        "[serial-nat:ppp] RX LCP Echo-Req id={} ({} B) -> Echo-Reply",
                        pkt.id,
                        pkt.data.len() - 4
                    );
                }
                self.stats.echo_replies_tx += 1;
                self.send_lcp(CODE_ECHO_REPLY, pkt.id, &reply, tx_out);
            }
            CODE_ECHO_REPLY | CODE_DISCARD_REQ => {
                // RFC 1661 §5.8–5.9: silently accept.
            }
            unknown => {
                let max_copy = usize::from(self.active_peer_lcp.mru).saturating_sub(4);
                let trunc = pkt.raw.len().min(max_copy);
                let id = self.alloc_lcp_id();
                if self.config.verbose {
                    eprintln!(
                        "[serial-nat:ppp] RX unknown LCP code {unknown} -> Code-Reject id={id}"
                    );
                }
                self.send_lcp(CODE_CODE_REJ, id, &pkt.raw[..trunc], tx_out);
            }
        }
    }

    fn handle_lcp_conf_req(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        let Some(options) = parse_options(pkt.data) else {
            return;
        };

        let mut rejected = Vec::new();
        let mut naked = Vec::new();
        let mut proposed = PeerLcpParams::default();

        for opt in options {
            let (opt_type, opt_data, raw_opt) = (opt.opt_type, opt.data, opt.raw);
            match opt_type {
                LCP_OPT_MRU if opt_data.len() == 2 => {
                    let mru = u16::from_be_bytes([opt_data[0], opt_data[1]]);
                    if mru < MIN_PPP_MRU {
                        naked.push(LCP_OPT_MRU);
                        naked.push(4);
                        naked.extend_from_slice(&MIN_PPP_MRU.to_be_bytes());
                    } else {
                        proposed.mru = mru;
                    }
                }
                LCP_OPT_ACCM if opt_data.len() == 4 => {
                    proposed.tx_accm =
                        u32::from_be_bytes([opt_data[0], opt_data[1], opt_data[2], opt_data[3]]);
                }
                LCP_OPT_MAGIC_NUMBER if opt_data.len() == 4 => {
                    let magic =
                        u32::from_be_bytes([opt_data[0], opt_data[1], opt_data[2], opt_data[3]]);
                    if magic == 0 || (self.local_magic != 0 && magic == self.local_magic) {
                        let suggestion = self.local_magic.wrapping_add(0x5053_3201) | 1;
                        naked.push(LCP_OPT_MAGIC_NUMBER);
                        naked.push(6);
                        naked.extend_from_slice(&suggestion.to_be_bytes());
                    } else {
                        proposed.magic = magic;
                    }
                }
                LCP_OPT_PFC if opt_data.is_empty() => {
                    proposed.pfc = true;
                }
                LCP_OPT_ACFC if opt_data.is_empty() => {
                    proposed.acfc = true;
                }
                _ => {
                    // Reject unsupported options (Auth, Quality, Callback, malformed len, etc.).
                    rejected.extend_from_slice(raw_opt);
                }
            }
        }

        // If LCP was not active yet or peer is renegotiating from Opened, originate our Conf-Req.
        let restarting = matches!(
            self.lcp_state,
            CpState::Starting | CpState::Closed | CpState::Opened
        );
        if restarting {
            if self.lcp_state == CpState::Opened {
                self.on_lcp_down();
            }
            self.reset_local_lcp_offers();
            self.send_lcp_conf_req(now, tx_out, true);
            self.set_lcp_state(CpState::ReqSent);
        }

        // RFC 1661 §4.1 priority: Configure-Reject > Configure-Nak > Configure-Ack.
        if !rejected.is_empty() {
            if self.config.verbose {
                eprintln!(
                    "[serial-nat:ppp] RX LCP Conf-Req id={} -> Conf-Rej ({} B)",
                    pkt.id,
                    rejected.len()
                );
            }
            self.send_lcp(CODE_CONF_REJ, pkt.id, &rejected, tx_out);
            if self.lcp_state == CpState::AckSent {
                self.set_lcp_state(CpState::ReqSent);
            }
        } else if !naked.is_empty() {
            if self.config.verbose {
                eprintln!(
                    "[serial-nat:ppp] RX LCP Conf-Req id={} -> Conf-Nak ({} B)",
                    pkt.id,
                    naked.len()
                );
            }
            self.send_lcp(CODE_CONF_NAK, pkt.id, &naked, tx_out);
            if self.lcp_state == CpState::AckSent {
                self.set_lcp_state(CpState::ReqSent);
            }
        } else {
            self.pending_peer_lcp = proposed;
            if self.config.verbose {
                eprintln!("[serial-nat:ppp] RX LCP Conf-Req id={} -> Conf-Ack", pkt.id);
            }
            self.send_lcp(CODE_CONF_ACK, pkt.id, pkt.data, tx_out);
            match self.lcp_state {
                CpState::ReqSent => self.set_lcp_state(CpState::AckSent),
                CpState::AckRcvd => self.on_lcp_opened(now, tx_out),
                CpState::AckSent => {}
                CpState::Closed | CpState::Starting | CpState::Opened => unreachable!(),
            }
        }
    }

    fn handle_lcp_conf_ack(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        if pkt.id != self.lcp_conf_req_id {
            return;
        }
        if self.config.verbose {
            eprintln!("[serial-nat:ppp] RX LCP Conf-Ack id={}", pkt.id);
        }
        match self.lcp_state {
            CpState::ReqSent => self.set_lcp_state(CpState::AckRcvd),
            CpState::AckSent => self.on_lcp_opened(now, tx_out),
            CpState::AckRcvd => {
                // Unexpected duplicate Ack: resend Configure-Request per RFC 1661.
                self.send_lcp_conf_req(now, tx_out, true);
                self.set_lcp_state(CpState::ReqSent);
            }
            CpState::Opened => {
                self.on_lcp_down();
                self.send_lcp_conf_req(now, tx_out, true);
                self.set_lcp_state(CpState::ReqSent);
            }
            CpState::Closed | CpState::Starting => {}
        }
    }

    fn handle_lcp_conf_nak(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        if pkt.id != self.lcp_conf_req_id {
            return;
        }
        let Some(options) = parse_options(pkt.data) else {
            return;
        };
        if self.config.verbose {
            eprintln!("[serial-nat:ppp] RX LCP Conf-Nak id={}", pkt.id);
        }
        for opt in options {
            match opt.opt_type {
                LCP_OPT_MRU if opt.data.len() == 2 => {
                    let suggested = u16::from_be_bytes([opt.data[0], opt.data[1]]);
                    self.local_mru = suggested.clamp(MIN_PPP_MRU, MAX_PPP_MRU);
                    self.lcp_offer_mru = true;
                }
                LCP_OPT_ACCM if opt.data.len() == 4 => {
                    let suggested =
                        u32::from_be_bytes([opt.data[0], opt.data[1], opt.data[2], opt.data[3]]);
                    self.local_rx_accm = suggested;
                    self.lcp_offer_accm = true;
                }
                _ => {}
            }
        }
        match self.lcp_state {
            CpState::ReqSent | CpState::AckSent => {
                self.send_lcp_conf_req(now, tx_out, true);
            }
            CpState::AckRcvd => {
                self.send_lcp_conf_req(now, tx_out, true);
                self.set_lcp_state(CpState::ReqSent);
            }
            CpState::Opened => {
                self.on_lcp_down();
                self.send_lcp_conf_req(now, tx_out, true);
                self.set_lcp_state(CpState::ReqSent);
            }
            CpState::Closed | CpState::Starting => {}
        }
    }

    fn handle_lcp_conf_rej(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        if pkt.id != self.lcp_conf_req_id {
            return;
        }
        let Some(options) = parse_options(pkt.data) else {
            return;
        };
        if self.config.verbose {
            eprintln!("[serial-nat:ppp] RX LCP Conf-Rej id={}", pkt.id);
        }
        for opt in options {
            match opt.opt_type {
                LCP_OPT_MRU => self.lcp_offer_mru = false,
                LCP_OPT_ACCM => {
                    self.lcp_offer_accm = false;
                    self.local_rx_accm = 0;
                }
                _ => {}
            }
        }
        match self.lcp_state {
            CpState::ReqSent | CpState::AckSent => {
                self.send_lcp_conf_req(now, tx_out, true);
            }
            CpState::AckRcvd => {
                self.send_lcp_conf_req(now, tx_out, true);
                self.set_lcp_state(CpState::ReqSent);
            }
            CpState::Opened => {
                self.on_lcp_down();
                self.send_lcp_conf_req(now, tx_out, true);
                self.set_lcp_state(CpState::ReqSent);
            }
            CpState::Closed | CpState::Starting => {}
        }
    }

    fn handle_ipcp(&mut self, payload: &[u8], now: Instant, tx_out: &mut Vec<u8>) {
        let Some(pkt) = parse_cp_packet(payload) else {
            return;
        };
        match pkt.code {
            CODE_CONF_REQ => self.handle_ipcp_conf_req(pkt, now, tx_out),
            CODE_CONF_ACK => self.handle_ipcp_conf_ack(pkt, now, tx_out),
            CODE_CONF_NAK => self.handle_ipcp_conf_nak(pkt, now, tx_out),
            CODE_CONF_REJ => self.handle_ipcp_conf_rej(pkt, now, tx_out),
            CODE_TERM_REQ => {
                if self.config.verbose {
                    eprintln!(
                        "[serial-nat:ppp] RX IPCP Term-Req id={} -> Term-Ack",
                        pkt.id
                    );
                }
                self.send_ipcp(CODE_TERM_ACK, pkt.id, pkt.data, tx_out);
                self.assigned_guest_ip = None;
                self.ipcp_last_tx = None;
                self.set_ipcp_state(CpState::Closed);
            }
            CODE_TERM_ACK => {
                if self.ipcp_state == CpState::Opened {
                    self.assigned_guest_ip = None;
                    self.send_ipcp_conf_req(now, tx_out, true);
                    self.set_ipcp_state(CpState::ReqSent);
                }
            }
            CODE_CODE_REJ => {
                if self.config.verbose {
                    eprintln!("[serial-nat:ppp] RX IPCP Code-Reject id={}", pkt.id);
                }
            }
            unknown => {
                let max_copy = usize::from(self.active_peer_lcp.mru).saturating_sub(4);
                let trunc = pkt.raw.len().min(max_copy);
                let id = self.alloc_ipcp_id();
                if self.config.verbose {
                    eprintln!(
                        "[serial-nat:ppp] RX unknown IPCP code {unknown} -> Code-Reject id={id}"
                    );
                }
                self.send_ipcp(CODE_CODE_REJ, id, &pkt.raw[..trunc], tx_out);
            }
        }
    }

    fn handle_ipcp_conf_req(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        let Some(options) = parse_options(pkt.data) else {
            return;
        };

        let mut rejected = Vec::new();
        let mut naked = Vec::new();
        let mut peer_ip: Option<Ipv4Addr> = None;

        for opt in options {
            let (opt_type, opt_data, raw_opt) = (opt.opt_type, opt.data, opt.raw);
            match opt_type {
                IPCP_OPT_IP_ADDR if opt_data.len() == 4 => {
                    let req_ip = Ipv4Addr::new(opt_data[0], opt_data[1], opt_data[2], opt_data[3]);
                    if req_ip == self.config.guest_ip {
                        peer_ip = Some(req_ip);
                    } else {
                        // Assign guest_ip if peer requested 0.0.0.0 or a mismatched address.
                        naked.push(IPCP_OPT_IP_ADDR);
                        naked.push(6);
                        naked.extend_from_slice(&self.config.guest_ip.octets());
                    }
                }
                IPCP_OPT_PRIMARY_DNS if opt_data.len() == 4 => {
                    let req_dns = Ipv4Addr::new(opt_data[0], opt_data[1], opt_data[2], opt_data[3]);
                    if req_dns != self.config.dns_ip {
                        naked.push(IPCP_OPT_PRIMARY_DNS);
                        naked.push(6);
                        naked.extend_from_slice(&self.config.dns_ip.octets());
                    }
                }
                IPCP_OPT_SECONDARY_DNS if opt_data.len() == 4 => {
                    let req_dns = Ipv4Addr::new(opt_data[0], opt_data[1], opt_data[2], opt_data[3]);
                    if req_dns != self.config.dns_ip {
                        naked.push(IPCP_OPT_SECONDARY_DNS);
                        naked.push(6);
                        naked.extend_from_slice(&self.config.dns_ip.octets());
                    }
                }
                _ => {
                    // Reject unsupported options (e.g., VJ compression opt 2, NBNS/WINS 130/132).
                    rejected.extend_from_slice(raw_opt);
                }
            }
        }

        let restarting = matches!(
            self.ipcp_state,
            CpState::Closed | CpState::Starting | CpState::Opened
        );
        if restarting {
            self.assigned_guest_ip = None;
            self.ipcp_offer_ip = true;
            self.send_ipcp_conf_req(now, tx_out, true);
            self.set_ipcp_state(CpState::ReqSent);
        }

        if !rejected.is_empty() {
            if self.config.verbose {
                eprintln!(
                    "[serial-nat:ppp] RX IPCP Conf-Req id={} -> Conf-Rej ({} B)",
                    pkt.id,
                    rejected.len()
                );
            }
            self.send_ipcp(CODE_CONF_REJ, pkt.id, &rejected, tx_out);
            if self.ipcp_state == CpState::AckSent {
                self.set_ipcp_state(CpState::ReqSent);
            }
        } else if !naked.is_empty() {
            if self.config.verbose {
                eprintln!(
                    "[serial-nat:ppp] RX IPCP Conf-Req id={} -> Conf-Nak (assigning guest={}, dns={})",
                    pkt.id, self.config.guest_ip, self.config.dns_ip
                );
            }
            self.send_ipcp(CODE_CONF_NAK, pkt.id, &naked, tx_out);
            if self.ipcp_state == CpState::AckSent {
                self.set_ipcp_state(CpState::ReqSent);
            }
        } else {
            if self.config.verbose {
                eprintln!(
                    "[serial-nat:ppp] RX IPCP Conf-Req id={} -> Conf-Ack",
                    pkt.id
                );
            }
            self.assigned_guest_ip = Some(peer_ip.unwrap_or(self.config.guest_ip));
            self.send_ipcp(CODE_CONF_ACK, pkt.id, pkt.data, tx_out);
            match self.ipcp_state {
                CpState::ReqSent => self.set_ipcp_state(CpState::AckSent),
                CpState::AckRcvd => {
                    self.set_ipcp_state(CpState::Opened);
                    if self.config.verbose {
                        eprintln!(
                            "[serial-nat:ppp] IPCP OPENED (guest={}, gateway={}, dns={})",
                            self.config.guest_ip, self.config.gateway_ip, self.config.dns_ip
                        );
                    }
                }
                CpState::AckSent => {}
                CpState::Closed | CpState::Starting | CpState::Opened => unreachable!(),
            }
        }
    }

    fn handle_ipcp_conf_ack(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        if pkt.id != self.ipcp_conf_req_id {
            return;
        }
        if self.config.verbose {
            eprintln!("[serial-nat:ppp] RX IPCP Conf-Ack id={}", pkt.id);
        }
        match self.ipcp_state {
            CpState::ReqSent => self.set_ipcp_state(CpState::AckRcvd),
            CpState::AckSent => {
                self.set_ipcp_state(CpState::Opened);
                if self.config.verbose {
                    eprintln!(
                        "[serial-nat:ppp] IPCP OPENED (guest={}, gateway={}, dns={})",
                        self.config.guest_ip, self.config.gateway_ip, self.config.dns_ip
                    );
                }
            }
            CpState::AckRcvd | CpState::Opened => {
                self.assigned_guest_ip = None;
                self.send_ipcp_conf_req(now, tx_out, true);
                self.set_ipcp_state(CpState::ReqSent);
            }
            CpState::Closed | CpState::Starting => {}
        }
    }

    fn handle_ipcp_conf_nak(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        if pkt.id != self.ipcp_conf_req_id {
            return;
        }
        if self.config.verbose {
            eprintln!("[serial-nat:ppp] RX IPCP Conf-Nak id={}", pkt.id);
        }
        // As gateway server, keep our configured gateway_ip and resend Configure-Request.
        match self.ipcp_state {
            CpState::ReqSent | CpState::AckSent => {
                self.send_ipcp_conf_req(now, tx_out, true);
            }
            CpState::AckRcvd | CpState::Opened => {
                self.assigned_guest_ip = None;
                self.send_ipcp_conf_req(now, tx_out, true);
                self.set_ipcp_state(CpState::ReqSent);
            }
            CpState::Closed | CpState::Starting => {}
        }
    }

    fn handle_ipcp_conf_rej(&mut self, pkt: CpPacket<'_>, now: Instant, tx_out: &mut Vec<u8>) {
        if pkt.id != self.ipcp_conf_req_id {
            return;
        }
        let Some(options) = parse_options(pkt.data) else {
            return;
        };
        if self.config.verbose {
            eprintln!("[serial-nat:ppp] RX IPCP Conf-Rej id={}", pkt.id);
        }
        for opt in options {
            if opt.opt_type == IPCP_OPT_IP_ADDR {
                self.ipcp_offer_ip = false;
            }
        }
        match self.ipcp_state {
            CpState::ReqSent | CpState::AckSent => {
                self.send_ipcp_conf_req(now, tx_out, true);
            }
            CpState::AckRcvd | CpState::Opened => {
                self.assigned_guest_ip = None;
                self.send_ipcp_conf_req(now, tx_out, true);
                self.set_ipcp_state(CpState::ReqSent);
            }
            CpState::Closed | CpState::Starting => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::{Bridge, BridgeConfig, LinkMode};
    use crate::icmp::{build_icmp_echo, IcmpEcho, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST};
    use crate::ip::{build_ipv4_packet, Ipv4Packet, DEFAULT_TTL, PROTO_ICMP};
    use crate::transport::{SerialPort, SerialTxQueue};
    use std::ffi::{CStr, OsStr};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    fn make_cp(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        build_cp_packet(code, id, data)
    }

    fn peer_frame(protocol: u16, payload: &[u8]) -> Vec<u8> {
        encode_frame(protocol, payload, EncodeOptions::default())
    }

    /// Drives a standard client-side LCP + IPCP negotiation against `session` (or `bridge`)
    /// using ACFC + PFC + ACCM=0 + 0.0.0.0 IP & DNS assignment.
    fn drive_full_handshake(session: &mut PppSession, now: Instant) {
        let mut dec = PppDecoder::default();
        let mut tx = Vec::new();

        // 1. Peer sends LCP Conf-Req (MRU=1500, ACCM=0, Magic=0x11223344, PFC, ACFC).
        let peer_lcp_opts = [
            LCP_OPT_MRU,
            4,
            0x05,
            0xDC,
            LCP_OPT_ACCM,
            6,
            0,
            0,
            0,
            0,
            LCP_OPT_MAGIC_NUMBER,
            6,
            0x11,
            0x22,
            0x33,
            0x44,
            LCP_OPT_PFC,
            2,
            LCP_OPT_ACFC,
            2,
        ];
        let req = peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 1, &peer_lcp_opts));
        assert!(session.feed_bytes(&req, now, &mut tx).is_empty());

        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 2);
        // Frame 0: our LCP Conf-Req, Frame 1: our LCP Conf-Ack.
        let our_lcp_req = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(frames[0].protocol, PROTO_LCP);
        assert_eq!(our_lcp_req.code, CODE_CONF_REQ);
        let our_lcp_ack = parse_cp_packet(&frames[1].payload).unwrap();
        assert_eq!(our_lcp_ack.code, CODE_CONF_ACK);
        assert_eq!(our_lcp_ack.id, 1);

        // 2. Peer Acks our LCP Conf-Req -> LCP Opened, server sends IPCP Conf-Req.
        let ack = peer_frame(
            PROTO_LCP,
            &make_cp(CODE_CONF_ACK, our_lcp_req.id, our_lcp_req.data),
        );
        assert!(session.feed_bytes(&ack, now, &mut tx).is_empty());
        assert_eq!(session.lcp_state(), CpState::Opened);

        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].protocol, PROTO_IPCP);
        let our_ipcp_req = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(our_ipcp_req.code, CODE_CONF_REQ);

        // 3. Peer sends IPCP Conf-Ack for our gateway_ip + IPCP Conf-Req with 0.0.0.0.
        let mut wire = peer_frame(
            PROTO_IPCP,
            &make_cp(CODE_CONF_ACK, our_ipcp_req.id, our_ipcp_req.data),
        );
        let zero_opts = [
            IPCP_OPT_IP_ADDR,
            6,
            0,
            0,
            0,
            0,
            IPCP_OPT_PRIMARY_DNS,
            6,
            0,
            0,
            0,
            0,
        ];
        wire.extend_from_slice(&peer_frame(
            PROTO_IPCP,
            &make_cp(CODE_CONF_REQ, 1, &zero_opts),
        ));
        assert!(session.feed_bytes(&wire, now, &mut tx).is_empty());

        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let nak = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(nak.code, CODE_CONF_NAK);

        // 4. Peer resends IPCP Conf-Req using the Nak'd options -> IPCP Opened!
        let final_req = peer_frame(PROTO_IPCP, &make_cp(CODE_CONF_REQ, 2, nak.data));
        assert!(session.feed_bytes(&final_req, now, &mut tx).is_empty());
        assert!(session.is_ip_up());
    }

    #[test]
    fn rfc1662_fcs16_standard_vectors_and_residual() {
        // Standard CRC-16/X.25 (RFC 1662 PPP FCS-16) test vector:
        // ASCII "123456789" -> 0x906E (transmitted little-endian: [0x6E, 0x90]).
        let msg = b"123456789";
        let fcs = compute_fcs16(msg);
        assert_eq!(fcs, 0x906E);

        let mut with_fcs = msg.to_vec();
        with_fcs.extend_from_slice(&fcs.to_le_bytes());
        assert_eq!(ppp_fcs16(PPP_INIT_FCS16, &with_fcs), PPP_GOOD_FCS16);
        assert!(verify_fcs16(&with_fcs));

        // Flipping any single bit must fail the 0xF0B8 residual check.
        for idx in 0..with_fcs.len() {
            let mut corrupted = with_fcs.clone();
            corrupted[idx] ^= 0x01;
            assert!(!verify_fcs16(&corrupted));
        }

        // Real PPP LCP empty Configure-Request frame header: FF 03 C0 21 01 01 00 04.
        let lcp = [0xFF, 0x03, 0xC0, 0x21, 0x01, 0x01, 0x00, 0x04];
        let lcp_fcs = compute_fcs16(&lcp);
        let mut full = lcp.to_vec();
        full.extend_from_slice(&lcp_fcs.to_le_bytes());
        assert_eq!(ppp_fcs16(PPP_INIT_FCS16, &full), PPP_GOOD_FCS16);
    }

    #[test]
    fn hdlc_escaping_accm_acfc_pfc_round_trip() {
        // Payload containing FLAG, ESCAPE, and every control byte 0x00..=0x1F.
        let mut payload = Vec::new();
        for b in 0u8..=0x25 {
            payload.push(b);
        }
        payload.extend_from_slice(&[FLAG, ESCAPE, 0x5E, 0x5D, 0xFF, 0x7F]);

        // 1. Default ACCM (0xFFFF_FFFF): no raw byte < 0x20, FLAG, or ESCAPE in body.
        let wire_default = encode_frame(PROTO_IPV4, &payload, EncodeOptions::default());
        assert_eq!(*wire_default.first().unwrap(), FLAG);
        assert_eq!(*wire_default.last().unwrap(), FLAG);
        let body = &wire_default[1..wire_default.len() - 1];
        assert!(!body.contains(&FLAG));
        assert!(body.iter().all(|&b| b >= 0x20));

        let mut dec = PppDecoder::default();
        let frames = dec.push_bytes(&wire_default);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].protocol, PROTO_IPV4);
        assert_eq!(frames[0].payload, payload);

        // 2. Custom ACCM (XON 0x11 and XOFF 0x13 only) + ACFC + PFC on IPv4 (0x0021 -> 0x21).
        let xon_xoff_accm = (1u32 << 0x11) | (1u32 << 0x13);
        let compressed_opts = EncodeOptions {
            accm: xon_xoff_accm,
            acfc: true,
            pfc: true,
        };
        let wire_comp = encode_frame(PROTO_IPV4, &payload, compressed_opts);
        let comp_body = &wire_comp[1..wire_comp.len() - 1];
        assert!(!comp_body.contains(&0x11));
        assert!(!comp_body.contains(&0x13));
        assert!(comp_body.contains(&0x00)); // 0x00 is NOT in xon_xoff_accm
                                            // First unescaped byte should be 0x21 (ACFC omitted FF 03, PFC compressed 00 21 -> 21).
        assert_eq!(comp_body[0], 0x21);
        assert!(wire_comp.len() < wire_default.len());

        let frames2 = dec.push_bytes(&wire_comp);
        assert_eq!(frames2.len(), 1);
        assert_eq!(frames2[0].protocol, PROTO_IPV4);
        assert_eq!(frames2[0].payload, payload);

        // 3. RFC 1662 §7.1: LCP frames MUST always use DEFAULT_ACCM and no ACFC/PFC!
        let lcp_payload = make_cp(CODE_CONF_REQ, 1, &[LCP_OPT_ACCM, 6, 0, 0, 0, 0]);
        let wire_lcp = encode_frame(
            PROTO_LCP,
            &lcp_payload,
            EncodeOptions {
                accm: 0,
                acfc: true,
                pfc: true,
            },
        );
        let lcp_body = &wire_lcp[1..wire_lcp.len() - 1];
        // Uncompressed 0xFF 0x03 with 0x03 escaped via DEFAULT_ACCM -> 0xFF 0x7D 0x23.
        assert_eq!(
            &lcp_body[0..3],
            &[ADDR_ALL_STATIONS, ESCAPE, CTRL_UI ^ ESCAPE_XOR]
        );
        assert!(lcp_body.iter().all(|&b| b >= 0x20));
        let frames3 = dec.push_bytes(&wire_lcp);
        assert_eq!(frames3.len(), 1);
        assert_eq!(frames3[0].protocol, PROTO_LCP);
        assert_eq!(frames3[0].payload, lcp_payload);
    }

    #[test]
    fn decoder_bad_fcs_noise_abort_rx_accm_and_oversized_recovery() {
        let mut dec = PppDecoder::new(64);
        let mut wire = Vec::new();

        // Leading noise before first FLAG (must fail FCS and recover).
        wire.extend_from_slice(b"ATDT5551234\r\nNOISE");
        // Empty flags
        wire.extend_from_slice(&[FLAG, FLAG]);
        // Short frame (< 3 bytes)
        wire.extend_from_slice(&[0xFF, 0x03, FLAG]);
        // Abort sequence (0x7D 0x7E)
        wire.extend_from_slice(&[0xFF, 0x03, 0x00, 0x21, ESCAPE, FLAG]);
        // Valid frame 1 with a corrupted byte in the body -> bad FCS drop
        let mut bad = encode_frame(PROTO_IPV4, b"corrupt-me", EncodeOptions::default());
        bad[4] ^= 0x80;
        wire.extend_from_slice(&bad);
        // Oversized frame (> 64 bytes)
        let big = encode_frame(PROTO_IPV4, &[0xAA; 80], EncodeOptions::default());
        wire.extend_from_slice(&big);
        // Valid frame 2 followed IMMEDIATELY (shared single 0x7E flag!) by valid frame 3
        let good1 = encode_frame(PROTO_IPV4, b"good-one", EncodeOptions::default());
        let good2 = encode_frame(PROTO_LCP, b"good-two", EncodeOptions::default());
        wire.extend_from_slice(&good1);
        wire.extend_from_slice(&good2[1..]); // share the trailing 0x7E of good1!

        let frames = dec.push_bytes(&wire);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].protocol, PROTO_IPV4);
        assert_eq!(frames[0].payload, b"good-one");
        assert_eq!(frames[1].protocol, PROTO_LCP);
        assert_eq!(frames[1].payload, b"good-two");
        assert_eq!(dec.frames_ok, 2);
        assert_eq!(dec.bad_fcs_drops, 2); // leading noise + corrupted frame
        assert_eq!(dec.short_frames, 1);
        assert_eq!(dec.aborted_frames, 1);
        assert_eq!(dec.oversized_drops, 1);

        // Verify RX ACCM strips injected raw XON/XOFF even mid-escape sequence!
        let mut dec2 = PppDecoder::default();
        dec2.set_rx_accm((1u32 << 0x11) | (1u32 << 0x13));
        let clean = encode_frame(
            PROTO_IPV4,
            &[FLAG, ESCAPE, 0x42],
            EncodeOptions {
                accm: (1u32 << 0x11) | (1u32 << 0x13),
                acfc: false,
                pfc: false,
            },
        );
        // Inject raw XON (0x11) right after the ESCAPE byte inside the payload.
        let esc_pos = clean.iter().position(|&b| b == ESCAPE).unwrap();
        let mut noisy = clean[..=esc_pos].to_vec();
        noisy.push(0x11);
        noisy.push(0x13);
        noisy.extend_from_slice(&clean[esc_pos + 1..]);

        let recovered = dec2.push_bytes(&noisy);
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].payload, &[FLAG, ESCAPE, 0x42]);
    }

    #[test]
    fn lcp_negotiation_rejects_auth_adapts_nak_reject_handles_echo_and_terminate() {
        let now = Instant::now();
        let mut sess = PppSession::new(PppConfig::default());
        let mut dec = PppDecoder::default();
        let mut tx = Vec::new();

        // 1. Peer sends LCP Conf-Req containing PAP Auth (opt 3, unsupported) + MRU + ACCM.
        let peer_req_with_auth = [
            LCP_OPT_MRU,
            4,
            0x04,
            0x00, // MRU = 1024
            LCP_OPT_AUTH_PROTO,
            4,
            0xC0,
            0x23, // PAP
            LCP_OPT_ACCM,
            6,
            0x00,
            0x0A,
            0x00,
            0x00, // XON/XOFF
        ];
        sess.feed_bytes(
            &peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 10, &peer_req_with_auth)),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 2);

        // First frame: our LCP Conf-Req with MRU=1500 and ACCM=0.
        let our_req = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(our_req.code, CODE_CONF_REQ);
        let our_opts = parse_options(our_req.data).unwrap();
        assert_eq!(our_opts.len(), 2);
        assert_eq!(our_opts[0].opt_type, LCP_OPT_MRU);
        assert_eq!(our_opts[0].data, &1500u16.to_be_bytes());
        assert_eq!(our_opts[1].opt_type, LCP_OPT_ACCM);
        assert_eq!(our_opts[1].data, &0u32.to_be_bytes());

        // Second frame: Conf-Reject containing ONLY the PAP Auth option.
        let rej = parse_cp_packet(&frames[1].payload).unwrap();
        assert_eq!(rej.code, CODE_CONF_REJ);
        assert_eq!(rej.id, 10);
        assert_eq!(rej.data, &[LCP_OPT_AUTH_PROTO, 4, 0xC0, 0x23]);
        assert_eq!(sess.lcp_state(), CpState::ReqSent);

        // 2. Peer Naks our MRU down to 1024 -> we must resend Conf-Req with new ID & MRU=1024.
        let nak_mru = peer_frame(
            PROTO_LCP,
            &make_cp(CODE_CONF_NAK, our_req.id, &[LCP_OPT_MRU, 4, 0x04, 0x00]),
        );
        sess.feed_bytes(&nak_mru, now, &mut tx);
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let our_req2 = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(our_req2.code, CODE_CONF_REQ);
        assert_ne!(our_req2.id, our_req.id);
        let opts2 = parse_options(our_req2.data).unwrap();
        assert_eq!(opts2[0].data, &1024u16.to_be_bytes());

        // 3. Peer Rejects our ACCM option -> we drop ACCM and resend MRU=1024 only.
        let rej_accm = peer_frame(
            PROTO_LCP,
            &make_cp(CODE_CONF_REJ, our_req2.id, &[LCP_OPT_ACCM, 6, 0, 0, 0, 0]),
        );
        sess.feed_bytes(&rej_accm, now, &mut tx);
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let our_req3 = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(our_req3.code, CODE_CONF_REQ);
        let opts3 = parse_options(our_req3.data).unwrap();
        assert_eq!(opts3.len(), 1);
        assert_eq!(opts3[0].opt_type, LCP_OPT_MRU);

        // 4. Peer sends clean LCP Conf-Req (no Auth) + Acks our Conf-Req -> LCP Opened!
        let peer_clean = [
            LCP_OPT_MRU,
            4,
            0x04,
            0x00,
            LCP_OPT_ACCM,
            6,
            0x00,
            0x0A,
            0x00,
            0x00,
            LCP_OPT_MAGIC_NUMBER,
            6,
            0xDE,
            0xAD,
            0xBE,
            0xEF,
            LCP_OPT_PFC,
            2,
            LCP_OPT_ACFC,
            2,
        ];
        let mut wire = peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 11, &peer_clean));
        wire.extend_from_slice(&peer_frame(
            PROTO_LCP,
            &make_cp(CODE_CONF_ACK, our_req3.id, our_req3.data),
        ));
        sess.feed_bytes(&wire, now, &mut tx);
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(sess.lcp_state(), CpState::Opened);
        assert_eq!(sess.peer_mru(), 1024);
        assert_eq!(sess.peer_tx_accm(), 0x000A_0000);
        assert_eq!(sess.peer_magic(), 0xDEAD_BEEF);
        assert!(sess.peer_pfc());
        assert!(sess.peer_acfc());
        // Expect LCP Conf-Ack + initial IPCP Conf-Req!
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].protocol, PROTO_LCP);
        assert_eq!(
            parse_cp_packet(&frames[0].payload).unwrap().code,
            CODE_CONF_ACK
        );
        assert_eq!(frames[1].protocol, PROTO_IPCP);
        assert_eq!(
            parse_cp_packet(&frames[1].payload).unwrap().code,
            CODE_CONF_REQ
        );

        // 5. LCP Echo-Request -> Echo-Reply preserving id and payload.
        let echo_data = [0xDE, 0xAD, 0xBE, 0xEF, b'P', b'I', b'N', b'G'];
        sess.feed_bytes(
            &peer_frame(PROTO_LCP, &make_cp(CODE_ECHO_REQ, 42, &echo_data)),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let reply = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(reply.code, CODE_ECHO_REPLY);
        assert_eq!(reply.id, 42);
        assert_eq!(&reply.data[0..4], &0u32.to_be_bytes());
        assert_eq!(&reply.data[4..], b"PING");
        assert_eq!(sess.stats().echo_replies_tx, 1);

        // 6. LCP Terminate-Request -> Terminate-Ack and link closes cleanly.
        sess.feed_bytes(
            &peer_frame(PROTO_LCP, &make_cp(CODE_TERM_REQ, 99, b"bye")),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let tack = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(tack.code, CODE_TERM_ACK);
        assert_eq!(tack.id, 99);
        assert_eq!(tack.data, b"bye");
        assert_eq!(sess.lcp_state(), CpState::Closed);
        assert_eq!(sess.ipcp_state(), CpState::Closed);
        assert!(!sess.is_ip_up());
    }

    #[test]
    fn protocol_reject_for_ipv6cp_and_ignores_early_non_lcp() {
        let now = Instant::now();
        let mut sess = PppSession::new(PppConfig::default());
        let mut dec = PppDecoder::default();
        let mut tx = Vec::new();

        // Before LCP Opened, unknown protocol frames are silently ignored.
        let ipv6cp_req = peer_frame(
            PROTO_IPV6CP,
            &make_cp(CODE_CONF_REQ, 1, &[1, 10, 1, 2, 3, 4, 5, 6, 7, 8]),
        );
        sess.feed_bytes(&ipv6cp_req, now, &mut tx);
        assert!(tx.is_empty());
        assert_eq!(sess.stats().protocol_rejects_tx, 0);

        // Bring LCP + IPCP up.
        drive_full_handshake(&mut sess, now);

        // Now send IPv6CP (0x8057) -> must get LCP Protocol-Reject carrying 0x8057 + payload!
        let v6_payload = make_cp(CODE_CONF_REQ, 1, &[1, 10, 1, 2, 3, 4, 5, 6, 7, 8]);
        sess.feed_bytes(&peer_frame(PROTO_IPV6CP, &v6_payload), now, &mut tx);
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].protocol, PROTO_LCP);
        let prej = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(prej.code, CODE_PROTO_REJ);
        assert_eq!(&prej.data[0..2], &PROTO_IPV6CP.to_be_bytes());
        assert_eq!(&prej.data[2..], v6_payload.as_slice());
        assert_eq!(sess.stats().protocol_rejects_tx, 1);

        // CCP (0x80FD) also gets Protocol-Reject.
        let ccp_payload = make_cp(CODE_CONF_REQ, 2, &[]);
        sess.feed_bytes(&peer_frame(PROTO_CCP, &ccp_payload), now, &mut tx);
        let frames = dec.push_bytes(&tx);
        assert_eq!(frames.len(), 1);
        let prej2 = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(prej2.code, CODE_PROTO_REJ);
        assert_eq!(&prej2.data[0..2], &PROTO_CCP.to_be_bytes());
        assert_eq!(sess.stats().protocol_rejects_tx, 2);
    }

    #[test]
    fn ipcp_assigns_guest_ip_dns_rejects_vj_and_nbns_with_rfc1661_priority() {
        let now = Instant::now();
        let cfg = PppConfig {
            guest_ip: Ipv4Addr::new(10, 0, 2, 15),
            gateway_ip: Ipv4Addr::new(10, 0, 2, 2),
            dns_ip: Ipv4Addr::new(10, 0, 2, 2),
            ..PppConfig::default()
        };
        let mut sess = PppSession::new(cfg);
        let mut dec = PppDecoder::default();
        let mut tx = Vec::new();

        // Open LCP first.
        sess.feed_bytes(
            &peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 1, &[])),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        let our_lcp = parse_cp_packet(&frames[0].payload).unwrap();
        sess.feed_bytes(
            &peer_frame(PROTO_LCP, &make_cp(CODE_CONF_ACK, our_lcp.id, our_lcp.data)),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].protocol, PROTO_IPCP);
        let our_ipcp = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(our_ipcp.code, CODE_CONF_REQ);
        assert_eq!(our_ipcp.data, &[IPCP_OPT_IP_ADDR, 6, 10, 0, 2, 2]);

        // Round 1 (Win95-style): VJ compression + IP 0.0.0.0 + DNS 0.0.0.0 + NBNS 0.0.0.0.
        // RFC 1661 priority: must send Configure-Reject ONLY for VJ + NBNS!
        let win95_req1 = [
            IPCP_OPT_IP_COMPRESSION,
            6,
            0x00,
            0x2D,
            0x0F,
            0x01,
            IPCP_OPT_IP_ADDR,
            6,
            0,
            0,
            0,
            0,
            IPCP_OPT_PRIMARY_DNS,
            6,
            0,
            0,
            0,
            0,
            IPCP_OPT_PRIMARY_NBNS,
            6,
            0,
            0,
            0,
            0,
        ];
        sess.feed_bytes(
            &peer_frame(PROTO_IPCP, &make_cp(CODE_CONF_REQ, 1, &win95_req1)),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let rej = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(rej.code, CODE_CONF_REJ);
        assert_eq!(rej.id, 1);
        let rej_opts = parse_options(rej.data).unwrap();
        assert_eq!(rej_opts.len(), 2);
        assert_eq!(rej_opts[0].opt_type, IPCP_OPT_IP_COMPRESSION);
        assert_eq!(rej_opts[1].opt_type, IPCP_OPT_PRIMARY_NBNS);

        // Round 2: Peer drops VJ & NBNS, requests 0.0.0.0 IP + primary & secondary DNS.
        // Server must Configure-Nak with guest_ip=10.0.2.15 and dns=10.0.2.2!
        let win95_req2 = [
            IPCP_OPT_IP_ADDR,
            6,
            0,
            0,
            0,
            0,
            IPCP_OPT_PRIMARY_DNS,
            6,
            0,
            0,
            0,
            0,
            IPCP_OPT_SECONDARY_DNS,
            6,
            0,
            0,
            0,
            0,
        ];
        sess.feed_bytes(
            &peer_frame(PROTO_IPCP, &make_cp(CODE_CONF_REQ, 2, &win95_req2)),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let nak = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(nak.code, CODE_CONF_NAK);
        assert_eq!(nak.id, 2);
        let nak_opts = parse_options(nak.data).unwrap();
        assert_eq!(nak_opts.len(), 3);
        assert_eq!(
            nak_opts[0],
            CpOption {
                opt_type: IPCP_OPT_IP_ADDR,
                data: &[10, 0, 2, 15],
                raw: &[3, 6, 10, 0, 2, 15],
            }
        );
        assert_eq!(
            nak_opts[1],
            CpOption {
                opt_type: IPCP_OPT_PRIMARY_DNS,
                data: &[10, 0, 2, 2],
                raw: &[129, 6, 10, 0, 2, 2],
            }
        );
        assert_eq!(
            nak_opts[2],
            CpOption {
                opt_type: IPCP_OPT_SECONDARY_DNS,
                data: &[10, 0, 2, 2],
                raw: &[131, 6, 10, 0, 2, 2],
            }
        );
        assert!(!sess.is_ip_up());

        // Round 3: Peer sends adopted IP + DNS and Acks our gateway_ip -> IPCP Opened!
        let mut wire = peer_frame(PROTO_IPCP, &make_cp(CODE_CONF_REQ, 3, nak.data));
        wire.extend_from_slice(&peer_frame(
            PROTO_IPCP,
            &make_cp(CODE_CONF_ACK, our_ipcp.id, our_ipcp.data),
        ));
        sess.feed_bytes(&wire, now, &mut tx);
        let frames = dec.push_bytes(&tx);
        assert_eq!(frames.len(), 1);
        let ack = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(ack.code, CODE_CONF_ACK);
        assert_eq!(ack.id, 3);
        assert_eq!(ack.data, nak.data);
        assert!(sess.is_ip_up());
        assert_eq!(sess.assigned_guest_ip(), Some(Ipv4Addr::new(10, 0, 2, 15)));
    }

    #[test]
    fn active_initiation_and_retransmit_timers() {
        let t0 = Instant::now();
        let mut sess = PppSession::new(PppConfig::default());
        let mut dec = PppDecoder::default();
        let mut tx = Vec::new();

        // First poll initiates LCP Configure-Request immediately.
        sess.poll(t0, &mut tx);
        let f1 = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(f1.len(), 1);
        assert_eq!(f1[0].protocol, PROTO_LCP);
        assert_eq!(sess.lcp_state(), CpState::ReqSent);

        // Polling again before RESTART_TIMEOUT does not retransmit.
        sess.poll(t0 + Duration::from_secs(1), &mut tx);
        assert!(tx.is_empty());

        // After RESTART_TIMEOUT, LCP Configure-Request is retransmitted.
        sess.poll(t0 + RESTART_TIMEOUT, &mut tx);
        let f2 = dec.push_bytes(&tx);
        assert_eq!(f2.len(), 1);
        assert_eq!(f2[0].protocol, PROTO_LCP);
        assert_eq!(f2[0].payload, f1[0].payload);
    }

    #[test]
    fn bridge_ppp_end_to_end_icmp_echo_round_trip() {
        let guest_ip = Ipv4Addr::new(10, 0, 2, 15);
        let gateway_ip = Ipv4Addr::new(10, 0, 2, 2);
        let cfg = BridgeConfig {
            guest_ip,
            gateway_ip,
            link_mode: LinkMode::Ppp,
            ..BridgeConfig::default()
        };
        let mut bridge = Bridge::new(cfg).unwrap();
        let mut dec = PppDecoder::default();
        let now = Instant::now();

        // Before LCP/IPCP open, IPv4 ICMP must be ignored.
        let early_ping = build_ipv4_packet(
            guest_ip,
            gateway_ip,
            PROTO_ICMP,
            1,
            DEFAULT_TTL,
            &build_icmp_echo(ICMP_ECHO_REQUEST, 0x1111, 1, b"early"),
        );
        bridge.feed_serial_bytes(&peer_frame(PROTO_IPV4, &early_ping), now);
        assert!(!bridge.has_tx_bytes());
        assert_eq!(bridge.stats.icmp_replies, 0);

        // Complete LCP + IPCP negotiation through Bridge.
        let peer_lcp = [LCP_OPT_ACCM, 6, 0, 0, 0, 0, LCP_OPT_PFC, 2, LCP_OPT_ACFC, 2];
        bridge.feed_serial_bytes(
            &peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 1, &peer_lcp)),
            now,
        );
        let lcp_out = dec.push_bytes(&bridge.take_tx_bytes());
        assert_eq!(lcp_out.len(), 2);
        let bridge_lcp_req = parse_cp_packet(&lcp_out[0].payload).unwrap();

        bridge.feed_serial_bytes(
            &peer_frame(
                PROTO_LCP,
                &make_cp(CODE_CONF_ACK, bridge_lcp_req.id, bridge_lcp_req.data),
            ),
            now,
        );
        let ipcp_out = dec.push_bytes(&bridge.take_tx_bytes());
        assert_eq!(ipcp_out.len(), 1);
        assert_eq!(ipcp_out[0].protocol, PROTO_IPCP);
        let bridge_ipcp_req = parse_cp_packet(&ipcp_out[0].payload).unwrap();

        let mut ipcp_wire = peer_frame(
            PROTO_IPCP,
            &make_cp(CODE_CONF_ACK, bridge_ipcp_req.id, bridge_ipcp_req.data),
        );
        ipcp_wire.extend_from_slice(&peer_frame(
            PROTO_IPCP,
            &make_cp(CODE_CONF_REQ, 1, &[IPCP_OPT_IP_ADDR, 6, 0, 0, 0, 0]),
        ));
        bridge.feed_serial_bytes(&ipcp_wire, now);
        let nak_out = dec.push_bytes(&bridge.take_tx_bytes());
        let nak = parse_cp_packet(&nak_out[0].payload).unwrap();
        assert_eq!(nak.code, CODE_CONF_NAK);

        bridge.feed_serial_bytes(
            &peer_frame(PROTO_IPCP, &make_cp(CODE_CONF_REQ, 2, nak.data)),
            now,
        );
        let ack_out = dec.push_bytes(&bridge.take_tx_bytes());
        assert_eq!(
            parse_cp_packet(&ack_out[0].payload).unwrap().code,
            CODE_CONF_ACK
        );
        assert!(bridge.ppp().unwrap().is_ip_up());

        // Now send ICMP Echo Requests with PPP special bytes (0x7E, 0x7D, 0x00, 0x11, 0x13).
        let payload = [FLAG, ESCAPE, 0x00, 0x11, 0x13, b'P', b'P', b'P', b'!'];
        for (idx, dst) in [gateway_ip, Ipv4Addr::new(1, 1, 1, 1)]
            .into_iter()
            .enumerate()
        {
            let icmp_req = build_icmp_echo(ICMP_ECHO_REQUEST, 0x5050, (idx + 1) as u16, &payload);
            let ipv4 = build_ipv4_packet(
                guest_ip,
                dst,
                PROTO_ICMP,
                10 + idx as u16,
                DEFAULT_TTL,
                &icmp_req,
            );
            // Send using compressed ACFC + PFC + ACCM=0 to exercise decoder too!
            let wire = encode_frame(
                PROTO_IPV4,
                &ipv4,
                EncodeOptions {
                    accm: 0,
                    acfc: true,
                    pfc: true,
                },
            );
            bridge.feed_serial_bytes(&wire, now);
            let reply_wire = bridge.take_tx_bytes();
            // Bridge negotiated ACFC + PFC with peer: wire byte after leading 0x7E is 0x21!
            assert_eq!(reply_wire[0], FLAG);
            assert_eq!(reply_wire[1], 0x21);

            let replies = dec.push_bytes(&reply_wire);
            assert_eq!(replies.len(), 1);
            assert_eq!(replies[0].protocol, PROTO_IPV4);

            let ip = Ipv4Packet::parse(&replies[0].payload).unwrap();
            assert_eq!(ip.src, dst);
            assert_eq!(ip.dst, guest_ip);
            assert_eq!(ip.protocol, PROTO_ICMP);

            let echo = IcmpEcho::parse(ip.payload).unwrap();
            assert_eq!(echo.icmp_type, ICMP_ECHO_REPLY);
            assert_eq!(echo.id, 0x5050);
            assert_eq!(echo.seq, (idx + 1) as u16);
            assert_eq!(echo.payload, &payload);
        }

        assert_eq!(bridge.stats.icmp_replies, 2);
        let pst = bridge.ppp_stats().unwrap();
        assert_eq!(pst.ipv4_rx, 2);
        assert_eq!(pst.ipv4_tx, 2);
        assert_eq!(pst.bad_fcs_drops, 0);
    }

    #[test]
    fn pty_pair_ppp_handshake_and_icmp_echo() {
        let (master, slave_path) = unsafe {
            let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(m >= 0, "posix_openpt failed");
            assert_eq!(libc::grantpt(m), 0);
            assert_eq!(libc::unlockpt(m), 0);
            let p = libc::ptsname(m);
            assert!(!p.is_null());
            let path = PathBuf::from(OsStr::from_bytes(CStr::from_ptr(p).to_bytes()));
            let flags = libc::fcntl(m, libc::F_GETFL);
            assert!(flags >= 0);
            assert_eq!(libc::fcntl(m, libc::F_SETFL, flags | libc::O_NONBLOCK), 0);
            (m, path)
        };

        let guest_ip = Ipv4Addr::new(10, 0, 2, 15);
        let gateway_ip = Ipv4Addr::new(10, 0, 2, 2);
        let mut serial = SerialPort::open(&slave_path, 38400).unwrap();
        let mut txq = SerialTxQueue::new(Duration::ZERO);
        let mut bridge = Bridge::new(BridgeConfig {
            guest_ip,
            gateway_ip,
            link_mode: LinkMode::Ppp,
            ..BridgeConfig::default()
        })
        .unwrap();

        let write_master = |data: &[u8]| {
            let mut off = 0;
            let deadline = Instant::now() + Duration::from_secs(1);
            while off < data.len() && Instant::now() < deadline {
                let n =
                    unsafe { libc::write(master, data[off..].as_ptr().cast(), data.len() - off) };
                if n > 0 {
                    off += n as usize;
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert_eq!(off, data.len());
        };

        let mut master_dec = PppDecoder::default();
        let mut rx_buf = [0u8; 512];
        let mut master_buf = [0u8; 512];

        let mut pump_until = |bridge: &mut Bridge,
                              serial: &mut SerialPort,
                              txq: &mut SerialTxQueue,
                              want_frames: usize|
         -> Vec<PppFrame> {
            let mut got = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(2);
            while got.len() < want_frames && Instant::now() < deadline {
                let now = Instant::now();
                let n = serial.read_nonblocking(&mut rx_buf).unwrap();
                if n > 0 {
                    bridge.feed_serial_bytes(&rx_buf[..n], now);
                }
                bridge.poll_network(now);
                if bridge.has_tx_bytes() {
                    txq.enqueue(&bridge.take_tx_bytes());
                }
                txq.flush(serial, Instant::now()).unwrap();

                let mn =
                    unsafe { libc::read(master, master_buf.as_mut_ptr().cast(), master_buf.len()) };
                if mn > 0 {
                    got.extend(master_dec.push_bytes(&master_buf[..mn as usize]));
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            got
        };

        // 1. Peer sends LCP Conf-Req over real kernel PTY.
        write_master(&peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 1, &[])));
        let lcp_frames = pump_until(&mut bridge, &mut serial, &mut txq, 2);
        assert_eq!(lcp_frames.len(), 2);
        let srv_lcp_req = parse_cp_packet(&lcp_frames[0].payload).unwrap();
        assert_eq!(srv_lcp_req.code, CODE_CONF_REQ);
        assert_eq!(
            parse_cp_packet(&lcp_frames[1].payload).unwrap().code,
            CODE_CONF_ACK
        );

        // 2. Peer Acks server LCP Conf-Req -> receives server IPCP Conf-Req.
        write_master(&peer_frame(
            PROTO_LCP,
            &make_cp(CODE_CONF_ACK, srv_lcp_req.id, srv_lcp_req.data),
        ));
        let ipcp_frames = pump_until(&mut bridge, &mut serial, &mut txq, 1);
        assert_eq!(ipcp_frames.len(), 1);
        assert_eq!(ipcp_frames[0].protocol, PROTO_IPCP);
        let srv_ipcp_req = parse_cp_packet(&ipcp_frames[0].payload).unwrap();

        // 3. Peer Acks server IPCP Conf-Req and requests its assigned IP (10.0.2.15) + DNS.
        let mut ipcp_reply = peer_frame(
            PROTO_IPCP,
            &make_cp(CODE_CONF_ACK, srv_ipcp_req.id, srv_ipcp_req.data),
        );
        ipcp_reply.extend_from_slice(&peer_frame(
            PROTO_IPCP,
            &make_cp(
                CODE_CONF_REQ,
                1,
                &[
                    IPCP_OPT_IP_ADDR,
                    6,
                    10,
                    0,
                    2,
                    15,
                    IPCP_OPT_PRIMARY_DNS,
                    6,
                    10,
                    0,
                    2,
                    2,
                ],
            ),
        ));
        write_master(&ipcp_reply);
        let ipcp_ack = pump_until(&mut bridge, &mut serial, &mut txq, 1);
        assert_eq!(ipcp_ack.len(), 1);
        assert_eq!(
            parse_cp_packet(&ipcp_ack[0].payload).unwrap().code,
            CODE_CONF_ACK
        );
        assert!(bridge.ppp().unwrap().is_ip_up());

        // 4. Send IPv4 ICMP Echo Request over PTY and verify PPP-framed Echo Reply!
        let ping_payload = [FLAG, ESCAPE, 0x03, 0x11, 0x13, b'D', b'O', b'S'];
        let icmp = build_icmp_echo(ICMP_ECHO_REQUEST, 0x8086, 5, &ping_payload);
        let ip_pkt = build_ipv4_packet(guest_ip, gateway_ip, PROTO_ICMP, 77, DEFAULT_TTL, &icmp);
        write_master(&peer_frame(PROTO_IPV4, &ip_pkt));

        let reply_frames = pump_until(&mut bridge, &mut serial, &mut txq, 1);
        assert_eq!(reply_frames.len(), 1);
        assert_eq!(reply_frames[0].protocol, PROTO_IPV4);
        let ip = Ipv4Packet::parse(&reply_frames[0].payload).unwrap();
        assert_eq!(ip.src, gateway_ip);
        assert_eq!(ip.dst, guest_ip);
        let echo = IcmpEcho::parse(ip.payload).unwrap();
        assert_eq!(echo.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(echo.id, 0x8086);
        assert_eq!(echo.seq, 5);
        assert_eq!(echo.payload, &ping_payload);

        drop(serial);
        unsafe {
            libc::close(master);
        }
    }

    #[test]
    fn lcp_renegotiation_magic_zero_nak_code_reject_and_ipcp_reject_recovery() {
        let now = Instant::now();
        let mut sess = PppSession::new(PppConfig::default());
        let mut dec = PppDecoder::default();
        let mut tx = Vec::new();

        // Bring session fully up first.
        drive_full_handshake(&mut sess, now);
        assert!(sess.is_ip_up());

        // Unknown LCP code -> Code-Reject (code 7).
        sess.feed_bytes(
            &peer_frame(PROTO_LCP, &make_cp(99, 7, b"xyz")),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let crej = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(crej.code, CODE_CODE_REJ);
        assert_eq!(crej.data[0], 99);

        // Simulate peer rebooting and sending a fresh LCP Conf-Req with invalid MRU=32 & Magic=0.
        let bad_opts = [
            LCP_OPT_MRU,
            4,
            0x00,
            0x20,
            LCP_OPT_MAGIC_NUMBER,
            6,
            0,
            0,
            0,
            0,
        ];
        sess.feed_bytes(
            &peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 1, &bad_opts)),
            now,
            &mut tx,
        );
        assert!(!sess.is_ip_up());
        assert_eq!(sess.ipcp_state(), CpState::Closed);
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 2);
        let new_lcp_req = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(new_lcp_req.code, CODE_CONF_REQ);
        let nak = parse_cp_packet(&frames[1].payload).unwrap();
        assert_eq!(nak.code, CODE_CONF_NAK);
        let nak_opts = parse_options(nak.data).unwrap();
        assert_eq!(nak_opts.len(), 2);
        assert_eq!(nak_opts[0].opt_type, LCP_OPT_MRU);
        assert_eq!(nak_opts[0].data, &MIN_PPP_MRU.to_be_bytes());
        assert_eq!(nak_opts[1].opt_type, LCP_OPT_MAGIC_NUMBER);
        assert_ne!(nak_opts[1].data, &[0, 0, 0, 0]);

        // Re-open LCP cleanly.
        let mut wire = peer_frame(PROTO_LCP, &make_cp(CODE_CONF_REQ, 2, &[]));
        wire.extend_from_slice(&peer_frame(
            PROTO_LCP,
            &make_cp(CODE_CONF_ACK, new_lcp_req.id, new_lcp_req.data),
        ));
        sess.feed_bytes(&wire, now, &mut tx);
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(sess.lcp_state(), CpState::Opened);
        let ipcp_req = parse_cp_packet(&frames[1].payload).unwrap();
        assert_eq!(ipcp_req.code, CODE_CONF_REQ);

        // Minimal peer rejects our IPCP IP-Address option -> we drop it and still reach Opened!
        sess.feed_bytes(
            &peer_frame(
                PROTO_IPCP,
                &make_cp(CODE_CONF_REJ, ipcp_req.id, ipcp_req.data),
            ),
            now,
            &mut tx,
        );
        let frames = dec.push_bytes(&tx);
        tx.clear();
        assert_eq!(frames.len(), 1);
        let empty_ipcp_req = parse_cp_packet(&frames[0].payload).unwrap();
        assert_eq!(empty_ipcp_req.code, CODE_CONF_REQ);
        assert!(empty_ipcp_req.data.is_empty());

        let mut finish = peer_frame(PROTO_IPCP, &make_cp(CODE_CONF_ACK, empty_ipcp_req.id, &[]));
        finish.extend_from_slice(&peer_frame(PROTO_IPCP, &make_cp(CODE_CONF_REQ, 1, &[])));
        sess.feed_bytes(&finish, now, &mut tx);
        assert!(sess.is_ip_up());
    }
}
