//! Pure `#![no_std]` SSH-2 client protocol engine.
//!
//! Implements:
//! - RFC 4253 Transport (version exchange, binary packet framing, `KEXINIT`, `NEWKEYS`)
//! - RFC 8731 `curve25519-sha256` ephemeral ECDH + OpenSSH `kex-strict-c-v00@openssh.com`
//! - RFC 8709 `ssh-ed25519` host key signature verification (`tls86::ed25519::verify`)
//! - OpenSSH `chacha20-poly1305@openssh.com` AEAD packet cipher (`tls86::chacha`)
//! - RFC 4252 Userauth (`password` and `ssh-ed25519` `publickey` via `tls86::ed25519::sign`)
//! - RFC 4254 Connection protocol (`session`, `exec`, `pty-req`, `shell`, flow-control windows,
//!   stdout/stderr streaming, and remote `exit-status` capture)

use tls86::chacha::{chacha20_block, chacha20_xor_at, ct_eq, Poly1305};
use tls86::ed25519::{
    public_key_from_seed, sign_with_pubkey as ed25519_sign_with_pubkey, verify as ed25519_verify,
};
use tls86::sha256::{sha256, Sha256};
use tls86::x25519::{x25519, x25519_base};

/// Client SSH-2 version identification string (without trailing CRLF).
pub const CLIENT_BANNER: &[u8] = b"SSH-2.0-ssh86_0.1";

const KEX_ALGOS: &[u8] = b"curve25519-sha256,kex-strict-c-v00@openssh.com";
const HOST_KEY_ALGOS: &[u8] = b"ssh-ed25519";
const CIPHER_ALGOS: &[u8] = b"chacha20-poly1305@openssh.com";
const MAC_ALGOS: &[u8] = b"none";
const COMP_ALGOS: &[u8] = b"none";

/// Maximum accepted SSH packet length (excluding 4-byte length field and 16-byte MAC).
pub const MAX_PACKET_LEN: usize = 4096;
/// Static RX/TX buffer capacity (`4 + MAX_PACKET_LEN + 16`).
pub const IO_BUF_CAP: usize = 4 + MAX_PACKET_LEN + 16;

/// Client channel receive window size (32 KB) and maximum data packet size (2 KB).
pub const LOCAL_INIT_WINDOW: u32 = 32_768;
pub const LOCAL_MAX_PACKET: u32 = 2_048;

// SSH-2 message type numbers (RFC 4250 / 4252 / 4253 / 4254)
pub const SSH_MSG_DISCONNECT: u8 = 1;
pub const SSH_MSG_IGNORE: u8 = 2;
pub const SSH_MSG_UNIMPLEMENTED: u8 = 3;
pub const SSH_MSG_DEBUG: u8 = 4;
pub const SSH_MSG_SERVICE_REQUEST: u8 = 5;
pub const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
pub const SSH_MSG_EXT_INFO: u8 = 7;
pub const SSH_MSG_KEXINIT: u8 = 20;
pub const SSH_MSG_NEWKEYS: u8 = 21;
pub const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
pub const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
pub const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
pub const SSH_MSG_USERAUTH_FAILURE: u8 = 51;
pub const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
pub const SSH_MSG_USERAUTH_BANNER: u8 = 53;
pub const SSH_MSG_GLOBAL_REQUEST: u8 = 80;
pub const SSH_MSG_REQUEST_FAILURE: u8 = 82;
pub const SSH_MSG_CHANNEL_OPEN: u8 = 90;
pub const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
pub const SSH_MSG_CHANNEL_OPEN_FAILURE: u8 = 92;
pub const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
pub const SSH_MSG_CHANNEL_DATA: u8 = 94;
pub const SSH_MSG_CHANNEL_EXTENDED_DATA: u8 = 95;
pub const SSH_MSG_CHANNEL_EOF: u8 = 96;
pub const SSH_MSG_CHANNEL_CLOSE: u8 = 97;
pub const SSH_MSG_CHANNEL_REQUEST: u8 = 98;
pub const SSH_MSG_CHANNEL_SUCCESS: u8 = 99;
pub const SSH_MSG_CHANNEL_FAILURE: u8 = 100;

pub const SSH_EXTENDED_DATA_STDERR: u32 = 1;

/// Underlying bidirectional byte stream (ELKS TCP socket or in-memory test pipe).
pub trait SshTransport {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32>;
}

/// Callback for TOFU host key verification during KEX.
pub trait HostKeyVerifier {
    /// Called after the server's Ed25519 signature over `H` has been cryptographically verified.
    /// Return `true` to accept or `false` to abort with [`SshError::HostKeyMismatch`].
    fn verify_host_key(&mut self, host_key_blob: &[u8], sha256_fp: &[u8; 32]) -> bool;
}

/// Sink for remote channel stdout/stderr bytes.
pub trait ChannelOutput {
    fn on_stdout(&mut self, data: &[u8]);
    fn on_stderr(&mut self, data: &[u8]);
}

/// Authentication method selected by the caller.
#[derive(Clone, Copy)]
pub enum AuthMethod<'a> {
    Password(&'a [u8]),
    Ed25519Seed(&'a [u8; 32]),
}

/// SSH-2 protocol error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SshError {
    Io(i32),
    Eof,
    BadBanner,
    PacketTooLarge,
    BadPacket,
    MacVerifyFailed,
    AlgorithmMismatch,
    WeakSharedSecret,
    BadHostKey,
    BadHostSignature,
    HostKeyMismatch,
    UnexpectedMsg(u8),
    Disconnected(u32),
    AuthFailed,
    ChannelOpenFailed,
    ChannelRequestFailed,
}

impl SshError {
    /// Returns a concise static ASCII error message (avoids `core::fmt` bloat on 8086).
    pub fn message(self) -> &'static [u8] {
        match self {
            Self::Io(_) => b"ssh86: network I/O error\n",
            Self::Eof => b"ssh86: connection closed unexpectedly\n",
            Self::BadBanner => b"ssh86: invalid SSH-2 server banner\n",
            Self::PacketTooLarge => b"ssh86: SSH packet exceeds 4096-byte buffer\n",
            Self::BadPacket => b"ssh86: malformed SSH packet\n",
            Self::MacVerifyFailed => b"ssh86: Poly1305 MAC verification failed\n",
            Self::AlgorithmMismatch => {
                b"ssh86: server does not support curve25519-sha256 / ssh-ed25519 / chacha20-poly1305@openssh.com\n"
            }
            Self::WeakSharedSecret => b"ssh86: weak all-zero X25519 shared secret\n",
            Self::BadHostKey => b"ssh86: malformed ssh-ed25519 host key or signature\n",
            Self::BadHostSignature => b"ssh86: Ed25519 host key signature verification FAILED\n",
            Self::HostKeyMismatch => b"ssh86: host key verification failed (MITM mismatch)\n",
            Self::UnexpectedMsg(_) => b"ssh86: unexpected SSH protocol message\n",
            Self::Disconnected(_) => b"ssh86: remote host disconnected\n",
            Self::AuthFailed => b"ssh86: authentication failed\n",
            Self::ChannelOpenFailed => b"ssh86: failed to open session channel\n",
            Self::ChannelRequestFailed => b"ssh86: remote channel request rejected\n",
        }
    }
}

/// Result of dispatching one incoming packet during an active channel session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelEvent {
    /// Packet processed; session continues.
    Continue,
    /// `SSH_MSG_CHANNEL_SUCCESS` received.
    RequestSuccess,
    /// `SSH_MSG_CHANNEL_FAILURE` received.
    RequestFailure,
    /// Channel has closed cleanly (`exit_status` captured if sent by server).
    Closed,
}

/// Stateful `#![no_std]` SSH-2 client holding ~8.6 KB total (place in `static` on 8086!).
pub struct SshClient {
    rx_buf: [u8; IO_BUF_CAP],
    tx_buf: [u8; IO_BUF_CAP],
    rx_payload_start: usize,
    rx_payload_len: usize,

    tx_seq: u32,
    rx_seq: u32,
    tx_encrypted: bool,
    rx_encrypted: bool,
    strict_kex: bool,

    c2s_main_key: [u8; 32],
    c2s_hdr_key: [u8; 32],
    s2c_main_key: [u8; 32],
    s2c_hdr_key: [u8; 32],

    session_id: [u8; 32],
    prng: u64,

    // Active session channel state
    pub remote_chan: u32,
    pub local_window: u32,
    pub remote_window: u32,
    pub remote_max_pkt: u32,
    pub remote_eof: bool,
    pub local_eof: bool,
    pub local_closed: bool,
    pub remote_closed: bool,
    pub exit_status: Option<u32>,
}

impl Default for SshClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SshClient {
    /// Constructs a zero-initialized SSH-2 client suitable for `static` storage in `.bss`.
    pub const fn new() -> Self {
        Self {
            rx_buf: [0; IO_BUF_CAP],
            tx_buf: [0; IO_BUF_CAP],
            rx_payload_start: 0,
            rx_payload_len: 0,
            tx_seq: 0,
            rx_seq: 0,
            tx_encrypted: false,
            rx_encrypted: false,
            strict_kex: false,
            c2s_main_key: [0; 32],
            c2s_hdr_key: [0; 32],
            s2c_main_key: [0; 32],
            s2c_hdr_key: [0; 32],
            session_id: [0; 32],
            prng: 0x243f_6a88_85a3_08d3,
            remote_chan: 0,
            local_window: LOCAL_INIT_WINDOW,
            remote_window: 0,
            remote_max_pkt: LOCAL_MAX_PACKET,
            remote_eof: false,
            local_eof: false,
            local_closed: false,
            remote_closed: false,
            exit_status: None,
        }
    }

    /// Resets connection state for reuse.
    #[inline(never)]
    pub fn reset(&mut self) {
        self.rx_payload_start = 0;
        self.rx_payload_len = 0;
        self.tx_seq = 0;
        self.rx_seq = 0;
        self.tx_encrypted = false;
        self.rx_encrypted = false;
        self.strict_kex = false;
        self.c2s_main_key = [0; 32];
        self.c2s_hdr_key = [0; 32];
        self.s2c_main_key = [0; 32];
        self.s2c_hdr_key = [0; 32];
        self.session_id = [0; 32];
        self.remote_chan = 0;
        self.local_window = LOCAL_INIT_WINDOW;
        self.remote_window = 0;
        self.remote_max_pkt = LOCAL_MAX_PACKET;
        self.remote_eof = false;
        self.local_eof = false;
        self.local_closed = false;
        self.remote_closed = false;
        self.exit_status = None;
    }

    /// Returns the negotiated 32-byte `session_id` (exchange hash `H`).
    pub fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    /// Returns whether OpenSSH `strict-kex` was negotiated with the peer.
    pub fn is_strict_kex(&self) -> bool {
        self.strict_kex
    }

    fn next_rand_byte(&mut self) -> u8 {
        // xorshift64* for non-cryptographic packet padding and KEXINIT cookie mixing.
        let mut x = self.prng;
        if x == 0 {
            x = 0x9e37_79b9_7f4a_7c15;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.prng = x;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
    }

    fn fill_prng(&mut self, dst: &mut [u8]) {
        for b in dst.iter_mut() {
            *b = self.next_rand_byte();
        }
    }

    fn rx_payload(&self) -> &[u8] {
        &self.rx_buf[self.rx_payload_start..self.rx_payload_start + self.rx_payload_len]
    }

    // ------------------------------------------------------------------------
    // Wire packet send / receive (plaintext & OpenSSH chacha20-poly1305)
    // ------------------------------------------------------------------------

    /// Frames, encrypts (if post-NEWKEYS), authenticates, and writes payload `self.tx_buf[5..5+payload_len]`.
    #[inline(never)]
    fn send_framed(
        &mut self,
        io: &mut dyn SshTransport,
        payload_len: usize,
    ) -> Result<(), SshError> {
        let block_size: usize = 8;
        let pad_len = if self.tx_encrypted {
            // OpenSSH chacha20-poly1305@openssh.com (aadlen=4): (1 + payload + pad) % 8 == 0, pad >= 4.
            let body_no_pad = 1 + payload_len;
            let rem = body_no_pad % block_size;
            let mut p = if rem == 0 { 0 } else { block_size - rem };
            if p < 4 {
                p += block_size;
            }
            p
        } else {
            // RFC 4253 plaintext: (4 + 1 + payload + pad) % 8 == 0, pad >= 4.
            let total_no_pad = 5 + payload_len;
            let rem = total_no_pad % block_size;
            let mut p = if rem == 0 { 0 } else { block_size - rem };
            if p < 4 {
                p += block_size;
            }
            p
        };

        let pkt_len = 1 + payload_len + pad_len;
        if pkt_len > MAX_PACKET_LEN {
            return Err(SshError::PacketTooLarge);
        }

        self.tx_buf[0..4].copy_from_slice(&(pkt_len as u32).to_be_bytes());
        self.tx_buf[4] = pad_len as u8;
        let pad_start = 5 + payload_len;
        for i in 0..pad_len {
            self.tx_buf[pad_start + i] = self.next_rand_byte();
        }

        let wire_len = if self.tx_encrypted {
            let nonce = ssh_nonce(self.tx_seq);

            // 1. Encrypt 4-byte packet_length with header key K_2, counter=0.
            let hdr_ks = chacha20_block(&self.c2s_hdr_key, 0, &nonce);
            for (dst, &ks) in self.tx_buf[..4].iter_mut().zip(&hdr_ks[..4]) {
                *dst ^= ks;
            }

            // 2. Poly1305 one-time key = first 32 bytes of ChaCha20(main_key K_1, counter=0, nonce).
            let poly_block = chacha20_block(&self.c2s_main_key, 0, &nonce);
            let mut otk = [0u8; 32];
            otk.copy_from_slice(&poly_block[..32]);

            // 3. Encrypt packet body (padding_length || payload || padding) with main key K_1, counter=1.
            chacha20_xor_at(
                &self.c2s_main_key,
                1,
                &nonce,
                0,
                &mut self.tx_buf[4..4 + pkt_len],
            );

            // 4. Poly1305 tag over enc_length (4 B) || enc_body (pkt_len B).
            let mut poly = Poly1305::new(&otk);
            poly.update(&self.tx_buf[0..4 + pkt_len]);
            let tag = poly.finalize();
            self.tx_buf[4 + pkt_len..4 + pkt_len + 16].copy_from_slice(&tag);
            4 + pkt_len + 16
        } else {
            4 + pkt_len
        };

        self.tx_seq = self.tx_seq.wrapping_add(1);
        io.write_all(&self.tx_buf[..wire_len]).map_err(SshError::Io)
    }

    /// Sends an arbitrary payload slice as an SSH binary packet.
    #[inline(never)]
    fn send_packet(&mut self, io: &mut dyn SshTransport, payload: &[u8]) -> Result<(), SshError> {
        if payload.len() + 16 > MAX_PACKET_LEN {
            return Err(SshError::PacketTooLarge);
        }
        self.tx_buf[5..5 + payload.len()].copy_from_slice(payload);
        self.send_framed(io, payload.len())
    }

    /// Reads, authenticates, and decrypts the next SSH binary packet into `self.rx_buf`.
    /// Payload is accessible via `self.rx_payload()`.
    #[inline(never)]
    fn recv_packet_raw(&mut self, io: &mut dyn SshTransport) -> Result<u8, SshError> {
        read_exact(io, &mut self.rx_buf[0..4])?;

        if self.rx_encrypted {
            let nonce = ssh_nonce(self.rx_seq);

            // Decrypt 4-byte packet_length with header key (keeping encrypted header in rx_buf[0..4]).
            let hdr_ks = chacha20_block(&self.s2c_hdr_key, 0, &nonce);
            let dec_len_bytes = [
                self.rx_buf[0] ^ hdr_ks[0],
                self.rx_buf[1] ^ hdr_ks[1],
                self.rx_buf[2] ^ hdr_ks[2],
                self.rx_buf[3] ^ hdr_ks[3],
            ];
            let pkt_len = u32::from_be_bytes(dec_len_bytes) as usize;
            if !(5..=MAX_PACKET_LEN).contains(&pkt_len) {
                return Err(SshError::PacketTooLarge);
            }

            // Read encrypted body + 16-byte Poly1305 tag.
            read_exact(io, &mut self.rx_buf[4..4 + pkt_len + 16])?;

            // Verify Poly1305 BEFORE decrypting body!
            let poly_block = chacha20_block(&self.s2c_main_key, 0, &nonce);
            let mut otk = [0u8; 32];
            otk.copy_from_slice(&poly_block[..32]);
            let mut poly = Poly1305::new(&otk);
            poly.update(&self.rx_buf[0..4 + pkt_len]);
            let computed = poly.finalize();
            let recv_tag = &self.rx_buf[4 + pkt_len..4 + pkt_len + 16];
            if !ct_eq(&computed, recv_tag) {
                return Err(SshError::MacVerifyFailed);
            }

            // Decrypt body with main key, counter=1.
            chacha20_xor_at(
                &self.s2c_main_key,
                1,
                &nonce,
                0,
                &mut self.rx_buf[4..4 + pkt_len],
            );

            self.rx_seq = self.rx_seq.wrapping_add(1);
            let pad_len = self.rx_buf[4] as usize;
            if pad_len < 4 || 1 + pad_len > pkt_len {
                return Err(SshError::BadPacket);
            }
            let payload_len = pkt_len - 1 - pad_len;
            if payload_len == 0 {
                return Err(SshError::BadPacket);
            }
            self.rx_payload_start = 5;
            self.rx_payload_len = payload_len;
            Ok(self.rx_buf[5])
        } else {
            let pkt_len = u32::from_be_bytes([
                self.rx_buf[0],
                self.rx_buf[1],
                self.rx_buf[2],
                self.rx_buf[3],
            ]) as usize;
            if !(5..=MAX_PACKET_LEN).contains(&pkt_len) {
                return Err(SshError::PacketTooLarge);
            }
            read_exact(io, &mut self.rx_buf[4..4 + pkt_len])?;
            self.rx_seq = self.rx_seq.wrapping_add(1);
            let pad_len = self.rx_buf[4] as usize;
            if pad_len < 4 || 1 + pad_len > pkt_len {
                return Err(SshError::BadPacket);
            }
            let payload_len = pkt_len - 1 - pad_len;
            if payload_len == 0 {
                return Err(SshError::BadPacket);
            }
            self.rx_payload_start = 5;
            self.rx_payload_len = payload_len;
            Ok(self.rx_buf[5])
        }
    }

    /// Receives next non-transport-noise packet, handling `IGNORE`, `DEBUG`, `EXT_INFO`,
    /// `GLOBAL_REQUEST`, and `DISCONNECT`.
    #[inline(never)]
    fn recv_packet(
        &mut self,
        io: &mut dyn SshTransport,
        in_initial_kex: bool,
    ) -> Result<u8, SshError> {
        loop {
            let msg = self.recv_packet_raw(io)?;
            match msg {
                SSH_MSG_DISCONNECT => {
                    let p = self.rx_payload();
                    let reason = if p.len() >= 5 {
                        u32::from_be_bytes([p[1], p[2], p[3], p[4]])
                    } else {
                        0
                    };
                    return Err(SshError::Disconnected(reason));
                }
                SSH_MSG_IGNORE | SSH_MSG_DEBUG => {
                    if in_initial_kex && self.strict_kex {
                        return Err(SshError::UnexpectedMsg(msg));
                    }
                }
                SSH_MSG_UNIMPLEMENTED => {
                    if in_initial_kex && self.strict_kex {
                        return Err(SshError::UnexpectedMsg(msg));
                    }
                }
                SSH_MSG_EXT_INFO => {
                    if in_initial_kex {
                        return Err(SshError::UnexpectedMsg(msg));
                    }
                    // Safe to skip after NEWKEYS.
                }
                SSH_MSG_GLOBAL_REQUEST => {
                    if in_initial_kex {
                        return Err(SshError::UnexpectedMsg(msg));
                    }
                    let want_reply = {
                        let mut r = Reader::new(&self.rx_payload()[1..]);
                        let _ = r.read_string();
                        r.read_bool().unwrap_or(false)
                    };
                    if want_reply {
                        self.send_packet(io, &[SSH_MSG_REQUEST_FAILURE])?;
                    }
                }
                _ => return Ok(msg),
            }
        }
    }

    // ------------------------------------------------------------------------
    // Handshake: Banner + KEXINIT + curve25519-sha256 + ssh-ed25519 + NEWKEYS
    // ------------------------------------------------------------------------

    /// Performs the complete SSH-2 transport handshake and switches to encrypted mode.
    #[inline(never)]
    pub fn handshake(
        &mut self,
        io: &mut dyn SshTransport,
        ephemeral_seed: [u8; 32],
        verifier: &mut dyn HostKeyVerifier,
    ) -> Result<(), SshError> {
        self.reset();
        // Mix seed into PRNG so padding and KEXINIT cookie are fresh.
        self.prng ^= u64::from_le_bytes([
            ephemeral_seed[0],
            ephemeral_seed[1],
            ephemeral_seed[2],
            ephemeral_seed[3],
            ephemeral_seed[4],
            ephemeral_seed[5],
            ephemeral_seed[6],
            ephemeral_seed[7],
        ]);

        // 1. Version identification exchange (RFC 4253 §4.2)
        io.write_all(CLIENT_BANNER).map_err(SshError::Io)?;
        io.write_all(b"\r\n").map_err(SshError::Io)?;

        let mut peer_banner = [0u8; 256];
        let peer_banner_len = read_server_banner(io, &mut peer_banner)?;

        // Streaming SHA-256 exchange hash H = SHA-256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || mpint(K))
        let mut h_ctx = Sha256::new();
        hash_ssh_string(&mut h_ctx, CLIENT_BANNER);
        hash_ssh_string(&mut h_ctx, &peer_banner[..peer_banner_len]);

        // 2. Build & send client SSH_MSG_KEXINIT (I_C)
        let mut cookie = [0u8; 16];
        self.fill_prng(&mut cookie);
        let ic_len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + MAX_PACKET_LEN]);
            w.write_u8(SSH_MSG_KEXINIT)?;
            w.write_raw(&cookie)?;
            w.write_string(KEX_ALGOS)?;
            w.write_string(HOST_KEY_ALGOS)?;
            w.write_string(CIPHER_ALGOS)?;
            w.write_string(CIPHER_ALGOS)?;
            w.write_string(MAC_ALGOS)?;
            w.write_string(MAC_ALGOS)?;
            w.write_string(COMP_ALGOS)?;
            w.write_string(COMP_ALGOS)?;
            w.write_string(b"")?;
            w.write_string(b"")?;
            w.write_u8(0)?; // first_kex_packet_follows = FALSE
            w.write_u32(0)?; // reserved
            w.pos
        };
        // Feed I_C into exchange hash BEFORE encrypting/framing.
        hash_ssh_string(&mut h_ctx, &self.tx_buf[5..5 + ic_len]);
        self.send_framed(io, ic_len)?;

        // 3. Receive server SSH_MSG_KEXINIT (I_S)
        let msg = self.recv_packet(io, true)?;
        if msg != SSH_MSG_KEXINIT {
            return Err(SshError::UnexpectedMsg(msg));
        }
        let first_pkt_follows = {
            let is_payload = self.rx_payload();
            hash_ssh_string(&mut h_ctx, is_payload);
            let parsed = parse_server_kexinit(is_payload)?;
            self.strict_kex = parsed.strict_kex;
            if self.strict_kex && self.rx_seq != 1 {
                // Under strict-kex, server KEXINIT must be sequence number 0 (now incremented to 1).
                return Err(SshError::UnexpectedMsg(SSH_MSG_KEXINIT));
            }
            parsed.skip_guessed_packet
        };
        if first_pkt_follows {
            let _ = self.recv_packet(io, true)?;
        }

        // 4. Ephemeral X25519 keypair + SSH_MSG_KEX_ECDH_INIT (30)
        let q_c = x25519_base(ephemeral_seed);
        let init_len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + 64]);
            w.write_u8(SSH_MSG_KEX_ECDH_INIT)?;
            w.write_string(&q_c)?;
            w.pos
        };
        self.send_framed(io, init_len)?;

        // 5. Receive SSH_MSG_KEX_ECDH_REPLY (31)
        let msg = self.recv_packet(io, true)?;
        if msg != SSH_MSG_KEX_ECDH_REPLY {
            return Err(SshError::UnexpectedMsg(msg));
        }

        let (shared, exchange_hash, host_key_fp, ks_range) = {
            let payload = self.rx_payload();
            let mut r = Reader::new(&payload[1..]);
            let ks_start_rel = r.pos;
            let k_s = r.read_string().ok_or(SshError::BadPacket)?;
            let ks_data_start = self.rx_payload_start + 1 + ks_start_rel + 4;
            let ks_data_len = k_s.len();

            let q_s_slice = r.read_string().ok_or(SshError::BadPacket)?;
            let sig_blob = r.read_string().ok_or(SshError::BadPacket)?;
            if q_s_slice.len() != 32 {
                return Err(SshError::BadPacket);
            }
            let mut q_s = [0u8; 32];
            q_s.copy_from_slice(q_s_slice);

            // Compute X25519 shared secret K and reject all-zero output (RFC 8731 §3.1).
            let shared = x25519(ephemeral_seed, q_s);
            let mut or_acc = 0u8;
            for b in shared {
                or_acc |= b;
            }
            if or_acc == 0 {
                return Err(SshError::WeakSharedSecret);
            }

            // Finish exchange hash H.
            hash_ssh_string(&mut h_ctx, k_s);
            hash_ssh_string(&mut h_ctx, &q_c);
            hash_ssh_string(&mut h_ctx, &q_s);
            hash_ssh_mpint_u256(&mut h_ctx, &shared);
            let h = h_ctx.finalize();

            // Parse ssh-ed25519 host key and signature blobs.
            let pk32 = parse_ed25519_pubkey_blob(k_s).ok_or(SshError::BadHostKey)?;
            let sig64 = parse_ed25519_sig_blob(sig_blob).ok_or(SshError::BadHostKey)?;

            // Cryptographically verify server's Ed25519 signature over H!
            if !ed25519_verify(&pk32, &h, &sig64) {
                return Err(SshError::BadHostSignature);
            }

            let fp = sha256(k_s);
            (shared, h, fp, (ks_data_start, ks_data_len))
        };

        // 6. TOFU host key pinning check
        let k_s_slice = &self.rx_buf[ks_range.0..ks_range.0 + ks_range.1];
        if !verifier.verify_host_key(k_s_slice, &host_key_fp) {
            return Err(SshError::HostKeyMismatch);
        }

        self.session_id = exchange_hash;

        // 7. Send and receive SSH_MSG_NEWKEYS (21)
        self.send_packet(io, &[SSH_MSG_NEWKEYS])?;
        let msg = self.recv_packet(io, true)?;
        if msg != SSH_MSG_NEWKEYS {
            return Err(SshError::UnexpectedMsg(msg));
        }

        // 8. Derive 64-byte C2S ('C') and S2C ('D') ChaCha20-Poly1305 keys (RFC 4253 §7.2)
        let (c2s_main, c2s_hdr) = derive_key64(&shared, &exchange_hash, b'C', &self.session_id);
        let (s2c_main, s2c_hdr) = derive_key64(&shared, &exchange_hash, b'D', &self.session_id);
        self.c2s_main_key = c2s_main;
        self.c2s_hdr_key = c2s_hdr;
        self.s2c_main_key = s2c_main;
        self.s2c_hdr_key = s2c_hdr;
        self.tx_encrypted = true;
        self.rx_encrypted = true;
        if self.strict_kex {
            self.tx_seq = 0;
            self.rx_seq = 0;
        }

        Ok(())
    }

    // ------------------------------------------------------------------------
    // Userauth (RFC 4252): ssh-userauth service + password / ssh-ed25519
    // ------------------------------------------------------------------------

    /// Requests `ssh-userauth` and authenticates `username` via password or Ed25519 key.
    #[inline(never)]
    pub fn authenticate(
        &mut self,
        io: &mut dyn SshTransport,
        username: &[u8],
        method: AuthMethod<'_>,
    ) -> Result<(), SshError> {
        // 1. SSH_MSG_SERVICE_REQUEST("ssh-userauth")
        let req_len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + 64]);
            w.write_u8(SSH_MSG_SERVICE_REQUEST)?;
            w.write_string(b"ssh-userauth")?;
            w.pos
        };
        self.send_framed(io, req_len)?;

        let msg = self.recv_packet(io, false)?;
        if msg != SSH_MSG_SERVICE_ACCEPT {
            return Err(SshError::UnexpectedMsg(msg));
        }

        // 2. SSH_MSG_USERAUTH_REQUEST
        match method {
            AuthMethod::Password(password) => {
                let len = {
                    let mut w = Writer::new(&mut self.tx_buf[5..5 + MAX_PACKET_LEN]);
                    w.write_u8(SSH_MSG_USERAUTH_REQUEST)?;
                    w.write_string(username)?;
                    w.write_string(b"ssh-connection")?;
                    w.write_string(b"password")?;
                    w.write_u8(0)?; // FALSE (not changing password)
                    w.write_string(password)?;
                    w.pos
                };
                self.send_framed(io, len)?;
            }
            AuthMethod::Ed25519Seed(seed) => {
                let pubkey = public_key_from_seed(seed);
                let mut pk_blob = [0u8; 51];
                let pk_blob_len = encode_ed25519_pubkey_blob(&pubkey, &mut pk_blob);

                // RFC 4252 §7 signing payload:
                // string(session_id) || byte(50) || string(user) || string("ssh-connection")
                // || string("publickey") || bool(TRUE) || string("ssh-ed25519") || string(pk_blob)
                let mut sign_buf = [0u8; 512];
                let sign_len = {
                    let mut w = Writer::new(&mut sign_buf);
                    w.write_string(&self.session_id)?;
                    w.write_u8(SSH_MSG_USERAUTH_REQUEST)?;
                    w.write_string(username)?;
                    w.write_string(b"ssh-connection")?;
                    w.write_string(b"publickey")?;
                    w.write_u8(1)?; // TRUE
                    w.write_string(b"ssh-ed25519")?;
                    w.write_string(&pk_blob[..pk_blob_len])?;
                    w.pos
                };
                let sig = ed25519_sign_with_pubkey(seed, &pubkey, &sign_buf[..sign_len]);
                let mut sig_blob = [0u8; 83];
                let sig_blob_len = encode_ed25519_sig_blob(&sig, &mut sig_blob);

                let len = {
                    let mut w = Writer::new(&mut self.tx_buf[5..5 + MAX_PACKET_LEN]);
                    w.write_u8(SSH_MSG_USERAUTH_REQUEST)?;
                    w.write_string(username)?;
                    w.write_string(b"ssh-connection")?;
                    w.write_string(b"publickey")?;
                    w.write_u8(1)?; // TRUE
                    w.write_string(b"ssh-ed25519")?;
                    w.write_string(&pk_blob[..pk_blob_len])?;
                    w.write_string(&sig_blob[..sig_blob_len])?;
                    w.pos
                };
                self.send_framed(io, len)?;
            }
        }

        // 3. Wait for SSH_MSG_USERAUTH_SUCCESS (skipping optional banners)
        loop {
            let msg = self.recv_packet(io, false)?;
            match msg {
                SSH_MSG_USERAUTH_SUCCESS => return Ok(()),
                SSH_MSG_USERAUTH_FAILURE => return Err(SshError::AuthFailed),
                SSH_MSG_USERAUTH_BANNER => continue,
                _ => return Err(SshError::UnexpectedMsg(msg)),
            }
        }
    }

    // ------------------------------------------------------------------------
    // Connection Protocol (RFC 4254): session channel, exec, pty-req, shell
    // ------------------------------------------------------------------------

    /// Opens an SSH `"session"` channel (`sender_chan = 0`).
    #[inline(never)]
    pub fn open_session(&mut self, io: &mut dyn SshTransport) -> Result<(), SshError> {
        self.local_window = LOCAL_INIT_WINDOW;
        self.remote_eof = false;
        self.local_eof = false;
        self.local_closed = false;
        self.remote_closed = false;
        self.exit_status = None;

        let len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + 128]);
            w.write_u8(SSH_MSG_CHANNEL_OPEN)?;
            w.write_string(b"session")?;
            w.write_u32(0)?; // sender channel
            w.write_u32(LOCAL_INIT_WINDOW)?;
            w.write_u32(LOCAL_MAX_PACKET)?;
            w.pos
        };
        self.send_framed(io, len)?;

        let msg = self.recv_packet(io, false)?;
        match msg {
            SSH_MSG_CHANNEL_OPEN_CONFIRMATION => {
                let (remote_chan, remote_window, max_pkt) = {
                    let mut r = Reader::new(&self.rx_payload()[1..]);
                    let _recipient = r.read_u32().ok_or(SshError::BadPacket)?;
                    let rc = r.read_u32().ok_or(SshError::BadPacket)?;
                    let rw = r.read_u32().ok_or(SshError::BadPacket)?;
                    let mp = r.read_u32().ok_or(SshError::BadPacket)?;
                    (rc, rw, mp)
                };
                self.remote_chan = remote_chan;
                self.remote_window = remote_window;
                self.remote_max_pkt = if max_pkt == 0 {
                    LOCAL_MAX_PACKET
                } else {
                    max_pkt.min(LOCAL_MAX_PACKET)
                };
                Ok(())
            }
            SSH_MSG_CHANNEL_OPEN_FAILURE => Err(SshError::ChannelOpenFailed),
            _ => Err(SshError::UnexpectedMsg(msg)),
        }
    }

    /// Sends `"exec"` channel request and streams output until channel closes, returning remote exit code.
    #[inline(never)]
    pub fn run_exec(
        &mut self,
        io: &mut dyn SshTransport,
        command: &[u8],
        out: &mut dyn ChannelOutput,
    ) -> Result<u32, SshError> {
        let len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + MAX_PACKET_LEN]);
            w.write_u8(SSH_MSG_CHANNEL_REQUEST)?;
            w.write_u32(self.remote_chan)?;
            w.write_string(b"exec")?;
            w.write_u8(1)?; // want_reply = TRUE
            w.write_string(command)?;
            w.pos
        };
        self.send_framed(io, len)?;

        let mut req_confirmed = false;
        while !self.remote_closed {
            match self.step_channel_recv(io, out) {
                Ok(ChannelEvent::Continue) => {}
                Ok(ChannelEvent::RequestSuccess) => {
                    req_confirmed = true;
                }
                Ok(ChannelEvent::RequestFailure) => {
                    if !req_confirmed {
                        return Err(SshError::ChannelRequestFailed);
                    }
                }
                Ok(ChannelEvent::Closed) => break,
                Err(SshError::Eof) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(self.exit_status.unwrap_or(0))
    }

    /// Requests a `"vt100"` PTY and starts a remote interactive `"shell"`.
    #[inline(never)]
    pub fn start_shell(
        &mut self,
        io: &mut dyn SshTransport,
        cols: u32,
        rows: u32,
        out: &mut dyn ChannelOutput,
    ) -> Result<(), SshError> {
        // 1. pty-req
        let pty_len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + 256]);
            w.write_u8(SSH_MSG_CHANNEL_REQUEST)?;
            w.write_u32(self.remote_chan)?;
            w.write_string(b"pty-req")?;
            w.write_u8(1)?; // want_reply = TRUE
            w.write_string(b"vt100")?;
            w.write_u32(cols)?;
            w.write_u32(rows)?;
            w.write_u32(0)?; // pixel width
            w.write_u32(0)?; // pixel height
            w.write_string(b"")?; // terminal modes
            w.pos
        };
        self.send_framed(io, pty_len)?;
        self.wait_channel_reply(io, out)?;

        // 2. shell
        let sh_len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + 128]);
            w.write_u8(SSH_MSG_CHANNEL_REQUEST)?;
            w.write_u32(self.remote_chan)?;
            w.write_string(b"shell")?;
            w.write_u8(1)?; // want_reply = TRUE
            w.pos
        };
        self.send_framed(io, sh_len)?;
        self.wait_channel_reply(io, out)?;
        Ok(())
    }

    #[inline(never)]
    fn wait_channel_reply(
        &mut self,
        io: &mut dyn SshTransport,
        out: &mut dyn ChannelOutput,
    ) -> Result<(), SshError> {
        loop {
            match self.step_channel_recv(io, out)? {
                ChannelEvent::RequestSuccess => return Ok(()),
                ChannelEvent::RequestFailure => return Err(SshError::ChannelRequestFailed),
                ChannelEvent::Closed => return Err(SshError::Eof),
                ChannelEvent::Continue => {}
            }
        }
    }

    /// Sends stdin bytes over the open session channel (`SSH_MSG_CHANNEL_DATA`).
    #[inline(never)]
    pub fn send_channel_data(
        &mut self,
        io: &mut dyn SshTransport,
        mut data: &[u8],
    ) -> Result<(), SshError> {
        while !data.is_empty() && !self.remote_closed {
            let max_chunk = (self.remote_max_pkt as usize).clamp(1, LOCAL_MAX_PACKET as usize);
            let avail = if self.remote_window > 0 {
                (self.remote_window as usize).min(max_chunk)
            } else {
                // Window exhausted: stop sending until server sends WINDOW_ADJUST.
                break;
            };
            let take = data.len().min(avail);
            let len = {
                let mut w = Writer::new(&mut self.tx_buf[5..5 + MAX_PACKET_LEN]);
                w.write_u8(SSH_MSG_CHANNEL_DATA)?;
                w.write_u32(self.remote_chan)?;
                w.write_string(&data[..take])?;
                w.pos
            };
            self.send_framed(io, len)?;
            self.remote_window = self.remote_window.saturating_sub(take as u32);
            data = &data[take..];
        }
        Ok(())
    }

    /// Sends `SSH_MSG_CHANNEL_EOF` once on the active channel.
    #[inline(never)]
    pub fn send_channel_eof(&mut self, io: &mut dyn SshTransport) -> Result<(), SshError> {
        if self.local_eof || self.local_closed {
            return Ok(());
        }
        self.local_eof = true;
        let len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + 16]);
            w.write_u8(SSH_MSG_CHANNEL_EOF)?;
            w.write_u32(self.remote_chan)?;
            w.pos
        };
        self.send_framed(io, len)
    }

    /// Sends `SSH_MSG_CHANNEL_CLOSE` once on the active channel.
    #[inline(never)]
    pub fn send_channel_close(&mut self, io: &mut dyn SshTransport) -> Result<(), SshError> {
        if self.local_closed {
            return Ok(());
        }
        self.local_closed = true;
        let len = {
            let mut w = Writer::new(&mut self.tx_buf[5..5 + 16]);
            w.write_u8(SSH_MSG_CHANNEL_CLOSE)?;
            w.write_u32(self.remote_chan)?;
            w.pos
        };
        self.send_framed(io, len)
    }

    /// Reads and dispatches one incoming packet on the active channel.
    #[inline(never)]
    pub fn step_channel_recv(
        &mut self,
        io: &mut dyn SshTransport,
        out: &mut dyn ChannelOutput,
    ) -> Result<ChannelEvent, SshError> {
        let msg = self.recv_packet(io, false)?;
        match msg {
            SSH_MSG_CHANNEL_DATA => {
                let consumed = {
                    let mut r = Reader::new(&self.rx_payload()[1..]);
                    let _chan = r.read_u32().ok_or(SshError::BadPacket)?;
                    let data = r.read_string().ok_or(SshError::BadPacket)?;
                    out.on_stdout(data);
                    data.len() as u32
                };
                self.replenish_window(io, consumed)?;
                Ok(ChannelEvent::Continue)
            }
            SSH_MSG_CHANNEL_EXTENDED_DATA => {
                let consumed = {
                    let mut r = Reader::new(&self.rx_payload()[1..]);
                    let _chan = r.read_u32().ok_or(SshError::BadPacket)?;
                    let dtype = r.read_u32().ok_or(SshError::BadPacket)?;
                    let data = r.read_string().ok_or(SshError::BadPacket)?;
                    if dtype == SSH_EXTENDED_DATA_STDERR {
                        out.on_stderr(data);
                    }
                    data.len() as u32
                };
                self.replenish_window(io, consumed)?;
                Ok(ChannelEvent::Continue)
            }
            SSH_MSG_CHANNEL_WINDOW_ADJUST => {
                let add = {
                    let mut r = Reader::new(&self.rx_payload()[1..]);
                    let _chan = r.read_u32().ok_or(SshError::BadPacket)?;
                    r.read_u32().ok_or(SshError::BadPacket)?
                };
                self.remote_window = self.remote_window.saturating_add(add);
                Ok(ChannelEvent::Continue)
            }
            SSH_MSG_CHANNEL_REQUEST => {
                let (want_reply, new_exit) = {
                    let mut r = Reader::new(&self.rx_payload()[1..]);
                    let _chan = r.read_u32().ok_or(SshError::BadPacket)?;
                    let req_type = r.read_string().ok_or(SshError::BadPacket)?;
                    let wr = r.read_bool().ok_or(SshError::BadPacket)?;
                    let code = if req_type == b"exit-status" {
                        r.read_u32()
                    } else if req_type == b"exit-signal" && self.exit_status.is_none() {
                        Some(129)
                    } else {
                        None
                    };
                    (wr, code)
                };
                if let Some(code) = new_exit {
                    self.exit_status = Some(code);
                }
                if want_reply {
                    let len = {
                        let mut w = Writer::new(&mut self.tx_buf[5..5 + 16]);
                        w.write_u8(SSH_MSG_CHANNEL_SUCCESS)?;
                        w.write_u32(self.remote_chan)?;
                        w.pos
                    };
                    self.send_framed(io, len)?;
                }
                Ok(ChannelEvent::Continue)
            }
            SSH_MSG_CHANNEL_SUCCESS => Ok(ChannelEvent::RequestSuccess),
            SSH_MSG_CHANNEL_FAILURE => Ok(ChannelEvent::RequestFailure),
            SSH_MSG_CHANNEL_EOF => {
                self.remote_eof = true;
                Ok(ChannelEvent::Continue)
            }
            SSH_MSG_CHANNEL_CLOSE => {
                self.remote_closed = true;
                let _ = self.send_channel_close(io);
                Ok(ChannelEvent::Closed)
            }
            _ => Ok(ChannelEvent::Continue),
        }
    }

    #[inline(never)]
    fn replenish_window(
        &mut self,
        io: &mut dyn SshTransport,
        consumed: u32,
    ) -> Result<(), SshError> {
        self.local_window = self.local_window.saturating_sub(consumed);
        if self.local_window < LOCAL_INIT_WINDOW / 2 {
            let add = LOCAL_INIT_WINDOW - self.local_window;
            self.local_window = LOCAL_INIT_WINDOW;
            let len = {
                let mut w = Writer::new(&mut self.tx_buf[5..5 + 16]);
                w.write_u8(SSH_MSG_CHANNEL_WINDOW_ADJUST)?;
                w.write_u32(self.remote_chan)?;
                w.write_u32(add)?;
                w.pos
            };
            self.send_framed(io, len)?;
        }
        Ok(())
    }
}

// ============================================================================
// SSH Wire & Crypto Helpers
// ============================================================================

/// Builds the 12-byte RFC 8439 nonce matching OpenSSH's 64-bit BE packet sequence number.
#[inline]
pub fn ssh_nonce(seq: u32) -> [u8; 12] {
    let b = seq.to_be_bytes();
    [0, 0, 0, 0, 0, 0, 0, 0, b[0], b[1], b[2], b[3]]
}

#[inline(never)]
fn read_exact(io: &mut dyn SshTransport, mut dst: &mut [u8]) -> Result<(), SshError> {
    while !dst.is_empty() {
        let n = io.read(dst).map_err(SshError::Io)?;
        if n == 0 {
            return Err(SshError::Eof);
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

/// Reads the peer's SSH-2 banner line (skipping optional pre-banner lines), stripping CRLF.
#[inline(never)]
fn read_server_banner(io: &mut dyn SshTransport, out: &mut [u8; 256]) -> Result<usize, SshError> {
    for _line_idx in 0..16 {
        let mut len = 0usize;
        let mut got_lf = false;
        while len < out.len() {
            let mut b = [0u8; 1];
            let n = io.read(&mut b).map_err(SshError::Io)?;
            if n == 0 {
                return Err(SshError::Eof);
            }
            if b[0] == b'\n' {
                got_lf = true;
                break;
            }
            out[len] = b[0];
            len += 1;
        }
        if !got_lf {
            return Err(SshError::BadBanner);
        }
        if len > 0 && out[len - 1] == b'\r' {
            len -= 1;
        }
        if len >= 8 && (&out[..8] == b"SSH-2.0-" || &out[..9.min(len)] == b"SSH-1.99-") {
            return Ok(len);
        }
    }
    Err(SshError::BadBanner)
}

#[inline(never)]
fn hash_ssh_string(h: &mut Sha256, data: &[u8]) {
    h.update(&(data.len() as u32).to_be_bytes());
    h.update(data);
}

/// Encodes a 32-byte big-endian unsigned secret `k` as RFC 4251 `mpint` into `out`, returning length.
#[inline(never)]
pub fn encode_mpint_u256(k: &[u8; 32], out: &mut [u8; 37]) -> usize {
    let mut start = 0usize;
    while start < 32 && k[start] == 0 {
        start += 1;
    }
    if start == 32 {
        out[0..4].copy_from_slice(&0u32.to_be_bytes());
        return 4;
    }
    let need_zero = (k[start] & 0x80) != 0;
    let body_len = (32 - start) + usize::from(need_zero);
    out[0..4].copy_from_slice(&(body_len as u32).to_be_bytes());
    let mut pos = 4usize;
    if need_zero {
        out[pos] = 0;
        pos += 1;
    }
    let rem = 32 - start;
    out[pos..pos + rem].copy_from_slice(&k[start..32]);
    pos + rem
}

#[inline(never)]
fn hash_ssh_mpint_u256(h: &mut Sha256, k: &[u8; 32]) {
    let mut buf = [0u8; 37];
    let n = encode_mpint_u256(k, &mut buf);
    h.update(&buf[..n]);
}

/// RFC 4253 §7.2 key derivation extended to 64 bytes (`(K_1 main, K_2 header)`).
#[inline(never)]
pub fn derive_key64(
    shared: &[u8; 32],
    exchange_hash: &[u8; 32],
    letter: u8,
    session_id: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut mp = [0u8; 37];
    let mplen = encode_mpint_u256(shared, &mut mp);

    let mut h1 = Sha256::new();
    h1.update(&mp[..mplen]);
    h1.update(exchange_hash);
    h1.update(&[letter]);
    h1.update(session_id);
    let k1 = h1.finalize();

    let mut h2 = Sha256::new();
    h2.update(&mp[..mplen]);
    h2.update(exchange_hash);
    h2.update(&k1);
    let k2 = h2.finalize();

    (k1, k2)
}

struct ParsedKexInit {
    strict_kex: bool,
    skip_guessed_packet: bool,
}

#[inline(never)]
fn parse_server_kexinit(payload: &[u8]) -> Result<ParsedKexInit, SshError> {
    if payload.len() < 17 || payload[0] != SSH_MSG_KEXINIT {
        return Err(SshError::BadPacket);
    }
    let mut r = Reader::new(&payload[17..]); // skip type(1) + cookie(16)
    let kex = r.read_string().ok_or(SshError::BadPacket)?;
    let host_key = r.read_string().ok_or(SshError::BadPacket)?;
    let enc_c2s = r.read_string().ok_or(SshError::BadPacket)?;
    let enc_s2c = r.read_string().ok_or(SshError::BadPacket)?;
    let _mac_c2s = r.read_string().ok_or(SshError::BadPacket)?;
    let _mac_s2c = r.read_string().ok_or(SshError::BadPacket)?;
    let comp_c2s = r.read_string().ok_or(SshError::BadPacket)?;
    let comp_s2c = r.read_string().ok_or(SshError::BadPacket)?;
    let _lang_c2s = r.read_string().ok_or(SshError::BadPacket)?;
    let _lang_s2c = r.read_string().ok_or(SshError::BadPacket)?;
    let first_follows = r.read_bool().ok_or(SshError::BadPacket)?;
    let _reserved = r.read_u32().ok_or(SshError::BadPacket)?;

    if !name_list_contains(kex, b"curve25519-sha256")
        || !name_list_contains(host_key, b"ssh-ed25519")
        || !name_list_contains(enc_c2s, b"chacha20-poly1305@openssh.com")
        || !name_list_contains(enc_s2c, b"chacha20-poly1305@openssh.com")
        || !name_list_contains(comp_c2s, b"none")
        || !name_list_contains(comp_s2c, b"none")
    {
        return Err(SshError::AlgorithmMismatch);
    }

    let strict_kex = name_list_contains(kex, b"kex-strict-s-v00@openssh.com");
    let server_first_kex = name_list_first(kex);
    let server_first_hk = name_list_first(host_key);
    let guess_right = server_first_kex == b"curve25519-sha256" && server_first_hk == b"ssh-ed25519";

    Ok(ParsedKexInit {
        strict_kex,
        skip_guessed_packet: first_follows && !guess_right,
    })
}

fn name_list_contains(list: &[u8], needle: &[u8]) -> bool {
    for item in list.split(|&b| b == b',') {
        if item == needle {
            return true;
        }
    }
    false
}

fn name_list_first(list: &[u8]) -> &[u8] {
    list.split(|&b| b == b',').next().unwrap_or(b"")
}

/// Parses `string("ssh-ed25519") || string(pk32)`.
#[inline(never)]
pub fn parse_ed25519_pubkey_blob(blob: &[u8]) -> Option<[u8; 32]> {
    let mut r = Reader::new(blob);
    let alg = r.read_string()?;
    let pk = r.read_string()?;
    if alg != b"ssh-ed25519" || pk.len() != 32 || r.remaining() != 0 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(pk);
    Some(out)
}

/// Parses `string("ssh-ed25519") || string(sig64)`.
#[inline(never)]
pub fn parse_ed25519_sig_blob(blob: &[u8]) -> Option<[u8; 64]> {
    let mut r = Reader::new(blob);
    let alg = r.read_string()?;
    let sig = r.read_string()?;
    if alg != b"ssh-ed25519" || sig.len() != 64 || r.remaining() != 0 {
        return None;
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(sig);
    Some(out)
}

/// Encodes `string("ssh-ed25519") || string(pk32)` into a 51-byte buffer.
#[inline(never)]
pub fn encode_ed25519_pubkey_blob(pk: &[u8; 32], out: &mut [u8; 51]) -> usize {
    let mut w = Writer::new(out);
    let _ = w.write_string(b"ssh-ed25519");
    let _ = w.write_string(pk);
    w.pos
}

/// Encodes `string("ssh-ed25519") || string(sig64)` into an 83-byte buffer.
#[inline(never)]
pub fn encode_ed25519_sig_blob(sig: &[u8; 64], out: &mut [u8; 83]) -> usize {
    let mut w = Writer::new(out);
    let _ = w.write_string(b"ssh-ed25519");
    let _ = w.write_string(sig);
    w.pos
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_bool(&mut self) -> Option<bool> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b != 0)
    }

    fn read_u32(&mut self) -> Option<u32> {
        if self.pos + 4 > self.buf.len() {
            return None;
        }
        let v = u32::from_be_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Some(v)
    }

    fn read_string(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if self.pos + len > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Some(s)
    }
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_u8(&mut self, v: u8) -> Result<(), SshError> {
        if self.pos + 1 > self.buf.len() {
            return Err(SshError::PacketTooLarge);
        }
        self.buf[self.pos] = v;
        self.pos += 1;
        Ok(())
    }

    fn write_u32(&mut self, v: u32) -> Result<(), SshError> {
        if self.pos + 4 > self.buf.len() {
            return Err(SshError::PacketTooLarge);
        }
        self.buf[self.pos..self.pos + 4].copy_from_slice(&v.to_be_bytes());
        self.pos += 4;
        Ok(())
    }

    fn write_raw(&mut self, data: &[u8]) -> Result<(), SshError> {
        if self.pos + data.len() > self.buf.len() {
            return Err(SshError::PacketTooLarge);
        }
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        self.pos += data.len();
        Ok(())
    }

    fn write_string(&mut self, data: &[u8]) -> Result<(), SshError> {
        self.write_u32(data.len() as u32)?;
        self.write_raw(data)
    }
}

// ============================================================================
// Native Host Unit Tests (in-memory SSH-2 server roundtrip!)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::vec::Vec;

    struct MockServerTransport {
        c2s: VecDeque<u8>,
        s2c: VecDeque<u8>,
        // Server state
        host_seed: [u8; 32],
        eph_seed: [u8; 32],
        strict_kex: bool,
        tx_seq: u32,
        rx_seq: u32,
        encrypted: bool,
        c2s_main: [u8; 32],
        c2s_hdr: [u8; 32],
        s2c_main: [u8; 32],
        s2c_hdr: [u8; 32],
        session_id: [u8; 32],
        state: ServerPhase,
        client_banner: Vec<u8>,
        client_kexinit: Vec<u8>,
        server_kexinit: Vec<u8>,
        expected_user_pk: Option<[u8; 32]>,
        expected_pass: Vec<u8>,
        exit_code: u32,
    }

    #[derive(PartialEq, Eq)]
    enum ServerPhase {
        Banner,
        KexInit,
        EcdhInit,
        NewKeys,
        ServiceReq,
        UserAuth,
        ChanOpen,
        ChanReq,
        Done,
    }

    impl MockServerTransport {
        fn new(
            host_seed: [u8; 32],
            strict_kex: bool,
            expected_pass: &[u8],
            expected_user_pk: Option<[u8; 32]>,
            exit_code: u32,
        ) -> Self {
            let mut s = Self {
                c2s: VecDeque::new(),
                s2c: VecDeque::new(),
                host_seed,
                eph_seed: [0x42; 32],
                strict_kex,
                tx_seq: 0,
                rx_seq: 0,
                encrypted: false,
                c2s_main: [0; 32],
                c2s_hdr: [0; 32],
                s2c_main: [0; 32],
                s2c_hdr: [0; 32],
                session_id: [0; 32],
                state: ServerPhase::Banner,
                client_banner: Vec::new(),
                client_kexinit: Vec::new(),
                server_kexinit: Vec::new(),
                expected_user_pk,
                expected_pass: expected_pass.to_vec(),
                exit_code,
            };
            // Pre-banner line + real SSH-2.0 banner
            s.s2c.extend(b"Welcome to ssh86 unit test\r\n");
            s.s2c.extend(b"SSH-2.0-MockSSH_1.0\r\n");
            s
        }

        fn send_pkt(&mut self, payload: &[u8]) {
            let pad_len = if self.encrypted {
                let rem = (1 + payload.len()) % 8;
                let mut p = if rem == 0 { 0 } else { 8 - rem };
                if p < 4 {
                    p += 8;
                }
                p
            } else {
                let rem = (5 + payload.len()) % 8;
                let mut p = if rem == 0 { 0 } else { 8 - rem };
                if p < 4 {
                    p += 8;
                }
                p
            };
            let pkt_len = 1 + payload.len() + pad_len;
            let mut frame = Vec::with_capacity(4 + pkt_len + 16);
            frame.extend_from_slice(&(pkt_len as u32).to_be_bytes());
            frame.push(pad_len as u8);
            frame.extend_from_slice(payload);
            frame.extend(core::iter::repeat_n(0xaa, pad_len));
            if self.encrypted {
                let nonce = ssh_nonce(self.tx_seq);
                let hks = chacha20_block(&self.s2c_hdr, 0, &nonce);
                for i in 0..4 {
                    frame[i] ^= hks[i];
                }
                let pblk = chacha20_block(&self.s2c_main, 0, &nonce);
                let mut otk = [0u8; 32];
                otk.copy_from_slice(&pblk[..32]);
                chacha20_xor_at(&self.s2c_main, 1, &nonce, 0, &mut frame[4..4 + pkt_len]);
                let mut poly = Poly1305::new(&otk);
                poly.update(&frame[..4 + pkt_len]);
                frame.extend_from_slice(&poly.finalize());
            }
            self.tx_seq = self.tx_seq.wrapping_add(1);
            self.s2c.extend(frame);
        }

        fn try_recv_pkt(&mut self) -> Option<Vec<u8>> {
            if self.c2s.len() < 4 {
                return None;
            }
            let raw_hdr = [self.c2s[0], self.c2s[1], self.c2s[2], self.c2s[3]];
            if self.encrypted {
                let nonce = ssh_nonce(self.rx_seq);
                let hks = chacha20_block(&self.c2s_hdr, 0, &nonce);
                let dec = [
                    raw_hdr[0] ^ hks[0],
                    raw_hdr[1] ^ hks[1],
                    raw_hdr[2] ^ hks[2],
                    raw_hdr[3] ^ hks[3],
                ];
                let pkt_len = u32::from_be_bytes(dec) as usize;
                if self.c2s.len() < 4 + pkt_len + 16 {
                    return None;
                }
                let mut buf = vec_drain(&mut self.c2s, 4 + pkt_len + 16);
                let pblk = chacha20_block(&self.c2s_main, 0, &nonce);
                let mut otk = [0u8; 32];
                otk.copy_from_slice(&pblk[..32]);
                let mut poly = Poly1305::new(&otk);
                poly.update(&buf[..4 + pkt_len]);
                let tag = poly.finalize();
                assert_eq!(
                    &tag,
                    &buf[4 + pkt_len..4 + pkt_len + 16],
                    "server MAC check"
                );
                chacha20_xor_at(&self.c2s_main, 1, &nonce, 0, &mut buf[4..4 + pkt_len]);
                self.rx_seq = self.rx_seq.wrapping_add(1);
                let pad_len = buf[4] as usize;
                Some(buf[5..4 + pkt_len - pad_len].to_vec())
            } else {
                let pkt_len = u32::from_be_bytes(raw_hdr) as usize;
                if self.c2s.len() < 4 + pkt_len {
                    return None;
                }
                let buf = vec_drain(&mut self.c2s, 4 + pkt_len);
                self.rx_seq = self.rx_seq.wrapping_add(1);
                let pad_len = buf[4] as usize;
                Some(buf[5..4 + pkt_len - pad_len].to_vec())
            }
        }

        fn pump(&mut self) {
            loop {
                match self.state {
                    ServerPhase::Banner => {
                        let Some(pos) = self.c2s.iter().position(|&b| b == b'\n') else {
                            return;
                        };
                        let mut line = vec_drain(&mut self.c2s, pos + 1);
                        if line.ends_with(b"\n") {
                            line.pop();
                        }
                        if line.ends_with(b"\r") {
                            line.pop();
                        }
                        self.client_banner = line;
                        // Send server KEXINIT
                        let mut k = [0u8; 512];
                        let klen = {
                            let mut w = Writer::new(&mut k);
                            w.write_u8(SSH_MSG_KEXINIT).unwrap();
                            w.write_raw(&[0x55; 16]).unwrap();
                            if self.strict_kex {
                                w.write_string(b"curve25519-sha256,kex-strict-s-v00@openssh.com")
                                    .unwrap();
                            } else {
                                w.write_string(b"curve25519-sha256").unwrap();
                            }
                            w.write_string(b"ssh-ed25519").unwrap();
                            w.write_string(b"chacha20-poly1305@openssh.com").unwrap();
                            w.write_string(b"chacha20-poly1305@openssh.com").unwrap();
                            w.write_string(b"none").unwrap();
                            w.write_string(b"none").unwrap();
                            w.write_string(b"none").unwrap();
                            w.write_string(b"none").unwrap();
                            w.write_string(b"").unwrap();
                            w.write_string(b"").unwrap();
                            w.write_u8(0).unwrap();
                            w.write_u32(0).unwrap();
                            w.pos
                        };
                        self.server_kexinit = k[..klen].to_vec();
                        self.send_pkt(&self.server_kexinit.clone());
                        self.state = ServerPhase::KexInit;
                    }
                    ServerPhase::KexInit => {
                        let Some(p) = self.try_recv_pkt() else { return };
                        assert_eq!(p[0], SSH_MSG_KEXINIT);
                        self.client_kexinit = p;
                        self.state = ServerPhase::EcdhInit;
                    }
                    ServerPhase::EcdhInit => {
                        let Some(p) = self.try_recv_pkt() else { return };
                        assert_eq!(p[0], SSH_MSG_KEX_ECDH_INIT);
                        let mut r = Reader::new(&p[1..]);
                        let qc = r.read_string().unwrap();
                        let mut qc_arr = [0u8; 32];
                        qc_arr.copy_from_slice(qc);

                        let qs = x25519_base(self.eph_seed);
                        let shared = x25519(self.eph_seed, qc_arr);
                        let host_pk = public_key_from_seed(&self.host_seed);
                        let mut ks = [0u8; 51];
                        let kslen = encode_ed25519_pubkey_blob(&host_pk, &mut ks);

                        let mut h = Sha256::new();
                        hash_ssh_string(&mut h, &self.client_banner);
                        hash_ssh_string(&mut h, b"SSH-2.0-MockSSH_1.0");
                        hash_ssh_string(&mut h, &self.client_kexinit);
                        hash_ssh_string(&mut h, &self.server_kexinit);
                        hash_ssh_string(&mut h, &ks[..kslen]);
                        hash_ssh_string(&mut h, &qc_arr);
                        hash_ssh_string(&mut h, &qs);
                        hash_ssh_mpint_u256(&mut h, &shared);
                        let hash = h.finalize();
                        self.session_id = hash;

                        let sig = ed25519_sign_with_pubkey(&self.host_seed, &host_pk, &hash);
                        let mut sig_blob = [0u8; 83];
                        let siglen = encode_ed25519_sig_blob(&sig, &mut sig_blob);

                        let mut rep = [0u8; 256];
                        let rlen = {
                            let mut w = Writer::new(&mut rep);
                            w.write_u8(SSH_MSG_KEX_ECDH_REPLY).unwrap();
                            w.write_string(&ks[..kslen]).unwrap();
                            w.write_string(&qs).unwrap();
                            w.write_string(&sig_blob[..siglen]).unwrap();
                            w.pos
                        };
                        self.send_pkt(&rep[..rlen]);
                        self.send_pkt(&[SSH_MSG_NEWKEYS]);

                        let (cm, ch) = derive_key64(&shared, &hash, b'C', &self.session_id);
                        let (sm, sh) = derive_key64(&shared, &hash, b'D', &self.session_id);
                        self.c2s_main = cm;
                        self.c2s_hdr = ch;
                        self.s2c_main = sm;
                        self.s2c_hdr = sh;
                        self.state = ServerPhase::NewKeys;
                    }
                    ServerPhase::NewKeys => {
                        let Some(p) = self.try_recv_pkt() else { return };
                        assert_eq!(p[0], SSH_MSG_NEWKEYS);
                        self.encrypted = true;
                        if self.strict_kex {
                            self.tx_seq = 0;
                            self.rx_seq = 0;
                        }
                        self.state = ServerPhase::ServiceReq;
                    }
                    ServerPhase::ServiceReq => {
                        let Some(p) = self.try_recv_pkt() else { return };
                        assert_eq!(p[0], SSH_MSG_SERVICE_REQUEST);
                        let mut rep = [0u8; 32];
                        let n = {
                            let mut w = Writer::new(&mut rep);
                            w.write_u8(SSH_MSG_SERVICE_ACCEPT).unwrap();
                            w.write_string(b"ssh-userauth").unwrap();
                            w.pos
                        };
                        self.send_pkt(&rep[..n]);
                        self.state = ServerPhase::UserAuth;
                    }
                    ServerPhase::UserAuth => {
                        let Some(p) = self.try_recv_pkt() else { return };
                        assert_eq!(p[0], SSH_MSG_USERAUTH_REQUEST);
                        let mut r = Reader::new(&p[1..]);
                        let user = r.read_string().unwrap();
                        let svc = r.read_string().unwrap();
                        let method = r.read_string().unwrap();
                        assert_eq!(svc, b"ssh-connection");
                        let ok = if method == b"password" {
                            let _chg = r.read_bool().unwrap();
                            let pw = r.read_string().unwrap();
                            pw == self.expected_pass.as_slice()
                        } else if method == b"publickey" {
                            let has_sig = r.read_bool().unwrap();
                            let alg = r.read_string().unwrap();
                            let pk_blob = r.read_string().unwrap();
                            let sig_blob = r.read_string().unwrap();
                            assert!(has_sig && alg == b"ssh-ed25519");
                            let pk32 = parse_ed25519_pubkey_blob(pk_blob).unwrap();
                            let sig64 = parse_ed25519_sig_blob(sig_blob).unwrap();
                            let mut to_sign = [0u8; 512];
                            let slen = {
                                let mut w = Writer::new(&mut to_sign);
                                w.write_string(&self.session_id).unwrap();
                                w.write_u8(SSH_MSG_USERAUTH_REQUEST).unwrap();
                                w.write_string(user).unwrap();
                                w.write_string(b"ssh-connection").unwrap();
                                w.write_string(b"publickey").unwrap();
                                w.write_u8(1).unwrap();
                                w.write_string(b"ssh-ed25519").unwrap();
                                w.write_string(pk_blob).unwrap();
                                w.pos
                            };
                            self.expected_user_pk == Some(pk32)
                                && ed25519_verify(&pk32, &to_sign[..slen], &sig64)
                        } else {
                            false
                        };
                        if ok {
                            self.send_pkt(&[SSH_MSG_USERAUTH_SUCCESS]);
                            self.state = ServerPhase::ChanOpen;
                        } else {
                            let mut rep = [0u8; 64];
                            let n = {
                                let mut w = Writer::new(&mut rep);
                                w.write_u8(SSH_MSG_USERAUTH_FAILURE).unwrap();
                                w.write_string(b"password,publickey").unwrap();
                                w.write_u8(0).unwrap();
                                w.pos
                            };
                            self.send_pkt(&rep[..n]);
                        }
                    }
                    ServerPhase::ChanOpen => {
                        let Some(p) = self.try_recv_pkt() else { return };
                        assert_eq!(p[0], SSH_MSG_CHANNEL_OPEN);
                        let mut rep = [0u8; 32];
                        let n = {
                            let mut w = Writer::new(&mut rep);
                            w.write_u8(SSH_MSG_CHANNEL_OPEN_CONFIRMATION).unwrap();
                            w.write_u32(0).unwrap();
                            w.write_u32(7).unwrap();
                            w.write_u32(32768).unwrap();
                            w.write_u32(2048).unwrap();
                            w.pos
                        };
                        self.send_pkt(&rep[..n]);
                        self.state = ServerPhase::ChanReq;
                    }
                    ServerPhase::ChanReq => {
                        let Some(p) = self.try_recv_pkt() else { return };
                        assert_eq!(p[0], SSH_MSG_CHANNEL_REQUEST);
                        let mut r = Reader::new(&p[1..]);
                        assert_eq!(r.read_u32().unwrap(), 7);
                        let req = r.read_string().unwrap();
                        let _wr = r.read_bool().unwrap();
                        assert_eq!(req, b"exec");
                        let cmd = r.read_string().unwrap().to_vec();

                        let mut b = [0u8; 256];
                        let n = {
                            let mut w = Writer::new(&mut b);
                            w.write_u8(SSH_MSG_CHANNEL_SUCCESS).unwrap();
                            w.write_u32(0).unwrap();
                            w.pos
                        };
                        self.send_pkt(&b[..n]);

                        let n = {
                            let mut w = Writer::new(&mut b);
                            w.write_u8(SSH_MSG_CHANNEL_DATA).unwrap();
                            w.write_u32(0).unwrap();
                            w.write_string(&cmd).unwrap();
                            w.pos
                        };
                        self.send_pkt(&b[..n]);

                        let n = {
                            let mut w = Writer::new(&mut b);
                            w.write_u8(SSH_MSG_CHANNEL_EXTENDED_DATA).unwrap();
                            w.write_u32(0).unwrap();
                            w.write_u32(SSH_EXTENDED_DATA_STDERR).unwrap();
                            w.write_string(b"err-line\n").unwrap();
                            w.pos
                        };
                        self.send_pkt(&b[..n]);

                        let n = {
                            let mut w = Writer::new(&mut b);
                            w.write_u8(SSH_MSG_CHANNEL_EOF).unwrap();
                            w.write_u32(0).unwrap();
                            w.pos
                        };
                        self.send_pkt(&b[..n]);

                        let n = {
                            let mut w = Writer::new(&mut b);
                            w.write_u8(SSH_MSG_CHANNEL_REQUEST).unwrap();
                            w.write_u32(0).unwrap();
                            w.write_string(b"exit-status").unwrap();
                            w.write_u8(0).unwrap();
                            w.write_u32(self.exit_code).unwrap();
                            w.pos
                        };
                        self.send_pkt(&b[..n]);

                        let n = {
                            let mut w = Writer::new(&mut b);
                            w.write_u8(SSH_MSG_CHANNEL_CLOSE).unwrap();
                            w.write_u32(0).unwrap();
                            w.pos
                        };
                        self.send_pkt(&b[..n]);
                        self.state = ServerPhase::Done;
                    }
                    ServerPhase::Done => return,
                }
            }
        }
    }

    fn vec_drain(q: &mut VecDeque<u8>, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(q.pop_front().unwrap());
        }
        out
    }

    impl SshTransport for MockServerTransport {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.pump();
            let take = buf.len().min(self.s2c.len());
            for slot in &mut buf[..take] {
                *slot = self.s2c.pop_front().unwrap();
            }
            Ok(take)
        }

        fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
            self.c2s.extend(buf);
            self.pump();
            Ok(())
        }
    }

    struct AcceptAllVerifier {
        seen_fp: Option<[u8; 32]>,
        reject: bool,
    }

    impl HostKeyVerifier for AcceptAllVerifier {
        fn verify_host_key(&mut self, _blob: &[u8], fp: &[u8; 32]) -> bool {
            self.seen_fp = Some(*fp);
            !self.reject
        }
    }

    struct CaptureOut {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    impl ChannelOutput for CaptureOut {
        fn on_stdout(&mut self, data: &[u8]) {
            self.stdout.extend_from_slice(data);
        }
        fn on_stderr(&mut self, data: &[u8]) {
            self.stderr.extend_from_slice(data);
        }
    }

    #[test]
    fn test_mpint_encoding() {
        let mut out = [0u8; 37];
        let mut k1 = [0u8; 32];
        k1[0] = 0x80;
        let n1 = encode_mpint_u256(&k1, &mut out);
        assert_eq!(n1, 37);
        assert_eq!(&out[..5], &[0, 0, 0, 33, 0]);

        let mut k2 = [0u8; 32];
        k2[30] = 0x09;
        k2[31] = 0xa3;
        let n2 = encode_mpint_u256(&k2, &mut out);
        assert_eq!(&out[..n2], &[0, 0, 0, 2, 0x09, 0xa3]);

        let mut k3 = [0u8; 32];
        k3[31] = 0x80;
        let n3 = encode_mpint_u256(&k3, &mut out);
        assert_eq!(&out[..n3], &[0, 0, 0, 2, 0x00, 0x80]);
    }

    #[test]
    fn test_full_ssh2_password_and_ed25519_roundtrip() {
        let host_seed = [0x11u8; 32];
        let user_seed = [0x77u8; 32];
        let user_pk = public_key_from_seed(&user_seed);

        // 1. Standard RFC 4253 (no strict-kex) + password auth + exit-status 0
        let mut srv = MockServerTransport::new(host_seed, false, b"hunter2", None, 0);
        let mut cli = SshClient::new();
        let mut ver = AcceptAllVerifier {
            seen_fp: None,
            reject: false,
        };
        cli.handshake(&mut srv, [0x22; 32], &mut ver).unwrap();
        assert!(!cli.is_strict_kex());
        assert!(ver.seen_fp.is_some());
        cli.authenticate(&mut srv, b"root", AuthMethod::Password(b"hunter2"))
            .unwrap();
        cli.open_session(&mut srv).unwrap();
        let mut out = CaptureOut {
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let rc = cli.run_exec(&mut srv, b"uname -a", &mut out).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(out.stdout, b"uname -a");
        assert_eq!(out.stderr, b"err-line\n");

        // 2. OpenSSH strict-kex + ssh-ed25519 publickey auth + non-zero exit status 42
        let mut srv2 = MockServerTransport::new(host_seed, true, b"", Some(user_pk), 42);
        let mut ver2 = AcceptAllVerifier {
            seen_fp: None,
            reject: false,
        };
        cli.handshake(&mut srv2, [0x33; 32], &mut ver2).unwrap();
        assert!(cli.is_strict_kex());
        assert_eq!(ver2.seen_fp, ver.seen_fp);
        cli.authenticate(&mut srv2, b"alice", AuthMethod::Ed25519Seed(&user_seed))
            .unwrap();
        cli.open_session(&mut srv2).unwrap();
        let mut out2 = CaptureOut {
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        let rc2 = cli.run_exec(&mut srv2, b"false", &mut out2).unwrap();
        assert_eq!(rc2, 42);
        assert_eq!(out2.stdout, b"false");

        // 3. Host key mismatch aborts cleanly
        let mut srv3 = MockServerTransport::new([0x99; 32], true, b"pw", None, 0);
        let mut ver3 = AcceptAllVerifier {
            seen_fp: None,
            reject: true,
        };
        assert_eq!(
            cli.handshake(&mut srv3, [0x44; 32], &mut ver3),
            Err(SshError::HostKeyMismatch)
        );
    }
}
