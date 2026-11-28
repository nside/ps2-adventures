//! Compact RFC 8446 TLS 1.3 client (`TLS_CHACHA20_POLY1305_SHA256`, `x25519`) for `#![no_std]` / 8086.

use crate::chacha::{aead_open, ct_eq, AeadDecryptor, AeadEncryptor};
use crate::sha256::{derive_secret, hkdf_expand_label, hkdf_extract, hmac_sha256, sha256, Sha256};
use crate::x25519::{x25519, x25519_base};

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const CONTENT_ALERT: u8 = 0x15;
const CONTENT_HANDSHAKE: u8 = 0x16;
const CONTENT_APPLICATION_DATA: u8 = 0x17;

const HS_CLIENT_HELLO: u8 = 0x01;
const HS_SERVER_HELLO: u8 = 0x02;
const HS_NEW_SESSION_TICKET: u8 = 0x04;
const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HS_CERTIFICATE: u8 = 0x0B;
const HS_CERTIFICATE_VERIFY: u8 = 0x0F;
const HS_FINISHED: u8 = 0x14;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001C;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_KEY_SHARE: u16 = 0x0033;

const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const GROUP_X25519: u16 = 0x001D;
const TLS13_VERSION: u16 = 0x0304;
const RECORD_SIZE_LIMIT: u16 = 4096;

const REC_BUF_SIZE: usize = 1024;
const MAX_WRITE_PLAINTEXT: usize = 1024;
const MAX_RECORD_CIPHERTEXT: usize = 16384 + 256;

/// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Abstract byte stream used as the transport underneath [`Tls13Client`] and [`crate::gzip::GzipDecoder`].
pub trait ByteStream {
    /// Reads at least 1 byte (or 0 on clean EOF) into `buf`.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    /// Writes all bytes of `buf` to the stream.
    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32>;
}

/// Errors produced during TLS 1.3 handshake or record processing.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum TlsError {
    /// Underlying [`ByteStream`] I/O error.
    Io(i32),
    /// Peer closed the connection unexpectedly mid-record or mid-handshake.
    UnexpectedEof,
    /// Server name exceeds 253 bytes.
    InvalidServerName,
    /// Server requested a HelloRetryRequest (unsupported).
    HelloRetryUnsupported,
    /// Server did not negotiate TLS 1.3 (`0x0304`).
    UnsupportedVersion,
    /// Server did not select `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    UnsupportedCipherSuite,
    /// Server did not provide a valid `x25519` key share.
    UnsupportedGroup,
    /// Peer X25519 key produced an all-zero shared secret.
    InvalidPeerKey,
    /// Malformed handshake message or unexpected handshake ordering.
    InvalidHandshake,
    /// Unexpected TLS record type or inner content type.
    UnexpectedMessage,
    /// Poly1305 AEAD tag verification failed.
    BadRecordMac,
    /// Server `Finished` verify_data did not match transcript hash.
    BadFinished,
    /// Record exceeded TLS 1.3 maximum ciphertext size or sequence number overflowed.
    RecordOverflow,
    /// Peer sent a TLS Alert `(level, description)`.
    Alert(u8, u8),
}

impl TlsError {
    /// Converts this error into a compact negative `i32` code for [`ByteStream`] adapters.
    pub const fn to_code(self) -> i32 {
        match self {
            Self::Io(e) => {
                if e < 0 {
                    e
                } else {
                    -1000 - e
                }
            }
            Self::UnexpectedEof => -101,
            Self::InvalidServerName => -102,
            Self::HelloRetryUnsupported => -103,
            Self::UnsupportedVersion => -104,
            Self::UnsupportedCipherSuite => -105,
            Self::UnsupportedGroup => -106,
            Self::InvalidPeerKey => -107,
            Self::InvalidHandshake => -108,
            Self::UnexpectedMessage => -109,
            Self::BadRecordMac => -110,
            Self::BadFinished => -111,
            Self::RecordOverflow => -112,
            Self::Alert(lvl, desc) => -2000 - ((lvl as i32) << 8) - (desc as i32),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordMode {
    None,
    Buffered,
    Streaming,
}

/// Compact RFC 8446 TLS 1.3 client supporting `TLS_CHACHA20_POLY1305_SHA256` and `x25519`.
pub struct Tls13Client<S: ByteStream> {
    stream: S,
    tx_key: [u8; 32],
    tx_iv: [u8; 12],
    tx_seq: u64,
    rx_key: [u8; 32],
    rx_iv: [u8; 12],
    rx_seq: u64,
    /// SHA-256 fingerprint of the leaf X.509 DER certificate presented by the server.
    pub cert_sha256: [u8; 32],
    /// Leaf certificate Subject Common Name (CN, OID `2.5.4.3`), if present (up to 64 bytes).
    pub cert_cn: [u8; 64],
    /// Valid byte length inside `cert_cn`.
    pub cert_cn_len: usize,
    // Compact record decryption buffer and streaming state (<= 1024 B buffer).
    rec_buf: [u8; REC_BUF_SIZE],
    rec_pos: usize,
    rec_end: usize,
    rec_ct_rem: usize,
    mode: RecordMode,
    dec: Option<AeadDecryptor>,
    has_hold: bool,
    hold_byte: u8,
    hold_zeros: usize,
    emit_zeros: usize,
    eof: bool,
}

impl<S: ByteStream> Tls13Client<S> {
    /// Creates an unconnected [`Tls13Client`] so callers on tight stacks (e.g. 8086) can
    /// allocate the client once in place and run [`Self::handshake_in_place`].
    pub fn new_unconnected(stream: S) -> Self {
        Self {
            stream,
            tx_key: [0; 32],
            tx_iv: [0; 12],
            tx_seq: 0,
            rx_key: [0; 32],
            rx_iv: [0; 12],
            rx_seq: 0,
            cert_sha256: [0; 32],
            cert_cn: [0; 64],
            cert_cn_len: 0,
            rec_buf: [0; REC_BUF_SIZE],
            rec_pos: 0,
            rec_end: 0,
            rec_ct_rem: 0,
            mode: RecordMode::None,
            dec: None,
            has_hold: false,
            hold_byte: 0,
            hold_zeros: 0,
            emit_zeros: 0,
            eof: false,
        }
    }

    /// Performs a full TLS 1.3 handshake with `server_name` using `seed` for ephemeral entropy.
    pub fn handshake(stream: S, server_name: &str, seed: [u8; 32]) -> Result<Self, TlsError> {
        let mut client = Self::new_unconnected(stream);
        client.handshake_in_place(server_name, seed)?;
        Ok(client)
    }

    /// Performs the TLS 1.3 handshake in place without moving `Self` on the stack.
    #[inline(never)]
    pub fn handshake_in_place(
        &mut self,
        server_name: &str,
        seed: [u8; 32],
    ) -> Result<(), TlsError> {
        if server_name.len() > 253 {
            return Err(TlsError::InvalidServerName);
        }

        self.cert_sha256 = [0; 32];
        self.cert_cn = [0; 64];
        self.cert_cn_len = 0;
        self.reset_record_state();
        self.eof = false;

        // Derive independent randoms and X25519 private scalar from seed.
        let client_random = domain_hash(b"tls86-random", &seed);
        let session_id = domain_hash(b"tls86-sessid", &seed);
        let client_priv = domain_hash(b"tls86-x25519", &seed);
        let client_pub = x25519_base(client_priv);

        let mut transcript = Sha256::new();

        // 1. Build and send ClientHello.
        self.send_client_hello(
            server_name.as_bytes(),
            &client_random,
            &session_id,
            &client_pub,
            &mut transcript,
        )?;

        // 2. Receive and parse ServerHello.
        let server_pub = self.recv_server_hello(&session_id, &mut transcript)?;

        // 3. Key schedule: Early Secret -> Handshake Secret -> Handshake Traffic Keys.
        let shared = x25519(client_priv, server_pub);
        let mut nonzero = 0u8;
        for &b in &shared {
            nonzero |= b;
        }
        if nonzero == 0 {
            return Err(TlsError::InvalidPeerKey);
        }

        let zeros = [0u8; 32];
        let empty_hash = sha256(&[]);
        let early_secret = hkdf_extract(&zeros, &zeros);
        let derived_early = derive_secret(&early_secret, b"derived", &empty_hash);
        let handshake_secret = hkdf_extract(&derived_early, &shared);

        let th_sh = transcript.clone_state().finalize();
        let c_hs_secret = derive_secret(&handshake_secret, b"c hs traffic", &th_sh);
        let s_hs_secret = derive_secret(&handshake_secret, b"s hs traffic", &th_sh);

        self.set_tx_keys(&c_hs_secret);
        self.set_rx_keys(&s_hs_secret);

        // 4. Stream and process encrypted server handshake flight:
        //    EncryptedExtensions -> Certificate -> CertificateVerify -> Finished.
        self.recv_encrypted_handshake(&s_hs_secret, &mut transcript)?;

        // 5. Derive Master Secret & Application Traffic Keys from transcript through server Finished.
        let th_sf = transcript.finalize();
        let derived_hs = derive_secret(&handshake_secret, b"derived", &empty_hash);
        let master_secret = hkdf_extract(&derived_hs, &zeros);
        let c_app_secret = derive_secret(&master_secret, b"c ap traffic", &th_sf);
        let s_app_secret = derive_secret(&master_secret, b"s ap traffic", &th_sf);

        // 6. Send encrypted client Finished (under client handshake traffic keys).
        let mut c_fin_key = [0u8; 32];
        hkdf_expand_label(&c_hs_secret, b"finished", &[], &mut c_fin_key);
        let c_verify = hmac_sha256(&c_fin_key, &th_sf);
        let mut fin_msg = [0u8; 36];
        fin_msg[0] = HS_FINISHED;
        fin_msg[1] = 0;
        fin_msg[2] = 0;
        fin_msg[3] = 32;
        fin_msg[4..36].copy_from_slice(&c_verify);
        self.write_encrypted_record(CONTENT_HANDSHAKE, &fin_msg)?;

        // 7. Switch to application traffic keys.
        self.set_tx_keys(&c_app_secret);
        self.set_rx_keys(&s_app_secret);

        Ok(())
    }

    /// Returns the extracted leaf certificate Subject Common Name bytes (empty if absent).
    pub fn cert_cn_bytes(&self) -> &[u8] {
        &self.cert_cn[..self.cert_cn_len]
    }

    /// Consumes the TLS client and returns the underlying transport stream.
    pub fn into_inner(self) -> S {
        self.stream
    }

    /// Sends application data, splitting into encrypted TLS 1.3 records of at most 1024 B plaintext.
    #[inline(never)]
    pub fn write_all(&mut self, mut data: &[u8]) -> Result<(), TlsError> {
        while !data.is_empty() {
            let chunk_len = data.len().min(MAX_WRITE_PLAINTEXT);
            self.write_encrypted_record(CONTENT_APPLICATION_DATA, &data[..chunk_len])?;
            data = &data[chunk_len..];
        }
        Ok(())
    }

    /// Sends an encrypted TLS 1.3 `close_notify` alert (`level = 1`, `description = 0`).
    pub fn close(&mut self) -> Result<(), TlsError> {
        let alert = [1u8, 0u8];
        self.write_encrypted_record(CONTENT_ALERT, &alert)
    }

    /// Reads decrypted application data into `out`.
    ///
    /// Streams large records through the internal <= 1024 B buffer, verifies Poly1305 at the end
    /// of every record, skips post-handshake `NewSessionTicket` records, and returns `Ok(0)` on
    /// `close_notify`.
    #[inline(never)]
    pub fn read(&mut self, out: &mut [u8]) -> Result<usize, TlsError> {
        if self.eof || out.is_empty() {
            return Ok(0);
        }

        loop {
            if self.mode == RecordMode::None {
                self.open_next_app_record()?;
                if self.eof {
                    return Ok(0);
                }
                if self.mode == RecordMode::None {
                    continue;
                }
            }

            match self.mode {
                RecordMode::None => continue,
                RecordMode::Buffered => {
                    let avail = self.rec_end - self.rec_pos;
                    let take = avail.min(out.len());
                    out[..take].copy_from_slice(&self.rec_buf[self.rec_pos..self.rec_pos + take]);
                    self.rec_pos += take;
                    if self.rec_pos == self.rec_end {
                        self.mode = RecordMode::None;
                    }
                    return Ok(take);
                }
                RecordMode::Streaming => {
                    let n = self.stream_record_into(out, CONTENT_APPLICATION_DATA)?;
                    if n > 0 {
                        return Ok(n);
                    }
                }
            }
        }
    }

    fn set_tx_keys(&mut self, secret: &[u8; 32]) {
        hkdf_expand_label(secret, b"key", &[], &mut self.tx_key);
        hkdf_expand_label(secret, b"iv", &[], &mut self.tx_iv);
        self.tx_seq = 0;
    }

    fn set_rx_keys(&mut self, secret: &[u8; 32]) {
        hkdf_expand_label(secret, b"key", &[], &mut self.rx_key);
        hkdf_expand_label(secret, b"iv", &[], &mut self.rx_iv);
        self.rx_seq = 0;
    }

    fn reset_record_state(&mut self) {
        self.rec_pos = 0;
        self.rec_end = 0;
        self.rec_ct_rem = 0;
        self.mode = RecordMode::None;
        self.dec = None;
        self.has_hold = false;
        self.hold_byte = 0;
        self.hold_zeros = 0;
        self.emit_zeros = 0;
    }

    fn write_encrypted_record(&mut self, inner_type: u8, data: &[u8]) -> Result<(), TlsError> {
        if data.len() > MAX_WRITE_PLAINTEXT || self.tx_seq == u64::MAX {
            return Err(TlsError::RecordOverflow);
        }
        let rec_len = data.len() + 1 + 16;
        let hdr = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (rec_len >> 8) as u8,
            rec_len as u8,
        ];
        let nonce = make_nonce(&self.tx_iv, self.tx_seq);
        self.tx_seq += 1;

        self.stream.write_all(&hdr).map_err(TlsError::Io)?;
        let mut enc = AeadEncryptor::new(&self.tx_key, &nonce, &hdr);

        // Encrypt and transmit in 256-byte stack chunks so stack usage stays minimal.
        let mut tmp = [0u8; 256];
        let mut pos = 0usize;
        while pos < data.len() {
            let take = (data.len() - pos).min(tmp.len());
            tmp[..take].copy_from_slice(&data[pos..pos + take]);
            enc.encrypt_chunk(&mut tmp[..take]);
            self.stream.write_all(&tmp[..take]).map_err(TlsError::Io)?;
            pos += take;
        }

        let mut tail = [0u8; 17];
        tail[0] = inner_type;
        enc.encrypt_chunk(&mut tail[..1]);
        let tag = enc.finish();
        tail[1..17].copy_from_slice(&tag);
        self.stream.write_all(&tail).map_err(TlsError::Io)?;
        Ok(())
    }

    #[inline(never)]
    fn send_client_hello(
        &mut self,
        server_name: &[u8],
        random: &[u8; 32],
        session_id: &[u8; 32],
        client_pub: &[u8; 32],
        transcript: &mut Sha256,
    ) -> Result<(), TlsError> {
        let mut p = 0usize;
        let buf = &mut self.rec_buf;

        // Reserve 5-byte TLS record header + 4-byte Handshake header.
        buf[0] = CONTENT_HANDSHAKE;
        buf[1] = 0x03;
        buf[2] = 0x01; // legacy_record_version = TLS 1.0 for ClientHello (RFC 8446 Section 5.1)
        p += 5;

        let hs_start = p;
        buf[p] = HS_CLIENT_HELLO;
        p += 4; // handshake type + 3-byte length placeholder

        // legacy_version = 0x0303
        p = put_u16(buf, p, 0x0303);
        // random (32 bytes)
        buf[p..p + 32].copy_from_slice(random);
        p += 32;
        // legacy_session_id (32 bytes for middlebox compatibility)
        buf[p] = 32;
        p += 1;
        buf[p..p + 32].copy_from_slice(session_id);
        p += 32;
        // cipher_suites: TLS_CHACHA20_POLY1305_SHA256 (0x1303)
        p = put_u16(buf, p, 2);
        p = put_u16(buf, p, CS_CHACHA20_POLY1305_SHA256);
        // legacy_compression_methods: [0x00]
        buf[p] = 1;
        buf[p + 1] = 0;
        p += 2;

        // Extensions length placeholder
        let ext_len_pos = p;
        p += 2;
        let ext_start = p;

        // 1. server_name (SNI, 0x0000)
        if !server_name.is_empty() {
            let name_len = server_name.len() as u16;
            p = put_u16(buf, p, EXT_SERVER_NAME);
            p = put_u16(buf, p, name_len + 5);
            p = put_u16(buf, p, name_len + 3);
            buf[p] = 0x00; // host_name
            p += 1;
            p = put_u16(buf, p, name_len);
            buf[p..p + server_name.len()].copy_from_slice(server_name);
            p += server_name.len();
        }

        // 2. supported_groups (0x000A): x25519 (0x001D)
        p = put_u16(buf, p, EXT_SUPPORTED_GROUPS);
        p = put_u16(buf, p, 4);
        p = put_u16(buf, p, 2);
        p = put_u16(buf, p, GROUP_X25519);

        // 3. signature_algorithms (0x000D):
        //    ed25519 (0x0807), ecdsa_secp256r1_sha256 (0x0403),
        //    rsa_pss_rsae_sha256 (0x0804), rsa_pkcs1_sha256 (0x0401)
        p = put_u16(buf, p, EXT_SIGNATURE_ALGORITHMS);
        p = put_u16(buf, p, 10);
        p = put_u16(buf, p, 8);
        p = put_u16(buf, p, 0x0807);
        p = put_u16(buf, p, 0x0403);
        p = put_u16(buf, p, 0x0804);
        p = put_u16(buf, p, 0x0401);

        // 4. supported_versions (0x002B): TLS 1.3 (0x0304)
        p = put_u16(buf, p, EXT_SUPPORTED_VERSIONS);
        p = put_u16(buf, p, 3);
        buf[p] = 2;
        p += 1;
        p = put_u16(buf, p, TLS13_VERSION);

        // 5. key_share (0x0033): x25519 32-byte public key
        p = put_u16(buf, p, EXT_KEY_SHARE);
        p = put_u16(buf, p, 38);
        p = put_u16(buf, p, 36);
        p = put_u16(buf, p, GROUP_X25519);
        p = put_u16(buf, p, 32);
        buf[p..p + 32].copy_from_slice(client_pub);
        p += 32;

        // 6. record_size_limit (0x001C, RFC 8449): 4096 bytes
        p = put_u16(buf, p, EXT_RECORD_SIZE_LIMIT);
        p = put_u16(buf, p, 2);
        p = put_u16(buf, p, RECORD_SIZE_LIMIT);

        let ext_len = (p - ext_start) as u16;
        put_u16(buf, ext_len_pos, ext_len);

        let hs_body_len = p - hs_start - 4;
        buf[hs_start + 1] = ((hs_body_len >> 16) & 0xff) as u8;
        buf[hs_start + 2] = ((hs_body_len >> 8) & 0xff) as u8;
        buf[hs_start + 3] = (hs_body_len & 0xff) as u8;

        let rec_len = (p - 5) as u16;
        put_u16(buf, 3, rec_len);

        transcript.update(&buf[hs_start..p]);
        self.stream.write_all(&buf[..p]).map_err(TlsError::Io)?;
        Ok(())
    }

    #[inline(never)]
    fn recv_server_hello(
        &mut self,
        expected_session_id: &[u8; 32],
        transcript: &mut Sha256,
    ) -> Result<[u8; 32], TlsError> {
        // Read plaintext ServerHello handshake record(s) into self.rec_buf.
        let mut total = 0usize;
        let mut target_len: Option<usize> = None;

        loop {
            let mut hdr = [0u8; 5];
            read_exact(&mut self.stream, &mut hdr)?;
            let rec_type = hdr[0];
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;

            if rec_type == CONTENT_ALERT {
                return Err(self.read_plaintext_alert(rec_len)?);
            }
            if rec_type == CONTENT_CHANGE_CIPHER_SPEC {
                self.skip_stream_bytes(rec_len)?;
                continue;
            }
            if rec_type != CONTENT_HANDSHAKE {
                return Err(TlsError::UnexpectedMessage);
            }
            if rec_len == 0 || total + rec_len > REC_BUF_SIZE {
                return Err(TlsError::RecordOverflow);
            }

            read_exact(&mut self.stream, &mut self.rec_buf[total..total + rec_len])?;
            total += rec_len;

            if target_len.is_none() && total >= 4 {
                if self.rec_buf[0] != HS_SERVER_HELLO {
                    return Err(TlsError::InvalidHandshake);
                }
                let hs_len = ((self.rec_buf[1] as usize) << 16)
                    | ((self.rec_buf[2] as usize) << 8)
                    | (self.rec_buf[3] as usize);
                if 4 + hs_len > REC_BUF_SIZE {
                    return Err(TlsError::RecordOverflow);
                }
                target_len = Some(4 + hs_len);
            }

            if let Some(want) = target_len {
                if total == want {
                    break;
                }
                if total > want {
                    return Err(TlsError::InvalidHandshake);
                }
            }
        }

        let msg = &self.rec_buf[..total];
        transcript.update(msg);

        // Parse ServerHello body starting at offset 4.
        let mut p = 4usize;
        if msg.len() < p + 2 + 32 + 1 {
            return Err(TlsError::InvalidHandshake);
        }
        let legacy_ver = get_u16(msg, p);
        p += 2;
        if legacy_ver != 0x0303 {
            return Err(TlsError::UnsupportedVersion);
        }

        if msg[p..p + 32] == HRR_RANDOM {
            return Err(TlsError::HelloRetryUnsupported);
        }
        p += 32;

        let sess_len = msg[p] as usize;
        p += 1;
        if msg.len() < p + sess_len + 2 + 1 + 2 {
            return Err(TlsError::InvalidHandshake);
        }
        if sess_len != 32 || &msg[p..p + 32] != expected_session_id {
            return Err(TlsError::InvalidHandshake);
        }
        p += sess_len;

        let cipher_suite = get_u16(msg, p);
        p += 2;
        if cipher_suite != CS_CHACHA20_POLY1305_SHA256 {
            return Err(TlsError::UnsupportedCipherSuite);
        }

        if msg[p] != 0x00 {
            return Err(TlsError::InvalidHandshake);
        }
        p += 1;

        let ext_total = get_u16(msg, p) as usize;
        p += 2;
        if p + ext_total != msg.len() {
            return Err(TlsError::InvalidHandshake);
        }

        let mut got_tls13 = false;
        let mut server_pub: Option<[u8; 32]> = None;

        while p < msg.len() {
            if p + 4 > msg.len() {
                return Err(TlsError::InvalidHandshake);
            }
            let ext_type = get_u16(msg, p);
            let ext_len = get_u16(msg, p + 2) as usize;
            p += 4;
            if p + ext_len > msg.len() {
                return Err(TlsError::InvalidHandshake);
            }
            let ext_data = &msg[p..p + ext_len];
            p += ext_len;

            match ext_type {
                EXT_SUPPORTED_VERSIONS => {
                    if ext_len != 2 || get_u16(ext_data, 0) != TLS13_VERSION {
                        return Err(TlsError::UnsupportedVersion);
                    }
                    got_tls13 = true;
                }
                EXT_KEY_SHARE => {
                    if ext_len != 36 {
                        return Err(TlsError::UnsupportedGroup);
                    }
                    let group = get_u16(ext_data, 0);
                    let klen = get_u16(ext_data, 2) as usize;
                    if group != GROUP_X25519 || klen != 32 {
                        return Err(TlsError::UnsupportedGroup);
                    }
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&ext_data[4..36]);
                    server_pub = Some(pk);
                }
                _ => {}
            }
        }

        if !got_tls13 {
            return Err(TlsError::UnsupportedVersion);
        }
        server_pub.ok_or(TlsError::UnsupportedGroup)
    }

    #[inline(never)]
    fn recv_encrypted_handshake(
        &mut self,
        s_hs_secret: &[u8; 32],
        transcript: &mut Sha256,
    ) -> Result<(), TlsError> {
        // 1. EncryptedExtensions (0x08)
        let (msg_type, body_len) = self.read_hs_header(transcript)?;
        if msg_type != HS_ENCRYPTED_EXTENSIONS {
            return Err(TlsError::InvalidHandshake);
        }
        self.skip_hs_bytes(body_len, transcript)?;

        // 2. Certificate (0x0B) — streamed so large cert chains need zero extra buffer!
        let (msg_type, body_len) = self.read_hs_header(transcript)?;
        if msg_type != HS_CERTIFICATE {
            return Err(TlsError::InvalidHandshake);
        }
        self.parse_certificate_msg(body_len, transcript)?;

        // 3. CertificateVerify (0x0F)
        let (msg_type, body_len) = self.read_hs_header(transcript)?;
        if msg_type != HS_CERTIFICATE_VERIFY || body_len < 4 {
            return Err(TlsError::InvalidHandshake);
        }
        let mut cv_hdr = [0u8; 4];
        self.read_hs_exact(&mut cv_hdr, Some(transcript))?;
        let sig_len = get_u16(&cv_hdr, 2) as usize;
        if 4 + sig_len != body_len {
            return Err(TlsError::InvalidHandshake);
        }
        self.skip_hs_bytes(sig_len, transcript)?;

        // 4. Finished (0x14): snapshot transcript BEFORE server Finished!
        let th_before_fin = transcript.clone_state().finalize();
        let mut fin_hdr = [0u8; 4];
        self.read_hs_exact(&mut fin_hdr, None)?;
        if fin_hdr[0] != HS_FINISHED {
            return Err(TlsError::InvalidHandshake);
        }
        let fin_len =
            ((fin_hdr[1] as usize) << 16) | ((fin_hdr[2] as usize) << 8) | (fin_hdr[3] as usize);
        if fin_len != 32 {
            return Err(TlsError::InvalidHandshake);
        }
        let mut server_verify = [0u8; 32];
        self.read_hs_exact(&mut server_verify, None)?;

        // Ensure the final encrypted handshake record ended cleanly and verify its Poly1305 tag!
        self.finish_handshake_record()?;

        let mut s_fin_key = [0u8; 32];
        hkdf_expand_label(s_hs_secret, b"finished", &[], &mut s_fin_key);
        let expected_verify = hmac_sha256(&s_fin_key, &th_before_fin);
        if !ct_eq(&server_verify, &expected_verify) {
            return Err(TlsError::BadFinished);
        }

        // Now fold server Finished into the transcript for application key derivation.
        transcript.update(&fin_hdr);
        transcript.update(&server_verify);
        Ok(())
    }

    fn read_hs_header(&mut self, transcript: &mut Sha256) -> Result<(u8, usize), TlsError> {
        let mut hdr = [0u8; 4];
        self.read_hs_exact(&mut hdr, Some(transcript))?;
        let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | (hdr[3] as usize);
        Ok((hdr[0], len))
    }

    fn skip_hs_bytes(&mut self, mut rem: usize, transcript: &mut Sha256) -> Result<(), TlsError> {
        let mut scratch = [0u8; 128];
        while rem > 0 {
            let take = rem.min(scratch.len());
            self.read_hs_exact(&mut scratch[..take], Some(transcript))?;
            rem -= take;
        }
        Ok(())
    }

    #[inline(never)]
    fn parse_certificate_msg(
        &mut self,
        body_len: usize,
        transcript: &mut Sha256,
    ) -> Result<(), TlsError> {
        let mut rem = body_len;
        if rem < 4 {
            return Err(TlsError::InvalidHandshake);
        }

        // certificate_request_context<0..255>
        let mut ctx_len_b = [0u8; 1];
        self.read_hs_exact(&mut ctx_len_b, Some(transcript))?;
        rem -= 1;
        let ctx_len = ctx_len_b[0] as usize;
        if rem < ctx_len + 3 {
            return Err(TlsError::InvalidHandshake);
        }
        self.skip_hs_bytes(ctx_len, transcript)?;
        rem -= ctx_len;

        // certificate_list<0..2^24-1>
        let mut list_len_b = [0u8; 3];
        self.read_hs_exact(&mut list_len_b, Some(transcript))?;
        rem -= 3;
        let list_len = ((list_len_b[0] as usize) << 16)
            | ((list_len_b[1] as usize) << 8)
            | (list_len_b[2] as usize);
        if list_len != rem {
            return Err(TlsError::InvalidHandshake);
        }

        if list_len == 0 {
            return Err(TlsError::InvalidHandshake);
        }
        if rem < 3 {
            return Err(TlsError::InvalidHandshake);
        }

        // First CertificateEntry = leaf certificate DER bytes.
        let mut cert_len_b = [0u8; 3];
        self.read_hs_exact(&mut cert_len_b, Some(transcript))?;
        rem -= 3;
        let cert_len = ((cert_len_b[0] as usize) << 16)
            | ((cert_len_b[1] as usize) << 8)
            | (cert_len_b[2] as usize);
        if cert_len == 0 || cert_len > rem {
            return Err(TlsError::InvalidHandshake);
        }

        let mut leaf_hasher = Sha256::new();
        let mut cn_parser = DerCnParser::new();
        let mut scratch = [0u8; 128];
        let mut cert_rem = cert_len;
        while cert_rem > 0 {
            let take = cert_rem.min(scratch.len());
            self.read_hs_exact(&mut scratch[..take], Some(transcript))?;
            leaf_hasher.update(&scratch[..take]);
            for &b in &scratch[..take] {
                cn_parser.feed(b, &mut self.cert_cn, &mut self.cert_cn_len);
            }
            cert_rem -= take;
        }
        self.cert_sha256 = leaf_hasher.finalize();
        rem -= cert_len;

        // Skip leaf cert extensions and any intermediate certificates (still updating transcript).
        self.skip_hs_bytes(rem, transcript)
    }

    fn read_hs_exact(
        &mut self,
        dst: &mut [u8],
        mut transcript: Option<&mut Sha256>,
    ) -> Result<(), TlsError> {
        let mut pos = 0usize;
        while pos < dst.len() {
            if self.mode == RecordMode::None {
                self.open_next_hs_record()?;
                if self.mode == RecordMode::None {
                    continue;
                }
            }
            let got = match self.mode {
                RecordMode::None => 0,
                RecordMode::Buffered => {
                    let avail = self.rec_end - self.rec_pos;
                    let take = avail.min(dst.len() - pos);
                    dst[pos..pos + take]
                        .copy_from_slice(&self.rec_buf[self.rec_pos..self.rec_pos + take]);
                    self.rec_pos += take;
                    if self.rec_pos == self.rec_end {
                        self.mode = RecordMode::None;
                    }
                    take
                }
                RecordMode::Streaming => {
                    self.stream_record_into(&mut dst[pos..], CONTENT_HANDSHAKE)?
                }
            };
            if got > 0 {
                if let Some(ref mut tr) = transcript {
                    tr.update(&dst[pos..pos + got]);
                }
                pos += got;
            }
        }
        Ok(())
    }

    fn finish_handshake_record(&mut self) -> Result<(), TlsError> {
        match self.mode {
            RecordMode::None => Ok(()),
            RecordMode::Buffered => {
                if self.rec_pos != self.rec_end {
                    return Err(TlsError::InvalidHandshake);
                }
                self.reset_record_state();
                Ok(())
            }
            RecordMode::Streaming => {
                // Drain any trailing zero padding bytes up to the end of the encrypted record.
                if self.emit_zeros > 0 {
                    return Err(TlsError::InvalidHandshake);
                }
                loop {
                    while self.rec_pos < self.rec_end {
                        let b = self.rec_buf[self.rec_pos];
                        self.rec_pos += 1;
                        if b != 0 {
                            return Err(TlsError::InvalidHandshake);
                        }
                        self.hold_zeros += 1;
                    }
                    if self.rec_ct_rem == 0 {
                        break;
                    }
                    let want = self.rec_ct_rem.min(REC_BUF_SIZE);
                    read_exact(&mut self.stream, &mut self.rec_buf[..want])?;
                    if let Some(ref mut dec) = self.dec {
                        dec.decrypt_chunk(&mut self.rec_buf[..want]);
                    }
                    self.rec_ct_rem -= want;
                    self.rec_pos = 0;
                    self.rec_end = want;
                }
                self.verify_and_close_streaming_record(CONTENT_HANDSHAKE)
            }
        }
    }

    fn open_next_hs_record(&mut self) -> Result<(), TlsError> {
        let mut hdr = [0u8; 5];
        read_exact(&mut self.stream, &mut hdr)?;
        let rec_type = hdr[0];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;

        if rec_type == CONTENT_CHANGE_CIPHER_SPEC {
            if rec_len > 256 {
                return Err(TlsError::RecordOverflow);
            }
            self.skip_stream_bytes(rec_len)?;
            return Ok(());
        }
        if rec_type == CONTENT_ALERT {
            return Err(self.read_plaintext_alert(rec_len)?);
        }
        if rec_type != CONTENT_APPLICATION_DATA {
            return Err(TlsError::UnexpectedMessage);
        }

        let (ct_len, nonce) = self.prepare_encrypted_rx(rec_len)?;
        if ct_len <= REC_BUF_SIZE {
            let (inner_type, payload_len) = self.decrypt_buffered_record(&hdr, ct_len, &nonce)?;
            match inner_type {
                CONTENT_HANDSHAKE => {
                    if payload_len > 0 {
                        self.rec_pos = 0;
                        self.rec_end = payload_len;
                        self.mode = RecordMode::Buffered;
                    }
                    Ok(())
                }
                CONTENT_ALERT => {
                    if payload_len < 2 {
                        return Err(TlsError::UnexpectedMessage);
                    }
                    Err(TlsError::Alert(self.rec_buf[0], self.rec_buf[1]))
                }
                _ => Err(TlsError::UnexpectedMessage),
            }
        } else {
            self.start_streaming_record(&hdr, ct_len, &nonce);
            Ok(())
        }
    }

    #[inline(never)]
    fn open_next_app_record(&mut self) -> Result<(), TlsError> {
        let mut hdr = [0u8; 5];
        read_exact(&mut self.stream, &mut hdr)?;
        let rec_type = hdr[0];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;

        if rec_type == CONTENT_CHANGE_CIPHER_SPEC {
            if rec_len > 256 {
                return Err(TlsError::RecordOverflow);
            }
            self.skip_stream_bytes(rec_len)?;
            return Ok(());
        }
        if rec_type == CONTENT_ALERT {
            let err = self.read_plaintext_alert(rec_len)?;
            if let TlsError::Alert(_, 0) = err {
                self.eof = true;
                return Ok(());
            }
            return Err(err);
        }
        if rec_type != CONTENT_APPLICATION_DATA {
            return Err(TlsError::UnexpectedMessage);
        }

        let (ct_len, nonce) = self.prepare_encrypted_rx(rec_len)?;
        if ct_len <= REC_BUF_SIZE {
            let (inner_type, payload_len) = self.decrypt_buffered_record(&hdr, ct_len, &nonce)?;
            match inner_type {
                CONTENT_APPLICATION_DATA => {
                    if payload_len > 0 {
                        self.rec_pos = 0;
                        self.rec_end = payload_len;
                        self.mode = RecordMode::Buffered;
                    }
                    Ok(())
                }
                CONTENT_HANDSHAKE => {
                    // Validate and ignore post-handshake NewSessionTicket messages.
                    validate_new_session_tickets(&self.rec_buf[..payload_len])?;
                    Ok(())
                }
                CONTENT_ALERT => {
                    if payload_len < 2 {
                        return Err(TlsError::UnexpectedMessage);
                    }
                    let (level, desc) = (self.rec_buf[0], self.rec_buf[1]);
                    if desc == 0 {
                        self.eof = true;
                        Ok(())
                    } else {
                        Err(TlsError::Alert(level, desc))
                    }
                }
                _ => Err(TlsError::UnexpectedMessage),
            }
        } else {
            self.start_streaming_record(&hdr, ct_len, &nonce);
            Ok(())
        }
    }

    fn prepare_encrypted_rx(&mut self, rec_len: usize) -> Result<(usize, [u8; 12]), TlsError> {
        if !(17..=MAX_RECORD_CIPHERTEXT).contains(&rec_len) || self.rx_seq == u64::MAX {
            return Err(TlsError::RecordOverflow);
        }
        let nonce = make_nonce(&self.rx_iv, self.rx_seq);
        self.rx_seq += 1;
        Ok((rec_len - 16, nonce))
    }

    fn decrypt_buffered_record(
        &mut self,
        hdr: &[u8; 5],
        ct_len: usize,
        nonce: &[u8; 12],
    ) -> Result<(u8, usize), TlsError> {
        read_exact(&mut self.stream, &mut self.rec_buf[..ct_len])?;
        let mut tag = [0u8; 16];
        read_exact(&mut self.stream, &mut tag)?;
        if !aead_open(&self.rx_key, nonce, hdr, &mut self.rec_buf[..ct_len], &tag) {
            return Err(TlsError::BadRecordMac);
        }
        let mut end = ct_len;
        while end > 0 && self.rec_buf[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(TlsError::UnexpectedMessage);
        }
        let inner_type = self.rec_buf[end - 1];
        Ok((inner_type, end - 1))
    }

    fn start_streaming_record(&mut self, hdr: &[u8; 5], ct_len: usize, nonce: &[u8; 12]) {
        self.dec = Some(AeadDecryptor::new(&self.rx_key, nonce, hdr));
        self.rec_ct_rem = ct_len;
        self.rec_pos = 0;
        self.rec_end = 0;
        self.has_hold = false;
        self.hold_byte = 0;
        self.hold_zeros = 0;
        self.emit_zeros = 0;
        self.mode = RecordMode::Streaming;
    }

    #[inline(never)]
    fn stream_record_into(
        &mut self,
        out: &mut [u8],
        expected_inner_type: u8,
    ) -> Result<usize, TlsError> {
        let mut out_written = 0usize;

        while out_written < out.len() {
            while self.emit_zeros > 0 && out_written < out.len() {
                out[out_written] = 0;
                out_written += 1;
                self.emit_zeros -= 1;
            }
            if out_written == out.len() {
                break;
            }

            if self.rec_pos == self.rec_end {
                if self.rec_ct_rem == 0 {
                    self.verify_and_close_streaming_record(expected_inner_type)?;
                    break;
                }
                let want = self.rec_ct_rem.min(REC_BUF_SIZE);
                let n = self
                    .stream
                    .read(&mut self.rec_buf[..want])
                    .map_err(TlsError::Io)?;
                if n == 0 {
                    return Err(TlsError::UnexpectedEof);
                }
                if let Some(ref mut dec) = self.dec {
                    dec.decrypt_chunk(&mut self.rec_buf[..n]);
                }
                self.rec_ct_rem -= n;
                self.rec_pos = 0;
                self.rec_end = n;
            }

            let b = self.rec_buf[self.rec_pos];
            self.rec_pos += 1;
            if b == 0 {
                self.hold_zeros += 1;
            } else if self.has_hold {
                out[out_written] = self.hold_byte;
                out_written += 1;
                self.emit_zeros = self.hold_zeros;
                self.hold_zeros = 0;
                self.hold_byte = b;
            } else {
                self.emit_zeros = self.hold_zeros;
                self.hold_zeros = 0;
                self.has_hold = true;
                self.hold_byte = b;
            }
        }

        // Verify Poly1305 immediately if the final byte of the record was just consumed.
        if self.mode == RecordMode::Streaming
            && self.emit_zeros == 0
            && self.rec_pos == self.rec_end
            && self.rec_ct_rem == 0
        {
            self.verify_and_close_streaming_record(expected_inner_type)?;
        }

        Ok(out_written)
    }

    fn verify_and_close_streaming_record(
        &mut self,
        expected_inner_type: u8,
    ) -> Result<(), TlsError> {
        let mut tag = [0u8; 16];
        read_exact(&mut self.stream, &mut tag)?;
        let ok = match self.dec.take() {
            Some(dec) => dec.finish_and_verify(&tag),
            None => false,
        };
        let has_hold = self.has_hold;
        let inner_type = self.hold_byte;
        self.reset_record_state();

        if !ok {
            return Err(TlsError::BadRecordMac);
        }
        if !has_hold || inner_type != expected_inner_type {
            return Err(TlsError::UnexpectedMessage);
        }
        Ok(())
    }

    fn read_plaintext_alert(&mut self, rec_len: usize) -> Result<TlsError, TlsError> {
        if !(2..=256).contains(&rec_len) {
            return Err(TlsError::UnexpectedMessage);
        }
        let mut alert = [0u8; 2];
        read_exact(&mut self.stream, &mut alert)?;
        if rec_len > 2 {
            self.skip_stream_bytes(rec_len - 2)?;
        }
        Ok(TlsError::Alert(alert[0], alert[1]))
    }

    fn skip_stream_bytes(&mut self, mut rem: usize) -> Result<(), TlsError> {
        let mut scratch = [0u8; 64];
        while rem > 0 {
            let take = rem.min(scratch.len());
            read_exact(&mut self.stream, &mut scratch[..take])?;
            rem -= take;
        }
        Ok(())
    }
}

impl<S: ByteStream> ByteStream for Tls13Client<S> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        Tls13Client::read(self, buf).map_err(TlsError::to_code)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        Tls13Client::write_all(self, buf).map_err(TlsError::to_code)
    }
}

fn validate_new_session_tickets(data: &[u8]) -> Result<(), TlsError> {
    let mut p = 0usize;
    if data.is_empty() {
        return Err(TlsError::UnexpectedMessage);
    }
    while p < data.len() {
        if p + 4 > data.len() {
            return Err(TlsError::UnexpectedMessage);
        }
        if data[p] != HS_NEW_SESSION_TICKET {
            return Err(TlsError::UnexpectedMessage);
        }
        let len =
            ((data[p + 1] as usize) << 16) | ((data[p + 2] as usize) << 8) | (data[p + 3] as usize);
        p += 4;
        if p + len > data.len() {
            return Err(TlsError::UnexpectedMessage);
        }
        p += len;
    }
    Ok(())
}

fn read_exact<S: ByteStream>(stream: &mut S, mut dst: &mut [u8]) -> Result<(), TlsError> {
    while !dst.is_empty() {
        let n = stream.read(dst).map_err(TlsError::Io)?;
        if n == 0 {
            return Err(TlsError::UnexpectedEof);
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

fn domain_hash(label: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label);
    h.update(seed);
    h.finalize()
}

fn make_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let sb = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= sb[i];
    }
    nonce
}

#[inline]
fn put_u16(buf: &mut [u8], pos: usize, val: u16) -> usize {
    buf[pos] = (val >> 8) as u8;
    buf[pos + 1] = (val & 0xff) as u8;
    pos + 2
}

#[inline]
fn get_u16(buf: &[u8], pos: usize) -> u16 {
    u16::from_be_bytes([buf[pos], buf[pos + 1]])
}

// ---------------------------------------------------------------------------
// Zero-allocation streaming ASN.1/DER X.509 Subject Common Name (2.5.4.3) parser
// ---------------------------------------------------------------------------

const CN_OID: [u8; 3] = [0x55, 0x04, 0x03];

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlvStage {
    Tag,
    LenFirst,
    LenMore { rem: u8, acc: usize },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DerNav {
    OuterCert,
    TbsCert,
    TbsField(u8),
    InSubject,
    InRdn,
    InAtvOid,
    MatchCnOid { idx: u8, matched: bool },
    InAtvVal,
    ReadCnVal { rem: usize, is_bmp: bool, odd: bool },
    Skip { rem: usize, next: DerNext },
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DerNext {
    TbsField(u8),
    InSubject,
    InRdn,
}

struct DerCnParser {
    pos: usize,
    tlv: TlvStage,
    cur_tag: u8,
    nav: DerNav,
    subject_end: usize,
    rdn_end: usize,
    atv_end: usize,
}

impl DerCnParser {
    const fn new() -> Self {
        Self {
            pos: 0,
            tlv: TlvStage::Tag,
            cur_tag: 0,
            nav: DerNav::OuterCert,
            subject_end: 0,
            rdn_end: 0,
            atv_end: 0,
        }
    }

    fn feed(&mut self, b: u8, out: &mut [u8; 64], out_len: &mut usize) {
        self.pos += 1;

        match self.nav {
            DerNav::Done => return,
            DerNav::Skip { mut rem, next } => {
                rem -= 1;
                if rem == 0 {
                    self.transition_after_skip(next);
                } else {
                    self.nav = DerNav::Skip { rem, next };
                }
                return;
            }
            DerNav::MatchCnOid { idx, mut matched } => {
                if b != CN_OID[idx as usize] {
                    matched = false;
                }
                let next_idx = idx + 1;
                if next_idx < 3 {
                    self.nav = DerNav::MatchCnOid {
                        idx: next_idx,
                        matched,
                    };
                } else if matched {
                    self.tlv = TlvStage::Tag;
                    self.nav = DerNav::InAtvVal;
                } else {
                    self.skip_to(self.atv_end, DerNext::InRdn);
                }
                return;
            }
            DerNav::ReadCnVal {
                mut rem,
                is_bmp,
                odd,
            } => {
                if (!is_bmp || odd) && *out_len < out.len() {
                    out[*out_len] = b;
                    *out_len += 1;
                }
                rem -= 1;
                if rem == 0 {
                    self.nav = DerNav::Done;
                } else {
                    self.nav = DerNav::ReadCnVal {
                        rem,
                        is_bmp,
                        odd: !odd,
                    };
                }
                return;
            }
            _ => {}
        }

        // Feed byte into the TLV header parser.
        let tlv_done = match self.tlv {
            TlvStage::Tag => {
                self.cur_tag = b;
                self.tlv = TlvStage::LenFirst;
                None
            }
            TlvStage::LenFirst => {
                if b < 0x80 {
                    self.tlv = TlvStage::Tag;
                    Some((self.cur_tag, b as usize))
                } else {
                    let count = b & 0x7f;
                    if count == 0 || count > 4 {
                        self.nav = DerNav::Done;
                        return;
                    }
                    self.tlv = TlvStage::LenMore { rem: count, acc: 0 };
                    None
                }
            }
            TlvStage::LenMore { rem, acc } => {
                let next_acc = (acc << 8) | (b as usize);
                if rem == 1 {
                    self.tlv = TlvStage::Tag;
                    Some((self.cur_tag, next_acc))
                } else {
                    self.tlv = TlvStage::LenMore {
                        rem: rem - 1,
                        acc: next_acc,
                    };
                    None
                }
            }
        };

        if let Some((tag, len)) = tlv_done {
            self.on_tlv(tag, len);
        }
    }

    fn transition_after_skip(&mut self, next: DerNext) {
        self.tlv = TlvStage::Tag;
        match next {
            DerNext::TbsField(step) => self.nav = DerNav::TbsField(step),
            DerNext::InSubject => {
                if self.pos >= self.subject_end {
                    self.nav = DerNav::Done;
                } else {
                    self.nav = DerNav::InSubject;
                }
            }
            DerNext::InRdn => {
                if self.pos >= self.subject_end {
                    self.nav = DerNav::Done;
                } else if self.pos >= self.rdn_end {
                    self.nav = DerNav::InSubject;
                } else {
                    self.nav = DerNav::InRdn;
                }
            }
        }
    }

    fn skip_len(&mut self, len: usize, next: DerNext) {
        if len == 0 {
            self.transition_after_skip(next);
        } else {
            self.nav = DerNav::Skip { rem: len, next };
        }
    }

    fn skip_to(&mut self, end_pos: usize, next: DerNext) {
        if self.pos >= end_pos {
            self.transition_after_skip(next);
        } else {
            self.nav = DerNav::Skip {
                rem: end_pos - self.pos,
                next,
            };
        }
    }

    fn on_tlv(&mut self, tag: u8, len: usize) {
        match self.nav {
            DerNav::OuterCert => {
                if tag == 0x30 {
                    self.nav = DerNav::TbsCert;
                } else {
                    self.nav = DerNav::Done;
                }
            }
            DerNav::TbsCert => {
                if tag == 0x30 {
                    self.nav = DerNav::TbsField(0);
                } else {
                    self.nav = DerNav::Done;
                }
            }
            DerNav::TbsField(step) => match step {
                0 => {
                    if tag == 0xA0 {
                        // Optional explicit version [0]
                        self.skip_len(len, DerNext::TbsField(1));
                    } else if tag == 0x02 {
                        // X.509 v1: directly at serialNumber
                        self.skip_len(len, DerNext::TbsField(2));
                    } else {
                        self.nav = DerNav::Done;
                    }
                }
                1 => self.skip_len(len, DerNext::TbsField(2)), // serialNumber
                2 => self.skip_len(len, DerNext::TbsField(3)), // signature
                3 => self.skip_len(len, DerNext::TbsField(4)), // issuer
                4 => self.skip_len(len, DerNext::TbsField(5)), // validity
                5 => {
                    // subject Name (SEQUENCE)
                    if tag == 0x30 && len > 0 {
                        self.subject_end = self.pos.saturating_add(len);
                        self.nav = DerNav::InSubject;
                    } else {
                        self.nav = DerNav::Done;
                    }
                }
                _ => self.nav = DerNav::Done,
            },
            DerNav::InSubject => {
                let end = self.pos.saturating_add(len);
                if tag == 0x31 && len > 0 {
                    self.rdn_end = end.min(self.subject_end);
                    self.nav = DerNav::InRdn;
                } else {
                    self.skip_len(len, DerNext::InSubject);
                }
            }
            DerNav::InRdn => {
                let end = self.pos.saturating_add(len);
                if tag == 0x30 && len > 0 {
                    self.atv_end = end.min(self.rdn_end);
                    self.nav = DerNav::InAtvOid;
                } else {
                    self.skip_len(len, DerNext::InRdn);
                }
            }
            DerNav::InAtvOid => {
                if tag == 0x06 && len == 3 {
                    self.nav = DerNav::MatchCnOid {
                        idx: 0,
                        matched: true,
                    };
                } else {
                    self.skip_to(self.atv_end, DerNext::InRdn);
                }
            }
            DerNav::InAtvVal => {
                if len == 0 {
                    self.nav = DerNav::Done;
                } else {
                    self.nav = DerNav::ReadCnVal {
                        rem: len,
                        is_bmp: tag == 0x1E,
                        odd: false,
                    };
                }
            }
            _ => self.nav = DerNav::Done,
        }
    }
}
