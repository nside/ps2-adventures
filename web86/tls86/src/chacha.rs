//! Compact RFC 8439 ChaCha20, Poly1305 (radix-2^26, no u128), and streaming ChaCha20-Poly1305 AEAD.

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[cfg(not(all(feature = "asm-crypto", target_arch = "wasm32")))]
const QR_IDX: [[u8; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

/// Constant-time equality comparison for MAC tags and verify_data.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline(always)]
fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Generates a 64-byte ChaCha20 keystream block (RFC 8439 Section 2.3).
#[inline(never)]
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = CHACHA_CONSTANTS[0];
    state[1] = CHACHA_CONSTANTS[1];
    state[2] = CHACHA_CONSTANTS[2];
    state[3] = CHACHA_CONSTANTS[3];
    for i in 0..8 {
        state[4 + i] = read_u32_le(key, i * 4);
    }
    state[12] = counter;
    state[13] = read_u32_le(nonce, 0);
    state[14] = read_u32_le(nonce, 4);
    state[15] = read_u32_le(nonce, 8);

    #[cfg(all(feature = "asm-crypto", target_arch = "wasm32"))]
    {
        #[link(wasm_import_module = "wasm86")]
        extern "C" {
            fn chacha20_block_asm(state_ptr: *const u32, out_ptr: *mut u8);
        }
        let mut out = [0u8; 64];
        unsafe { chacha20_block_asm(state.as_ptr(), out.as_mut_ptr()) };
        out
    }

    #[cfg(not(all(feature = "asm-crypto", target_arch = "wasm32")))]
    {
        let mut w = state;
        for _ in 0..10 {
            for q in &QR_IDX {
                let (ia, ib, ic, id) = (q[0] as usize, q[1] as usize, q[2] as usize, q[3] as usize);
                let mut a = w[ia];
                let mut b = w[ib];
                let mut c = w[ic];
                let mut d = w[id];

                a = a.wrapping_add(b);
                d ^= a;
                d = d.rotate_left(16);
                c = c.wrapping_add(d);
                b ^= c;
                b = b.rotate_left(12);
                a = a.wrapping_add(b);
                d ^= a;
                d = d.rotate_left(8);
                c = c.wrapping_add(d);
                b ^= c;
                b = b.rotate_left(7);

                w[ia] = a;
                w[ib] = b;
                w[ic] = c;
                w[id] = d;
            }
        }

        let mut out = [0u8; 64];
        for i in 0..16 {
            let word = w[i].wrapping_add(state[i]);
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// XORs `data` in place with ChaCha20 keystream starting at `byte_offset` from `initial_counter`.
pub fn chacha20_xor_at(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    byte_offset: usize,
    data: &mut [u8],
) {
    let mut counter = initial_counter.wrapping_add((byte_offset / 64) as u32);
    let mut in_block = byte_offset & 63;
    let mut pos = 0usize;

    while pos < data.len() {
        let block = chacha20_block(key, counter, nonce);
        let take = (64 - in_block).min(data.len() - pos);
        for i in 0..take {
            data[pos + i] ^= block[in_block + i];
        }
        pos += take;
        in_block = 0;
        counter = counter.wrapping_add(1);
    }
}

/// Streaming Poly1305 one-time authenticator (RFC 8439 Section 2.5) using radix-2^26 arithmetic.
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4], // r[1..5] * 5
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    /// Initializes Poly1305 with a 32-byte one-time key (`r || s`).
    pub fn new(key: &[u8; 32]) -> Self {
        let mut rb = [0u8; 16];
        rb.copy_from_slice(&key[..16]);
        // RFC 8439 Section 2.5 clamping.
        rb[3] &= 0x0f;
        rb[7] &= 0x0f;
        rb[11] &= 0x0f;
        rb[15] &= 0x0f;
        rb[4] &= 0xfc;
        rb[8] &= 0xfc;
        rb[12] &= 0xfc;

        let t0 = read_u32_le(&rb, 0);
        let t1 = read_u32_le(&rb, 4);
        let t2 = read_u32_le(&rb, 8);
        let t3 = read_u32_le(&rb, 12);

        let r0 = t0 & 0x03ff_ffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
        let r4 = t3 >> 8;

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad: [
                read_u32_le(key, 16),
                read_u32_le(key, 20),
                read_u32_le(key, 24),
                read_u32_le(key, 28),
            ],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    /// Feeds arbitrary message bytes into the Poly1305 state.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.process_block(&block, 1 << 24);
                self.buf_len = 0;
            }
        }

        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.process_block(&block, 1 << 24);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    #[inline(never)]
    fn process_block(&mut self, block: &[u8; 16], hibit: u32) {
        let t0 = read_u32_le(block, 0);
        let t1 = read_u32_le(block, 4);
        let t2 = read_u32_le(block, 8);
        let t3 = read_u32_le(block, 12);

        let h = [
            (self.h[0] + (t0 & 0x03ff_ffff)) as u64,
            (self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff)) as u64,
            (self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff)) as u64,
            (self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff)) as u64,
            (self.h[4] + ((t3 >> 8) | hibit)) as u64,
        ];

        // Compact 5x5 loop avoids 25 unrolled u64 multiplies (~4 KB smaller on 8086).
        let mut d = [0u64; 5];
        for (i, di) in d.iter_mut().enumerate() {
            let mut acc = 0u64;
            for (j, &hj) in h.iter().enumerate() {
                let coeff = if j <= i {
                    self.r[i - j] as u64
                } else {
                    self.s[4 + i - j] as u64
                };
                acc += hj * coeff;
            }
            *di = acc;
        }

        let mut c = 0u64;
        let mut nh = [0u32; 5];
        for (di, nhi) in d.iter().zip(nh.iter_mut()) {
            let v = *di + c;
            *nhi = (v as u32) & 0x03ff_ffff;
            c = v >> 26;
        }

        let h0_wide = (nh[0] as u64) + c * 5;
        nh[0] = (h0_wide as u32) & 0x03ff_ffff;
        nh[1] += (h0_wide >> 26) as u32;

        self.h = nh;
    }

    /// Finalizes the Poly1305 authenticator and returns the 16-byte tag.
    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            self.buf[self.buf_len] = 1;
            for b in &mut self.buf[self.buf_len + 1..16] {
                *b = 0;
            }
            let block = self.buf;
            self.process_block(&block, 0);
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute g = h - (2^130 - 5) = h + 5 - 2^130.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // If g4 top bit is 0 (no borrow), select g; otherwise select h.
        let mask = (g4 >> 31).wrapping_sub(1);
        let inv = !mask;
        h0 = (h0 & inv) | (g0 & mask);
        h1 = (h1 & inv) | (g1 & mask);
        h2 = (h2 & inv) | (g2 & mask);
        h3 = (h3 & inv) | (g3 & mask);
        h4 = (h4 & inv) | (g4 & mask);

        let f0 = ((h0 | (h1 << 26)) as u64) + (self.pad[0] as u64);
        let f1 = (((h1 >> 6) | (h2 << 20)) as u64) + (self.pad[1] as u64) + (f0 >> 32);
        let f2 = (((h2 >> 12) | (h3 << 14)) as u64) + (self.pad[2] as u64) + (f1 >> 32);
        let f3 = (((h3 >> 18) | (h4 << 8)) as u64) + (self.pad[3] as u64) + (f2 >> 32);

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
        tag
    }
}

fn poly_pad16(poly: &mut Poly1305, len: u64) {
    let rem = (16 - (len & 15)) & 15;
    if rem > 0 {
        let zeros = [0u8; 16];
        poly.update(&zeros[..rem as usize]);
    }
}

fn poly_init_aead(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> Poly1305 {
    let block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    let mut poly = Poly1305::new(&otk);
    poly.update(aad);
    poly_pad16(&mut poly, aad.len() as u64);
    poly
}

fn poly_finish_aead(mut poly: Poly1305, aad_len: u64, ct_len: u64) -> [u8; 16] {
    poly_pad16(&mut poly, ct_len);
    poly.update(&aad_len.to_le_bytes());
    poly.update(&ct_len.to_le_bytes());
    poly.finalize()
}

/// One-shot RFC 8439 AEAD seal: encrypts `buf` in place and returns the 16-byte Poly1305 tag.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
    let mut poly = poly_init_aead(key, nonce, aad);
    chacha20_xor_at(key, 1, nonce, 0, buf);
    poly.update(buf);
    poly_finish_aead(poly, aad.len() as u64, buf.len() as u64)
}

/// One-shot RFC 8439 AEAD open: verifies `tag` first, then decrypts `buf` in place.
/// Returns `false` (leaving `buf` untouched) if authentication fails.
pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let mut poly = poly_init_aead(key, nonce, aad);
    poly.update(buf);
    let computed = poly_finish_aead(poly, aad.len() as u64, buf.len() as u64);
    if !ct_eq(&computed, tag) {
        return false;
    }
    chacha20_xor_at(key, 1, nonce, 0, buf);
    true
}

struct ChaChaStream {
    key: [u8; 32],
    nonce: [u8; 12],
    counter: u32,
    ks_buf: [u8; 64],
    ks_pos: usize,
}

impl ChaChaStream {
    fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        Self {
            key: *key,
            nonce: *nonce,
            counter: 1,
            ks_buf: [0; 64],
            ks_pos: 64,
        }
    }

    fn xor(&mut self, buf: &mut [u8]) {
        let mut pos = 0usize;
        while pos < buf.len() {
            if self.ks_pos == 64 {
                self.ks_buf = chacha20_block(&self.key, self.counter, &self.nonce);
                self.counter = self.counter.wrapping_add(1);
                self.ks_pos = 0;
            }
            let take = (64 - self.ks_pos).min(buf.len() - pos);
            for i in 0..take {
                buf[pos + i] ^= self.ks_buf[self.ks_pos + i];
            }
            pos += take;
            self.ks_pos += take;
        }
    }
}

/// Streaming RFC 8439 ChaCha20-Poly1305 decryptor.
///
/// Decrypts ciphertext and updates Poly1305 incrementally in small chunks so large TLS 1.3
/// records (up to 16 KB) can be processed without a 16 KB buffer.
pub struct AeadDecryptor {
    stream: ChaChaStream,
    poly: Poly1305,
    aad_len: u64,
    ct_len: u64,
}

impl AeadDecryptor {
    /// Starts streaming AEAD decryption with the given key, nonce, and associated data.
    pub fn new(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> Self {
        Self {
            stream: ChaChaStream::new(key, nonce),
            poly: poly_init_aead(key, nonce, aad),
            aad_len: aad.len() as u64,
            ct_len: 0,
        }
    }

    /// Authenticates `buf` (as ciphertext) and decrypts it in place into plaintext.
    pub fn decrypt_chunk(&mut self, buf: &mut [u8]) {
        self.poly.update(buf);
        self.ct_len = self.ct_len.wrapping_add(buf.len() as u64);
        self.stream.xor(buf);
    }

    /// Finalizes Poly1305 and checks it against `expected_tag` in constant time.
    pub fn finish_and_verify(self, expected_tag: &[u8; 16]) -> bool {
        let computed = poly_finish_aead(self.poly, self.aad_len, self.ct_len);
        ct_eq(&computed, expected_tag)
    }
}

/// Streaming RFC 8439 ChaCha20-Poly1305 encryptor for small-stack TLS 1.3 record framing.
pub struct AeadEncryptor {
    stream: ChaChaStream,
    poly: Poly1305,
    aad_len: u64,
    ct_len: u64,
}

impl AeadEncryptor {
    /// Starts streaming AEAD encryption with the given key, nonce, and associated data.
    pub fn new(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8]) -> Self {
        Self {
            stream: ChaChaStream::new(key, nonce),
            poly: poly_init_aead(key, nonce, aad),
            aad_len: aad.len() as u64,
            ct_len: 0,
        }
    }

    /// Encrypts `buf` in place and feeds the resulting ciphertext into Poly1305.
    pub fn encrypt_chunk(&mut self, buf: &mut [u8]) {
        self.stream.xor(buf);
        self.poly.update(buf);
        self.ct_len = self.ct_len.wrapping_add(buf.len() as u64);
    }

    /// Finalizes Poly1305 and returns the 16-byte authentication tag.
    pub fn finish(self) -> [u8; 16] {
        poly_finish_aead(self.poly, self.aad_len, self.ct_len)
    }
}
