//! Compact streaming SHA-256, HMAC-SHA256, HKDF (RFC 5869), and TLS 1.3 HKDF-Expand-Label (RFC 8446).

/// SHA-256 digest length in bytes.
pub const DIGEST_LEN: usize = 32;
/// SHA-256 compression block length in bytes.
pub const BLOCK_LEN: usize = 64;

const INIT_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

#[cfg(not(all(feature = "asm-crypto", target_arch = "wasm32")))]
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming SHA-256 hasher with small stack and struct footprint.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    /// Creates a new SHA-256 hasher initialized to the standard IV.
    pub const fn new() -> Self {
        Self {
            state: INIT_STATE,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Clones the current intermediate hash state (useful for TLS transcript hashing).
    pub fn clone_state(&self) -> Self {
        self.clone()
    }

    /// Absorbs `data` into the running SHA-256 state.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == BLOCK_LEN {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }

        while data.len() >= BLOCK_LEN {
            let mut block = [0u8; BLOCK_LEN];
            block.copy_from_slice(&data[..BLOCK_LEN]);
            self.compress(&block);
            data = &data[BLOCK_LEN..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finalizes the hash and returns the 32-byte digest.
    pub fn finalize(mut self) -> [u8; DIGEST_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);

        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..BLOCK_LEN] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; DIGEST_LEN];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }

    #[inline(never)]
    fn compress(&mut self, block: &[u8; BLOCK_LEN]) {
        #[cfg(all(feature = "asm-crypto", target_arch = "wasm32"))]
        {
            #[link(wasm_import_module = "wasm86")]
            extern "C" {
                fn sha256_compress_asm(state_ptr: *mut u32, block_ptr: *const u8);
            }
            unsafe { sha256_compress_asm(self.state.as_mut_ptr(), block.as_ptr()) };
        }
        #[cfg(not(all(feature = "asm-crypto", target_arch = "wasm32")))]
        {
            // Rolling 16-word message schedule keeps stack usage to 64 bytes.
            let mut w = [0u32; 16];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
            }

            let mut a = self.state[0];
            let mut b = self.state[1];
            let mut c = self.state[2];
            let mut d = self.state[3];
            let mut e = self.state[4];
            let mut f = self.state[5];
            let mut g = self.state[6];
            let mut h = self.state[7];

            for (i, &k) in K.iter().enumerate() {
                if i >= 16 {
                    let w1 = w[(i + 1) & 15];
                    let w14 = w[(i + 14) & 15];
                    let s0 = w1.rotate_right(7) ^ w1.rotate_right(18) ^ (w1 >> 3);
                    let s1 = w14.rotate_right(17) ^ w14.rotate_right(19) ^ (w14 >> 10);
                    w[i & 15] = w[i & 15]
                        .wrapping_add(s0)
                        .wrapping_add(w[(i + 9) & 15])
                        .wrapping_add(s1);
                }

                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let temp1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(k)
                    .wrapping_add(w[i & 15]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let temp2 = s0.wrapping_add(maj);

                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(temp1);
                d = c;
                c = b;
                b = a;
                a = temp1.wrapping_add(temp2);
            }

            self.state[0] = self.state[0].wrapping_add(a);
            self.state[1] = self.state[1].wrapping_add(b);
            self.state[2] = self.state[2].wrapping_add(c);
            self.state[3] = self.state[3].wrapping_add(d);
            self.state[4] = self.state[4].wrapping_add(e);
            self.state[5] = self.state[5].wrapping_add(f);
            self.state[6] = self.state[6].wrapping_add(g);
            self.state[7] = self.state[7].wrapping_add(h);
        }
    }
}

/// Computes the one-shot SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Computes HMAC-SHA256 over a sequence of slices without allocating a concatenated buffer.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; DIGEST_LEN] {
    let mut k_pad = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let digest = sha256(key);
        k_pad[..DIGEST_LEN].copy_from_slice(&digest);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    for b in &mut k_pad {
        *b ^= 0x36;
    }
    let mut inner = Sha256::new();
    inner.update(&k_pad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    // Flip 0x36 -> 0x5c (0x36 ^ 0x5c == 0x6a) in-place to save stack space.
    for b in &mut k_pad {
        *b ^= 0x6a;
    }
    let mut outer = Sha256::new();
    outer.update(&k_pad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// Computes HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; DIGEST_LEN] {
    hmac_sha256_parts(key, &[data])
}

/// Computes HKDF-Extract using SHA-256 (RFC 5869 Section 2.2).
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; DIGEST_LEN] {
    hmac_sha256(salt, ikm)
}

/// Computes HKDF-Expand using SHA-256 (RFC 5869 Section 2.3).
pub fn hkdf_expand(prk: &[u8; DIGEST_LEN], info: &[u8], out: &mut [u8]) {
    hkdf_expand_parts(prk, &[info], out);
}

fn hkdf_expand_parts(prk: &[u8; DIGEST_LEN], info_parts: &[&[u8]], out: &mut [u8]) {
    let mut prev = [0u8; DIGEST_LEN];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut counter: u8 = 1;

    while offset < out.len() {
        let ctr = [counter];
        let mut parts: [&[u8]; 8] = [&[]; 8];
        let mut n = 0usize;
        if prev_len > 0 {
            parts[n] = &prev[..prev_len];
            n += 1;
        }
        for &p in info_parts {
            parts[n] = p;
            n += 1;
        }
        parts[n] = &ctr;
        n += 1;

        prev = hmac_sha256_parts(prk, &parts[..n]);
        prev_len = DIGEST_LEN;

        let take = DIGEST_LEN.min(out.len() - offset);
        out[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

/// Computes TLS 1.3 `HKDF-Expand-Label` (RFC 8446 Section 7.1).
pub fn hkdf_expand_label(secret: &[u8; DIGEST_LEN], label: &[u8], context: &[u8], out: &mut [u8]) {
    let len_bytes = (out.len() as u16).to_be_bytes();
    let label_len = [(6 + label.len()) as u8];
    let ctx_len = [context.len() as u8];
    let all_parts: [&[u8]; 6] = [&len_bytes, &label_len, b"tls13 ", label, &ctx_len, context];
    hkdf_expand_parts(secret, &all_parts, out);
}

/// Computes TLS 1.3 `Derive-Secret(Secret, Label, Transcript-Hash)` (RFC 8446 Section 7.1).
pub fn derive_secret(
    secret: &[u8; DIGEST_LEN],
    label: &[u8],
    transcript_hash: &[u8; DIGEST_LEN],
) -> [u8; DIGEST_LEN] {
    let mut out = [0u8; DIGEST_LEN];
    hkdf_expand_label(secret, label, transcript_hash, &mut out);
    out
}
