//! Compact `#![no_std]` RFC 8032 Ed25519 signatures (sign, verify, public key derivation)
//! and RFC 6234 SHA-512, sharing GF(2^255 - 19) arithmetic (and 8086 `x25519_gf_mul_asm`
//! acceleration when `asm-crypto` is enabled) with [`crate::x25519`].

use crate::x25519::{
    gf_add, gf_mul, gf_sub, inv25519, pack25519, unpack25519, Gf, GF_ONE, GF_ZERO,
};

// ============================================================================
// Compact RFC 6234 SHA-512
// ============================================================================

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// Streaming RFC 6234 SHA-512 hasher.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    /// Creates a new SHA-512 hasher initialized to the standard IV.
    pub const fn new() -> Self {
        Self {
            state: SHA512_IV,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline(never)]
    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 16];
        for (i, wi) in w.iter_mut().enumerate() {
            let j = i * 8;
            *wi = u64::from_be_bytes([
                block[j],
                block[j + 1],
                block[j + 2],
                block[j + 3],
                block[j + 4],
                block[j + 5],
                block[j + 6],
                block[j + 7],
            ]);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];

        for i in 0..80 {
            let wi = if i < 16 {
                w[i]
            } else {
                let w15 = w[(i + 1) & 15];
                let w2 = w[(i + 14) & 15];
                let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
                let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
                let nw = w[i & 15]
                    .wrapping_add(s0)
                    .wrapping_add(w[(i + 9) & 15])
                    .wrapping_add(s1);
                w[i & 15] = nw;
                nw
            };
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    /// Absorbs `data` into the SHA-512 state.
    #[inline(never)]
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let space = 128 - self.buf_len;
            let take = data.len().min(space);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
    }

    /// Finalizes and returns the 64-byte SHA-512 digest.
    #[inline(never)]
    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_len << 3;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            for b in &mut self.buf[self.buf_len..128] {
                *b = 0;
            }
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..120] {
            *b = 0;
        }
        self.buf[120..128].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);

        let mut out = [0u8; 64];
        for i in 0..8 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }
}

// ============================================================================
// RFC 8032 Ed25519 (Twisted Edwards Curve25519)
// ============================================================================

/// Edwards curve constant `d = -121665 / 121666 mod (2^255 - 19)`.
const ED_D: Gf = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
];

/// `2 * d mod (2^255 - 19)`.
const ED_D2: Gf = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
];

/// Base point `B.x`.
const ED_BX: Gf = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
];

/// Base point `B.y = 4 / 5 mod (2^255 - 19)`.
const ED_BY: Gf = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
];

/// `sqrt(-1) = 2^((p - 1) / 4) mod (2^255 - 19)`.
const ED_I: Gf = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
    0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

/// Group order `L = 2^252 + 27742317777372353535851937790883648493` (little-endian).
const ORDER_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Field prime `p = 2^255 - 19` (little-endian) for canonical `y` validation.
const FIELD_P: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

type ExtPoint = [Gf; 4]; // [X, Y, Z, T]

#[inline(never)]
fn par25519(a: &Gf) -> u8 {
    pack25519(a)[0] & 1
}

#[inline(never)]
fn neq25519(a: &Gf, b: &Gf) -> bool {
    let c = pack25519(a);
    let d = pack25519(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= c[i] ^ d[i];
    }
    diff != 0
}

#[inline(never)]
fn pow2523(o: &mut Gf, i: &Gf) {
    let mut c = *i;
    let mut tmp = GF_ZERO;
    for a in (0..=250).rev() {
        gf_mul(&mut tmp, &c, &c);
        c = tmp;
        if a != 1 {
            gf_mul(&mut tmp, &c, i);
            c = tmp;
        }
    }
    *o = c;
}

#[derive(Clone, Copy)]
struct CachedPoint {
    ymx: Gf,
    ypx: Gf,
    z2: Gf,
    t2d: Gf,
    is_affine: bool,
}

impl CachedPoint {
    #[inline(never)]
    fn identity() -> Self {
        let mut z2 = GF_ZERO;
        z2[0] = 2;
        Self {
            ymx: GF_ONE,
            ypx: GF_ONE,
            z2,
            t2d: GF_ZERO,
            is_affine: false,
        }
    }

    #[inline(never)]
    fn from_ext(p: &ExtPoint, is_affine: bool) -> Self {
        let mut ymx = GF_ZERO;
        let mut ypx = GF_ZERO;
        let mut z2 = GF_ZERO;
        let mut t2d = GF_ZERO;
        gf_sub(&mut ymx, &p[1], &p[0]);
        gf_add(&mut ypx, &p[1], &p[0]);
        gf_add(&mut z2, &p[2], &p[2]);
        gf_mul(&mut t2d, &p[3], &ED_D2);
        Self {
            ymx,
            ypx,
            z2,
            t2d,
            is_affine,
        }
    }
}

#[inline(never)]
fn cmov_gf(dst: &mut Gf, src: &Gf, cond: i64) {
    let mask = 0i64.wrapping_sub(cond);
    for i in 0..16 {
        dst[i] ^= mask & (dst[i] ^ src[i]);
    }
}

#[inline(never)]
fn ct_select_cached(out: &mut CachedPoint, tbl: &[CachedPoint; 4], idx: usize) {
    *out = tbl[0];
    for (k, entry) in tbl.iter().enumerate().skip(1) {
        let cond = i64::from(k == idx);
        cmov_gf(&mut out.ymx, &entry.ymx, cond);
        cmov_gf(&mut out.ypx, &entry.ypx, cond);
        cmov_gf(&mut out.z2, &entry.z2, cond);
        cmov_gf(&mut out.t2d, &entry.t2d, cond);
    }
}

/// Dedicated RFC 8032 §5.1.4 twisted Edwards point doubling (`a = -1`).
/// Only reads `(X, Y, Z)` and skips computing `T` when `need_t` is `false` (7 muls vs 9 in `ed_add`).
#[inline(never)]
fn ed_double(p: &mut ExtPoint, need_t: bool) {
    let mut a = GF_ZERO;
    let mut b = GF_ZERO;
    let mut c = GF_ZERO;
    let mut e = GF_ZERO;
    let mut f = GF_ZERO;
    let mut g = GF_ZERO;
    let mut h = GF_ZERO;
    let mut t = GF_ZERO;

    gf_mul(&mut a, &p[0], &p[0]); // A = X1^2
    gf_mul(&mut b, &p[1], &p[1]); // B = Y1^2
    gf_mul(&mut t, &p[2], &p[2]); // Z1^2
    gf_add(&mut c, &t, &t); // C = 2 * Z1^2
    gf_add(&mut h, &a, &b); // H = X1^2 + Y1^2

    gf_add(&mut t, &p[0], &p[1]); // X1 + Y1
    gf_mul(&mut f, &t, &t); // (X1 + Y1)^2
    gf_sub(&mut e, &f, &h); // E = 2 * X1 * Y1
    gf_sub(&mut g, &b, &a); // G = Y1^2 - X1^2
    gf_sub(&mut f, &c, &g); // F = 2 * Z1^2 - (Y1^2 - X1^2)

    gf_mul(&mut p[0], &e, &f); // X3 = E * F
    gf_mul(&mut p[1], &g, &h); // Y3 = G * H
    gf_mul(&mut p[2], &f, &g); // Z3 = F * G
    if need_t {
        gf_mul(&mut p[3], &e, &h); // T3 = E * H
    }
}

/// Unified twisted Edwards addition `p = p + q` using a precomputed `CachedPoint`.
/// Takes 6 `gf_mul`s when `q.is_affine && !need_t` (7 when projective, 8 with `need_t`).
#[inline(never)]
fn ed_add_cached(p: &mut ExtPoint, q: &CachedPoint, need_t: bool) {
    let mut a = GF_ZERO;
    let mut b = GF_ZERO;
    let mut c = GF_ZERO;
    let mut d = GF_ZERO;
    let mut e = GF_ZERO;
    let mut f = GF_ZERO;
    let mut g = GF_ZERO;
    let mut h = GF_ZERO;

    gf_sub(&mut a, &p[1], &p[0]);
    gf_mul(&mut b, &a, &q.ymx); // A = (Y1-X1)(Y2-X2) in b

    gf_add(&mut c, &p[0], &p[1]);
    gf_mul(&mut d, &c, &q.ypx); // B = (Y1+X1)(Y2+X2) in d

    gf_mul(&mut e, &p[3], &q.t2d); // C = 2*d*T1*T2 in e

    if q.is_affine {
        gf_add(&mut f, &p[2], &p[2]); // D = 2*Z1 (Z2 == 1) in f
    } else {
        gf_mul(&mut f, &p[2], &q.z2); // D = 2*Z1*Z2 in f
    }

    gf_sub(&mut g, &d, &b); // E = B - A
    gf_sub(&mut h, &f, &e); // F = D - C
    gf_add(&mut a, &f, &e); // G = D + C
    gf_add(&mut c, &d, &b); // H = B + A

    gf_mul(&mut p[0], &g, &h); // X3 = E * F
    gf_mul(&mut p[1], &a, &c); // Y3 = G * H
    gf_mul(&mut p[2], &h, &a); // Z3 = F * G
    if need_t {
        gf_mul(&mut p[3], &g, &c); // T3 = E * H
    }
}

/// Constant-time 2-bit fixed-window basepoint multiplication `p = s * B`.
/// Compact stack footprint (~2.5 KB) with 128 windows of `(2*double + add)`.
#[inline(never)]
fn scalarbase(p: &mut ExtPoint, s: &[u8; 32]) {
    let mut b_ext = [ED_BX, ED_BY, GF_ONE, GF_ZERO];
    gf_mul(&mut b_ext[3], &ED_BX, &ED_BY);
    let b_affine = CachedPoint::from_ext(&b_ext, true);

    // Precompute [0*B, 1*B, 2*B, 3*B] with uniform `is_affine = false` for constant-time selection.
    let mut tbl = [CachedPoint::identity(); 4];
    tbl[1] = CachedPoint::from_ext(&b_ext, false);
    let mut acc = b_ext;
    for slot in &mut tbl[2..4] {
        ed_add_cached(&mut acc, &b_affine, true);
        *slot = CachedPoint::from_ext(&acc, false);
    }

    let mut r = [GF_ZERO, GF_ONE, GF_ONE, GF_ZERO];
    let mut q = CachedPoint::identity();
    for w in (0..128).rev() {
        let byte = s[w >> 2];
        let idx = ((byte >> ((w & 3) * 2)) & 3) as usize;
        if w < 127 {
            ed_double(&mut r, false);
            ed_double(&mut r, true);
        }
        ct_select_cached(&mut q, &tbl, idx);
        ed_add_cached(&mut r, &q, false);
    }
    *p = r;
}

#[inline(never)]
fn pack_point(q: &ExtPoint) -> [u8; 32] {
    let mut zi = GF_ZERO;
    let mut tx = GF_ZERO;
    let mut ty = GF_ZERO;
    inv25519(&mut zi, &q[2]);
    gf_mul(&mut tx, &q[0], &zi);
    gf_mul(&mut ty, &q[1], &zi);
    let mut r = pack25519(&ty);
    r[31] ^= par25519(&tx) << 7;
    r
}

fn lt_le32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Decodes a 32-byte compressed Ed25519 point into `-P` in extended coordinates.
/// Returns `false` if the encoding is non-canonical or not on the curve.
#[inline(never)]
fn unpackneg(r: &mut ExtPoint, p: &[u8; 32]) -> bool {
    // Reject non-canonical y >= p (RFC 8032 §5.1.3).
    let mut y_bytes = *p;
    y_bytes[31] &= 0x7f;
    if !lt_le32(&y_bytes, &FIELD_P) {
        return false;
    }

    let mut t = GF_ZERO;
    let mut tmp = GF_ZERO;
    let mut chk = GF_ZERO;
    let mut num = GF_ZERO;
    let mut den = GF_ZERO;
    let mut den2 = GF_ZERO;
    let mut den4 = GF_ZERO;
    let mut den6 = GF_ZERO;

    r[2] = GF_ONE;
    r[1] = unpack25519(p);
    gf_mul(&mut tmp, &r[1], &r[1]);
    gf_mul(&mut den, &tmp, &ED_D);
    gf_sub(&mut num, &tmp, &r[2]); // num = y^2 - 1
    tmp = den;
    gf_add(&mut den, &r[2], &tmp); // den = d*y^2 + 1

    gf_mul(&mut den2, &den, &den);
    gf_mul(&mut den4, &den2, &den2);
    gf_mul(&mut den6, &den4, &den2);
    gf_mul(&mut tmp, &den6, &num);
    gf_mul(&mut t, &tmp, &den); // t = num * den^7

    let mut x = GF_ZERO;
    pow2523(&mut x, &t); // x = (num * den^7)^((p-5)/8)
    tmp = x;
    gf_mul(&mut x, &tmp, &num);
    tmp = x;
    gf_mul(&mut x, &tmp, &den2);
    tmp = x;
    gf_mul(&mut x, &tmp, &den); // x = num * den^3 * (num * den^7)^((p-5)/8)

    gf_mul(&mut tmp, &x, &x);
    gf_mul(&mut chk, &tmp, &den);
    if neq25519(&chk, &num) {
        tmp = x;
        gf_mul(&mut x, &tmp, &ED_I);
    }
    gf_mul(&mut tmp, &x, &x);
    gf_mul(&mut chk, &tmp, &den);
    if neq25519(&chk, &num) {
        return false;
    }

    // RFC 8032: if x == 0 and sign bit is 1, decoding fails.
    let sign_bit = p[31] >> 7;
    if !neq25519(&x, &GF_ZERO) && sign_bit == 1 {
        return false;
    }

    // Store -X so verification computes s*B + k*(-A) == R.
    if par25519(&x) == sign_bit {
        tmp = x;
        gf_sub(&mut x, &GF_ZERO, &tmp);
    }
    r[0] = x;
    let r1 = r[1];
    gf_mul(&mut r[3], &x, &r1);
    true
}

/// Reduces a 64-byte little-endian integer in `x[0..64]` modulo group order `L`.
#[inline(never)]
fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
    for i in (32..=63).rev() {
        let mut carry: i64 = 0;
        let lim = i - 12;
        for j in (i - 32)..lim {
            x[j] += carry - 16 * x[i] * (ORDER_L[j - (i - 32)] as i64);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[lim] += carry;
        x[i] = 0;
    }
    let mut carry: i64 = 0;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * (ORDER_L[j] as i64);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * (ORDER_L[j] as i64);
    }
    let mut r = [0u8; 32];
    for i in 0..32 {
        x[i + 1] += x[i] >> 8;
        r[i] = (x[i] & 255) as u8;
    }
    r
}

#[inline(never)]
fn reduce_hash(h: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = h[i] as i64;
    }
    mod_l(&mut x)
}

/// Derives the 32-byte Ed25519 public key from a 32-byte private seed (RFC 8032 §5.1.5).
#[inline(never)]
pub fn public_key_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(seed);
    let mut az = h.finalize();
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;
    let mut s = [0u8; 32];
    s.copy_from_slice(&az[..32]);
    let mut p = [GF_ZERO; 4];
    scalarbase(&mut p, &s);
    pack_point(&p)
}

#[inline(never)]
fn sign_with_az(az: &[u8; 64], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    // r = SHA512(prefix || msg) mod L
    let mut hr = Sha512::new();
    hr.update(&az[32..64]);
    hr.update(msg);
    let r_scalar = reduce_hash(&hr.finalize());

    // R = r * B
    let mut r_pt = [GF_ZERO; 4];
    scalarbase(&mut r_pt, &r_scalar);
    let r_enc = pack_point(&r_pt);

    // k = SHA512(R || A || msg) mod L
    let mut hk = Sha512::new();
    hk.update(&r_enc);
    hk.update(pubkey);
    hk.update(msg);
    let k_scalar = reduce_hash(&hk.finalize());

    // S = (r + k * s) mod L
    let mut x = [0i64; 64];
    for i in 0..32 {
        x[i] = r_scalar[i] as i64;
    }
    for i in 0..32 {
        for j in 0..32 {
            x[i + j] += (k_scalar[i] as i64) * (az[j] as i64);
        }
    }
    let s_enc = mod_l(&mut x);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_enc);
    sig[32..64].copy_from_slice(&s_enc);
    sig
}

/// Signs `msg` with a 32-byte Ed25519 private `seed` and pre-derived 32-byte `pubkey`,
/// avoiding a redundant basepoint scalar multiplication when `pubkey` is already known.
#[inline(never)]
pub fn sign_with_pubkey(seed: &[u8; 32], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(seed);
    let mut az = h.finalize();
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;
    sign_with_az(&az, pubkey, msg)
}

/// Signs `msg` with a 32-byte Ed25519 private `seed`, returning the 64-byte signature `(R || S)`.
#[inline(never)]
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(seed);
    let mut az = h.finalize();
    az[0] &= 248;
    az[31] &= 63;
    az[31] |= 64;

    let mut s_scalar = [0u8; 32];
    s_scalar.copy_from_slice(&az[..32]);
    let mut a_pt = [GF_ZERO; 4];
    scalarbase(&mut a_pt, &s_scalar);
    let pubkey = pack_point(&a_pt);

    sign_with_az(&az, &pubkey, msg)
}

/// Verifies a 64-byte RFC 8032 Ed25519 `sig` over `msg` against 32-byte `pubkey`.
/// Uses Shamir's simultaneous double-scalar multiplication (`s*B + k*(-A)`).
#[inline(never)]
pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..64]);
    // Strict RFC 8032 §5.1.7: S must be strictly less than L.
    if !lt_le32(&s_bytes, &ORDER_L) {
        return false;
    }

    let mut neg_a = [GF_ZERO; 4];
    if !unpackneg(&mut neg_a, pubkey) {
        return false;
    }

    let mut hk = Sha512::new();
    hk.update(&sig[..32]);
    hk.update(pubkey);
    hk.update(msg);
    let k_scalar = reduce_hash(&hk.finalize());

    let mut b_ext = [ED_BX, ED_BY, GF_ONE, GF_ZERO];
    gf_mul(&mut b_ext[3], &ED_BX, &ED_BY);
    let b_cached = CachedPoint::from_ext(&b_ext, true);
    let a_cached = CachedPoint::from_ext(&neg_a, true);
    let mut ba_ext = b_ext;
    ed_add_cached(&mut ba_ext, &a_cached, true);
    let ba_cached = CachedPoint::from_ext(&ba_ext, false);

    let mut r = [GF_ZERO, GF_ONE, GF_ONE, GF_ZERO];
    let mut started = false;
    for i in (0..=255).rev() {
        let bs = (s_bytes[i >> 3] >> (i & 7)) & 1;
        let bk = (k_scalar[i >> 3] >> (i & 7)) & 1;
        let bits = bs | (bk << 1);
        if !started {
            if bits == 0 {
                continue;
            }
            started = true;
            let q = match bits {
                1 => &b_cached,
                2 => &a_cached,
                _ => &ba_cached,
            };
            ed_add_cached(&mut r, q, false);
        } else if bits == 0 {
            ed_double(&mut r, false);
        } else {
            ed_double(&mut r, true);
            let q = match bits {
                1 => &b_cached,
                2 => &a_cached,
                _ => &ba_cached,
            };
            ed_add_cached(&mut r, q, false);
        }
    }
    let check_r = pack_point(&r);

    let mut diff = 0u8;
    for i in 0..32 {
        diff |= check_r[i] ^ sig[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode<const N: usize>(s: &str) -> [u8; N] {
        let b = s.as_bytes();
        assert_eq!(b.len(), N * 2);
        let nib = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("bad hex"),
            }
        };
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = (nib(b[i * 2]) << 4) | nib(b[i * 2 + 1]);
        }
        out
    }

    #[test]
    fn test_sha512_nist_abc() {
        let mut h = Sha512::new();
        h.update(b"abc");
        let digest = h.finalize();
        let expected: [u8; 64] = hex_decode(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        );
        assert_eq!(digest, expected);
    }

    #[test]
    fn test_ed25519_rfc8032_vectors_and_rejections() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let seed1: [u8; 32] =
            hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let pk1: [u8; 32] =
            hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1: [u8; 64] = hex_decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert_eq!(public_key_from_seed(&seed1), pk1);
        assert_eq!(sign(&seed1, b""), sig1);
        assert_eq!(sign_with_pubkey(&seed1, &pk1, b""), sig1);
        assert!(verify(&pk1, b"", &sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        let seed2: [u8; 32] =
            hex_decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk2: [u8; 32] =
            hex_decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig2: [u8; 64] = hex_decode(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        assert_eq!(public_key_from_seed(&seed2), pk2);
        assert_eq!(sign(&seed2, &[0x72]), sig2);
        assert!(verify(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        let seed3: [u8; 32] =
            hex_decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let pk3: [u8; 32] =
            hex_decode("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let sig3: [u8; 64] = hex_decode(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        assert_eq!(public_key_from_seed(&seed3), pk3);
        assert_eq!(sign(&seed3, &[0xaf, 0x82]), sig3);
        assert!(verify(&pk3, &[0xaf, 0x82], &sig3));

        // Rejection tests: flipped bit in msg, sig, pk, and non-canonical S >= L
        assert!(!verify(&pk3, &[0xaf, 0x83], &sig3));
        let mut bad_sig = sig3;
        bad_sig[0] ^= 1;
        assert!(!verify(&pk3, &[0xaf, 0x82], &bad_sig));
        let mut bad_pk = pk3;
        bad_pk[0] ^= 1;
        assert!(!verify(&bad_pk, &[0xaf, 0x82], &sig3));
        let mut non_canon = sig1;
        non_canon[32..64].copy_from_slice(&ORDER_L);
        assert!(!verify(&pk1, b"", &non_canon));
    }
}
