//! Pure fixed-point (`Fix16` + Q8_0) Transformer inference engine.
//!
//! Architecture matches `llm.asm`'s `03-minigpt-train` (pre-norm RMSNorm,
//! split-half RoPE, Causal Multi-Head Attention, SwiGLU MLP, tied embeddings)
//! with row-split Q8_0 weights and Q8_0 activation + KV-cache quantization
//! accelerated by 8086 quarter-squares matmul, quantization, and vector kernels.
//!
//! Compiled both into `GPT.COM` (for `wasm32v1-none` -> 8086) and natively
//! inside host tests to verify bit-exact parity under Unicorn.

#![allow(
    unknown_lints,
    clippy::manual_is_multiple_of,
    clippy::needless_range_loop,
    clippy::too_many_arguments,
    clippy::chunks_exact_to_as_chunks
)]

use wasm86_sdk::fixed::Fix16;

/// Header magic `"GPT8"`.
pub const MAGIC: u32 = 0x3854_5047;
/// Binary format version.
pub const VERSION: u16 = 1;
/// Fixed header size in bytes.
pub const HEADER_SIZE: usize = 64;
/// Weights per Q8_0 quantization block.
pub const BLOCK_SIZE: usize = 32;

/// Maximum model embedding dimension supported by the static scratch buffers.
pub const MAX_DIM: usize = 64;
/// Maximum SwiGLU hidden dimension supported by the static scratch buffers.
pub const MAX_HIDDEN: usize = 256;
/// Maximum sequence / context length.
pub const MAX_SEQ: usize = 128;
/// Maximum vocabulary size (single-byte characters).
pub const MAX_VOCAB: usize = 256;
/// Maximum `head_dim / 2`.
pub const MAX_HALF_HD: usize = 16;
const MAX_H_BLOCKS: usize = MAX_HIDDEN / BLOCK_SIZE;

/// Read-only view of a `.gpt8` binary (far DOS memory on 8086, slice on host).
pub trait Mem {
    fn read_u8(&self, addr: u32) -> u8;
    fn read_u16(&self, addr: u32) -> u16;
    fn read_u32(&self, addr: u32) -> u32 {
        self.read_u16(addr) as u32 | ((self.read_u16(addr + 2) as u32) << 16)
    }
    fn read_bytes(&self, addr: u32, dst: &mut [u8]);
    fn q8_matmul(
        &self,
        w_addr: u32,
        m: usize,
        k: usize,
        xq: &[i8],
        sx_mant: &[u16],
        sx_exp: &[u8],
        out: &mut [Fix16],
    );
}

/// Read/write backing store for the quantized KV cache (DOS `FarBlock` or `Vec`).
pub trait KvStore {
    fn write_bytes(&mut self, addr: u32, data: &[u8]);
    fn read_bytes(&self, addr: u32, dst: &mut [u8]);
    fn dot_i8(&self, addr: u32, x: &[i8]) -> i32;
    fn saxpy_i8(&self, addr: u32, scale: i32, acc: &mut [i32]);
}

/// Parsed `.gpt8` model header.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub vocab: usize,
    pub dim: usize,
    pub hidden_dim: usize,
    pub n_layers: usize,
    pub n_heads: usize,
    pub head_dim: usize,
    pub max_seq: usize,
    pub rms_eps_q16: i32,
    pub off_tok_emb: u32,
    pub off_layers: u32,
    pub layer_stride: u32,
    pub off_final_ln: u32,
    pub total_bytes: u32,
    pub off_rope_freq: u32,
}

impl Config {
    /// Parses and validates a 64-byte `.gpt8` header.
    #[inline(never)]
    pub fn parse_header(hdr: &[u8; HEADER_SIZE]) -> Result<Self, &'static str> {
        let u16_at = |o: usize| u16::from_le_bytes([hdr[o], hdr[o + 1]]);
        let u32_at = |o: usize| u32::from_le_bytes([hdr[o], hdr[o + 1], hdr[o + 2], hdr[o + 3]]);

        let vocab = u16_at(8) as usize;
        let dim = u16_at(10) as usize;
        let hidden_dim = u16_at(12) as usize;
        let n_layers = u16_at(14) as usize;
        let n_heads = u16_at(16) as usize;
        let max_seq = u16_at(18) as usize;
        let ok = u32_at(0) == MAGIC
            && u16_at(4) == VERSION
            && vocab > 0
            && vocab <= MAX_VOCAB
            && dim > 0
            && dim <= MAX_DIM
            && dim % BLOCK_SIZE == 0
            && hidden_dim > 0
            && hidden_dim <= MAX_HIDDEN
            && hidden_dim % BLOCK_SIZE == 0
            && n_layers > 0
            && n_heads > 0
            && dim % n_heads == 0
            && max_seq > 0
            && max_seq <= MAX_SEQ;
        if !ok {
            return Err("bad GPT8 header");
        }
        let head_dim = dim / n_heads;
        if head_dim % 2 != 0 || head_dim > 32 {
            return Err("bad head_dim");
        }
        Ok(Self {
            vocab,
            dim,
            hidden_dim,
            n_layers,
            n_heads,
            head_dim,
            max_seq,
            rms_eps_q16: u32_at(20) as i32,
            off_tok_emb: u32_at(24),
            off_layers: u32_at(28),
            layer_stride: u32_at(32),
            off_final_ln: u32_at(36),
            total_bytes: u32_at(40),
            off_rope_freq: u32_at(44),
        })
    }

    /// Reads the header directly from a [`Mem`] source.
    #[inline(never)]
    pub fn from_mem<M: Mem>(mem: &M) -> Result<Self, &'static str> {
        let mut hdr = [0u8; HEADER_SIZE];
        for i in 0..HEADER_SIZE {
            hdr[i] = mem.read_u8(i as u32);
        }
        Self::parse_header(&hdr)
    }

    /// Exact byte size required for the quantized KV cache.
    pub fn kv_bytes(&self) -> u32 {
        let per_vec = (self.n_heads * (self.head_dim + 4)) as u32;
        (self.n_layers as u32) * (self.max_seq as u32) * per_vec * 2
    }

    #[inline(never)]
    fn kv_pos_stride(&self) -> u32 {
        (self.n_heads * (self.head_dim + 4) * 2) as u32
    }

    #[inline(never)]
    fn kv_slot(&self, layer: usize, pos: usize, is_v: bool, head: usize) -> u32 {
        let head_stride = (self.head_dim + 4) as u32;
        let vec_stride = (self.n_heads as u32) * head_stride;
        ((layer * self.max_seq + pos) as u32) * (vec_stride * 2)
            + if is_v { vec_stride } else { 0 }
            + (head as u32) * head_stride
    }
}

/// Reusable activation buffers and vocab tables (~5.5 KB, all-zero so it stays in BSS).
pub struct State {
    pub id_to_byte: [u8; MAX_VOCAB],
    /// Stores `token_id + 1`, with `0` meaning not in vocabulary (keeps `State` in BSS).
    pub byte_to_id_plus1: [u8; 256],
    pub rope_freq: [u32; MAX_HALF_HD],
    pub x: [Fix16; MAX_DIM],
    pub xb: [Fix16; MAX_DIM],
    pub q: [Fix16; MAX_DIM],
    pub k: [Fix16; MAX_DIM],
    pub v: [Fix16; MAX_DIM],
    pub att: [Fix16; MAX_SEQ],
    pub gate: [Fix16; MAX_HIDDEN],
    pub up: [Fix16; MAX_HIDDEN],
    pub logits: [Fix16; MAX_VOCAB],
    pub xq: [i8; MAX_HIDDEN],
    pub sx_mant: [u16; MAX_H_BLOCKS],
    pub sx_exp: [u8; MAX_H_BLOCKS],
}

impl State {
    /// Zero-initialized state suitable for static BSS storage.
    pub const fn zeroed() -> Self {
        Self {
            id_to_byte: [0; MAX_VOCAB],
            byte_to_id_plus1: [0; 256],
            rope_freq: [0; MAX_HALF_HD],
            x: [Fix16::ZERO; MAX_DIM],
            xb: [Fix16::ZERO; MAX_DIM],
            q: [Fix16::ZERO; MAX_DIM],
            k: [Fix16::ZERO; MAX_DIM],
            v: [Fix16::ZERO; MAX_DIM],
            att: [Fix16::ZERO; MAX_SEQ],
            gate: [Fix16::ZERO; MAX_HIDDEN],
            up: [Fix16::ZERO; MAX_HIDDEN],
            logits: [Fix16::ZERO; MAX_VOCAB],
            xq: [0; MAX_HIDDEN],
            sx_mant: [0; MAX_H_BLOCKS],
            sx_exp: [0; MAX_H_BLOCKS],
        }
    }

    /// Loads vocabulary tables and RoPE turn frequencies from the model.
    #[inline(never)]
    pub fn load_tables<M: Mem>(&mut self, cfg: &Config, mem: &M) {
        self.byte_to_id_plus1 = [0; 256];
        for id in 0..cfg.vocab {
            let b = mem.read_u8((HEADER_SIZE + id) as u32);
            self.id_to_byte[id] = b;
            self.byte_to_id_plus1[b as usize] = (id as u8).wrapping_add(1);
        }
        let half_hd = cfg.head_dim / 2;
        for i in 0..half_hd {
            self.rope_freq[i] = mem.read_u32(cfg.off_rope_freq + (i as u32) * 4);
        }
    }

    /// Encodes a byte into a token ID, if present in the vocabulary.
    pub fn encode_byte(&self, b: u8) -> Option<usize> {
        let p1 = self.byte_to_id_plus1[b as usize];
        (p1 != 0).then_some((p1 - 1) as usize)
    }

    /// Decodes a token ID to its ASCII/CP437 byte.
    pub fn decode_id(&self, id: usize) -> u8 {
        self.id_to_byte[id]
    }
}

/// Fixed-point Q16.16 multiply (dispatches to the 8086 `fix16_mul` intrinsic).
#[inline]
fn fmul(a: Fix16, b: Fix16) -> Fix16 {
    a * b
}

/// Pure 32-bit reciprocal `1.0 / b` for positive `b` (uses 16-bit hardware `DIV`, zero `i64`).
#[inline(never)]
fn inv_pos(b: Fix16) -> Fix16 {
    if b.0 <= 2 {
        return Fix16(i32::MAX);
    }
    let ub = b.0 as u32;
    let s = (32 - ub.leading_zeros()).saturating_sub(15);
    let d = ub >> s; // 1..=32767 -> hits 8086 16-bit hardware DIV fast path
    let q = (1u32 << 30) / d;
    if s <= 2 {
        let lsh = 2 - s;
        if q > (i32::MAX as u32) >> lsh {
            Fix16(i32::MAX)
        } else {
            Fix16((q << lsh) as i32)
        }
    } else {
        Fix16((q >> (s - 2)) as i32)
    }
}

/// Exact 32-bit `floor((a * k) / 2^r)` for signed `a` and unsigned `k <= 65535`,
/// avoiding 64-bit multiplies in hot 8086 inner loops.
#[inline(never)]
fn mul_shr_u16(a: i32, k: u32, r: i32) -> i32 {
    let hi = a >> 16;
    let hi_k = match hi {
        0 => 0,
        -1 => -(k as i32),
        1 => k as i32,
        _ => hi.wrapping_mul(k as i32),
    };
    let lo_k = ((a as u32) & 0xFFFF) * k;
    if r >= 16 {
        let s = (r - 16) as u32;
        if s >= 31 {
            0
        } else {
            hi_k.wrapping_add((lo_k >> 16) as i32) >> s
        }
    } else if r >= 0 {
        let rsh = r as u32;
        (hi_k << (16 - rsh)).wrapping_add((lo_k >> rsh) as i32)
    } else {
        ((hi_k << 16).wrapping_add(lo_k as i32)) << (-r) as u32
    }
}

/// Quantizes `src[0..len]` (`Fix16`) to symmetric `i8` in `[-127, 127]` and
/// returns `(mant, exp)` such that `scale = max_abs / 127.0 ~= mant / 2^exp`.
#[inline(never)]
fn quantize_slice(src: &[Fix16], dst: &mut [i8]) -> (u16, u8) {
    #[cfg(target_arch = "wasm32")]
    {
        // SAFETY: `Fix16` is `#[repr(transparent)]` over `i32`.
        let raw = unsafe { core::slice::from_raw_parts(src.as_ptr() as *const i32, src.len()) };
        wasm86_sdk::far::q8_quantize(raw, dst)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let n = src.len();
        let mut amax = 0u32;
        for i in 0..n {
            let a = src[i].0.unsigned_abs();
            if a > amax {
                amax = a;
            }
        }
        if amax == 0 {
            for i in 0..n {
                dst[i] = 0;
            }
            return (0, 20);
        }
        let lz = amax.leading_zeros();
        let shift = 21i32 - lz as i32;
        let amax_s = if shift >= 0 { amax >> (shift as u32) } else { amax << ((-shift) as u32) };
        let inv = (((127u32 << 16) + (amax_s >> 1)) / amax_s) as i32;

        for i in 0..n {
            let v = if shift >= 0 { src[i].0 >> (shift as u32) } else { src[i].0 << ((-shift) as u32) };
            let prod = v * inv;
            let q = if prod >= 0 { (prod + 32_768) >> 16 } else { -((-prod + 32_768) >> 16) };
            dst[i] = q.clamp(-127, 127) as i8;
        }

        let lsh = lz.min(16);
        let mut v = (amax << lsh) / 127;
        let mut exp = (16 + lsh) as u8;
        while v > 0xFFFF {
            v >>= 1;
            exp -= 1;
        }
        (v as u16, exp)
    }
}

/// Quantizes `src[0..len]` in 32-element Q8_0 blocks into `st.xq`/`sx_mant`/`sx_exp`.
#[inline(never)]
fn quantize_blocks(src: &[Fix16], xq: &mut [i8], sx_mant: &mut [u16], sx_exp: &mut [u8], len: usize) {
    let mut off = 0;
    let mut b = 0;
    while off < len {
        let (m, e) = quantize_slice(&src[off..off + BLOCK_SIZE], &mut xq[off..off + BLOCK_SIZE]);
        sx_mant[b] = m;
        sx_exp[b] = e;
        off += BLOCK_SIZE;
        b += 1;
    }
}

/// Row-split Q8_0 matrix-vector multiply: `out[0..m] = W[m, k] * x` using
/// quantized activations already stored in `st.xq`/`sx_mant`/`sx_exp`.
#[inline(never)]
fn matmul_q8<M: Mem>(mem: &M, w_addr: u32, m: usize, k: usize, st: &mut State, out_kind: u8) {
    let nb = k / BLOCK_SIZE;
    let out = match out_kind {
        0 => &mut st.q[..m],
        1 => &mut st.k[..m],
        2 => &mut st.v[..m],
        3 => &mut st.gate[..m],
        4 => &mut st.up[..m],
        _ => &mut st.logits[..m],
    };
    mem.q8_matmul(w_addr, m, k, &st.xq[..k], &st.sx_mant[..nb], &st.sx_exp[..nb], out);
}

/// Dequantizes row `row` of a row-split Q8_0 matrix into `out[0..k]` (`Fix16`).
#[inline(never)]
fn dequant_row_q8<M: Mem>(mem: &M, w_addr: u32, row: usize, k: usize, out: &mut [Fix16]) {
    let nb = k / BLOCK_SIZE;
    let row_len = k + nb * 2;
    let row_addr = w_addr + (row as u32) * (row_len as u32);
    let mut row_buf = [0u8; MAX_DIM + 4];
    mem.read_bytes(row_addr, &mut row_buf[..row_len]);
    for b in 0..nb {
        let so = k + b * 2;
        let sw = u16::from_le_bytes([row_buf[so], row_buf[so + 1]]) as i32;
        let off = b * BLOCK_SIZE;
        for i in 0..BLOCK_SIZE {
            let q = row_buf[off + i] as i8 as i32;
            out[off + i] = Fix16((q * sw) >> 4);
        }
    }
}

/// RMSNorm with Q4.12 1D weights stored at `norm_addr`.
#[inline(never)]
fn rmsnorm<M: Mem>(mem: &M, norm_addr: u32, x: &[Fix16], out: &mut [Fix16], d: usize, eps_q16: i32) {
    let mut amax = 0u32;
    for &xi in &x[..d] {
        let a = xi.0.unsigned_abs();
        if a > amax {
            amax = a;
        }
    }
    let pre_shift = if amax < (1 << 16) {
        4u32
    } else if amax < (16 << 16) {
        8u32
    } else {
        11u32
    };
    let mut ss = 0u32;
    for &xi in &x[..d] {
        let a = xi.0.unsigned_abs() >> pre_shift;
        ss += a * a;
    }
    let avg = if d == 32 {
        ss >> 5
    } else if d == 64 {
        ss >> 6
    } else {
        ss / d as u32
    };
    let mean_sq = match pre_shift {
        4 => (avg >> 8) as i32,
        8 => avg as i32,
        _ => (avg << 6) as i32,
    };
    let rms = Fix16(mean_sq.saturating_add(eps_q16)).sqrt();
    let inv_rms = if rms.0 > 0 { inv_pos(rms) } else { Fix16::ONE };

    let mut wbuf = [0u8; MAX_DIM * 2];
    mem.read_bytes(norm_addr, &mut wbuf[..d * 2]);
    for ((&xi, o), wc) in x[..d].iter().zip(out[..d].iter_mut()).zip(wbuf[..d * 2].chunks_exact(2)) {
        let w = i16::from_le_bytes([wc[0], wc[1]]) as i32;
        *o = fmul(fmul(xi, inv_rms), Fix16(w << 4));
    }
}

/// Applies split-half RoPE in place to `vec[0..n_heads * head_dim]`.
#[inline(never)]
fn apply_rope(vec: &mut [Fix16], n_heads: usize, head_dim: usize, pos: usize, rope_freq: &[u32]) {
    let half = head_dim / 2;
    for i in 0..half {
        let angle = (((pos as u32).wrapping_mul(rope_freq[i])) >> 8) as u16;
        let c = Fix16::cos_u16(angle);
        let s = Fix16::sin_u16(angle);
        for h in 0..n_heads {
            let base = h * head_dim + i;
            let x1 = vec[base];
            let x2 = vec[base + half];
            vec[base] = fmul(x1, c) - fmul(x2, s);
            vec[base + half] = fmul(x2, c) + fmul(x1, s);
        }
    }
}

/// In-place numerically stable softmax over `scores[0..len]`.
#[inline(never)]
fn softmax(scores: &mut [Fix16], len: usize) {
    let s = &mut scores[..len];
    let mut max_v = s[0];
    for &v in &s[1..] {
        if v > max_v {
            max_v = v;
        }
    }
    let mut sum = 0i32;
    for v in s.iter_mut() {
        let diff = v.0 - max_v.0;
        let e = if diff == 0 {
            Fix16::ONE
        } else if diff <= -726_817 {
            Fix16::ZERO
        } else {
            Fix16(diff).exp()
        };
        *v = e;
        sum += e.0;
    }
    if sum > 0 {
        let inv_sum = inv_pos(Fix16(sum));
        for v in s.iter_mut() {
            if v.0 != 0 {
                *v = fmul(*v, inv_sum);
            }
        }
    }
}

/// SwiGLU elementwise activation: `gate[i] = silu(gate[i]) * up[i]`.
#[inline(never)]
fn silu_mul(gate: &mut [Fix16], up: &[Fix16], len: usize) {
    for (g, &u) in gate[..len].iter_mut().zip(&up[..len]) {
        let x = *g;
        let silu = if x.0 <= -720_000 {
            Fix16::ZERO
        } else if x.0 >= 720_000 {
            x
        } else {
            let denom = Fix16::ONE.0.saturating_add((-x).exp().0);
            fmul(x, inv_pos(Fix16(denom)))
        };
        *g = fmul(silu, u);
    }
}

/// Residual add: `dst[i] += src[i]` for `0..len`.
#[inline(never)]
fn vec_add(dst: &mut [Fix16], src: &[Fix16], len: usize) {
    for (d, &s) in dst[..len].iter_mut().zip(&src[..len]) {
        *d = *d + s;
    }
}

/// Stores one head vector (`head_dim` elements) into the quantized KV cache.
#[inline(never)]
fn store_kv_head<K: KvStore>(kv: &mut K, slot: u32, vec: &[Fix16]) {
    let hd = vec.len();
    let mut raw = [0u8; 36];
    // SAFETY: `i8` and `u8` have identical size and alignment and all bit patterns are valid.
    let qbuf = unsafe { core::slice::from_raw_parts_mut(raw.as_mut_ptr() as *mut i8, hd) };
    let (mant, exp) = quantize_slice(vec, qbuf);
    raw[hd] = mant as u8;
    raw[hd + 1] = (mant >> 8) as u8;
    raw[hd + 2] = exp;
    kv.write_bytes(slot, &raw[..hd + 4]);
}

/// Runs Causal Multi-Head Attention for one layer and position, writing into `st.xb`.
#[inline(never)]
fn attend_layer<K: KvStore>(cfg: &Config, kv: &mut K, st: &mut State, layer: usize, pos: usize) {
    let hd = cfg.head_dim;
    let inv_sqrt_hd = inv_pos(Fix16::from_int(hd as i32).sqrt());
    let pos_stride = cfg.kv_pos_stride();
    let mut acc = [0i32; 32];

    for h in 0..cfg.n_heads {
        let h_off = h * hd;
        let k_base = cfg.kv_slot(layer, 0, false, h);
        let v_base = cfg.kv_slot(layer, 0, true, h);
        let pos_off = (pos as u32) * pos_stride;
        store_kv_head(kv, k_base + pos_off, &st.k[h_off..h_off + hd]);
        store_kv_head(kv, v_base + pos_off, &st.v[h_off..h_off + hd]);

        // Quantize Q and fold 1/sqrt(head_dim) directly into the scalar mantissa.
        let (qm_raw, qe) = quantize_slice(&st.q[h_off..h_off + hd], &mut st.xq[..hd]);
        let qm = fmul(Fix16(qm_raw as i32), inv_sqrt_hd).0 as u32;

        let n_pos = pos + 1;
        let mut hdr = [0u8; 4];
        let mut k_slot = k_base;
        for att_slot in &mut st.att[..n_pos] {
            kv.read_bytes(k_slot + hd as u32, &mut hdr);
            let km = u16::from_le_bytes([hdr[0], hdr[1]]) as u32;
            let score = if qm != 0 && km != 0 {
                let ke = hdr[2] as i32;
                let dot = kv.dot_i8(k_slot, &st.xq[..hd]);
                mul_shr_u16(dot, (km * qm) >> 16, ke + (qe as i32) - 32)
            } else {
                0
            };
            *att_slot = Fix16(score);
            k_slot += pos_stride;
        }

        softmax(&mut st.att, n_pos);

        for a in &mut acc[..hd] {
            *a = 0;
        }
        let mut v_slot = v_base;
        for &p in &st.att[..n_pos] {
            let prob = p.0;
            if prob > 0 {
                kv.read_bytes(v_slot + hd as u32, &mut hdr);
                let vm = u16::from_le_bytes([hdr[0], hdr[1]]) as u32;
                if vm != 0 {
                    let ve = hdr[2] as i32;
                    let w_q22 = mul_shr_u16(prob, vm, ve - 6);
                    if w_q22 != 0 {
                        kv.saxpy_i8(v_slot, w_q22, &mut acc[..hd]);
                    }
                }
            }
            v_slot += pos_stride;
        }
        for (dst, &a) in st.xb[h_off..h_off + hd].iter_mut().zip(&acc[..hd]) {
            *dst = Fix16(a >> 6);
        }
    }
}

/// Runs one autoregressive Transformer forward step at `pos`, writing raw
/// logits into `st.logits[0..cfg.vocab]` when `compute_logits` is true.
#[inline(never)]
pub fn forward<M: Mem, K: KvStore>(
    cfg: &Config,
    mem: &M,
    kv: &mut K,
    st: &mut State,
    token: usize,
    pos: usize,
    compute_logits: bool,
) {
    let d = cfg.dim;
    let ff = cfg.hidden_dim;
    let d_row = (d + (d / BLOCK_SIZE) * 2) as u32;

    dequant_row_q8(mem, cfg.off_tok_emb, token, d, &mut st.x);

    for layer in 0..cfg.n_layers {
        let mut p = cfg.off_layers + (layer as u32) * cfg.layer_stride;
        let ln1 = p;
        p += (d * 2) as u32;
        let wq = p;
        let wk = p + (d as u32) * d_row;
        let wv = p + (2 * d as u32) * d_row;
        p += (3 * d as u32) * d_row;
        let wo = p;
        p += (d as u32) * d_row;
        let ln2 = p;
        p += (d * 2) as u32;
        let wgate = p;
        let wup = p + (ff as u32) * d_row;
        p += (2 * ff as u32) * d_row;
        let wdown = p;

        rmsnorm(mem, ln1, &st.x, &mut st.xb, d, cfg.rms_eps_q16);
        quantize_blocks(&st.xb, &mut st.xq, &mut st.sx_mant, &mut st.sx_exp, d);
        matmul_q8(mem, wq, d, d, st, 0);
        matmul_q8(mem, wk, d, d, st, 1);
        matmul_q8(mem, wv, d, d, st, 2);

        apply_rope(&mut st.q, cfg.n_heads, cfg.head_dim, pos, &st.rope_freq);
        apply_rope(&mut st.k, cfg.n_heads, cfg.head_dim, pos, &st.rope_freq);
        attend_layer(cfg, kv, st, layer, pos);

        quantize_blocks(&st.xb, &mut st.xq, &mut st.sx_mant, &mut st.sx_exp, d);
        matmul_q8(mem, wo, d, d, st, 0);
        vec_add(&mut st.x, &st.q, d);

        rmsnorm(mem, ln2, &st.x, &mut st.xb, d, cfg.rms_eps_q16);
        quantize_blocks(&st.xb, &mut st.xq, &mut st.sx_mant, &mut st.sx_exp, d);
        matmul_q8(mem, wgate, ff, d, st, 3);
        matmul_q8(mem, wup, ff, d, st, 4);
        silu_mul(&mut st.gate, &st.up, ff);

        quantize_blocks(&st.gate, &mut st.xq, &mut st.sx_mant, &mut st.sx_exp, ff);
        matmul_q8(mem, wdown, d, ff, st, 0);
        vec_add(&mut st.x, &st.q, d);
    }

    if compute_logits {
        rmsnorm(mem, cfg.off_final_ln, &st.x, &mut st.xb, d, cfg.rms_eps_q16);
        quantize_blocks(&st.xb, &mut st.xq, &mut st.sx_mant, &mut st.sx_exp, d);
        matmul_q8(mem, cfg.off_tok_emb, cfg.vocab, d, st, 5);
    }
}

/// Samples the next token ID from `logits[0..vocab]`.
///
/// `temp == Fix16::ZERO` selects greedy argmax; otherwise applies temperature
/// scaling, softmax, min-p (`0.0625 * max_p`) truncation, and xorshift32 sampling.
#[inline(never)]
pub fn sample(logits: &mut [Fix16], vocab: usize, temp: Fix16, rng: &mut u32) -> usize {
    if temp.0 <= 0 {
        let mut best_i = 0;
        let mut best_v = logits[0];
        for i in 1..vocab {
            if logits[i] > best_v {
                best_v = logits[i];
                best_i = i;
            }
        }
        return best_i;
    }

    let inv_t = inv_pos(temp);
    for i in 0..vocab {
        logits[i] = fmul(logits[i], inv_t);
    }
    softmax(logits, vocab);

    // Min-p truncation (keep probabilities >= max_p / 16) suppresses tail noise cleanly.
    let mut max_p = 0i32;
    for i in 0..vocab {
        if logits[i].0 > max_p {
            max_p = logits[i].0;
        }
    }
    let cutoff = max_p >> 4;
    let mut total = 0u32;
    for i in 0..vocab {
        let p = logits[i].0;
        if p < cutoff {
            logits[i] = Fix16::ZERO;
        } else {
            total = total.saturating_add(p as u32);
        }
    }
    if total == 0 {
        return 0;
    }

    let mut x = if *rng == 0 { 0x1234_5678 } else { *rng };
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *rng = x;
    let target = x % total;
    let mut cdf = 0u32;
    for i in 0..vocab {
        cdf += logits[i].0 as u32;
        if target < cdf {
            return i;
        }
    }
    vocab - 1
}
