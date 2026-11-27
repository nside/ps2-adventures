//! Pure fixed-point (`Fix16`) on-device neural character language model.
//!
//! Architecture: Bengio-style (2003) context-window neural language model with
//! a non-linear `HardTanh` hidden layer and direct context skip projections:
//!
//!   z1[h]     = b1[h] + sum_{c=0..CTX} W1[c][ctx[c]][h]
//!   a1[h]     = clamp(z1[h], -1.0, +1.0)
//!   logits[v] = b2[v] + W_s1[ctx[3]][v] + W_s2[ctx[2]][v] + sum_h W2[h][v] * a1[h]
//!   probs     = softmax(logits)
//!   loss      = -ln(probs[target])
//!
//! Forward pass, cross-entropy loss (`-Fix16::ln(prob)`), exact analytical
//! backpropagation, and sparse-row SGD with momentum (`beta = 0.75`) run in
//! pure Q16.16 `Fix16` with zero floating point. All trainable buffers reside
//! in static BSS and add zero bytes to `TRAIN86.COM`.

#![allow(unknown_lints, clippy::manual_is_multiple_of, clippy::needless_range_loop)]

use wasm86_sdk::fixed::Fix16;

/// Micro-corpus of iconic Shakespeare and IBM PS/2 lines (102 bytes, 26 unique chars).
pub const CORPUS: &[u8] = concat!(
    "to be or not to be that is the question\n",
    "romeo wherefore art thou romeo\n",
    "ibm ps2 model 25 alive on 8086\n",
)
.as_bytes();

/// Corpus length in characters (`102`).
pub const CORPUS_LEN: usize = CORPUS.len();
/// Context window length (previous 4 characters predict the next character).
pub const CTX: usize = 4;
/// Hidden layer width.
pub const HIDDEN: usize = 4;
/// Output vocabulary size (all 26 unique characters in [`CORPUS`]).
pub const VOCAB: usize = 26;
/// Training examples per mini-batch step (power of 2 for exact shift averaging).
pub const BATCH_SIZE: usize = 8;
/// Coprime stride across `CORPUS_LEN = 102` (`gcd(29, 102) == 1`).
const CORPUS_STRIDE: usize = 29;

/// Sorted vocabulary of the 26 unique characters present in [`CORPUS`].
pub const VOCAB_CHARS: [u8; VOCAB] = *b"\n 02568abdefhilmnopqrstuvw";

/// `ln(26) = 3.2581` in Q16.16 — uniform random baseline cross-entropy.
pub const BASELINE_LOSS: Fix16 = Fix16(213_523);

/// Total trainable `Fix16` parameters (`4*26*4 + 26*26*2 + 4 + 4*26 + 26 = 1,902`).
pub const N_PARAMS: usize = CTX * VOCAB * HIDDEN + 2 * VOCAB * VOCAB + HIDDEN + HIDDEN * VOCAB + VOCAB;

/// Typed parameter bundle (exact same layout for weights, gradients, and velocity).
pub struct Weights {
    pub w1: [[[Fix16; HIDDEN]; VOCAB]; CTX],
    pub w_s1: [[Fix16; VOCAB]; VOCAB],
    pub w_s2: [[Fix16; VOCAB]; VOCAB],
    pub b1: [Fix16; HIDDEN],
    pub w2: [[Fix16; VOCAB]; HIDDEN],
    pub b2: [Fix16; VOCAB],
}

impl Weights {
    pub const fn zeroed() -> Self {
        Self {
            w1: [[[Fix16::ZERO; HIDDEN]; VOCAB]; CTX],
            w_s1: [[Fix16::ZERO; VOCAB]; VOCAB],
            w_s2: [[Fix16::ZERO; VOCAB]; VOCAB],
            b1: [Fix16::ZERO; HIDDEN],
            w2: [[Fix16::ZERO; VOCAB]; HIDDEN],
            b2: [Fix16::ZERO; VOCAB],
        }
    }

    #[inline(never)]
    fn clear(&mut self) {
        // SAFETY: `Weights` is plain `Fix16` (`i32`) arrays where all-zero is valid.
        unsafe { core::ptr::write_bytes(self as *mut Self, 0, 1) }
    }
}

/// Complete trainer state (~23 KB, all-zero so it stays in BSS).
pub struct Trainer {
    pub w: Weights,
    pub g: Weights,
    pub v: Weights,
    pub corpus_ids: [u8; CORPUS_LEN],
    pub step: u32,
    pub cursor: usize,
    pub last_batch_loss: Fix16,
    pub ema_loss: Fix16,
    pub min_loss: Fix16,
    pub init_loss: Fix16,
    pub rng: u32,
}

impl Trainer {
    /// Zero-initialized trainer state suitable for static BSS storage.
    pub const fn zeroed() -> Self {
        Self {
            w: Weights::zeroed(),
            g: Weights::zeroed(),
            v: Weights::zeroed(),
            corpus_ids: [0; CORPUS_LEN],
            step: 0,
            cursor: 0,
            last_batch_loss: Fix16::ZERO,
            ema_loss: Fix16::ZERO,
            min_loss: Fix16::ZERO,
            init_loss: Fix16::ZERO,
            rng: 0,
        }
    }

    /// Initializes weights deterministically with xorshift32 and encodes [`CORPUS`].
    #[inline(never)]
    pub fn init(&mut self, seed: u32) {
        self.rng = if seed == 0 { 0x1357_9BDF } else { seed };
        self.step = 0;
        self.cursor = 0;
        self.last_batch_loss = BASELINE_LOSS;
        self.ema_loss = BASELINE_LOSS;
        self.min_loss = BASELINE_LOSS;
        self.init_loss = BASELINE_LOSS;

        for (dst, &b) in self.corpus_ids.iter_mut().zip(CORPUS.iter()) {
            *dst = encode_byte(b);
        }
        self.w.clear();
        self.g.clear();
        self.v.clear();

        // Small xorshift32 random init on W1 and W2; skip weights and biases start at 0.
        for c in 0..CTX {
            for tok in 0..VOCAB {
                fill_rand(&mut self.w.w1[c][tok], &mut self.rng, 12_000);
            }
        }
        for h in 0..HIDDEN {
            fill_rand(&mut self.w.w2[h], &mut self.rng, 12_000);
        }
    }

    /// Runs one training step over [`BATCH_SIZE`] examples: exact forward pass,
    /// exact cross-entropy loss (`-Fix16::ln(prob)`), exact analytical backprop,
    /// and bitmask-sparse SGD with momentum (`beta = 0.75`).
    #[inline(never)]
    pub fn train_step(&mut self) -> Fix16 {
        let mut loss_sum: i32 = 0;
        let mut ctx = [0usize; CTX];
        let mut z1 = [Fix16::ZERO; HIDDEN];
        let mut a1 = [Fix16::ZERO; HIDDEN];
        let mut logits = [Fix16::ZERO; VOCAB];
        let mut mask_w1 = [0u32; CTX];
        let mut mask_s1 = 0u32;
        let mut mask_s2 = 0u32;

        for _ in 0..BATCH_SIZE {
            let pos = self.cursor;
            self.cursor += CORPUS_STRIDE;
            if self.cursor >= CORPUS_LEN {
                self.cursor -= CORPUS_LEN;
            }
            fill_ctx(&self.corpus_ids, pos, &mut ctx);
            let tgt = self.corpus_ids[pos] as usize;

            // --- Forward pass ---
            forward_logits(&self.w, &ctx, &mut z1, &mut a1, &mut logits);
            softmax(&mut logits);

            // Exact cross-entropy loss: -ln(max(probs[tgt], 1/65536)).
            loss_sum = loss_sum.saturating_add(neg_ln_prob(logits[tgt]));

            // --- Exact analytical backpropagation ---
            // dlogits[v] = probs[v] - 1_{v == tgt}
            logits[tgt] = Fix16(logits[tgt].0 - Fix16::ONE.0);

            let t1 = ctx[CTX - 1];
            let t2 = ctx[CTX - 2];
            mask_s1 |= 1u32 << t1;
            mask_s2 |= 1u32 << t2;

            add_vocab(&mut self.g.b2, &logits);
            add_vocab(&mut self.g.w_s1[t1], &logits);
            add_vocab(&mut self.g.w_s2[t2], &logits);

            for h in 0..HIDDEN {
                let da = backprop_w2_col(&logits, &self.w.w2[h], &mut self.g.w2[h], a1[h], z1[h]);
                if da != 0 {
                    self.g.b1[h] = Fix16(self.g.b1[h].0 + da);
                    for c in 0..CTX {
                        let tok = ctx[c];
                        mask_w1[c] |= 1u32 << tok;
                        self.g.w1[c][tok][h] = Fix16(self.g.w1[c][tok][h].0 + da);
                    }
                }
            }
        }

        // --- Bitmask-sparse SGD with momentum (beta = 0.75, exact dyadic Fix16) ---
        self.step = self.step.wrapping_add(1);
        let decay: u32 = if self.step > 65 {
            2
        } else if self.step > 30 {
            1
        } else {
            0
        };

        let sp_shift = 1 + decay;
        for c in 0..CTX {
            update_masked_h(&mut self.w.w1[c], &mut self.g.w1[c], &mut self.v.w1[c], mask_w1[c], sp_shift);
        }
        update_masked_v(&mut self.w.w_s1, &mut self.g.w_s1, &mut self.v.w_s1, mask_s1, sp_shift);
        update_masked_v(&mut self.w.w_s2, &mut self.g.w_s2, &mut self.v.w_s2, mask_s2, sp_shift);

        let dn_shift = 4 + decay;
        sgd_slice(&mut self.w.b1, &mut self.g.b1, &mut self.v.b1, dn_shift);
        for h in 0..HIDDEN {
            sgd_slice(&mut self.w.w2[h], &mut self.g.w2[h], &mut self.v.w2[h], dn_shift);
        }
        sgd_slice(&mut self.w.b2, &mut self.g.b2, &mut self.v.b2, 5 + decay);

        // BATCH_SIZE == 8 -> exact mean via >> 3.
        let batch_loss = Fix16(loss_sum >> 3);
        self.last_batch_loss = batch_loss;
        if self.step == 1 {
            self.init_loss = batch_loss;
            self.ema_loss = batch_loss;
            self.min_loss = batch_loss;
        } else {
            let e = self.ema_loss.0;
            self.ema_loss = Fix16(e - (e >> 2) + (batch_loss.0 >> 2));
            if self.ema_loss < self.min_loss {
                self.min_loss = self.ema_loss;
            }
        }
        self.ema_loss
    }

    /// Generates `out.len()` characters by autoregressive sampling from the
    /// trained model (`temp_shift`: `1` = temp 0.5, `2` = temp 0.25).
    #[inline(never)]
    pub fn generate(&self, out: &mut [u8], seed_offset: usize, temp_shift: u32, rng: &mut u32) {
        let start_pos = match seed_offset % 3 {
            0 => 0,
            1 => 40,
            _ => 71,
        };
        let mut ctx = [0usize; CTX];
        fill_ctx(&self.corpus_ids, start_pos, &mut ctx);

        let mut z1 = [Fix16::ZERO; HIDDEN];
        let mut a1 = [Fix16::ZERO; HIDDEN];
        let mut logits = [Fix16::ZERO; VOCAB];

        for slot in out.iter_mut() {
            forward_logits(&self.w, &ctx, &mut z1, &mut a1, &mut logits);
            if temp_shift > 0 {
                for l in logits.iter_mut() {
                    let clamped = l.0.clamp(-(1 << 24), 1 << 24);
                    *l = Fix16(clamped << temp_shift);
                }
            }
            let next = sample_probs(&mut logits, rng);
            *slot = VOCAB_CHARS[next];
            ctx[0] = ctx[1];
            ctx[1] = ctx[2];
            ctx[2] = ctx[3];
            ctx[3] = next;
        }
    }
}

#[inline(never)]
fn fill_ctx(ids: &[u8; CORPUS_LEN], pos: usize, ctx: &mut [usize; CTX]) {
    let mut p = if pos >= CTX { pos - CTX } else { pos + CORPUS_LEN - CTX };
    for slot in ctx.iter_mut() {
        *slot = ids[p] as usize;
        p += 1;
        if p >= CORPUS_LEN {
            p = 0;
        }
    }
}

#[inline(never)]
fn neg_ln_prob(p: Fix16) -> i32 {
    let clamped = if p.0 > 1 { p } else { Fix16(1) };
    (-clamped.ln()).0
}

fn encode_byte(b: u8) -> u8 {
    for (i, &vc) in VOCAB_CHARS.iter().enumerate() {
        if vc == b {
            return i as u8;
        }
    }
    0
}

#[inline]
pub fn xorshift32(state: &mut u32) -> u32 {
    let mut x = if *state == 0 { 0x1234_5678 } else { *state };
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    x
}

#[inline(never)]
fn fill_rand(dst: &mut [Fix16], rng: &mut u32, scale: i32) {
    for slot in dst.iter_mut() {
        let r = ((xorshift32(rng) & 0xFFFF) as i32) - 32_768;
        *slot = Fix16((r * scale) >> 15);
    }
}

#[inline(never)]
fn add_vocab(dst: &mut [Fix16; VOCAB], src: &[Fix16; VOCAB]) {
    for i in 0..VOCAB {
        dst[i] = Fix16(dst[i].0 + src[i].0);
    }
}

#[inline(never)]
fn sub_vocab(dst: &mut [Fix16; VOCAB], src: &[Fix16; VOCAB]) {
    for i in 0..VOCAB {
        dst[i] = Fix16(dst[i].0 - src[i].0);
    }
}

#[inline(never)]
fn axpy_vocab(dst: &mut [Fix16; VOCAB], src: &[Fix16; VOCAB], scale: Fix16) {
    for i in 0..VOCAB {
        dst[i] = Fix16(dst[i].0 + (src[i] * scale).0);
    }
}

#[inline(never)]
fn backprop_w2_col(
    dlogits: &[Fix16; VOCAB],
    w2: &[Fix16; VOCAB],
    gw2: &mut [Fix16; VOCAB],
    ah: Fix16,
    zh: Fix16,
) -> i32 {
    if zh.0 >= Fix16::ONE.0 {
        add_vocab(gw2, dlogits);
        return 0;
    }
    if zh.0 <= -Fix16::ONE.0 {
        sub_vocab(gw2, dlogits);
        return 0;
    }
    let mut da = 0i32;
    let nonzero_a = ah.0 != 0;
    for v in 0..VOCAB {
        let dl = dlogits[v];
        if dl.0 != 0 {
            da = da.wrapping_add((dl * w2[v]).0);
            if nonzero_a {
                gw2[v] = Fix16(gw2[v].0 + (dl * ah).0);
            }
        }
    }
    da
}

#[inline(never)]
fn sgd_slice(params: &mut [Fix16], grads: &mut [Fix16], vel: &mut [Fix16], lr_shift: u32) {
    for ((w, g), v) in params.iter_mut().zip(grads.iter_mut()).zip(vel.iter_mut()) {
        let gi = g.0;
        let vp = v.0;
        *g = Fix16::ZERO;
        let vn = vp - (vp >> 2) + (gi >> lr_shift);
        *v = Fix16(vn);
        *w = Fix16(w.0 - vn);
    }
}

#[inline(never)]
fn update_masked_h(
    w: &mut [[Fix16; HIDDEN]; VOCAB],
    g: &mut [[Fix16; HIDDEN]; VOCAB],
    v: &mut [[Fix16; HIDDEN]; VOCAB],
    mask: u32,
    lr_shift: u32,
) {
    let mut bit = 1u32;
    for tok in 0..VOCAB {
        if (mask & bit) != 0 {
            sgd_slice(&mut w[tok], &mut g[tok], &mut v[tok], lr_shift);
        }
        bit <<= 1;
    }
}

#[inline(never)]
fn update_masked_v(
    w: &mut [[Fix16; VOCAB]; VOCAB],
    g: &mut [[Fix16; VOCAB]; VOCAB],
    v: &mut [[Fix16; VOCAB]; VOCAB],
    mask: u32,
    lr_shift: u32,
) {
    let mut bit = 1u32;
    for tok in 0..VOCAB {
        if (mask & bit) != 0 {
            sgd_slice(&mut w[tok], &mut g[tok], &mut v[tok], lr_shift);
        }
        bit <<= 1;
    }
}

/// Pure 32-bit reciprocal `1.0 / b` for positive `b` (hits 8086 16-bit hardware DIV).
#[inline(never)]
fn inv_pos(b: Fix16) -> Fix16 {
    if b.0 <= 2 {
        return Fix16(i32::MAX);
    }
    let ub = b.0 as u32;
    let s = (32 - ub.leading_zeros()).saturating_sub(15);
    let d = ub >> s;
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

/// 64-entry LUT of `round(2^(i/64) * 65536)` for zero-multiply `exp_neg`.
#[rustfmt::skip]
const EXP2_64: [u16; 64] = [
    32768, 33125, 33486, 33850, 34219, 34591, 34968, 35349,
    35734, 36123, 36516, 36914, 37316, 37722, 38133, 38548,
    38968, 39392, 39821, 40255, 40693, 41136, 41584, 42037,
    42495, 42958, 43425, 43898, 44376, 44859, 45348, 45842,
    46341, 46846, 47356, 47871, 48393, 48920, 49452, 49991,
    50535, 51085, 51642, 52204, 52773, 53347, 53928, 54515,
    55109, 55709, 56316, 56929, 57549, 58176, 58809, 59449,
    60097, 60751, 61413, 62081, 62757, 63441, 64132, 64830,
];

/// Zero-multiply pure-`Fix16` `e^x` for `x <= 0` using shift-add `log2(e)` + LUT.
#[inline(never)]
fn exp_neg(x: i32) -> Fix16 {
    if x >= 0 {
        return Fix16::ONE;
    }
    if x <= -458_752 {
        return Fix16::ZERO;
    }
    let y = x + (x >> 2) + (x >> 3) + (x >> 4) + (x >> 8) + (x >> 9);
    let k = (-(y >> 16)) as u32;
    if k >= 16 {
        return Fix16::ZERO;
    }
    let idx = ((y & 0xFFFF) >> 10) as usize;
    let m = (EXP2_64[idx] as u32) << 1;
    Fix16((m >> k) as i32)
}

/// Computes `z1`, `a1 = hard_tanh(z1)`, and raw `logits` for context `ctx`.
#[inline(never)]
fn forward_logits(
    w: &Weights,
    ctx: &[usize; CTX],
    z1: &mut [Fix16; HIDDEN],
    a1: &mut [Fix16; HIDDEN],
    logits: &mut [Fix16; VOCAB],
) {
    let w1_0 = &w.w1[0][ctx[0]];
    let w1_1 = &w.w1[1][ctx[1]];
    let w1_2 = &w.w1[2][ctx[2]];
    let w1_3 = &w.w1[3][ctx[3]];
    for h in 0..HIDDEN {
        let z = w.b1[h].0 + w1_0[h].0 + w1_1[h].0 + w1_2[h].0 + w1_3[h].0;
        z1[h] = Fix16(z);
        a1[h] = Fix16(z.clamp(-Fix16::ONE.0, Fix16::ONE.0));
    }

    let s1 = &w.w_s1[ctx[CTX - 1]];
    let s2 = &w.w_s2[ctx[CTX - 2]];
    for v in 0..VOCAB {
        logits[v] = Fix16(w.b2[v].0 + s1[v].0 + s2[v].0);
    }

    for h in 0..HIDDEN {
        let ah = a1[h];
        let col = &w.w2[h];
        if ah.0 == Fix16::ONE.0 {
            add_vocab(logits, col);
        } else if ah.0 == -Fix16::ONE.0 {
            sub_vocab(logits, col);
        } else if ah.0 != 0 {
            axpy_vocab(logits, col, ah);
        }
    }
}

/// Numerically stable in-place softmax over `scores[0..VOCAB]`.
#[inline(never)]
fn softmax(scores: &mut [Fix16; VOCAB]) {
    let mut max_v = scores[0];
    for &s in &scores[1..] {
        if s > max_v {
            max_v = s;
        }
    }
    let mut sum = 0i32;
    for s in scores.iter_mut() {
        let e = exp_neg(s.0 - max_v.0);
        *s = e;
        sum += e.0;
    }
    if sum > 0 {
        let inv_sum = inv_pos(Fix16(sum));
        for s in scores.iter_mut() {
            if s.0 != 0 {
                *s = *s * inv_sum;
            }
        }
    }
}

/// Softmax + min-p (`max_p / 16`) truncation + xorshift32 CDF sampling.
#[inline(never)]
fn sample_probs(logits: &mut [Fix16; VOCAB], rng: &mut u32) -> usize {
    softmax(logits);
    let mut max_p = 0i32;
    for &l in logits.iter() {
        if l.0 > max_p {
            max_p = l.0;
        }
    }
    let cutoff = max_p >> 4;
    let mut total = 0u32;
    for l in logits.iter_mut() {
        let p = l.0;
        if p < cutoff {
            *l = Fix16::ZERO;
        } else {
            total += p as u32;
        }
    }
    if total == 0 {
        return 0;
    }
    let target = xorshift32(rng) % total;
    let mut cdf = 0u32;
    for (i, &l) in logits.iter().enumerate() {
        cdf += l.0 as u32;
        if target < cdf {
            return i;
        }
    }
    VOCAB - 1
}
