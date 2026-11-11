//! Shared by the DOS build (main.rs) and the `emulated_selftest` integration
//! test, which runs it natively: both must print identical lines.
//!
//! The checks are written to exercise specific WebAssembly operators, so keep
//! the expressions as they are rather than tidying them.

#![allow(unknown_lints, clippy::manual_checked_ops, clippy::precedence)]

use core::hint::black_box;

const SEEDS32: [u32; 12] =
    [0, 1, 2, 3, 7, 0x7F, 0x80, 0xFFFF, 0x1_0000, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF];

struct Fnv(u64);

impl Fnv {
    fn add(&mut self, v: u64) {
        let mut x = v;
        for _ in 0..8 {
            self.0 ^= x & 0xFF;
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01B3);
            x >>= 8;
        }
    }
}

fn values32() -> [u32; 20] {
    let mut out = [0u32; 20];
    out[..12].copy_from_slice(&SEEDS32);
    let mut x = 0x1234_5678u32;
    for slot in &mut out[12..] {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *slot = x;
    }
    out
}

/// Uses `memory.copy`, `memory.fill` and unsigned division, which borrow
/// `SI`/`DI`; the caller keeps its loop counter there.
#[inline(never)]
fn borrows_si_di(buf: &mut [u8], n: u32, len: usize) -> u32 {
    buf.copy_within(0..len, 4);
    buf[..len / 2].fill(n as u8);
    n / 7 + buf[5] as u32
}

#[inline(never)]
fn calls_si_di_borrower(buf: &mut [u8]) -> u32 {
    let mut acc = 0u32;
    for i in 0..40u32 {
        acc = acc.wrapping_mul(31).wrapping_add(borrows_si_di(buf, i, black_box(8)) ^ i);
    }
    acc
}

#[inline(never)]
fn parse_u32(s: &[u8]) -> Option<u32> {
    s.iter().try_fold(0u32, |n, &c| {
        c.is_ascii_digit().then(|| n.saturating_mul(10).wrapping_add((c - b'0') as u32))
    })
}

pub fn run(mut line: impl FnMut(&str, u64)) {
    let v = values32();
    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    for &a in &v {
        for &b in &v {
            let (a, b) = (black_box(a), black_box(b));
            h.add(a.wrapping_add(b) as u64);
            h.add(a.wrapping_sub(b) as u64);
            h.add(a.wrapping_mul(b) as u64);
            h.add((a & b ^ (a | b)) as u64);
        }
    }
    line("i32 add/sub/mul/bit", h.0);

    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    for &a in &v {
        for &b in &v {
            let (a, b) = (black_box(a), black_box(b));
            if b != 0 {
                h.add((a / b) as u64);
                h.add((a % b) as u64);
                let (sa, sb) = (a as i32, b as i32);
                if !(sa == i32::MIN && sb == -1) {
                    h.add((sa / sb) as u32 as u64);
                    h.add((sa % sb) as u32 as u64);
                }
            }
        }
    }
    line("i32 div/rem", h.0);

    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    for &a in &v {
        for s in 0..32u32 {
            let (a, s) = (black_box(a), black_box(s));
            h.add((a << s) as u64);
            h.add((a >> s) as u64);
            h.add(((a as i32) >> s) as u32 as u64);
            h.add(a.rotate_left(s) as u64);
            h.add(a.rotate_right(s) as u64);
        }
        h.add(a.leading_zeros() as u64);
        h.add(a.trailing_zeros() as u64);
        h.add(a.count_ones() as u64);
    }
    line("i32 shift/rotate/count", h.0);

    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    for &a in &v {
        for &b in &v {
            let (a, b) = (black_box(a), black_box(b));
            h.add(((a < b) as u64) | ((a <= b) as u64) << 1 | ((a as i32) < (b as i32)) as u64 * 4);
            h.add(((a as i32) >= (b as i32)) as u64 | ((a == b) as u64) << 1);
        }
    }
    line("i32 compare", h.0);

    // Saturating ops lower to 64-bit products and `select`, whose operand
    // stack traffic once confused the peephole pass.
    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    for &a in &v {
        for &b in &v {
            let (a, b) = (black_box(a), black_box(b));
            h.add(a.saturating_mul(b) as u64);
            h.add(a.saturating_add(b) as u64);
            h.add(a.saturating_sub(b) as u64);
            h.add((a as i32).saturating_mul(b as i32) as u32 as u64);
            h.add(a.saturating_mul(10).saturating_add(b & 0xF) as u64);
        }
    }
    for s in [&b"7"[..], b"70", b"69", b"700", b"4294967295", b"99999999999", b"1x"] {
        h.add(parse_u32(black_box(s)).map_or(u64::MAX, u64::from));
    }
    line("i32 saturating", h.0);

    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    for &a in &v {
        for &b in &v {
            let x = black_box(((a as u64) << 32) | b as u64);
            let y = black_box(((b as u64) << 17) ^ a as u64 ^ 0x5555);
            h.add(x.wrapping_add(y));
            h.add(x.wrapping_sub(y));
            h.add(x.wrapping_mul(y));
            if y != 0 {
                h.add(x / y);
                h.add(x % y);
                let (sx, sy) = (x as i64, y as i64);
                if !(sx == i64::MIN && sy == -1) {
                    h.add((sx / sy) as u64);
                    h.add((sx % sy) as u64);
                }
            }
            let s = black_box(b & 63);
            h.add(x << s);
            h.add(x >> s);
            h.add(((x as i64) >> s) as u64);
            h.add(x.rotate_left(s));
            h.add(((x < y) as u64) | (((x as i64) < (y as i64)) as u64) << 1);
        }
    }
    line("i64 arithmetic", h.0);

    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    let mut buf = [0u8; 200];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i * 7 + 3) as u8;
    }
    buf.copy_within(10..150, 40);
    buf.copy_within(60..180, 5);
    buf[black_box(20)..black_box(70)].fill(0xA5);
    for chunk in buf.chunks(8) {
        let mut w = 0u64;
        for &b in chunk {
            w = w << 8 | b as u64;
        }
        h.add(w);
    }
    h.add(calls_si_di_borrower(&mut buf) as u64);
    line("memory copy/fill", h.0);

    let mut h = Fnv(0xCBF2_9CE4_8422_2325);
    for &a in &v {
        h.add(a as u8 as i8 as i32 as u32 as u64);
        h.add(a as u16 as i16 as i64 as u64);
        h.add(a as i32 as i64 as u64);
        h.add(a as u64);
    }
    line("extend/wrap", h.0);
}
