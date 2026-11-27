//! Q16.16 signed fixed-point arithmetic, the substitute for floating point on
//! a CPU without an FPU.

use core::fmt;
use core::ops::{Add, Div, Mul, Neg, Sub};

/// A Q16.16 fixed-point number: 16 integer bits and 16 fraction bits.
///
/// Arithmetic wraps on overflow. Division by zero panics.
///
/// ```
/// use wasm86_sdk::fixed::Fix16;
///
/// let x = Fix16::from_ratio(3, 2) * Fix16::from_int(5);
/// assert_eq!(x.to_int(), 7);
/// ```
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct Fix16(pub i32);

impl Fix16 {
    /// 0.
    pub const ZERO: Self = Self(0);
    /// 1.
    pub const ONE: Self = Self(1 << 16);
    /// 0.5.
    pub const HALF: Self = Self(1 << 15);
    /// Pi to the nearest 1/65536.
    pub const PI: Self = Self(205_887);

    /// Converts an integer; values outside `-32768..=32767` wrap.
    #[inline]
    pub const fn from_int(n: i32) -> Self {
        Self(n << 16)
    }

    /// Wraps a raw Q16.16 bit pattern.
    #[inline]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// `num / den`, truncated toward zero. Panics if `den` is 0.
    #[inline]
    pub const fn from_ratio(num: i32, den: i32) -> Self {
        Self((((num as i64) << 16) / (den as i64)) as i32)
    }

    /// The integer part, rounded toward negative infinity.
    #[inline]
    pub const fn to_int(self) -> i32 {
        self.0 >> 16
    }

    /// Absolute value (wrapping for the most negative value).
    #[inline]
    pub const fn abs(self) -> Self {
        Self(self.0.wrapping_abs())
    }

    /// Sine of `angle` where `0..=255` spans one full turn (`0..2*pi`).
    pub fn sin_turn(angle: u8) -> Self {
        let idx = (angle >> 2) as usize; // 0..63
        let rem = (angle & 3) as i32;
        let a = SIN64[idx];
        let b = SIN64[idx + 1];
        Self(a + (((b - a) * rem) >> 2))
    }

    /// Cosine of `angle` where `0..=255` spans one full turn (`0..2*pi`).
    #[inline]
    pub fn cos_turn(angle: u8) -> Self {
        Self::sin_turn(angle.wrapping_add(64))
    }

    /// Sine of `angle` where `0..=65535` spans one full turn (`0..2*pi`).
    pub fn sin_u16(angle: u16) -> Self {
        let idx = (angle >> 10) as usize; // 0..63
        let rem = (angle & 0x3FF) as i32;
        let a = SIN64[idx];
        let b = SIN64[idx + 1];
        Self(a + (((b - a) * rem) >> 10))
    }

    /// Cosine of `angle` where `0..=65535` spans one full turn (`0..2*pi`).
    #[inline]
    pub fn cos_u16(angle: u16) -> Self {
        Self::sin_u16(angle.wrapping_add(16_384))
    }

    /// Square root, returning `0` for non-positive inputs.
    pub fn sqrt(self) -> Self {
        if self.0 <= 0 {
            return Self::ZERO;
        }
        let x = self.0 as u32;
        let shift_pairs = x.leading_zeros() / 2;
        // m is in [0x4000_0000, 0xFFFF_FFFF], so isqrt(m) is in [32768, 65535].
        let m = x << (shift_pairs * 2);
        let mut rem = 0u32;
        let mut root = 0u32;
        let mut bits = m;
        for _ in 0..16 {
            rem = (rem << 2) | (bits >> 30);
            bits <<= 2;
            let cand = (root << 2) | 1;
            root <<= 1;
            if rem >= cand {
                rem -= cand;
                root |= 1;
            }
        }
        // One linear refinement step yields 24 exact bits of sqrt(m).
        let frac = (rem << 8) / (root << 1);
        let r24 = (root << 8) + frac;
        Self((r24 >> shift_pairs) as i32)
    }

    /// Exponential `e^x`, saturating at `Fix16(i32::MAX)` on overflow and `0` on underflow.
    pub fn exp(self) -> Self {
        // e^-11.09 < 1/65536; e^10.3972 > 32767.9999.
        if self.0 <= -726_817 {
            return Self::ZERO;
        }
        if self.0 >= 681_391 {
            return Self(i32::MAX);
        }
        // e^x = 2^(x * log2(e)) = 2^k * 2^f, with k = floor(y) and f in [0, 1).
        // round(log2(e) * 65536) = 94_548 = 65_536 + 29_012 (keeps b_hi == 0 for fast fix16_mul).
        let y = (self + self * Self(29_012)).0;
        let k = y >> 16;
        let f = (y & 0xFFFF) as u32;
        let idx = (f >> 10) as usize; // 0..63
        let rem = f & 1023;
        let a = EXP2_64[idx] as u32;
        let b = EXP2_64[idx + 1] as u32;
        // m = 2^f in Q16.16 (65536..131072).
        let m = (32_768 + a + (((b - a) * rem + 512) >> 10)) << 1;

        if k >= 0 {
            let s = k as u32;
            if s >= 31 || m > (i32::MAX as u32) >> s {
                Self(i32::MAX)
            } else {
                Self((m << s) as i32)
            }
        } else {
            let s = (-k) as u32;
            if s >= 31 {
                Self::ZERO
            } else {
                Self(((m + (1 << (s - 1))) >> s) as i32)
            }
        }
    }

    /// Natural logarithm `ln(x)`, returning `Fix16(i32::MIN)` for non-positive inputs.
    pub fn ln(self) -> Self {
        if self.0 <= 0 {
            return Self(i32::MIN);
        }
        let x = self.0 as u32;
        let lz = x.leading_zeros();
        let mut e = 15 - lz as i32;
        // Shift x so its top set bit is bit 16: m in [65536, 131072) = [1.0, 2.0).
        let mut m = if lz <= 15 { x >> (15 - lz) } else { x << (lz - 15) } as i32;
        if m >= 92_682 {
            // m >= sqrt(2): halve into [sqrt(2)/2, sqrt(2)].
            m >>= 1;
            e += 1;
        }
        // u = (m - 1) / (m + 1) in [-0.1716, 0.1716], Q16.16.
        let u = (((m - 65_536) << 15) / (m + 65_536)) << 1;
        let u2 = (u * u) >> 16;
        // 2 * u * (1 + u^2/3 + u^4/5 + u^6/7).
        let mut p = 9_362; // 1/7
        p = 13_107 + ((p * u2) >> 16); // 1/5
        p = 21_845 + ((p * u2) >> 16); // 1/3
        p = 65_536 + ((p * u2) >> 16); // 1
        let ln_m = (u * p) >> 15;
        let e_ln2 = if e >= 0 { (e * 11_629_080 + 128) >> 8 } else { -((-e * 11_629_080 + 128) >> 8) };
        Self(ln_m + e_ln2)
    }
}

impl Add for Fix16 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(self.0.wrapping_add(rhs.0))
    }
}

impl Sub for Fix16 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(self.0.wrapping_sub(rhs.0))
    }
}

impl Neg for Fix16 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self(self.0.wrapping_neg())
    }
}

impl Mul for Fix16 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        #[cfg(target_arch = "wasm32")]
        {
            // SAFETY: pure arithmetic host helper with no memory side effects.
            Self(unsafe { crate::raw::fix16_mul(self.0, rhs.0) })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self((((self.0 as i64) * (rhs.0 as i64)) >> 16) as i32)
        }
    }
}

impl Div for Fix16 {
    type Output = Self;
    #[inline]
    fn div(self, rhs: Self) -> Self {
        Self((((self.0 as i64) << 16) / (rhs.0 as i64)) as i32)
    }
}

impl fmt::Debug for Fix16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fix16({self})")
    }
}

impl fmt::Display for Fix16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let neg = self.0 < 0;
        let mag = self.0.unsigned_abs();
        let whole = mag >> 16;
        let frac = ((mag & 0xFFFF) * 10_000 + 32_768) >> 16;
        let (whole, frac) = if frac >= 10_000 { (whole + 1, 0) } else { (whole, frac) };
        if neg {
            write!(f, "-{whole}.{frac:04}")
        } else {
            write!(f, "{whole}.{frac:04}")
        }
    }
}

#[rustfmt::skip]
const EXP2_64: [u16; 65] = [
        0,   357,   718,  1082,  1451,  1823,  2200,  2581,
     2966,  3355,  3748,  4146,  4548,  4954,  5365,  5780,
     6200,  6624,  7053,  7487,  7925,  8368,  8816,  9269,
     9727, 10190, 10657, 11130, 11608, 12091, 12580, 13074,
    13573, 14078, 14588, 15103, 15625, 16152, 16684, 17223,
    17767, 18317, 18874, 19436, 20005, 20579, 21160, 21747,
    22341, 22941, 23548, 24161, 24781, 25408, 26041, 26681,
    27329, 27983, 28645, 29313, 29989, 30673, 31364, 32062,
    32768,
];

#[rustfmt::skip]
const SIN64: [i32; 65] = [
         0,   6424,  12785,  19024,  25080,  30893,  36410,  41576,
     46341,  50660,  54491,  57798,  60547,  62714,  64277,  65220,
     65536,  65220,  64277,  62714,  60547,  57798,  54491,  50660,
     46341,  41576,  36410,  30893,  25080,  19024,  12785,   6424,
         0,  -6424, -12785, -19024, -25080, -30893, -36410, -41576,
    -46341, -50660, -54491, -57798, -60547, -62714, -64277, -65220,
    -65536, -65220, -64277, -62714, -60547, -57798, -54491, -50660,
    -46341, -41576, -36410, -30893, -25080, -19024, -12785,  -6424,
         0,
];

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::format;

    #[test]
    fn arithmetic() {
        let a = Fix16::from_ratio(7, 4);
        let b = Fix16::from_int(-3);
        assert_eq!((a + b).0, -(5 << 14));
        assert_eq!((a * b).0, -(21 << 14));
        assert_eq!((b / a).0, -112_347);
        assert_eq!((-a).to_int(), -2);
        assert_eq!(Fix16(i32::MIN).abs().0, i32::MIN);
    }

    #[test]
    fn trig() {
        assert_eq!(Fix16::sin_turn(0), Fix16::ZERO);
        assert_eq!(Fix16::sin_turn(64), Fix16::ONE);
        assert_eq!(Fix16::cos_turn(128), -Fix16::ONE);
        for angle in 0..=255u8 {
            let (s, c) = (Fix16::sin_turn(angle), Fix16::cos_turn(angle));
            let r = s * s + c * c;
            assert!((r.0 - Fix16::ONE.0).abs() < 1200, "angle {angle}: {r}");
        }
    }

    #[test]
    fn display() {
        assert_eq!(format!("{}", Fix16::PI), "3.1416");
        assert_eq!(format!("{:?}", Fix16::from_ratio(-1, 4)), "Fix16(-0.2500)");
        assert_eq!(format!("{}", Fix16(0xFFFF)), "1.0000");
    }

    #[test]
    fn sqrt_exp_ln_and_sin_u16() {
        assert_eq!(Fix16::ZERO.sqrt(), Fix16::ZERO);
        assert_eq!(Fix16::from_int(-4).sqrt(), Fix16::ZERO);
        assert_eq!(Fix16::ONE.sqrt(), Fix16::ONE);
        assert_eq!(Fix16::from_int(100).sqrt(), Fix16::from_int(10));
        assert_eq!(Fix16(1).sqrt(), Fix16(256));
        for &raw in &[2i32, 17, 1000, 32768, 65536, 131_072, 655_360, 10_000_000, i32::MAX] {
            let got = Fix16(raw).sqrt().0 as f64 / 65536.0;
            let want = (raw as f64 / 65536.0).sqrt();
            assert!((got - want).abs() < 1e-4, "sqrt({raw}): got {got} want {want}");
        }

        assert_eq!(Fix16::ZERO.exp(), Fix16::ONE);
        assert_eq!(Fix16::from_int(-20).exp(), Fix16::ZERO);
        assert_eq!(Fix16::from_int(20).exp(), Fix16(i32::MAX));
        for i in -100..=100 {
            let x = Fix16::from_ratio(i, 10);
            let got = x.exp().0 as f64 / 65536.0;
            let want = (x.0 as f64 / 65536.0).exp();
            let tol = want.abs() * 0.002 + 2.0 / 65536.0;
            assert!((got - want).abs() <= tol, "exp({x}): got {got} want {want}");
        }

        assert_eq!(Fix16::ZERO.ln(), Fix16(i32::MIN));
        assert_eq!(Fix16::ONE.ln(), Fix16::ZERO);
        for &raw in &[1i32, 16, 1024, 32768, 65536, 100_000, 178_145, 655_360, 100_000_000] {
            let got = Fix16(raw).ln().0 as f64 / 65536.0;
            let want = (raw as f64 / 65536.0).ln();
            assert!((got - want).abs() < 3e-4, "ln({raw}): got {got} want {want}");
        }

        assert_eq!(Fix16::sin_u16(0), Fix16::ZERO);
        assert_eq!(Fix16::sin_u16(16_384), Fix16::ONE);
        assert_eq!(Fix16::cos_u16(32_768), -Fix16::ONE);
        for step in 0..256u16 {
            let a = step * 256 + 137;
            let rad = (a as f64) * core::f64::consts::TAU / 65536.0;
            let s = Fix16::sin_u16(a).0 as f64 / 65536.0;
            let c = Fix16::cos_u16(a).0 as f64 / 65536.0;
            assert!((s - rad.sin()).abs() < 2e-3, "sin({a}): {s} vs {}", rad.sin());
            assert!((c - rad.cos()).abs() < 2e-3, "cos({a}): {c} vs {}", rad.cos());
        }
    }
}
