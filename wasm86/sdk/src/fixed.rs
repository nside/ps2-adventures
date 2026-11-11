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
        Self((((self.0 as i64) * (rhs.0 as i64)) >> 16) as i32)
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
}
