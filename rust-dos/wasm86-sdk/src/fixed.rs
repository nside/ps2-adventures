//! `Q16.16` signed fixed-point math (`Fix16`) and fast lookup trigonometry for
//! FPU-less Intel 8086 real-mode graphics, physics, and raycasting.

use core::fmt;
use core::ops::{Add, Div, Mul, Neg, Sub};

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fix16(pub i32);

impl Fix16 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1 << 16);
    pub const HALF: Self = Self(1 << 15);
    pub const PI: Self = Self(205_887); // 3.1415863

    #[inline]
    pub const fn from_int(n: i32) -> Self {
        Self(n << 16)
    }

    #[inline]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    #[inline]
    pub const fn from_ratio(num: i32, den: i32) -> Self {
        Self((((num as i64) << 16) / (den as i64)) as i32)
    }

    #[inline]
    pub const fn to_int(self) -> i32 {
        self.0 >> 16
    }

    #[inline]
    pub const fn abs(self) -> Self {
        Self(if self.0 < 0 { -self.0 } else { self.0 })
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

impl fmt::Display for Fix16 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let neg = self.0 < 0;
        let mag = self.0.unsigned_abs();
        let whole = mag >> 16;
        let frac = ((mag & 0xFFFF) * 10_000 + 32_768) >> 16;
        let (whole, frac) = if frac >= 10_000 {
            (whole + 1, 0)
        } else {
            (whole, frac)
        };
        if neg {
            write!(f, "-{whole}.{frac:04}")
        } else {
            write!(f, "{whole}.{frac:04}")
        }
    }
}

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
