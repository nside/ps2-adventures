//! Compact RFC 7748 X25519 key agreement in GF(2^255 - 19) using 16-limb `i64` arithmetic.

pub(crate) type Gf = [i64; 16];

pub(crate) const GF_ZERO: Gf = [0; 16];
pub(crate) const GF_ONE: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const A24: Gf = [0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

const BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[inline(never)]
pub(crate) fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
    }
}

#[inline(never)]
pub(crate) fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

#[inline(never)]
pub(crate) fn unpack25519(u: &[u8; 32]) -> Gf {
    let mut o = GF_ZERO;
    for i in 0..16 {
        o[i] = (u[2 * i] as i64) + ((u[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

#[inline(never)]
pub(crate) fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = GF_ZERO;
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut out = [0u8; 32];
    for i in 0..16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
    }
    out
}

#[inline(never)]
pub(crate) fn gf_add(o: &mut Gf, a: &Gf, b: &Gf) {
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
}

#[inline(never)]
pub(crate) fn gf_sub(o: &mut Gf, a: &Gf, b: &Gf) {
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
}

#[inline(never)]
pub(crate) fn gf_mul(o: &mut Gf, a: &Gf, b: &Gf) {
    #[cfg(all(feature = "asm-crypto", target_arch = "wasm32"))]
    {
        #[link(wasm_import_module = "wasm86")]
        extern "C" {
            fn x25519_gf_mul_asm(o_ptr: *mut i64, a_ptr: *const i64, b_ptr: *const i64);
        }
        unsafe { x25519_gf_mul_asm(o.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
    }
    #[cfg(not(all(feature = "asm-crypto", target_arch = "wasm32")))]
    {
        let mut t = [0i64; 31];
        for i in 0..16 {
            for j in 0..16 {
                t[i + j] += a[i] * b[j];
            }
        }
        for i in 0..15 {
            t[i] += 38 * t[i + 16];
        }
        o.copy_from_slice(&t[..16]);
        car25519(o);
        car25519(o);
    }
}

#[inline(never)]
pub(crate) fn inv25519(o: &mut Gf, i: &Gf) {
    let mut c = *i;
    let mut tmp = GF_ZERO;
    for a in (0..=253).rev() {
        gf_mul(&mut tmp, &c, &c);
        c = tmp;
        if a != 2 && a != 4 {
            gf_mul(&mut tmp, &c, i);
            c = tmp;
        }
    }
    *o = c;
}

/// Computes the RFC 7748 X25519 scalar multiplication `scalar * u`.
#[inline(never)]
pub fn x25519(mut scalar: [u8; 32], u: [u8; 32]) -> [u8; 32] {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;

    let x1 = unpack25519(&u);
    let mut x2 = GF_ONE;
    let mut z2 = GF_ZERO;
    let mut x3 = x1;
    let mut z3 = GF_ONE;

    let mut a = GF_ZERO;
    let mut b = GF_ZERO;
    let mut c = GF_ZERO;
    let mut d = GF_ZERO;
    let mut e = GF_ZERO;
    let mut f = GF_ZERO;

    let mut swap: i64 = 0;
    for t in (0..=254).rev() {
        let kt = ((scalar[t >> 3] >> (t & 7)) & 1) as i64;
        swap ^= kt;
        sel25519(&mut x2, &mut x3, swap);
        sel25519(&mut z2, &mut z3, swap);
        swap = kt;

        gf_add(&mut a, &x2, &z2); // A = x2 + z2
        gf_sub(&mut b, &x2, &z2); // B = x2 - z2
        gf_add(&mut c, &x3, &z3); // C = x3 + z3
        gf_sub(&mut d, &x3, &z3); // D = x3 - z3

        gf_mul(&mut e, &d, &a); // DA = D * A
        gf_mul(&mut f, &c, &b); // CB = C * B
        gf_add(&mut c, &e, &f); // DA + CB
        gf_sub(&mut d, &e, &f); // DA - CB
        gf_mul(&mut x3, &c, &c); // x3 = (DA + CB)^2
        gf_mul(&mut e, &d, &d); // (DA - CB)^2
        gf_mul(&mut z3, &x1, &e); // z3 = x1 * (DA - CB)^2

        gf_mul(&mut c, &a, &a); // AA = A^2
        gf_mul(&mut d, &b, &b); // BB = B^2
        gf_mul(&mut x2, &c, &d); // x2 = AA * BB
        gf_sub(&mut e, &c, &d); // E = AA - BB
        gf_mul(&mut f, &e, &A24); // a24 * E
        gf_add(&mut a, &c, &f); // AA + a24 * E
        gf_mul(&mut z2, &e, &a); // z2 = E * (AA + a24 * E)
    }

    sel25519(&mut x2, &mut x3, swap);
    sel25519(&mut z2, &mut z3, swap);

    inv25519(&mut a, &z2);
    gf_mul(&mut b, &x2, &a);
    pack25519(&b)
}

/// Computes the X25519 public key corresponding to `scalar` (scalar multiplication of basepoint 9).
pub fn x25519_base(scalar: [u8; 32]) -> [u8; 32] {
    x25519(scalar, BASEPOINT)
}
