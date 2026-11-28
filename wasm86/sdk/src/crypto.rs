//! Pure-8086 assembly crypto intrinsics (`sha256_compress`, `chacha20_block`, `x25519_gf_mul`).
//!
//! Available on both DOS (`.COM`/`.EXE`) and ELKS Linux-8086 (`a.out`/`NE`) targets,
//! providing ~6-15x speedups and substantial code-size reductions over pure-WASM crypto loops.

use crate::raw;

/// Compresses one 64-byte SHA-256 block into `state` (FIPS 180-4) using pure 8086 assembly.
#[inline]
pub fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe { raw::sha256_compress_asm(state.as_mut_ptr(), block.as_ptr()) };
}

/// Computes one 64-byte RFC 8439 ChaCha20 block from 16 initial state words into `out`.
#[inline]
pub fn chacha20_block(state: &[u32; 16], out: &mut [u8; 64]) {
    unsafe { raw::chacha20_block_asm(state.as_ptr(), out.as_mut_ptr()) };
}

/// Computes GF(2^255 - 19) field product `o = a * b` (16-limb `i64` representation) with
/// reduction and two carry passes using native 8086 16x16 hardware `MUL`.
#[inline]
pub fn x25519_gf_mul(o: &mut [i64; 16], a: &[i64; 16], b: &[i64; 16]) {
    unsafe { raw::x25519_gf_mul_asm(o.as_mut_ptr(), a.as_ptr(), b.as_ptr()) };
}
