//! Access to memory outside the program's linear memory by `segment:offset`.

use crate::raw;

/// Returns the 16-bit segment address of the program's 64 KB linear memory.
///
/// Passing this segment with a slice's `.as_ptr() as u16` offset lets routines
/// that accept a far address (such as [`dot_i8`]) operate on linear memory too.
pub fn linear_seg() -> u16 {
    // SAFETY: reads a constant segment stored by startup.
    unsafe { raw::linear_seg() as u16 }
}

/// Reads the byte at `seg:off`.
pub fn peek8(seg: u16, off: u16) -> u8 {
    // SAFETY: reads never affect the program's state.
    unsafe { raw::peek_far8(seg as i32, off as i32) as u8 }
}

/// Reads the word at `seg:off`.
pub fn peek16(seg: u16, off: u16) -> u16 {
    // SAFETY: reads never affect the program's state.
    unsafe { raw::peek_far16(seg as i32, off as i32) as u16 }
}

/// Writes the byte at `seg:off`.
///
/// # Safety
///
/// `seg:off` must not overlap the program image, its stack, or its linear
/// memory segment, and must not corrupt DOS or BIOS data the program relies on.
/// Video memory (`A000h`, `B800h`) is always fine.
pub unsafe fn poke8(seg: u16, off: u16, val: u8) {
    // SAFETY: upheld by the caller.
    unsafe { raw::poke_far8(seg as i32, off as i32, val as i32) }
}

/// Writes the word at `seg:off`.
///
/// # Safety
///
/// Same requirements as [`poke8`].
pub unsafe fn poke16(seg: u16, off: u16, val: u16) {
    // SAFETY: upheld by the caller.
    unsafe { raw::poke_far16(seg as i32, off as i32, val as i32) }
}

/// Copies `bytes` from linear memory into `seg:off`.
///
/// # Safety
///
/// The destination range `seg:off..off + bytes.len()` must not wrap past 64 KB
/// and must satisfy the same requirements as [`poke8`].
pub unsafe fn write_bytes(seg: u16, off: u16, bytes: &[u8]) {
    if !bytes.is_empty() {
        // SAFETY: upheld by the caller; `bytes` is readable in linear memory.
        unsafe { raw::blit_vram(seg as i32, off as i32, bytes.as_ptr(), bytes.len() as i32) }
    }
}

/// Copies `dst.len()` bytes from `seg:off` into `dst` in linear memory.
///
/// The caller must ensure `off as usize + dst.len() <= 0x1_0000` so the far
/// source offset does not wrap within the segment.
pub fn read_bytes(seg: u16, off: u16, dst: &mut [u8]) {
    if !dst.is_empty() {
        // SAFETY: reads only from `seg:off`; `dst` is writable in linear memory.
        unsafe { raw::read_bytes_far(seg as i32, off as i32, dst.as_mut_ptr(), dst.len() as i32) }
    }
}

/// Signed 8-bit dot product of `x.len()` bytes starting at `seg:off` with `x`.
///
/// The caller must ensure `off as usize + x.len() <= 0x1_0000` so the far
/// offset does not wrap within the segment.
pub fn dot_i8(seg: u16, off: u16, x: &[i8]) -> i32 {
    if x.is_empty() {
        return 0;
    }
    // SAFETY: reads only from `seg:off` and `x`; `x` is valid for `x.len()` bytes.
    unsafe { raw::dot_i8_far(seg as i32, off as i32, x.as_ptr(), x.len() as i32) }
}

/// Accumulates `acc[i] += scale * ((seg:off)[i] as i8)` for `i in 0..acc.len()`.
///
/// The caller must ensure `off as usize + acc.len() <= 0x1_0000` so the far
/// offset does not wrap within the segment.
pub fn i8_saxpy(seg: u16, off: u16, scale: i32, acc: &mut [i32]) {
    if acc.is_empty() || scale == 0 {
        return;
    }
    // SAFETY: reads only from `seg:off`; `acc` is writable for `acc.len()` elements.
    unsafe { raw::i8_saxpy_far(seg as i32, off as i32, scale, acc.as_mut_ptr(), acc.len() as i32) }
}

#[allow(unknown_lints, clippy::too_many_arguments, clippy::manual_is_multiple_of)]
#[inline(never)]
fn matmul_params(
    w_seg: u16,
    w_off: u16,
    m: usize,
    k: usize,
    xq: &[i8],
    sx_mant: &[u16],
    sx_exp: &[u8],
    out: &mut [i32],
) -> [u16; 8] {
    let nb = k / 32;
    assert!(
        k > 0
            && k <= 512
            && (k & 31) == 0
            && xq.len() >= k
            && sx_mant.len() >= nb
            && sx_exp.len() >= nb
            && out.len() >= m
    );
    [
        w_seg,
        w_off,
        m as u16,
        k as u16,
        xq.as_ptr() as u16,
        sx_mant.as_ptr() as u16,
        sx_exp.as_ptr() as u16,
        out.as_mut_ptr() as u16,
    ]
}

/// Row-split Q8_0 matrix-vector multiply (`out[0..m] = W[m, k] * xq`), where
/// each row of `W` at `w_seg:w_off` stores `k` signed `i8` weights followed by
/// `k / 32` little-endian `u16` scales (`scale * 2^20`), and `out` receives
/// `Q16.16` (`Fix16`) raw values.
///
/// `w_off` should be normalized (`< 16`) and `k` must be a non-zero multiple of 32 (`<= 512`).
/// Both weights and `xq` must lie in `[-127, 127]` (symmetric Q8_0 range).
#[allow(unknown_lints, clippy::too_many_arguments)]
pub fn q8_matmul(
    w_seg: u16,
    w_off: u16,
    m: usize,
    k: usize,
    xq: &[i8],
    sx_mant: &[u16],
    sx_exp: &[u8],
    out: &mut [i32],
) {
    let params = matmul_params(w_seg, w_off, m, k, xq, sx_mant, sx_exp, out);
    // SAFETY: all slices have been bounds-checked in `matmul_params` and reside in linear memory.
    unsafe { raw::q8_matmul_far(params.as_ptr()) }
}

/// Row-split Q4_0 matrix-vector multiply (`out[0..m] = W[m, k] * xq`), where
/// each row of `W` at `w_seg:w_off` stores `k / 2` packed nibble bytes
/// (`lo = w0 + 8`, `hi = w1 + 8` with `w in [-7, 7]`) followed by `k / 32`
/// little-endian `u16` Q0.16 scales (`round((amax / 7.0) * 2^16)`), and `out`
/// receives `Q16.16` (`Fix16`) raw values.
///
/// `w_off` should be normalized (`< 16`) and `k` must be a non-zero multiple of 32 (`<= 512`).
/// `xq` must lie in `[-127, 127]` (symmetric Q8_0 range).
#[allow(unknown_lints, clippy::too_many_arguments)]
pub fn q4_matmul(
    w_seg: u16,
    w_off: u16,
    m: usize,
    k: usize,
    xq: &[i8],
    sx_mant: &[u16],
    sx_exp: &[u8],
    out: &mut [i32],
) {
    let params = matmul_params(w_seg, w_off, m, k, xq, sx_mant, sx_exp, out);
    // SAFETY: all slices have been bounds-checked in `matmul_params` and reside in linear memory.
    unsafe { raw::q4_matmul_far(params.as_ptr()) }
}

/// Quantizes `src` (`Q16.16` raw values) to symmetric `i8` in `[-127, 127]` in
/// `dst`, returning `(mant, exp)` such that `max_abs / 127.0 ~= mant / 2^exp`.
pub fn q8_quantize(src: &[i32], dst: &mut [i8]) -> (u16, u8) {
    assert_eq!(src.len(), dst.len());
    // SAFETY: `src` and `dst` are valid linear-memory slices of equal length.
    let packed = unsafe { raw::q8_quantize(src.as_ptr(), dst.as_mut_ptr(), src.len() as i32) } as u32;
    (packed as u16, (packed >> 16) as u8)
}
