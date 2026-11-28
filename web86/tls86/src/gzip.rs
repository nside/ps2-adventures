//! Compact streaming RFC 1951 (DEFLATE) and RFC 1952 (gzip) decompressor.

use crate::tls13::ByteStream;

const WINDOW_SIZE: usize = 32768;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;

const CL_ORDER: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Compact 16-entry nibble lookup table for IEEE 802.3 CRC-32 (`0xEDB8_8320`).
const CRC32_NIBBLE: [u32; 16] = {
    let mut table = [0u32; 16];
    let mut i = 0usize;
    while i < 16 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 4 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ 0xEDB8_8320;
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

#[inline]
fn crc32_byte(mut crc: u32, b: u8) -> u32 {
    crc ^= b as u32;
    crc = (crc >> 4) ^ CRC32_NIBBLE[(crc & 0x0f) as usize];
    crc = (crc >> 4) ^ CRC32_NIBBLE[(crc & 0x0f) as usize];
    crc
}

/// 32 KB sliding window abstraction (indices `0..32768`) allowing far-memory backing on 8086.
pub trait RingWindow {
    /// Reads the byte at ring index `idx` (`0..32768`).
    fn get(&self, idx: usize) -> u8;
    /// Writes `v` at ring index `idx` (`0..32768`).
    fn set(&mut self, idx: usize, v: u8);
}

/// In-memory 32 KB [`RingWindow`] backed by a fixed array.
pub struct ArrayWindow(pub [u8; WINDOW_SIZE]);

impl ArrayWindow {
    /// Creates a zero-initialized 32 KB window.
    pub const fn new() -> Self {
        Self([0u8; WINDOW_SIZE])
    }
}

impl Default for ArrayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl RingWindow for ArrayWindow {
    #[inline]
    fn get(&self, idx: usize) -> u8 {
        self.0[idx & WINDOW_MASK]
    }

    #[inline]
    fn set(&mut self, idx: usize, v: u8) {
        self.0[idx & WINDOW_MASK] = v;
    }
}

/// Errors produced during gzip / DEFLATE decompression.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum GzipError {
    /// Underlying [`ByteStream`] I/O error (used by [`GzipDecoder::read`]).
    Io(i32),
    /// Input ended before the gzip/DEFLATE stream completed.
    UnexpectedEof,
    /// Invalid gzip header magic, method, or reserved flag bits.
    InvalidHeader,
    /// Reserved DEFLATE block type (`BTYPE = 3`).
    InvalidBlockType,
    /// Stored block `LEN` did not equal `!NLEN`.
    InvalidStoredLength,
    /// Invalid or oversubscribed dynamic Huffman tree definition.
    InvalidHuffmanTree,
    /// Encountered an unassigned Huffman code or illegal symbol.
    InvalidHuffmanCode,
    /// Back-reference distance exceeded output history or used illegal distance code.
    InvalidDistance,
    /// Gzip trailer CRC-32 mismatch.
    BadCrc,
    /// Gzip trailer ISIZE (uncompressed length mod 2^32) mismatch.
    BadSize,
}

/// Progress returned by [`GzipDecoder::feed`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct FeedResult {
    /// Number of bytes consumed from `input`.
    pub consumed: usize,
    /// Number of decompressed bytes written to `out`.
    pub written: usize,
    /// `true` once the complete stream (including gzip trailer) has been verified.
    pub finished: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    GzipHeader,
    GzipExtraLen,
    GzipExtraSkip,
    GzipNameSkip,
    GzipCommentSkip,
    GzipHcrcSkip,
    BlockHeader,
    StoredLen,
    StoredCopy,
    DynHeader,
    DynClLens,
    DynCodeLens,
    DynRepeatExtra,
    DecodeSym,
    EmitLit(u8),
    MatchLenExtra,
    DecodeDist,
    MatchDistExtra,
    MatchCopy,
    GzipTrailer,
    Done,
}

/// Canonical Huffman table with compact counts + sorted symbol array.
struct HuffTable<const MAX_SYMS: usize> {
    counts: [u16; 16],
    symbols: [u16; MAX_SYMS],
}

impl<const MAX_SYMS: usize> HuffTable<MAX_SYMS> {
    const fn new() -> Self {
        Self {
            counts: [0; 16],
            symbols: [0; MAX_SYMS],
        }
    }

    #[inline(always)]
    fn build(&mut self, lengths: &[u8]) -> Result<(), GzipError> {
        huff_build(&mut self.counts, &mut self.symbols, lengths)
    }
}

/// Non-generic canonical Huffman table builder (avoids monomorphization bloat on 8086).
fn huff_build(
    counts: &mut [u16; 16],
    symbols: &mut [u16],
    lengths: &[u8],
) -> Result<(), GzipError> {
    *counts = [0; 16];
    for &len in lengths {
        if len > 15 {
            return Err(GzipError::InvalidHuffmanTree);
        }
        if len > 0 {
            counts[len as usize] += 1;
        }
    }

    let mut left: i32 = 1;
    for &cnt in &counts[1..=15] {
        left <<= 1;
        left -= cnt as i32;
        if left < 0 {
            return Err(GzipError::InvalidHuffmanTree);
        }
    }

    let mut offs = [0u16; 16];
    for len in 1..15 {
        offs[len + 1] = offs[len] + counts[len];
    }

    for (sym, &len) in lengths.iter().enumerate() {
        if len != 0 {
            let idx = offs[len as usize] as usize;
            if idx >= symbols.len() {
                return Err(GzipError::InvalidHuffmanTree);
            }
            symbols[idx] = sym as u16;
            offs[len as usize] += 1;
        }
    }

    Ok(())
}

/// Compact streaming RFC 1952 (gzip) / RFC 1951 (DEFLATE) decompressor.
pub struct GzipDecoder<W: RingWindow> {
    window: W,
    win_pos: usize,
    win_filled: usize,
    state: State,
    is_gzip: bool,
    bfinal: bool,
    flg: u8,
    bit_buf: u32,
    bit_cnt: u8,
    crc: u32,
    out_size: u32,
    // Small scratch / staging fields
    tmp: [u8; 10],
    tmp_pos: usize,
    extra_rem: usize,
    stored_rem: usize,
    hlit: usize,
    hdist: usize,
    hclen: usize,
    cl_idx: usize,
    repeat_val: u8,
    repeat_base: u8,
    repeat_bits: u8,
    match_len: u16,
    match_dist: u16,
    extra_bits: u8,
    // Compact canonical Huffman trees (~1.1 KB total)
    lit_tree: HuffTable<288>,
    dist_tree: HuffTable<32>,
    cl_tree: HuffTable<19>,
    code_lens: [u8; 320],
    // Compact staging buffer for pull-based `read`
    in_buf: [u8; 64],
    in_pos: usize,
    in_len: usize,
}

impl<W: RingWindow> GzipDecoder<W> {
    /// Creates a streaming gzip (RFC 1952) decoder backed by `window`.
    pub fn new(window: W) -> Self {
        Self::with_mode(window, true)
    }

    /// Creates a raw DEFLATE (RFC 1951) decoder without gzip header/trailer framing.
    pub fn new_deflate(window: W) -> Self {
        Self::with_mode(window, false)
    }

    fn with_mode(window: W, is_gzip: bool) -> Self {
        Self {
            window,
            win_pos: 0,
            win_filled: 0,
            state: if is_gzip {
                State::GzipHeader
            } else {
                State::BlockHeader
            },
            is_gzip,
            bfinal: false,
            flg: 0,
            bit_buf: 0,
            bit_cnt: 0,
            crc: 0xffff_ffff,
            out_size: 0,
            tmp: [0; 10],
            tmp_pos: 0,
            extra_rem: 0,
            stored_rem: 0,
            hlit: 0,
            hdist: 0,
            hclen: 0,
            cl_idx: 0,
            repeat_val: 0,
            repeat_base: 0,
            repeat_bits: 0,
            match_len: 0,
            match_dist: 0,
            extra_bits: 0,
            lit_tree: HuffTable::new(),
            dist_tree: HuffTable::new(),
            cl_tree: HuffTable::new(),
            code_lens: [0; 320],
            in_buf: [0; 64],
            in_pos: 0,
            in_len: 0,
        }
    }

    /// Returns `true` once the complete stream has been decoded and verified.
    pub fn is_finished(&self) -> bool {
        self.state == State::Done
    }

    /// Consumes the decoder and returns the underlying [`RingWindow`].
    pub fn into_window(self) -> W {
        self.window
    }

    /// Pull-based streaming decompression from `src` into `out`.
    /// Returns `Ok(0)` once the complete gzip/DEFLATE stream has finished.
    pub fn read<S: ByteStream>(&mut self, src: &mut S, out: &mut [u8]) -> Result<usize, GzipError> {
        if self.state == State::Done || out.is_empty() {
            return Ok(0);
        }

        loop {
            let mut chunk = [0u8; 64];
            let avail = self.in_len - self.in_pos;
            chunk[..avail].copy_from_slice(&self.in_buf[self.in_pos..self.in_len]);
            let res = self.feed(&chunk[..avail], out)?;
            self.in_pos += res.consumed;

            if res.written > 0 {
                return Ok(res.written);
            }
            if res.finished {
                return Ok(0);
            }

            if self.in_pos == self.in_len {
                let n = src.read(&mut self.in_buf).map_err(GzipError::Io)?;
                if n == 0 {
                    return Err(GzipError::UnexpectedEof);
                }
                self.in_pos = 0;
                self.in_len = n;
            }
        }
    }

    /// Push-based streaming decompression: feeds bytes from `input` and writes decompressed bytes to `out`.
    pub fn feed(&mut self, input: &[u8], out: &mut [u8]) -> Result<FeedResult, GzipError> {
        let mut in_pos = 0usize;
        let mut out_pos = 0usize;

        loop {
            match self.state {
                State::GzipHeader => {
                    while self.tmp_pos < 10 {
                        let Some(b) = next_raw_byte(input, &mut in_pos) else {
                            return Ok(self.result(in_pos, out_pos));
                        };
                        self.tmp[self.tmp_pos] = b;
                        self.tmp_pos += 1;
                    }
                    if self.tmp[0] != 0x1f || self.tmp[1] != 0x8b || self.tmp[2] != 8 {
                        return Err(GzipError::InvalidHeader);
                    }
                    let flg = self.tmp[3];
                    if (flg & 0xe0) != 0 {
                        return Err(GzipError::InvalidHeader);
                    }
                    self.flg = flg;
                    self.advance_gzip_header(0);
                }
                State::GzipExtraLen => {
                    while self.tmp_pos < 2 {
                        let Some(b) = next_raw_byte(input, &mut in_pos) else {
                            return Ok(self.result(in_pos, out_pos));
                        };
                        self.tmp[self.tmp_pos] = b;
                        self.tmp_pos += 1;
                    }
                    self.extra_rem = u16::from_le_bytes([self.tmp[0], self.tmp[1]]) as usize;
                    if self.extra_rem == 0 {
                        self.advance_gzip_header(1);
                    } else {
                        self.state = State::GzipExtraSkip;
                    }
                }
                State::GzipExtraSkip => {
                    while self.extra_rem > 0 {
                        if next_raw_byte(input, &mut in_pos).is_none() {
                            return Ok(self.result(in_pos, out_pos));
                        }
                        self.extra_rem -= 1;
                    }
                    self.advance_gzip_header(1);
                }
                State::GzipNameSkip => {
                    let Some(b) = next_raw_byte(input, &mut in_pos) else {
                        return Ok(self.result(in_pos, out_pos));
                    };
                    if b == 0 {
                        self.advance_gzip_header(2);
                    }
                }
                State::GzipCommentSkip => {
                    let Some(b) = next_raw_byte(input, &mut in_pos) else {
                        return Ok(self.result(in_pos, out_pos));
                    };
                    if b == 0 {
                        self.advance_gzip_header(3);
                    }
                }
                State::GzipHcrcSkip => {
                    while self.extra_rem > 0 {
                        if next_raw_byte(input, &mut in_pos).is_none() {
                            return Ok(self.result(in_pos, out_pos));
                        }
                        self.extra_rem -= 1;
                    }
                    self.state = State::BlockHeader;
                }
                State::BlockHeader => {
                    if !self.ensure_bits(3, input, &mut in_pos) {
                        return Ok(self.result(in_pos, out_pos));
                    }
                    let hdr = self.take_bits(3);
                    self.bfinal = (hdr & 1) != 0;
                    match (hdr >> 1) & 3 {
                        0 => {
                            self.align_byte();
                            self.tmp_pos = 0;
                            self.state = State::StoredLen;
                        }
                        1 => {
                            self.build_fixed_trees()?;
                            self.state = State::DecodeSym;
                        }
                        2 => {
                            self.state = State::DynHeader;
                        }
                        _ => return Err(GzipError::InvalidBlockType),
                    }
                }
                State::StoredLen => {
                    while self.tmp_pos < 4 {
                        let Some(b) = self.next_aligned_byte(input, &mut in_pos) else {
                            return Ok(self.result(in_pos, out_pos));
                        };
                        self.tmp[self.tmp_pos] = b;
                        self.tmp_pos += 1;
                    }
                    let len = u16::from_le_bytes([self.tmp[0], self.tmp[1]]);
                    let nlen = u16::from_le_bytes([self.tmp[2], self.tmp[3]]);
                    if len != !nlen {
                        return Err(GzipError::InvalidStoredLength);
                    }
                    self.stored_rem = len as usize;
                    if self.stored_rem == 0 {
                        self.finish_block();
                    } else {
                        self.state = State::StoredCopy;
                    }
                }
                State::StoredCopy => {
                    while self.stored_rem > 0 && out_pos < out.len() {
                        let Some(b) = self.next_aligned_byte(input, &mut in_pos) else {
                            return Ok(self.result(in_pos, out_pos));
                        };
                        self.emit_byte(b, out, &mut out_pos);
                        self.stored_rem -= 1;
                    }
                    if self.stored_rem == 0 {
                        self.finish_block();
                    } else {
                        return Ok(self.result(in_pos, out_pos));
                    }
                }
                State::DynHeader => {
                    if !self.ensure_bits(14, input, &mut in_pos) {
                        return Ok(self.result(in_pos, out_pos));
                    }
                    self.hlit = (self.take_bits(5) as usize) + 257;
                    self.hdist = (self.take_bits(5) as usize) + 1;
                    self.hclen = (self.take_bits(4) as usize) + 4;
                    if self.hlit > 286 || self.hdist > 32 {
                        return Err(GzipError::InvalidHuffmanTree);
                    }
                    for b in &mut self.code_lens[..19] {
                        *b = 0;
                    }
                    self.cl_idx = 0;
                    self.state = State::DynClLens;
                }
                State::DynClLens => {
                    while self.cl_idx < self.hclen {
                        if !self.ensure_bits(3, input, &mut in_pos) {
                            return Ok(self.result(in_pos, out_pos));
                        }
                        let v = self.take_bits(3) as u8;
                        self.code_lens[CL_ORDER[self.cl_idx] as usize] = v;
                        self.cl_idx += 1;
                    }
                    self.cl_tree.build(&self.code_lens[..19])?;
                    let total = self.hlit + self.hdist;
                    for b in &mut self.code_lens[..total] {
                        *b = 0;
                    }
                    self.cl_idx = 0;
                    self.state = State::DynCodeLens;
                }
                State::DynCodeLens => {
                    let total = self.hlit + self.hdist;
                    while self.cl_idx < total {
                        let sym = match try_decode_huff(
                            &self.cl_tree,
                            &mut self.bit_buf,
                            &mut self.bit_cnt,
                            input,
                            &mut in_pos,
                        )? {
                            Some(s) => s,
                            None => return Ok(self.result(in_pos, out_pos)),
                        };
                        match sym {
                            0..=15 => {
                                self.code_lens[self.cl_idx] = sym as u8;
                                self.cl_idx += 1;
                            }
                            16 => {
                                if self.cl_idx == 0 {
                                    return Err(GzipError::InvalidHuffmanTree);
                                }
                                self.repeat_val = self.code_lens[self.cl_idx - 1];
                                self.repeat_base = 3;
                                self.repeat_bits = 2;
                                self.state = State::DynRepeatExtra;
                                break;
                            }
                            17 => {
                                self.repeat_val = 0;
                                self.repeat_base = 3;
                                self.repeat_bits = 3;
                                self.state = State::DynRepeatExtra;
                                break;
                            }
                            18 => {
                                self.repeat_val = 0;
                                self.repeat_base = 11;
                                self.repeat_bits = 7;
                                self.state = State::DynRepeatExtra;
                                break;
                            }
                            _ => return Err(GzipError::InvalidHuffmanCode),
                        }
                    }
                    if self.state == State::DynCodeLens && self.cl_idx == total {
                        if self.code_lens[256] == 0 {
                            return Err(GzipError::InvalidHuffmanTree);
                        }
                        self.lit_tree.build(&self.code_lens[..self.hlit])?;
                        self.dist_tree
                            .build(&self.code_lens[self.hlit..self.hlit + self.hdist])?;
                        self.state = State::DecodeSym;
                    }
                }
                State::DynRepeatExtra => {
                    if !self.ensure_bits(self.repeat_bits, input, &mut in_pos) {
                        return Ok(self.result(in_pos, out_pos));
                    }
                    let count =
                        (self.repeat_base as usize) + (self.take_bits(self.repeat_bits) as usize);
                    let total = self.hlit + self.hdist;
                    if self.cl_idx + count > total {
                        return Err(GzipError::InvalidHuffmanTree);
                    }
                    for b in &mut self.code_lens[self.cl_idx..self.cl_idx + count] {
                        *b = self.repeat_val;
                    }
                    self.cl_idx += count;
                    self.state = State::DynCodeLens;
                }
                State::DecodeSym => {
                    let sym = match try_decode_huff(
                        &self.lit_tree,
                        &mut self.bit_buf,
                        &mut self.bit_cnt,
                        input,
                        &mut in_pos,
                    )? {
                        Some(s) => s,
                        None => return Ok(self.result(in_pos, out_pos)),
                    };
                    if sym < 256 {
                        if out_pos < out.len() {
                            self.emit_byte(sym as u8, out, &mut out_pos);
                        } else {
                            self.state = State::EmitLit(sym as u8);
                            return Ok(self.result(in_pos, out_pos));
                        }
                    } else if sym == 256 {
                        self.finish_block();
                    } else if sym <= 285 {
                        let idx = (sym - 257) as usize;
                        self.match_len = LEN_BASE[idx];
                        self.extra_bits = LEN_EXTRA[idx];
                        if self.extra_bits > 0 {
                            self.state = State::MatchLenExtra;
                        } else {
                            self.state = State::DecodeDist;
                        }
                    } else {
                        return Err(GzipError::InvalidHuffmanCode);
                    }
                }
                State::EmitLit(b) => {
                    if out_pos >= out.len() {
                        return Ok(self.result(in_pos, out_pos));
                    }
                    self.emit_byte(b, out, &mut out_pos);
                    self.state = State::DecodeSym;
                }
                State::MatchLenExtra => {
                    if !self.ensure_bits(self.extra_bits, input, &mut in_pos) {
                        return Ok(self.result(in_pos, out_pos));
                    }
                    self.match_len += self.take_bits(self.extra_bits) as u16;
                    self.state = State::DecodeDist;
                }
                State::DecodeDist => {
                    let sym = match try_decode_huff(
                        &self.dist_tree,
                        &mut self.bit_buf,
                        &mut self.bit_cnt,
                        input,
                        &mut in_pos,
                    )? {
                        Some(s) => s,
                        None => return Ok(self.result(in_pos, out_pos)),
                    };
                    if sym >= 30 {
                        return Err(GzipError::InvalidDistance);
                    }
                    if sym < 4 {
                        self.match_dist = sym + 1;
                        if (self.match_dist as usize) > self.win_filled {
                            return Err(GzipError::InvalidDistance);
                        }
                        self.state = State::MatchCopy;
                    } else {
                        let eb = ((sym - 2) / 2) as u8;
                        self.match_dist = 1 + ((2 + (sym & 1)) << eb);
                        self.extra_bits = eb;
                        self.state = State::MatchDistExtra;
                    }
                }
                State::MatchDistExtra => {
                    if !self.ensure_bits(self.extra_bits, input, &mut in_pos) {
                        return Ok(self.result(in_pos, out_pos));
                    }
                    self.match_dist += self.take_bits(self.extra_bits) as u16;
                    if (self.match_dist as usize) > self.win_filled {
                        return Err(GzipError::InvalidDistance);
                    }
                    self.state = State::MatchCopy;
                }
                State::MatchCopy => {
                    while self.match_len > 0 && out_pos < out.len() {
                        let src_idx =
                            self.win_pos.wrapping_sub(self.match_dist as usize) & WINDOW_MASK;
                        let b = self.window.get(src_idx);
                        self.emit_byte(b, out, &mut out_pos);
                        self.match_len -= 1;
                    }
                    if self.match_len == 0 {
                        self.state = State::DecodeSym;
                    } else {
                        return Ok(self.result(in_pos, out_pos));
                    }
                }
                State::GzipTrailer => {
                    while self.tmp_pos < 8 {
                        let Some(b) = self.next_aligned_byte(input, &mut in_pos) else {
                            return Ok(self.result(in_pos, out_pos));
                        };
                        self.tmp[self.tmp_pos] = b;
                        self.tmp_pos += 1;
                    }
                    let expected_crc =
                        u32::from_le_bytes([self.tmp[0], self.tmp[1], self.tmp[2], self.tmp[3]]);
                    let expected_size =
                        u32::from_le_bytes([self.tmp[4], self.tmp[5], self.tmp[6], self.tmp[7]]);
                    if (!self.crc) != expected_crc {
                        return Err(GzipError::BadCrc);
                    }
                    if self.out_size != expected_size {
                        return Err(GzipError::BadSize);
                    }
                    self.state = State::Done;
                    return Ok(self.result(in_pos, out_pos));
                }
                State::Done => {
                    return Ok(self.result(in_pos, out_pos));
                }
            }
        }
    }

    #[inline]
    fn result(&self, consumed: usize, written: usize) -> FeedResult {
        FeedResult {
            consumed,
            written,
            finished: self.state == State::Done,
        }
    }

    fn advance_gzip_header(&mut self, stage: u8) {
        if stage < 1 && (self.flg & 0x04) != 0 {
            self.tmp_pos = 0;
            self.state = State::GzipExtraLen;
        } else if stage < 2 && (self.flg & 0x08) != 0 {
            self.state = State::GzipNameSkip;
        } else if stage < 3 && (self.flg & 0x10) != 0 {
            self.state = State::GzipCommentSkip;
        } else if stage < 4 && (self.flg & 0x02) != 0 {
            self.extra_rem = 2;
            self.state = State::GzipHcrcSkip;
        } else {
            self.state = State::BlockHeader;
        }
    }

    fn finish_block(&mut self) {
        if self.bfinal {
            self.align_byte();
            if self.is_gzip {
                self.tmp_pos = 0;
                self.state = State::GzipTrailer;
            } else {
                self.state = State::Done;
            }
        } else {
            self.state = State::BlockHeader;
        }
    }

    #[allow(clippy::needless_range_loop)]
    fn build_fixed_trees(&mut self) -> Result<(), GzipError> {
        for i in 0..=143 {
            self.code_lens[i] = 8;
        }
        for i in 144..=255 {
            self.code_lens[i] = 9;
        }
        for i in 256..=279 {
            self.code_lens[i] = 7;
        }
        for i in 280..=287 {
            self.code_lens[i] = 8;
        }
        self.lit_tree.build(&self.code_lens[..288])?;

        for i in 0..32 {
            self.code_lens[i] = 5;
        }
        self.dist_tree.build(&self.code_lens[..32])
    }

    #[inline]
    fn emit_byte(&mut self, b: u8, out: &mut [u8], out_pos: &mut usize) {
        out[*out_pos] = b;
        *out_pos += 1;
        self.window.set(self.win_pos, b);
        self.win_pos = (self.win_pos + 1) & WINDOW_MASK;
        if self.win_filled < WINDOW_SIZE {
            self.win_filled += 1;
        }
        if self.is_gzip {
            self.crc = crc32_byte(self.crc, b);
            self.out_size = self.out_size.wrapping_add(1);
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u8, input: &[u8], in_pos: &mut usize) -> bool {
        while self.bit_cnt < n {
            if *in_pos >= input.len() {
                return false;
            }
            self.bit_buf |= (input[*in_pos] as u32) << self.bit_cnt;
            *in_pos += 1;
            self.bit_cnt += 8;
        }
        true
    }

    #[inline]
    fn take_bits(&mut self, n: u8) -> u32 {
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        val
    }

    #[inline]
    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    #[inline]
    fn next_aligned_byte(&mut self, input: &[u8], in_pos: &mut usize) -> Option<u8> {
        if self.bit_cnt >= 8 {
            let b = (self.bit_buf & 0xff) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            Some(b)
        } else {
            next_raw_byte(input, in_pos)
        }
    }
}

#[inline]
fn next_raw_byte(input: &[u8], in_pos: &mut usize) -> Option<u8> {
    if *in_pos < input.len() {
        let b = input[*in_pos];
        *in_pos += 1;
        Some(b)
    } else {
        None
    }
}

#[inline(always)]
fn try_decode_huff<const MAX_SYMS: usize>(
    tree: &HuffTable<MAX_SYMS>,
    bit_buf: &mut u32,
    bit_cnt: &mut u8,
    input: &[u8],
    in_pos: &mut usize,
) -> Result<Option<u16>, GzipError> {
    try_decode_huff_slices(&tree.counts, &tree.symbols, bit_buf, bit_cnt, input, in_pos)
}

/// Non-generic canonical Huffman symbol decoder (avoids 3x monomorphization bloat).
fn try_decode_huff_slices(
    counts: &[u16; 16],
    symbols: &[u16],
    bit_buf: &mut u32,
    bit_cnt: &mut u8,
    input: &[u8],
    in_pos: &mut usize,
) -> Result<Option<u16>, GzipError> {
    while *bit_cnt < 16 && *in_pos < input.len() {
        *bit_buf |= (input[*in_pos] as u32) << *bit_cnt;
        *in_pos += 1;
        *bit_cnt += 8;
    }

    let mut code: i32 = 0;
    let mut first: i32 = 0;
    let mut index: i32 = 0;
    for (len, &cnt) in counts.iter().enumerate().skip(1) {
        if (len as u8) > *bit_cnt {
            return Ok(None);
        }
        code |= ((*bit_buf >> (len - 1)) & 1) as i32;
        let count = cnt as i32;
        if code - count < first {
            *bit_buf >>= len;
            *bit_cnt -= len as u8;
            return Ok(Some(symbols[(index + (code - first)) as usize]));
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    Err(GzipError::InvalidHuffmanCode)
}
