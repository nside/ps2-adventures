//! DOS services: version, command line, and reading files.

use core::fmt;

use crate::raw;

/// The DOS version as `(major, minor)`, e.g. `(3, 30)` for PC-DOS 3.30.
pub fn version() -> (u8, u8) {
    // SAFETY: no arguments; returns a plain value.
    let v = unsafe { raw::dos_version() } as u16;
    ((v >> 8) as u8, v as u8)
}

/// The text typed after the program name, without surrounding spaces.
///
/// DOS passes at most 127 bytes in the program's code page (usually CP437).
pub fn command_line(buf: &mut [u8; 127]) -> &[u8] {
    // SAFETY: `buf` is writable for 127 bytes.
    let n = unsafe { raw::cmdline(buf.as_mut_ptr(), buf.len() as i32) } as usize;
    buf[..n].trim_ascii()
}

/// A DOS error code, e.g. 2 for "file not found".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(pub u16);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self.0 {
            2 => "file not found",
            3 => "path not found",
            4 => "too many open files",
            5 => "access denied",
            6 => "invalid handle",
            8 => "insufficient memory",
            0x0F => "invalid drive",
            _ => return write!(f, "DOS error {}", self.0),
        };
        f.write_str(msg)
    }
}

fn check(ret: i32) -> Result<u16, Error> {
    if ret < 0 {
        Err(Error((-ret) as u16))
    } else {
        Ok(ret as u16)
    }
}

/// A file opened for reading; closed when dropped.
#[derive(Debug)]
pub struct File {
    handle: u16,
}

impl File {
    /// Opens `path` (e.g. `b"GAMES\\PONG.CH8"`) for reading.
    ///
    /// Paths longer than 127 bytes fail with error 3 (path not found).
    pub fn open(path: &[u8]) -> Result<File, Error> {
        let mut z = [0u8; 128];
        if path.len() >= z.len() || path.contains(&0) {
            return Err(Error(3));
        }
        z[..path.len()].copy_from_slice(path);
        // SAFETY: `z` is NUL-terminated.
        let handle = check(unsafe { raw::file_open(z.as_ptr()) })?;
        Ok(File { handle })
    }

    /// Reads up to `buf.len()` bytes, returning how many were read (0 at end of file).
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        let len = buf.len().min(0xFFFF) as i32;
        // SAFETY: `buf` is writable for `len` bytes.
        check(unsafe { raw::file_read(self.handle as i32, buf.as_mut_ptr(), len) }).map(usize::from)
    }

    /// Reads until `buf` is full or the file ends, returning the byte count.
    pub fn read_all(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut total = 0;
        while total < buf.len() {
            match self.read(&mut buf[total..])? {
                0 => break,
                n => total += n,
            }
        }
        Ok(total)
    }

    /// Reads up to `len` bytes directly into far memory at `seg:off`.
    ///
    /// # Safety
    ///
    /// `seg:off..off + len` must lie within a writable far allocation (such as
    /// a [`FarBlock`]) and must not wrap past 64 KB.
    pub unsafe fn read_far(&mut self, seg: u16, off: u16, len: u16) -> Result<usize, Error> {
        // SAFETY: upheld by the caller.
        check(unsafe { raw::file_read_far(self.handle as i32, seg as i32, off as i32, len as i32) })
            .map(usize::from)
    }
}

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful open and is closed once.
        unsafe { raw::file_close(self.handle as i32) }
    }
}

/// A conventional memory block allocated from DOS (`INT 21h AH=48h`); freed on drop.
///
/// Lets a program store data larger than the 64 KB linear memory segment across
/// conventional RAM (up to the machine's 640 KB limit).
#[derive(Debug)]
pub struct FarBlock {
    seg: u16,
    paragraphs: u16,
}

impl FarBlock {
    /// Allocates at least `bytes` of conventional memory (rounded up to 16-byte paragraphs).
    pub fn alloc_bytes(bytes: u32) -> Result<FarBlock, Error> {
        let paragraphs = bytes.div_ceil(16).max(1);
        if paragraphs > u16::MAX as u32 {
            return Err(Error(8));
        }
        Self::alloc_paragraphs(paragraphs as u16)
    }

    /// Allocates `paragraphs` (16-byte units) of conventional memory.
    pub fn alloc_paragraphs(paragraphs: u16) -> Result<FarBlock, Error> {
        // SAFETY: asks DOS for an independent memory block.
        let seg = check(unsafe { raw::dos_alloc(paragraphs as i32) })?;
        Ok(FarBlock { seg, paragraphs })
    }

    /// The starting 16-bit segment of this block.
    pub fn seg(&self) -> u16 {
        self.seg
    }

    /// Capacity of this block in bytes (`paragraphs * 16`).
    pub fn len_bytes(&self) -> u32 {
        (self.paragraphs as u32) * 16
    }

    /// Normalizes a 32-bit byte offset within this block into `(seg, off)` with `off < 16`.
    ///
    /// Keeping `off < 16` guarantees accesses up to 65,520 bytes never wrap a 64 KB segment.
    pub fn addr(&self, byte_off: u32) -> (u16, u16) {
        (self.seg.wrapping_add((byte_off >> 4) as u16), (byte_off & 0xF) as u16)
    }
}

impl Drop for FarBlock {
    fn drop(&mut self) {
        // SAFETY: `self.seg` came from `dos_alloc` and is freed once.
        unsafe { raw::dos_free(self.seg as i32) }
    }
}
