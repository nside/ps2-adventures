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
}

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful open and is closed once.
        unsafe { raw::file_close(self.handle as i32) }
    }
}
