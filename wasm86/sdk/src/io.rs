//! Lightweight `#![no_std]` streaming I/O traits (`Read`, `Write`, `ErrorType`)
//! modeled after `embedded-io`, with zero external crate dependencies.
//!
//! Implemented directly for [`crate::elks::TcpStream`], [`ElksFd`], [`crate::dos::File`],
//! and in-memory byte slices so networking and storage code can be written generically
//! across DOS, ELKS Linux-8086, and host unit tests.

use core::fmt;

/// Portable I/O error category (mirrors `embedded_io::ErrorKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Uncategorized I/O error.
    Other,
    /// Entity (e.g. file) was not found.
    NotFound,
    /// Operation lacked necessary permissions.
    PermissionDenied,
    /// Connection refused by remote peer.
    ConnectionRefused,
    /// Connection reset by remote peer.
    ConnectionReset,
    /// Operation timed out.
    TimedOut,
    /// Operation was interrupted (e.g. `EINTR`).
    Interrupted,
    /// Input ended before the requested bytes could be read.
    UnexpectedEof,
    /// Write returned zero bytes before finishing.
    WriteZero,
    /// Invalid parameter or descriptor.
    InvalidInput,
}

/// Trait implemented by concrete I/O error types.
pub trait Error: fmt::Debug {
    /// Maps the underlying OS/transport error to a portable [`ErrorKind`].
    fn kind(&self) -> ErrorKind;
}

/// Associates an error type with a reader or writer.
pub trait ErrorType {
    /// Error returned by [`Read`] / [`Write`] operations on `Self`.
    type Error: Error;
}

/// Error returned by [`Read::read_exact`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadExactError<E> {
    /// Stream reached EOF before filling the buffer.
    UnexpectedEof,
    /// Underlying reader returned an error.
    Other(E),
}

/// Error returned by [`Write::write_all`] when the writer makes no progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAllError<E> {
    /// Writer returned `Ok(0)` before all bytes were written.
    WriteZero,
    /// Underlying writer returned an error.
    Other(E),
}

/// Streaming `#![no_std]` byte reader.
pub trait Read: ErrorType {
    /// Pulls some bytes from this source into `buf`, returning how many bytes were read.
    /// `Ok(0)` indicates end-of-stream (when `buf` is non-empty).
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error>;

    /// Reads the exact number of bytes required to fill `buf`.
    fn read_exact(&mut self, mut buf: &mut [u8]) -> Result<(), ReadExactError<Self::Error>> {
        while !buf.is_empty() {
            match self.read(buf) {
                Ok(0) => return Err(ReadExactError::UnexpectedEof),
                Ok(n) => buf = &mut buf[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(ReadExactError::Other(e)),
            }
        }
        Ok(())
    }
}

/// Streaming `#![no_std]` byte writer.
pub trait Write: ErrorType {
    /// Writes a prefix of `buf` into this sink, returning how many bytes were written.
    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error>;

    /// Flushes any buffered output to the underlying sink.
    fn flush(&mut self) -> Result<(), Self::Error>;

    /// Writes every byte of `buf`, looping across short writes.
    fn write_all(&mut self, mut buf: &[u8]) -> Result<(), WriteAllError<Self::Error>> {
        while !buf.is_empty() {
            match self.write(buf) {
                Ok(0) => return Err(WriteAllError::WriteZero),
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(WriteAllError::Other(e)),
            }
        }
        Ok(())
    }
}

/// Wrapper around an ELKS POSIX `errno` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElksError(pub i32);

impl Error for ElksError {
    fn kind(&self) -> ErrorKind {
        match self.0 {
            2 => ErrorKind::NotFound,            // ENOENT
            4 => ErrorKind::Interrupted,         // EINTR
            13 => ErrorKind::PermissionDenied,   // EACCES
            22 | 9 => ErrorKind::InvalidInput,   // EINVAL | EBADF
            104 => ErrorKind::ConnectionReset,   // ECONNRESET
            110 => ErrorKind::TimedOut,          // ETIMEDOUT
            111 => ErrorKind::ConnectionRefused, // ECONNREFUSED
            _ => ErrorKind::Other,
        }
    }
}

impl fmt::Display for ElksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ELKS errno {}", self.0)
    }
}

/// Generic ELKS file descriptor wrapper implementing [`Read`] and [`Write`].
/// Does **not** close the descriptor on drop (for owning sockets use [`crate::elks::TcpStream`]).
#[derive(Clone, Copy, Debug)]
pub struct ElksFd(pub i32);

impl ErrorType for ElksFd {
    type Error = ElksError;
}

impl Read for ElksFd {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ElksError> {
        crate::elks::read(self.0, buf).map_err(ElksError)
    }
}

impl Write for ElksFd {
    fn write(&mut self, buf: &[u8]) -> Result<usize, ElksError> {
        crate::elks::write(self.0, buf).map_err(ElksError)
    }

    fn flush(&mut self) -> Result<(), ElksError> {
        Ok(())
    }
}

impl ErrorType for crate::elks::TcpStream {
    type Error = ElksError;
}

impl Read for crate::elks::TcpStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ElksError> {
        crate::elks::TcpStream::read(self, buf).map_err(ElksError)
    }
}

impl Write for crate::elks::TcpStream {
    fn write(&mut self, buf: &[u8]) -> Result<usize, ElksError> {
        crate::elks::write(self.fd(), buf).map_err(ElksError)
    }

    fn flush(&mut self) -> Result<(), ElksError> {
        Ok(())
    }
}

impl Error for crate::dos::Error {
    fn kind(&self) -> ErrorKind {
        match self.0 {
            2 | 3 => ErrorKind::NotFound,
            5 => ErrorKind::PermissionDenied,
            6 => ErrorKind::InvalidInput,
            _ => ErrorKind::Other,
        }
    }
}

impl ErrorType for crate::dos::File {
    type Error = crate::dos::Error;
}

impl Read for crate::dos::File {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, crate::dos::Error> {
        crate::dos::File::read(self, buf)
    }
}

/// Infallible error type for slice readers/writers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceError {
    /// Output slice has no remaining capacity.
    Full,
}

impl Error for SliceError {
    fn kind(&self) -> ErrorKind {
        ErrorKind::WriteZero
    }
}

/// In-memory cursor implementing [`Read`] over a byte slice.
pub struct SliceReader<'a> {
    data: &'a [u8],
}

impl<'a> SliceReader<'a> {
    /// Wraps `data` as a [`Read`] stream.
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Remaining unread bytes.
    pub const fn remaining(&self) -> &'a [u8] {
        self.data
    }
}

impl ErrorType for SliceReader<'_> {
    type Error = SliceError;
}

impl Read for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, SliceError> {
        let n = buf.len().min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

/// In-memory cursor implementing [`Write`] into a fixed mutable byte slice.
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    /// Wraps `buf` as a [`Write`] sink.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written so far.
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
}

impl ErrorType for SliceWriter<'_> {
    type Error = SliceError;
}

impl Write for SliceWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<usize, SliceError> {
        let avail = self.buf.len().saturating_sub(self.pos);
        if avail == 0 {
            return Ok(0);
        }
        let n = avail.min(data.len());
        self.buf[self.pos..self.pos + n].copy_from_slice(&data[..n]);
        self.pos += n;
        Ok(n)
    }

    fn flush(&mut self) -> Result<(), SliceError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_reader_and_writer_round_trip() {
        let mut r = SliceReader::new(b"PS/2-ELKS");
        let mut hdr = [0u8; 4];
        r.read_exact(&mut hdr).unwrap();
        assert_eq!(&hdr, b"PS/2");
        let mut rest = [0u8; 8];
        assert_eq!(r.read_exact(&mut rest), Err(ReadExactError::UnexpectedEof));

        let mut storage = [0u8; 6];
        let mut w = SliceWriter::new(&mut storage);
        w.write_all(b"8086").unwrap();
        assert_eq!(w.written(), b"8086");
        assert_eq!(w.write_all(b"TOOLONG"), Err(WriteAllError::WriteZero));
        assert_eq!(ElksError(2).kind(), ErrorKind::NotFound);
        assert_eq!(crate::dos::Error(5).kind(), ErrorKind::PermissionDenied);
    }
}
