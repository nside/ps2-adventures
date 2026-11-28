//! Non-blocking raw 8N1 serial / PTY transport and paced TX queue for macOS and Linux.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant};

/// Raw 8N1 non-blocking serial port or PTY slave descriptor.
pub struct SerialPort {
    fd: libc::c_int,
    orig_termios: libc::termios,
}

impl SerialPort {
    /// Opens a serial device or PTY slave in raw 8N1 non-blocking mode with
    /// exclusive locking (`TIOCEXCL` + `flock`) and asserted DTR/RTS lines.
    pub fn open(path: &Path, baud: u32) -> io::Result<Self> {
        let speed = baud_constant(baud)?;
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;

        // SAFETY: POSIX libc calls on a file descriptor owned exclusively by this struct.
        unsafe {
            let fd = libc::open(
                cpath.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            // Exclusive lock: TIOCEXCL guards real serial devices; flock also guards
            // macOS PTY slaves where TIOCEXCL is ignored.
            libc::ioctl(fd, libc::TIOCEXCL as _);
            if libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) != 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Err(io::Error::from_raw_os_error(libc::EBUSY));
                }
                return Err(err);
            }

            let mut orig_termios: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig_termios) != 0 {
                let err = io::Error::last_os_error();
                libc::flock(fd, libc::LOCK_UN);
                libc::ioctl(fd, libc::TIOCNXCL as _);
                libc::close(fd);
                return Err(err);
            }

            let mut tio = orig_termios;
            libc::cfmakeraw(&mut tio);
            tio.c_cflag |= libc::CLOCAL | libc::CREAD;
            tio.c_cflag &= !(libc::CRTSCTS | libc::CSTOPB | libc::PARENB);
            tio.c_cc[libc::VMIN] = 0;
            tio.c_cc[libc::VTIME] = 0;

            if libc::cfsetspeed(&mut tio, speed) != 0 {
                let err = io::Error::last_os_error();
                libc::flock(fd, libc::LOCK_UN);
                libc::ioctl(fd, libc::TIOCNXCL as _);
                libc::close(fd);
                return Err(err);
            }

            if libc::tcsetattr(fd, libc::TCSANOW, &tio) != 0 {
                let err = io::Error::last_os_error();
                libc::flock(fd, libc::LOCK_UN);
                libc::ioctl(fd, libc::TIOCNXCL as _);
                libc::close(fd);
                return Err(err);
            }

            // Assert DTR and RTS so null-modem peers see DSR and CTS raised.
            // Harmlessly ignored on PTYs.
            let modem: libc::c_int = libc::TIOCM_DTR | libc::TIOCM_RTS;
            libc::ioctl(fd, libc::TIOCMBIS as _, &modem);
            libc::tcflush(fd, libc::TCIOFLUSH);

            Ok(Self { fd, orig_termios })
        }
    }

    /// Non-blocking read from the serial port. Returns `Ok(0)` if no bytes are ready.
    pub fn read_nonblocking(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: `buf` points to `buf.len()` writable bytes.
        let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(0),
            _ => Err(err),
        }
    }

    /// Non-blocking write to the serial port. Returns `Ok(0)` if the TX buffer is full.
    pub fn write_nonblocking(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        // SAFETY: `data` points to `data.len()` readable bytes.
        let n = unsafe { libc::write(self.fd, data.as_ptr().cast(), data.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(0),
            _ => Err(err),
        }
    }
}

impl AsRawFd for SerialPort {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

impl Drop for SerialPort {
    fn drop(&mut self) {
        // SAFETY: fd is owned by this struct and remains open until Drop.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig_termios);
            libc::flock(self.fd, libc::LOCK_UN);
            libc::ioctl(self.fd, libc::TIOCNXCL as _);
            libc::close(self.fd);
        }
    }
}

/// Maps standard baud rates to platform `termios` speed constants.
pub fn baud_constant(baud: u32) -> io::Result<libc::speed_t> {
    Ok(match baud {
        1200 => libc::B1200,
        2400 => libc::B2400,
        4800 => libc::B4800,
        9600 => libc::B9600,
        19200 => libc::B19200,
        38400 => libc::B38400,
        57600 => libc::B57600,
        115200 => libc::B115200,
        230400 => libc::B230400,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "unsupported baud rate {other} (supported: 9600, 19200, 38400, 57600, 115200)"
                ),
            ))
        }
    })
}

/// Non-blocking serial TX byte queue with optional inter-byte pacing (`--tx-gap-us`)
/// to protect non-FIFO 8250/16450 UARTs on vintage 8086 hardware.
pub struct SerialTxQueue {
    buf: VecDeque<u8>,
    tx_gap: Duration,
    next_tx_at: Instant,
}

impl SerialTxQueue {
    pub fn new(tx_gap: Duration) -> Self {
        Self {
            buf: VecDeque::new(),
            tx_gap,
            next_tx_at: Instant::now(),
        }
    }

    pub fn enqueue(&mut self, bytes: &[u8]) {
        self.buf.extend(bytes);
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn tx_gap(&self) -> Duration {
        self.tx_gap
    }

    /// Returns `None` if queue is empty, `Some(ZERO)` if ready to write immediately,
    /// or `Some(rem)` if waiting for the inter-byte pacing gap to elapse.
    pub fn time_until_next_tx(&self, now: Instant) -> Option<Duration> {
        if self.buf.is_empty() {
            return None;
        }
        if self.tx_gap.is_zero() || now >= self.next_tx_at {
            Some(Duration::ZERO)
        } else {
            Some(self.next_tx_at.duration_since(now))
        }
    }

    /// Writes ready bytes to `port` without blocking. Returns number of bytes written.
    pub fn flush(&mut self, port: &mut SerialPort, now: Instant) -> io::Result<usize> {
        if self.buf.is_empty() {
            return Ok(0);
        }

        if self.tx_gap.is_zero() {
            let mut total = 0;
            while !self.buf.is_empty() {
                let (front, _) = self.buf.as_slices();
                let n = port.write_nonblocking(front)?;
                if n == 0 {
                    break;
                }
                self.buf.drain(..n);
                total += n;
            }
            return Ok(total);
        }

        if now < self.next_tx_at {
            return Ok(0);
        }
        if let Some(&b) = self.buf.front() {
            let n = port.write_nonblocking(&[b])?;
            if n == 1 {
                self.buf.pop_front();
                self.next_tx_at = now + self.tx_gap;
                return Ok(1);
            }
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slip::{encode, SlipDecoder, END, ESC, ESC_END, ESC_ESC};
    use std::ffi::{CStr, OsStr};
    use std::path::PathBuf;

    fn open_pty() -> (libc::c_int, PathBuf) {
        unsafe {
            let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
            assert!(master >= 0, "posix_openpt failed");
            assert_eq!(libc::grantpt(master), 0);
            assert_eq!(libc::unlockpt(master), 0);
            let name_ptr = libc::ptsname(master);
            assert!(!name_ptr.is_null());
            let path = PathBuf::from(OsStr::from_bytes(CStr::from_ptr(name_ptr).to_bytes()));
            let flags = libc::fcntl(master, libc::F_GETFL);
            assert!(flags >= 0);
            assert_eq!(
                libc::fcntl(master, libc::F_SETFL, flags | libc::O_NONBLOCK),
                0
            );
            (master, path)
        }
    }

    #[test]
    fn pty_pair_transports_raw_slip_frames_and_enforces_exclusive_lock() {
        let (master, slave_path) = open_pty();
        let mut port = SerialPort::open(&slave_path, 38400).unwrap();

        // Second opener must fail with EBUSY (flock / TIOCEXCL).
        assert!(SerialPort::open(&slave_path, 38400).is_err());

        // Packet containing SLIP control bytes AND terminal control chars (Ctrl-C, XON/XOFF, CR, NUL, 0xFF).
        let payload = vec![
            0x45, 0x00, END, ESC, ESC_END, ESC_ESC, 0x03, 0x04, 0x0D, 0x11, 0x13, 0x00, 0xFF, 0x7F,
        ];
        let wire = encode(&payload);

        // Host (SerialPort/slave) -> Guest (PTY master).
        let mut txq = SerialTxQueue::new(Duration::ZERO);
        txq.enqueue(&wire);
        let written = txq.flush(&mut port, Instant::now()).unwrap();
        assert_eq!(written, wire.len());
        assert!(txq.is_empty());

        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut tmp = [0u8; 64];
        while got.len() < wire.len() && Instant::now() < deadline {
            let n = unsafe { libc::read(master, tmp.as_mut_ptr().cast(), tmp.len()) };
            if n > 0 {
                got.extend_from_slice(&tmp[..n as usize]);
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(got, wire);

        let mut dec = SlipDecoder::default();
        assert_eq!(dec.push_bytes(&got), vec![payload.clone()]);

        // Guest (PTY master) -> Host (SerialPort/slave).
        let w = unsafe { libc::write(master, wire.as_ptr().cast(), wire.len()) };
        assert_eq!(w as usize, wire.len());

        let mut rx_dec = SlipDecoder::default();
        let mut decoded = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(1);
        while decoded.is_empty() && Instant::now() < deadline {
            let n = port.read_nonblocking(&mut tmp).unwrap();
            if n > 0 {
                decoded.extend(rx_dec.push_bytes(&tmp[..n]));
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(decoded, vec![payload]);

        // Reopen succeeds cleanly after Drop restores termios and releases flock.
        drop(port);
        assert!(SerialPort::open(&slave_path, 115200).is_ok());
        unsafe {
            libc::close(master);
        }
    }

    #[test]
    fn baud_rates_supported() {
        for baud in [9600, 19200, 38400, 57600, 115200] {
            assert!(
                baud_constant(baud).is_ok(),
                "baud {baud} should be supported"
            );
        }
        assert!(baud_constant(12345).is_err());
    }

    #[test]
    fn tx_queue_inter_byte_pacing() {
        let (master, slave_path) = open_pty();
        let mut port = SerialPort::open(&slave_path, 38400).unwrap();
        let gap = Duration::from_micros(500);
        let mut txq = SerialTxQueue::new(gap);
        txq.enqueue(&[0xC0, 0x45, 0xC0]);

        let t0 = Instant::now();
        assert_eq!(txq.flush(&mut port, t0).unwrap(), 1);
        assert_eq!(txq.len(), 2);
        // Before gap elapses, no byte is emitted.
        assert_eq!(
            txq.flush(&mut port, t0 + Duration::from_micros(200))
                .unwrap(),
            0
        );
        assert!(
            txq.time_until_next_tx(t0 + Duration::from_micros(200))
                .unwrap()
                > Duration::ZERO
        );
        // After gap elapses, next byte is emitted.
        assert_eq!(txq.flush(&mut port, t0 + gap).unwrap(), 1);
        assert_eq!(txq.flush(&mut port, t0 + gap * 2).unwrap(), 1);
        assert!(txq.is_empty());

        let mut got = [0u8; 3];
        let mut total = 0;
        let deadline = Instant::now() + Duration::from_secs(1);
        while total < 3 && Instant::now() < deadline {
            let n = unsafe { libc::read(master, got[total..].as_mut_ptr().cast(), 3 - total) };
            if n > 0 {
                total += n as usize;
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(got, [0xC0, 0x45, 0xC0]);

        drop(port);
        unsafe {
            libc::close(master);
        }
    }
}
