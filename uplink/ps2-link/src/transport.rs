//! Byte transports: a real serial device or the pty 86Box exposes for COM1.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

pub trait Transport: Send {
    fn write_all(&mut self, data: &[u8]) -> io::Result<()>;

    /// Reads up to `buf.len()` bytes, waiting at most `timeout` for the first
    /// one. Returns 0 on timeout.
    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;

    /// Throws away whatever input is already queued.
    fn discard_input(&mut self) -> io::Result<()> {
        let mut junk = [0u8; 256];
        while self.read(&mut junk, Duration::ZERO)? > 0 {}
        Ok(())
    }

    /// Called when the far end reports that a frame arrived damaged. A
    /// transport that paces its output can pace it more gently from now on.
    fn slow_down(&mut self) {}

    /// Called after every frame that got through. A transport that slowed
    /// down can work its way back towards its normal pace.
    fn frame_ok(&mut self) {}
}

/// A tty opened raw, 8N1, no flow control. Works for USB serial adapters
/// (`/dev/cu.usbserial-*`) and for pty slaves.
pub struct SerialFd {
    fd: libc::c_int,
    /// Pause after every transmitted byte. Zero for real hardware, where the
    /// UART paces itself. 86Box hands host bytes to its FIFO-less emulated
    /// UART as fast as they arrive, so the emulator needs about 2 ms.
    tx_gap: Duration,
    /// The configured pause; `tx_gap` rises above it after damaged frames
    /// and drifts back after a run of good ones.
    base_gap: Duration,
    good_frames: u32,
}

impl SerialFd {
    pub fn open(path: &Path, baud: u32) -> io::Result<SerialFd> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
        // SAFETY: plain libc calls on a descriptor this struct owns.
        unsafe {
            let fd = libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let port = SerialFd { fd, tx_gap: Duration::ZERO, base_gap: Duration::ZERO, good_frames: 0 };

            // One owner at a time; a second opener gets EBUSY. TIOCEXCL guards
            // real serial devices; flock also guards pty slaves (where macOS
            // ignores TIOCEXCL).
            libc::ioctl(fd, libc::TIOCEXCL as _);
            if libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Err(io::Error::from_raw_os_error(libc::EBUSY));
                }
            }

            let mut tio: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut tio) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::cfmakeraw(&mut tio);
            tio.c_cflag |= libc::CLOCAL | libc::CREAD;
            tio.c_cflag &= !(libc::CRTSCTS | libc::CSTOPB | libc::PARENB);
            tio.c_cc[libc::VMIN] = 0;
            tio.c_cc[libc::VTIME] = 0;
            // A pty ignores the speed; a real port needs it.
            libc::cfsetspeed(&mut tio, baud_constant(baud)?);
            if libc::tcsetattr(fd, libc::TCSANOW, &tio) != 0 {
                return Err(io::Error::last_os_error());
            }
            // Assert DTR and RTS so a null-modem cable raises DSR and CTS on
            // the PS/2 (BIOS INT 14h / DOS `DEBUG < COM1` refuses to read
            // without them). Ignored harmlessly on a pty.
            let modem: libc::c_int = libc::TIOCM_DTR | libc::TIOCM_RTS;
            libc::ioctl(fd, libc::TIOCMBIS as _, &modem);
            libc::tcflush(fd, libc::TCIOFLUSH);
            Ok(port)
        }
    }

    /// The current pause after every transmitted byte.
    pub fn tx_gap(&self) -> Duration {
        self.tx_gap
    }

    /// Sets the pause inserted after every transmitted byte.
    pub fn with_tx_gap(mut self, gap: Duration) -> SerialFd {
        self.tx_gap = gap;
        self.base_gap = gap;
        self
    }

    fn write_some(&mut self, mut data: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !data.is_empty() {
            // SAFETY: data points at `data.len()` readable bytes.
            let n = unsafe { libc::write(self.fd, data.as_ptr().cast(), data.len()) };
            if n > 0 {
                data = &data[n as usize..];
                continue;
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => {
                    if Instant::now() > deadline {
                        return Err(io::Error::new(io::ErrorKind::TimedOut, "serial write stalled"));
                    }
                    self.wait(libc::POLLOUT, Duration::from_millis(100))?;
                }
                io::ErrorKind::Interrupted => {}
                _ => return Err(err),
            }
        }
        Ok(())
    }

    fn wait(&self, events: libc::c_short, timeout: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd { fd: self.fd, events, revents: 0 };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        loop {
            // SAFETY: pfd is a valid pollfd for the duration of the call.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc > 0 && pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
                && pfd.revents & events == 0
            {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "serial device went away"));
            }
            return Ok(rc > 0);
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
fn baud_constant(baud: u32) -> io::Result<libc::speed_t> {
    Ok(baud as libc::speed_t)
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
fn baud_constant(baud: u32) -> io::Result<libc::speed_t> {
    Ok(match baud {
        9600 => libc::B9600,
        19200 => libc::B19200,
        38400 => libc::B38400,
        57600 => libc::B57600,
        115200 => libc::B115200,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported baud rate {other}"),
            ))
        }
    })
}

impl Transport for SerialFd {
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.tx_gap.is_zero() {
            return self.write_some(data);
        }
        for byte in data.chunks(1) {
            self.write_some(byte)?;
            // Sleep most of the gap, then spin: sleep alone overshoots.
            let until = Instant::now() + self.tx_gap;
            if self.tx_gap > Duration::from_millis(1) {
                std::thread::sleep(self.tx_gap - Duration::from_millis(1));
            }
            while Instant::now() < until {
                std::hint::spin_loop();
            }
        }
        Ok(())
    }

    fn slow_down(&mut self) {
        // Only the emulator path is paced. Its tolerance drifts with host
        // scheduling (worse when the 86Box window is in the background), so
        // back off by half again each time, up to 12 ms per byte.
        if !self.tx_gap.is_zero() {
            self.tx_gap = (self.tx_gap * 3 / 2).min(Duration::from_millis(12));
            self.good_frames = 0;
        }
    }

    fn frame_ok(&mut self) {
        if self.tx_gap > self.base_gap {
            self.good_frames += 1;
            if self.good_frames >= 12 {
                self.good_frames = 0;
                self.tx_gap = (self.tx_gap * 4 / 5).max(self.base_gap);
            }
        }
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.wait(libc::POLLIN, timeout)? {
            return Ok(0);
        }
        // SAFETY: buf points at `buf.len()` writable bytes.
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
}

impl Drop for SerialFd {
    fn drop(&mut self) {
        // SAFETY: fd is owned and still open.
        unsafe {
            libc::flock(self.fd, libc::LOCK_UN);
            libc::ioctl(self.fd, libc::TIOCNXCL as _);
            libc::close(self.fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            (master, path)
        }
    }

    #[test]
    fn pty_round_trips_raw_bytes_and_enforces_exclusive_open() {
        let (master, slave_path) = open_pty();
        unsafe {
            let mut port = SerialFd::open(&slave_path, 115_200).unwrap();
            assert!(SerialFd::open(&slave_path, 115_200).is_err(), "second open should fail with TIOCEXCL");

            // Control bytes (Ctrl+C, CR, XON, XOFF, ATTN) must pass untouched in raw mode.
            let sample = [0x03u8, 0x0D, 0x11, 0x13, 0xA5, 0x00, 0xFF];
            port.write_all(&sample).unwrap();
            let mut got = [0u8; 7];
            let n = libc::read(master, got.as_mut_ptr().cast(), got.len());
            assert_eq!(n as usize, sample.len());
            assert_eq!(got, sample);

            assert_eq!(libc::write(master, sample.as_ptr().cast(), sample.len()), sample.len() as isize);
            let mut rx = [0u8; 7];
            let mut total = 0;
            while total < sample.len() {
                let r = port.read(&mut rx[total..], Duration::from_millis(200)).unwrap();
                assert!(r > 0);
                total += r;
            }
            assert_eq!(rx, sample);

            drop(port);
            assert!(SerialFd::open(&slave_path, 115_200).is_ok(), "reopen should succeed after drop");
            libc::close(master);
        }
    }

    #[test]
    fn adaptive_pacing_backs_off_and_recovers() {
        let (master, slave_path) = open_pty();
        let mut port = SerialFd::open(&slave_path, 115_200)
            .unwrap()
            .with_tx_gap(Duration::from_millis(2));
        assert_eq!(port.tx_gap(), Duration::from_millis(2));
        port.slow_down();
        assert_eq!(port.tx_gap(), Duration::from_millis(3));
        for _ in 0..12 {
            port.frame_ok();
        }
        assert!(port.tx_gap() < Duration::from_millis(3));
        assert!(port.tx_gap() >= Duration::from_millis(2));
        unsafe {
            libc::close(master);
        }
    }
}
