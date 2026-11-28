//! Safe `#![no_std]` runtime wrappers for **ELKS Linux-8086** (`--format elks`).
//!
//! All calls go directly through ELKS `INT 80h` syscalls emitted by `wasm86`.
//! Do not mix DOS-only modules (`dos`, `bios`, `video`, `keyboard`) in an ELKS
//! binary; use this module together with `wasm86_sdk::elks_entry!`, `print!`,
//! `println!`, and `far` helpers.

use crate::raw;

/// ELKS `open()` flags (`include/linuxmt/fcntl.h`).
pub const O_RDONLY: i32 = 0;
/// Open for writing only.
pub const O_WRONLY: i32 = 1;
/// Open for reading and writing.
pub const O_RDWR: i32 = 2;
/// Create file if it does not exist.
pub const O_CREAT: i32 = 0o100;
/// Truncate file to zero length.
pub const O_TRUNC: i32 = 0o1000;
/// Append on each write.
pub const O_APPEND: i32 = 0o2000;
/// Non-blocking I/O.
pub const O_NONBLOCK: i32 = 0o4000;

/// ELKS `AF_INET` address family (`include/linuxmt/socket.h` — `0`, NOT `2`!).
pub const AF_INET: i32 = 0;
/// ELKS `SOCK_STREAM` (TCP).
pub const SOCK_STREAM: i32 = 1;
/// `SOL_SOCKET` level for `setsockopt`.
pub const SOL_SOCKET: i32 = 1;
/// `SO_LINGER` option name.
pub const SO_LINGER: i32 = 13;

/// `TCGETS` terminal ioctl (`'T'<<8 | 0x01`).
pub const TCGETS: i32 = 0x5401;
/// `TCSETS` terminal ioctl (`'T'<<8 | 0x02`).
pub const TCSETS: i32 = 0x5402;
/// `TIOCGWINSZ` window size ioctl (`'T'<<8 | 0x13`).
pub const TIOCGWINSZ: i32 = 0x5413;

/// ELKS `struct termios` (`c_iflag/oflag/cflag/lflag: u32`, `c_line: u8`, `c_cc: [u8; 17]` = 34 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Termios {
    /// Input mode flags.
    pub c_iflag: u32,
    /// Output mode flags.
    pub c_oflag: u32,
    /// Control mode flags.
    pub c_cflag: u32,
    /// Local mode flags.
    pub c_lflag: u32,
    /// Line discipline.
    pub c_line: u8,
    /// Control characters (`NCCS = 17`).
    pub c_cc: [u8; 17],
}

impl Termios {
    /// Zero-initialized `Termios`.
    pub const fn zeroed() -> Self {
        Self { c_iflag: 0, c_oflag: 0, c_cflag: 0, c_lflag: 0, c_line: 0, c_cc: [0; 17] }
    }

    /// Configures raw-ish interactive TUI input (disables `ICANON`, `ECHO`, `ISIG`, `ICRNL`, `IXON`;
    /// sets `VMIN = 1`, `VTIME = 0`, keeps `OPOST | ONLCR` so `\n` renders cleanly).
    pub fn make_tui_raw(&mut self) {
        const ICRNL: u32 = 0o000400;
        const IXON: u32 = 0o002000;
        const ISIG: u32 = 0o000001;
        const ICANON: u32 = 0o000002;
        const ECHO: u32 = 0o000010;
        const IEXTEN: u32 = 0o100000;
        const VTIME: usize = 5;
        const VMIN: usize = 6;

        self.c_iflag &= !(ICRNL | IXON);
        self.c_lflag &= !(ISIG | ICANON | ECHO | IEXTEN);
        self.c_cc[VMIN] = 1;
        self.c_cc[VTIME] = 0;
    }
}

/// Declares an ELKS Linux-8086 entry point and panic handler (no BIOS/DOS calls).
#[macro_export]
macro_rules! elks_entry {
    ($main:path) => {
        #[no_mangle]
        pub extern "C" fn _start() {
            let f: fn() = $main;
            f();
        }

        #[panic_handler]
        fn __wasm86_elks_panic(_info: &core::panic::PanicInfo) -> ! {
            let _ = $crate::elks::write_all(2, b"\n[PANIC] wasm86/elks abort\n");
            $crate::process::exit(255)
        }
    };
}

/// Terminates the ELKS process with `code`.
pub fn exit(code: i32) -> ! {
    unsafe { raw::exit(code) }
}

/// Single POSIX `read(fd, buf)`. Returns bytes read (`0` = EOF) or `Err(errno)`.
pub fn read(fd: i32, buf: &mut [u8]) -> Result<usize, i32> {
    if buf.is_empty() {
        return Ok(0);
    }
    let len = buf.len().min(512) as i32;
    let rc = unsafe { raw::elks_read(fd, buf.as_mut_ptr(), len) };
    if rc < 0 {
        Err(-rc)
    } else {
        Ok(rc as usize)
    }
}

/// Single POSIX `write(fd, buf)`. Returns bytes written or `Err(errno)`.
pub fn write(fd: i32, buf: &[u8]) -> Result<usize, i32> {
    if buf.is_empty() {
        return Ok(0);
    }
    let len = buf.len().min(512) as i32;
    let rc = unsafe { raw::elks_write(fd, buf.as_ptr(), len) };
    if rc < 0 {
        Err(-rc)
    } else {
        Ok(rc as usize)
    }
}

/// Writes the full slice `buf` to `fd`, looping across chunks.
pub fn write_all(fd: i32, mut buf: &[u8]) -> Result<(), i32> {
    while !buf.is_empty() {
        let n = write(fd, buf)?;
        if n == 0 {
            return Err(5); // EIO
        }
        buf = &buf[n..];
    }
    Ok(())
}

/// Opens a file path (need not be NUL-terminated; copied up to 255 bytes).
pub fn open(path: &[u8], flags: i32, mode: i32) -> Result<i32, i32> {
    let mut z = [0u8; 256];
    let n = path.len().min(255);
    z[..n].copy_from_slice(&path[..n]);
    z[n] = 0;
    let rc = unsafe { raw::elks_open(z.as_ptr(), flags, mode) };
    if rc < 0 {
        Err(-rc)
    } else {
        Ok(rc)
    }
}

/// Closes a file or socket descriptor.
pub fn close(fd: i32) {
    let _ = unsafe { raw::elks_close(fd) };
}

/// Gets `Termios` for terminal `fd` (typically `0` = stdin).
pub fn tcgetattr(fd: i32) -> Result<Termios, i32> {
    let mut t = Termios::zeroed();
    let rc = unsafe {
        raw::elks_ioctl(
            fd,
            TCGETS,
            (&mut t as *mut Termios).cast::<u8>(),
            core::mem::size_of::<Termios>() as i32,
        )
    };
    if rc < 0 {
        Err(-rc)
    } else {
        Ok(t)
    }
}

/// Sets `Termios` immediately for terminal `fd`.
pub fn tcsetattr(fd: i32, t: &Termios) -> Result<(), i32> {
    let mut copy = *t;
    let rc = unsafe {
        raw::elks_ioctl(
            fd,
            TCSETS,
            (&mut copy as *mut Termios).cast::<u8>(),
            core::mem::size_of::<Termios>() as i32,
        )
    };
    if rc < 0 {
        Err(-rc)
    } else {
        Ok(())
    }
}

/// Queries terminal `(rows, cols)` via `TIOCGWINSZ`, falling back to `(25, 80)`.
pub fn winsize(fd: i32) -> (u16, u16) {
    let mut ws = [0u16; 4];
    let rc = unsafe { raw::elks_ioctl(fd, TIOCGWINSZ, ws.as_mut_ptr().cast::<u8>(), 8) };
    if rc >= 0 && ws[0] >= 10 && ws[1] >= 40 {
        (ws[0], ws[1])
    } else {
        (25, 80)
    }
}

/// Waits for `fd` to become readable within `(tv_sec, tv_usec)`.
/// Pass `tv_sec < 0` to wait indefinitely. Returns `Ok(true)` if ready, `Ok(false)` on timeout.
pub fn wait_readable(fd: i32, tv_sec: i32, tv_usec: i32) -> Result<bool, i32> {
    if !(0..20).contains(&fd) {
        return Err(9); // EBADF
    }
    let mut rfds: u32 = 1u32 << (fd as u32);
    let rc = unsafe { raw::elks_select(fd + 1, &mut rfds, core::ptr::null_mut(), tv_sec, tv_usec) };
    if rc < 0 {
        Err(-rc)
    } else {
        Ok(rc > 0 && (rfds & (1u32 << (fd as u32))) != 0)
    }
}

/// Returns `(tv_sec, tv_usec)` from ELKS `gettimeofday`.
pub fn gettimeofday() -> (u32, u32) {
    let mut out = [0u32; 2];
    let _ = unsafe { raw::elks_gettime(out.as_mut_ptr()) };
    (out[0], out[1])
}

/// Number of command-line arguments (`argc`).
pub fn argc() -> usize {
    let n = unsafe { raw::elks_argc() };
    if n < 0 {
        0
    } else {
        n as usize
    }
}

/// Copies `argv[idx]` into `dst`, returning the slice if present.
pub fn argv(idx: usize, dst: &mut [u8]) -> Option<&[u8]> {
    let rc = unsafe { raw::elks_argv(idx as i32, dst.as_mut_ptr(), dst.len() as i32) };
    if rc < 0 {
        None
    } else {
        Some(&dst[..rc as usize])
    }
}

/// Looks up environment variable `name` (not NUL-terminated) into `dst`.
pub fn getenv<'a>(name: &[u8], dst: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut z = [0u8; 64];
    let n = name.len().min(63);
    z[..n].copy_from_slice(&name[..n]);
    z[n] = 0;
    let rc = unsafe { raw::elks_getenv(z.as_ptr(), dst.as_mut_ptr(), dst.len() as i32) };
    if rc < 0 {
        None
    } else {
        Some(&dst[..rc as usize])
    }
}

/// Allocates `bytes` of ELKS far RAM via `sys_fmemalloc`, returning its 16-bit segment.
pub fn fmemalloc_bytes(bytes: u32) -> Result<u16, i32> {
    let paras = bytes.div_ceil(16) as i32;
    let rc = unsafe { raw::elks_fmemalloc(paras) };
    if rc < 0 {
        Err(-rc)
    } else {
        Ok(rc as u16)
    }
}

/// Frees an ELKS far RAM segment allocated by [`fmemalloc_bytes`].
pub fn fmemfree(seg: u16) {
    let _ = unsafe { raw::elks_fmemfree(seg as i32) };
}

/// Copies `src` from linear memory to far segment `seg:off`.
pub fn write_far(seg: u16, off: u16, src: &[u8]) {
    if !src.is_empty() {
        unsafe { raw::write_bytes_far(seg as i32, off as i32, src.as_ptr(), src.len() as i32) };
    }
}

/// Copies `dst.len()` bytes from far segment `seg:off` into linear memory `dst`.
pub fn read_far(seg: u16, off: u16, dst: &mut [u8]) {
    if !dst.is_empty() {
        unsafe { raw::read_bytes_far(seg as i32, off as i32, dst.as_mut_ptr(), dst.len() as i32) };
    }
}

/// ELKS `struct sockaddr_in` (8 bytes exact: family, big-endian port, 4-byte IPv4).
#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
}

/// Connected ELKS TCP socket (`ktcp` `AF_INET`, `SOCK_STREAM`).
pub struct TcpStream {
    fd: i32,
}

impl TcpStream {
    /// Connects to IPv4 `ip:port` via ELKS `ktcp` (handles the mandatory
    /// `bind(INADDR_ANY, PORT_ANY)` before `connect` required by ELKS `af_inet.c`).
    pub fn connect(ip: [u8; 4], port: u16) -> Result<Self, i32> {
        let fd = unsafe { raw::elks_socket(AF_INET, SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(-fd);
        }

        let local = SockAddrIn { sin_family: AF_INET as u16, sin_port: 0, sin_addr: [0; 4] };
        let rc = unsafe { raw::elks_bind(fd, (&local as *const SockAddrIn).cast::<u8>(), 8) };
        if rc < 0 {
            close(fd);
            return Err(-rc);
        }

        let remote = SockAddrIn { sin_family: AF_INET as u16, sin_port: port.to_be(), sin_addr: ip };
        let rc = unsafe { raw::elks_connect(fd, (&remote as *const SockAddrIn).cast::<u8>(), 8) };
        if rc < 0 {
            close(fd);
            return Err(-rc);
        }

        Ok(Self { fd })
    }

    /// Underlying ELKS file descriptor.
    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// Reads up to `buf.len().min(512)` bytes (`0` = EOF).
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        read(self.fd, buf)
    }

    /// Writes the entire slice to the TCP stream.
    pub fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        write_all(self.fd, buf)
    }

    /// Enables or disables TCP RST-on-close (`SO_LINGER` with `l_linger = 0`).
    pub fn set_rst_on_close(&mut self, rst: bool) {
        let linger: [i16; 2] = [if rst { 1 } else { 0 }, 0];
        let _ =
            unsafe { raw::elks_setsockopt(self.fd, SOL_SOCKET, SO_LINGER, linger.as_ptr().cast::<u8>(), 4) };
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if self.fd >= 0 {
            close(self.fd);
            self.fd = -1;
        }
    }
}
