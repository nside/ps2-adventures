//! The eight monitor primitives, with retries and chunking.

use std::fmt;
use std::io;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::proto::*;
use crate::transport::Transport;

#[derive(Debug)]
pub enum Error {
    /// The monitor did not answer. A human may need to look at the machine.
    LinkDown(String),
    /// DOS stayed busy for the whole grace period; try again later.
    Busy,
    /// The monitor rejected the command (unknown, or malformed arguments).
    BadCommand,
    /// A DOS call failed with this error code.
    Dos { op: &'static str, code: u16 },
    /// A BIOS disk call failed with this status.
    Bios { op: &'static str, code: u8 },
    /// The request cannot be carried out as given.
    Invalid(String),
    Io(io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::LinkDown(why) => write!(f, "link down: {why}"),
            Error::Busy => write!(f, "DOS is busy; the call was not run"),
            Error::BadCommand => write!(f, "the monitor rejected the command"),
            Error::Dos { op, code } => {
                write!(f, "{op} failed: DOS error {code} ({})", dos_error_name(*code))
            }
            Error::Bios { op, code } => write!(f, "{op} failed: BIOS disk status 0x{code:02X}"),
            Error::Invalid(why) => write!(f, "{why}"),
            Error::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub fn dos_error_name(code: u16) -> &'static str {
    match code {
        1 => "invalid function",
        2 => "file not found",
        3 => "path not found",
        4 => "too many open files",
        5 => "access denied",
        6 => "invalid handle",
        8 => "not enough memory",
        15 => "invalid drive",
        16 => "cannot remove current directory",
        18 => "no more files",
        19 => "disk is write-protected",
        21 => "drive not ready",
        23 => "data error",
        27 => "sector not found",
        29 => "write fault",
        30 => "read fault",
        31 => "general failure",
        32 => "sharing violation",
        80 => "file exists",
        83 => "critical error (device not ready?)",
        _ => "unknown",
    }
}

/// Retry and timing knobs. The defaults suit both the emulator and a USB adapter.
#[derive(Clone, Debug)]
pub struct Options {
    /// How long to wait for the ready byte after sending attention.
    pub ready_timeout: Duration,
    /// Base time allowed for a reply to start, before payload time is added.
    pub reply_timeout: Duration,
    /// Extra time for calls that may be deferred until DOS is free (the
    /// monitor itself gives up after about 2 s and answers BUSY).
    pub dos_grace: Duration,
    pub attempts: u32,
    /// Pause before a retry. Must exceed the monitor's per-byte receive
    /// timeout (about 0.28 s) so a receiver stuck mid-frame is idle again.
    pub retry_pause: Duration,
    /// Most data bytes per POKE frame. Smaller frames cost more round trips
    /// but lose less when a byte is dropped; the emulator path uses 124.
    pub max_poke: usize,
    pub baud: u32,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            ready_timeout: Duration::from_millis(400),
            reply_timeout: Duration::from_millis(1200),
            dos_grace: Duration::from_millis(3500),
            attempts: 6,
            retry_pause: Duration::from_millis(350),
            max_poke: MAX_RX - 4,
            baud: 115_200,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub commands: u64,
    pub retries: u64,
    /// Frames the monitor reported as damaged on arrival.
    pub damaged: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
}

pub struct Client {
    t: Box<dyn Transport>,
    seq: u8,
    pub opts: Options,
    pub info: Info,
    pub stats: Stats,
}

enum ReplyError {
    Timeout(&'static str),
    Corrupt(&'static str),
    Io(io::Error),
}

impl Client {
    /// Opens a session: asks the monitor who it is.
    pub fn connect(t: Box<dyn Transport>, opts: Options) -> Result<Client> {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let mut c = Client {
            t,
            seq: (seed >> 8) as u8,
            opts,
            info: Info::default(),
            stats: Stats::default(),
        };
        c.refresh_info()?;
        Ok(c)
    }

    /// Re-reads the info block (video mode, InDOS, idle counter change over time).
    pub fn refresh_info(&mut self) -> Result<&Info> {
        let reply = self.exchange(CMD_INFO, &[], Duration::ZERO)?;
        self.info = Info::parse(&reply)
            .ok_or_else(|| Error::LinkDown("short INFO reply".into()))?;
        Ok(&self.info)
    }

    fn wire_time(&self, bytes: usize) -> Duration {
        // 10 bits per byte, plus half again for slack.
        Duration::from_micros(bytes as u64 * 15_000_000 / self.opts.baud.max(1) as u64)
    }

    /// One command, retried with the same sequence number until it gets a
    /// verified reply. `extra` is added to the reply timeout.
    fn exchange(&mut self, cmd: u8, payload: &[u8], extra: Duration) -> Result<Vec<u8>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let frame = encode_request(cmd, seq, payload);
        let reply_timeout = self.opts.reply_timeout + extra;
        self.stats.commands += 1;

        let mut last = String::from("no attempt made");
        for attempt in 0..self.opts.attempts {
            if attempt > 0 {
                self.stats.retries += 1;
                std::thread::sleep(self.opts.retry_pause);
            }
            self.t.discard_input()?;
            self.t.write_all(&[ATTN])?;
            self.stats.bytes_out += 1;
            if !self.wait_for(RDY, self.opts.ready_timeout)? {
                last = "no ready byte after attention".into();
                continue;
            }
            self.t.write_all(&frame)?;
            self.stats.bytes_out += frame.len() as u64;

            match self.read_reply(reply_timeout) {
                // A damaged frame may not even have carried our sequence number.
                Ok((ST_BAD_FRAME, _, _)) => {
                    last = "monitor saw a damaged frame".into();
                    self.stats.damaged += 1;
                    self.t.slow_down();
                }
                Ok((_, got, _)) if got != seq => last = "reply to a different request".into(),
                Ok((ST_OK, _, data)) => {
                    self.t.frame_ok();
                    return Ok(data);
                }
                Ok((ST_BAD_CMD, _, _)) => return Err(Error::BadCommand),
                Ok((ST_BUSY, _, _)) => return Err(Error::Busy),
                Ok((other, _, _)) => last = format!("unknown status {other}"),
                Err(ReplyError::Timeout(what)) => last = format!("timed out waiting for {what}"),
                Err(ReplyError::Corrupt(what)) => last = format!("damaged reply ({what})"),
                Err(ReplyError::Io(e)) => return Err(Error::Io(e)),
            }
        }
        Err(Error::LinkDown(format!("{last} ({} attempts)", self.opts.attempts)))
    }

    fn wait_for(&mut self, wanted: u8, timeout: Duration) -> io::Result<bool> {
        let deadline = Instant::now() + timeout;
        let mut b = [0u8; 1];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if self.t.read(&mut b, left)? == 1 {
                self.stats.bytes_in += 1;
                if b[0] == wanted {
                    return Ok(true);
                }
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
        }
    }

    fn read_exact(&mut self, buf: &mut [u8], gap: Duration) -> std::result::Result<bool, io::Error> {
        let mut got = 0;
        while got < buf.len() {
            let n = self.t.read(&mut buf[got..], gap)?;
            if n == 0 {
                return Ok(false);
            }
            got += n;
        }
        self.stats.bytes_in += buf.len() as u64;
        Ok(true)
    }

    /// Returns (status, sequence number, payload) of one checksum-verified reply.
    fn read_reply(
        &mut self,
        timeout: Duration,
    ) -> std::result::Result<(u8, u8, Vec<u8>), ReplyError> {
        match self.wait_for(SYNC, timeout) {
            Ok(true) => {}
            Ok(false) => return Err(ReplyError::Timeout("a reply")),
            Err(e) => return Err(ReplyError::Io(e)),
        }
        let gap = Duration::from_millis(300);
        let mut head = [0u8; 4];
        match self.read_exact(&mut head, gap) {
            Ok(true) => {}
            Ok(false) => return Err(ReplyError::Timeout("the reply header")),
            Err(e) => return Err(ReplyError::Io(e)),
        }
        let len = u16::from_le_bytes([head[2], head[3]]) as usize;
        if len > MAX_TX {
            return Err(ReplyError::Corrupt("length out of range"));
        }
        let mut body = vec![0u8; len + 2];
        match self.read_exact(&mut body, gap) {
            Ok(true) => {}
            Ok(false) => return Err(ReplyError::Timeout("the reply body")),
            Err(e) => return Err(ReplyError::Io(e)),
        }
        let crc_rx = u16::from_le_bytes([body[len], body[len + 1]]);
        body.truncate(len);
        let mut check = head.to_vec();
        check.extend_from_slice(&body);
        if crc16(&check) != crc_rx {
            return Err(ReplyError::Corrupt("checksum"));
        }
        Ok((head[0], head[1], body))
    }

    // ---- primitives -------------------------------------------------------

    /// Reads `len` bytes starting at `seg:off`. The offset wraps within the
    /// segment, as it does on the 8086.
    pub fn peek(&mut self, seg: u16, off: u16, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut off = off;
        while out.len() < len {
            let n = (len - out.len()).min(MAX_TX);
            let mut p = Vec::with_capacity(6);
            p.extend_from_slice(&off.to_le_bytes());
            p.extend_from_slice(&seg.to_le_bytes());
            p.extend_from_slice(&(n as u16).to_le_bytes());
            let extra = self.wire_time(n);
            let chunk = self.exchange(CMD_PEEK, &p, extra)?;
            if chunk.len() != n {
                return Err(Error::LinkDown("PEEK returned the wrong length".into()));
            }
            out.extend_from_slice(&chunk);
            off = off.wrapping_add(n as u16);
        }
        Ok(out)
    }

    /// Reads from a 20-bit linear address, crossing segments as needed.
    pub fn peek_linear(&mut self, addr: u32, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut addr = addr & 0xF_FFFF;
        while out.len() < len {
            let n = (len - out.len()).min(MAX_TX);
            out.extend(self.peek((addr >> 4) as u16, (addr & 0xF) as u16, n)?);
            addr = (addr + n as u32) & 0xF_FFFF;
        }
        Ok(out)
    }

    pub fn poke(&mut self, seg: u16, off: u16, data: &[u8]) -> Result<()> {
        let mut off = off;
        for chunk in data.chunks(self.opts.max_poke.clamp(1, MAX_RX - 4)) {
            let mut p = Vec::with_capacity(chunk.len() + 4);
            p.extend_from_slice(&off.to_le_bytes());
            p.extend_from_slice(&seg.to_le_bytes());
            p.extend_from_slice(chunk);
            self.exchange(CMD_POKE, &p, Duration::ZERO)?;
            off = off.wrapping_add(chunk.len() as u16);
        }
        Ok(())
    }

    /// Reads one I/O port `count` times.
    pub fn port_in(&mut self, port: u16, count: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        while out.len() < count {
            let n = (count - out.len()).min(MAX_IN);
            let mut p = port.to_le_bytes().to_vec();
            p.push(n as u8);
            out.extend(self.exchange(CMD_IN, &p, Duration::ZERO)?);
        }
        Ok(out)
    }

    /// Writes each byte of `data` to one I/O port, in order.
    pub fn port_out(&mut self, port: u16, data: &[u8]) -> Result<()> {
        for chunk in data.chunks(MAX_RX - 2) {
            let mut p = port.to_le_bytes().to_vec();
            p.extend_from_slice(chunk);
            self.exchange(CMD_OUT, &p, Duration::ZERO)?;
        }
        Ok(())
    }

    /// Software interrupt. Set `dos` for anything that enters DOS or the disk
    /// BIOS so the monitor waits for a safe moment.
    pub fn int(&mut self, n: u8, regs: &Regs, dos: bool) -> Result<Regs> {
        self.int_timeout(n, regs, dos, Duration::from_secs(4))
    }

    pub fn int_timeout(&mut self, n: u8, regs: &Regs, dos: bool, run: Duration) -> Result<Regs> {
        let mut p = vec![n, if dos { FLAG_DOS } else { 0 }];
        p.extend_from_slice(&regs.to_request());
        let extra = run + if dos { self.opts.dos_grace } else { Duration::ZERO };
        let reply = self.exchange(CMD_INT, &p, extra)?;
        Regs::from_reply(&reply).ok_or_else(|| Error::LinkDown("short INT reply".into()))
    }

    /// Far call; the routine must return with RETF. `run` is how long the
    /// routine itself may take.
    pub fn call(&mut self, seg: u16, off: u16, regs: &Regs, dos: bool, run: Duration) -> Result<Regs> {
        let mut p = vec![0, if dos { FLAG_DOS } else { 0 }];
        p.extend_from_slice(&regs.to_request());
        p.extend_from_slice(&off.to_le_bytes());
        p.extend_from_slice(&seg.to_le_bytes());
        let extra = run + if dos { self.opts.dos_grace } else { Duration::ZERO };
        let reply = self.exchange(CMD_CALL, &p, extra)?;
        Regs::from_reply(&reply).ok_or_else(|| Error::LinkDown("short CALL reply".into()))
    }

    /// Appends `(ascii, scancode)` pairs to the BIOS keyboard buffer and
    /// returns how many fitted (it holds 15).
    pub fn keys(&mut self, pairs: &[(u8, u8)]) -> Result<usize> {
        if pairs.len() * 2 > MAX_RX {
            return Err(Error::Invalid("too many keys in one request".into()));
        }
        let p: Vec<u8> = pairs.iter().flat_map(|&(a, s)| [a, s]).collect();
        let reply = self.exchange(CMD_KEYS, &p, Duration::ZERO)?;
        reply
            .first()
            .map(|&n| n as usize)
            .ok_or_else(|| Error::LinkDown("short KEYS reply".into()))
    }

    /// Terminates the program in the foreground, as if it had exited with
    /// code 255. Returns `Busy` if it is inside a DOS call right now (then a
    /// Ctrl+C keystroke is the better tool). Interrupt vectors the program
    /// hooked stay hooked, so this is a rescue, not a clean shutdown.
    pub fn abort_program(&mut self) -> Result<()> {
        self.exchange(CMD_ABORT, &[], Duration::ZERO).map(|_| ())
    }
}
