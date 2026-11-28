//! Remote-control session for ELKS Linux-8086 over Telnet/TCP (e.g. via
//! `serial-nat -L 2323:23`).
//!
//! Layers:
//! - [`TelnetFilter`]: stateful RFC 854 Telnet IAC negotiation & subnegotiation
//!   filter (`DO`/`DONT`/`WILL`/`WONT`, `SB..SE` skip, `IAC IAC` unescape).
//! - [`ElksSession`]: generic over any `T: Read + Write` (with [`ElksSession::connect_tcp`]
//!   for real sockets), providing auto-login, deterministic sentinel-framed shell
//!   execution (`exec`), octal/hex chunked file transfer (`read_file` / `write_file`),
//!   raw-device path safety validation, and system status inspection (`status`).

use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::client::{Error, Result};

/// Default Telnet endpoint exposed by `serial-nat -L 2323:23`.
pub const DEFAULT_ELKS_ADDR: &str = "127.0.0.1:2323";

/// Default login user on ELKS Linux-8086.
pub const DEFAULT_ELKS_USER: &str = "root";

// RFC 854 Telnet command bytes.
pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;
pub const SB: u8 = 250;
pub const SE: u8 = 240;

/// Combined `Read + Write + Send` stream trait so [`ElksSession`] can hold either
/// a concrete stream (e.g. `TcpStream`) or a boxed dynamic transport.
pub trait ReadWrite: Read + Write + Send {}

impl<T: Read + Write + Send> ReadWrite for T {}

// ---- RFC 854 Telnet IAC filter ----------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FilterState {
    Data,
    Iac,
    Negotiate(u8),
    Subneg,
    SubnegIac,
}

/// Stateful RFC 854 Telnet IAC filter.
///
/// Strips Telnet command/negotiation bytes from the incoming byte stream,
/// unescapes `IAC IAC` to a literal `0xFF`, skips `IAC SB ... IAC SE`
/// subnegotiation blocks, and emits minimal loop-free refusals:
/// - `IAC DO <opt>`   -> `IAC WONT <opt>`
/// - `IAC WILL <opt>` -> `IAC DONT <opt>`
/// - `IAC DONT <opt>` / `IAC WONT <opt>` -> no reply (already disabled).
#[derive(Clone, Debug)]
pub struct TelnetFilter {
    state: FilterState,
}

impl Default for TelnetFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl TelnetFilter {
    pub fn new() -> Self {
        Self {
            state: FilterState::Data,
        }
    }

    /// Processes an incoming chunk of raw Telnet bytes.
    ///
    /// Returns `(clean_data, negotiation_replies)` where `negotiation_replies`
    /// should be written back to the peer immediately.
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut data = Vec::with_capacity(input.len());
        let mut reply = Vec::new();
        for &b in input {
            match self.state {
                FilterState::Data => {
                    if b == IAC {
                        self.state = FilterState::Iac;
                    } else {
                        data.push(b);
                    }
                }
                FilterState::Iac => match b {
                    IAC => {
                        data.push(IAC);
                        self.state = FilterState::Data;
                    }
                    DO | DONT | WILL | WONT => {
                        self.state = FilterState::Negotiate(b);
                    }
                    SB => {
                        self.state = FilterState::Subneg;
                    }
                    _ => {
                        // Two-byte Telnet command (NOP, GA, AYT, BRK, ...): ignore.
                        self.state = FilterState::Data;
                    }
                },
                FilterState::Negotiate(cmd) => {
                    match cmd {
                        DO => reply.extend_from_slice(&[IAC, WONT, b]),
                        WILL => reply.extend_from_slice(&[IAC, DONT, b]),
                        _ => {}
                    }
                    self.state = FilterState::Data;
                }
                FilterState::Subneg => {
                    if b == IAC {
                        self.state = FilterState::SubnegIac;
                    }
                }
                FilterState::SubnegIac => {
                    if b == SE {
                        self.state = FilterState::Data;
                    } else if b != IAC {
                        // Unexpected command inside subnegotiation; keep skipping until SE.
                        self.state = FilterState::Subneg;
                    } else {
                        // Escaped 0xFF inside subnegotiation payload.
                        self.state = FilterState::Subneg;
                    }
                }
            }
        }
        (data, reply)
    }
}

// ---- Result types -----------------------------------------------------------

/// Output and exit status of a shell command executed on ELKS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElksExecResult {
    pub stdout: String,
    pub exit_code: i32,
}

/// Summary of kernel, memory, and network state gathered from ELKS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElksStatus {
    pub uname: String,
    pub meminfo: String,
    pub network: String,
}

// ---- Path validation & shell helpers ----------------------------------------

/// Normalizes a POSIX path lexically (collapsing `//`, `.`, and `..`).
fn normalize_posix_path(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else if !absolute {
                        parts.push("..");
                    }
                } else if !absolute {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if absolute {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn is_protected_device_path(norm: &str) -> bool {
    let mut trimmed = norm;
    while let Some(rest) = trimmed.strip_prefix("../") {
        trimmed = rest;
    }
    let dev_name = trimmed
        .strip_prefix("/dev/")
        .or_else(|| trimmed.strip_prefix("dev/"));
    let Some(name) = dev_name else {
        return false;
    };
    let entry = name.split('/').next().unwrap_or("");
    let lower = entry.to_ascii_lowercase();
    lower.starts_with("hd")
        || lower.starts_with("rhd")
        || lower.starts_with("fd")
        || lower.starts_with("rfd")
        || lower.starts_with("sd")
        || lower.starts_with("rsd")
        || lower.starts_with("bd")
        || lower.starts_with("rbd")
        || lower == "mem"
        || lower == "kmem"
}

/// Validates a remote ELKS path before reading or writing it.
///
/// Rejects empty paths, control characters, and (unless `allow_raw_devices` is
/// true) paths resolving to raw block/memory device nodes such as `/dev/hda*`,
/// `/dev/rhda*`, `/dev/fd*`, `/dev/mem`, or `/dev/kmem`.
pub fn validate_remote_path(path: &str, allow_raw_devices: bool) -> Result<()> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(Error::Invalid("remote path cannot be empty".into()));
    }
    if path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(Error::Invalid(
            "remote path cannot contain NUL or newline characters".into(),
        ));
    }
    let norm = normalize_posix_path(trimmed);
    if !allow_raw_devices && is_protected_device_path(&norm) {
        return Err(Error::Invalid(format!(
            "refusing to access raw device path {path:?} (normalized {norm:?}); \
             raw block/memory devices such as /dev/hda* require explicit permission (--allow-raw-disk)"
        )));
    }
    Ok(())
}

/// POSIX single-quote escaping (`'` -> `'\''`).
fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Normalizes Telnet NVT line endings (`\r+\n` -> `\n`) and removes NUL bytes.
fn normalize_nvt_bytes(raw: &[u8]) -> String {
    let mut cleaned = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            0 => i += 1,
            b'\r' => {
                // Collapse any run of `\r` immediately followed by `\n` into `\n`.
                let mut j = i;
                while j < raw.len() && raw[j] == b'\r' {
                    j += 1;
                }
                if j < raw.len() && raw[j] == b'\n' {
                    cleaned.push(b'\n');
                    i = j + 1;
                } else if j < raw.len() && raw[j] == 0 {
                    // RFC 854 NVT `\r\0` represents a bare CR.
                    cleaned.push(b'\r');
                    i = j + 1;
                } else {
                    cleaned.extend_from_slice(&raw[i..j]);
                    i = j;
                }
            }
            b => {
                cleaned.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&cleaned).into_owned()
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

fn looks_like_shell_prompt(text: &str) -> bool {
    let last_line = text.rsplit('\n').next().unwrap_or(text).trim_matches('\r');
    if last_line.is_empty() || last_line.len() > 64 {
        return false;
    }
    let lower = last_line.to_ascii_lowercase();
    if lower.contains("login:") || lower.contains("password:") || last_line.contains("##") {
        return false;
    }
    last_line == "#"
        || last_line == "$"
        || last_line == ">"
        || last_line.ends_with("# ")
        || last_line.ends_with("$ ")
        || last_line.ends_with("> ")
}

fn is_begin_marker_line(line: &str, begin: &str) -> bool {
    let Some(prefix) = line.strip_suffix(begin) else {
        return false;
    };
    if prefix.is_empty() {
        return true;
    }
    // Allow a stray shell prompt before the begin marker (e.g. `# __ELKS_B_0001__`),
    // while rejecting an echoed `echo __ELKS_B_0001__` line.
    let trimmed = prefix.trim_end();
    !trimmed.ends_with("echo") && !prefix.contains(';')
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Scans raw post-IAC bytes for the sentinel-framed command output and exit code.
///
/// Returns `(stdout, exit_code, raw_bytes_consumed)` once both begin and end
/// sentinels have arrived completely (including the newline after the exit code).
fn extract_sentinel_output(
    buf: &[u8],
    begin: &str,
    end_prefix: &str,
) -> Option<(String, i32, usize)> {
    // 1. Locate the standalone begin marker line (ignoring any echoed command line).
    let mut pos = 0;
    let mut body_start = None;
    while let Some(nl_rel) = buf[pos..].iter().position(|&b| b == b'\n') {
        let line_end = pos + nl_rel;
        let mut line_bytes = &buf[pos..line_end];
        while let Some(&last) = line_bytes.last() {
            if last == b'\r' || last == 0 {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            } else {
                break;
            }
        }
        let line_str = String::from_utf8_lossy(line_bytes);
        if is_begin_marker_line(&line_str, begin) {
            body_start = Some(line_end + 1);
            break;
        }
        pos = line_end + 1;
    }
    let body_start = body_start?;

    // 2. Locate `<end_prefix><integer>\r?\n` within the body after the begin line.
    let body = &buf[body_start..];
    let needle = end_prefix.as_bytes();
    let mut search_from = 0;
    while let Some(rel) = find_subslice(&body[search_from..], needle) {
        let marker_pos = search_from + rel;
        let code_start = marker_pos + needle.len();
        if let Some(nl_rel) = body[code_start..].iter().position(|&b| b == b'\n') {
            let mut code_bytes = &body[code_start..code_start + nl_rel];
            while let Some(&last) = code_bytes.last() {
                if last == b'\r' || last == 0 {
                    code_bytes = &code_bytes[..code_bytes.len() - 1];
                } else {
                    break;
                }
            }
            if let Ok(code_str) = std::str::from_utf8(code_bytes) {
                if let Ok(exit_code) = code_str.trim().parse::<i32>() {
                    let stdout = normalize_nvt_bytes(&body[..marker_pos]);
                    let consumed = body_start + code_start + nl_rel + 1;
                    return Some((stdout, exit_code, consumed));
                }
            }
        }
        search_from = code_start;
    }
    None
}

// ---- File dump decoders -----------------------------------------------------

/// Parses whitespace-separated hex bytes produced by `od -An -tx1 -v`.
fn parse_hex_stream(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for tok in text.split_whitespace() {
        if tok.len() != 2 {
            return Err(Error::Invalid(format!(
                "unexpected hex token from ELKS: {tok:?}"
            )));
        }
        let byte = u8::from_str_radix(tok, 16)
            .map_err(|_| Error::Invalid(format!("invalid hex byte from ELKS: {tok:?}")))?;
        out.push(byte);
    }
    Ok(out)
}

/// Parses octal byte dumps produced by Minix/ELKS `od -v -b`.
///
/// Format: each data line starts with an octal byte offset followed by up to 16
/// octal byte values (`000`..`377`); the final line has only the total offset.
fn parse_od_octal(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(offset) = parts.next() else { continue };
        if !offset.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid(format!(
                "unexpected od offset token: {offset:?}"
            )));
        }
        for tok in parts {
            let val = u16::from_str_radix(tok, 8)
                .map_err(|_| Error::Invalid(format!("invalid octal byte from od: {tok:?}")))?;
            let byte = u8::try_from(val)
                .map_err(|_| Error::Invalid(format!("octal byte out of range: {tok:?}")))?;
            out.push(byte);
        }
    }
    Ok(out)
}

/// Parses canonical hex dumps produced by ELKS `hd` / `hexdump -C`.
///
/// Example line: `00000000  48 65 6c 6c 6f 0a                                 |Hello.|`
fn parse_hd_dump(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let hex_part = trimmed.split('|').next().unwrap_or(trimmed);
        let mut parts = hex_part.split_whitespace();
        let Some(offset) = parts.next() else { continue };
        let offset_clean = offset.trim_end_matches(':');
        if offset_clean.is_empty() || !offset_clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid(format!(
                "unexpected hd offset token: {offset:?}"
            )));
        }
        for tok in parts {
            if tok.len() != 2 {
                break;
            }
            let Ok(byte) = u8::from_str_radix(tok, 16) else {
                break;
            };
            out.push(byte);
        }
    }
    Ok(out)
}

// ---- ElksSession ------------------------------------------------------------

/// Remote shell session over an ELKS Telnet stream.
pub struct ElksSession<T> {
    stream: T,
    filter: TelnetFilter,
    rx_buf: Vec<u8>,
    seq: u16,
    default_timeout: Duration,
    allow_raw_devices: bool,
    endpoint: Option<String>,
    logged_in: bool,
}

impl ElksSession<TcpStream> {
    /// Connects to an ELKS Telnet endpoint (for example `127.0.0.1:2323`
    /// exposed by `serial-nat -L 2323:23`).
    pub fn connect_tcp(addr: &str, timeout: Duration) -> Result<Self> {
        let addrs: Vec<_> = addr
            .to_socket_addrs()
            .map_err(|e| Error::LinkDown(format!("cannot resolve ELKS address {addr:?}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(Error::LinkDown(format!(
                "ELKS address {addr:?} resolved to no endpoints"
            )));
        }

        let mut last_err = None;
        let mut connected = None;
        for sock_addr in addrs {
            match TcpStream::connect_timeout(&sock_addr, timeout) {
                Ok(stream) => {
                    connected = Some(stream);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = match connected {
            Some(s) => s,
            None => {
                let err = last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "connection failed".to_string());
                return Err(Error::LinkDown(format!(
                    "cannot connect to ELKS at {addr}: {err}"
                )));
            }
        };

        let _ = stream.set_nodelay(true);
        // Short read timeout allows per-command deadlines to fire promptly.
        let poll = timeout.clamp(Duration::from_millis(20), Duration::from_millis(100));
        stream.set_read_timeout(Some(poll))?;
        stream.set_write_timeout(Some(timeout.max(Duration::from_millis(500))))?;

        Ok(Self::new(stream)
            .with_endpoint(addr.to_string())
            .with_default_timeout(timeout.max(Duration::from_secs(1))))
    }
}

impl<T: Read + Write> ElksSession<T> {
    /// Wraps any `Read + Write` byte stream as an ELKS Telnet session.
    pub fn new(stream: T) -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.subsec_nanos() ^ std::process::id()) as u16)
            .unwrap_or(0x1337);
        Self {
            stream,
            filter: TelnetFilter::new(),
            rx_buf: Vec::new(),
            seq: seed,
            default_timeout: Duration::from_secs(30),
            allow_raw_devices: false,
            endpoint: None,
            logged_in: false,
        }
    }

    /// Labels the endpoint address (for diagnostics and MCP status replies).
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Sets the default timeout used by convenience methods (`login`, `read_file`,
    /// `write_file`, `status`).
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    /// Controls whether file operations may touch raw block/memory devices
    /// (such as `/dev/hda*`). Defaults to `false`.
    pub fn with_allow_raw_devices(mut self, allow: bool) -> Self {
        self.allow_raw_devices = allow;
        self
    }

    pub fn set_allow_raw_devices(&mut self, allow: bool) {
        self.allow_raw_devices = allow;
    }

    pub fn allow_raw_devices(&self) -> bool {
        self.allow_raw_devices
    }

    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }

    pub fn is_logged_in(&self) -> bool {
        self.logged_in
    }

    /// Consumes the session and returns the underlying stream.
    pub fn into_inner(self) -> T {
        self.stream
    }

    /// Type-erases the underlying stream into `Box<dyn ReadWrite>`.
    pub fn into_boxed(self) -> ElksSession<Box<dyn ReadWrite>>
    where
        T: Send + 'static,
    {
        ElksSession {
            stream: Box::new(self.stream),
            filter: self.filter,
            rx_buf: self.rx_buf,
            seq: self.seq,
            default_timeout: self.default_timeout,
            allow_raw_devices: self.allow_raw_devices,
            endpoint: self.endpoint,
            logged_in: self.logged_in,
        }
    }

    fn next_tag(&mut self) -> u16 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn write_line(&mut self, line: &str) -> Result<()> {
        // Escape any literal 0xFF bytes per RFC 854 Telnet data rules.
        let mut framed = Vec::with_capacity(line.len() + 1);
        for &b in line.as_bytes() {
            framed.push(b);
            if b == IAC {
                framed.push(IAC);
            }
        }
        framed.push(b'\n');
        self.stream.write_all(&framed)?;
        self.stream.flush()?;
        Ok(())
    }

    fn read_more(&mut self, deadline: Instant) -> Result<usize> {
        let mut buf = [0u8; 1024];
        loop {
            if Instant::now() >= deadline {
                return Err(Error::LinkDown(
                    "timed out waiting for ELKS response".into(),
                ));
            }
            match self.stream.read(&mut buf) {
                Ok(0) => {
                    return Err(Error::LinkDown("ELKS Telnet connection closed".into()));
                }
                Ok(n) => {
                    let (data, reply) = self.filter.feed(&buf[..n]);
                    if !reply.is_empty() {
                        self.stream.write_all(&reply)?;
                        self.stream.flush()?;
                    }
                    if !data.is_empty() {
                        let count = data.len();
                        self.rx_buf.extend_from_slice(&data);
                        return Ok(count);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if Instant::now() >= deadline {
                        return Err(Error::LinkDown(
                            "timed out waiting for ELKS response".into(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
    }

    /// Logs into ELKS as `user` (handling the `login:` prompt and empty password).
    pub fn login(&mut self, user: &str) -> Result<()> {
        let timeout = self.default_timeout;
        self.login_with_options(user, None, timeout)
    }

    /// Logs into ELKS as `user`, answering an optional `Password:` prompt within `timeout`.
    pub fn login_with_options(
        &mut self,
        user: &str,
        password: Option<&str>,
        timeout: Duration,
    ) -> Result<()> {
        if user.is_empty() || user.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(Error::Invalid("invalid ELKS username".into()));
        }
        if let Some(pw) = password {
            if pw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
                return Err(Error::Invalid("invalid ELKS password".into()));
            }
        }

        let deadline = Instant::now() + timeout;

        // 1. Wait for `login:` prompt (negotiating any initial Telnet IAC options).
        loop {
            if let Some(pos) = find_ascii_case_insensitive(&self.rx_buf, b"login:") {
                let mut consume = pos + b"login:".len();
                if self.rx_buf.get(consume) == Some(&b' ') {
                    consume += 1;
                }
                self.rx_buf.drain(..consume);
                break;
            }
            self.read_more(deadline)?;
        }

        self.write_line(user)?;

        // 2. Handle optional `Password:` prompt and wait for the shell prompt.
        let mut password_sent = false;
        loop {
            let text = normalize_nvt_bytes(&self.rx_buf);
            let lower = text.to_ascii_lowercase();
            if lower.contains("login incorrect") || lower.contains("authentication failure") {
                return Err(Error::Invalid(format!(
                    "ELKS login rejected for user {user:?}"
                )));
            }
            if !password_sent {
                if let Some(pos) = find_ascii_case_insensitive(&self.rx_buf, b"password:") {
                    let mut consume = pos + b"password:".len();
                    if self.rx_buf.get(consume) == Some(&b' ') {
                        consume += 1;
                    }
                    self.rx_buf.drain(..consume);
                    self.write_line(password.unwrap_or(""))?;
                    password_sent = true;
                    continue;
                }
            }
            if find_ascii_case_insensitive(&self.rx_buf, b"login:").is_some() {
                return Err(Error::Invalid(format!(
                    "ELKS login failed for user {user:?} (re-prompted for login)"
                )));
            }
            if looks_like_shell_prompt(&text) {
                self.rx_buf.clear();
                self.logged_in = true;
                return Ok(());
            }
            self.read_more(deadline)?;
        }
    }

    /// Executes a single shell command line on ELKS using unique begin/end
    /// sentinel markers (`__ELKS_B_xxxx__` / `__ELKS_E_xxxx__:$?`) so stdout
    /// and exact exit code are parsed deterministically without prompt ambiguity.
    pub fn exec(&mut self, cmd: &str, timeout: Duration) -> Result<ElksExecResult> {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return Err(Error::Invalid("command cannot be empty".into()));
        }
        if trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(Error::Invalid(
                "command must be a single line; chain multiple commands with ';'".into(),
            ));
        }
        // Avoid accidental `;;` syntax errors if the caller included a trailing `;`.
        let body_cmd = trimmed.trim_end_matches(';').trim_end();
        if body_cmd.is_empty() {
            return Err(Error::Invalid("command cannot be empty".into()));
        }

        let tag = self.next_tag();
        let begin = format!("__ELKS_B_{tag:04x}__");
        let end_prefix = format!("__ELKS_E_{tag:04x}__:");
        let wrapped = format!("echo {begin}; {body_cmd}; echo {end_prefix}$?");

        self.write_line(&wrapped)?;

        let deadline = Instant::now() + timeout;
        loop {
            if let Some((stdout, exit_code, consumed)) =
                extract_sentinel_output(&self.rx_buf, &begin, &end_prefix)
            {
                self.rx_buf.drain(..consumed);
                return Ok(ElksExecResult { stdout, exit_code });
            }
            self.read_more(deadline)?;
        }
    }

    /// Reads a file from ELKS into memory using portable hex/octal dump commands.
    ///
    /// Enforces [`validate_remote_path`] (rejecting `/dev/hda*` raw block devices
    /// unless [`Self::with_allow_raw_devices`] was enabled).
    pub fn read_file(&mut self, remote_path: &str) -> Result<Vec<u8>> {
        let timeout = self.default_timeout;
        self.read_file_with_timeout(remote_path, timeout)
    }

    /// Like [`Self::read_file`], with an explicit per-command timeout.
    pub fn read_file_with_timeout(
        &mut self,
        remote_path: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        validate_remote_path(remote_path, self.allow_raw_devices)?;
        let quoted = shell_quote(remote_path);

        // 1. Prefer POSIX `od -An -tx1 -v` (pure hex bytes, no offset column).
        let hex_res = self.exec(&format!("od -An -tx1 -v {quoted} 2>/dev/null"), timeout)?;
        if hex_res.exit_code == 0 {
            return parse_hex_stream(&hex_res.stdout);
        }

        // Verify the file exists, is readable, and is not a directory before trying fallbacks.
        let check = self.exec(&format!("[ -r {quoted} ] && [ ! -d {quoted} ]"), timeout)?;
        if check.exit_code != 0 {
            return Err(Error::Invalid(format!(
                "cannot read {remote_path} on ELKS (not found, unreadable, or is a directory)"
            )));
        }

        // 2. Fall back to Minix/ELKS `od -v -b` (octal byte dump).
        let oct_res = self.exec(&format!("od -v -b {quoted} 2>/dev/null"), timeout)?;
        if oct_res.exit_code == 0 {
            return parse_od_octal(&oct_res.stdout);
        }

        // 3. Fall back to ELKS `hd` (canonical hex+ASCII dump).
        let hd_res = self.exec(&format!("hd {quoted} 2>/dev/null"), timeout)?;
        if hd_res.exit_code == 0 {
            return parse_hd_dump(&hd_res.stdout);
        }

        Err(Error::Invalid(format!(
            "failed to read {remote_path} on ELKS (od and hd both failed)"
        )))
    }

    /// Writes `bytes` to `remote_path` on ELKS using pure octal `printf '\ooo'`
    /// chunks (portable across ELKS `/bin/ash` and `/bin/sash`, zero external tools).
    ///
    /// Enforces [`validate_remote_path`] (rejecting `/dev/hda*` raw block devices
    /// unless [`Self::with_allow_raw_devices`] was enabled).
    pub fn write_file(&mut self, remote_path: &str, bytes: &[u8]) -> Result<()> {
        let timeout = self.default_timeout;
        self.write_file_with_timeout(remote_path, bytes, timeout)
    }

    /// Like [`Self::write_file`], with an explicit per-chunk timeout.
    pub fn write_file_with_timeout(
        &mut self,
        remote_path: &str,
        bytes: &[u8],
        timeout: Duration,
    ) -> Result<()> {
        validate_remote_path(remote_path, self.allow_raw_devices)?;
        let quoted = shell_quote(remote_path);

        // Truncate/create target file first (also handles empty 0-byte files).
        let init = self.exec(&format!(": > {quoted}"), timeout)?;
        if init.exit_code != 0 {
            return Err(Error::Invalid(format!(
                "cannot create {remote_path} on ELKS (exit {}): {}",
                init.exit_code,
                init.stdout.trim()
            )));
        }

        // Keep every command comfortably under ELKS's 256-byte canonical TTY line buffer.
        let chunk_bytes = (140usize.saturating_sub(quoted.len()) / 4).clamp(8, 32);
        for chunk in bytes.chunks(chunk_bytes) {
            let mut encoded = String::with_capacity(chunk.len() * 4);
            for &b in chunk {
                let _ = write!(&mut encoded, "\\{b:03o}");
            }
            let cmd = format!("printf '{encoded}' >> {quoted}");
            let res = self.exec(&cmd, timeout)?;
            if res.exit_code != 0 {
                return Err(Error::Invalid(format!(
                    "write chunk to {remote_path} failed (exit {}): {}",
                    res.exit_code,
                    res.stdout.trim()
                )));
            }
        }
        Ok(())
    }

    /// Queries ELKS kernel (`uname -a`), RAM (`meminfo`), and network summary
    /// (`ifconfig` / `net show`).
    pub fn status(&mut self) -> Result<ElksStatus> {
        let timeout = self.default_timeout;
        self.status_with_timeout(timeout)
    }

    /// Like [`Self::status`], with an explicit per-probe timeout.
    pub fn status_with_timeout(&mut self, timeout: Duration) -> Result<ElksStatus> {
        let uname = self.exec("uname -a", timeout)?.stdout.trim().to_string();
        let meminfo = self
            .exec(
                "meminfo 2>/dev/null || cat /proc/meminfo 2>/dev/null",
                timeout,
            )?
            .stdout
            .trim()
            .to_string();
        let network = self
            .exec("ifconfig 2>/dev/null || net show 2>/dev/null", timeout)?
            .stdout
            .trim()
            .to_string();
        Ok(ElksStatus {
            uname,
            meminfo,
            network,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use std::os::unix::net::UnixStream;
    use std::thread;

    // ---- Telnet IAC filter tests --------------------------------------------

    #[test]
    fn telnet_filter_negotiates_do_will_and_ignores_dont_wont() {
        let mut f = TelnetFilter::new();
        let wire = [
            IAC, DO, 24, // TTYPE -> reply WONT 24
            IAC, WILL, 1, // ECHO -> reply DONT 1
            IAC, DONT, 31, // NAWS -> no reply
            IAC, WONT, 3, // SGA -> no reply
            b'H', b'i', b'!',
        ];
        let (data, reply) = f.feed(&wire);
        assert_eq!(data, b"Hi!");
        assert_eq!(reply, vec![IAC, WONT, 24, IAC, DONT, 1]);
    }

    #[test]
    fn telnet_filter_skips_subnegotiation_and_unescapes_iac_iac_across_splits() {
        let mut wire = Vec::new();
        wire.extend_from_slice(b"A");
        wire.extend_from_slice(&[IAC, SB, 24, 1, b'V', b'T', IAC, IAC, 0x42, IAC, SE]);
        wire.extend_from_slice(&[b'B', IAC, IAC, b'C', IAC, 241, b'D']); // 241 = NOP

        // Feed one byte at a time to stress state transitions across chunk boundaries.
        let mut f = TelnetFilter::new();
        let mut out = Vec::new();
        let mut replies = Vec::new();
        for &b in &wire {
            let (d, r) = f.feed(&[b]);
            out.extend_from_slice(&d);
            replies.extend_from_slice(&r);
        }
        assert_eq!(out, vec![b'A', b'B', 0xFF, b'C', b'D']);
        assert!(replies.is_empty());
    }

    // ---- Safety validation tests --------------------------------------------

    #[test]
    fn raw_device_safety_gate_rejects_hda_and_traversal() {
        let blocked = [
            "/dev/hda",
            "/dev/hda1",
            "/dev/hdb2",
            "/dev//hda1",
            "/dev/./hda",
            "/tmp/../dev/hda1",
            "../dev/hda1",
            "../../dev/hda",
            "dev/hda1",
            "/dev/rhda",
            "/dev/fd0",
            "/dev/rfd0",
            "/dev/sda1",
            "/dev/bda",
            "/dev/mem",
            "/dev/kmem",
        ];
        for path in blocked {
            let err = validate_remote_path(path, false).unwrap_err();
            assert!(
                err.to_string().contains("/dev/hda*"),
                "expected raw-device error for {path:?}, got: {err}"
            );
            assert!(
                validate_remote_path(path, true).is_ok(),
                "{path:?} should be allowed when allow_raw_devices=true"
            );
        }

        let allowed = [
            "/tmp/hello.txt",
            "/etc/hosts",
            "/var/www/index.html",
            "/dev/null",
            "/tmp/hda1.bin",
            "/home/user/dev/hda1",
            "relative/file.txt",
        ];
        for path in allowed {
            assert!(
                validate_remote_path(path, false).is_ok(),
                "{path:?} should be allowed"
            );
        }

        assert!(validate_remote_path("", false).is_err());
        assert!(validate_remote_path("   ", false).is_err());
        assert!(validate_remote_path("/tmp/bad\npath", true).is_err());
        assert!(validate_remote_path("/tmp/bad\0path", true).is_err());
    }

    // ---- File dump decoder tests --------------------------------------------

    #[test]
    fn parsers_decode_hex_octal_and_hd_dumps() {
        assert_eq!(parse_hex_stream("").unwrap(), Vec::<u8>::new());
        assert_eq!(
            parse_hex_stream("  48 69 00 ff \r\n 0a 7f ").unwrap(),
            vec![0x48, 0x69, 0x00, 0xFF, 0x0A, 0x7F]
        );
        assert!(parse_hex_stream("zz").is_err());

        let od_oct = "0000000 110 151 000 377 012\n0000005\n";
        assert_eq!(
            parse_od_octal(od_oct).unwrap(),
            vec![b'H', b'i', 0x00, 0xFF, b'\n']
        );
        assert_eq!(parse_od_octal("0000000\n").unwrap(), Vec::<u8>::new());

        let hd = "00000000  48 69 00 ff 0a 7f                                 |Hi....|\n";
        assert_eq!(
            parse_hd_dump(hd).unwrap(),
            vec![b'H', b'i', 0x00, 0xFF, b'\n', 0x7F]
        );
    }

    // ---- Mock ELKS Telnet server over UnixStream::pair() --------------------

    struct MockElksConfig {
        require_password: Option<String>,
        echo: bool,
        use_minix_od: bool,
        has_ifconfig: bool,
    }

    impl Default for MockElksConfig {
        fn default() -> Self {
            Self {
                require_password: None,
                echo: true,
                use_minix_od: false,
                has_ifconfig: false,
            }
        }
    }

    /// Minimal printf octal unescaper (`\ooo`) used by the mock ELKS shell.
    fn unescape_printf_octal(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 3 < bytes.len() {
                if let Ok(oct) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                    if let Ok(val) = u8::from_str_radix(oct, 8) {
                        out.push(val);
                        i += 4;
                        continue;
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        out
    }

    fn strip_single_quotes(s: &str) -> String {
        let s = s.trim();
        let inner = s
            .strip_prefix('\'')
            .and_then(|x| x.strip_suffix('\''))
            .unwrap_or(s);
        inner.replace("'\\''", "'")
    }

    fn eval_mock_elks_cmd(
        cmd: &str,
        vfs: &mut HashMap<String, Vec<u8>>,
        cfg: &MockElksConfig,
    ) -> (String, i32) {
        let cmd = cmd.trim();
        if cmd == "uname -a" {
            return ("ELKS elks 0.9.2 ibmpc i8086\n".into(), 0);
        }
        if cmd.starts_with("meminfo") {
            return ("  HEAP    FREE   TOTAL\n  286K    190K    476K\n".into(), 0);
        }
        if cmd.starts_with("ifconfig") {
            if cfg.has_ifconfig {
                return ("sl0: inet 10.0.2.15 netmask 255.255.255.0\n".into(), 0);
            }
            return ("slip: 10.0.2.15 -> 10.0.2.2 (38400 bps)\n".into(), 0);
        }
        if cmd == "false" {
            return (String::new(), 1);
        }
        if let Some(code) = cmd.strip_prefix("return_code ") {
            return ("boom\n".into(), code.trim().parse().unwrap_or(1));
        }
        if let Some(rest) = cmd.strip_prefix("echo ") {
            return (format!("{rest}\n"), 0);
        }
        if let Some(rest) = cmd.strip_prefix("printf_raw ") {
            return (rest.to_string(), 0);
        }
        if let Some(rest) = cmd.strip_prefix(": > ") {
            let path = strip_single_quotes(rest);
            vfs.insert(path, Vec::new());
            return (String::new(), 0);
        }
        if let Some(rest) = cmd.strip_prefix("printf '") {
            if let Some((payload, target)) = rest.split_once("' >> ") {
                let path = strip_single_quotes(target);
                let data = unescape_printf_octal(payload);
                vfs.entry(path).or_default().extend_from_slice(&data);
                return (String::new(), 0);
            }
        }
        if let Some(rest) = cmd.strip_prefix("od -An -tx1 -v ") {
            if cfg.use_minix_od {
                return (String::new(), 2);
            }
            let target = rest.trim_end_matches("2>/dev/null").trim();
            let path = strip_single_quotes(target);
            return match vfs.get(&path) {
                Some(data) => {
                    let mut out = String::new();
                    for chunk in data.chunks(16) {
                        for b in chunk {
                            let _ = write!(&mut out, " {b:02x}");
                        }
                        out.push('\n');
                    }
                    (out, 0)
                }
                None => (String::new(), 1),
            };
        }
        if let Some(rest) = cmd.strip_prefix("[ -r ") {
            if let Some((quoted, _)) = rest.split_once(" ]") {
                let path = strip_single_quotes(quoted);
                return (String::new(), if vfs.contains_key(&path) { 0 } else { 1 });
            }
        }
        if let Some(rest) = cmd.strip_prefix("od -v -b ") {
            let target = rest.trim_end_matches("2>/dev/null").trim();
            let path = strip_single_quotes(target);
            return match vfs.get(&path) {
                Some(data) => {
                    let mut out = String::new();
                    for (idx, chunk) in data.chunks(16).enumerate() {
                        let _ = write!(&mut out, "{:07o}", idx * 16);
                        for b in chunk {
                            let _ = write!(&mut out, " {b:03o}");
                        }
                        out.push('\n');
                    }
                    let _ = writeln!(&mut out, "{:07o}", data.len());
                    (out, 0)
                }
                None => (String::new(), 1),
            };
        }
        (format!("sh: {cmd}: not found\n"), 127)
    }

    fn spawn_mock_elks(
        cfg: MockElksConfig,
        initial_vfs: HashMap<String, Vec<u8>>,
    ) -> (UnixStream, thread::JoinHandle<Vec<u8>>) {
        let (client, mut server) = UnixStream::pair().expect("UnixStream::pair");
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set_read_timeout");

        let handle = thread::spawn(move || {
            let mut vfs = initial_vfs;
            let mut iac_received = Vec::new();

            // Send initial Telnet negotiation + subnegotiation + banner + login prompt.
            let mut greet = vec![
                IAC, DO, 24, // DO TTYPE
                IAC, WILL, 1, // WILL ECHO
                IAC, WILL, 3, // WILL SGA
                IAC, SB, 24, 1, IAC, SE,
            ];
            greet.extend_from_slice(b"ELKS 0.9.2 (ibmpc i8086)\r\nlogin: ");
            if server.write_all(&greet).is_err() {
                return iac_received;
            }

            let mut buf = [0u8; 512];
            let mut line_buf = Vec::new();
            let mut stage = 0u8; // 0 = wait user, 1 = wait password, 2 = shell

            loop {
                let n = match server.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                // Collect Telnet IAC replies sent by client and separate line input.
                let mut i = 0;
                while i < n {
                    if buf[i] == IAC && i + 2 < n {
                        iac_received.extend_from_slice(&buf[i..i + 3]);
                        i += 3;
                    } else {
                        line_buf.push(buf[i]);
                        i += 1;
                    }
                }

                while let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
                    let raw_line: Vec<u8> = line_buf.drain(..=nl).collect();
                    let line = String::from_utf8_lossy(&raw_line)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();

                    match stage {
                        0 => {
                            if cfg.echo {
                                let _ = server.write_all(format!("{line}\r\n").as_bytes());
                            }
                            if cfg.require_password.is_some() {
                                let _ = server.write_all(b"Password: ");
                                stage = 1;
                            } else if line == "root" {
                                let _ = server.write_all(b"# ");
                                stage = 2;
                            } else {
                                let _ = server.write_all(b"Login incorrect\r\nlogin: ");
                            }
                        }
                        1 => {
                            let expected = cfg.require_password.as_deref().unwrap_or("");
                            if line == expected {
                                let _ = server.write_all(b"\r\n# ");
                                stage = 2;
                            } else {
                                let _ = server.write_all(b"\r\nLogin incorrect\r\nlogin: ");
                                stage = 0;
                            }
                        }
                        _ => {
                            if cfg.echo {
                                let _ = server.write_all(format!("{line}\r\n").as_bytes());
                            }
                            // Parse our sentinel-wrapped command:
                            // `echo <begin>; <inner>; echo <end_prefix>$?`
                            let parts: Vec<&str> = line.splitn(2, "; ").collect();
                            if parts.len() == 2 {
                                if let Some(begin) = parts[0].strip_prefix("echo ") {
                                    if let Some((inner, end_part)) = parts[1].rsplit_once("; echo ")
                                    {
                                        let end_prefix =
                                            end_part.strip_suffix("$?").unwrap_or(end_part);
                                        let (stdout, rc) =
                                            eval_mock_elks_cmd(inner, &mut vfs, &cfg);
                                        let wire_out = stdout.replace('\n', "\r\n");
                                        let resp =
                                            format!("{begin}\r\n{wire_out}{end_prefix}{rc}\r\n# ");
                                        let _ = server.write_all(resp.as_bytes());
                                        continue;
                                    }
                                }
                            }
                            let _ = server.write_all(b"# ");
                        }
                    }
                }
            }
            iac_received
        });

        (client, handle)
    }

    #[test]
    fn mock_telnet_session_login_exec_and_exit_codes() {
        let (stream, handle) = spawn_mock_elks(MockElksConfig::default(), HashMap::new());
        let mut session = ElksSession::new(stream).with_default_timeout(Duration::from_secs(2));

        session.login("root").expect("login");
        assert!(session.is_logged_in());

        let r1 = session
            .exec("uname -a", Duration::from_secs(2))
            .expect("uname");
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r1.stdout, "ELKS elks 0.9.2 ibmpc i8086\n");

        // Non-zero exit code + trailing semicolon normalization.
        let r2 = session
            .exec("return_code 42;", Duration::from_secs(2))
            .expect("return_code");
        assert_eq!(r2.exit_code, 42);
        assert_eq!(r2.stdout, "boom\n");

        // Command output without trailing newline.
        let r3 = session
            .exec("printf_raw no_newline", Duration::from_secs(2))
            .expect("printf_raw");
        assert_eq!(r3.exit_code, 0);
        assert_eq!(r3.stdout, "no_newline");

        // Invalid commands rejected cleanly before writing.
        assert!(session.exec("", Duration::from_secs(1)).is_err());
        assert!(session.exec("a\nb", Duration::from_secs(1)).is_err());

        drop(session);
        let iac_replies = handle.join().expect("server thread");
        assert_eq!(iac_replies, vec![IAC, WONT, 24, IAC, DONT, 1, IAC, DONT, 3]);
    }

    #[test]
    fn mock_telnet_session_password_login_and_rejection() {
        let cfg = MockElksConfig {
            require_password: Some("8086".into()),
            ..MockElksConfig::default()
        };
        let (stream, handle) = spawn_mock_elks(cfg, HashMap::new());
        let mut session = ElksSession::new(stream);
        session
            .login_with_options("root", Some("8086"), Duration::from_secs(2))
            .expect("password login");
        assert!(session.is_logged_in());
        drop(session);
        handle.join().unwrap();

        let cfg2 = MockElksConfig {
            require_password: Some("8086".into()),
            ..MockElksConfig::default()
        };
        let (stream2, handle2) = spawn_mock_elks(cfg2, HashMap::new());
        let mut session2 = ElksSession::new(stream2);
        let err = session2
            .login_with_options("root", Some("wrong"), Duration::from_secs(2))
            .unwrap_err();
        assert!(err.to_string().contains("rejected"), "{err}");
        drop(session2);
        handle2.join().unwrap();
    }

    #[test]
    fn mock_telnet_session_file_roundtrip_binary_empty_and_minix_od_fallback() {
        // Test POSIX `od -An -tx1 -v` path with full 0x00..=0xFF binary payload + empty file.
        let (stream, handle) = spawn_mock_elks(MockElksConfig::default(), HashMap::new());
        let mut session = ElksSession::new(stream).with_default_timeout(Duration::from_secs(5));
        session.login("root").unwrap();

        let all_bytes: Vec<u8> = (0u8..=255).collect();
        session
            .write_file("/tmp/all bytes'test.bin", &all_bytes)
            .unwrap();
        let got = session.read_file("/tmp/all bytes'test.bin").unwrap();
        assert_eq!(got, all_bytes);

        session.write_file("/tmp/empty.bin", &[]).unwrap();
        assert_eq!(
            session.read_file("/tmp/empty.bin").unwrap(),
            Vec::<u8>::new()
        );

        // Missing file returns an error.
        assert!(session.read_file("/tmp/does_not_exist").is_err());

        // Safety gate blocks /dev/hda1 for both read and write.
        assert!(session.read_file("/dev/hda1").is_err());
        assert!(session.write_file("/dev/hda1", b"nope").is_err());

        drop(session);
        handle.join().unwrap();

        // Test Minix/ELKS `od -v -b` fallback when `od -An -tx1 -v` returns exit 2.
        let mut vfs = HashMap::new();
        vfs.insert("/etc/motd".to_string(), b"ELKS\x00\xFF!\n".to_vec());
        let cfg = MockElksConfig {
            use_minix_od: true,
            ..MockElksConfig::default()
        };
        let (stream2, handle2) = spawn_mock_elks(cfg, vfs);
        let mut session2 = ElksSession::new(stream2).with_default_timeout(Duration::from_secs(2));
        session2.login("root").unwrap();
        assert_eq!(session2.read_file("/etc/motd").unwrap(), b"ELKS\x00\xFF!\n");
        drop(session2);
        handle2.join().unwrap();
    }

    #[test]
    fn mock_telnet_session_status() {
        let (stream, handle) = spawn_mock_elks(MockElksConfig::default(), HashMap::new());
        let mut session = ElksSession::new(stream).with_default_timeout(Duration::from_secs(2));
        session.login("root").unwrap();

        let st = session.status().unwrap();
        assert!(st.uname.contains("ELKS"));
        assert!(st.meminfo.contains("190K"));
        assert!(st.network.contains("10.0.2.15"));
        drop(session);
        handle.join().unwrap();
    }

    /// Pure in-memory `Read + Write` mock transport (zero OS sockets).
    struct MemoryTransport {
        rx: VecDeque<u8>,
        tx: Vec<u8>,
        would_block_when_empty: bool,
    }

    impl Read for MemoryTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.rx.is_empty() {
                if self.would_block_when_empty {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                return Ok(0);
            }
            let n = buf.len().min(self.rx.len());
            for slot in &mut buf[..n] {
                *slot = self.rx.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for MemoryTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn in_memory_read_write_transport_and_timeout() {
        let transport = MemoryTransport {
            rx: VecDeque::new(),
            tx: Vec::new(),
            would_block_when_empty: true,
        };
        let mut session = ElksSession::new(transport);
        let err = session
            .exec("echo hi", Duration::from_millis(15))
            .unwrap_err();
        assert!(matches!(err, Error::LinkDown(_)), "{err}");
        assert!(err.to_string().contains("timed out"), "{err}");
        let inner = session.into_inner();
        let sent = String::from_utf8_lossy(&inner.tx);
        assert!(
            sent.contains("__ELKS_B_") && sent.contains("echo hi") && sent.contains("__ELKS_E_")
        );
    }

    /// Wraps a real `/bin/sh` child process's stdio as `Read + Write` to verify
    /// that our sentinel framing, octal `printf '\ooo'` chunked writer, and `od`
    /// reader work byte-for-byte against an actual POSIX shell.
    struct ChildPipe {
        stdin: std::process::ChildStdin,
        stdout: std::process::ChildStdout,
    }

    impl Read for ChildPipe {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.stdout.read(buf)
        }
    }

    impl Write for ChildPipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stdin.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stdin.flush()
        }
    }

    #[test]
    fn real_posix_sh_exec_and_binary_file_roundtrip() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sh")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/sh");

        let pipe = ChildPipe {
            stdin: child.stdin.take().unwrap(),
            stdout: child.stdout.take().unwrap(),
        };
        let mut session = ElksSession::new(pipe).with_default_timeout(Duration::from_secs(5));

        let r_ok = session
            .exec("echo ps2-elks", Duration::from_secs(5))
            .unwrap();
        assert_eq!(r_ok.exit_code, 0);
        assert_eq!(r_ok.stdout, "ps2-elks\n");

        let r_rc = session.exec("(exit 7)", Duration::from_secs(5)).unwrap();
        assert_eq!(r_rc.exit_code, 7);

        let r_nonl = session
            .exec("printf 'no_nl'", Duration::from_secs(5))
            .unwrap();
        assert_eq!(r_nonl.exit_code, 0);
        assert_eq!(r_nonl.stdout, "no_nl");

        let tmp =
            std::env::temp_dir().join(format!("ps2-link-elks-sh-test-{}.bin", std::process::id()));
        let tmp_str = tmp.to_str().unwrap();
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        session.write_file(tmp_str, &all_bytes).unwrap();
        assert_eq!(std::fs::read(&tmp).unwrap(), all_bytes);
        assert_eq!(session.read_file(tmp_str).unwrap(), all_bytes);
        let _ = std::fs::remove_file(&tmp);

        drop(session);
        let _ = child.wait();
    }
}
