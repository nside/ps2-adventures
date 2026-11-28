//! Tool definitions, argument handling, safety gates and the write log.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use serde_json::{json, Value};

use ps2_link::elks::{validate_remote_path, ElksSession, ReadWrite};
use ps2_link::keys::{key_by_name, key_for_char};
use ps2_link::util::{hexdump, parse_address, parse_hex, parse_number};
use ps2_link::{cp437, Client, Error, Options, Regs, Result, SerialFd};

use crate::Config;

/// Files whose loss stops the machine from booting.
const SYSTEM_FILES: [&str; 5] =
    ["COMMAND.COM", "IBMBIO.COM", "IBMDOS.COM", "CONFIG.SYS", "AUTOEXEC.BAT"];

/// Largest amount of data returned inline as a hex dump.
const INLINE_LIMIT: usize = 4096;

const DEFAULT_PROGRAM_PATH: &str = "C:\\MONRUN.COM";

pub struct Server {
    cfg: Config,
    client: Option<Client>,
    elks: Option<ElksSession<Box<dyn ReadWrite>>>,
}

// ---- tool catalogue ---------------------------------------------------------

fn tool(name: &str, description: &str, properties: Value, required: &[&str], read_only: bool, destructive: bool) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
        },
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "openWorldHint": false,
        },
    })
}

fn registers_schema() -> Value {
    json!({
        "type": "object",
        "description": "Register values as numbers or hex strings (\"0x4C00\"). Any of ax bx cx dx si di bp ds es; the rest are 0.",
        "additionalProperties": { "type": ["integer", "string"] },
    })
}

pub fn definitions() -> Vec<Value> {
    let number = json!({ "type": ["integer", "string"] });
    vec![
        tool(
            "ps2_status",
            "Link health and machine state: monitor version and mode, DOS version, video mode, and whether DOS is waiting for input or a program is running.",
            json!({}), &[], true, false,
        ),
        tool(
            "ps2_read_screen",
            "What is on the display right now. Text modes return the screen text and cursor position. Graphics modes return a PNG (a 320x200 256-colour screen takes about 6 seconds).",
            json!({}), &[], true, false,
        ),
        tool(
            "ps2_type",
            "Press keys, as if at the PS/2 keyboard. `text` is typed literally (newline presses Enter), then `keys` are pressed in order. Returns the text screen afterwards. Reaches programs that read the keyboard through the BIOS or DOS, which is nearly all of them.",
            json!({
                "text": { "type": "string", "description": "Literal text to type." },
                "keys": {
                    "type": "array", "items": { "type": "string" },
                    "description": "Named keys: Enter, Esc, Tab, Backspace, Space, Up, Down, Left, Right, Home, End, PgUp, PgDn, Ins, Del, F1..F12, Ctrl+<letter>, Alt+<letter or digit>, Shift+Tab, or a single character."
                },
            }),
            &[], false, false,
        ),
        tool(
            "ps2_run_command",
            "Type a command line at the DOS prompt, wait for DOS to return to input, and report the result. DOS must be waiting for input. With capture \"file\" the command's standard output is redirected to a file and returned exactly (best for long output); with \"screen\" (default) the screen text is returned.",
            json!({
                "command": { "type": "string", "description": "One DOS command line, up to 126 characters." },
                "timeout_seconds": { "type": "number", "description": "How long to wait for the command to finish. Default 30." },
                "capture": { "type": "string", "enum": ["screen", "file"] },
            }),
            &["command"], false, true,
        ),
        tool(
            "ps2_run_program",
            "Assemble (if given NASM source), upload and run a .COM program, then report what it printed. Source should start with BITS 16 / CPU 8086 / ORG 0x100. Give exactly one of nasm_source or local_path.",
            json!({
                "nasm_source": { "type": "string", "description": "NASM source for a flat .COM binary." },
                "local_path": { "type": "string", "description": "A program file on the host to upload instead." },
                "dos_path": { "type": "string", "description": "Where to put it on the PS/2. Default C:\\MONRUN.COM." },
                "args": { "type": "string", "description": "Command-line arguments." },
                "timeout_seconds": { "type": "number", "description": "Default 30." },
                "capture": { "type": "string", "enum": ["screen", "file"] },
            }),
            &[], false, true,
        ),
        tool(
            "ps2_abort_program",
            "Terminate the program in the foreground and return to DOS; the way out of a program that hangs or loops. Refused while the program is inside a DOS call (send Ctrl+C with ps2_type instead). Switches the display back to text mode.",
            json!({}), &[], false, true,
        ),
        tool(
            "ps2_set_clock",
            "Set the DOS date and time from the host's clock. The Model 25 has no battery clock, so after every boot DOS thinks it is 1980 and stamps files accordingly.",
            json!({}), &[], false, false,
        ),
        tool(
            "ps2_read_memory",
            "Read memory at a real-mode address. Returns a hex dump for up to 4096 bytes; larger reads (up to 65536 bytes) need save_to.",
            json!({
                "address": { "type": "string", "description": "SEG:OFF in hex, for example F000:FFF5." },
                "length": number,
                "save_to": { "type": "string", "description": "Host file to write the raw bytes to." },
            }),
            &["address", "length"], true, false,
        ),
        tool(
            "ps2_write_memory",
            "Write bytes to memory. Writes into the monitor's own image are refused unless force is set.",
            json!({
                "address": { "type": "string", "description": "SEG:OFF in hex." },
                "hex": { "type": "string", "description": "Bytes in hex, for example \"B8 00 4C CD 21\"." },
                "force": { "type": "boolean" },
            }),
            &["address", "hex"], false, true,
        ),
        tool(
            "ps2_io_read",
            "Read an I/O port, once or several times in a row. Some ports change state when read.",
            json!({ "port": number, "count": { "type": "integer", "description": "Default 1, at most 256." } }),
            &["port"], true, false,
        ),
        tool(
            "ps2_io_write",
            "Write one or more bytes, in order, to an I/O port.",
            json!({ "port": number, "hex": { "type": "string", "description": "Bytes in hex." } }),
            &["port", "hex"], false, true,
        ),
        tool(
            "ps2_call_interrupt",
            "Issue a software interrupt (BIOS or DOS service) with the given registers and return the registers and flags afterwards. DOS and disk interrupts (13h, 21h, 25h, 26h) wait for a moment when DOS can be entered. DOS functions 01h-0Ch (console I/O) must not be called this way.",
            json!({
                "interrupt": number,
                "registers": registers_schema(),
                "dos": { "type": "boolean", "description": "Wait for a DOS-safe moment. Defaults to true for 13h, 21h, 25h, 26h." },
            }),
            &["interrupt"], false, true,
        ),
        tool(
            "ps2_exec_code",
            "Load raw 8086 machine code into the monitor's scratch area and far-call it. The code must end with RETF. On entry DS = ES = the monitor segment and SI = the code's load offset unless overridden. Returns registers and flags.",
            json!({
                "hex": { "type": "string", "description": "Machine code in hex, at most 4608 bytes." },
                "registers": registers_schema(),
                "dos": { "type": "boolean", "description": "Set if the code calls DOS or the disk BIOS." },
                "timeout_seconds": { "type": "number", "description": "Default 5." },
            }),
            &["hex"], false, true,
        ),
        tool(
            "ps2_list_dir",
            "List a directory. Accepts a directory (C:\\DOS) or a pattern (C:\\DOS\\*.COM).",
            json!({ "path": { "type": "string" } }),
            &["path"], true, false,
        ),
        tool(
            "ps2_get_file",
            "Copy a file from the PS/2. With local_path it is saved on the host; without, its text is returned (up to 16 KB).",
            json!({ "dos_path": { "type": "string" }, "local_path": { "type": "string" } }),
            &["dos_path"], true, false,
        ),
        tool(
            "ps2_put_file",
            "Copy a host file to the PS/2, replacing any existing file, and verify it by checksum. System files are protected unless the server was started with --allow-system-files.",
            json!({ "local_path": { "type": "string" }, "dos_path": { "type": "string" } }),
            &["local_path", "dos_path"], false, true,
        ),
        tool(
            "ps2_read_sectors",
            "Read raw 512-byte disk sectors by cylinder/head/sector through the BIOS. Up to 8 sectors are returned inline; more need save_to.",
            json!({
                "cylinder": number, "head": number, "sector": number,
                "count": { "type": "integer" },
                "drive": { "type": ["integer", "string"], "description": "BIOS drive number. Default 0x80, the hard disk." },
                "save_to": { "type": "string" },
            }),
            &["cylinder", "head", "sector", "count"], true, false,
        ),
        tool(
            "ps2_write_sectors",
            "Overwrite raw disk sectors. Disabled unless the server was started with --allow-raw-disk; on real hardware it also requires a disk image in the backup directory.",
            json!({
                "cylinder": number, "head": number, "sector": number,
                "hex": { "type": "string", "description": "Sector data in hex (a multiple of 512 bytes)." },
                "local_path": { "type": "string", "description": "Host file with the sector data, instead of hex." },
                "drive": { "type": ["integer", "string"] },
            }),
            &["cylinder", "head", "sector"], false, true,
        ),
        tool(
            "elks_connect",
            "Connect to (or disconnect from) ELKS Linux-8086 over Telnet/TCP (default 127.0.0.1:2323 forwarded via `serial-nat -L 2323:23`). Automatically logs in unless `user` is empty.",
            json!({
                "address": { "type": "string", "description": "ELKS Telnet host:port endpoint. Default 127.0.0.1:2323." },
                "user": { "type": "string", "description": "Login username (pass empty string to skip login). Default \"root\"." },
                "password": { "type": "string", "description": "Optional login password (ELKS root uses an empty password by default)." },
                "timeout_seconds": { "type": "number", "description": "Connect and login timeout in seconds. Default 15." },
                "disconnect": { "type": "boolean", "description": "If true, close the active ELKS Telnet session instead of connecting." },
            }),
            &[], false, false,
        ),
        tool(
            "elks_exec",
            "Execute a single shell command line on ELKS Linux-8086 and return its stdout and exact exit code.",
            json!({
                "command": { "type": "string", "description": "Single shell command line to execute on ELKS." },
                "timeout_seconds": { "type": "number", "description": "How long to wait for the command to finish. Default 30." },
            }),
            &["command"], false, true,
        ),
        tool(
            "elks_status",
            "Query ELKS Linux-8086 system status: kernel version (uname -a), memory usage (meminfo), and network summary (ifconfig / net show).",
            json!({
                "timeout_seconds": { "type": "number", "description": "Timeout for status probes in seconds. Default 15." },
            }),
            &[], true, false,
        ),
        tool(
            "elks_transfer",
            "Read or write a file on ELKS Linux-8086 over the shell. Paths touching raw block/memory devices (/dev/hda*, /dev/fd*, etc.) are refused unless the server was started with --allow-raw-disk.",
            json!({
                "direction": { "type": "string", "enum": ["read", "write"], "description": "Transfer direction: \"read\" (ELKS -> host) or \"write\" (host -> ELKS)." },
                "remote_path": { "type": "string", "description": "File path on ELKS (e.g. \"/tmp/hello.txt\" or \"/var/www/index.html\")." },
                "local_path": { "type": "string", "description": "Host file path to save to (for read) or read from (for write)." },
                "content": { "type": "string", "description": "Inline UTF-8 text to write (for write, alternative to local_path and content_base64)." },
                "content_base64": { "type": "string", "description": "Inline base64-encoded bytes to write (for write, alternative to local_path and content)." },
                "timeout_seconds": { "type": "number", "description": "Per-operation timeout in seconds. Default 30." },
            }),
            &["direction", "remote_path"], false, true,
        ),
    ]
}

// ---- argument helpers -------------------------------------------------------

fn bad(msg: impl Into<String>) -> Error {
    Error::Invalid(msg.into())
}

fn opt_str<'a>(args: &'a Value, name: &str) -> Result<Option<&'a str>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(bad(format!("{name} must be a string"))),
    }
}

fn req_str<'a>(args: &'a Value, name: &str) -> Result<&'a str> {
    opt_str(args, name)?.ok_or_else(|| bad(format!("missing argument: {name}")))
}

fn value_number(v: &Value, name: &str) -> Result<u32> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| bad(format!("{name} is out of range"))),
        Value::String(s) => parse_number(s).ok_or_else(|| bad(format!("{name}: not a number: {s}"))),
        _ => Err(bad(format!("{name} must be a number or a hex string"))),
    }
}

fn opt_num(args: &Value, name: &str) -> Result<Option<u32>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => value_number(v, name).map(Some),
    }
}

fn req_num(args: &Value, name: &str) -> Result<u32> {
    opt_num(args, name)?.ok_or_else(|| bad(format!("missing argument: {name}")))
}

fn num_in<T: TryFrom<u32>>(args: &Value, name: &str) -> Result<T> {
    T::try_from(req_num(args, name)?).map_err(|_| bad(format!("{name} is out of range")))
}

fn opt_bool(args: &Value, name: &str) -> Result<Option<bool>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(bad(format!("{name} must be true or false"))),
    }
}

fn timeout(args: &Value, default_secs: f64) -> Result<Duration> {
    let secs = match args.get("timeout_seconds") {
        None | Some(Value::Null) => default_secs,
        Some(v) => v.as_f64().ok_or_else(|| bad("timeout_seconds must be a number"))?,
    };
    if !(0.0..=3600.0).contains(&secs) {
        return Err(bad("timeout_seconds must be between 0 and 3600"));
    }
    Ok(Duration::from_secs_f64(secs))
}

fn capture_to_file(args: &Value) -> Result<bool> {
    match opt_str(args, "capture")? {
        None | Some("screen") => Ok(false),
        Some("file") => Ok(true),
        Some(other) => Err(bad(format!("capture must be \"screen\" or \"file\", not {other:?}"))),
    }
}

fn address(args: &Value) -> Result<(u16, u16)> {
    let text = req_str(args, "address")?;
    parse_address(text).ok_or_else(|| bad(format!("address must be SEG:OFF in hex, got {text:?}")))
}

fn hex_bytes(args: &Value, name: &str) -> Result<Vec<u8>> {
    let text = req_str(args, name)?;
    parse_hex(text).ok_or_else(|| bad(format!("{name} is not valid hex")))
}

fn registers(args: &Value) -> Result<Regs> {
    let mut regs = Regs::default();
    let Some(map) = args.get("registers").filter(|v| !v.is_null()) else {
        return Ok(regs);
    };
    let map = map.as_object().ok_or_else(|| bad("registers must be an object"))?;
    for (name, v) in map {
        let n = u16::try_from(value_number(v, name)?)
            .map_err(|_| bad(format!("{name} does not fit 16 bits")))?;
        match name.to_ascii_lowercase().as_str() {
            "ax" => regs.ax = n,
            "bx" => regs.bx = n,
            "cx" => regs.cx = n,
            "dx" => regs.dx = n,
            "si" => regs.si = n,
            "di" => regs.di = n,
            "bp" => regs.bp = n,
            "ds" => regs.ds = n,
            "es" => regs.es = n,
            other => return Err(bad(format!("unknown register: {other}"))),
        }
    }
    Ok(regs)
}

fn has_register(args: &Value, name: &str) -> bool {
    args.get("registers")
        .and_then(Value::as_object)
        .is_some_and(|m| m.keys().any(|k| k.eq_ignore_ascii_case(name)))
}

fn show_regs(r: &Regs) -> String {
    let flag = |bit: u16, name: &str| if r.flags & bit != 0 { format!(" {name}") } else { String::new() };
    format!(
        "AX={:04X} BX={:04X} CX={:04X} DX={:04X} SI={:04X} DI={:04X} BP={:04X} DS={:04X} ES={:04X}\nFLAGS={:04X}{}{}{}{}",
        r.ax, r.bx, r.cx, r.dx, r.si, r.di, r.bp, r.ds, r.es, r.flags,
        flag(0x0001, "carry"), flag(0x0040, "zero"), flag(0x0080, "sign"), flag(0x0800, "overflow"),
    )
}

fn text(s: impl Into<String>) -> Value {
    json!({ "type": "text", "text": s.into() })
}

/// `C:\DOS` -> `C:\DOS\*.*`; patterns are left alone.
fn dir_pattern(path: &str) -> String {
    let p = path.trim().replace('/', "\\");
    if p.contains(['*', '?']) {
        p
    } else if p.is_empty() || p.ends_with('\\') || p.ends_with(':') {
        format!("{p}*.*")
    } else {
        format!("{p}\\*.*")
    }
}

fn dos_basename(path: &str) -> String {
    path.rsplit(['\\', '/', ':']).next().unwrap_or("").trim().to_ascii_uppercase()
}

/// UTC timestamp without pulling in a date library.
fn timestamp() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

// ---- server -----------------------------------------------------------------

impl Server {
    pub fn new(cfg: Config) -> Server {
        Server { cfg, client: None, elks: None }
    }

    #[cfg(test)]
    pub(crate) fn set_elks_session(&mut self, session: ElksSession<Box<dyn ReadWrite>>) {
        self.elks = Some(session);
    }

    fn client(&mut self) -> Result<&mut Client> {
        if self.client.is_none() {
            let serial = SerialFd::open(Path::new(&self.cfg.port), self.cfg.baud)
                .map_err(|e| Error::LinkDown(format!("cannot open {}: {e}", self.cfg.port)))?
                .with_tx_gap(Duration::from_micros(self.cfg.tx_gap_us));
            let mut opts = Options { baud: self.cfg.baud, ..Options::default() };
            if self.cfg.tx_gap_us > 0 {
                opts.max_poke = 124;
            }
            self.client = Some(Client::connect(Box::new(serial), opts)?);
        }
        Ok(self.client.as_mut().expect("just connected"))
    }

    fn elks_session(&mut self, wait: Duration) -> Result<&mut ElksSession<Box<dyn ReadWrite>>> {
        if self.elks.is_none() {
            let addr = self.cfg.elks_addr.trim();
            if addr.is_empty() {
                return Err(bad("no ELKS endpoint configured; call elks_connect with an address"));
            }
            let mut session = ElksSession::connect_tcp(addr, wait)?
                .with_allow_raw_devices(self.cfg.allow_raw_disk)
                .into_boxed();
            if !self.cfg.elks_user.is_empty() {
                session.login_with_options(&self.cfg.elks_user, None, wait)?;
            }
            self.elks = Some(session);
        }
        Ok(self.elks.as_mut().expect("just connected"))
    }

    /// Appends one line about a state-changing call to the log file.
    fn log(&self, tool: &str, args: &Value, outcome: &str) {
        let mut shown = args.clone();
        if let Some(map) = shown.as_object_mut() {
            for (k, v) in map.iter_mut() {
                if k == "password" && v.is_string() {
                    *v = Value::String("***".to_string());
                    continue;
                }
                if let Value::String(s) = v {
                    if s.len() > 200 {
                        *v = Value::String(format!("{}... ({} chars)", &s[..s.floor_char_boundary(200)], s.len()));
                    }
                }
            }
        }
        if let Some(dir) = self.cfg.log.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.cfg.log) {
            let target = if self.cfg.emulator { "emulator" } else { "hardware" };
            let _ = writeln!(f, "{} {target} {tool} {shown} -> {outcome}", timestamp());
        }
    }

    /// Runs a tool and wraps the outcome as an MCP tool result.
    pub fn call(&mut self, name: &str, args: &Value) -> Value {
        let is_elks = name.starts_with("elks_");
        let changes_state = definitions().iter().any(|t| {
            t["name"] == name && t["annotations"]["readOnlyHint"] == false
        });
        let outcome = self.dispatch(name, args);
        if changes_state {
            let summary = match &outcome {
                Ok(_) => "ok".to_string(),
                Err(e) => format!("error: {e}"),
            };
            self.log(name, args, &summary);
        }
        match outcome {
            Ok(content) => json!({ "content": content, "isError": false }),
            Err(e) => {
                let body = match &e {
                    Error::LinkDown(_) | Error::Io(_) => {
                        if is_elks {
                            self.elks = None;
                            json!({
                                "error": "link_down",
                                "detail": e.to_string(),
                                "action": "The ELKS Telnet session is not answering. Check that ELKS is booted and `serial-nat -L 2323:23` is running, then call elks_connect.",
                            })
                        } else {
                            // Start from a fresh connection next time.
                            self.client = None;
                            let action = if self.cfg.emulator {
                                "The emulator is not answering. Check `scripts/emu.sh status`; \
                                 restart it with `scripts/emu.sh start` (allow about 15 seconds to boot)."
                            } else {
                                "The PS/2 is not answering. Ask the person at the machine to check the \
                                 serial cable, and to power-cycle it if a program has hung; MON25 /R \
                                 should then load again from AUTOEXEC.BAT."
                            };
                            json!({ "error": "link_down", "detail": e.to_string(), "action": action })
                        }
                    }
                    Error::Busy => json!({
                        "error": "busy",
                        "detail": e.to_string(),
                        "action": "DOS was in the middle of a call for the whole grace period. \
                                   Wait and retry, or check ps2_status.",
                    }),
                    _ => json!({ "error": "failed", "detail": e.to_string() }),
                };
                json!({ "content": [text(body.to_string())], "isError": true })
            }
        }
    }

    fn dispatch(&mut self, name: &str, args: &Value) -> Result<Vec<Value>> {
        match name {
            "ps2_status" => self.status(),
            "ps2_read_screen" => self.read_screen(),
            "ps2_type" => self.type_keys(args),
            "ps2_run_command" => self.run_command(args),
            "ps2_run_program" => self.run_program(args),
            "ps2_abort_program" => self.abort_program(),
            "ps2_set_clock" => {
                let now = self.client()?.set_clock_from_host()?;
                Ok(vec![text(format!("DOS clock set to {now}"))])
            }
            "ps2_read_memory" => self.read_memory(args),
            "ps2_write_memory" => self.write_memory(args),
            "ps2_io_read" => self.io_read(args),
            "ps2_io_write" => self.io_write(args),
            "ps2_call_interrupt" => self.call_interrupt(args),
            "ps2_exec_code" => self.exec_code(args),
            "ps2_list_dir" => self.list_dir(args),
            "ps2_get_file" => self.get_file(args),
            "ps2_put_file" => self.put_file(args),
            "ps2_read_sectors" => self.read_sectors(args),
            "ps2_write_sectors" => self.write_sectors(args),
            "elks_connect" => self.elks_connect(args),
            "elks_exec" => self.elks_exec(args),
            "elks_status" => self.elks_status(args),
            "elks_transfer" => self.elks_transfer(args),
            other => Err(bad(format!("unknown tool: {other}"))),
        }
    }

    // ---- tools --------------------------------------------------------------

    fn status(&mut self) -> Result<Vec<Value>> {
        let target = if self.cfg.emulator { "86Box emulator" } else { "real hardware" };
        let port = self.cfg.port.clone();
        let c = self.client()?;
        let i = c.refresh_info()?.clone();
        let video = c.video_state()?;
        let state = if c.dos_idle()? {
            "DOS is waiting for console input (the prompt, or a program reading a line)"
        } else if i.in_dos != 0 {
            "a program is running and is inside a DOS call"
        } else {
            "a program is running"
        };
        let s = &c.stats;
        Ok(vec![text(format!(
            "target: {target} on {port}\n\
             monitor: MON25 {}.{} ({}), segment {:04X}, scratch area {:04X}:{:04X} ({} bytes)\n\
             DOS: {}.{:02}\n\
             link: {} baud; {} commands, {} retries ({} frames arrived damaged) this session\n\
             video: {}, cursor at row {}, column {}\n\
             state: {state}",
            i.version.0, i.version.1,
            if i.resident { "resident" } else { "foreground" },
            i.mon_seg, i.mon_seg, i.scratch_off, i.scratch_len,
            i.dos_version.0, i.dos_version.1,
            i.baud(), s.commands, s.retries, s.damaged,
            video.describe(), video.cursor_row, video.cursor_col,
        ))])
    }

    fn read_screen(&mut self) -> Result<Vec<Value>> {
        let c = self.client()?;
        let video = c.video_state()?;
        if video.is_text() {
            let screen = c.read_text_screen()?;
            return Ok(vec![text(format!(
                "{}, cursor at row {}, column {}\n\n{}",
                video.describe(), video.cursor_row, video.cursor_col, screen.text()
            ))]);
        }
        let img = c.screenshot()?;
        Ok(vec![
            text(format!("{} ({}x{} PNG)", video.describe(), img.width, img.height)),
            json!({
                "type": "image",
                "data": base64::engine::general_purpose::STANDARD.encode(&img.png),
                "mimeType": "image/png",
            }),
        ])
    }

    fn type_keys(&mut self, args: &Value) -> Result<Vec<Value>> {
        let mut pairs = Vec::new();
        if let Some(t) = opt_str(args, "text")? {
            for ch in t.chars() {
                pairs.push(key_for_char(ch).ok_or_else(|| bad(format!("no key types the character {ch:?}")))?);
            }
        }
        if let Some(keys) = args.get("keys").filter(|v| !v.is_null()) {
            let keys = keys.as_array().ok_or_else(|| bad("keys must be an array of key names"))?;
            for k in keys {
                let name = k.as_str().ok_or_else(|| bad("keys must be an array of key names"))?;
                pairs.push(key_by_name(name).ok_or_else(|| bad(format!("unknown key: {name:?}")))?);
            }
        }
        if pairs.is_empty() {
            return Err(bad("give text, keys, or both"));
        }
        let c = self.client()?;
        c.type_keys(&pairs, Duration::from_secs(10))?;
        // Give the program a moment to read the keys and react, then show
        // the result so the caller rarely needs a separate screen read.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !c.keyboard_empty()? && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(30));
        }
        std::thread::sleep(Duration::from_millis(200));
        let read = if c.keyboard_empty()? { "and read" } else { "but not all read yet" };
        let video = c.video_state()?;
        let after = if video.is_text() {
            format!("screen now:\n\n{}", c.read_text_screen()?.text())
        } else {
            format!("the display is in {}; use ps2_read_screen for a picture", video.describe())
        };
        Ok(vec![text(format!("{} keys delivered {read}; {after}", pairs.len()))])
    }

    fn command_result(out: ps2_link::dos::CommandOutput) -> Vec<Value> {
        let tail = if out.finished {
            format!("[finished in {:.1} s]", out.elapsed.as_secs_f32())
        } else {
            format!(
                "[still running after {:.1} s: this is the screen so far. Use ps2_read_screen to \
                 watch, ps2_type to answer a prompt, ps2_abort_program if it is hung]",
                out.elapsed.as_secs_f32()
            )
        };
        vec![text(format!("{}\n\n{tail}", out.output.trim_end()))]
    }

    fn run_command(&mut self, args: &Value) -> Result<Vec<Value>> {
        let command = req_str(args, "command")?;
        let (wait, capture) = (timeout(args, 30.0)?, capture_to_file(args)?);
        let out = self.client()?.run_command(command, wait, capture)?;
        Ok(Self::command_result(out))
    }

    fn check_not_system_file(&self, dos_path: &str) -> Result<()> {
        if !self.cfg.allow_system_files && SYSTEM_FILES.contains(&dos_basename(dos_path).as_str()) {
            return Err(bad(format!(
                "{} is a system file; replacing it could leave the machine unable to boot. \
                 Start the server with --allow-system-files to permit this.",
                dos_basename(dos_path)
            )));
        }
        Ok(())
    }

    fn run_program(&mut self, args: &Value) -> Result<Vec<Value>> {
        let dos_path = opt_str(args, "dos_path")?.unwrap_or(DEFAULT_PROGRAM_PATH).to_string();
        self.check_not_system_file(&dos_path)?;
        let (wait, capture) = (timeout(args, 30.0)?, capture_to_file(args)?);
        let binary = match (opt_str(args, "nasm_source")?, opt_str(args, "local_path")?) {
            (Some(src), None) => assemble(src)?,
            (None, Some(path)) => std::fs::read(path).map_err(|e| bad(format!("cannot read {path}: {e}")))?,
            _ => return Err(bad("give exactly one of nasm_source or local_path")),
        };
        if binary.is_empty() {
            return Err(bad("the program is empty"));
        }
        let mut line = dos_path.clone();
        if let Some(a) = opt_str(args, "args")?.filter(|a| !a.trim().is_empty()) {
            line.push(' ');
            line.push_str(a.trim());
        }
        let c = self.client()?;
        c.write_file(&dos_path, &binary)?;
        let out = c.run_command(&line, wait, capture)?;
        let mut content = vec![text(format!("{} bytes uploaded to {dos_path} and verified", binary.len()))];
        content.extend(Self::command_result(out));
        Ok(content)
    }

    fn abort_program(&mut self) -> Result<Vec<Value>> {
        let c = self.client()?;
        match c.abort_program() {
            Err(Error::Busy) => {
                return Err(bad(
                    "nothing was aborted: DOS itself is active (the prompt, or a program that is \
                     inside a DOS call such as waiting for a line of input). If a program is \
                     waiting for input, send Ctrl+C with ps2_type.",
                ))
            }
            other => other?,
        }
        if !c.video_state()?.is_text() {
            c.int(0x10, &Regs { ax: 0x0003, ..Default::default() }, false)?;
        }
        std::thread::sleep(Duration::from_millis(200));
        let screen = c.read_text_screen()?.text();
        Ok(vec![text(format!(
            "foreground program terminated; the display is in text mode\n\n{screen}"
        ))])
    }

    fn read_memory(&mut self, args: &Value) -> Result<Vec<Value>> {
        let (seg, off) = address(args)?;
        let len = req_num(args, "length")? as usize;
        let save_to = opt_str(args, "save_to")?;
        if len == 0 || len > 65_536 {
            return Err(bad("length must be between 1 and 65536"));
        }
        if len > INLINE_LIMIT && save_to.is_none() {
            return Err(bad(format!("reads over {INLINE_LIMIT} bytes need save_to")));
        }
        let data = self.client()?.peek(seg, off, len)?;
        match save_to {
            Some(path) => {
                std::fs::write(path, &data).map_err(|e| bad(format!("cannot write {path}: {e}")))?;
                let head = &data[..data.len().min(64)];
                Ok(vec![text(format!(
                    "{} bytes from {seg:04X}:{off:04X} saved to {path}\n\n{}",
                    data.len(),
                    hexdump(seg, off, head)
                ))])
            }
            None => Ok(vec![text(hexdump(seg, off, &data))]),
        }
    }

    fn write_memory(&mut self, args: &Value) -> Result<Vec<Value>> {
        let (seg, off) = address(args)?;
        let data = hex_bytes(args, "hex")?;
        let force = opt_bool(args, "force")?.unwrap_or(false);
        if data.is_empty() {
            return Err(bad("nothing to write"));
        }
        let c = self.client()?;
        let start = ((seg as u32) << 4) + off as u32;
        let end = start + data.len() as u32;
        let mon_start = (c.info.mon_seg as u32) << 4;
        let mon_end = mon_start + c.info.mon_end as u32;
        if !force && start < mon_end && end > mon_start {
            return Err(bad(format!(
                "that range overlaps the monitor itself ({:04X}:0000 to {:04X}:{:04X}); \
                 overwriting it would cut the link. Pass force to do it anyway.",
                c.info.mon_seg, c.info.mon_seg, c.info.mon_end
            )));
        }
        c.poke(seg, off, &data)?;
        Ok(vec![text(format!("{} bytes written at {seg:04X}:{off:04X}", data.len()))])
    }

    fn io_read(&mut self, args: &Value) -> Result<Vec<Value>> {
        let port: u16 = num_in(args, "port")?;
        let count = opt_num(args, "count")?.unwrap_or(1) as usize;
        if count == 0 || count > 256 {
            return Err(bad("count must be between 1 and 256"));
        }
        let data = self.client()?.port_in(port, count)?;
        let hex: Vec<String> = data.iter().map(|b| format!("{b:02X}")).collect();
        Ok(vec![text(format!("port {port:04X}: {}", hex.join(" ")))])
    }

    fn io_write(&mut self, args: &Value) -> Result<Vec<Value>> {
        let port: u16 = num_in(args, "port")?;
        let data = hex_bytes(args, "hex")?;
        if data.is_empty() {
            return Err(bad("nothing to write"));
        }
        self.client()?.port_out(port, &data)?;
        Ok(vec![text(format!("{} bytes written to port {port:04X}", data.len()))])
    }

    fn call_interrupt(&mut self, args: &Value) -> Result<Vec<Value>> {
        let n: u8 = num_in(args, "interrupt")?;
        let regs = registers(args)?;
        let dos = opt_bool(args, "dos")?.unwrap_or(matches!(n, 0x13 | 0x21 | 0x25 | 0x26));
        if n == 0x21 && (1..=0x0C).contains(&(regs.ax >> 8)) {
            return Err(bad(
                "DOS functions 01h-0Ch (console I/O) cannot be called from the monitor; \
                 use ps2_type and ps2_read_screen instead",
            ));
        }
        let r = self.client()?.int(n, &regs, dos)?;
        Ok(vec![text(format!("INT {n:02X}h returned\n{}", show_regs(&r)))])
    }

    fn exec_code(&mut self, args: &Value) -> Result<Vec<Value>> {
        let code = hex_bytes(args, "hex")?;
        let mut regs = registers(args)?;
        let dos = opt_bool(args, "dos")?.unwrap_or(false);
        let run = timeout(args, 5.0)?;
        let (has_ds, has_es, has_si) =
            (has_register(args, "ds"), has_register(args, "es"), has_register(args, "si"));
        let c = self.client()?;
        let (seg, off, cap) = (c.info.mon_seg, c.info.scratch_off, c.info.scratch_len as usize);
        if code.is_empty() || code.len() > cap {
            return Err(bad(format!("code must be 1 to {cap} bytes")));
        }
        if !has_ds {
            regs.ds = seg;
        }
        if !has_es {
            regs.es = seg;
        }
        if !has_si {
            regs.si = off;
        }
        c.poke(seg, off, &code)?;
        let r = c.call(seg, off, &regs, dos, run)?;
        Ok(vec![text(format!(
            "{} bytes loaded at {seg:04X}:{off:04X} and called\n{}",
            code.len(),
            show_regs(&r)
        ))])
    }

    fn list_dir(&mut self, args: &Value) -> Result<Vec<Value>> {
        let pattern = dir_pattern(req_str(args, "path")?);
        let entries = self.client()?.list_dir(&pattern)?;
        if entries.is_empty() {
            return Ok(vec![text(format!("{pattern}: no files"))]);
        }
        let mut out = format!("{pattern}\n");
        let (mut files, mut bytes) = (0u32, 0u64);
        for e in &entries {
            let size = if e.is_dir() { "<DIR>".to_string() } else { e.size.to_string() };
            out.push_str(&format!("{:<12} {:>9}  {}\n", e.name, size, e.timestamp()));
            if !e.is_dir() {
                files += 1;
                bytes += e.size as u64;
            }
        }
        out.push_str(&format!("{files} files, {bytes} bytes"));
        Ok(vec![text(out)])
    }

    fn get_file(&mut self, args: &Value) -> Result<Vec<Value>> {
        let dos_path = req_str(args, "dos_path")?;
        let local = opt_str(args, "local_path")?;
        let data = self.client()?.read_file(dos_path)?;
        match local {
            Some(path) => {
                std::fs::write(path, &data).map_err(|e| bad(format!("cannot write {path}: {e}")))?;
                Ok(vec![text(format!("{} bytes from {dos_path} saved to {path}", data.len()))])
            }
            None if data.len() > 16 * 1024 => Err(bad(format!(
                "{dos_path} is {} bytes; give local_path to save it",
                data.len()
            ))),
            None => Ok(vec![text(format!(
                "{dos_path} ({} bytes):\n\n{}",
                data.len(),
                cp437::decode_text(&data)
            ))]),
        }
    }

    fn put_file(&mut self, args: &Value) -> Result<Vec<Value>> {
        let local = req_str(args, "local_path")?;
        let dos_path = req_str(args, "dos_path")?;
        self.check_not_system_file(dos_path)?;
        let data = std::fs::read(local).map_err(|e| bad(format!("cannot read {local}: {e}")))?;
        self.client()?.write_file(dos_path, &data)?;
        Ok(vec![text(format!("{} bytes written to {dos_path} and verified", data.len()))])
    }

    fn chs(args: &Value) -> Result<(u8, (u16, u8, u8))> {
        let drive = match opt_num(args, "drive")? {
            None => 0x80,
            Some(d) => u8::try_from(d).map_err(|_| bad("drive is out of range"))?,
        };
        Ok((drive, (num_in(args, "cylinder")?, num_in(args, "head")?, num_in(args, "sector")?)))
    }

    fn read_sectors(&mut self, args: &Value) -> Result<Vec<Value>> {
        let (drive, chs) = Self::chs(args)?;
        let count = req_num(args, "count")? as usize;
        let save_to = opt_str(args, "save_to")?;
        if count == 0 || count > 65_535 {
            return Err(bad("count must be between 1 and 65535"));
        }
        if count * 512 > INLINE_LIMIT && save_to.is_none() {
            return Err(bad("more than 8 sectors need save_to"));
        }
        let data = self.client()?.read_sectors(drive, chs, count)?;
        match save_to {
            Some(path) => {
                std::fs::write(path, &data).map_err(|e| bad(format!("cannot write {path}: {e}")))?;
                Ok(vec![text(format!("{count} sectors ({} bytes) saved to {path}", data.len()))])
            }
            None => Ok(vec![text(hexdump(0, 0, &data))]),
        }
    }

    fn write_sectors(&mut self, args: &Value) -> Result<Vec<Value>> {
        if !self.cfg.allow_raw_disk {
            return Err(bad(
                "raw sector writes are disabled; start the server with --allow-raw-disk to enable them",
            ));
        }
        if !self.cfg.emulator && !has_disk_image(&self.cfg.backup_dir) {
            return Err(bad(format!(
                "no disk image found in {}; image the hard disk before writing raw sectors",
                self.cfg.backup_dir.display()
            )));
        }
        let (drive, chs) = Self::chs(args)?;
        let data = match (opt_str(args, "hex")?, opt_str(args, "local_path")?) {
            (Some(_), None) => hex_bytes(args, "hex")?,
            (None, Some(path)) => std::fs::read(path).map_err(|e| bad(format!("cannot read {path}: {e}")))?,
            _ => return Err(bad("give exactly one of hex or local_path")),
        };
        self.client()?.write_sectors(drive, chs, &data)?;
        Ok(vec![text(format!(
            "{} sectors written to drive {drive:02X}h starting at cylinder {}, head {}, sector {}",
            data.len() / 512, chs.0, chs.1, chs.2
        ))])
    }

    // ---- ELKS Linux-8086 tools ----------------------------------------------

    fn elks_connect(&mut self, args: &Value) -> Result<Vec<Value>> {
        if opt_bool(args, "disconnect")?.unwrap_or(false) {
            let msg = if self.elks.take().is_some() {
                "ELKS Telnet session disconnected"
            } else {
                "no active ELKS Telnet session"
            };
            return Ok(vec![text(msg)]);
        }

        let addr = opt_str(args, "address")?.unwrap_or(&self.cfg.elks_addr).trim().to_string();
        if addr.is_empty() {
            return Err(bad("address cannot be empty"));
        }
        let user = opt_str(args, "user")?.unwrap_or(&self.cfg.elks_user).to_string();
        let password = opt_str(args, "password")?;
        let wait = timeout(args, 15.0)?;

        // Drop any prior session cleanly before opening a new one.
        self.elks = None;
        self.cfg.elks_addr = addr.clone();
        self.cfg.elks_user = user.clone();

        let mut session = ElksSession::connect_tcp(&addr, wait)?
            .with_allow_raw_devices(self.cfg.allow_raw_disk)
            .into_boxed();
        if !user.is_empty() {
            session.login_with_options(&user, password, wait)?;
        }
        self.elks = Some(session);

        let detail = if user.is_empty() {
            format!("connected to ELKS at {addr} (login skipped)")
        } else {
            format!("connected to ELKS at {addr} (logged in as {user})")
        };
        Ok(vec![text(detail)])
    }

    fn elks_exec(&mut self, args: &Value) -> Result<Vec<Value>> {
        let command = req_str(args, "command")?;
        let wait = timeout(args, 30.0)?;
        let started = std::time::Instant::now();
        let res = self.elks_session(wait)?.exec(command, wait)?;
        let elapsed = started.elapsed().as_secs_f32();
        let body = if res.stdout.is_empty() {
            format!("[exit_code={}, elapsed={elapsed:.1}s]", res.exit_code)
        } else {
            format!(
                "{}\n\n[exit_code={}, elapsed={elapsed:.1}s]",
                res.stdout.trim_end(),
                res.exit_code
            )
        };
        Ok(vec![text(body)])
    }

    fn elks_status(&mut self, args: &Value) -> Result<Vec<Value>> {
        let wait = timeout(args, 15.0)?;
        let fallback_addr = self.cfg.elks_addr.clone();
        let session = self.elks_session(wait)?;
        let endpoint = session.endpoint().unwrap_or(&fallback_addr).to_string();
        let st = session.status_with_timeout(wait)?;
        Ok(vec![text(format!(
            "endpoint: {endpoint}\n\
             kernel: {}\n\n\
             memory:\n{}\n\n\
             network:\n{}",
            st.uname, st.meminfo, st.network
        ))])
    }

    fn elks_transfer(&mut self, args: &Value) -> Result<Vec<Value>> {
        let direction = req_str(args, "direction")?;
        let remote_path = req_str(args, "remote_path")?;
        let wait = timeout(args, 30.0)?;

        // Enforce raw-device safety gate before touching the network or host filesystem.
        validate_remote_path(remote_path, self.cfg.allow_raw_disk)?;

        match direction {
            "read" => {
                let local = opt_str(args, "local_path")?;
                let data = self.elks_session(wait)?.read_file_with_timeout(remote_path, wait)?;
                match local {
                    Some(path) => {
                        std::fs::write(path, &data)
                            .map_err(|e| bad(format!("cannot write {path}: {e}")))?;
                        Ok(vec![text(format!(
                            "{} bytes from {remote_path} saved to {path}",
                            data.len()
                        ))])
                    }
                    None if data.len() > 16 * 1024 => Err(bad(format!(
                        "{remote_path} is {} bytes; give local_path to save it",
                        data.len()
                    ))),
                    None => {
                        let is_text = !data.contains(&0) && std::str::from_utf8(&data).is_ok();
                        if is_text {
                            let text_body = std::str::from_utf8(&data).expect("checked utf8");
                            Ok(vec![text(format!(
                                "{remote_path} ({} bytes):\n\n{text_body}",
                                data.len()
                            ))])
                        } else {
                            let encoded =
                                base64::engine::general_purpose::STANDARD.encode(&data);
                            Ok(vec![text(format!(
                                "{remote_path} ({} bytes, base64):\n\n{encoded}",
                                data.len()
                            ))])
                        }
                    }
                }
            }
            "write" => {
                let data = match (
                    opt_str(args, "local_path")?,
                    opt_str(args, "content")?,
                    opt_str(args, "content_base64")?,
                ) {
                    (Some(path), None, None) => std::fs::read(path)
                        .map_err(|e| bad(format!("cannot read {path}: {e}")))?,
                    (None, Some(s), None) => s.as_bytes().to_vec(),
                    (None, None, Some(b64)) => base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| bad(format!("content_base64 is not valid base64: {e}")))?,
                    _ => {
                        return Err(bad(
                            "for write, give exactly one of local_path, content, or content_base64",
                        ))
                    }
                };
                self.elks_session(wait)?.write_file_with_timeout(remote_path, &data, wait)?;
                Ok(vec![text(format!("{} bytes written to {remote_path}", data.len()))])
            }
            other => Err(bad(format!("direction must be \"read\" or \"write\", not {other:?}"))),
        }
    }
}

/// A disk image of at least 1 MB counts as a backup.
fn has_disk_image(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("img"))
                && e.metadata().is_ok_and(|m| m.len() >= 1 << 20)
        })
    })
}

/// Assembles NASM source to a flat binary.
fn assemble(source: &str) -> Result<Vec<u8>> {
    let nasm = std::env::var("NASM").unwrap_or_else(|_| {
        ["/opt/homebrew/bin/nasm", "/usr/local/bin/nasm", "/usr/bin/nasm"]
            .iter()
            .find(|p| Path::new(p).exists())
            .map_or_else(|| "nasm".to_string(), |p| p.to_string())
    });
    let dir = std::env::temp_dir().join(format!("ps2-mcp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| bad(format!("cannot create {}: {e}", dir.display())))?;
    let (src, bin) = (dir.join("program.asm"), dir.join("program.com"));
    std::fs::write(&src, source).map_err(|e| bad(format!("cannot write {}: {e}", src.display())))?;
    let out = Command::new(&nasm)
        .args(["-f", "bin", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .map_err(|e| bad(format!("cannot run {nasm}: {e}")))?;
    let result = if out.status.success() {
        std::fs::read(&bin).map_err(|e| bad(format!("assembler produced no output: {e}")))
    } else {
        let errors = String::from_utf8_lossy(&out.stderr).replace(&format!("{}:", src.display()), "line ");
        Err(bad(format!("NASM reported errors:\n{}", errors.trim_end())))
    };
    let _ = std::fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directories_become_patterns() {
        assert_eq!(dir_pattern("C:\\DOS"), "C:\\DOS\\*.*");
        assert_eq!(dir_pattern("C:\\"), "C:\\*.*");
        assert_eq!(dir_pattern("C:"), "C:*.*");
        assert_eq!(dir_pattern("C:/DOS/*.COM"), "C:\\DOS\\*.COM");
        assert_eq!(dir_pattern(""), "*.*");
    }

    #[test]
    fn system_files_are_recognised_anywhere_in_a_path() {
        assert_eq!(dos_basename("c:\\command.com"), "COMMAND.COM");
        assert_eq!(dos_basename("C:AUTOEXEC.BAT"), "AUTOEXEC.BAT");
        assert_eq!(dos_basename("C:\\ASSIST2\\HELLO.COM"), "HELLO.COM");
    }

    #[test]
    fn numbers_accept_integers_and_hex_strings() {
        let args = json!({ "a": 1016, "b": "0x3F8", "c": "3F8h", "d": -1, "e": true });
        assert_eq!(req_num(&args, "a").unwrap(), 1016);
        assert_eq!(req_num(&args, "b").unwrap(), 0x3F8);
        assert_eq!(req_num(&args, "c").unwrap(), 0x3F8);
        assert!(req_num(&args, "d").is_err());
        assert!(req_num(&args, "e").is_err());
        assert!(req_num(&args, "missing").is_err());
        assert!(num_in::<u8>(&args, "a").is_err());
    }

    #[test]
    fn registers_parse_and_reject_unknown_names() {
        let r = registers(&json!({ "registers": { "AX": "0x4C00", "es": 47104 } })).unwrap();
        assert_eq!((r.ax, r.es), (0x4C00, 0xB800));
        assert!(registers(&json!({ "registers": { "ip": 0 } })).is_err());
        assert!(registers(&json!({ "registers": { "ax": 70000 } })).is_err());
        assert_eq!(registers(&json!({})).unwrap(), Regs::default());
    }

    fn test_config(emulator: bool) -> Config {
        Config {
            emulator,
            port: "/nonexistent/port".into(),
            baud: 115_200,
            tx_gap_us: 0,
            allow_raw_disk: false,
            allow_system_files: false,
            log: std::env::temp_dir().join("ps2-mcp-test.log"),
            backup_dir: "/nonexistent/backup".into(),
            elks_addr: String::new(),
            elks_user: "root".into(),
        }
    }

    #[test]
    fn catalogue_lists_all_22_tools_including_elks() {
        let defs = definitions();
        assert_eq!(defs.len(), 22, "expected 18 DOS + 4 ELKS tools");
        let names: Vec<&str> = defs.iter().map(|t| t["name"].as_str().unwrap()).collect();
        for expected in ["elks_connect", "elks_exec", "elks_status", "elks_transfer"] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }
    }

    #[test]
    fn every_tool_has_a_handler() {
        let mut server = Server::new(test_config(true));
        for t in definitions() {
            let name = t["name"].as_str().unwrap();
            let err = server.dispatch(name, &json!({})).unwrap_err();
            assert!(!err.to_string().contains("unknown tool"), "{name} has no handler");
        }
    }

    #[test]
    fn gates_refuse_before_touching_the_link() {
        let mut server = Server::new(test_config(false));
        let sectors = json!({ "cylinder": 0, "head": 0, "sector": 1, "hex": "00" });
        let err = server.dispatch("ps2_write_sectors", &sectors).unwrap_err();
        assert!(err.to_string().contains("--allow-raw-disk"), "{err}");

        server.cfg.allow_raw_disk = true;
        let err = server.dispatch("ps2_write_sectors", &sectors).unwrap_err();
        assert!(err.to_string().contains("no disk image"), "{err}");
        server.cfg.allow_raw_disk = false;

        let put = json!({ "local_path": "/etc/hosts", "dos_path": "C:\\COMMAND.COM" });
        let err = server.dispatch("ps2_put_file", &put).unwrap_err();
        assert!(err.to_string().contains("system file"), "{err}");

        let int = json!({ "interrupt": "0x21", "registers": { "ax": "0x0900" } });
        let err = server.dispatch("ps2_call_interrupt", &int).unwrap_err();
        assert!(err.to_string().contains("console I/O"), "{err}");

        // ELKS raw block device transfers must be rejected before opening any socket.
        for bad_path in ["/dev/hda", "/dev/hda1", "/tmp/../dev/hda1", "/dev/fd0"] {
            let write_dev = json!({
                "direction": "write",
                "remote_path": bad_path,
                "content": "danger",
            });
            let err = server.dispatch("elks_transfer", &write_dev).unwrap_err();
            assert!(
                err.to_string().contains("/dev/hda*"),
                "expected raw-device refusal for {bad_path}, got: {err}"
            );

            let read_dev = json!({
                "direction": "read",
                "remote_path": bad_path,
            });
            let err = server.dispatch("elks_transfer", &read_dev).unwrap_err();
            assert!(
                err.to_string().contains("/dev/hda*"),
                "expected raw-device refusal for {bad_path}, got: {err}"
            );
        }
    }

    #[test]
    fn timestamps_look_like_iso_8601() {
        let t = timestamp();
        assert_eq!(t.len(), 20);
        assert!(t.ends_with('Z') && t.as_bytes()[10] == b'T');
    }

    /// Minimal mock ELKS shell over `UnixStream::pair()` (zero TCP binds) to test
    /// full MCP `elks_*` tool dispatch end-to-end inside Standard Sandbox Mode.
    fn spawn_mcp_mock_elks() -> (
        ElksSession<Box<dyn ReadWrite>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::collections::HashMap;
        use std::fmt::Write as _;
        use std::io::Read as _;
        use std::os::unix::net::UnixStream;

        fn unescape_octal(s: &str) -> Vec<u8> {
            let b = s.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'\\' && i + 3 < b.len() {
                    if let Ok(oct) = std::str::from_utf8(&b[i + 1..i + 4]) {
                        if let Ok(v) = u8::from_str_radix(oct, 8) {
                            out.push(v);
                            i += 4;
                            continue;
                        }
                    }
                }
                out.push(b[i]);
                i += 1;
            }
            out
        }

        fn unquote(s: &str) -> String {
            let s = s.trim();
            s.strip_prefix('\'')
                .and_then(|x| x.strip_suffix('\''))
                .unwrap_or(s)
                .replace("'\\''", "'")
        }

        let (client, mut server) = UnixStream::pair().expect("UnixStream::pair");
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("set_read_timeout");

        let handle = std::thread::spawn(move || {
            let mut vfs: HashMap<String, Vec<u8>> = HashMap::new();
            let mut buf = [0u8; 512];
            let mut line_buf = Vec::new();
            let _ = server.write_all(b"ELKS 0.9.2\r\nlogin: ");
            let mut logged_in = false;

            loop {
                let n = match server.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                line_buf.extend_from_slice(&buf[..n]);
                while let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
                    let raw: Vec<u8> = line_buf.drain(..=nl).collect();
                    let line = String::from_utf8_lossy(&raw)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    if !logged_in {
                        let _ = server.write_all(format!("{line}\r\n# ").as_bytes());
                        logged_in = true;
                        continue;
                    }
                    let _ = server.write_all(format!("{line}\r\n").as_bytes());
                    let Some((head, tail)) = line.split_once("; ") else {
                        continue;
                    };
                    let Some(begin) = head.strip_prefix("echo ") else {
                        continue;
                    };
                    let Some((inner, end_part)) = tail.rsplit_once("; echo ") else {
                        continue;
                    };
                    let end_prefix = end_part.strip_suffix("$?").unwrap_or(end_part);
                    let inner = inner.trim();

                    let (stdout, rc) = if inner == "uname -a" {
                        ("ELKS elks 0.9.2 ibmpc i8086\n".to_string(), 0)
                    } else if inner.starts_with("meminfo") {
                        ("286K used / 190K free / 476K total\n".to_string(), 0)
                    } else if inner.starts_with("ifconfig") {
                        ("slip 10.0.2.15 gw 10.0.2.2\n".to_string(), 0)
                    } else if inner == "false" {
                        (String::new(), 1)
                    } else if let Some(rest) = inner.strip_prefix("echo ") {
                        (format!("{rest}\n"), 0)
                    } else if let Some(rest) = inner.strip_prefix(": > ") {
                        vfs.insert(unquote(rest), Vec::new());
                        (String::new(), 0)
                    } else if let Some(rest) = inner.strip_prefix("printf '") {
                        if let Some((payload, target)) = rest.split_once("' >> ") {
                            vfs.entry(unquote(target))
                                .or_default()
                                .extend_from_slice(&unescape_octal(payload));
                            (String::new(), 0)
                        } else {
                            (String::new(), 1)
                        }
                    } else if let Some(rest) = inner.strip_prefix("od -An -tx1 -v ") {
                        let target = rest.trim_end_matches("2>/dev/null").trim();
                        match vfs.get(&unquote(target)) {
                            Some(data) => {
                                let mut s = String::new();
                                for b in data {
                                    let _ = write!(&mut s, " {b:02x}");
                                }
                                s.push('\n');
                                (s, 0)
                            }
                            None => (String::new(), 1),
                        }
                    } else {
                        (format!("sh: {inner}: not found\n"), 127)
                    };

                    let wire_out = stdout.replace('\n', "\r\n");
                    let resp = format!("{begin}\r\n{wire_out}{end_prefix}{rc}\r\n# ");
                    let _ = server.write_all(resp.as_bytes());
                }
            }
        });

        let mut session = ElksSession::new(client)
            .with_endpoint("mock-unix-elks")
            .with_default_timeout(Duration::from_secs(2))
            .into_boxed();
        session.login("root").expect("mock login");
        (session, handle)
    }

    #[test]
    fn elks_tools_dispatch_end_to_end_via_mock_session() {
        let (session, handle) = spawn_mcp_mock_elks();
        let mut server = Server::new(test_config(true));
        server.set_elks_session(session);

        // 1. elks_status
        let st = server.call("elks_status", &json!({}));
        assert_eq!(st["isError"], false);
        let st_text = st["content"][0]["text"].as_str().unwrap();
        assert!(st_text.contains("mock-unix-elks"));
        assert!(st_text.contains("ELKS elks 0.9.2"));
        assert!(st_text.contains("190K free"));
        assert!(st_text.contains("10.0.2.15"));

        // 2. elks_exec (exit 0 and non-zero)
        let ok = server.call("elks_exec", &json!({ "command": "echo hello-elks" }));
        assert_eq!(ok["isError"], false);
        let ok_text = ok["content"][0]["text"].as_str().unwrap();
        assert!(ok_text.contains("hello-elks"));
        assert!(ok_text.contains("exit_code=0"));

        let fail = server.call("elks_exec", &json!({ "command": "false" }));
        assert_eq!(fail["isError"], false);
        assert!(fail["content"][0]["text"].as_str().unwrap().contains("exit_code=1"));

        // 3. elks_transfer write + read (inline UTF-8 text)
        let w = server.call(
            "elks_transfer",
            &json!({ "direction": "write", "remote_path": "/tmp/note.txt", "content": "Hello PS/2\n" }),
        );
        assert_eq!(w["isError"], false);
        let r = server.call(
            "elks_transfer",
            &json!({ "direction": "read", "remote_path": "/tmp/note.txt" }),
        );
        assert_eq!(r["isError"], false);
        assert!(r["content"][0]["text"].as_str().unwrap().contains("Hello PS/2"));

        // 4. elks_transfer write + read (binary base64 + host local_path)
        let raw_bin = vec![0x00u8, 0x01, 0x7F, 0x80, 0xFF];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bin);
        let wb = server.call(
            "elks_transfer",
            &json!({ "direction": "write", "remote_path": "/tmp/bin.dat", "content_base64": b64 }),
        );
        assert_eq!(wb["isError"], false);
        let rb = server.call(
            "elks_transfer",
            &json!({ "direction": "read", "remote_path": "/tmp/bin.dat" }),
        );
        assert_eq!(rb["isError"], false);
        assert!(rb["content"][0]["text"].as_str().unwrap().contains(&b64));

        let local_out =
            std::env::temp_dir().join(format!("ps2-mcp-elks-roundtrip-{}.bin", std::process::id()));
        let rl = server.call(
            "elks_transfer",
            &json!({
                "direction": "read",
                "remote_path": "/tmp/bin.dat",
                "local_path": local_out.to_str().unwrap(),
            }),
        );
        assert_eq!(rl["isError"], false);
        assert_eq!(std::fs::read(&local_out).unwrap(), raw_bin);
        let _ = std::fs::remove_file(&local_out);

        // 5. elks_transfer safety gate via Server::call
        let blocked = server.call(
            "elks_transfer",
            &json!({ "direction": "write", "remote_path": "/dev/hda1", "content": "x" }),
        );
        assert_eq!(blocked["isError"], true);
        assert!(blocked["content"][0]["text"].as_str().unwrap().contains("/dev/hda*"));

        // 6. elks_connect disconnect
        let disc = server.call("elks_connect", &json!({ "disconnect": true }));
        assert_eq!(disc["isError"], false);
        assert!(disc["content"][0]["text"].as_str().unwrap().contains("disconnected"));

        handle.join().expect("mock ELKS thread finished cleanly");
    }
}
