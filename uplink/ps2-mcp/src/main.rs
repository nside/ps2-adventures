//! MCP server (stdio, newline-delimited JSON-RPC) that lets an agent operate
//! an IBM PS/2 Model 25, or 86Box standing in for it, through MON25.
//!
//! The serial port is opened on the first tool call and reopened after a
//! link failure, so the server can start before the machine is up.

mod tools;

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

const USAGE: &str = "\
ps2-mcp: MCP server for the MON25 monitor and ELKS Linux-8086 (PS/2 Model 25 or 86Box)

usage: ps2-mcp [--target emulator|hardware] [--port PATH] [options]

  --target emulator      86Box started by scripts/emu.sh (default);
                         port defaults to build/emu/com1
  --target hardware      the real machine; needs --port or $PS2_PORT
  --port PATH            serial device or pty
  --baud N               default 115200 (match the MON25 /n divisor)
  --tx-gap-us N          pause after each byte sent (emulator default 2000)
  --elks-addr HOST:PORT  default ELKS Telnet endpoint (default 127.0.0.1:2323)
  --elks-user USER       default ELKS login user (default root)
  --allow-raw-disk       enable ps2_write_sectors and raw /dev/hda* access in elks_transfer
  --allow-system-files   let ps2_put_file replace COMMAND.COM, CONFIG.SYS, ...
  --log PATH             log of state-changing calls (default logs/ps2-mcp.log)
  --backup-dir PATH      where disk images live (default backup)
";

pub struct Config {
    pub emulator: bool,
    pub port: String,
    pub baud: u32,
    pub tx_gap_us: u64,
    pub allow_raw_disk: bool,
    pub allow_system_files: bool,
    pub log: PathBuf,
    pub backup_dir: PathBuf,
    pub elks_addr: String,
    pub elks_user: String,
}

fn parse_args() -> Result<Config, String> {
    let mut args = std::env::args().skip(1);
    let mut target = "emulator".to_string();
    let mut port = None;
    let mut baud = 115_200u32;
    let mut tx_gap = None;
    let mut elks_addr = None;
    let mut elks_user = None;
    let mut cfg = Config {
        emulator: true,
        port: String::new(),
        baud,
        tx_gap_us: 0,
        allow_raw_disk: false,
        allow_system_files: false,
        log: PathBuf::from("logs/ps2-mcp.log"),
        backup_dir: PathBuf::from("backup"),
        elks_addr: ps2_link::elks::DEFAULT_ELKS_ADDR.to_string(),
        elks_user: ps2_link::elks::DEFAULT_ELKS_USER.to_string(),
    };
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--target" => target = value("--target")?,
            "--port" => port = Some(value("--port")?),
            "--baud" => {
                baud = value("--baud")?.parse().map_err(|_| "--baud: not a number".to_string())?
            }
            "--tx-gap-us" => {
                tx_gap = Some(
                    value("--tx-gap-us")?
                        .parse()
                        .map_err(|_| "--tx-gap-us: not a number".to_string())?,
                )
            }
            "--elks-addr" => elks_addr = Some(value("--elks-addr")?),
            "--elks-user" => elks_user = Some(value("--elks-user")?),
            "--allow-raw-disk" => cfg.allow_raw_disk = true,
            "--allow-system-files" => cfg.allow_system_files = true,
            "--log" => cfg.log = PathBuf::from(value("--log")?),
            "--backup-dir" => cfg.backup_dir = PathBuf::from(value("--backup-dir")?),
            "--help" | "-h" => return Err(String::new()),
            other => return Err(format!("unknown option: {other}")),
        }
    }
    cfg.emulator = match target.as_str() {
        "emulator" => true,
        "hardware" => false,
        other => return Err(format!("--target must be emulator or hardware, not {other}")),
    };
    cfg.baud = baud;
    cfg.tx_gap_us = tx_gap.unwrap_or(if cfg.emulator { 2000 } else { 0 });
    cfg.port = match port.or_else(|| std::env::var("PS2_PORT").ok()) {
        Some(p) => p,
        None if cfg.emulator => "build/emu/com1".to_string(),
        None => return Err("--target hardware needs --port PATH or $PS2_PORT".to_string()),
    };
    if let Some(addr) = elks_addr.or_else(|| std::env::var("PS2_ELKS_ADDR").ok()) {
        cfg.elks_addr = addr;
    }
    if let Some(user) = elks_user.or_else(|| std::env::var("PS2_ELKS_USER").ok()) {
        cfg.elks_user = user;
    }
    Ok(cfg)
}

const INSTRUCTIONS: &str = "\
These tools operate an IBM PS/2 Model 25 (8086 at 8 MHz, 640 KB, MCGA) in two modes: \
PC-DOS 3.30 over a serial link through the resident MON25 monitor (`ps2_*` tools), and \
ELKS Linux-8086 over Telnet/TCP through `serial-nat -L 2323:23` (`elks_*` tools). The target \
may be the real machine or the 86Box emulator; ps2_status says which.

DOS loop: ps2_run_program with NASM source (BITS 16, CPU 8086, ORG 0x100) to \
assemble, upload and run a .COM file; ps2_read_screen to see the result; ps2_type to \
answer prompts; ps2_abort_program if it hangs.

ELKS loop: elks_connect (default 127.0.0.1:2323, user root) once ELKS is booted with \
serial-nat forwarding port 23; elks_status for kernel/RAM/network state; elks_exec to run \
shell commands with exact exit codes; elks_transfer to read or write files safely.

Things to know:
- The DOS serial link carries about 11 KB/s. Reads of a few KB are instant; a 320x200 \
screenshot takes about 6 seconds.
- ps2_run_command types at the DOS prompt, so it needs DOS to be waiting for input.
- Addresses are real-mode SEG:OFF in hex, for example B800:0000.
- A program that hangs with interrupts disabled, or crashes the machine, cuts the link. \
Tools then fail with error link_down and a person has to restart the machine.
- MON25 owns COM1 while DOS is running; serial-nat owns COM1 while ELKS is running.
- elks_transfer refuses raw block/memory devices (/dev/hda*, /dev/fd*, etc.) unless \
started with --allow-raw-disk.";

fn main() {
    let cfg = match parse_args() {
        Ok(cfg) => cfg,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("ps2-mcp: {msg}\n");
            }
            eprint!("{USAGE}");
            std::process::exit(if msg.is_empty() { 0 } else { 2 });
        }
    };
    // Relative paths (the emulator pty, the log, the backup directory) are
    // relative to the project. If we were started somewhere else, go there:
    // the binary lives in <project>/uplink/target/<profile>/.
    if !std::path::Path::new("uplink/Cargo.toml").exists() {
        if let Some(root) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.canonicalize().ok())
            .and_then(|exe| exe.ancestors().nth(4).map(PathBuf::from))
            .filter(|root| root.join("uplink/Cargo.toml").exists())
        {
            let _ = std::env::set_current_dir(root);
        }
    }
    eprintln!(
        "ps2-mcp: target {} on {} at {} baud",
        if cfg.emulator { "emulator" } else { "hardware" },
        cfg.port,
        cfg.baud
    );

    let mut server = tools::Server::new(cfg);
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&mut server, &msg),
            Err(e) => Some(error_reply(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(reply) = reply {
            if writeln!(stdout, "{reply}").and_then(|_| stdout.flush()).is_err() {
                break;
            }
        }
    }
}

fn error_reply(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Handles one JSON-RPC message. Notifications get no reply.
fn handle(server: &mut tools::Server, msg: &Value) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str)?;
    let id = msg.get("id").cloned();
    let params = msg.get("params").cloned().unwrap_or(json!({}));

    let result = match method {
        "initialize" => {
            let wanted = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .filter(|v| v.starts_with("20"))
                .unwrap_or("2025-06-18");
            json!({
                "protocolVersion": wanted,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "ps2-mcp", "version": env!("CARGO_PKG_VERSION") },
                "instructions": INSTRUCTIONS,
            })
        }
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools::definitions() }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            server.call(name, &args)
        }
        _ => {
            return id.map(|id| error_reply(id, -32601, &format!("method not found: {method}")));
        }
    };
    id.map(|id| json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonrpc_tools_list_exposes_22_tools() {
        let cfg = Config {
            emulator: true,
            port: "/nonexistent/port".into(),
            baud: 115_200,
            tx_gap_us: 0,
            allow_raw_disk: false,
            allow_system_files: false,
            log: std::env::temp_dir().join("ps2-mcp-main-test.log"),
            backup_dir: "/nonexistent/backup".into(),
            elks_addr: ps2_link::elks::DEFAULT_ELKS_ADDR.to_string(),
            elks_user: ps2_link::elks::DEFAULT_ELKS_USER.to_string(),
        };
        let mut server = tools::Server::new(cfg);

        let init = handle(&mut server, &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }))
            .expect("initialize reply");
        assert!(init["result"]["instructions"].as_str().unwrap().contains("ELKS"));

        let list = handle(&mut server, &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
            .expect("tools/list reply");
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 22);
    }
}
