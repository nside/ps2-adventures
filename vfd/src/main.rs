//! `ps2-vfd`: Host Virtual Floppy Drive (`A:`) server & multiplexed CLI for IBM PS/2 Model 25.

mod daemon;
mod floppy;
mod proto;

use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Duration;

use daemon::{run_daemon, send_control_command, ServeConfig, DEFAULT_SOCK};
use floppy::{build_fat12_image, FloppyGeometry};

const USAGE: &str = "\
ps2-vfd: Virtual Floppy Drive (A:) over COM1 for the IBM PS/2 Model 25

usage:
  ps2-vfd serve [IMAGE.IMG] [--port PATH | --emulator-pty PATH] [--baud N]
                [--read-only] [--tx-gap-us N] [--sock PATH] [--verbose]
  ps2-vfd mount IMAGE.IMG [--read-only] [--sock PATH]
  ps2-vfd swap  IMAGE.IMG [--read-only] [--sock PATH]
  ps2-vfd eject [--sock PATH]
  ps2-vfd status [--sock PATH]
  ps2-vfd mkdisk IMAGE.IMG [--size 360k|720k|1200k|1440k] [--label NAME]
  ps2-vfd run [--capture] [--timeout SECS] [--sock PATH] COMMAND...
  ps2-vfd screen [--sock PATH]
  ps2-vfd info [--sock PATH]
  ps2-vfd put LOCAL DOSPATH [--sock PATH]
  ps2-vfd stop [--sock PATH]

environment:
  PS2_PORT      default serial port for `serve` when --port is omitted
  PS2_VFD_SOCK  default control socket path (default /tmp/ps2-vfd.sock)
";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("ps2-vfd: {msg}");
    exit(1);
}

fn take_option(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    if i + 1 >= args.len() {
        fail(format!("{name} requires a value"));
    }
    args.remove(i);
    Some(args.remove(i))
}

fn take_flag(args: &mut Vec<String>, name: &str) -> bool {
    match args.iter().position(|a| a == name) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    }
}

fn main() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return;
    }

    let sock_path = PathBuf::from(
        take_option(&mut args, "--sock")
            .or_else(|| std::env::var("PS2_VFD_SOCK").ok())
            .unwrap_or_else(|| DEFAULT_SOCK.to_string()),
    );

    if args.is_empty() {
        fail("missing subcommand (try --help)");
    }
    let sub = args.remove(0);

    match sub.as_str() {
        "serve" => {
            let emu_pty = take_option(&mut args, "--emulator-pty");
            let emulator = take_flag(&mut args, "--emulator");
            let port_opt = take_option(&mut args, "--port");
            let baud: u32 = take_option(&mut args, "--baud")
                .map(|s| s.parse().unwrap_or_else(|_| fail(format!("bad --baud: {s}"))))
                .unwrap_or(115_200);
            let read_only = take_flag(&mut args, "--read-only") || take_flag(&mut args, "-r");
            let verbose = take_flag(&mut args, "--verbose") || take_flag(&mut args, "-v");

            let is_emu = emu_pty.is_some() || emulator;
            let port_str = port_opt
                .or(emu_pty)
                .or_else(|| emulator.then(|| "build/emu/com1".to_string()))
                .or_else(|| std::env::var("PS2_PORT").ok())
                .unwrap_or_else(|| {
                    fail("no serial port specified: pass --port PATH, --emulator-pty PATH, or set PS2_PORT")
                });

            let tx_gap_us: u64 = take_option(&mut args, "--tx-gap-us")
                .map(|s| s.parse().unwrap_or_else(|_| fail(format!("bad --tx-gap-us: {s}"))))
                .unwrap_or(if is_emu { 500 } else { 0 });

            if args.len() > 1 {
                fail(format!("unexpected arguments: {:?}", &args[1..]));
            }
            let initial_image = args.pop().map(|p| (PathBuf::from(p), read_only));

            let cfg = ServeConfig {
                port_path: PathBuf::from(port_str),
                baud,
                tx_gap_us,
                sock_path,
                initial_image,
                verbose,
            };
            if let Err(e) = run_daemon(cfg) {
                fail(e);
            }
        }
        "mount" | "swap" => {
            let read_only = take_flag(&mut args, "--read-only") || take_flag(&mut args, "-r");
            let [img] = args.as_slice() else {
                fail("usage: ps2-vfd mount IMAGE.IMG [--read-only]");
            };
            let abs = std::fs::canonicalize(img).unwrap_or_else(|e| {
                fail(format!("cannot resolve {img}: {e}"))
            });
            let ro_str = if read_only { "1" } else { "0" };
            let out = send_control_command(
                &sock_path,
                &["MOUNT", ro_str, &abs.to_string_lossy()],
                Duration::from_secs(10),
            )
            .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        "eject" => {
            let out = send_control_command(&sock_path, &["EJECT"], Duration::from_secs(5))
                .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        "status" => {
            let out = send_control_command(&sock_path, &["STATUS"], Duration::from_secs(5))
                .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        "stop" => {
            let out = send_control_command(&sock_path, &["STOP"], Duration::from_secs(5))
                .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        "mkdisk" => {
            let size_spec = take_option(&mut args, "--size").unwrap_or_else(|| "720k".to_string());
            let label = take_option(&mut args, "--label");
            let [out_path] = args.as_slice() else {
                fail("usage: ps2-vfd mkdisk IMAGE.IMG [--size 360k|720k|1200k|1440k] [--label NAME]");
            };
            let geo = FloppyGeometry::from_size_spec(&size_spec).unwrap_or_else(|e| fail(e));
            let img = build_fat12_image(geo, label.as_deref());
            std::fs::write(out_path, &img)
                .unwrap_or_else(|e| fail(format!("cannot write {out_path}: {e}")));
            println!(
                "created {} ({}, {} bytes{})",
                Path::new(out_path).display(),
                geo.name(),
                img.len(),
                label
                    .as_deref()
                    .map(|l| format!(", label {:?}", l.to_ascii_uppercase()))
                    .unwrap_or_default()
            );
        }
        "screen" => {
            let out = send_control_command(&sock_path, &["SCREEN"], Duration::from_secs(15))
                .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        "info" => {
            let out = send_control_command(&sock_path, &["MON_INFO"], Duration::from_secs(10))
                .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        "run" => {
            let capture = take_flag(&mut args, "--capture");
            let timeout_s: u64 = take_option(&mut args, "--timeout")
                .map(|s| s.parse().unwrap_or_else(|_| fail(format!("bad --timeout: {s}"))))
                .unwrap_or(30);
            if args.is_empty() {
                fail("usage: ps2-vfd run [--capture] [--timeout SECS] COMMAND...");
            }
            let cmd_str = args.join(" ");
            let cap_flag = if capture { "1" } else { "0" };
            let t_str = timeout_s.to_string();
            let out = send_control_command(
                &sock_path,
                &["RUN", cap_flag, &t_str, &cmd_str],
                Duration::from_secs(timeout_s + 15),
            )
            .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        "put" => {
            let [local, dos_dst] = args.as_slice() else {
                fail("usage: ps2-vfd put LOCAL DOSPATH");
            };
            let abs = std::fs::canonicalize(local).unwrap_or_else(|e| {
                fail(format!("cannot resolve {local}: {e}"))
            });
            let out = send_control_command(
                &sock_path,
                &["PUT", &abs.to_string_lossy(), dos_dst],
                Duration::from_secs(120),
            )
            .unwrap_or_else(|e| fail(e));
            println!("{out}");
        }
        other => fail(format!("unknown subcommand: {other} (try --help)")),
    }
}
