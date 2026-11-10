//! Command-line access to the MON25 monitor, for manual use and debugging.

use std::path::{Path, PathBuf};
use std::process::exit;
use std::time::Duration;

use ps2_link::keys::key_by_name;
use ps2_link::util::{hexdump, parse_address, parse_hex, parse_number};
use ps2_link::{Client, Options, Regs, SerialFd};

const USAGE: &str = "\
ps2-mon: talk to the MON25 monitor on a PS/2 Model 25 or in 86Box

usage: ps2-mon [--emulator | --port PATH] [--baud N] [--tx-gap-us N] [--max-poke N] COMMAND

  --emulator        use the 86Box pty at build/emu/com1 (see scripts/emu.sh)
  --port PATH       serial device (default $PS2_PORT)
  --max-poke N      data bytes per write frame (default 508; 124 with --emulator)

commands:
  bootstrap [--no-wait] FILE.COM
                                first contact: hold the port open (DTR+RTS up),
                                wait for `MODE COM1:24,N,8,1` + `DEBUG < COM1`
                                on the PS/2, then type the file into DEBUG;
                                needs no monitor on the other end
  info                          monitor and machine status
  screen [--png FILE]           text screen, or a PNG in graphics modes
  type TEXT                     type text (\\n presses Enter)
  key NAME...                   press named keys: Enter Esc F1 Ctrl+C Alt+X Up ...
  run [--capture] [--timeout SECS] COMMAND...
                                run a DOS command and show the result
  peek SEG:OFF LEN [--out FILE] dump memory
  poke SEG:OFF HEX...           write memory
  in PORT [COUNT]               read an I/O port
  out PORT HEX...               write bytes to an I/O port
  int N [ax=..] [bx=..] ... [--dos]
                                software interrupt (register values in hex)
  dir PATTERN                   list files, e.g. 'C:\\DOS\\*.*'
  get DOSPATH [LOCAL]           copy a file from the PS/2
  put LOCAL DOSPATH             copy a file to the PS/2
  del DOSPATH                   delete a file
  abort                         terminate a hung foreground program
  clock                         set the DOS date and time from this computer
  geometry [--drive N]          disk geometry and total sector count
  image --out FILE [--drive N] [--restart]
                                image a whole disk; rerun to resume after an
                                interruption; blank sectors are not transferred
  linktest [--rounds N]         exercise full-size frames both ways and report
                                retries, to judge whether the baud rate is safe
  sectors CYL HEAD SECTOR COUNT [--out FILE] [--drive N]
                                read raw disk sectors (drive defaults to 0x80)
";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("ps2-mon: {msg}");
    exit(1)
}

/// Removes `--name VALUE` from the arguments and returns the value.
fn take_option(args: &mut Vec<String>, name: &str) -> Option<String> {
    let i = args.iter().position(|a| a == name)?;
    if i + 1 >= args.len() {
        fail(format!("{name} needs a value"));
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

fn number(text: &str, what: &str) -> u32 {
    parse_number(text).unwrap_or_else(|| fail(format!("{what}: not a number: {text}")))
}

fn address(text: &str) -> (u16, u16) {
    parse_address(text).unwrap_or_else(|| fail(format!("not a SEG:OFF address: {text}")))
}

fn main() {
    // Let `ps2-mon ... | head` end quietly instead of panicking on a closed pipe.
    // SAFETY: restoring the default disposition of a signal is always sound.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{USAGE}");
        return;
    }

    let emulator = take_flag(&mut args, "--emulator");
    let port = take_option(&mut args, "--port")
        .or_else(|| emulator.then(|| "build/emu/com1".to_string()))
        .or_else(|| std::env::var("PS2_PORT").ok())
        .unwrap_or_else(|| fail("no port: pass --emulator, --port PATH, or set PS2_PORT"));
    let baud = take_option(&mut args, "--baud").map_or(115_200, |b| number(&b, "--baud"));
    let gap = take_option(&mut args, "--tx-gap-us")
        .map_or(if emulator { 2000 } else { 0 }, |g| number(&g, "--tx-gap-us"));

    if args.first().map(String::as_str) == Some("bootstrap") {
        bootstrap(&port, emulator, args[1..].to_vec());
        return;
    }

    let serial = SerialFd::open(Path::new(&port), baud)
        .unwrap_or_else(|e| fail(format!("cannot open {port}: {e}")))
        .with_tx_gap(Duration::from_micros(gap as u64));
    let mut opts = Options { baud, ..Options::default() };
    if gap > 0 {
        opts.max_poke = 124;
    }
    if let Some(n) = take_option(&mut args, "--max-poke") {
        opts.max_poke = number(&n, "--max-poke") as usize;
    }
    let mut c = Client::connect(Box::new(serial), opts).unwrap_or_else(|e| fail(e));

    if args.is_empty() {
        fail("no command given");
    }
    let command = args.remove(0);
    if let Err(e) = run(&mut c, &command, args) {
        fail(e);
    }
}

/// Sends a .COM file through DEBUG on a machine that has no monitor yet.
fn bootstrap(port: &str, emulator: bool, mut args: Vec<String>) {
    use ps2_link::bootstrap::{debug_script, send_script, BOOTSTRAP_BAUD};
    use std::io::Write;
    let no_wait = take_flag(&mut args, "--no-wait") || take_flag(&mut args, "--nowait") || emulator;
    let [file] = args.as_slice() else { fail("usage: bootstrap [--no-wait] FILE.COM") };
    let payload = std::fs::read(file).unwrap_or_else(|e| fail(format!("cannot read {file}: {e}")));
    let name = Path::new(file).file_name().and_then(|n| n.to_str()).unwrap_or("");
    let script = debug_script(name, &payload).unwrap_or_else(|e| fail(e));
    // Open the port before the PS/2 runs MODE / DEBUG < COM1 so DTR+RTS hold
    // DSR+CTS high on the null-modem cable (BIOS INT 14h requires it).
    let mut serial = SerialFd::open(Path::new(port), BOOTSTRAP_BAUD)
        .unwrap_or_else(|e| fail(format!("cannot open {port}: {e}")));
    if !no_wait {
        println!("holding {port} open at {BOOTSTRAP_BAUD} 8N1 (DTR+RTS asserted).");
        println!("on the PS/2, run:");
        println!("  MODE COM1:24,N,8,1");
        println!("  DEBUG < COM1");
        print!("press Enter once the PS/2 is waiting in `DEBUG < COM1`... ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let n = std::io::stdin()
            .read_line(&mut line)
            .unwrap_or_else(|e| fail(format!("stdin error: {e}")));
        if n == 0 {
            fail("aborted (EOF on stdin; pass --no-wait for non-interactive use)");
        }
    }
    let chars: usize = script.iter().map(|l| l.len() + 1).sum();
    println!(
        "typing {} ({} bytes) into DEBUG at {BOOTSTRAP_BAUD} baud: {} lines, about {} s",
        name.to_ascii_uppercase(),
        payload.len(),
        script.len(),
        (chars * 12 + script.len() * 100) / 1000 + 2
    );
    send_script(&mut serial, &script, |done, total| {
        print!("\r  {done}/{total}");
        let _ = std::io::stdout().flush();
    })
    .unwrap_or_else(|e| fail(e));
    println!("\ndone; the PS/2 should be back at the prompt with {} on disk", name.to_ascii_uppercase());
}

fn run(c: &mut Client, command: &str, mut args: Vec<String>) -> ps2_link::Result<()> {
    match command {
        "info" => {
            let i = c.info.clone();
            let video = c.video_state()?;
            println!("monitor      MON25 {}.{} ({})", i.version.0, i.version.1,
                if i.resident { "resident" } else { "foreground" });
            println!("segment      {:04X}, image ends at {:04X}", i.mon_seg, i.mon_end);
            println!("scratch      {:04X}:{:04X}, {} bytes", i.mon_seg, i.scratch_off, i.scratch_len);
            println!("DOS          {}.{:02}", i.dos_version.0, i.dos_version.1);
            println!("link         {} baud", i.baud());
            println!("video        {}, cursor row {} column {}",
                video.describe(), video.cursor_row, video.cursor_col);
            println!("DOS state    {}", if c.dos_idle()? {
                "waiting for console input"
            } else if i.in_dos != 0 {
                "busy inside a DOS call"
            } else {
                "a program is running"
            });
        }
        "screen" => {
            let png = take_option(&mut args, "--png");
            let video = c.video_state()?;
            if video.is_text() {
                println!("{}", c.read_text_screen()?.text());
            } else {
                let img = c.screenshot()?;
                let path = png.unwrap_or_else(|| "screen.png".into());
                std::fs::write(&path, &img.png)?;
                println!("{} saved to {path} ({}x{})", video.describe(), img.width, img.height);
            }
        }
        "type" => {
            let text = args.join(" ").replace("\\n", "\n");
            c.type_text(&text, Duration::from_secs(10))?;
        }
        "key" => {
            let pairs: Vec<(u8, u8)> = args
                .iter()
                .map(|n| key_by_name(n).unwrap_or_else(|| fail(format!("unknown key: {n}"))))
                .collect();
            c.type_keys(&pairs, Duration::from_secs(10))?;
        }
        "run" => {
            let capture = take_flag(&mut args, "--capture");
            let timeout = take_option(&mut args, "--timeout").map_or(30, |t| number(&t, "--timeout"));
            let out = c.run_command(&args.join(" "), Duration::from_secs(timeout as u64), capture)?;
            println!("{}", out.output);
            if !out.finished {
                eprintln!("[still running after {:.1} s]", out.elapsed.as_secs_f32());
            }
        }
        "peek" => {
            let out = take_option(&mut args, "--out");
            if args.len() != 2 {
                fail("usage: peek SEG:OFF LEN [--out FILE]");
            }
            let (seg, off) = address(&args[0]);
            let data = c.peek(seg, off, number(&args[1], "length") as usize)?;
            match out {
                Some(path) => {
                    std::fs::write(&path, &data)?;
                    println!("{} bytes saved to {path}", data.len());
                }
                None => print!("{}", hexdump(seg, off, &data)),
            }
        }
        "poke" => {
            if args.len() < 2 {
                fail("usage: poke SEG:OFF HEX...");
            }
            let (seg, off) = address(&args[0]);
            let data = parse_hex(&args[1..].join(" ")).unwrap_or_else(|| fail("bad hex bytes"));
            c.poke(seg, off, &data)?;
        }
        "in" => {
            if args.is_empty() {
                fail("usage: in PORT [COUNT]");
            }
            let port = number(&args[0], "port") as u16;
            let count = args.get(1).map_or(1, |n| number(n, "count") as usize);
            let data = c.port_in(port, count)?;
            println!("{}", data.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "));
        }
        "out" => {
            if args.len() < 2 {
                fail("usage: out PORT HEX...");
            }
            let port = number(&args[0], "port") as u16;
            let data = parse_hex(&args[1..].join(" ")).unwrap_or_else(|| fail("bad hex bytes"));
            c.port_out(port, &data)?;
        }
        "int" => {
            let dos = take_flag(&mut args, "--dos");
            if args.is_empty() {
                fail("usage: int N [ax=..] [bx=..] ... [--dos]");
            }
            let n = number(&args[0], "interrupt") as u8;
            let mut regs = Regs::default();
            for a in &args[1..] {
                let (name, value) = a.split_once('=').unwrap_or_else(|| fail(format!("expected reg=value: {a}")));
                let v = u16::from_str_radix(value.trim_start_matches("0x"), 16)
                    .unwrap_or_else(|_| fail(format!("bad hex value: {value}")));
                match name.to_ascii_lowercase().as_str() {
                    "ax" => regs.ax = v,
                    "bx" => regs.bx = v,
                    "cx" => regs.cx = v,
                    "dx" => regs.dx = v,
                    "si" => regs.si = v,
                    "di" => regs.di = v,
                    "bp" => regs.bp = v,
                    "ds" => regs.ds = v,
                    "es" => regs.es = v,
                    other => fail(format!("unknown register: {other}")),
                }
            }
            let r = c.int(n, &regs, dos)?;
            println!(
                "AX={:04X} BX={:04X} CX={:04X} DX={:04X} SI={:04X} DI={:04X} BP={:04X} DS={:04X} ES={:04X} FLAGS={:04X}{}",
                r.ax, r.bx, r.cx, r.dx, r.si, r.di, r.bp, r.ds, r.es, r.flags,
                if r.carry() { " (carry set)" } else { "" }
            );
        }
        "dir" => {
            let pattern = args.first().cloned().unwrap_or_else(|| "*.*".into());
            for e in c.list_dir(&pattern)? {
                let size = if e.is_dir() { "<DIR>".to_string() } else { e.size.to_string() };
                println!("{:<12} {:>9}  {}", e.name, size, e.timestamp());
            }
        }
        "get" => {
            if args.is_empty() {
                fail("usage: get DOSPATH [LOCAL]");
            }
            let data = c.read_file(&args[0])?;
            let local = args.get(1).map(PathBuf::from).unwrap_or_else(|| {
                PathBuf::from(args[0].rsplit(['\\', '/', ':']).next().unwrap_or("out.bin"))
            });
            std::fs::write(&local, &data)?;
            println!("{} bytes saved to {}", data.len(), local.display());
        }
        "put" => {
            if args.len() != 2 {
                fail("usage: put LOCAL DOSPATH");
            }
            let data = std::fs::read(&args[0])?;
            c.write_file(&args[1], &data)?;
            println!("{} bytes written to {} and verified", data.len(), args[1]);
        }
        "abort" => {
            c.abort_program()?;
            if !c.video_state()?.is_text() {
                c.int(0x10, &Regs { ax: 0x0003, ..Default::default() }, false)?;
            }
            println!("foreground program terminated");
        }
        "clock" => println!("DOS clock set to {}", c.set_clock_from_host()?),
        "del" => {
            if args.len() != 1 {
                fail("usage: del DOSPATH");
            }
            c.delete_file(&args[0])?;
        }
        "image" => {
            use std::io::Write;
            let path = take_option(&mut args, "--out").unwrap_or_else(|| fail("usage: image --out FILE [--drive N] [--restart]"));
            let drive = take_option(&mut args, "--drive").map_or(0x80, |d| number(&d, "--drive") as u8);
            let restart = take_flag(&mut args, "--restart");
            let mut file = std::fs::OpenOptions::new().create(true).read(true).append(true).open(&path)?;
            // Resume on a sector boundary; a torn final write is discarded.
            let have = if restart { 0 } else { file.metadata()?.len() / 512 };
            file.set_len(have * 512)?;
            if have > 0 {
                println!("resuming {path} at sector {have}");
            }
            let began = std::time::Instant::now();
            let mut last_shown = began;
            let start = have as u32;
            let state = c.image_disk(drive, start, &mut file, &mut |p| {
                if last_shown.elapsed() >= Duration::from_millis(500) || p.sectors_done == p.sectors_total {
                    last_shown = std::time::Instant::now();
                    let done = (p.sectors_done - start) as f64;
                    let rate = done / began.elapsed().as_secs_f64().max(0.001);
                    let left = (p.sectors_total - p.sectors_done) as f64 / rate.max(0.001);
                    print!(
                        "\r  {:5.1}%  {}/{} sectors  {:.0} KB/s  about {}:{:02} left  {} blank  {} bad   ",
                        p.sectors_done as f64 * 100.0 / p.sectors_total as f64,
                        p.sectors_done, p.sectors_total, rate * 512.0 / 1024.0,
                        left as u64 / 60, left as u64 % 60, p.sectors_skipped, p.bad.len()
                    );
                    let _ = std::io::stdout().flush();
                }
            })?;
            file.sync_all()?;
            println!(
                "\n{} sectors ({} bytes) in {path}; {} were blank and not transferred; {:.0} s",
                state.sectors_total,
                state.sectors_total as u64 * 512,
                state.sectors_skipped,
                began.elapsed().as_secs_f64()
            );
            if !state.bad.is_empty() {
                println!("unreadable sectors, zero-filled in the image: {:?}", state.bad);
            }
        }
        "linktest" => {
            let rounds = take_option(&mut args, "--rounds").map_or(20, |r| number(&r, "--rounds"));
            let (buf, cap) = c.scratch_data();
            let seg = c.info.mon_seg;
            let mut shadow = c.peek(seg, buf, cap)?;
            let mut rng: u32 = 0x2545_F491;
            let (mut mismatches, mut sent, mut received) = (0u32, 0usize, 0usize);
            let before = c.stats.clone();
            let began = std::time::Instant::now();
            for round in 0..rounds as usize {
                // A full-size frame out, at a different place each round...
                let block: Vec<u8> = (0..508)
                    .map(|_| {
                        rng ^= rng << 13;
                        rng ^= rng >> 17;
                        rng ^= rng << 5;
                        rng as u8
                    })
                    .collect();
                let at = (round * 508) % (cap - 508);
                c.poke(seg, buf + at as u16, &block)?;
                shadow[at..at + 508].copy_from_slice(&block);
                sent += block.len();
                // ...and a full-size frame back, compared byte for byte.
                let back = c.peek(seg, buf, cap)?;
                received += back.len();
                if back != shadow {
                    mismatches += 1;
                    shadow = back;
                }
            }
            let secs = began.elapsed().as_secs_f64();
            let retries = c.stats.retries - before.retries;
            let frames = c.stats.commands - before.commands;
            println!("{rounds} rounds at {} baud in {secs:.1} s: {sent} bytes out, {received} bytes back", c.info.baud());
            let damaged = c.stats.damaged - before.damaged;
            println!("{frames} frames, {retries} retried ({damaged} arrived damaged), {mismatches} undetected errors");
            if mismatches > 0 {
                println!("verdict: data was corrupted without the checksum noticing; do not trust this link");
            } else if retries == 0 {
                println!("verdict: clean");
            } else if retries * 20 <= frames {
                println!("verdict: usable; every damaged frame was caught and resent");
            } else {
                println!(
                    "verdict: usable but slow; many frames needed resending. On real hardware, restart \
                     the monitor at a lower rate (MON25 /R /2 or /3) and pass the matching --baud. \
                     On the emulator this is host timing jitter and the pacing adapts by itself."
                );
            }
        }
        "geometry" => {
            let drive = take_option(&mut args, "--drive").map_or(0x80, |d| number(&d, "--drive") as u8);
            let g = c.disk_geometry(drive)?;
            let total = g.cylinders as u32 * g.heads as u32 * g.sectors_per_track as u32;
            println!(
                "drive {drive:02X}h: {} cylinders, {} heads, {} sectors per track; {total} sectors, {} bytes",
                g.cylinders, g.heads, g.sectors_per_track, total as u64 * 512
            );
        }
        "sectors" => {
            let out = take_option(&mut args, "--out");
            let drive = take_option(&mut args, "--drive").map_or(0x80, |d| number(&d, "--drive") as u8);
            if args.len() != 4 {
                fail("usage: sectors CYL HEAD SECTOR COUNT [--out FILE] [--drive N]");
            }
            let chs = (
                number(&args[0], "cylinder") as u16,
                number(&args[1], "head") as u8,
                number(&args[2], "sector") as u8,
            );
            let data = c.read_sectors(drive, chs, number(&args[3], "count") as usize)?;
            match out {
                Some(path) => {
                    std::fs::write(&path, &data)?;
                    println!("{} bytes saved to {path}", data.len());
                }
                None => print!("{}", hexdump(0, 0, &data)),
            }
        }
        other => fail(format!("unknown command: {other} (try --help)")),
    }
    Ok(())
}
