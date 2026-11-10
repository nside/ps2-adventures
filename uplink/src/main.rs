use serialport::{DataBits, FlowControl, Parity, SerialPort, StopBits};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

const ACK: u8 = 0x06;
const NAK: u8 = 0x15;

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");

    match cmd {
        "list" => list_ports(),
        "test" => {
            let port_name = find_or_parse_port(&args);
            run_test(&port_name);
        }
        "lpt-line-test" => {
            let port_name = find_or_parse_port(&args);
            run_lpt_line_test(&port_name);
        }
        "lpt-hold" => {
            let port_name = find_or_parse_port(&args);
            let rts = get_arg(&args, "--rts").map(|v| v == "1").unwrap_or(false);
            let dtr = get_arg(&args, "--dtr").map(|v| v == "1").unwrap_or(false);
            run_lpt_hold(&port_name, rts, dtr);
        }
        "listen" => {
            let port_name = find_or_parse_port(&args);
            let baud: u32 = get_arg(&args, "--baud")
                .and_then(|s| s.parse().ok())
                .unwrap_or(2400);
            let out_file = get_arg(&args, "--out");
            let low = args.iter().any(|a| a == "--low");
            run_listen(&port_name, baud, out_file, low);
        }
        "send-lpt" => {
            let port_name = find_or_parse_port(&args);
            let bin_path =
                get_arg(&args, "--bin").unwrap_or_else(|| "build/lpt_hello.bin".to_string());
            let delay_ms: u64 = get_arg(&args, "--delay-ms")
                .and_then(|s| s.parse().ok())
                .unwrap_or(8);
            run_send_lpt(&port_name, &bin_path, delay_ms);
        }
        "bootstrap" => {
            let port_name = find_or_parse_port(&args);
            let bin_path =
                get_arg(&args, "--bin").unwrap_or_else(|| "../build/backup25.com".to_string());
            let bin_path = if Path::new(&bin_path).exists() {
                bin_path
            } else {
                "build/backup25.com".to_string()
            };
            let no_wait = args.iter().any(|a| a == "--nowait");
            run_bootstrap(&port_name, &bin_path, no_wait);
        }
        "backup-rom" => {
            let port_name = find_or_parse_port(&args);
            run_backup_rom(&port_name);
        }
        "backup-disk" => {
            let port_name = find_or_parse_port(&args);
            let start_cyl: u16 = get_arg(&args, "--start-cyl")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let end_cyl: u16 = get_arg(&args, "--end-cyl")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0xFFFF);
            run_backup_disk(&port_name, start_cyl, end_cyl);
        }
        _ => print_usage(),
    }
}

fn print_usage() {
    println!("=== IBM PS/2 Model 25 (8525-004) Serial Backup & Bootstrap Utility ===");
    println!("Usage:");
    println!("  cargo run --manifest-path uplink/Cargo.toml -- list");
    println!("  cargo run --manifest-path uplink/Cargo.toml -- test       [--port /dev/cu.usbserial-XXX]");
    println!("      Sends a repeated 0x55 UART probe at 2400 baud. In DOS DEBUG, verify it with I 3FD then I 3F8.");
    println!("  cargo run --manifest-path uplink/Cargo.toml -- lpt-line-test [--port /dev/cu.usbserial-XXX]");
    println!("      Alternates TXD BREAK/idle so the cable's actual LPT input bit can be measured in DEBUG.");
    println!("  cargo run --manifest-path uplink/Cargo.toml -- lpt-hold [--rts 0|1] [--dtr 0|1]");
    println!("      Holds modem-control outputs steady until Enter is pressed.");
    println!("  cargo run --manifest-path uplink/Cargo.toml -- bootstrap   [--port /dev/cu.usbserial-XXX]");
    println!("  cargo run --manifest-path uplink/Cargo.toml -- backup-rom  [--port /dev/cu.usbserial-XXX]");
    println!("  cargo run --manifest-path uplink/Cargo.toml -- backup-disk [--port /dev/cu.usbserial-XXX] [--start-cyl 0]");
}

fn get_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn list_ports() {
    println!("Scanning macOS serial ports...");
    match serialport::available_ports() {
        Ok(ports) => {
            if ports.is_empty() {
                println!("  (No serial ports detected)");
            }
            for p in ports {
                let marker =
                    if p.port_name.contains("usbserial") || p.port_name.contains("usbmodem") {
                        " <-- [FTDI / USB Serial Adapter]"
                    } else {
                        ""
                    };
                println!("  * {}{}", p.port_name, marker);
            }
        }
        Err(e) => eprintln!("Error listing serial ports: {}", e),
    }
}

fn find_or_parse_port(args: &[String]) -> String {
    if let Some(p) = get_arg(args, "--port") {
        return p;
    }
    if let Ok(ports) = serialport::available_ports() {
        for p in &ports {
            if p.port_name.starts_with("/dev/cu.usbserial")
                || p.port_name.starts_with("/dev/tty.usbserial")
            {
                println!("[AUTO] Detected FTDI USB-Serial adapter: {}", p.port_name);
                return p.port_name.clone();
            }
        }
    }
    eprintln!("Error: No /dev/cu.usbserial-* adapter detected. Plug in the FTDI adapter or pass --port <device>.");
    std::process::exit(1);
}

fn open_serial(port_name: &str, baud: u32, timeout_ms: u64) -> Box<dyn SerialPort> {
    let mut port = serialport::new(port_name, baud)
        .data_bits(DataBits::Eight)
        .parity(Parity::None)
        .stop_bits(StopBits::One)
        .flow_control(FlowControl::None)
        .timeout(Duration::from_millis(timeout_ms))
        .open()
        .unwrap_or_else(|e| {
            eprintln!(
                "Failed to open serial port {} @ {} baud: {}",
                port_name, baud, e
            );
            std::process::exit(1);
        });
    // Assert DTR & RTS so C2G 03019 Null-Modem cable asserts DSR & CTS on the PS/2 (required by BIOS INT 14h)
    let _ = port.write_data_terminal_ready(true);
    let _ = port.write_request_to_send(true);
    port
}

fn run_test(port_name: &str) {
    println!("=== Testing RS-232 Null-Modem Link ({}) ===", port_name);
    let mut port = open_serial(port_name, 2400, 1000);
    thread::sleep(Duration::from_millis(100));

    let cts = port.read_clear_to_send().unwrap_or(false);
    let dsr = port.read_data_set_ready().unwrap_or(false);
    let cd = port.read_carrier_detect().unwrap_or(false);
    println!(
        "  Modem Status Lines from PS/2: CTS={} | DSR={} | DCD={}",
        cts, dsr, cd
    );

    println!("  Sending 0x55 ('U') repeatedly for one second at 2400 8N1...");
    println!("  This is a UART probe; DEBUG does not treat COM1 input as keyboard input.");
    for _ in 0..128 {
        port.write_all(&[0x55]).expect("Write failed");
        port.flush().expect("Flush failed");
        thread::sleep(Duration::from_millis(8));
    }
    println!("  Probe sent. At the PS/2 DEBUG prompt enter:");
    println!("    I 3FD    (bit 0 should be set; typically 63 or 6B)");
    println!("    I 3F8    (should return 55)");
}

fn run_lpt_line_test(port_name: &str) {
    println!("=== TXD-to-LPT line mapping test ({}) ===", port_name);
    println!("On the PS/2, enter DEBUG and configure the bidirectional LPT port:");
    println!("  O 65 9E");
    println!("  O 37A 24");
    println!("Then enter I 378 several times during each labeled interval.");

    let mut port = open_serial(port_name, 300, 200);
    // Keep the two modem-control outputs steady. Only TXD is changed below.
    let _ = port.write_data_terminal_ready(false);
    let _ = port.write_request_to_send(false);

    for cycle in 1..=3 {
        port.clear_break().expect("Failed to clear TXD break");
        println!("  [{}/3] TXD IDLE for 5 seconds -- note I 378 value", cycle);
        let _ = std::io::stdout().flush();
        thread::sleep(Duration::from_secs(5));

        port.set_break().expect("Failed to assert TXD break");
        println!(
            "  [{}/3] TXD BREAK for 5 seconds -- note I 378 value",
            cycle
        );
        let _ = std::io::stdout().flush();
        thread::sleep(Duration::from_secs(5));
    }

    let _ = port.clear_break();
    println!("Line test complete. The XOR of the IDLE and BREAK readings identifies the TXD-connected LPT bit.");
}

fn run_lpt_hold(port_name: &str, rts: bool, dtr: bool) {
    let mut port = open_serial(port_name, 300, 200);
    port.write_request_to_send(rts).expect("Failed to set RTS");
    port.write_data_terminal_ready(dtr)
        .expect("Failed to set DTR");
    println!(
        "Holding {} with RTS={} DTR={}. Press Enter to release.",
        port_name, rts, dtr
    );
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
}

fn run_send_lpt(port_name: &str, bin_path: &str, delay_ms: u64) {
    let mut payload = fs::read(bin_path).unwrap_or_else(|e| {
        eprintln!("Failed to read {}: {}", bin_path, e);
        std::process::exit(1);
    });
    // Pad to 256 bytes (0x0140 .. 0x0240) with INT 3 (0xCC)
    while payload.len() < 256 {
        payload.push(0xCC);
    }
    payload.truncate(256);

    let mut port = serialport::new(port_name, 9600)
        .data_bits(DataBits::Eight)
        .parity(Parity::None)
        .stop_bits(StopBits::One)
        .flow_control(FlowControl::None)
        .timeout(Duration::from_millis(200))
        .open()
        .expect("Failed to open serial port");

    let _ = port.write_data_terminal_ready(false);
    let _ = port.write_request_to_send(false);
    thread::sleep(Duration::from_millis(100));
    println!(
        "=== Holding {} OPEN with RTS=false, DTR=false ===",
        port_name
    );
    println!("Ready! Press Enter (or send input) once PS/2 is running `g=100`...");
    let _ = std::io::stdout().flush();

    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);

    println!(
        "=== Clocking {} (256 bytes, 8 bits/byte) over RTS + DTR; {} ms phases ===",
        bin_path, delay_ms
    );
    let start = Instant::now();
    for (idx, &byte) in payload.iter().enumerate() {
        for bit_idx in 0..8 {
            let bit = ((byte >> bit_idx) & 1) != 0;
            let _ = port.write_data_terminal_ready(bit);
            thread::sleep(Duration::from_millis(delay_ms));
            let _ = port.write_request_to_send(true);
            thread::sleep(Duration::from_millis(delay_ms));
            let _ = port.write_request_to_send(false);
            thread::sleep(Duration::from_millis(delay_ms));
        }
        if (idx + 1) % 32 == 0 || idx + 1 == 256 {
            print!(
                "\r  Sent {:3}/256 bytes ({:.1}s elapsed)...",
                idx + 1,
                start.elapsed().as_secs_f64()
            );
            let _ = std::io::stdout().flush();
        }
    }
    println!("\n  Done! Listening on the SAME open port @ 9600 baud (unverified capture: backup/ps2_bios_f000_64k.bin.part)...");
    let _ = port.write_data_terminal_ready(true);
    let _ = port.write_request_to_send(true);

    let _ = fs::create_dir_all("backup");
    let mut out_fp = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open("backup/ps2_bios_f000_64k.bin.part")
        .expect("Failed to open backup/ps2_bios_f000_64k.bin.part");

    let mut total_rx: usize = 0;
    let mut buf = [0u8; 512];
    let mut last_cts = false;
    let mut last_dsr = false;
    let mut first = true;

    loop {
        let cts = port.read_clear_to_send().unwrap_or(false);
        let dsr = port.read_data_set_ready().unwrap_or(false);
        if first || cts != last_cts || dsr != last_dsr {
            println!("[MODEM] PS/2 lines: CTS={} | DSR={}", cts, dsr);
            let _ = std::io::stdout().flush();
            last_cts = cts;
            last_dsr = dsr;
            first = false;
        }
        match port.read(&mut buf) {
            Ok(n) if n > 0 => {
                total_rx += n;
                let _ = out_fp.write_all(&buf[..n]);
                let _ = out_fp.flush();
                let s = String::from_utf8_lossy(&buf[..n.min(64)]);
                print!(
                    "[RX {}B (total {}B)]: {:?} ({:02X?})\n",
                    n,
                    total_rx,
                    s,
                    &buf[..n.min(32)]
                );
                let _ = std::io::stdout().flush();
            }
            _ => {}
        }
    }
}

fn run_listen(port_name: &str, baud: u32, out_file: Option<String>, low: bool) {
    println!(
        "=== Holding {} OPEN @ {} 8N1 (DTR={}, RTS={}) ===",
        port_name, baud, !low, !low
    );
    let mut port = open_serial(port_name, baud, 200);
    if low {
        let _ = port.write_data_terminal_ready(false);
        let _ = port.write_request_to_send(false);
    }
    let mut last_cts = false;
    let mut last_dsr = false;
    let mut first = true;
    let mut total_rx: usize = 0;

    // A listener can be interrupted at any time. Capture to a .part file so a
    // failed/empty experiment can never truncate a previously verified dump.
    let capture_path = out_file.as_ref().map(|path| format!("{}.part", path));
    let mut out_fp = capture_path.as_ref().map(|path| {
        if let Some(parent) = Path::new(path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        println!("[CAPTURE] Writing received bytes to {}", path);
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)
            .expect("Failed to open output file")
    });

    let mut buf = [0u8; 512];
    loop {
        let cts = port.read_clear_to_send().unwrap_or(false);
        let dsr = port.read_data_set_ready().unwrap_or(false);
        if first || cts != last_cts || dsr != last_dsr {
            println!("[MODEM] PS/2 lines: CTS={} | DSR={}", cts, dsr);
            let _ = std::io::stdout().flush();
            last_cts = cts;
            last_dsr = dsr;
            first = false;
        }
        match port.read(&mut buf) {
            Ok(n) if n > 0 => {
                total_rx += n;
                if let Some(ref mut fp) = out_fp {
                    let _ = fp.write_all(&buf[..n]);
                    let _ = fp.flush();
                }
                let s = String::from_utf8_lossy(&buf[..n.min(64)]);
                print!(
                    "[RX {}B (total {}B)]: {:?} ({:02X?})\n",
                    n,
                    total_rx,
                    s,
                    &buf[..n.min(32)]
                );
                let _ = std::io::stdout().flush();
            }
            _ => {}
        }
    }
}

/// Generates and streams a DOS DEBUG script at 2,400 baud to create BACKUP25.COM on the PS/2.
fn run_bootstrap(port_name: &str, bin_path: &str, no_wait: bool) {
    let payload = fs::read(bin_path).unwrap_or_else(|e| {
        eprintln!("Failed to read {}: {}. Run `make` first!", bin_path, e);
        std::process::exit(1);
    });

    // Open serial port immediately so DTR/RTS are asserted BEFORE the PS/2 runs MODE/DEBUG < COM1
    let mut port = open_serial(port_name, 2400, 2000);
    thread::sleep(Duration::from_millis(100));

    println!("=== Stage-0 DOS DEBUG Bootstrapper ===");
    println!("Payload : {} ({} bytes)", bin_path, payload.len());
    println!(
        "Port    : {} @ 2400 baud, 8N1 (DTR+RTS asserted)",
        port_name
    );

    if !no_wait {
        println!();
        println!("On your IBM PS/2 Model 25 (at the C> prompt), type these two commands:");
        println!("  1)  MODE COM1:24,N,8,1");
        println!("  2)  DEBUG < COM1");
        println!();
        println!(
            "Press ENTER here on your Mac once the PS/2 cursor is waiting on `DEBUG < COM1`..."
        );
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    // Build DEBUG script lines
    let mut script_lines: Vec<String> = Vec::new();
    // DEBUG writes the file under the name given here: use the payload's own
    // name (build/mon25.com -> MON25.COM) so any .COM can be bootstrapped.
    let dos_name = std::path::Path::new(bin_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("PAYLOAD.COM")
        .to_ascii_uppercase();
    script_lines.push(format!("N {}", dos_name));

    for (chunk_idx, chunk) in payload.chunks(16).enumerate() {
        let addr = 0x0100 + chunk_idx * 16;
        let hex_bytes: Vec<String> = chunk.iter().map(|b| format!("{:02X}", b)).collect();
        script_lines.push(format!("E {:04X} {}", addr, hex_bytes.join(" ")));
    }

    script_lines.push("RCX".to_string());
    script_lines.push(format!("{:04X}", payload.len()));
    script_lines.push("W".to_string());
    script_lines.push("Q".to_string());

    println!(
        "Streaming {} DEBUG lines at 2400 baud (paced for 8 MHz 8086)...",
        script_lines.len()
    );
    for (i, cmd_line) in script_lines.iter().enumerate() {
        for b in cmd_line.as_bytes() {
            port.write_all(&[*b]).expect("Serial write error");
            port.flush().expect("Serial flush error");
            thread::sleep(Duration::from_millis(12));
        }
        // Send CR (\r) to terminate the DOS INT 21h AH=0Ah buffered line read
        port.write_all(b"\r").expect("Serial write CR error");
        port.flush().expect("Serial flush error");

        // Pause after CR so DEBUG.COM can parse the line and return to INT 14h before the next byte arrives
        if *cmd_line == "W" {
            thread::sleep(Duration::from_millis(800));
        } else {
            thread::sleep(Duration::from_millis(100));
        }
        print!("\r  [{:2}/{}] {:<60}", i + 1, script_lines.len(), cmd_line);
        let _ = std::io::stdout().flush();
    }
    println!("\n\n[SUCCESS] {} has been written to the PS/2 hard drive!", dos_name);
    println!("Your PS/2 should now be back at the C> prompt. Run `DIR {}` to verify.", dos_name);
}

/// Connects to BACKUP25.COM on the PS/2 at 115,200 baud and dumps the 64KB F000 BIOS + 32KB C800 Option ROMs.
fn run_backup_rom(port_name: &str) {
    fs::create_dir_all("backup").expect("Failed to create backup/ directory");
    println!("=== IBM PS/2 Model 25 ROM Backup (115,200 8N1) ===");
    println!("1. On the PS/2, run:  BACKUP25");
    println!("2. Connecting to {} @ 115,200 baud...", port_name);

    let mut port = open_serial(port_name, 115_200, 3000);
    thread::sleep(Duration::from_millis(100));

    // Send 'R' command to initiate ROM dump
    port.write_all(b"R").expect("Failed to send 'R' command");
    port.flush().expect("Failed to flush");

    let mut rom_data: Vec<u8> = Vec::with_capacity(96 * 1024);
    let start = Instant::now();

    for expected_block in 0..192u16 {
        let block = receive_verified_block(&mut *port, expected_block);
        rom_data.extend_from_slice(&block);
        print!(
            "\r  Received block {}/192 ({:.1} KB / 96.0 KB)",
            expected_block + 1,
            rom_data.len() as f64 / 1024.0
        );
        let _ = std::io::stdout().flush();
    }

    expect_eof_packet(&mut *port);
    let elapsed = start.elapsed().as_secs_f64();
    println!("\n  Completed 96 KB ROM capture in {:.2}s!", elapsed);

    let bios_64k = &rom_data[0..65536];
    let optrom_32k = &rom_data[65536..98304];
    let basic_32k = &bios_64k[0..32768];

    fs::write("backup/ps2_bios_f000_64k.bin", bios_64k).expect("Failed to write BIOS ROM");
    fs::write("backup/ps2_rom_basic_32k.bin", basic_32k).expect("Failed to write ROM BASIC");
    fs::write("backup/ps2_optrom_c800_32k.bin", optrom_32k).expect("Failed to write Option ROM");

    // Extract IBM BIOS release date (FFFF:0005 .. FFFF:000C) and Model ID byte (FFFF:000E)
    let bios_date = String::from_utf8_lossy(&bios_64k[0xFFF5..0xFFFD]);
    let model_byte = bios_64k[0xFFFE];
    let submodel_byte = bios_64k[0xFFFF];

    println!("  * Saved backup/ps2_bios_f000_64k.bin  (64 KB System BIOS + ROM BASIC)");
    println!("  * Saved backup/ps2_rom_basic_32k.bin  (32 KB IBM Cassette BASIC C1.10)");
    println!("  * Saved backup/ps2_optrom_c800_32k.bin (32 KB Adapter Option ROM space)");
    println!(
        "  * Detected BIOS Date: '{}' | System Model ID: 0x{:02X} (Sub/Rev: 0x{:02X})",
        bios_date, model_byte, submodel_byte
    );
}

/// Connects to BACKUP25.COM on the PS/2 at 115,200 baud and images the 20MB Hard Disk (C:).
fn run_backup_disk(port_name: &str, start_cyl: u16, end_cyl: u16) {
    fs::create_dir_all("backup").expect("Failed to create backup/ directory");
    let out_path = "backup/ps2_real_20mb.img";

    println!("=== IBM PS/2 Model 25 Full 20MB Hard Disk Backup (115,200 8N1) ===");
    println!("1. On the PS/2, run:  BACKUP25");
    println!("2. Connecting to {} @ 115,200 baud...", port_name);

    let mut port = open_serial(port_name, 115_200, 5000);
    thread::sleep(Duration::from_millis(100));

    // Send 'D' + start_cyl (u16 LE) + end_cyl (u16 LE)
    let mut cmd = [0u8; 5];
    cmd[0] = b'D';
    cmd[1..3].copy_from_slice(&start_cyl.to_le_bytes());
    cmd[3..5].copy_from_slice(&end_cyl.to_le_bytes());
    port.write_all(&cmd).expect("Failed to send 'D' command");
    port.flush().expect("Failed to flush");

    // Wait for Geometry Header: 'G', max_cyl (u16 LE), num_heads (u8), sec_per_trk (u8)
    loop {
        let b = read_byte(&mut *port);
        if b == b'G' {
            break;
        }
    }
    let max_cyl = u16::from_le_bytes([read_byte(&mut *port), read_byte(&mut *port)]);
    let num_heads = read_byte(&mut *port) as u32;
    let sec_per_trk = read_byte(&mut *port) as u32;
    let actual_end_cyl = end_cyl.min(max_cyl);

    let total_cyls_on_disk = (max_cyl as u32) + 1;
    let total_disk_bytes = (total_cyls_on_disk * num_heads * sec_per_trk * 512) as u64;

    println!(
        "  Detected Drive 0x80 Geometry: {} Cylinders (0..{}), {} Heads, {} Sectors/Track ({:.2} MB)",
        total_cyls_on_disk,
        max_cyl,
        num_heads,
        sec_per_trk,
        total_disk_bytes as f64 / (1024.0 * 1024.0)
    );

    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(out_path)
        .expect("Failed to open output disk image");
    file.set_len(total_disk_bytes)
        .expect("Failed to set disk image size");

    let start_sector_lba = (start_cyl as u64) * (num_heads as u64) * (sec_per_trk as u64);
    file.seek(SeekFrom::Start(start_sector_lba * 512))
        .expect("Failed to seek output disk image");

    let sectors_to_transfer = ((actual_end_cyl - start_cyl + 1) as u32) * num_heads * sec_per_trk;
    let start_time = Instant::now();
    let mut rle_sectors = 0u32;
    let mut raw_sectors = 0u32;

    for idx in 0..sectors_to_transfer {
        let expected_block = (idx & 0xFFFF) as u16;
        let (sector_data, was_rle) = receive_verified_block_with_stats(&mut *port, expected_block);
        if was_rle {
            rle_sectors += 1;
        } else {
            raw_sectors += 1;
        }
        file.write_all(&sector_data)
            .expect("Disk image write failed");

        if idx % 17 == 0 || idx + 1 == sectors_to_transfer {
            let cur_cyl = start_cyl + (idx / (num_heads * sec_per_trk)) as u16;
            let pct = (idx + 1) as f64 * 100.0 / (sectors_to_transfer as f64);
            let elapsed = start_time.elapsed().as_secs_f64().max(0.1);
            print!(
                "\r  Cyl {:3}/{} | {:5.1}% | Raw: {:5} RLE: {:5} | {:.1}s elapsed",
                cur_cyl, actual_end_cyl, pct, raw_sectors, rle_sectors, elapsed
            );
            let _ = std::io::stdout().flush();
        }
    }

    expect_eof_packet(&mut *port);
    file.sync_all().expect("Failed to sync disk image");

    println!(
        "\n\n[SUCCESS] Full 20MB Hard Disk image saved to: {}",
        out_path
    );
    println!(
        "  Total Sectors: {} ({} raw data sectors, {} uniform/RLE sectors)",
        sectors_to_transfer, raw_sectors, rle_sectors
    );
}

fn read_byte(port: &mut dyn SerialPort) -> u8 {
    let mut buf = [0u8; 1];
    port.read_exact(&mut buf)
        .expect("Serial read timeout or disconnect");
    buf[0]
}

fn receive_verified_block(port: &mut dyn SerialPort, expected_block: u16) -> [u8; 512] {
    receive_verified_block_with_stats(port, expected_block).0
}

fn receive_verified_block_with_stats(
    port: &mut dyn SerialPort,
    expected_block: u16,
) -> ([u8; 512], bool) {
    loop {
        // Wait for 0x55 sync byte
        let sync = read_byte(port);
        if sync != 0x55 {
            continue;
        }
        let pkt_type = read_byte(port);
        let blk_id = u16::from_le_bytes([read_byte(port), read_byte(port)]);

        match pkt_type {
            b'Z' => {
                let fill = read_byte(port);
                let rx_sum = u16::from_le_bytes([read_byte(port), read_byte(port)]);
                let calc_sum = blk_id.wrapping_add(fill as u16);

                if blk_id == expected_block && rx_sum == calc_sum {
                    port.write_all(&[ACK]).expect("Serial ACK write failed");
                    port.flush().ok();
                    return ([fill; 512], true);
                } else {
                    eprintln!(
                        "\n[WARN] Checksum mismatch on RLE block {} (expected {}), requesting retry...",
                        blk_id, expected_block
                    );
                    port.write_all(&[NAK]).expect("Serial NAK write failed");
                    port.flush().ok();
                }
            }
            b'B' => {
                let mut data = [0u8; 512];
                port.read_exact(&mut data)
                    .expect("Serial block read timeout");
                let rx_sum = u16::from_le_bytes([read_byte(port), read_byte(port)]);

                let mut calc_sum = blk_id;
                for &b in &data {
                    calc_sum = calc_sum.wrapping_add(b as u16);
                }

                if blk_id == expected_block && rx_sum == calc_sum {
                    port.write_all(&[ACK]).expect("Serial ACK write failed");
                    port.flush().ok();
                    return (data, false);
                } else {
                    eprintln!(
                        "\n[WARN] Checksum mismatch on Raw block {} (expected {}), requesting retry...",
                        blk_id, expected_block
                    );
                    port.write_all(&[NAK]).expect("Serial NAK write failed");
                    port.flush().ok();
                }
            }
            _ => {
                port.write_all(&[NAK]).ok();
                port.flush().ok();
            }
        }
    }
}

fn expect_eof_packet(port: &mut dyn SerialPort) {
    loop {
        let sync = read_byte(port);
        if sync != 0x55 {
            continue;
        }
        let pkt_type = read_byte(port);
        if pkt_type == b'E' {
            let mut tail = [0u8; 5];
            let _ = port.read_exact(&mut tail);
            port.write_all(&[ACK]).ok();
            port.flush().ok();
            return;
        }
    }
}
