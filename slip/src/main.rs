//! `serial-nat`: Zero-sudo userspace RFC 1055 SLIP & RFC 1661/1662/1332 PPP
//! IPv4/ICMP/UDP/TCP NAT & port-forwarding bridge for macOS and Linux.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serial_nat::bridge::{Bridge, BridgeConfig, LinkMode};
use serial_nat::tcp::PortForward;
use serial_nat::transport::{SerialPort, SerialTxQueue};
use serial_nat::udp::DNS_PORT;

const DEFAULT_EMU_PTY: &str = "build/emu/com1";
const DEFAULT_SLIP_MTU: usize = 1024;
const DEFAULT_PPP_MTU: usize = 1500;
const DEFAULT_TX_GAP_US: u64 = 1500;
const POLL_TICK_MS: libc::c_int = 5;

const USAGE: &str = "\
serial-nat: Userspace RFC 1055 SLIP & RFC 1661 PPP IPv4/ICMP/UDP/TCP NAT & port-forwarding bridge

usage:
  serial-nat [--emulator | --port PATH] [--slip | --ppp | --auto] [--baud 38400]
           [--guest-ip 10.0.2.15] [--gateway-ip 10.0.2.2]
           [--forward HOST_PORT:GUEST_PORT]... [-L HOST_PORT:GUEST_PORT]...
           [--dns 8.8.8.8] [--mtu 1024] [--tx-gap-us 1500] [--verbose]

options:
  --emulator                    connect to 86Box COM1 PTY (build/emu/com1)
  --emulator-pty PATH           connect to an explicit emulator PTY path
  --port PATH                   serial device path (default: $SERIAL_NAT_PORT or $PS2_PORT)
  --slip                        use RFC 1055 SLIP framing (default; ELKS ktcp)
  --ppp                         use RFC 1661/1662/1332 PPP framing (DOS, Win3.1/95, Mac, Amiga, Unix)
  --auto                        auto-detect SLIP (0xC0) vs PPP (0x7E) on first incoming frame
  --baud N                      serial baud rate (default: 38400; 9600/19200/38400/57600/115200)
  --guest-ip A.B.C.D            guest IPv4 address (default: 10.0.2.15; assigned via IPCP in --ppp)
  --gateway-ip A.B.C.D          virtual gateway IPv4 address (default: 10.0.2.2)
  --forward, -L SPEC            forward 127.0.0.1:HOST_PORT -> guest:GUEST_PORT
                                (SPEC is HOST_PORT:GUEST_PORT or BIND_IP:HOST_PORT:GUEST_PORT)
  --dns A.B.C.D[:PORT]          upstream DNS server for gateway:53 proxy (default: 8.8.8.8)
  --mtu N                       link MTU in bytes (default: 1024 for SLIP, 1500 for PPP; TCP MSS clamped <= 512)
  --tx-gap-us N                 inter-byte TX pacing in microseconds for non-FIFO 8250 UARTs
                                (default: 1500; set 0 for 16550A FIFO UARTs)
  --verbose, -v                 log packets, PPP LCP/IPCP state, and TCP/UDP/ICMP events to stderr
  --version, -V                 print version and exit
  --help, -h                    show this help

environment:
  SERIAL_NAT_PORT               default serial port when --port and --emulator are omitted (fallback: PS2_PORT)

examples:
  # ELKS v0.9.2 (SLIP):
  #   Guest: ktcp -b -p slip -s 38400 -l /dev/ttyS0 10.0.2.15 10.0.2.2 255.255.255.0
  #   Host:  serial-nat --emulator -L 2323:23 -L 8086:80
  # DOS / Windows 3.1/95 / Mac / Amiga / Unix (PPP):
  #   Host:  serial-nat --emulator --ppp --tx-gap-us 0 -v
";

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    RUNNING.store(false, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: Standard POSIX signal registration using an async-signal-safe AtomicBool.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);

        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        // Deliberately omit SA_RESTART so poll(2) wakes immediately with EINTR on Ctrl-C.
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("serial-nat: {msg}");
    exit(1);
}

fn parse_forward(spec: &str) -> Result<PortForward, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [host_s, guest_s] => {
            let host_port: u16 = host_s
                .parse()
                .map_err(|_| format!("invalid host port in forward spec '{spec}'"))?;
            let guest_port: u16 = guest_s
                .parse()
                .map_err(|_| format!("invalid guest port in forward spec '{spec}'"))?;
            if guest_port == 0 {
                return Err(format!("guest port must be non-zero in '{spec}'"));
            }
            Ok(PortForward {
                bind_ip: Ipv4Addr::LOCALHOST,
                host_port,
                guest_port,
            })
        }
        [bind_s, host_s, guest_s] => {
            let bind_ip: Ipv4Addr = bind_s
                .parse()
                .map_err(|_| format!("invalid bind IP in forward spec '{spec}'"))?;
            let host_port: u16 = host_s
                .parse()
                .map_err(|_| format!("invalid host port in forward spec '{spec}'"))?;
            let guest_port: u16 = guest_s
                .parse()
                .map_err(|_| format!("invalid guest port in forward spec '{spec}'"))?;
            if guest_port == 0 {
                return Err(format!("guest port must be non-zero in '{spec}'"));
            }
            Ok(PortForward {
                bind_ip,
                host_port,
                guest_port,
            })
        }
        _ => Err(format!(
            "invalid forward spec '{spec}' (expected HOST_PORT:GUEST_PORT or BIND_IP:HOST_PORT:GUEST_PORT)"
        )),
    }
}

fn parse_dns(spec: &str) -> Result<SocketAddrV4, String> {
    if let Ok(addr) = spec.parse::<SocketAddrV4>() {
        return Ok(addr);
    }
    let ip: Ipv4Addr = spec.parse().map_err(|_| {
        format!("invalid --dns address '{spec}' (expected A.B.C.D or A.B.C.D:PORT)")
    })?;
    Ok(SocketAddrV4::new(ip, DNS_PORT))
}

struct CliOptions {
    port_path: PathBuf,
    baud: u32,
    tx_gap_us: u64,
    bridge_cfg: BridgeConfig,
}

fn parse_args(args: Vec<String>) -> CliOptions {
    let mut emulator = false;
    let mut emu_pty: Option<String> = None;
    let mut port_opt: Option<String> = None;
    let mut link_mode = LinkMode::Slip;
    let mut baud: u32 = 38_400;
    let mut guest_ip = Ipv4Addr::new(10, 0, 2, 15);
    let mut gateway_ip = Ipv4Addr::new(10, 0, 2, 2);
    let mut dns_target = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), DNS_PORT);
    let mut mtu_opt: Option<usize> = None;
    let mut tx_gap_us: u64 = DEFAULT_TX_GAP_US;
    let mut forwards: Vec<PortForward> = Vec::new();
    let mut verbose = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let next_val = |idx: &mut usize, name: &str| -> String {
            if *idx + 1 >= args.len() {
                fail(format!("{name} requires a value"));
            }
            *idx += 1;
            args[*idx].clone()
        };

        if arg == "--help" || arg == "-h" {
            print!("{USAGE}");
            exit(0);
        } else if arg == "--version" || arg == "-V" {
            println!("serial-nat {}", env!("CARGO_PKG_VERSION"));
            exit(0);
        } else if arg == "--emulator" {
            emulator = true;
        } else if arg == "--emulator-pty" {
            emu_pty = Some(next_val(&mut i, "--emulator-pty"));
        } else if let Some(v) = arg.strip_prefix("--emulator-pty=") {
            emu_pty = Some(v.to_string());
        } else if arg == "--port" {
            port_opt = Some(next_val(&mut i, "--port"));
        } else if let Some(v) = arg.strip_prefix("--port=") {
            port_opt = Some(v.to_string());
        } else if arg == "--slip" {
            link_mode = LinkMode::Slip;
        } else if arg == "--ppp" {
            link_mode = LinkMode::Ppp;
        } else if arg == "--auto" {
            link_mode = LinkMode::Auto;
        } else if arg == "--baud" {
            let s = next_val(&mut i, "--baud");
            baud = s
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --baud: {s}")));
        } else if let Some(v) = arg.strip_prefix("--baud=") {
            baud = v
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --baud: {v}")));
        } else if arg == "--guest-ip" {
            let s = next_val(&mut i, "--guest-ip");
            guest_ip = s
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --guest-ip: {s}")));
        } else if let Some(v) = arg.strip_prefix("--guest-ip=") {
            guest_ip = v
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --guest-ip: {v}")));
        } else if arg == "--gateway-ip" {
            let s = next_val(&mut i, "--gateway-ip");
            gateway_ip = s
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --gateway-ip: {s}")));
        } else if let Some(v) = arg.strip_prefix("--gateway-ip=") {
            gateway_ip = v
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --gateway-ip: {v}")));
        } else if arg == "--forward" || arg == "-L" {
            let s = next_val(&mut i, arg);
            forwards.push(parse_forward(&s).unwrap_or_else(|e| fail(e)));
        } else if let Some(v) = arg.strip_prefix("--forward=") {
            forwards.push(parse_forward(v).unwrap_or_else(|e| fail(e)));
        } else if let Some(v) = arg.strip_prefix("-L") {
            if v.is_empty() {
                fail("-L requires a value");
            }
            forwards.push(parse_forward(v).unwrap_or_else(|e| fail(e)));
        } else if arg == "--dns" {
            let s = next_val(&mut i, "--dns");
            dns_target = parse_dns(&s).unwrap_or_else(|e| fail(e));
        } else if let Some(v) = arg.strip_prefix("--dns=") {
            dns_target = parse_dns(v).unwrap_or_else(|e| fail(e));
        } else if arg == "--mtu" {
            let s = next_val(&mut i, "--mtu");
            mtu_opt = Some(
                s.parse()
                    .unwrap_or_else(|_| fail(format!("bad --mtu: {s}"))),
            );
        } else if let Some(v) = arg.strip_prefix("--mtu=") {
            mtu_opt = Some(
                v.parse()
                    .unwrap_or_else(|_| fail(format!("bad --mtu: {v}"))),
            );
        } else if arg == "--tx-gap-us" {
            let s = next_val(&mut i, "--tx-gap-us");
            tx_gap_us = s
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --tx-gap-us: {s}")));
        } else if let Some(v) = arg.strip_prefix("--tx-gap-us=") {
            tx_gap_us = v
                .parse()
                .unwrap_or_else(|_| fail(format!("bad --tx-gap-us: {v}")));
        } else if arg == "--verbose" || arg == "-v" {
            verbose = true;
        } else {
            fail(format!("unknown argument: {arg} (try --help)"));
        }

        i += 1;
    }

    let mtu = mtu_opt.unwrap_or(match link_mode {
        LinkMode::Slip => DEFAULT_SLIP_MTU,
        LinkMode::Ppp | LinkMode::Auto => DEFAULT_PPP_MTU,
    });
    if !(128..=2048).contains(&mtu) {
        fail(format!("--mtu must be between 128 and 2048 (got {mtu})"));
    }

    let port_str = port_opt
        .or(emu_pty)
        .or_else(|| emulator.then(|| DEFAULT_EMU_PTY.to_string()))
        .or_else(|| std::env::var("SERIAL_NAT_PORT").ok())
        .or_else(|| std::env::var("PS2_PORT").ok())
        .unwrap_or_else(|| {
            fail("no serial port specified: pass --emulator, --port PATH, or set SERIAL_NAT_PORT")
        });

    CliOptions {
        port_path: PathBuf::from(port_str),
        baud,
        tx_gap_us,
        bridge_cfg: BridgeConfig {
            guest_ip,
            gateway_ip,
            dns_target,
            mtu,
            link_mode,
            forwards,
            verbose,
        },
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = parse_args(args);

    install_signal_handlers();

    let mut serial = SerialPort::open(&opts.port_path, opts.baud).unwrap_or_else(|e| {
        fail(format!(
            "cannot open {} at {} baud: {e}",
            opts.port_path.display(),
            opts.baud
        ))
    });
    let mut bridge = Bridge::new(opts.bridge_cfg).unwrap_or_else(|e| {
        fail(format!("cannot initialize serial bridge: {e}"));
    });
    let mut tx_queue = SerialTxQueue::new(Duration::from_micros(opts.tx_gap_us));

    let mode_label = match bridge.config().link_mode {
        LinkMode::Slip => "SLIP",
        LinkMode::Ppp => "PPP",
        LinkMode::Auto => "AUTO (SLIP/PPP)",
    };
    eprintln!(
        "serial-nat: {mode_label} bridge ready on {} ({} baud, 8N1{})",
        opts.port_path.display(),
        opts.baud,
        if opts.tx_gap_us > 0 {
            format!(", tx-gap={}us", opts.tx_gap_us)
        } else {
            String::new()
        }
    );
    eprintln!(
        "  guest={}  gateway={}  dns={}  mtu={}  tcp-mss={}",
        bridge.config().guest_ip,
        bridge.config().gateway_ip,
        bridge.config().dns_target,
        bridge.config().mtu,
        bridge.our_mss()
    );
    let bound = bridge.bound_forwards();
    if bound.is_empty() {
        eprintln!("  port forwards: (none; use -L HOST_PORT:GUEST_PORT)");
    } else {
        for (local, guest_port) in &bound {
            eprintln!(
                "  forward: {local} -> {}:{}",
                bridge.config().guest_ip,
                guest_port
            );
        }
    }
    eprintln!("  press Ctrl-C to stop.");

    let mut rx_buf = [0u8; 2048];
    let mut poll_fds: Vec<libc::pollfd> = Vec::with_capacity(32);

    while RUNNING.load(Ordering::SeqCst) {
        let now = Instant::now();

        // 1. Drain any available serial RX bytes into the bridge.
        loop {
            match serial.read_nonblocking(&mut rx_buf) {
                Ok(0) => break,
                Ok(n) => bridge.feed_serial_bytes(&rx_buf[..n], now),
                Err(e) => {
                    eprintln!("serial-nat: serial read error: {e}");
                    RUNNING.store(false, Ordering::SeqCst);
                    break;
                }
            }
        }
        if !RUNNING.load(Ordering::SeqCst) {
            break;
        }

        // 2. Drive PPP control timers, host TCP listeners/streams, UDP NAT sockets, and timers.
        bridge.poll_network(now);

        // 3. Move newly generated link frames into the paced TX queue and flush.
        if bridge.has_tx_bytes() {
            let out = bridge.take_tx_bytes();
            tx_queue.enqueue(&out);
        }
        if let Err(e) = tx_queue.flush(&mut serial, Instant::now()) {
            eprintln!("serial-nat: serial write error: {e}");
            break;
        }

        // 4. Build poll(2) set: serial FD + all active listeners/sockets.
        poll_fds.clear();
        let mut serial_events = libc::POLLIN;
        let tx_wait = tx_queue.time_until_next_tx(Instant::now());
        if tx_wait == Some(Duration::ZERO) {
            serial_events |= libc::POLLOUT;
        }
        poll_fds.push(libc::pollfd {
            fd: serial.as_raw_fd(),
            events: serial_events,
            revents: 0,
        });
        bridge.collect_poll_fds(&mut poll_fds);

        let timeout_ms: libc::c_int = match tx_wait {
            Some(rem) if rem.is_zero() => 0,
            Some(rem) if rem <= Duration::from_millis(2) => 0,
            Some(rem) => (rem.as_millis() as libc::c_int).min(POLL_TICK_MS),
            None => POLL_TICK_MS,
        };

        // SAFETY: `poll_fds` is a valid contiguous slice of `libc::pollfd`.
        let rc = unsafe {
            libc::poll(
                poll_fds.as_mut_ptr(),
                poll_fds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("serial-nat: poll error: {err}");
            break;
        }

        // Check for serial/PTY hangup when no data remains to read.
        let srev = poll_fds[0].revents;
        if (srev & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            && (srev & libc::POLLIN) == 0
        {
            eprintln!("serial-nat: serial peer disconnected");
            break;
        }

        // Sub-millisecond pacing wait when `--tx-gap-us` is active and poll returned immediately.
        if rc == 0 {
            if let Some(rem) = tx_queue.time_until_next_tx(Instant::now()) {
                if !rem.is_zero() && rem <= Duration::from_millis(2) {
                    let wait_for = rem.min(Duration::from_micros(500));
                    let until = Instant::now() + wait_for;
                    if wait_for > Duration::from_micros(250) {
                        std::thread::sleep(wait_for - Duration::from_micros(150));
                    }
                    while Instant::now() < until && RUNNING.load(Ordering::SeqCst) {
                        std::hint::spin_loop();
                    }
                }
            }
        }
    }

    if let Some(ppp) = bridge.ppp() {
        let st = ppp.stats();
        eprintln!(
            "serial-nat: stopped (mode=ppp, lcp={:?}, ipcp={:?}, rx_frames={}, tx_frames={}, ipv4_rx={}, ipv4_tx={}, bad_fcs={}, icmp_replies={}, bad_ip={})",
            ppp.lcp_state(),
            ppp.ipcp_state(),
            st.frames_rx,
            st.frames_tx,
            st.ipv4_rx,
            st.ipv4_tx,
            st.bad_fcs_drops,
            bridge.stats.icmp_replies,
            bridge.stats.bad_ip_packets
        );
    } else {
        eprintln!(
            "serial-nat: stopped (rx_frames={}, tx_frames={}, icmp_replies={}, bad_ip={})",
            bridge.stats.rx_frames,
            bridge.stats.tx_frames,
            bridge.stats.icmp_replies,
            bridge.stats.bad_ip_packets
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_forward_specs() {
        let f1 = parse_forward("2323:23").unwrap();
        assert_eq!(f1.bind_ip, Ipv4Addr::LOCALHOST);
        assert_eq!(f1.host_port, 2323);
        assert_eq!(f1.guest_port, 23);

        let f2 = parse_forward("0.0.0.0:8086:80").unwrap();
        assert_eq!(f2.bind_ip, Ipv4Addr::UNSPECIFIED);
        assert_eq!(f2.host_port, 8086);
        assert_eq!(f2.guest_port, 80);

        assert!(parse_forward("8080").is_err());
        assert!(parse_forward("8080:0").is_err());
        assert!(parse_forward("bad:80").is_err());
    }

    #[test]
    fn parse_dns_specs() {
        assert_eq!(
            parse_dns("8.8.8.8").unwrap(),
            SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)
        );
        assert_eq!(
            parse_dns("127.0.0.1:5353").unwrap(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5353)
        );
        assert!(parse_dns("not-an-ip").is_err());
    }

    #[test]
    fn parse_args_slip_default_and_ppp_flag() {
        let slip_opts = parse_args(vec!["--emulator".into()]);
        assert_eq!(slip_opts.bridge_cfg.link_mode, LinkMode::Slip);
        assert_eq!(slip_opts.bridge_cfg.mtu, DEFAULT_SLIP_MTU);

        let ppp_opts = parse_args(vec!["--emulator".into(), "--ppp".into()]);
        assert_eq!(ppp_opts.bridge_cfg.link_mode, LinkMode::Ppp);
        assert_eq!(ppp_opts.bridge_cfg.mtu, DEFAULT_PPP_MTU);

        let ppp_custom_mtu = parse_args(vec![
            "--emulator".into(),
            "--ppp".into(),
            "--mtu".into(),
            "1024".into(),
        ]);
        assert_eq!(ppp_custom_mtu.bridge_cfg.link_mode, LinkMode::Ppp);
        assert_eq!(ppp_custom_mtu.bridge_cfg.mtu, 1024);

        let back_to_slip = parse_args(vec!["--emulator".into(), "--ppp".into(), "--slip".into()]);
        assert_eq!(back_to_slip.bridge_cfg.link_mode, LinkMode::Slip);
        assert_eq!(back_to_slip.bridge_cfg.mtu, DEFAULT_SLIP_MTU);
    }
}
