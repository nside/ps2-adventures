//! Multiplexed serial daemon: serves `VFD25` floppy requests (`0xA6 0x6A`) continuously
//! while allowing CLI control commands (`mount`, `eject`, `status`, `stop`, and
//! multiplexed `MON25` commands `info`, `screen`, `run`, `put`) over a Unix
//! domain control socket without ever closing or conflicting on `COM1`.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ps2_link::cp437;
use ps2_link::proto::ATTN;
use ps2_link::{Client, Options, SerialFd, Transport};

use crate::floppy::{MountedDisk, VirtualFloppy};
use crate::proto::*;

/// Default control socket path.
pub const DEFAULT_SOCK: &str = "/tmp/ps2-vfd.sock";

struct SharedBus {
    port: SerialFd,
    rx_queue: VecDeque<u8>,
    vfd: VirtualFloppy,
    verbose: bool,
}

impl SharedBus {
    fn read_raw_byte(&mut self, timeout: Duration) -> io::Result<Option<u8>> {
        if let Some(b) = self.rx_queue.pop_front() {
            return Ok(Some(b));
        }
        let mut buf = [0u8; 64];
        let n = self.port.read(&mut buf, timeout)?;
        if n == 0 {
            return Ok(None);
        }
        for &b in &buf[1..n] {
            self.rx_queue.push_back(b);
        }
        Ok(Some(buf[0]))
    }

    fn read_exact_queued(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<bool> {
        let mut got = 0;
        while got < buf.len() {
            if let Some(b) = self.rx_queue.pop_front() {
                buf[got] = b;
                got += 1;
                continue;
            }
            let n = self.port.read(&mut buf[got..], timeout)?;
            if n == 0 {
                return Ok(false);
            }
            got += n;
        }
        Ok(true)
    }

    /// Called immediately after `0xA6, 0x6A` sync bytes have been consumed.
    fn service_one_vfd_after_sync(&mut self) -> io::Result<()> {
        let gap = Duration::from_millis(250);
        let mut hdr = [0u8; REQ_HDR_LEN];
        if !self.read_exact_queued(&mut hdr, gap)? {
            self.vfd.stats.crc_errors += 1;
            return Ok(());
        }
        let len = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        if len > SEC_SIZE {
            self.vfd.stats.crc_errors += 1;
            return Ok(());
        }
        let mut tail = vec![0u8; len + 2];
        if !self.read_exact_queued(&mut tail, gap)? {
            self.vfd.stats.crc_errors += 1;
            return Ok(());
        }

        let req = match VfdRequest::decode_body(&hdr, &tail) {
            Ok(r) => r,
            Err(why) => {
                self.vfd.stats.crc_errors += 1;
                if self.verbose {
                    eprintln!("[ps2-vfd] bad request frame: {why}");
                }
                return Ok(());
            }
        };

        let rsp = self.vfd.handle(&req);
        if self.verbose {
            let op = match req.cmd {
                VFD_INFO => "INFO",
                VFD_READ => "READ",
                VFD_WRITE => "WRITE",
                VFD_VERIFY => "VERIFY",
                VFD_FORMAT => "FORMAT",
                _ => "OTHER",
            };
            eprintln!(
                "[ps2-vfd] {op:<6} seq={:3} C={:2} H={} S={:2} -> st=0x{:02X} mseq={}",
                req.seq, req.cyl, req.head, req.sec, rsp.status, rsp.media_seq
            );
        }

        // Give the 8 MHz 8086 ~150 us to enter `recv_reply` after its final CRC byte.
        let turnaround = Instant::now() + Duration::from_micros(150);
        while Instant::now() < turnaround {
            std::hint::spin_loop();
        }

        let wire = rsp.encode();
        self.port.write_all(&wire)?;
        Ok(())
    }

    fn drain_any_pending_vfd(&mut self) -> io::Result<()> {
        loop {
            while self.rx_queue.len() < 2 {
                let mut buf = [0u8; 64];
                let n = self.port.read(&mut buf, Duration::ZERO)?;
                if n == 0 {
                    break;
                }
                self.rx_queue.extend(&buf[..n]);
            }
            if self.rx_queue.front() == Some(&REQ_SYNC0) {
                if self.rx_queue.len() == 1 {
                    let mut b = [0u8; 1];
                    if self.port.read(&mut b, Duration::from_millis(25))? == 1 {
                        self.rx_queue.push_back(b[0]);
                    }
                }
                if self.rx_queue.get(1) == Some(&REQ_SYNC1) {
                    self.rx_queue.pop_front();
                    self.rx_queue.pop_front();
                    self.service_one_vfd_after_sync()?;
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    /// Polls the serial port for up to `slice` duration, servicing any `VFD25` frames.
    fn pump_serial(&mut self, slice: Duration) -> io::Result<()> {
        if self.rx_queue.is_empty() {
            let mut buf = [0u8; 128];
            let n = self.port.read(&mut buf, slice)?;
            self.rx_queue.extend(&buf[..n]);
        }
        while let Some(b0) = self.rx_queue.pop_front() {
            if b0 != REQ_SYNC0 {
                continue;
            }
            if self.rx_queue.is_empty() {
                let mut b1 = [0u8; 1];
                let n = self.port.read(&mut b1, Duration::from_millis(25))?;
                if n == 0 {
                    break;
                }
                self.rx_queue.push_back(b1[0]);
            }
            if self.rx_queue.front() == Some(&REQ_SYNC1) {
                self.rx_queue.pop_front();
                self.service_one_vfd_after_sync()?;
            }
        }
        Ok(())
    }
}

/// Owned `'static` wrapper implementing `ps2_link::Transport` so `ps2_link::Client`
/// can talk to `MON25 /R` over the shared `COM1` port while transparently answering
/// any `VFD25` (`0xA6 0x6A`) floppy request that arrives first!
#[derive(Clone)]
struct MuxMonTransport {
    bus: Arc<Mutex<SharedBus>>,
}

impl Transport for MuxMonTransport {
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let mut bus = self.bus.lock().unwrap();
        if data == [ATTN] {
            bus.drain_any_pending_vfd()?;
        }
        bus.port.write_all(data)
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut bus = self.bus.lock().unwrap();
        let deadline = Instant::now() + timeout;
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            let Some(b0) = bus.read_raw_byte(wait)? else {
                return Ok(0);
            };
            // Intercept VFD frames when `Client` is polling 1 byte at a time for RDY/SYNC
            if buf.len() == 1 && b0 == REQ_SYNC0 {
                let b1 = if let Some(next) = bus.rx_queue.front().copied() {
                    Some(next)
                } else {
                    let mut tmp = [0u8; 1];
                    if bus.port.read(&mut tmp, Duration::from_millis(25))? == 1 {
                        bus.rx_queue.push_back(tmp[0]);
                        Some(tmp[0])
                    } else {
                        None
                    }
                };
                if b1 == Some(REQ_SYNC1) {
                    bus.rx_queue.pop_front();
                    bus.service_one_vfd_after_sync()?;
                    // Re-send ATTN to MON25 in case our previous ATTN arrived while VFD25 masked IRQ4
                    let _ = bus.port.write_all(&[ATTN]);
                    if Instant::now() >= deadline {
                        return Ok(0);
                    }
                    continue;
                }
            }
            buf[0] = b0;
            let mut count = 1;
            while count < buf.len() {
                if let Some(b) = bus.rx_queue.pop_front() {
                    buf[count] = b;
                    count += 1;
                } else {
                    break;
                }
            }
            return Ok(count);
        }
    }

    fn discard_input(&mut self) -> io::Result<()> {
        let mut bus = self.bus.lock().unwrap();
        bus.drain_any_pending_vfd()?;
        bus.rx_queue.clear();
        Ok(())
    }

    fn slow_down(&mut self) {
        self.bus.lock().unwrap().port.slow_down();
    }

    fn frame_ok(&mut self) {
        self.bus.lock().unwrap().port.frame_ok();
    }
}

pub struct ServeConfig {
    pub port_path: PathBuf,
    pub baud: u32,
    pub tx_gap_us: u64,
    pub sock_path: PathBuf,
    pub initial_image: Option<(PathBuf, bool)>,
    pub verbose: bool,
}

pub fn run_daemon(cfg: ServeConfig) -> Result<(), String> {
    let port = SerialFd::open(&cfg.port_path, cfg.baud)
        .map_err(|e| format!("cannot open serial port {}: {e}", cfg.port_path.display()))?
        .with_tx_gap(Duration::from_micros(cfg.tx_gap_us));

    if cfg.sock_path.exists() {
        if UnixStream::connect(&cfg.sock_path).is_ok() {
            return Err(format!(
                "control socket {} is already active (use `ps2-vfd stop` first)",
                cfg.sock_path.display()
            ));
        }
        let _ = std::fs::remove_file(&cfg.sock_path);
    }

    let listener = UnixListener::bind(&cfg.sock_path)
        .map_err(|e| format!("cannot bind socket {}: {e}", cfg.sock_path.display()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;

    let mut vfd = VirtualFloppy::new();
    if let Some((img_path, ro)) = &cfg.initial_image {
        let disk = MountedDisk::open(img_path, *ro)
            .map_err(|e| format!("cannot mount {}: {e}", img_path.display()))?;
        eprintln!(
            "[ps2-vfd] mounted {} ({}, {})",
            disk.path.display(),
            disk.geo.name(),
            if disk.read_only { "read-only" } else { "read-write" }
        );
        vfd.mount(disk);
    }

    eprintln!(
        "[ps2-vfd] serving A: on {} @ {} baud (tx_gap={} us), control socket {}",
        cfg.port_path.display(),
        cfg.baud,
        cfg.tx_gap_us,
        cfg.sock_path.display()
    );

    let bus = Arc::new(Mutex::new(SharedBus {
        port,
        rx_queue: VecDeque::with_capacity(1024),
        vfd,
        verbose: cfg.verbose,
    }));
    let mut running = true;

    while running {
        bus.lock()
            .unwrap()
            .pump_serial(Duration::from_millis(15))
            .map_err(|e| format!("serial I/O error: {e}"))?;

        if let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            if let Err(e) = handle_control_client(stream, &bus, &cfg, &mut running) {
                eprintln!("[ps2-vfd] control client error: {e}");
            }
        }
    }

    let _ = std::fs::remove_file(&cfg.sock_path);
    eprintln!("[ps2-vfd] stopped.");
    Ok(())
}

fn with_mon_client<T, F>(bus: &Arc<Mutex<SharedBus>>, cfg: &ServeConfig, f: F) -> Result<T, String>
where
    F: FnOnce(&mut Client) -> ps2_link::Result<T>,
{
    let mux = MuxMonTransport { bus: Arc::clone(bus) };
    let mut opts = Options {
        baud: cfg.baud,
        ..Options::default()
    };
    if cfg.tx_gap_us > 0 {
        opts.max_poke = 124;
    }
    let mut client = Client::connect(Box::new(mux), opts).map_err(|e| e.to_string())?;
    f(&mut client).map_err(|e| e.to_string())
}

/// Runs a DOS command via `MON25 /R` while continuously servicing `VFD25` floppy I/O!
fn run_dos_multiplexed(
    bus: &Arc<Mutex<SharedBus>>,
    cfg: &ServeConfig,
    command: &str,
    timeout: Duration,
    capture: bool,
) -> Result<String, String> {
    const CAPTURE_FILE: &str = "C:\\MON25.OUT";

    let line = if capture {
        format!("{command} >{CAPTURE_FILE}")
    } else {
        command.to_string()
    };
    if line.len() > 126 {
        return Err(format!("command line too long ({} > 126)", line.len()));
    }

    with_mon_client(bus, cfg, |c| {
        if !c.info.resident {
            return Err(ps2_link::Error::Invalid(
                "MON25 is not in resident mode (/R)".into(),
            ));
        }
        if !c.dos_idle()? {
            return Err(ps2_link::Error::Invalid(
                "DOS is not waiting at the prompt right now".into(),
            ));
        }
        c.type_text(&format!("{line}\n"), Duration::from_secs(10))
    })?;

    let start = Instant::now();
    let deadline = start + timeout;
    let mut finished = false;
    let mut next_probe = Instant::now() + Duration::from_millis(80);

    while Instant::now() < deadline {
        bus.lock()
            .unwrap()
            .pump_serial(Duration::from_millis(10))
            .map_err(|e| format!("serial error: {e}"))?;

        if Instant::now() >= next_probe {
            let idle_now = with_mon_client(bus, cfg, |c| {
                if !c.keyboard_empty()? {
                    return Ok(false);
                }
                let a = c.info.idle_count;
                let b_info = c.refresh_info()?.idle_count;
                Ok(b_info != a || c.dos_idle()?)
            });
            if let Ok(true) = idle_now {
                bus.lock()
                    .unwrap()
                    .pump_serial(Duration::from_millis(20))
                    .map_err(|e| format!("serial error: {e}"))?;
                let confirmed = with_mon_client(bus, cfg, |c| {
                    Ok(c.keyboard_empty()? && c.dos_idle()?)
                })
                .unwrap_or(false);
                if confirmed {
                    finished = true;
                    break;
                }
            }
            next_probe = Instant::now() + Duration::from_millis(100);
        }
    }

    with_mon_client(bus, cfg, |c| {
        let mut output = String::new();
        if capture && finished {
            match c.read_file(CAPTURE_FILE) {
                Ok(bytes) => {
                    let _ = c.delete_file(CAPTURE_FILE);
                    output = cp437::decode_text(&bytes);
                }
                Err(ps2_link::Error::Dos { code: 2, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        if output.trim().is_empty() {
            output = c.read_text_screen()?.text();
        }
        if !finished {
            output.push_str(&format!(
                "\n[still running after {:.1} s]",
                start.elapsed().as_secs_f32()
            ));
        }
        Ok(output)
    })
}

fn format_status(vfd: &VirtualFloppy, cfg: &ServeConfig) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "port        : {} @ {} baud (tx_gap={} us)\n",
        cfg.port_path.display(),
        cfg.baud,
        cfg.tx_gap_us
    ));
    out.push_str(&format!("socket      : {}\n", cfg.sock_path.display()));
    match &vfd.disk {
        Some(d) => {
            out.push_str(&format!(
                "drive A:    : MOUNTED ({})\n",
                if d.read_only { "read-only" } else { "read-write" }
            ));
            out.push_str(&format!("image       : {}\n", d.path.display()));
            out.push_str(&format!(
                "geometry    : {} ({} cyls, {} heads, {} spt, {} bytes)\n",
                d.geo.name(),
                d.geo.cyls,
                d.geo.heads,
                d.geo.spt,
                d.geo.total_bytes()
            ));
        }
        None => {
            out.push_str("drive A:    : EMPTY (ejected)\n");
        }
    }
    out.push_str(&format!("media_seq   : {}\n", vfd.media_seq));
    out.push_str(&format!(
        "counters    : {} reqs ({} read, {} write, {} format, {} verify, {} info), {} dedup, {} crc_err, {} mounts",
        vfd.stats.requests,
        vfd.stats.reads,
        vfd.stats.writes,
        vfd.stats.formats,
        vfd.stats.verifies,
        vfd.stats.infos,
        vfd.stats.dedup_hits,
        vfd.stats.crc_errors,
        vfd.stats.mounts
    ));
    out
}

fn handle_control_client(
    mut stream: UnixStream,
    bus: &Arc<Mutex<SharedBus>>,
    cfg: &ServeConfig,
    running: &mut bool,
) -> io::Result<()> {
    let mut line = String::new();
    {
        let mut reader = BufReader::new(&stream);
        reader.read_line(&mut line)?;
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let parts: Vec<&str> = trimmed.split('\t').collect();
    let cmd = parts.first().copied().unwrap_or("");

    let reply: Result<String, String> = match cmd {
        "STATUS" => {
            let guard = bus.lock().unwrap();
            Ok(format_status(&guard.vfd, cfg))
        }
        "MOUNT" => {
            if parts.len() < 3 {
                Err("MOUNT requires path and ro flag".into())
            } else {
                let ro = parts[1] == "1";
                let path = Path::new(parts[2]);
                match MountedDisk::open(path, ro) {
                    Ok(disk) => {
                        let mut guard = bus.lock().unwrap();
                        let next_seq = {
                            let s = guard.vfd.media_seq.wrapping_add(1);
                            if s == 0 { 1 } else { s }
                        };
                        let msg = format!(
                            "mounted {} ({}, {}, media_seq={})",
                            disk.path.display(),
                            disk.geo.name(),
                            if disk.read_only { "read-only" } else { "read-write" },
                            next_seq
                        );
                        eprintln!("[ps2-vfd] {msg}");
                        guard.vfd.mount(disk);
                        Ok(msg)
                    }
                    Err(e) => Err(format!("cannot open {}: {e}", path.display())),
                }
            }
        }
        "EJECT" => {
            let mut guard = bus.lock().unwrap();
            match guard.vfd.eject() {
                Some(old) => {
                    let msg = format!("ejected {}", old.display());
                    eprintln!("[ps2-vfd] {msg}");
                    Ok(msg)
                }
                None => Ok("drive A: was already empty".into()),
            }
        }
        "STOP" => {
            *running = false;
            Ok("stopping ps2-vfd daemon".into())
        }
        "SCREEN" => with_mon_client(bus, cfg, |c| Ok(c.read_text_screen()?.text())),
        "MON_INFO" => with_mon_client(bus, cfg, |c| {
            let i = c.info.clone();
            let v = c.video_state()?;
            Ok(format!(
                "MON25 {}.{} ({}) @ {} baud | DOS {}.{:02} | {}",
                i.version.0,
                i.version.1,
                if i.resident { "resident" } else { "foreground" },
                i.baud(),
                i.dos_version.0,
                i.dos_version.1,
                v.describe()
            ))
        }),
        "RUN" => {
            if parts.len() < 4 {
                Err("RUN requires capture, timeout_secs, and command".into())
            } else {
                let capture = parts[1] == "1";
                let timeout_s: u64 = parts[2].parse().unwrap_or(30);
                let dos_cmd = parts[3];
                run_dos_multiplexed(bus, cfg, dos_cmd, Duration::from_secs(timeout_s), capture)
            }
        }
        "PUT" => {
            if parts.len() < 3 {
                Err("PUT requires local_path and dos_path".into())
            } else {
                let local = Path::new(parts[1]);
                let dos_dst = parts[2];
                match std::fs::read(local) {
                    Ok(bytes) => with_mon_client(bus, cfg, |c| {
                        c.write_file(dos_dst, &bytes)?;
                        Ok(format!("{} bytes written to {} and verified", bytes.len(), dos_dst))
                    }),
                    Err(e) => Err(format!("cannot read {}: {e}", local.display())),
                }
            }
        }
        other => Err(format!("unknown control command: {other}")),
    };

    match reply {
        Ok(body) => {
            writeln!(stream, "OK")?;
            stream.write_all(body.as_bytes())?;
            if !body.ends_with('\n') {
                writeln!(stream)?;
            }
        }
        Err(err) => {
            writeln!(stream, "ERR")?;
            writeln!(stream, "{err}")?;
        }
    }
    let _ = stream.flush();
    Ok(())
}

/// Sends a control request to a running `ps2-vfd serve` daemon over its Unix socket.
pub fn send_control_command(sock_path: &Path, fields: &[&str], timeout: Duration) -> Result<String, String> {
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "cannot connect to {} ({e}) — is `ps2-vfd serve` running?",
            sock_path.display()
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let req = format!("{}\n", fields.join("\t"));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("socket write failed: {e}"))?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|e| format!("socket shutdown failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader
        .read_line(&mut status)
        .map_err(|e| format!("socket read failed: {e}"))?;
    let mut body = String::new();
    std::io::Read::read_to_string(&mut reader, &mut body)
        .map_err(|e| format!("socket body read failed: {e}"))?;

    if status.trim() == "OK" {
        Ok(body.trim_end_matches('\n').to_string())
    } else {
        Err(body.trim().to_string())
    }
}
