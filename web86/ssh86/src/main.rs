//! `ssh86` — 100% on-device Intel 8086 SSH-2 client binary for ELKS Linux-8086.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

#[cfg(target_arch = "wasm32")]
mod elks_app {
    use core::ptr::addr_of_mut;

    use ssh86::cli::{CliConfig, CliParser};
    use ssh86::dns::{lookup_bootopts_ip, lookup_etc_hosts, parse_ipv4, resolve_via_tcp};
    use ssh86::hosts::{
        check_known_hosts, decode_hex32, encode_hex32, format_host_entry, format_host_port,
        HostKeyStatus,
    };
    use ssh86::proto::{
        AuthMethod, ChannelEvent, ChannelOutput, HostKeyVerifier, SshClient, SshError, SshTransport,
    };
    use tls86::sha256::sha256;
    use wasm86_sdk::elks::{self, TcpStream, Termios, O_APPEND, O_CREAT, O_RDONLY, O_WRONLY};
    use wasm86_sdk::elks_entry;

    elks_entry!(main);

    const HOSTS_BUF_CAP: usize = 4096;

    // Place large state in zero-initialized `.bss` so the 12 KB 8086 stack has huge headroom.
    static mut SSH_CLIENT: SshClient = SshClient::new();
    static mut CLI_CFG: CliConfig = CliConfig::new();
    static mut HOSTS_BUF: [u8; HOSTS_BUF_CAP] = [0u8; HOSTS_BUF_CAP];
    static mut ENTROPY_CTR: u32 = 1;

    struct ElksTransport {
        tcp: TcpStream,
    }

    impl SshTransport for ElksTransport {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.tcp.read(buf).map_err(|e| -e)
        }

        fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
            self.tcp.write_all(buf).map_err(|e| -e)
        }
    }

    struct StdioOut;

    impl ChannelOutput for StdioOut {
        fn on_stdout(&mut self, data: &[u8]) {
            let _ = elks::write_all(1, data);
        }

        fn on_stderr(&mut self, data: &[u8]) {
            let _ = elks::write_all(2, data);
        }
    }

    struct TofuVerifier<'a> {
        hosts_path: &'a [u8],
        host_port: &'a [u8],
    }

    impl HostKeyVerifier for TofuVerifier<'_> {
        #[inline(never)]
        fn verify_host_key(&mut self, _host_key_blob: &[u8], fp: &[u8; 32]) -> bool {
            let fp_hex = encode_hex32(fp);

            // SAFETY: single-threaded ELKS process; exclusive access during KEX.
            let hbuf = unsafe { &mut *addr_of_mut!(HOSTS_BUF) };
            let mut total = 0usize;
            if let Ok(fd) = elks::open(self.hosts_path, O_RDONLY, 0) {
                while total < hbuf.len() {
                    match elks::read(fd, &mut hbuf[total..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => total += n,
                    }
                }
                elks::close(fd);
            }

            match check_known_hosts(&hbuf[..total], self.host_port, &fp_hex) {
                HostKeyStatus::Matched => true,
                HostKeyStatus::New => {
                    let mut entry = [0u8; 224];
                    let Some(elen) = format_host_entry(self.host_port, &fp_hex, &mut entry) else {
                        return true;
                    };
                    if let Ok(fd) =
                        elks::open(self.hosts_path, O_WRONLY | O_CREAT | O_APPEND, 0o600)
                    {
                        if total > 0 && hbuf[total - 1] != b'\n' {
                            let _ = elks::write_all(fd, b"\n");
                        }
                        let _ = elks::write_all(fd, &entry[..elen]);
                        elks::close(fd);
                    }
                    let _ = elks::write_all(2, b"ssh86: pinned ed25519 host key for ");
                    let _ = elks::write_all(2, self.host_port);
                    let _ = elks::write_all(2, b" (SHA256:");
                    let _ = elks::write_all(2, &fp_hex[..16]);
                    let _ = elks::write_all(2, b"...)\n");
                    true
                }
                HostKeyStatus::Mismatch { expected_hex } => {
                    let _ = elks::write_all(
                        2,
                        b"@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
                          @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n\
                          @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
                          ssh86: MITM / host key mismatch for ",
                    );
                    let _ = elks::write_all(2, self.host_port);
                    let _ = elks::write_all(2, b"!\nssh86: expected SHA256:");
                    let _ = elks::write_all(2, &expected_hex);
                    let _ = elks::write_all(2, b"\nssh86: received SHA256:");
                    let _ = elks::write_all(2, &fp_hex);
                    let _ = elks::write_all(2, b"\n");
                    false
                }
            }
        }
    }

    #[inline(never)]
    fn read_small_file(path: &[u8], dst: &mut [u8]) -> usize {
        let Ok(fd) = elks::open(path, O_RDONLY, 0) else {
            return 0;
        };
        let mut total = 0usize;
        while total < dst.len() {
            match elks::read(fd, &mut dst[total..]) {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
        elks::close(fd);
        total
    }

    #[inline(never)]
    fn find_dns_server() -> [u8; 4] {
        let mut boot = [0u8; 512];
        let blen = read_small_file(b"/bootopts", &mut boot);
        if blen > 0 {
            if let Some(ip) = lookup_bootopts_ip(&boot[..blen], b"DNSIP") {
                return ip;
            }
        }
        let mut ebuf = [0u8; 32];
        if let Some(ip) = elks::getenv(b"DNSIP", &mut ebuf).and_then(parse_ipv4) {
            return ip;
        }
        if blen > 0 {
            if let Some(ip) = lookup_bootopts_ip(&boot[..blen], b"GATEWAY") {
                return ip;
            }
        }
        if let Some(ip) = elks::getenv(b"GATEWAY", &mut ebuf).and_then(parse_ipv4) {
            return ip;
        }
        [10, 0, 2, 2]
    }

    #[inline(never)]
    fn resolve_host(host: &[u8]) -> Option<[u8; 4]> {
        if let Some(ip) = parse_ipv4(host) {
            return Some(ip);
        }
        let mut hbuf = [0u8; 512];
        let hlen = read_small_file(b"/etc/hosts", &mut hbuf);
        if hlen > 0 {
            if let Some(ip) = lookup_etc_hosts(&hbuf[..hlen], host) {
                return Some(ip);
            }
        }
        let dns_ip = find_dns_server();
        let tcp = TcpStream::connect(dns_ip, 53).ok()?;
        let mut io = ElksTransport { tcp };
        let (sec, usec) = elks::gettimeofday();
        let txid = ((sec ^ usec) as u16) ^ 0x5886;
        resolve_via_tcp(&mut io, host, txid).ok()
    }

    #[inline(never)]
    fn make_kex_seed(host: &[u8], port: u16) -> [u8; 32] {
        let (sec, usec) = elks::gettimeofday();
        // SAFETY: single-threaded ELKS process.
        let ctr = unsafe {
            let p = addr_of_mut!(ENTROPY_CTR);
            let v = *p;
            *p = v.wrapping_add(1);
            v
        };
        let mut mat = [0u8; 80];
        mat[0..4].copy_from_slice(&sec.to_le_bytes());
        mat[4..8].copy_from_slice(&usec.to_le_bytes());
        mat[8..12].copy_from_slice(&ctr.to_le_bytes());
        mat[12..14].copy_from_slice(&port.to_be_bytes());
        let n = host.len().min(64);
        mat[14..14 + n].copy_from_slice(&host[..n]);
        sha256(&mat[..14 + n])
    }

    #[inline(never)]
    fn load_seed_file(path: &[u8]) -> Option<[u8; 32]> {
        let mut buf = [0u8; 128];
        let n = read_small_file(path, &mut buf);
        if n == 32 {
            let mut s = [0u8; 32];
            s.copy_from_slice(&buf[..32]);
            return Some(s);
        }
        let mut end = n;
        while end > 0 && matches!(buf[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
            end -= 1;
        }
        let mut start = 0;
        while start < end && matches!(buf[start], b' ' | b'\t' | b'\r' | b'\n') {
            start += 1;
        }
        decode_hex32(&buf[start..end])
    }

    #[inline(never)]
    fn prompt_password(dst: &mut [u8; 128]) -> usize {
        let _ = elks::write_all(2, b"Password: ");
        let orig = elks::tcgetattr(0).ok();
        if let Some(mut noecho) = orig {
            const ECHO: u32 = 0o000010;
            noecho.c_lflag &= !ECHO;
            let _ = elks::tcsetattr(0, &noecho);
        }
        let mut len = 0usize;
        let mut b = [0u8; 1];
        while len < dst.len() {
            match elks::read(0, &mut b) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if b[0] == b'\n' || b[0] == b'\r' {
                        break;
                    }
                    dst[len] = b[0];
                    len += 1;
                }
            }
        }
        if let Some(ref o) = orig {
            let _ = elks::tcsetattr(0, o);
        }
        let _ = elks::write_all(2, b"\n");
        len
    }

    #[inline(never)]
    fn run_interactive_shell(
        client: &mut SshClient,
        io: &mut ElksTransport,
    ) -> Result<u32, SshError> {
        let (rows, cols) = elks::winsize(0);
        let mut out = StdioOut;
        client.start_shell(io, cols as u32, rows as u32, &mut out)?;

        let orig_term: Option<Termios> = elks::tcgetattr(0).ok();
        if let Some(mut raw) = orig_term {
            raw.make_tui_raw();
            let _ = elks::tcsetattr(0, &raw);
        }

        let sock_fd = io.tcp.fd();
        let mut ibuf = [0u8; 128];
        let mut res: Result<u32, SshError> = Ok(0);

        while !client.remote_closed {
            let sock_ready = elks::wait_readable(sock_fd, 0, 0).unwrap_or(false);
            if sock_ready {
                match client.step_channel_recv(io, &mut out) {
                    Ok(ChannelEvent::Closed) | Err(SshError::Eof) => break,
                    Ok(_) => continue,
                    Err(e) => {
                        res = Err(e);
                        break;
                    }
                }
            }

            let stdin_ready = !client.local_eof && elks::wait_readable(0, 0, 0).unwrap_or(false);
            if stdin_ready {
                match elks::read(0, &mut ibuf) {
                    Ok(0) => {
                        let _ = client.send_channel_eof(io);
                    }
                    Ok(n) => {
                        if let Err(e) = client.send_channel_data(io, &ibuf[..n]) {
                            res = Err(e);
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = client.send_channel_eof(io);
                    }
                }
                continue;
            }

            // Sleep briefly waiting for remote socket activity.
            let _ = elks::wait_readable(sock_fd, 0, 20_000);
        }

        if let Some(ref orig) = orig_term {
            let _ = elks::tcsetattr(0, orig);
        }

        res.map(|_| client.exit_status.unwrap_or(0))
    }

    fn print_usage() {
        let _ = elks::write_all(
            1,
            b"Usage: ssh86 [-p PORT] [-i SEED_HEX|FILE] [--key-seed SEED_HEX] [--password PASS] [--hosts FILE] user@host [command...]\n",
        );
    }

    fn main() {
        // SAFETY: single-threaded ELKS process; exclusive access in `main`.
        let cfg = unsafe { &mut *addr_of_mut!(CLI_CFG) };
        *cfg = CliConfig::new();

        let mut parser = CliParser::new();
        let argc = elks::argc();
        let mut i = 1usize;
        while i < argc {
            let mut abuf = [0u8; 256];
            if let Some(a) = elks::argv(i, &mut abuf) {
                if let Err(e) = parser.feed(a, cfg) {
                    let _ = elks::write_all(2, e.message());
                    elks::exit(1);
                }
            }
            i += 1;
        }
        if let Err(e) = parser.finish(cfg) {
            let _ = elks::write_all(2, e.message());
            print_usage();
            elks::exit(1);
        }
        if cfg.show_help {
            print_usage();
            elks::exit(0);
        }

        if cfg.user_len == 0 {
            let mut ubuf = [0u8; 64];
            if let Some(u) = elks::getenv(b"USER", &mut ubuf) {
                cfg.set_user(u);
            } else {
                cfg.set_user(b"root");
            }
        }

        if !cfg.has_key_seed {
            if let Some(kf) = cfg.key_file() {
                if let Some(seed) = load_seed_file(kf) {
                    cfg.key_seed = seed;
                    cfg.has_key_seed = true;
                } else {
                    let _ = elks::write_all(2, b"ssh86: failed to load Ed25519 key seed file\n");
                    elks::exit(1);
                }
            }
        }

        if !cfg.has_key_seed && !cfg.has_password {
            let mut pbuf = [0u8; 128];
            if let Some(pw) = elks::getenv(b"SSH86_PASS", &mut pbuf) {
                cfg.set_password(pw);
            } else {
                let n = prompt_password(&mut pbuf);
                cfg.set_password(&pbuf[..n]);
            }
        }

        let Some(ip) = resolve_host(cfg.host()) else {
            let _ = elks::write_all(2, b"ssh86: DNS resolution failed\n");
            elks::exit(1);
        };

        let Ok(tcp) = TcpStream::connect(ip, cfg.port) else {
            let _ = elks::write_all(2, b"ssh86: TCP connect failed\n");
            elks::exit(1);
        };
        let mut io = ElksTransport { tcp };

        let mut hp_buf = [0u8; 144];
        let Some(hp_len) = format_host_port(cfg.host(), cfg.port, &mut hp_buf) else {
            let _ = elks::write_all(2, b"ssh86: host name too long\n");
            elks::exit(1);
        };

        let kex_seed = if cfg.has_kex_seed {
            cfg.kex_seed
        } else {
            make_kex_seed(cfg.host(), cfg.port)
        };

        // SAFETY: single-threaded ELKS process; exclusive access in `main`.
        let client = unsafe { &mut *addr_of_mut!(SSH_CLIENT) };
        let mut verifier = TofuVerifier {
            hosts_path: cfg.hosts_path(),
            host_port: &hp_buf[..hp_len],
        };

        if let Err(e) = client.handshake(&mut io, kex_seed, &mut verifier) {
            let _ = elks::write_all(2, e.message());
            if e == SshError::HostKeyMismatch {
                elks::exit(2);
            }
            elks::exit(1);
        }

        let auth_res = if cfg.has_key_seed {
            client.authenticate(&mut io, cfg.user(), AuthMethod::Ed25519Seed(&cfg.key_seed))
        } else {
            client.authenticate(
                &mut io,
                cfg.user(),
                AuthMethod::Password(cfg.password().unwrap_or(b"")),
            )
        };
        if let Err(e) = auth_res {
            let _ = elks::write_all(2, e.message());
            elks::exit(1);
        }

        if let Err(e) = client.open_session(&mut io) {
            let _ = elks::write_all(2, e.message());
            elks::exit(1);
        }

        let exit_code = if let Some(cmd) = cfg.command() {
            let mut out = StdioOut;
            match client.run_exec(&mut io, cmd, &mut out) {
                Ok(code) => code,
                Err(e) => {
                    let _ = elks::write_all(2, e.message());
                    elks::exit(1);
                }
            }
        } else {
            match run_interactive_shell(client, &mut io) {
                Ok(code) => code,
                Err(e) => {
                    let _ = elks::write_all(2, e.message());
                    elks::exit(1);
                }
            }
        };

        elks::exit((exit_code & 0xff) as i32);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    // Host target stub; compile the ELKS 8086 binary with:
    //   wasm86 --format elks --no-mem-bounds web86/ssh86 -o build/elks/ssh86
}
