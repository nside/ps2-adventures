//! `chat86` — 100% on-device Intel 8086 native HTTPS Streaming AI Terminal for ELKS Linux-8086.
//!
//! Connects directly from ELKS over TCP or native 8086 TLS 1.3 (`tls86` with `asm-crypto`)
//! to any OpenAI-compatible `/v1/chat/completions` endpoint, streaming SSE tokens straight to
//! the 8086 console with zero heap allocation and zero `core::fmt`.

#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

#[cfg(target_arch = "wasm32")]
mod elks_bin {
    use core::cell::UnsafeCell;

    use chat86::api::{
        append_bytes, append_u32, build_chat_request_json, handle_repl_input, lookup_hosts,
        parse_bootopts_dns, parse_ipv4, read_chat_http_response, resolve_via_tcp,
        send_chat_http_request, ArgError, ChatOutcome, Config, DnsCache, History, PendingFlag,
        ReplAction, Role,
    };
    use tls86::sha256::sha256;
    use tls86::{ByteStream, Tls13Client};
    use wasm86_sdk::elks::{self, TcpStream, O_RDONLY};
    use wasm86_sdk::elks_entry;

    elks_entry!(elks_main);

    const IO_BUF_CAP: usize = 6144;
    const REPLY_BUF_CAP: usize = 2048;
    const DECODE_BUF_CAP: usize = 1024;
    const RX_BUF_CAP: usize = 512;
    const INPUT_BUF_CAP: usize = 512;

    /// Single-threaded ELKS static cell placing all large buffers in `.bss` (never on the stack).
    struct StaticCell<T>(UnsafeCell<T>);
    unsafe impl<T> Sync for StaticCell<T> {}

    impl<T> StaticCell<T> {
        const fn new(v: T) -> Self {
            Self(UnsafeCell::new(v))
        }

        /// # Safety
        /// ELKS `chat86` is strictly single-threaded; callers must not create aliasing `&mut`.
        #[inline]
        #[allow(clippy::mut_from_ref)]
        unsafe fn get_mut(&self) -> &mut T {
            &mut *self.0.get()
        }
    }

    static CONFIG: StaticCell<Config> = StaticCell::new(Config::new());
    static HISTORY: StaticCell<History> = StaticCell::new(History::new());
    static TLS_CLIENT: StaticCell<Option<Tls13Client<ElksTcpStream>>> = StaticCell::new(None);
    static IO_BUF: StaticCell<[u8; IO_BUF_CAP]> = StaticCell::new([0u8; IO_BUF_CAP]);
    static REPLY_BUF: StaticCell<[u8; REPLY_BUF_CAP]> = StaticCell::new([0u8; REPLY_BUF_CAP]);
    static DECODE_BUF: StaticCell<[u8; DECODE_BUF_CAP]> = StaticCell::new([0u8; DECODE_BUF_CAP]);
    static RX_BUF: StaticCell<[u8; RX_BUF_CAP]> = StaticCell::new([0u8; RX_BUF_CAP]);
    static INPUT_BUF: StaticCell<[u8; INPUT_BUF_CAP]> = StaticCell::new([0u8; INPUT_BUF_CAP]);
    static DNS_CACHE: StaticCell<DnsCache> = StaticCell::new(DnsCache::new());
    static ENTROPY_CTR: StaticCell<u32> = StaticCell::new(1);

    struct ElksTcpStream {
        tcp: TcpStream,
    }

    impl ElksTcpStream {
        fn connect(ip: [u8; 4], port: u16) -> Result<Self, i32> {
            let tcp = TcpStream::connect(ip, port).map_err(|e| -e)?;
            Ok(Self { tcp })
        }
    }

    impl ByteStream for ElksTcpStream {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.tcp.read(buf).map_err(|e| -e)
        }

        fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
            self.tcp.write_all(buf).map_err(|e| -e)
        }
    }

    struct TlsByteAdapter<'a>(&'a mut Tls13Client<ElksTcpStream>);

    impl ByteStream for TlsByteAdapter<'_> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
            self.0.read(buf).map_err(|e| e.to_code())
        }

        fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
            self.0.write_all(buf).map_err(|e| e.to_code())
        }
    }

    #[inline(never)]
    fn write_stdout(s: &[u8]) {
        let _ = elks::write_all(1, s);
    }

    #[inline(never)]
    fn write_stderr(s: &[u8]) {
        let _ = elks::write_all(2, s);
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
    fn detect_dns_server(scratch: &mut [u8]) -> [u8; 4] {
        // 1. ELKS `/bootopts` (`DNSIP=`, fallback `GATEWAY=`)
        let cap = scratch.len().min(1024);
        let n = read_small_file(b"/bootopts", &mut scratch[..cap]);
        if n > 0 {
            if let Some(ip) = parse_bootopts_dns(&scratch[..n]) {
                return ip;
            }
        }
        // 2. Environment fallback (`DNSIP`, then `GATEWAY`)
        let mut env_buf = [0u8; 32];
        if let Some(v) = elks::getenv(b"DNSIP", &mut env_buf) {
            if let Some(ip) = parse_ipv4(v) {
                return ip;
            }
        }
        if let Some(v) = elks::getenv(b"GATEWAY", &mut env_buf) {
            if let Some(ip) = parse_ipv4(v) {
                return ip;
            }
        }
        // 3. Standard SLIP/QEMU gateway fallback
        [10, 0, 2, 2]
    }

    #[inline(never)]
    fn resolve_host(host: &[u8], dns_server: [u8; 4], scratch: &mut [u8]) -> Result<[u8; 4], i32> {
        if let Some(ip) = parse_ipv4(host) {
            return Ok(ip);
        }
        // SAFETY: single-threaded ELKS process; exclusive access during resolve.
        let cache = unsafe { DNS_CACHE.get_mut() };
        if let Some(ip) = cache.lookup(host) {
            return Ok(ip);
        }
        let cap = scratch.len().min(512);
        let n = read_small_file(b"/etc/hosts", &mut scratch[..cap]);
        if n > 0 {
            if let Some(ip) = lookup_hosts(&scratch[..n], host) {
                cache.insert(host, ip);
                return Ok(ip);
            }
        }
        let mut dns_stream = ElksTcpStream::connect(dns_server, 53)?;
        let (sec, usec) = elks::gettimeofday();
        let txid = ((sec ^ usec) as u16) ^ 0x5A3C;
        let ip = resolve_via_tcp(&mut dns_stream, host, txid, scratch)?;
        cache.insert(host, ip);
        Ok(ip)
    }

    #[inline(never)]
    fn make_tls_seed(host: &[u8]) -> [u8; 32] {
        let (sec, usec) = elks::gettimeofday();
        // SAFETY: single-threaded ELKS process.
        let ctr = unsafe {
            let p = ENTROPY_CTR.get_mut();
            let v = *p;
            *p = v.wrapping_add(1);
            v
        };
        let mut material = [0u8; 64];
        material[0..4].copy_from_slice(&sec.to_le_bytes());
        material[4..8].copy_from_slice(&usec.to_le_bytes());
        material[8..12].copy_from_slice(&ctr.to_le_bytes());
        let hlen = host.len().min(48);
        material[12..12 + hlen].copy_from_slice(&host[..hlen]);
        sha256(&material[..12 + hlen])
    }

    #[inline(never)]
    fn print_usage() {
        write_stdout(
            b"Usage: chat86 [OPTIONS]\n\
              Native 8086 HTTPS/HTTP Streaming OpenAI-Compatible AI Terminal\n\
              Options:\n\
                --url <URL>       Full endpoint URL (default: https://api.openai.com/v1/chat/completions)\n\
                --host <HOST>     Server hostname or IPv4\n\
                --port <PORT>     Server TCP port\n\
                --path <PATH>     API path (default: /v1/chat/completions)\n\
                --http / --https  Select plaintext HTTP or native TLS 1.3 HTTPS\n\
                --key <KEY>       Bearer API key (or CHAT86_API_KEY env var)\n\
                --model <MODEL>   Model name (default: gpt-4o-mini)\n\
                --system <TEXT>   System prompt\n\
                --once <PROMPT>   Single-shot query (non-interactive)\n\
              REPL commands: /clear, /model <name>, /quit\n",
        );
    }

    #[inline(never)]
    fn print_http_error(status: u16, msg: &[u8]) {
        let mut hdr = [0u8; 48];
        let mut p = 0usize;
        let _ = append_bytes(&mut hdr, &mut p, b"chat86: HTTP error ");
        let _ = append_u32(&mut hdr, &mut p, status as u32);
        if !msg.is_empty() {
            let _ = append_bytes(&mut hdr, &mut p, b": ");
            write_stderr(&hdr[..p]);
            write_stderr(msg);
            write_stderr(b"\n");
        } else {
            let _ = append_bytes(&mut hdr, &mut p, b"\n");
            write_stderr(&hdr[..p]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn run_http_exchange(
        stream: &mut dyn ByteStream,
        cfg: &Config,
        body_len: usize,
        io_buf: &mut [u8],
        rx_buf: &mut [u8],
        decode_buf: &mut [u8],
        reply_buf: &mut [u8],
        reply_len: &mut usize,
        record_reply: bool,
    ) -> ChatOutcome {
        if send_chat_http_request(stream, cfg, &io_buf[..body_len], rx_buf).is_err() {
            return ChatOutcome::IoError(-5);
        }
        read_chat_http_response(stream, rx_buf, io_buf, decode_buf, &mut |tok| {
            write_stdout(tok);
            if record_reply {
                let avail = reply_buf.len().saturating_sub(*reply_len);
                let take = tok.len().min(avail);
                if take > 0 {
                    reply_buf[*reply_len..*reply_len + take].copy_from_slice(&tok[..take]);
                    *reply_len += take;
                }
            }
        })
    }

    #[inline(never)]
    fn execute_turn(
        cfg: &Config,
        hist: &mut History,
        dns_server: [u8; 4],
        record_reply: bool,
    ) -> bool {
        // SAFETY: single-threaded ELKS process; each static buffer is borrowed exclusively here.
        let io_buf = unsafe { IO_BUF.get_mut() };
        let reply_buf = unsafe { REPLY_BUF.get_mut() };
        let decode_buf = unsafe { DECODE_BUF.get_mut() };
        let rx_buf = unsafe { RX_BUF.get_mut() };

        let ip = match resolve_host(cfg.host(), dns_server, io_buf) {
            Ok(ip) => ip,
            Err(_) => {
                write_stderr(b"chat86: DNS resolution failed\n");
                return false;
            }
        };

        let Some(body_len) = build_chat_request_json(cfg, hist, io_buf) else {
            write_stderr(b"chat86: request JSON exceeds buffer\n");
            return false;
        };

        let tcp = match ElksTcpStream::connect(ip, cfg.port) {
            Ok(s) => s,
            Err(_) => {
                write_stderr(b"chat86: TCP connect failed\n");
                return false;
            }
        };

        let mut reply_len = 0usize;
        let outcome = if cfg.https {
            let Ok(host_str) = core::str::from_utf8(cfg.host()) else {
                write_stderr(b"chat86: invalid UTF-8 host for SNI\n");
                return false;
            };
            let seed = make_tls_seed(cfg.host());
            // SAFETY: single-threaded ELKS process; TLS_CLIENT is owned for this turn.
            let tls_slot = unsafe { TLS_CLIENT.get_mut() };
            *tls_slot = Some(Tls13Client::new_unconnected(tcp));
            let tls = tls_slot.as_mut().unwrap();
            if tls.handshake_in_place(host_str, seed).is_err() {
                *tls_slot = None;
                write_stderr(b"chat86: TLS 1.3 handshake failed\n");
                return false;
            }
            let mut adapter = TlsByteAdapter(tls);
            let res = run_http_exchange(
                &mut adapter,
                cfg,
                body_len,
                io_buf,
                rx_buf,
                decode_buf,
                reply_buf,
                &mut reply_len,
                record_reply,
            );
            let _ = tls.close();
            *tls_slot = None;
            res
        } else {
            let mut tcp = tcp;
            run_http_exchange(
                &mut tcp,
                cfg,
                body_len,
                io_buf,
                rx_buf,
                decode_buf,
                reply_buf,
                &mut reply_len,
                record_reply,
            )
        };

        match outcome {
            ChatOutcome::Ok {
                bytes_emitted,
                last_byte,
                ..
            } => {
                if bytes_emitted == 0 || last_byte != b'\n' {
                    write_stdout(b"\n");
                }
                if record_reply && reply_len > 0 {
                    hist.push(Role::Assistant, &reply_buf[..reply_len]);
                }
                true
            }
            ChatOutcome::HttpError { status, err_len } => {
                print_http_error(status, &decode_buf[..err_len]);
                false
            }
            ChatOutcome::IoError(_) => {
                write_stderr(b"chat86: HTTP/network I/O error\n");
                false
            }
        }
    }

    /// Reads one line from stdin (fd 0) without over-reading past `\n`.
    /// Returns `None` on EOF with zero bytes read, or `Some(len)` (excluding trailing `\r`/`\n`).
    #[inline(never)]
    fn read_stdin_line(dst: &mut [u8]) -> Option<usize> {
        let mut len = 0usize;
        let mut saw_any = false;
        let mut b = [0u8; 1];
        loop {
            match elks::read(0, &mut b) {
                Ok(0) | Err(_) => {
                    return if saw_any { Some(len) } else { None };
                }
                Ok(_) => {
                    saw_any = true;
                    if b[0] == b'\n' {
                        if len > 0 && dst[len - 1] == b'\r' {
                            len -= 1;
                        }
                        return Some(len);
                    }
                    if len < dst.len() {
                        dst[len] = b[0];
                        len += 1;
                    }
                }
            }
        }
    }

    #[inline(never)]
    fn parse_env_and_cli(cfg: &mut Config) -> Result<(), i32> {
        cfg.reset_defaults();
        let mut env_buf = [0u8; 128];
        if let Some(k) = elks::getenv(b"CHAT86_API_KEY", &mut env_buf) {
            cfg.set_key(k);
        } else if let Some(k) = elks::getenv(b"OPENAI_API_KEY", &mut env_buf) {
            cfg.set_key(k);
        }

        let argc = elks::argc();
        let mut pending = PendingFlag::None;
        // SAFETY: single-threaded ELKS process; INPUT_BUF is unused during CLI parsing.
        let abuf = unsafe { INPUT_BUF.get_mut() };
        let mut i = 1usize;
        while i < argc {
            if let Some(arg) = elks::argv(i, abuf) {
                match cfg.feed_arg(&mut pending, arg) {
                    Ok(()) => {}
                    Err(ArgError::HelpRequested) => {
                        print_usage();
                        return Err(0);
                    }
                    Err(ArgError::InvalidUrl) => {
                        write_stderr(b"chat86: invalid --url / --host / --path\n");
                        return Err(2);
                    }
                    Err(ArgError::InvalidPort) => {
                        write_stderr(b"chat86: invalid --port\n");
                        return Err(2);
                    }
                    Err(ArgError::UnknownFlag) | Err(ArgError::MissingValue) => {
                        write_stderr(b"chat86: unknown or invalid argument (see --help)\n");
                        return Err(2);
                    }
                }
            }
            i += 1;
        }
        if pending != PendingFlag::None {
            write_stderr(b"chat86: missing option value (see --help)\n");
            return Err(2);
        }
        Ok(())
    }

    #[inline(never)]
    fn run_repl(cfg: &mut Config, hist: &mut History, dns_server: [u8; 4]) {
        // SAFETY: single-threaded ELKS process; INPUT_BUF exclusively used here.
        let input_buf = unsafe { INPUT_BUF.get_mut() };
        loop {
            write_stdout(b"you> ");
            let Some(n) = read_stdin_line(input_buf) else {
                write_stdout(b"\n");
                break;
            };
            match handle_repl_input(&input_buf[..n], cfg, hist) {
                ReplAction::Empty => {}
                ReplAction::Quit => break,
                ReplAction::Cleared => {
                    write_stdout(b"[history cleared]\n");
                }
                ReplAction::ModelUpdated | ReplAction::ShowModel => {
                    write_stdout(b"[model: ");
                    write_stdout(cfg.model());
                    write_stdout(b"]\n");
                }
                ReplAction::SendPrompt => {
                    if !execute_turn(cfg, hist, dns_server, true) {
                        hist.pop_last();
                    }
                }
            }
        }
    }

    fn elks_main() {
        // SAFETY: single-threaded ELKS process; top-level exclusive borrows.
        let cfg = unsafe { CONFIG.get_mut() };
        let hist = unsafe { HISTORY.get_mut() };

        if let Err(code) = parse_env_and_cli(cfg) {
            elks::exit(code);
        }

        let dns_server = {
            let scratch = unsafe { IO_BUF.get_mut() };
            detect_dns_server(scratch)
        };

        if let Some(prompt) = cfg.once_prompt() {
            hist.clear();
            hist.push(Role::User, prompt);
            let ok = execute_turn(cfg, hist, dns_server, false);
            elks::exit(if ok { 0 } else { 1 });
        }

        run_repl(cfg, hist, dns_server);
        elks::exit(0);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    // Host placeholder: `chat86` targets ELKS Linux-8086 via `wasm86 --format elks`.
    // Core protocol and parser logic is unit-tested on host in `src/api.rs`.
}
