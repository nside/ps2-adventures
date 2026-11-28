//! `web86` (`/bin/web`) — 100% on-device 8086 web browser for ELKS Linux-8086.
//!
//! Speaks `http://`, native 8086 `https://` (TLS 1.3 via `tls86`), `gopher://`,
//! `file://`, and `about:home` directly over ELKS BSD TCP sockets (`INT 80h`)
//! with far-RAM (`fmemalloc`) rendered-page and 32 KB gzip ring buffers.

#![no_std]
#![no_main]

use core::ptr::{addr_of, addr_of_mut};

use tls86::sha256::sha256;
use tls86::{ByteStream, GzipDecoder, RingWindow, Tls13Client};
use wasm86_sdk::elks::{self, TcpStream, Termios, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use wasm86_sdk::{elks_entry, far};
use web86_browser::app::{
    fetch_gopher_over_stream, BrowserApp, BrowserHost, BrowserState, FetchError, FetchResult,
};
use web86_browser::dns::{lookup_hosts, parse_ipv4, resolve_via_tcp, DnsCache};
use web86_browser::html::{
    Document, HtmlRenderer, PageStorage, PlainTextRenderer, STYLE_DIM, STYLE_HEADING,
    STYLE_LINK_END, STYLE_LINK_START, STYLE_NORMAL,
};
use web86_browser::http::{
    next_redirect_request, read_response_head, send_request, ChunkedReader, CookieJar, HttpRequest,
    Method, NetStream,
};
use web86_browser::url::{Scheme, Url};
use web86_browser::util::{
    append_byte, append_bytes, append_u32, eq_ignore_ascii_case, trim_ascii,
};

elks_entry!(main);

const BOOKMARKS_PATH: &[u8] = b"/root/.web86.bmk";
const PINS_PATH: &[u8] = b"/root/.web86.pins";
const PAGE_FAR_BYTES: u32 = 32_768;
const PAGE_FAR_FALLBACK: u32 = 16_384;
const RAW_SRC_CAP: usize = 8192;

// All large structures live in zero-initialized `.bss` inside the 64 KB linear segment
// so the 16 KB Rust stack stays well within budget.
static mut STATE: BrowserState = BrowserState::new();
static mut RAW_SRC: [u8; RAW_SRC_CAP] = [0u8; RAW_SRC_CAP];
static mut TLS_CLIENT: Option<Tls13Client<ElksNetStream>> = None;
static mut GZIP_DECODER: Option<GzipDecoder<FarRingWindow>> = None;
static mut HOST_DNS: DnsCache = DnsCache::new();
static mut ENTROPY_COUNTER: u32 = 1;

/// Far-RAM `PageStorage` backed by an ELKS `SYS_fmemalloc` segment.
struct FarPageStorage {
    seg: u16,
    cap: usize,
}

impl FarPageStorage {
    fn alloc() -> Option<Self> {
        if let Ok(seg) = elks::fmemalloc_bytes(PAGE_FAR_BYTES) {
            return Some(Self {
                seg,
                cap: PAGE_FAR_BYTES as usize,
            });
        }
        elks::fmemalloc_bytes(PAGE_FAR_FALLBACK)
            .ok()
            .map(|seg| Self {
                seg,
                cap: PAGE_FAR_FALLBACK as usize,
            })
    }

    fn free(&mut self) {
        if self.seg != 0 {
            elks::fmemfree(self.seg);
            self.seg = 0;
        }
    }
}

impl PageStorage for FarPageStorage {
    fn capacity(&self) -> usize {
        self.cap
    }

    fn write_byte(&mut self, off: usize, b: u8) {
        if off < self.cap {
            // SAFETY: `self.seg` is an allocated ELKS far segment of `self.cap` bytes.
            unsafe { far::poke8(self.seg, off as u16, b) };
        }
    }

    fn read_byte(&self, off: usize) -> u8 {
        if off < self.cap {
            far::peek8(self.seg, off as u16)
        } else {
            0
        }
    }
}

/// 32 KB sliding window for `tls86::GzipDecoder` stored in an ELKS `fmemalloc` far segment.
struct FarRingWindow {
    seg: u16,
}

impl FarRingWindow {
    fn alloc() -> Option<Self> {
        let seg = elks::fmemalloc_bytes(32_768).ok()?;
        // Zero-fill window in 512 B chunks so invalid back-refs read 0 deterministically.
        let zeros = [0u8; 256];
        let mut off = 0u32;
        while off < 32_768 {
            elks::write_far(seg, off as u16, &zeros);
            off += 256;
        }
        Some(Self { seg })
    }
}

impl Drop for FarRingWindow {
    fn drop(&mut self) {
        if self.seg != 0 {
            elks::fmemfree(self.seg);
            self.seg = 0;
        }
    }
}

impl RingWindow for FarRingWindow {
    fn get(&self, idx: usize) -> u8 {
        far::peek8(self.seg, (idx & 0x7FFF) as u16)
    }

    fn set(&mut self, idx: usize, v: u8) {
        // SAFETY: `self.seg` is an allocated 32 KB ELKS far segment; index masked to 0..32767.
        unsafe { far::poke8(self.seg, (idx & 0x7FFF) as u16, v) };
    }
}

/// Bridges `wasm86_sdk::elks::TcpStream` to both `web86_browser::http::NetStream` and `tls86::ByteStream`.
struct ElksNetStream {
    tcp: TcpStream,
}

impl ElksNetStream {
    fn connect(ip: [u8; 4], port: u16) -> Result<Self, FetchError> {
        let tcp = TcpStream::connect(ip, port).map_err(|_| FetchError::ConnectFailed)?;
        Ok(Self { tcp })
    }
}

impl NetStream for ElksNetStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.tcp.read(buf).map_err(|e| -e)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.tcp.write_all(buf).map_err(|e| -e)
    }
}

impl ByteStream for ElksNetStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.tcp.read(buf).map_err(|e| -e)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.tcp.write_all(buf).map_err(|e| -e)
    }
}

/// Adapts `&mut Tls13Client<ElksNetStream>` to `NetStream`.
struct TlsNetAdapter<'a>(&'a mut Tls13Client<ElksNetStream>);

impl NetStream for TlsNetAdapter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.0.read(buf).map_err(|e| e.to_code())
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.0.write_all(buf).map_err(|e| e.to_code())
    }
}

/// Adapts a chunked or content-length-bounded `NetStream` into a `tls86::ByteStream` for gzip.
struct HttpBodyByteStream<'a> {
    inner: &'a mut dyn NetStream,
    chunked: bool,
    chunk_reader: ChunkedReader,
    remaining: Option<u32>,
}

impl ByteStream for HttpBodyByteStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        if self.chunked {
            self.chunk_reader.read(self.inner, buf)
        } else if let Some(rem) = &mut self.remaining {
            if *rem == 0 {
                return Ok(0);
            }
            let want = (*rem as usize).min(buf.len());
            let n = self.inner.read(&mut buf[..want])?;
            *rem = rem.saturating_sub(n as u32);
            Ok(n)
        } else {
            self.inner.read(buf)
        }
    }

    fn write_all(&mut self, _buf: &[u8]) -> Result<(), i32> {
        Err(-1)
    }
}

struct ElksHost {
    dns_server: [u8; 4],
}

impl ElksHost {
    #[inline(never)]
    fn new() -> Self {
        let mut env_buf = [0u8; 32];
        let dns_server = elks::getenv(b"DNSIP", &mut env_buf)
            .and_then(parse_ipv4)
            .or_else(|| elks::getenv(b"GATEWAY", &mut env_buf).and_then(parse_ipv4))
            .unwrap_or([10, 0, 2, 2]);
        Self { dns_server }
    }

    #[inline(never)]
    fn resolve_host(&mut self, host: &[u8]) -> Result<[u8; 4], FetchError> {
        if let Some(ip) = parse_ipv4(host) {
            return Ok(ip);
        }
        // SAFETY: single-threaded ELKS process; HOST_DNS is only touched here.
        let cache = unsafe { &mut *addr_of_mut!(HOST_DNS) };
        if let Some(ip) = cache.lookup(host) {
            return Ok(ip);
        }
        // Check `/etc/hosts` first.
        let mut hbuf = [0u8; 512];
        let total = read_file_into(b"/etc/hosts", &mut hbuf);
        if total > 0 {
            if let Some(ip) = lookup_hosts(&hbuf[..total], host) {
                cache.insert(host, ip);
                return Ok(ip);
            }
        }
        // Fallback: RFC 1035 DNS-over-TCP to `DNSIP:53` (ELKS `ktcp` only supports TCP).
        let mut dns_stream =
            ElksNetStream::connect(self.dns_server, 53).map_err(|_| FetchError::DnsFailed)?;
        let (sec, usec) = elks::gettimeofday();
        let txid = ((sec ^ usec) as u16) ^ 0x5A3C;
        let ip = resolve_via_tcp(&mut dns_stream, host, txid).map_err(|_| FetchError::DnsFailed)?;
        cache.insert(host, ip);
        Ok(ip)
    }

    #[inline(never)]
    fn make_tls_seed(host: &[u8]) -> [u8; 32] {
        let (sec, usec) = elks::gettimeofday();
        // SAFETY: single-threaded ELKS process.
        let ctr = unsafe {
            let p = addr_of_mut!(ENTROPY_COUNTER);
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
    fn fetch_file(
        url: &Url,
        doc: &mut Document,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        raw_len: &mut usize,
        view_source: bool,
    ) -> Result<FetchResult, FetchError> {
        let path = url.path();
        let fd = elks::open(path, O_RDONLY, 0).map_err(|e| FetchError::IoError(-e))?;
        let is_html =
            !view_source && (ends_with_icase(path, b".htm") || ends_with_icase(path, b".html"));

        *raw_len = 0;
        let mut raw_trunc = false;
        let mut fsrc = ElksFileByteStream(fd);
        let drain_res = drain_dyn_body(
            &mut fsrc,
            is_html,
            url,
            doc,
            storage,
            raw_src,
            raw_len,
            &mut raw_trunc,
        );
        elks::close(fd);
        drain_res?;

        let mut res = FetchResult::new(url.clone(), 200, false);
        res.truncated = doc.truncated;
        res.raw_truncated = raw_trunc;
        Ok(res)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn fetch_http_body(
        stream: &mut dyn NetStream,
        url: &Url,
        req: &HttpRequest<'_>,
        cookies: &mut CookieJar,
        doc: &mut Document,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        raw_len: &mut usize,
        view_source: bool,
    ) -> Result<(web86_browser::http::HttpResponseHead, bool), FetchError> {
        send_request(stream, url, req, cookies).map_err(FetchError::IoError)?;
        let head =
            read_response_head(stream, url.host(), cookies).map_err(|_| FetchError::HttpError)?;
        if head.is_redirect() {
            return Ok((head, false));
        }

        let is_html = !view_source && head.is_html();
        *raw_len = 0;
        let mut raw_trunc = false;
        let mut body_stream = HttpBodyByteStream {
            inner: stream,
            chunked: head.chunked,
            chunk_reader: ChunkedReader::new(),
            remaining: head.content_len,
        };

        if head.gzip {
            let win = FarRingWindow::alloc().ok_or(FetchError::IoError(-12))?;
            // SAFETY: single-threaded ELKS process; GZIP_DECODER is only borrowed inside this block.
            let slot = unsafe { &mut *addr_of_mut!(GZIP_DECODER) };
            *slot = Some(GzipDecoder::new(win));
            let dec = slot.as_mut().unwrap();
            let mut gz_src = GzipByteStream {
                dec,
                body: &mut body_stream,
            };
            let res = drain_dyn_body(
                &mut gz_src,
                is_html,
                url,
                doc,
                storage,
                raw_src,
                raw_len,
                &mut raw_trunc,
            );
            *slot = None; // Frees FarRingWindow segment immediately!
            res?;
        } else {
            drain_dyn_body(
                &mut body_stream,
                is_html,
                url,
                doc,
                storage,
                raw_src,
                raw_len,
                &mut raw_trunc,
            )?;
        }

        Ok((head, raw_trunc))
    }
}

struct ElksFileByteStream(i32);

impl ByteStream for ElksFileByteStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        elks::read(self.0, buf).map_err(|e| -e)
    }

    fn write_all(&mut self, _buf: &[u8]) -> Result<(), i32> {
        Err(-1)
    }
}

struct GzipByteStream<'a, 'b> {
    dec: &'a mut GzipDecoder<FarRingWindow>,
    body: &'a mut HttpBodyByteStream<'b>,
}

impl ByteStream for GzipByteStream<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.dec.read(self.body, buf).map_err(|_| -5)
    }

    fn write_all(&mut self, _buf: &[u8]) -> Result<(), i32> {
        Err(-1)
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn drain_stream(
    src: &mut dyn ByteStream,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    raw_trunc: &mut bool,
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(), FetchError> {
    let mut buf = [0u8; 128];
    loop {
        let n = src.read(&mut buf).map_err(FetchError::IoError)?;
        if n == 0 {
            return Ok(());
        }
        capture_raw(raw_src, raw_len, raw_trunc, &buf[..n]);
        on_chunk(&buf[..n]);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn drain_dyn_body(
    src: &mut dyn ByteStream,
    is_html: bool,
    url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    raw_trunc: &mut bool,
) -> Result<(), FetchError> {
    if is_html {
        let mut r = HtmlRenderer::new(doc, storage, url);
        drain_stream(src, raw_src, raw_len, raw_trunc, &mut |b| r.feed(b))?;
        r.finish();
    } else {
        let mut title = [0u8; 72];
        let tlen = url.format(&mut title);
        let mut r = PlainTextRenderer::new(doc, storage, &title[..tlen]);
        drain_stream(src, raw_src, raw_len, raw_trunc, &mut |b| r.feed(b))?;
        r.finish();
    }
    Ok(())
}

impl BrowserHost for ElksHost {
    fn write_term(&mut self, bytes: &[u8]) {
        let _ = elks::write_all(1, bytes);
    }

    fn read_term_byte(&mut self) -> Option<u8> {
        let mut b = [0u8; 1];
        match elks::read(0, &mut b) {
            Ok(1) => Some(b[0]),
            _ => None,
        }
    }

    #[inline(never)]
    fn open_and_fetch(
        &mut self,
        url: &Url,
        req: &HttpRequest<'_>,
        cookies: &mut CookieJar,
        doc: &mut Document,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        raw_len: &mut usize,
        view_source: bool,
    ) -> Result<FetchResult, FetchError> {
        if url.scheme == Scheme::File {
            return Self::fetch_file(url, doc, storage, raw_src, raw_len, view_source);
        }
        if url.scheme == Scheme::Gopher {
            let ip = self.resolve_host(url.host())?;
            let mut stream = ElksNetStream::connect(ip, url.port)?;
            let raw_trunc = fetch_gopher_over_stream(
                &mut stream,
                url,
                doc,
                storage,
                raw_src,
                raw_len,
                view_source,
            )?;
            let mut res = FetchResult::new(url.clone(), 200, false);
            res.truncated = doc.truncated;
            res.raw_truncated = raw_trunc;
            return Ok(res);
        }
        if url.scheme == Scheme::Gemini {
            return self.fetch_gemini(url, doc, storage, raw_src, raw_len, view_source);
        }
        if url.scheme != Scheme::Http && url.scheme != Scheme::Https {
            return Err(FetchError::UnsupportedScheme);
        }

        let mut cur_url = url.clone();
        let mut cur_method = req.method;
        let mut cur_ct = req.content_type;
        let mut cur_body = req.body;

        for _hop in 0..6 {
            let ip = self.resolve_host(cur_url.host())?;
            let tcp = ElksNetStream::connect(ip, cur_url.port)?;
            let hop_req = HttpRequest {
                method: cur_method,
                content_type: cur_ct,
                body: cur_body,
                accept_gzip: true,
            };

            let (head, raw_trunc, is_tls, tls_info, tls_info_len) = if cur_url.scheme
                == Scheme::Https
            {
                let mut info = [0u8; 64];
                let (tls, info_len) = open_tls_hop(cur_url.host(), cur_url.port, tcp, &mut info)?;
                let mut adapter = TlsNetAdapter(tls);
                let fetch_res = Self::fetch_http_body(
                    &mut adapter,
                    &cur_url,
                    &hop_req,
                    cookies,
                    doc,
                    storage,
                    raw_src,
                    raw_len,
                    view_source,
                );
                close_tls_hop();
                let (h, rt) = fetch_res?;
                (h, rt, true, info, info_len)
            } else {
                let mut tcp = tcp;
                let (h, rt) = Self::fetch_http_body(
                    &mut tcp,
                    &cur_url,
                    &hop_req,
                    cookies,
                    doc,
                    storage,
                    raw_src,
                    raw_len,
                    view_source,
                )?;
                (h, rt, false, [0u8; 64], 0usize)
            };

            if let Some((next_u, next_m)) = next_redirect_request(&head, &cur_url, cur_method) {
                cur_url = next_u;
                cur_method = next_m;
                if cur_method == Method::Get {
                    cur_ct = None;
                    cur_body = None;
                }
                continue;
            }

            let mut res = FetchResult::new(cur_url, head.status, is_tls);
            res.truncated = doc.truncated;
            res.raw_truncated = raw_trunc;
            if tls_info_len > 0 {
                res.set_tls_info(&tls_info[..tls_info_len]);
            }
            return Ok(res);
        }

        Err(FetchError::TooManyRedirects)
    }

    fn load_bookmarks(&mut self, buf: &mut [u8]) -> usize {
        read_file_into(BOOKMARKS_PATH, buf)
    }

    fn save_bookmarks(&mut self, data: &[u8]) -> bool {
        self.save_file(BOOKMARKS_PATH, data)
    }

    fn save_file(&mut self, path: &[u8], data: &[u8]) -> bool {
        let Ok(fd) = elks::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o644) else {
            return false;
        };
        let ok = elks::write_all(fd, data).is_ok();
        elks::close(fd);
        ok
    }
}

#[inline(never)]
fn capture_raw(raw_src: &mut [u8], raw_len: &mut usize, truncated: &mut bool, data: &[u8]) {
    let avail = raw_src.len().saturating_sub(*raw_len);
    let take = data.len().min(avail);
    if take < data.len() {
        *truncated = true;
    }
    if take > 0 {
        raw_src[*raw_len..*raw_len + take].copy_from_slice(&data[..take]);
        *raw_len += take;
    }
}

fn ends_with_icase(s: &[u8], suffix: &[u8]) -> bool {
    s.len() >= suffix.len() && eq_ignore_ascii_case(&s[s.len() - suffix.len()..], suffix)
}

#[inline(never)]
fn read_file_into(path: &[u8], buf: &mut [u8]) -> usize {
    let Ok(fd) = elks::open(path, O_RDONLY, 0) else {
        return 0;
    };
    let mut total = 0usize;
    while total < buf.len() {
        match elks::read(fd, &mut buf[total..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }
    elks::close(fd);
    total
}

#[inline(never)]
fn open_tls_hop(
    host: &[u8],
    port: u16,
    tcp: ElksNetStream,
    info: &mut [u8; 64],
) -> Result<(&'static mut Tls13Client<ElksNetStream>, usize), FetchError> {
    let host_str = core::str::from_utf8(host).map_err(|_| FetchError::TlsFailed)?;
    let seed = ElksHost::make_tls_seed(host);
    // SAFETY: single-threaded ELKS process; TLS_CLIENT is exclusively owned for this hop.
    let slot = unsafe { &mut *addr_of_mut!(TLS_CLIENT) };
    *slot = Some(Tls13Client::new_unconnected(tcp));
    if slot
        .as_mut()
        .unwrap()
        .handshake_in_place(host_str, seed)
        .is_err()
    {
        *slot = None;
        return Err(FetchError::TlsFailed);
    }
    let (tofu, info_len) = {
        let tls = slot.as_mut().unwrap();
        let tofu = check_or_save_tofu_pin(host, port, &tls.cert_sha256);
        let ilen = if tofu == 2 {
            let _ = tls.close();
            0
        } else {
            format_tls_info(tls.cert_cn_bytes(), &tls.cert_sha256, tofu, info)
        };
        (tofu, ilen)
    };
    if tofu == 2 {
        *slot = None;
        return Err(FetchError::TlsFailed);
    }
    Ok((slot.as_mut().unwrap(), info_len))
}

#[inline(never)]
fn close_tls_hop() {
    // SAFETY: single-threaded ELKS process.
    let slot = unsafe { &mut *addr_of_mut!(TLS_CLIENT) };
    if let Some(tls) = slot.as_mut() {
        let _ = tls.close();
    }
    *slot = None;
}

impl ElksHost {
    #[inline(never)]
    fn fetch_gemini(
        &mut self,
        url: &Url,
        doc: &mut Document,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        raw_len: &mut usize,
        view_source: bool,
    ) -> Result<FetchResult, FetchError> {
        let mut cur_url = url.clone();
        for _hop in 0..6 {
            let ip = self.resolve_host(cur_url.host())?;
            let tcp = ElksNetStream::connect(ip, cur_url.port)?;
            let mut info = [0u8; 64];
            let (tls, info_len) = open_tls_hop(cur_url.host(), cur_url.port, tcp, &mut info)?;

            let mut req_line = [0u8; 256];
            let mut rlen = cur_url.format(&mut req_line[..254]);
            req_line[rlen] = b'\r';
            req_line[rlen + 1] = b'\n';
            rlen += 2;
            if tls.write_all(&req_line[..rlen]).is_err() {
                close_tls_hop();
                return Err(FetchError::IoError(-5));
            }

            let mut hdr = [0u8; 256];
            let mut hlen = 0usize;
            let mut got_crlf = false;
            let mut b = [0u8; 1];
            while hlen < hdr.len() {
                match tls.read(&mut b) {
                    Ok(1) => {
                        hdr[hlen] = b[0];
                        hlen += 1;
                        if hlen >= 2 && hdr[hlen - 2] == b'\r' && hdr[hlen - 1] == b'\n' {
                            got_crlf = true;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if !got_crlf || hlen < 4 {
                close_tls_hop();
                return Err(FetchError::HttpError);
            }
            let status_major = hdr[0];
            let status_code =
                ((hdr[0].wrapping_sub(b'0')) as u16) * 10 + (hdr[1].wrapping_sub(b'0')) as u16;
            let meta = trim_ascii(&hdr[2..hlen - 2]);

            if status_major == b'3' {
                let mut next_u = Url::empty();
                let ok = cur_url.resolve_relative_into(meta, &mut next_u);
                close_tls_hop();
                if ok && next_u.scheme == Scheme::Gemini {
                    cur_url = next_u;
                    continue;
                }
                return Err(FetchError::HttpError);
            }

            *raw_len = 0;
            let mut raw_trunc = false;
            if status_major == b'2' {
                let is_gmi = !view_source
                    && (meta.is_empty()
                        || (meta.len() >= 11 && eq_ignore_ascii_case(&meta[..11], b"text/gemini")));
                render_gemtext(
                    tls,
                    is_gmi,
                    &cur_url,
                    doc,
                    storage,
                    raw_src,
                    raw_len,
                    &mut raw_trunc,
                );
            } else {
                doc.clear();
                doc.set_title(b"Gemini Status");
                let _ = doc.push_line(storage, &hdr[..hlen - 2]);
            }
            close_tls_hop();

            let mut res = FetchResult::new(cur_url, status_code, true);
            res.truncated = doc.truncated;
            res.raw_truncated = raw_trunc;
            if info_len > 0 {
                res.set_tls_info(&info[..info_len]);
            }
            return Ok(res);
        }
        Err(FetchError::TooManyRedirects)
    }
}

/// Checks `/root/.web86.pins` for `host:port <64-hex-sha256>`.
/// Returns `0` = matched existing pin, `1` = newly pinned (TOFU saved), `2` = MISMATCH!
#[inline(never)]
fn check_or_save_tofu_pin(host: &[u8], port: u16, sha: &[u8; 32]) -> u8 {
    let mut key = [0u8; 112];
    let mut klen = 0usize;
    append_bytes(&mut key, &mut klen, host);
    append_byte(&mut key, &mut klen, b':');
    append_u32(&mut key, &mut klen, port as u32);

    let mut hex_sha = [0u8; 64];
    hex_encode(sha, &mut hex_sha);

    let mut file_buf = [0u8; 2048];
    let mut flen = read_file_into(PINS_PATH, &mut file_buf);

    let mut pos = 0usize;
    while pos < flen {
        let mut end = pos;
        while end < flen && file_buf[end] != b'\n' {
            end += 1;
        }
        let line = trim_ascii(&file_buf[pos..end]);
        pos = if end < flen { end + 1 } else { flen };
        if line.len() > klen + 1
            && eq_ignore_ascii_case(&line[..klen], &key[..klen])
            && line[klen] == b' '
        {
            let stored = trim_ascii(&line[klen + 1..]);
            if stored.len() == 64 && eq_ignore_ascii_case(stored, &hex_sha) {
                return 0;
            }
            let _ = elks::write_all(2, b"web86: TLS TOFU MISMATCH for ");
            let _ = elks::write_all(2, &key[..klen]);
            let _ = elks::write_all(2, b"\n");
            return 2;
        }
    }

    if flen + klen + 66 <= file_buf.len() {
        if flen > 0 && file_buf[flen - 1] != b'\n' {
            file_buf[flen] = b'\n';
            flen += 1;
        }
        append_bytes(&mut file_buf, &mut flen, &key[..klen]);
        append_byte(&mut file_buf, &mut flen, b' ');
        append_bytes(&mut file_buf, &mut flen, &hex_sha);
        append_byte(&mut file_buf, &mut flen, b'\n');
        if let Ok(fd) = elks::open(PINS_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0o644) {
            let _ = elks::write_all(fd, &file_buf[..flen]);
            elks::close(fd);
        }
    }
    1
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn render_gemtext(
    tls: &mut Tls13Client<ElksNetStream>,
    is_gmi: bool,
    base_url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    raw_trunc: &mut bool,
) {
    doc.clear();
    let mut pre = !is_gmi;
    let mut line = [0u8; 160];
    let mut llen = 0usize;
    let mut buf = [0u8; 128];
    loop {
        let n = match tls.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        capture_raw(raw_src, raw_len, raw_trunc, &buf[..n]);
        for &b in &buf[..n] {
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                emit_gemtext_line(&line[..llen], is_gmi, &mut pre, base_url, doc, storage);
                llen = 0;
            } else if llen < line.len() {
                line[llen] = b;
                llen += 1;
            }
        }
    }
    if llen > 0 {
        emit_gemtext_line(&line[..llen], is_gmi, &mut pre, base_url, doc, storage);
    }
    if doc.title_len == 0 {
        let mut t = [0u8; 72];
        let tl = base_url.format(&mut t);
        doc.set_title(&t[..tl]);
    }
}

#[inline(never)]
fn emit_styled(
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    style: u8,
    pfx: &[u8],
    body: &[u8],
) {
    let mut out = [0u8; 88];
    let mut p = 0usize;
    append_byte(&mut out, &mut p, style);
    append_bytes(&mut out, &mut p, pfx);
    let take = body.len().min(78usize.saturating_sub(pfx.len()));
    append_bytes(&mut out, &mut p, &body[..take]);
    append_byte(&mut out, &mut p, STYLE_NORMAL);
    let _ = doc.push_line(storage, &out[..p]);
}

#[inline(never)]
fn emit_gemtext_line(
    raw: &[u8],
    is_gmi: bool,
    pre: &mut bool,
    base_url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
) {
    if is_gmi && raw.starts_with(b"```") {
        *pre = !*pre;
        return;
    }
    if *pre {
        emit_styled(doc, storage, STYLE_DIM, b"", raw);
        return;
    }
    if raw.starts_with(b"=>") {
        let rest = trim_ascii(&raw[2..]);
        let mut split = 0usize;
        while split < rest.len() && rest[split] != b' ' && rest[split] != b'\t' {
            split += 1;
        }
        let target = &rest[..split];
        let label = trim_ascii(&rest[split..]);
        let shown = if label.is_empty() { target } else { label };
        let mut resolved = Url::empty();
        let mut ubuf = [0u8; 224];
        let ulen = if base_url.resolve_relative_into(target, &mut resolved) {
            resolved.format(&mut ubuf)
        } else {
            let n = target.len().min(ubuf.len());
            ubuf[..n].copy_from_slice(&target[..n]);
            n
        };
        let mut out = [0u8; 92];
        let mut p = 0usize;
        append_bytes(&mut out, &mut p, b"-> ");
        append_byte(&mut out, &mut p, STYLE_LINK_START);
        append_byte(&mut out, &mut p, b'[');
        append_u32(&mut out, &mut p, (doc.link_count as u32) + 1);
        append_bytes(&mut out, &mut p, b"] ");
        let take = shown.len().min(68);
        append_bytes(&mut out, &mut p, &shown[..take]);
        append_byte(&mut out, &mut p, STYLE_LINK_END);
        if let Some(lidx) = doc.push_line(storage, &out[..p]) {
            let _ = doc.add_link(lidx, 3, (3 + take).min(79) as u8, &ubuf[..ulen]);
        }
        return;
    }
    if raw.starts_with(b"#") {
        let mut h = 0usize;
        while h < raw.len() && raw[h] == b'#' {
            h += 1;
        }
        let text = trim_ascii(&raw[h..]);
        if doc.title_len == 0 && !text.is_empty() {
            doc.set_title(text);
        }
        emit_styled(doc, storage, STYLE_HEADING, b"", text);
        return;
    }
    if raw.starts_with(b">") {
        emit_styled(doc, storage, STYLE_DIM, b"| ", trim_ascii(&raw[1..]));
        return;
    }
    let mut off = 0usize;
    loop {
        let end = (off + 78).min(raw.len());
        let _ = doc.push_line(storage, &raw[off..end]);
        off = end;
        if off >= raw.len() {
            break;
        }
    }
}

#[inline(never)]
fn hex_encode(src: &[u8], dst: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut p = 0usize;
    for &b in src {
        if p + 2 > dst.len() {
            break;
        }
        dst[p] = HEX[(b >> 4) as usize];
        dst[p + 1] = HEX[(b & 0x0F) as usize];
        p += 2;
    }
    p
}

#[inline(never)]
fn write_kv_line(pfx: &[u8], val: &[u8]) {
    let _ = elks::write_all(1, pfx);
    let _ = elks::write_all(1, val);
    let _ = elks::write_all(1, b"\n");
}

#[inline(never)]
fn format_tls_info(cn: &[u8], sha: &[u8; 32], tofu: u8, out: &mut [u8; 64]) -> usize {
    let mut p = 0usize;
    if !cn.is_empty() {
        append_bytes(out, &mut p, b"CN=");
        append_bytes(out, &mut p, &cn[..cn.len().min(30)]);
        append_byte(out, &mut p, b' ');
    }
    append_bytes(out, &mut p, b"SHA256:");
    p += hex_encode(&sha[..6], &mut out[p..]);
    append_bytes(out, &mut p, if tofu == 0 { b" [PIN]" } else { b" [NEW]" });
    p
}

#[inline(never)]
fn dump_document(state: &BrowserState, storage: &dyn PageStorage) {
    let mut line = [0u8; 256];
    let ulen = state.current_url.format(&mut line);
    write_kv_line(b"URL: ", &line[..ulen]);
    if state.is_tls {
        write_kv_line(
            b"TLS: 1.3 ",
            &state.tls_info[..(state.tls_info_len as usize).min(64)],
        );
    }
    if state.doc.title_len > 0 {
        write_kv_line(b"TITLE: ", state.doc.title());
    }
    let _ = elks::write_all(1, b"---\n");

    let mut clean = [0u8; 128];
    let mut row = 0usize;
    while row < state.doc.line_count as usize {
        let cp = state.doc.read_line_plain(storage, row, &mut clean[..127]);
        clean[cp] = b'\n';
        let _ = elks::write_all(1, &clean[..cp + 1]);
        row += 1;
    }

    if state.doc.link_count > 0 {
        let _ = elks::write_all(1, b"---\nLINKS:\n");
        let mut idx = 0usize;
        while idx < state.doc.link_count as usize {
            let mut lp = 0usize;
            append_byte(&mut line, &mut lp, b'[');
            append_u32(&mut line, &mut lp, (idx + 1) as u32);
            append_bytes(&mut line, &mut lp, b"] ");
            write_kv_line(&line[..lp], state.doc.link_url(idx));
            idx += 1;
        }
    }
}

fn main() {
    let mut dump_mode = false;
    let mut url_arg = [0u8; 224];
    let mut url_arg_len = 0usize;

    let argc = elks::argc();
    let mut i = 1usize;
    while i < argc {
        let mut abuf = [0u8; 224];
        if let Some(a) = elks::argv(i, &mut abuf) {
            if a == b"--dump" || a == b"-d" {
                dump_mode = true;
            } else if a == b"-h" || a == b"--help" {
                let _ = elks::write_all(
                    1,
                    b"Usage: web [--dump] [URL]\n\
                      Protocols: http:// https:// gemini:// (TLS 1.3) gopher:// file:// about:home\n",
                );
                elks::exit(0);
            } else if url_arg_len == 0 {
                let n = a.len().min(url_arg.len());
                url_arg[..n].copy_from_slice(&a[..n]);
                url_arg_len = n;
            }
        }
        i += 1;
    }

    let Some(mut storage) = FarPageStorage::alloc() else {
        let _ = elks::write_all(2, b"web86: out of ELKS far RAM\n");
        elks::exit(1);
    };

    let mut host = ElksHost::new();
    // SAFETY: single-threaded ELKS process; exclusive access in `main`.
    let state = unsafe { &mut *addr_of_mut!(STATE) };
    let raw_src = unsafe { &mut *addr_of_mut!(RAW_SRC) };

    let mut parsed_url = Url::empty();
    let start_url = if url_arg_len > 0 && Url::parse_into(&url_arg[..url_arg_len], &mut parsed_url)
    {
        Some(&parsed_url)
    } else {
        None
    };

    if dump_mode {
        let mut app = BrowserApp::new(state);
        let mut home = Url::empty();
        let target = match start_url {
            Some(u) => u,
            None => {
                let _ = Url::parse_into(b"about:home", &mut home);
                &home
            }
        };
        app.navigate(
            &mut host,
            &mut storage,
            raw_src,
            target,
            &HttpRequest::get(),
            false,
        );
        let rc = if state.status_len > 0 && state.doc.line_count == 0 {
            let _ = elks::write_all(2, &state.status_msg[..(state.status_len as usize).min(80)]);
            let _ = elks::write_all(2, b"\n");
            1
        } else {
            let s_ref = unsafe { &*addr_of!(STATE) };
            dump_document(s_ref, &storage);
            0
        };
        storage.free();
        elks::exit(rc);
    }

    // Interactive 80x25 ANSI TUI: switch stdin to raw mode and restore on exit.
    let orig_term: Option<Termios> = elks::tcgetattr(0).ok();
    if let Some(orig) = orig_term {
        let mut raw = orig;
        raw.make_tui_raw();
        let _ = elks::tcsetattr(0, &raw);
    }

    let mut app = BrowserApp::new(state);
    app.run(&mut host, &mut storage, raw_src, start_url);

    if let Some(orig) = orig_term {
        let _ = elks::tcsetattr(0, &orig);
    }
    storage.free();
}
