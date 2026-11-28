//! Compact interactive 80x25 browser state machine, history, bookmarks, `about:home`,
//! `BrowserHost` trait, and unified HTTP/Gopher stream fetch helpers.

use crate::dns::DnsCache;
use crate::gopher::{gopher_request_selector, GopherRenderer};
use crate::html::{Document, HtmlRenderer, InputKind, PageStorage, PlainTextRenderer};
use crate::http::{
    read_response_head, send_request, ChunkedReader, CookieJar, HttpRequest, HttpResponseHead,
    Method, NetStream,
};
use crate::tui::{
    render_screen, AnsiKeyDecoder, FocusItem, Key, PromptKind, RenderContext, TERM_COLS,
    VIEWPORT_ROWS,
};
use crate::url::{Scheme, Url};
use crate::util::{
    append_byte, append_bytes, append_u32, copy_truncated, eq_ignore_ascii_case,
    find_subslice_icase, split_once_byte, trim_ascii,
};

pub const HISTORY_CAP: usize = 16;
pub const MAX_HISTORY_URL: usize = 224;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum FetchError {
    DnsFailed,
    ConnectFailed,
    TlsFailed,
    HttpError,
    TooManyRedirects,
    UnsupportedScheme,
    IoError(i32),
}

impl FetchError {
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            FetchError::DnsFailed => b"Error: DNS failed",
            FetchError::ConnectFailed => b"Error: TCP connect failed",
            FetchError::TlsFailed => b"Error: TLS failed",
            FetchError::HttpError => b"Error: HTTP error",
            FetchError::TooManyRedirects => b"Error: Too many redirects",
            FetchError::UnsupportedScheme => b"Error: Unsupported scheme",
            FetchError::IoError(_) => b"Error: I/O error",
        }
    }
}

pub struct FetchResult {
    pub final_url: Url,
    pub status: u16,
    pub is_tls: bool,
    pub truncated: bool,
    pub raw_truncated: bool,
    pub tls_info: [u8; 64],
    pub tls_info_len: u8,
}

impl FetchResult {
    pub fn new(final_url: Url, status: u16, is_tls: bool) -> Self {
        Self {
            final_url,
            status,
            is_tls,
            truncated: false,
            raw_truncated: false,
            tls_info: [0; 64],
            tls_info_len: 0,
        }
    }

    pub fn set_tls_info(&mut self, info: &[u8]) {
        self.tls_info_len = copy_truncated(&mut self.tls_info, info) as u8;
    }
}

pub trait BrowserHost {
    fn write_term(&mut self, bytes: &[u8]);
    fn read_term_byte(&mut self) -> Option<u8>;

    #[allow(clippy::too_many_arguments)]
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
    ) -> Result<FetchResult, FetchError>;

    fn load_bookmarks(&mut self, buf: &mut [u8]) -> usize;
    fn save_bookmarks(&mut self, data: &[u8]) -> bool;
    fn save_file(&mut self, path: &[u8], data: &[u8]) -> bool;
}

struct DynNet<'a, S: NetStream + ?Sized>(&'a mut S);
impl<S: NetStream + ?Sized> NetStream for DynNet<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.0.read(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.0.write_all(buf)
    }
}

enum RenderMode {
    Html,
    Plain,
    Gopher,
}

/// Drains a stream into `doc` + `storage` + `raw_src` with <= 1 KB stack frames.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn drain_stream(
    stream: &mut dyn NetStream,
    is_chunked: bool,
    remaining: Option<u32>,
    mode: RenderMode,
    url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
) -> Result<bool, FetchError> {
    *raw_len = 0;
    let mut raw_trunc = false;
    match mode {
        RenderMode::Html => drain_html(
            stream,
            is_chunked,
            remaining,
            url,
            doc,
            storage,
            raw_src,
            raw_len,
            &mut raw_trunc,
        )?,
        RenderMode::Plain => drain_plain(
            stream,
            is_chunked,
            remaining,
            url,
            doc,
            storage,
            raw_src,
            raw_len,
            &mut raw_trunc,
        )?,
        RenderMode::Gopher => drain_gopher(
            stream,
            is_chunked,
            remaining,
            url,
            doc,
            storage,
            raw_src,
            raw_len,
            &mut raw_trunc,
        )?,
    }
    Ok(raw_trunc)
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn read_stream_chunks(
    stream: &mut dyn NetStream,
    is_chunked: bool,
    mut remaining: Option<u32>,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    raw_trunc: &mut bool,
    on_bytes: &mut dyn FnMut(&[u8]),
) -> Result<(), FetchError> {
    let mut chunked = ChunkedReader::new();
    let mut buf = [0u8; 128];
    loop {
        let n = if is_chunked {
            chunked
                .read(stream, &mut buf)
                .map_err(FetchError::IoError)?
        } else if let Some(rem) = &mut remaining {
            if *rem == 0 {
                0
            } else {
                let want = (*rem as usize).min(buf.len());
                let k = stream.read(&mut buf[..want]).map_err(FetchError::IoError)?;
                *rem = rem.saturating_sub(k as u32);
                k
            }
        } else {
            stream.read(&mut buf).map_err(FetchError::IoError)?
        };
        if n == 0 {
            return Ok(());
        }
        capture_raw(raw_src, raw_len, raw_trunc, &buf[..n]);
        on_bytes(&buf[..n]);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn drain_html(
    stream: &mut dyn NetStream,
    is_chunked: bool,
    remaining: Option<u32>,
    url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    raw_trunc: &mut bool,
) -> Result<(), FetchError> {
    let mut r = HtmlRenderer::new(doc, storage, url);
    read_stream_chunks(
        stream,
        is_chunked,
        remaining,
        raw_src,
        raw_len,
        raw_trunc,
        &mut |b| r.feed(b),
    )?;
    r.finish();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn drain_plain(
    stream: &mut dyn NetStream,
    is_chunked: bool,
    remaining: Option<u32>,
    url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    raw_trunc: &mut bool,
) -> Result<(), FetchError> {
    let mut title = [0u8; 72];
    let tlen = url.format(&mut title);
    let mut r = PlainTextRenderer::new(doc, storage, &title[..tlen]);
    read_stream_chunks(
        stream,
        is_chunked,
        remaining,
        raw_src,
        raw_len,
        raw_trunc,
        &mut |b| r.feed(b),
    )?;
    r.finish();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn drain_gopher(
    stream: &mut dyn NetStream,
    is_chunked: bool,
    remaining: Option<u32>,
    url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    raw_trunc: &mut bool,
) -> Result<(), FetchError> {
    let mut title = [0u8; 72];
    let tlen = url.format(&mut title);
    let mut r = GopherRenderer::new(doc, storage, &title[..tlen]);
    read_stream_chunks(
        stream,
        is_chunked,
        remaining,
        raw_src,
        raw_len,
        raw_trunc,
        &mut |b| r.feed(b),
    )?;
    r.finish();
    Ok(())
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

#[allow(clippy::too_many_arguments)]
pub fn fetch_http_over_stream<S: NetStream + ?Sized>(
    stream: &mut S,
    url: &Url,
    req: &HttpRequest<'_>,
    cookies: &mut CookieJar,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    view_source: bool,
) -> Result<(HttpResponseHead, bool), FetchError> {
    let mut d = DynNet(stream);
    send_request(&mut d, url, req, cookies).map_err(FetchError::IoError)?;
    let head =
        read_response_head(&mut d, url.host(), cookies).map_err(|_| FetchError::HttpError)?;
    if head.is_redirect() {
        return Ok((head, false));
    }
    let mode = if !view_source && head.is_html() {
        RenderMode::Html
    } else {
        RenderMode::Plain
    };
    let rt = drain_stream(
        &mut d,
        head.chunked,
        head.content_len,
        mode,
        url,
        doc,
        storage,
        raw_src,
        raw_len,
    )?;
    Ok((head, rt))
}

#[allow(clippy::too_many_arguments)]
pub fn fetch_gopher_over_stream<S: NetStream + ?Sized>(
    stream: &mut S,
    url: &Url,
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    raw_src: &mut [u8],
    raw_len: &mut usize,
    view_source: bool,
) -> Result<bool, FetchError> {
    let mut d = DynNet(stream);
    let mut sel = [0u8; 200];
    let (item_type, slen) = gopher_request_selector(url, &mut sel);
    d.write_all(&sel[..slen]).map_err(FetchError::IoError)?;
    let mode = if view_source {
        RenderMode::Plain
    } else if item_type == b'1' || item_type == b'7' {
        RenderMode::Gopher
    } else if item_type == b'h' {
        RenderMode::Html
    } else {
        RenderMode::Plain
    };
    drain_stream(
        &mut d, false, None, mode, url, doc, storage, raw_src, raw_len,
    )
}

#[derive(Clone, Copy)]
struct HistoryEntry {
    url: [u8; MAX_HISTORY_URL],
    url_len: u8,
    scroll: u16,
    focus: FocusItem,
}

impl HistoryEntry {
    const fn empty() -> Self {
        Self {
            url: [0; MAX_HISTORY_URL],
            url_len: 0,
            scroll: 0,
            focus: FocusItem::None,
        }
    }
}

pub struct History {
    entries: [HistoryEntry; HISTORY_CAP],
    len: u8,
    cursor: u8,
}

impl Default for History {
    fn default() -> Self {
        Self::new()
    }
}

impl History {
    pub const fn new() -> Self {
        Self {
            entries: [HistoryEntry::empty(); HISTORY_CAP],
            len: 0,
            cursor: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
        self.cursor = 0;
    }

    pub fn update_current_view(&mut self, scroll: u16, focus: FocusItem) {
        if self.len > 0 {
            let e = &mut self.entries[(self.cursor as usize).min(HISTORY_CAP - 1)];
            e.scroll = scroll;
            e.focus = focus;
        }
    }

    #[inline(never)]
    pub fn push(&mut self, url_bytes: &[u8]) {
        if self.len > 0 {
            self.len = self.cursor + 1;
        }
        if (self.len as usize) >= HISTORY_CAP {
            for i in 1..HISTORY_CAP {
                self.entries[i - 1] = self.entries[i];
            }
            self.len = (HISTORY_CAP - 1) as u8;
        }
        let idx = self.len as usize;
        self.entries[idx].url_len = copy_truncated(&mut self.entries[idx].url, url_bytes) as u8;
        self.entries[idx].scroll = 0;
        self.entries[idx].focus = FocusItem::None;
        self.cursor = idx as u8;
        self.len += 1;
    }

    pub fn step(&mut self, forward: bool) -> Option<(&[u8], u16, FocusItem)> {
        if self.len == 0 {
            return None;
        }
        if forward {
            if (self.cursor as usize) + 1 >= self.len as usize {
                return None;
            }
            self.cursor += 1;
        } else {
            if self.cursor == 0 {
                return None;
            }
            self.cursor -= 1;
        }
        let e = &self.entries[self.cursor as usize];
        Some((
            &e.url[..(e.url_len as usize).min(MAX_HISTORY_URL)],
            e.scroll,
            e.focus,
        ))
    }
}

/// Caller-owned browser state (~17.5 KB, all-zero `const fn new()` so it lives in `.bss`).
pub struct BrowserState {
    pub doc: Document,
    pub cookies: CookieJar,
    pub dns_cache: DnsCache,
    pub history: History,
    pub current_url: Url,
    pub scroll: u16,
    pub focus: FocusItem,
    pub is_tls: bool,
    pub view_source: bool,
    pub raw_len: usize,
    pub raw_truncated: bool,
    pub tls_info: [u8; 64],
    pub tls_info_len: u8,
    pub status_msg: [u8; 80],
    pub status_len: u8,
    pub search_query: [u8; 48],
    pub search_len: u8,
    pub prompt_kind: PromptKind,
    pub prompt_buf: [u8; 192],
    pub prompt_len: u8,
    pub jump_num: u16,
    pub jump_digits: u8,
    pub key_decoder: AnsiKeyDecoder,
    pub running: bool,
}

impl Default for BrowserState {
    fn default() -> Self {
        Self::new()
    }
}

impl BrowserState {
    pub const fn new() -> Self {
        Self {
            doc: Document::new(),
            cookies: CookieJar::new(),
            dns_cache: DnsCache::new(),
            history: History::new(),
            current_url: Url::empty(),
            scroll: 0,
            focus: FocusItem::None,
            is_tls: false,
            view_source: false,
            raw_len: 0,
            raw_truncated: false,
            tls_info: [0; 64],
            tls_info_len: 0,
            status_msg: [0; 80],
            status_len: 0,
            search_query: [0; 48],
            search_len: 0,
            prompt_kind: PromptKind::None,
            prompt_buf: [0; 192],
            prompt_len: 0,
            jump_num: 0,
            jump_digits: 0,
            key_decoder: AnsiKeyDecoder::new(),
            running: false,
        }
    }

    pub fn set_status(&mut self, msg: &[u8]) {
        self.status_len = copy_truncated(&mut self.status_msg, msg) as u8;
    }

    pub fn clear_status(&mut self) {
        self.status_len = 0;
    }
}

const ABOUT_HOME_HTML: &[u8] = b"\
<html><head><title>Web86 - 8086 Web Browser</title></head><body>\
<h1>Web86 for ELKS 8086</h1>\
<p>16-bit web browser: HTTP/1.1, TLS 1.3, Gopher, HTML forms.</p>\
<form action=\"http://frogfind.com/\" method=\"GET\">\
Search: <input type=\"search\" name=\"q\" value=\"\"> \
<input type=\"submit\" value=\"Search\"></form>\
<h2>Links</h2><ul>\
<li><a href=\"http://info.cern.ch/\">CERN First Website (HTTP)</a></li>\
<li><a href=\"http://frogfind.com/\">FrogFind Search (HTTP)</a></li>\
<li><a href=\"http://68k.news/\">68k.news (HTTP)</a></li>\
<li><a href=\"https://lite.duckduckgo.com/lite/\">DuckDuckGo Lite (HTTPS)</a></li>\
<li><a href=\"https://text.npr.org/\">NPR Text News (HTTPS)</a></li>\
<li><a href=\"https://en.wikipedia.org/wiki/Intel_8086\">Wikipedia: Intel 8086 (HTTPS)</a></li>\
<li><a href=\"gopher://gopher.floodgap.com/1/\">Floodgap Gopher</a></li>\
<li><a href=\"about:bookmarks\">Saved Bookmarks</a></li></ul>\
<h2>Keys</h2><p>j/k/Arrows/PgUp/PgDn:Scroll | Tab/n/p:Links | Enter/#N:Open | \
g:Go | b/f:Hist | r:Reload | /:Find N:Next | m/a:Bmk | \\:Src | d:Save | h:Home | q:Quit</p>\
</body></html>";

pub struct BrowserApp<'a> {
    pub state: &'a mut BrowserState,
}

impl<'a> BrowserApp<'a> {
    pub fn new(state: &'a mut BrowserState) -> Self {
        Self { state }
    }

    #[inline(never)]
    pub fn run(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        start_url: Option<&Url>,
    ) {
        self.state.running = true;
        if let Some(u) = start_url {
            self.navigate(host, storage, raw_src, u, &HttpRequest::get(), true);
        } else {
            self.navigate_str(host, storage, raw_src, b"about:home", true);
        }
        host.write_term(b"\x1b[2J\x1b[H");
        while self.state.running {
            self.render(host, storage);
            let key = loop {
                match host.read_term_byte() {
                    Some(b) => {
                        if let Some(k) = self.state.key_decoder.feed(b) {
                            break Some(k);
                        }
                    }
                    None => break self.state.key_decoder.flush_esc(),
                }
            };
            let Some(k) = key else { break };
            if !self.handle_key(host, storage, raw_src, k) {
                break;
            }
        }
        host.write_term(b"\x1b[0m\x1b[25;1H\r\n");
    }

    #[inline(never)]
    pub fn render(&self, host: &mut dyn BrowserHost, storage: &dyn PageStorage) {
        let mut ubuf = [0u8; 224];
        let ulen = self.state.current_url.format(&mut ubuf);
        let ctx = RenderContext {
            scroll: self.state.scroll,
            focus: self.state.focus,
            is_tls: self.state.is_tls,
            view_source: self.state.view_source,
            current_url: &ubuf[..ulen],
            status_msg: &self.state.status_msg[..(self.state.status_len as usize).min(80)],
            tls_info: &self.state.tls_info[..(self.state.tls_info_len as usize).min(64)],
            search_query: &self.state.search_query[..(self.state.search_len as usize).min(48)],
            prompt_kind: self.state.prompt_kind,
            prompt_buf: &self.state.prompt_buf[..(self.state.prompt_len as usize).min(192)],
            jump_num: self.state.jump_num,
            jump_digits: self.state.jump_digits,
        };
        let mut emit = |bytes: &[u8]| host.write_term(bytes);
        render_screen(&mut emit, &self.state.doc, storage, &ctx);
    }

    #[inline(never)]
    fn navigate_str(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        s: &[u8],
        push_history: bool,
    ) {
        let mut u = Url::empty();
        if Url::parse_into(s, &mut u) {
            self.navigate(
                host,
                storage,
                raw_src,
                &u,
                &HttpRequest::get(),
                push_history,
            );
        } else if !trim_ascii(s).is_empty() {
            self.state.set_status(b"Invalid URL");
        }
    }

    #[inline(never)]
    pub fn navigate(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        url: &Url,
        req: &HttpRequest<'_>,
        push_history: bool,
    ) {
        if push_history {
            self.state
                .history
                .update_current_view(self.state.scroll, self.state.focus);
        }
        self.state.clear_status();
        self.state.jump_num = 0;
        self.state.jump_digits = 0;

        if url.scheme == Scheme::About {
            self.render_about_page(host, storage, raw_src, url);
            self.state.current_url = url.clone();
            self.state.is_tls = false;
            self.state.tls_info_len = 0;
            self.state.scroll = 0;
            self.state.focus = next_focus_item(&self.state.doc, FocusItem::None, true);
        } else {
            self.state.set_status(b"Loading...");
            let mut raw_len = 0;
            match host.open_and_fetch(
                url,
                req,
                &mut self.state.cookies,
                &mut self.state.doc,
                storage,
                raw_src,
                &mut raw_len,
                self.state.view_source,
            ) {
                Ok(res) => {
                    self.state.current_url = res.final_url;
                    self.state.is_tls =
                        res.is_tls || self.state.current_url.scheme == Scheme::Https;
                    self.state.raw_len = raw_len;
                    self.state.raw_truncated = res.raw_truncated;
                    self.state.tls_info_len = copy_truncated(
                        &mut self.state.tls_info,
                        &res.tls_info[..(res.tls_info_len as usize).min(64)],
                    ) as u8;
                    self.state.scroll = 0;
                    self.state.focus = next_focus_item(&self.state.doc, FocusItem::None, true);
                    if res.truncated || self.state.doc.truncated {
                        self.state.set_status(b"Page truncated");
                    } else if res.status >= 400 {
                        let mut msg = [0u8; 16];
                        let mut p = 0;
                        append_bytes(&mut msg, &mut p, b"HTTP ");
                        append_u32(&mut msg, &mut p, res.status as u32);
                        self.state.set_status(&msg[..p]);
                    } else {
                        self.state.clear_status();
                    }
                }
                Err(err) => {
                    self.state.set_status(err.as_bytes());
                    return;
                }
            }
        }
        if push_history {
            let mut ubuf = [0u8; MAX_HISTORY_URL];
            let ulen = self.state.current_url.format(&mut ubuf);
            self.state.history.push(&ubuf[..ulen]);
        }
    }

    #[inline(never)]
    fn render_about_page(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        url: &Url,
    ) {
        self.state.raw_len = 0;
        self.state.raw_truncated = false;
        if eq_ignore_ascii_case(url.path(), b"bookmarks") {
            let mut bbuf = [0u8; 512];
            let blen = host.load_bookmarks(&mut bbuf);
            if self.state.view_source {
                capture_raw(
                    raw_src,
                    &mut self.state.raw_len,
                    &mut self.state.raw_truncated,
                    &bbuf[..blen],
                );
                render_plain_buf(&mut self.state.doc, storage, b"Bookmarks", &bbuf[..blen]);
            } else {
                render_bookmarks_html(&mut self.state.doc, storage, url, &bbuf[..blen]);
            }
            return;
        }
        capture_raw(
            raw_src,
            &mut self.state.raw_len,
            &mut self.state.raw_truncated,
            ABOUT_HOME_HTML,
        );
        if self.state.view_source {
            render_plain_buf(&mut self.state.doc, storage, b"about:home", ABOUT_HOME_HTML);
        } else {
            render_html_buf(&mut self.state.doc, storage, url, ABOUT_HOME_HTML);
        }
    }

    #[inline(never)]
    pub fn handle_key(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        key: Key,
    ) -> bool {
        if self.state.prompt_kind != PromptKind::None {
            self.handle_prompt_key(host, storage, raw_src, key);
            return true;
        }
        if let Key::Char(c) = key {
            if c.is_ascii_digit() {
                if self.state.jump_digits < 3 {
                    self.state.jump_num = self
                        .state
                        .jump_num
                        .saturating_mul(10)
                        .saturating_add((c - b'0') as u16);
                    self.state.jump_digits += 1;
                }
                return true;
            }
        }
        if self.state.jump_digits > 0 {
            let n = self.state.jump_num;
            if key == Key::Backspace {
                self.state.jump_num /= 10;
                self.state.jump_digits -= 1;
                return true;
            }
            self.state.jump_num = 0;
            self.state.jump_digits = 0;
            if key == Key::Esc {
                return true;
            }
            if key == Key::Enter {
                if n >= 1 && (n as usize) <= self.state.doc.link_count as usize {
                    let li = (n - 1) as u8;
                    self.state.focus = FocusItem::Link(li);
                    let mut ubuf = [0u8; 224];
                    let ulen = copy_truncated(&mut ubuf, self.state.doc.link_url(li as usize));
                    self.navigate_str(host, storage, raw_src, &ubuf[..ulen], true);
                } else {
                    self.state.set_status(b"No such link");
                }
                return true;
            }
        }

        self.state.clear_status();
        let max_scroll = self
            .state
            .doc
            .line_count
            .saturating_sub(VIEWPORT_ROWS as u16);
        let page = (VIEWPORT_ROWS - 2) as u16;

        match key {
            Key::Char(b'q' | b'Q') => {
                self.state.running = false;
                return false;
            }
            Key::Up | Key::Char(b'k') => self.state.scroll = self.state.scroll.saturating_sub(1),
            Key::Down | Key::Char(b'j') => {
                self.state.scroll = self.state.scroll.saturating_add(1).min(max_scroll);
            }
            Key::PageUp | Key::Char(b'-') => {
                self.state.scroll = self.state.scroll.saturating_sub(page);
            }
            Key::PageDown | Key::Char(b' ') => {
                self.state.scroll = self.state.scroll.saturating_add(page).min(max_scroll);
            }
            Key::Tab | Key::Char(b'n') => self.cycle_focus(true),
            Key::BackTab | Key::Char(b'p') => self.cycle_focus(false),
            Key::Enter => self.activate_focus(host, storage, raw_src),
            Key::Char(b'g' | b'G') => self.open_prompt(PromptKind::GoUrl, b""),
            Key::Char(b'b') | Key::Backspace | Key::Left => {
                self.go_history(host, storage, raw_src, false);
            }
            Key::Char(b'f') | Key::Right => self.go_history(host, storage, raw_src, true),
            Key::Char(b'r' | b'R') => {
                let u = self.state.current_url.clone();
                self.navigate(host, storage, raw_src, &u, &HttpRequest::get(), false);
            }
            Key::Char(b'/') => self.open_prompt(PromptKind::Find, b""),
            Key::Char(b'N') => {
                if self.state.search_len > 0 {
                    self.run_search(storage, self.state.scroll as usize + 1);
                }
            }
            Key::Char(b'm' | b'M') => {
                self.navigate_str(host, storage, raw_src, b"about:bookmarks", true);
            }
            Key::Char(b'a' | b'A') => self.add_bookmark(host),
            Key::Char(b'\\') => self.toggle_view_source(host, storage, raw_src),
            Key::Char(b'd' | b'D') => self.open_prompt(PromptKind::SaveFile, b"page.txt"),
            Key::Char(b'h' | b'?') => {
                self.navigate_str(host, storage, raw_src, b"about:home", true);
            }
            Key::Esc => self.state.search_len = 0,
            _ => {}
        }
        true
    }

    fn open_prompt(&mut self, kind: PromptKind, initial: &[u8]) {
        self.state.prompt_kind = kind;
        self.state.prompt_len = copy_truncated(&mut self.state.prompt_buf, initial) as u8;
    }

    #[inline(never)]
    fn handle_prompt_key(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        key: Key,
    ) {
        match key {
            Key::Esc => {
                self.state.prompt_kind = PromptKind::None;
                self.state.prompt_len = 0;
            }
            Key::Backspace => self.state.prompt_len = self.state.prompt_len.saturating_sub(1),
            Key::Char(c) => {
                if (self.state.prompt_len as usize) < self.state.prompt_buf.len() {
                    self.state.prompt_buf[self.state.prompt_len as usize] = c;
                    self.state.prompt_len += 1;
                }
            }
            Key::Enter => {
                let kind = self.state.prompt_kind;
                let mut val = [0u8; 192];
                let vlen = copy_truncated(
                    &mut val,
                    &self.state.prompt_buf[..(self.state.prompt_len as usize).min(192)],
                );
                self.state.prompt_kind = PromptKind::None;
                self.state.prompt_len = 0;
                match kind {
                    PromptKind::GoUrl => {
                        self.navigate_str(host, storage, raw_src, &val[..vlen], true);
                    }
                    PromptKind::Find => {
                        self.state.search_len =
                            copy_truncated(&mut self.state.search_query, &val[..vlen]) as u8;
                        if self.state.search_len > 0 {
                            self.run_search(storage, self.state.scroll as usize);
                        }
                    }
                    PromptKind::SaveFile => {
                        let p = trim_ascii(&val[..vlen]);
                        if !p.is_empty() {
                            self.save_current_page(host, storage, raw_src, p);
                        }
                    }
                    PromptKind::EditInput(ii)
                        if (ii as usize) < self.state.doc.input_count as usize =>
                    {
                        let idx = ii as usize;
                        self.state.doc.inputs[idx].set_value(&val[..vlen]);
                        let fi = self.state.doc.inputs[idx].form_idx;
                        let has_sub = (0..self.state.doc.input_count as usize).any(|i| {
                            let inp = &self.state.doc.inputs[i];
                            inp.form_idx == fi && inp.kind == InputKind::Submit
                        });
                        if !has_sub {
                            self.submit_form(host, storage, raw_src, fi as usize, None);
                        } else {
                            self.state.set_status(b"Updated (Tab to Submit)");
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn cycle_focus(&mut self, forward: bool) {
        let next = next_focus_item(&self.state.doc, self.state.focus, forward);
        self.state.focus = next;
        if let Some(k) = focus_sort_key(&self.state.doc, next) {
            let line = (k >> 16) as u16;
            let vp = VIEWPORT_ROWS as u16;
            if line < self.state.scroll {
                self.state.scroll = line;
            } else if line >= self.state.scroll.saturating_add(vp) {
                self.state.scroll = line.saturating_sub(vp - 1);
            }
        }
    }

    #[inline(never)]
    fn activate_focus(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
    ) {
        match self.state.focus {
            FocusItem::Link(li) => {
                let mut ubuf = [0u8; 224];
                let ulen = copy_truncated(&mut ubuf, self.state.doc.link_url(li as usize));
                if ulen > 0 {
                    self.navigate_str(host, storage, raw_src, &ubuf[..ulen], true);
                }
            }
            FocusItem::Input(ii) if (ii as usize) < self.state.doc.input_count as usize => {
                let idx = ii as usize;
                let (kind, fi) = (
                    self.state.doc.inputs[idx].kind,
                    self.state.doc.inputs[idx].form_idx as usize,
                );
                match kind {
                    InputKind::Checkbox => self.state.doc.toggle_checkbox(idx),
                    InputKind::Radio => self.state.doc.select_radio(idx),
                    InputKind::Select => self.state.doc.cycle_select(idx),
                    InputKind::Submit => self.submit_form(host, storage, raw_src, fi, Some(idx)),
                    InputKind::Hidden => {}
                    _ => {
                        let mut cur = [0u8; 64];
                        let n = copy_truncated(&mut cur, self.state.doc.inputs[idx].value());
                        self.open_prompt(PromptKind::EditInput(ii), &cur[..n]);
                    }
                }
            }
            _ => {}
        }
    }

    #[inline(never)]
    fn submit_form(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        form_idx: usize,
        submit_idx: Option<usize>,
    ) {
        let mut target = Url::empty();
        let mut body = [0u8; 256];
        let Some((method, blen)) = self.state.doc.build_form_submission(
            form_idx,
            submit_idx,
            &self.state.current_url,
            &mut target,
            &mut body,
        ) else {
            self.state.set_status(b"Form error");
            return;
        };
        let req = match method {
            Method::Get => HttpRequest::get(),
            Method::Post => HttpRequest::post(b"application/x-www-form-urlencoded", &body[..blen]),
        };
        self.navigate(host, storage, raw_src, &target, &req, true);
    }

    #[inline(never)]
    fn go_history(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
        forward: bool,
    ) {
        self.state
            .history
            .update_current_view(self.state.scroll, self.state.focus);
        let Some((u, sc, fo)) = self.state.history.step(forward) else {
            self.state.set_status(b"History boundary");
            return;
        };
        let mut tmp = [0u8; MAX_HISTORY_URL];
        let n = copy_truncated(&mut tmp, u);
        self.navigate_str(host, storage, raw_src, &tmp[..n], false);
        self.state.scroll = sc.min(
            self.state
                .doc
                .line_count
                .saturating_sub(VIEWPORT_ROWS as u16),
        );
        if focus_sort_key(&self.state.doc, fo).is_some() {
            self.state.focus = fo;
        }
    }

    #[inline(never)]
    fn run_search(&mut self, storage: &dyn PageStorage, start_line: usize) {
        let total = self.state.doc.line_count as usize;
        let ql = (self.state.search_len as usize).min(48);
        if total == 0 || ql == 0 {
            return;
        }
        let mut q = [0u8; 48];
        q[..ql].copy_from_slice(&self.state.search_query[..ql]);
        let mut plain = [0u8; TERM_COLS];
        for off in 0..total {
            let li = (start_line + off) % total;
            let plen = self.state.doc.read_line_plain(storage, li, &mut plain);
            if find_subslice_icase(&plain[..plen], &q[..ql]).is_some() {
                self.state.scroll = (li as u16).min(
                    self.state
                        .doc
                        .line_count
                        .saturating_sub(VIEWPORT_ROWS as u16),
                );
                let mut msg = [0u8; 24];
                let mut p = 0;
                append_bytes(&mut msg, &mut p, b"Found at line ");
                append_u32(&mut msg, &mut p, li as u32 + 1);
                self.state.set_status(&msg[..p]);
                return;
            }
        }
        self.state.set_status(b"Not found");
    }

    #[inline(never)]
    fn add_bookmark(&mut self, host: &mut dyn BrowserHost) {
        if self.state.current_url.scheme == Scheme::About {
            return;
        }
        let mut buf = [0u8; 512];
        let mut pos = host.load_bookmarks(&mut buf);
        if pos > 0 && buf[pos - 1] != b'\n' {
            append_byte(&mut buf, &mut pos, b'\n');
        }
        let mut ubuf = [0u8; 224];
        let ulen = self.state.current_url.format(&mut ubuf);
        let title = if self.state.doc.title_len > 0 {
            self.state.doc.title()
        } else {
            &ubuf[..ulen]
        };
        append_bytes(&mut buf, &mut pos, title);
        append_byte(&mut buf, &mut pos, b'\t');
        append_bytes(&mut buf, &mut pos, &ubuf[..ulen]);
        append_byte(&mut buf, &mut pos, b'\n');
        self.state.set_status(if host.save_bookmarks(&buf[..pos]) {
            b"Bookmarked"
        } else {
            b"Save failed"
        });
    }

    #[inline(never)]
    fn toggle_view_source(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &mut dyn PageStorage,
        raw_src: &mut [u8],
    ) {
        self.state.view_source = !self.state.view_source;
        let scheme = self.state.current_url.scheme;
        if scheme == Scheme::About {
            let u = self.state.current_url.clone();
            self.render_about_page(host, storage, raw_src, &u);
            self.state.scroll = 0;
            self.state.focus = next_focus_item(&self.state.doc, FocusItem::None, true);
        } else if !self.state.raw_truncated && self.state.raw_len > 0 {
            let n = self.state.raw_len.min(raw_src.len());
            let mut title = [0u8; 72];
            let tlen = self.state.current_url.format(&mut title);
            if self.state.view_source {
                render_plain_buf(&mut self.state.doc, storage, &title[..tlen], &raw_src[..n]);
            } else if scheme == Scheme::Gopher {
                render_gopher_buf(&mut self.state.doc, storage, &title[..tlen], &raw_src[..n]);
            } else {
                render_html_buf(
                    &mut self.state.doc,
                    storage,
                    &self.state.current_url,
                    &raw_src[..n],
                );
            }
            self.state.scroll = 0;
            self.state.focus = next_focus_item(&self.state.doc, FocusItem::None, true);
        } else {
            let u = self.state.current_url.clone();
            self.navigate(host, storage, raw_src, &u, &HttpRequest::get(), false);
        }
    }

    #[inline(never)]
    fn save_current_page(
        &mut self,
        host: &mut dyn BrowserHost,
        storage: &dyn PageStorage,
        raw_src: &mut [u8],
        path: &[u8],
    ) {
        let ok = if self.state.raw_len > 0 && self.state.raw_len <= raw_src.len() {
            host.save_file(path, &raw_src[..self.state.raw_len])
        } else {
            let mut fallback = [0u8; 512];
            let dst = if !raw_src.is_empty() {
                raw_src
            } else {
                &mut fallback[..]
            };
            let mut pos = 0;
            let mut line = [0u8; TERM_COLS];
            for l in 0..self.state.doc.line_count as usize {
                if pos >= dst.len() {
                    break;
                }
                let n = self.state.doc.read_line_plain(storage, l, &mut line);
                append_bytes(dst, &mut pos, &line[..n]);
                append_byte(dst, &mut pos, b'\n');
            }
            host.save_file(path, &dst[..pos])
        };
        self.state
            .set_status(if ok { b"Page saved" } else { b"Save failed" });
    }
}

#[inline(never)]
fn render_html_buf(doc: &mut Document, storage: &mut dyn PageStorage, url: &Url, data: &[u8]) {
    let mut r = HtmlRenderer::new(doc, storage, url);
    r.feed(data);
    r.finish();
}

#[inline(never)]
fn render_plain_buf(doc: &mut Document, storage: &mut dyn PageStorage, title: &[u8], data: &[u8]) {
    let mut r = PlainTextRenderer::new(doc, storage, title);
    r.feed(data);
    r.finish();
}

#[inline(never)]
fn render_gopher_buf(doc: &mut Document, storage: &mut dyn PageStorage, title: &[u8], data: &[u8]) {
    let mut r = GopherRenderer::new(doc, storage, title);
    r.feed(data);
    r.finish();
}

#[inline(never)]
fn render_bookmarks_html(
    doc: &mut Document,
    storage: &mut dyn PageStorage,
    url: &Url,
    data: &[u8],
) {
    let mut r = HtmlRenderer::new(doc, storage, url);
    r.feed(b"<html><head><title>Web86 Bookmarks</title></head><body><h1>Bookmarks</h1>");
    if data.is_empty() {
        r.feed(b"<p>No bookmarks yet. Press <b>a</b> to add.</p>");
    } else {
        r.feed(b"<ul>");
        for line in data.split(|&b| b == b'\n') {
            let line = trim_ascii(line);
            if line.is_empty() {
                continue;
            }
            let (t, h) = split_once_byte(line, b'\t');
            let (title, href) = if h.is_empty() {
                (line, line)
            } else {
                (trim_ascii(t), trim_ascii(h))
            };
            r.feed(b"<li><a href=\"");
            r.feed(href);
            r.feed(b"\">");
            r.feed(if title.is_empty() { href } else { title });
            r.feed(b"</a></li>");
        }
        r.feed(b"</ul>");
    }
    r.feed(b"<p><a href=\"about:home\">Home</a></p></body></html>");
    r.finish();
}

#[inline(never)]
fn focus_sort_key(doc: &Document, item: FocusItem) -> Option<u32> {
    match item {
        FocusItem::Link(i) if (i as usize) < doc.link_count as usize => {
            let l = &doc.links[i as usize];
            Some(((l.line_idx as u32) << 16) | ((l.col_start as u32) << 8) | i as u32)
        }
        FocusItem::Input(i)
            if (i as usize) < doc.input_count as usize && doc.inputs[i as usize].is_visible() =>
        {
            let inp = &doc.inputs[i as usize];
            Some(((inp.line_idx as u32) << 16) | ((inp.col_start as u32) << 8) | 0x80 | i as u32)
        }
        _ => None,
    }
}

#[inline(never)]
fn next_focus_item(doc: &Document, current: FocusItem, forward: bool) -> FocusItem {
    let cur = focus_sort_key(doc, current);
    let (mut best_k, mut best) = (if forward { u32::MAX } else { 0 }, FocusItem::None);
    let (mut wrap_k, mut wrap) = (best_k, FocusItem::None);
    let nl = doc.link_count as usize;
    for n in 0..nl + doc.input_count as usize {
        let item = if n < nl {
            FocusItem::Link(n as u8)
        } else {
            FocusItem::Input((n - nl) as u8)
        };
        let Some(k) = focus_sort_key(doc, item) else {
            continue;
        };
        let better_wrap = wrap == FocusItem::None || if forward { k < wrap_k } else { k > wrap_k };
        if better_wrap {
            wrap_k = k;
            wrap = item;
        }
        if let Some(ck) = cur {
            let after = if forward { k > ck } else { k < ck };
            let better = best == FocusItem::None || if forward { k < best_k } else { k > best_k };
            if after && better {
                best_k = k;
                best = item;
            }
        }
    }
    if best != FocusItem::None {
        best
    } else {
        wrap
    }
}
