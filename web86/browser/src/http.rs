//! Compact streaming `#![no_std]` HTTP/1.1 client, session cookie jar, and chunked decoder.

use crate::url::{Scheme, Url};
use crate::util::{
    append_byte, append_bytes, append_u32, copy_lower_truncated, copy_truncated,
    eq_ignore_ascii_case, find_subslice_icase, hex_nibble, parse_u16_dec, parse_u32_dec,
    split_once_byte, trim_ascii,
};

pub const MAX_COOKIES: usize = 12;
pub const MAX_COOKIE_DOMAIN: usize = 64;
pub const MAX_COOKIE_NAME: usize = 32;
pub const MAX_COOKIE_VALUE: usize = 80;
pub const MAX_COOKIE_PATH: usize = 32;

pub trait NetStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Method {
    Get,
    Post,
}

impl Method {
    #[inline]
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Method::Get => b"GET",
            Method::Post => b"POST",
        }
    }
}

#[derive(Clone, Copy)]
struct Cookie {
    domain: [u8; MAX_COOKIE_DOMAIN],
    domain_len: u8,
    path: [u8; MAX_COOKIE_PATH],
    path_len: u8,
    name: [u8; MAX_COOKIE_NAME],
    name_len: u8,
    value: [u8; MAX_COOKIE_VALUE],
    value_len: u8,
    secure: bool,
    used: bool,
    stamp: u32,
}

impl Cookie {
    const fn empty() -> Self {
        Self {
            domain: [0; MAX_COOKIE_DOMAIN],
            domain_len: 0,
            path: [0; MAX_COOKIE_PATH],
            path_len: 0,
            name: [0; MAX_COOKIE_NAME],
            name_len: 0,
            value: [0; MAX_COOKIE_VALUE],
            value_len: 0,
            secure: false,
            used: false,
            stamp: 0,
        }
    }

    fn dom(&self) -> &[u8] {
        &self.domain[..(self.domain_len as usize).min(MAX_COOKIE_DOMAIN)]
    }
    fn path(&self) -> &[u8] {
        &self.path[..(self.path_len as usize).min(MAX_COOKIE_PATH)]
    }
    fn name(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(MAX_COOKIE_NAME)]
    }
    fn val(&self) -> &[u8] {
        &self.value[..(self.value_len as usize).min(MAX_COOKIE_VALUE)]
    }
}

/// Fixed-capacity session cookie jar (up to 12 cookies).
pub struct CookieJar {
    cookies: [Cookie; MAX_COOKIES],
    clock: u32,
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieJar {
    pub const fn new() -> Self {
        Self {
            cookies: [Cookie::empty(); MAX_COOKIES],
            clock: 0,
        }
    }

    pub fn clear(&mut self) {
        for c in &mut self.cookies {
            c.used = false;
        }
        self.clock = 0;
    }

    pub fn count(&self) -> usize {
        self.cookies.iter().filter(|c| c.used).count()
    }

    #[inline(never)]
    pub fn parse_set_cookie(&mut self, host: &[u8], header_val: &[u8]) {
        if host.is_empty() {
            return;
        }
        let (nv, attrs) = split_once_byte(header_val, b';');
        let (raw_name, raw_val) = split_once_byte(nv, b'=');
        if raw_name.len() == nv.len() {
            return;
        }
        let name = trim_ascii(raw_name);
        let value = trim_ascii(raw_val);
        if name.is_empty() || name.len() > MAX_COOKIE_NAME {
            return;
        }

        let mut domain = [0u8; MAX_COOKIE_DOMAIN];
        let mut dlen = copy_lower_truncated(&mut domain, host);
        let mut path = [0u8; MAX_COOKIE_PATH];
        path[0] = b'/';
        let mut plen = 1usize;
        let mut secure = false;
        let mut delete = false;

        for raw_attr in attrs.split(|&b| b == b';') {
            let attr = trim_ascii(raw_attr);
            if attr.is_empty() {
                continue;
            }
            let (k, v) = split_once_byte(attr, b'=');
            let k = trim_ascii(k);
            let mut v = trim_ascii(v);
            if eq_ignore_ascii_case(k, b"secure") {
                secure = true;
            } else if eq_ignore_ascii_case(k, b"domain") {
                if v.first() == Some(&b'.') {
                    v = &v[1..];
                }
                if !v.is_empty() && domain_matches(host, v) {
                    dlen = copy_lower_truncated(&mut domain, v);
                }
            } else if eq_ignore_ascii_case(k, b"path") && v.first() == Some(&b'/') {
                plen = copy_truncated(&mut path, v);
            } else if eq_ignore_ascii_case(k, b"max-age") && (v == b"0" || v.first() == Some(&b'-'))
            {
                delete = true;
            }
        }

        let dom = &domain[..dlen];
        let mut empty_slot: Option<usize> = None;
        let mut oldest_idx = 0;
        let mut oldest_stamp = u32::MAX;

        for (i, c) in self.cookies.iter_mut().enumerate() {
            if c.used && eq_ignore_ascii_case(c.dom(), dom) && c.name() == name {
                if delete {
                    c.used = false;
                    return;
                }
                self.clock = self.clock.wrapping_add(1);
                c.value_len = copy_truncated(&mut c.value, value) as u8;
                c.path_len = copy_truncated(&mut c.path, &path[..plen]) as u8;
                c.secure = secure;
                c.stamp = self.clock;
                return;
            }
            if !c.used {
                if empty_slot.is_none() {
                    empty_slot = Some(i);
                }
            } else if c.stamp < oldest_stamp {
                oldest_stamp = c.stamp;
                oldest_idx = i;
            }
        }
        if delete {
            return;
        }
        self.clock = self.clock.wrapping_add(1);
        let c = &mut self.cookies[empty_slot.unwrap_or(oldest_idx)];
        c.domain_len = copy_lower_truncated(&mut c.domain, dom) as u8;
        c.path_len = copy_truncated(&mut c.path, &path[..plen]) as u8;
        c.name_len = copy_truncated(&mut c.name, name) as u8;
        c.value_len = copy_truncated(&mut c.value, value) as u8;
        c.secure = secure;
        c.used = true;
        c.stamp = self.clock;
    }

    #[inline(never)]
    pub fn format_cookie_header(
        &self,
        host: &[u8],
        path: &[u8],
        is_https: bool,
        out: &mut [u8],
    ) -> usize {
        let mut pos = 0;
        for c in &self.cookies {
            if c.used
                && (!c.secure || is_https)
                && domain_matches(host, c.dom())
                && path_matches(path, c.path())
            {
                let sep = if pos > 0 { 2 } else { 0 };
                if pos + sep + c.name().len() + 1 + c.val().len() > out.len() {
                    break;
                }
                if pos > 0 {
                    append_bytes(out, &mut pos, b"; ");
                }
                append_bytes(out, &mut pos, c.name());
                append_byte(out, &mut pos, b'=');
                append_bytes(out, &mut pos, c.val());
            }
        }
        pos
    }
}

#[inline(never)]
fn domain_matches(host: &[u8], dom: &[u8]) -> bool {
    if dom.is_empty() || host.len() < dom.len() {
        return false;
    }
    let diff = host.len() - dom.len();
    (diff == 0 || host[diff - 1] == b'.') && eq_ignore_ascii_case(&host[diff..], dom)
}

fn path_matches(req: &[u8], cp: &[u8]) -> bool {
    cp.is_empty()
        || cp == b"/"
        || (req.starts_with(cp)
            && (req.len() == cp.len()
                || cp.last() == Some(&b'/')
                || matches!(req[cp.len()], b'/' | b'?')))
}

#[derive(Clone, Copy)]
pub struct HttpRequest<'a> {
    pub method: Method,
    pub content_type: Option<&'a [u8]>,
    pub body: Option<&'a [u8]>,
    pub accept_gzip: bool,
}

impl<'a> HttpRequest<'a> {
    pub const fn get() -> Self {
        Self {
            method: Method::Get,
            content_type: None,
            body: None,
            accept_gzip: false,
        }
    }
    pub const fn post(content_type: &'a [u8], body: &'a [u8]) -> Self {
        Self {
            method: Method::Post,
            content_type: Some(content_type),
            body: Some(body),
            accept_gzip: false,
        }
    }
}

pub struct HttpResponseHead {
    pub status: u16,
    pub location: [u8; 256],
    pub location_len: u16,
    pub content_type: [u8; 64],
    pub content_type_len: u8,
    pub chunked: bool,
    pub gzip: bool,
    pub content_len: Option<u32>,
}

impl Default for HttpResponseHead {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpResponseHead {
    pub const fn new() -> Self {
        Self {
            status: 0,
            location: [0; 256],
            location_len: 0,
            content_type: [0; 64],
            content_type_len: 0,
            chunked: false,
            gzip: false,
            content_len: None,
        }
    }
    pub fn location(&self) -> Option<&[u8]> {
        (self.location_len > 0).then(|| &self.location[..(self.location_len as usize).min(256)])
    }
    pub fn content_type(&self) -> &[u8] {
        &self.content_type[..(self.content_type_len as usize).min(64)]
    }
    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308) && self.location_len > 0
    }
    pub fn is_html(&self) -> bool {
        let ct = self.content_type();
        ct.is_empty()
            || find_subslice_icase(ct, b"text/html").is_some()
            || find_subslice_icase(ct, b"application/xhtml").is_some()
    }
}

struct DynStream<'a, S: NetStream + ?Sized>(&'a mut S);
impl<S: NetStream + ?Sized> NetStream for DynStream<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.0.read(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        self.0.write_all(buf)
    }
}

pub fn send_request<S: NetStream + ?Sized>(
    stream: &mut S,
    url: &Url,
    req: &HttpRequest<'_>,
    cookies: &CookieJar,
) -> Result<(), i32> {
    let mut d = DynStream(stream);
    send_request_dyn(&mut d, url, req, cookies)
}

#[inline(never)]
fn send_request_dyn(
    stream: &mut dyn NetStream,
    url: &Url,
    req: &HttpRequest<'_>,
    cookies: &CookieJar,
) -> Result<(), i32> {
    let mut buf = [0u8; 320];
    let mut pos = 0;
    let path = if url.path().is_empty() {
        b"/"
    } else {
        url.path()
    };

    append_bytes(&mut buf, &mut pos, req.method.as_bytes());
    append_byte(&mut buf, &mut pos, b' ');
    append_bytes(&mut buf, &mut pos, path);
    append_bytes(&mut buf, &mut pos, b" HTTP/1.1\r\nHost: ");
    append_bytes(&mut buf, &mut pos, url.host());
    if !url.is_default_port() && url.port != 0 {
        append_byte(&mut buf, &mut pos, b':');
        append_u32(&mut buf, &mut pos, url.port as u32);
    }
    append_bytes(&mut buf, &mut pos, b"\r\n");
    stream.write_all(&buf[..pos])?;

    stream.write_all(
        b"User-Agent: Web86/0.1 (ELKS 8086)\r\n\
          Accept: text/html, text/plain;q=0.9, */*;q=0.5\r\n\
          Connection: close\r\n",
    )?;
    stream.write_all(if req.accept_gzip {
        b"Accept-Encoding: gzip, identity\r\n"
    } else {
        b"Accept-Encoding: identity\r\n"
    })?;

    let clen =
        cookies.format_cookie_header(url.host(), path, url.scheme == Scheme::Https, &mut buf[8..]);
    if clen > 0 {
        buf[..8].copy_from_slice(b"Cookie: ");
        pos = 8 + clen;
        append_bytes(&mut buf, &mut pos, b"\r\n");
        stream.write_all(&buf[..pos])?;
    }

    if let Some(body) = req.body {
        pos = 0;
        append_bytes(&mut buf, &mut pos, b"Content-Type: ");
        append_bytes(
            &mut buf,
            &mut pos,
            req.content_type
                .unwrap_or(b"application/x-www-form-urlencoded"),
        );
        append_bytes(&mut buf, &mut pos, b"\r\nContent-Length: ");
        append_u32(&mut buf, &mut pos, body.len() as u32);
        append_bytes(&mut buf, &mut pos, b"\r\n");
        stream.write_all(&buf[..pos])?;
    }
    stream.write_all(b"\r\n")?;
    if let Some(body) = req.body {
        if !body.is_empty() {
            stream.write_all(body)?;
        }
    }
    Ok(())
}

pub fn read_response_head<S: NetStream + ?Sized>(
    stream: &mut S,
    host: &[u8],
    cookies: &mut CookieJar,
) -> Result<HttpResponseHead, i32> {
    let mut d = DynStream(stream);
    read_response_head_dyn(&mut d, host, cookies)
}

#[inline(never)]
fn read_response_head_dyn(
    stream: &mut dyn NetStream,
    host: &[u8],
    cookies: &mut CookieJar,
) -> Result<HttpResponseHead, i32> {
    let mut head = HttpResponseHead::new();
    let mut line = [0u8; 288];

    let n = read_header_line(stream, &mut line)?;
    if n == 0 {
        return Err(-10);
    }
    let after_sp = trim_ascii(split_once_byte(&line[..n], b' ').1);
    if after_sp.len() < 3 {
        return Err(-11);
    }
    head.status = parse_u16_dec(&after_sp[..3]).ok_or(-11)?;

    for _ in 0..128 {
        let n = read_header_line(stream, &mut line)?;
        if n == 0 {
            break;
        }
        let (raw_k, raw_v) = split_once_byte(&line[..n], b':');
        if raw_k.len() == n {
            continue;
        }
        let k = trim_ascii(raw_k);
        let v = trim_ascii(raw_v);
        if eq_ignore_ascii_case(k, b"location") {
            head.location_len = copy_truncated(&mut head.location, v) as u16;
        } else if eq_ignore_ascii_case(k, b"content-type") {
            head.content_type_len = copy_truncated(&mut head.content_type, v) as u8;
        } else if eq_ignore_ascii_case(k, b"transfer-encoding") {
            if find_subslice_icase(v, b"chunked").is_some() {
                head.chunked = true;
            }
        } else if eq_ignore_ascii_case(k, b"content-encoding") {
            if find_subslice_icase(v, b"gzip").is_some() {
                head.gzip = true;
            }
        } else if eq_ignore_ascii_case(k, b"content-length") {
            head.content_len = parse_u32_dec(v);
        } else if eq_ignore_ascii_case(k, b"set-cookie") {
            cookies.parse_set_cookie(host, v);
        }
    }
    Ok(head)
}

#[inline(never)]
fn read_byte(stream: &mut dyn NetStream) -> Result<Option<u8>, i32> {
    let mut b = [0u8; 1];
    Ok(if stream.read(&mut b)? == 0 {
        None
    } else {
        Some(b[0])
    })
}

#[inline(never)]
fn read_header_line(stream: &mut dyn NetStream, buf: &mut [u8]) -> Result<usize, i32> {
    let mut len = 0;
    for _ in 0..4096 {
        let Some(b) = read_byte(stream)? else { break };
        if b == b'\n' {
            break;
        }
        if b != b'\r' && len < buf.len() {
            buf[len] = b;
            len += 1;
        }
    }
    Ok(len)
}

#[inline(never)]
pub fn next_redirect_request(
    head: &HttpResponseHead,
    current_url: &Url,
    current_method: Method,
) -> Option<(Url, Method)> {
    if !head.is_redirect() {
        return None;
    }
    let next_url = current_url.resolve_relative(head.location()?)?;
    let next_method = if matches!(head.status, 307 | 308) {
        current_method
    } else {
        Method::Get
    };
    Some((next_url, next_method))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Size,
    SizeExt,
    Data,
    DataLf,
    Trailers,
    Done,
}

/// Streaming decoder for HTTP/1.1 `Transfer-Encoding: chunked`.
pub struct ChunkedReader {
    state: ChunkState,
    rem: u32,
    acc: u32,
    saw_digit: bool,
    empty_line: bool,
}

impl Default for ChunkedReader {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedReader {
    pub const fn new() -> Self {
        Self {
            state: ChunkState::Size,
            rem: 0,
            acc: 0,
            saw_digit: false,
            empty_line: true,
        }
    }

    pub const fn is_done(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    pub fn read<S: NetStream + ?Sized>(
        &mut self,
        stream: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i32> {
        let mut d = DynStream(stream);
        self.read_dyn(&mut d, out)
    }

    #[inline(never)]
    fn read_dyn(&mut self, stream: &mut dyn NetStream, out: &mut [u8]) -> Result<usize, i32> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match self.state {
                ChunkState::Done => return Ok(0),
                ChunkState::Data => {
                    let want = (self.rem as usize).min(out.len());
                    let n = stream.read(&mut out[..want])?;
                    if n == 0 {
                        self.state = ChunkState::Done;
                        return Ok(0);
                    }
                    self.rem -= n as u32;
                    if self.rem == 0 {
                        self.state = ChunkState::DataLf;
                    }
                    return Ok(n);
                }
                _ => {
                    let Some(b) = read_byte(stream)? else {
                        self.state = ChunkState::Done;
                        return Ok(0);
                    };
                    match self.state {
                        ChunkState::DataLf => {
                            if b == b'\n' {
                                self.state = ChunkState::Size;
                                self.acc = 0;
                                self.saw_digit = false;
                            } else if b != b'\r' {
                                return Err(-20);
                            }
                        }
                        ChunkState::Size => {
                            if let Some(d) = hex_nibble(b) {
                                self.acc = self
                                    .acc
                                    .checked_mul(16)
                                    .and_then(|v| v.checked_add(d as u32))
                                    .ok_or(-22)?;
                                self.saw_digit = true;
                            } else if b == b'\n' {
                                if self.saw_digit {
                                    self.finish_size();
                                }
                            } else if matches!(b, b';' | b' ' | b'\t' | b'\r') {
                                if self.saw_digit {
                                    self.state = ChunkState::SizeExt;
                                }
                            } else {
                                return Err(-23);
                            }
                        }
                        ChunkState::SizeExt => {
                            if b == b'\n' {
                                self.finish_size();
                            }
                        }
                        ChunkState::Trailers => {
                            if b == b'\n' {
                                if self.empty_line {
                                    self.state = ChunkState::Done;
                                    return Ok(0);
                                }
                                self.empty_line = true;
                            } else if b != b'\r' {
                                self.empty_line = false;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn finish_size(&mut self) {
        if self.acc == 0 {
            self.state = ChunkState::Trailers;
            self.empty_line = true;
        } else {
            self.rem = self.acc;
            self.state = ChunkState::Data;
        }
    }
}
