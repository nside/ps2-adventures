#![no_std]
#![no_main]

//! Live networked IBM MCGA Mode `13h` (320x200x256) telemetry dashboard for ELKS Linux-8086.
//!
//! Combines `wasm86_sdk::elks::TcpStream` (ELKS `INT 80h` BSD TCP sockets) with direct
//! MCGA graphics (`wasm86_sdk::gfx::Mcga13h`) on real-mode 16-bit Intel 8086 hardware.
//!
//! Usage on ELKS:
//!   `dash86 [HOST_IP] [PORT] [--path /metrics] [--once] [--demo]`

use wasm86_sdk::elks::{self, TcpStream, O_RDONLY};
use wasm86_sdk::gfx::{
    draw_circle, draw_line, draw_rect, draw_text_5x7, fill_circle, fill_rect, DrawTarget, Mcga13h,
};
use wasm86_sdk::{elks_entry, video};

elks_entry!(main);

// Custom 16-color retro-IBM MCGA palette indices.
const C_BG: u8 = 0;
const C_PANEL: u8 = 1;
const C_BORDER: u8 = 2;
const C_HDR: u8 = 3;
const C_GRID: u8 = 4;
const C_WHITE: u8 = 5;
const C_ICE: u8 = 6;
const C_CYAN: u8 = 7;
const C_GREEN: u8 = 8;
const C_AMBER: u8 = 9;
const C_RED: u8 = 10;
const C_MAGENTA: u8 = 11;
const C_DIM: u8 = 12;
const C_TRACK: u8 = 13;
const C_IBM: u8 = 14;
const C_AREA: u8 = 15;

const PALETTE: [(u8, u8, u8); 16] = [
    (2, 4, 10),   // 0  midnight navy background
    (5, 9, 18),   // 1  panel fill
    (13, 22, 38), // 2  panel border
    (7, 17, 34),  // 3  header bar
    (9, 14, 26),  // 4  gridline
    (62, 63, 63), // 5  white
    (40, 51, 61), // 6  ice blue
    (14, 57, 63), // 7  cyan
    (14, 58, 30), // 8  green
    (63, 45, 12), // 9  amber
    (63, 18, 22), // 10 red
    (54, 24, 63), // 11 magenta
    (24, 32, 45), // 12 dim steel
    (3, 6, 13),   // 13 gauge track
    (8, 26, 56),  // 14 IBM blue badge
    (7, 26, 34),  // 15 sparkline area fill
];

const HIST_LEN: usize = 24;

struct Metrics {
    host: [u8; 24],
    host_len: usize,
    up: [u8; 20],
    up_len: usize,
    clock: [u8; 10],
    clock_len: usize,
    msg: [u8; 20],
    msg_len: usize,
    cpu: u8,
    mem: u8,
    net: u8,
    temp: u8,
    hist: [u8; HIST_LEN],
    hist_len: usize,
    online: bool,
    fetches: u16,
}

impl Metrics {
    fn demo() -> Self {
        let mut m = Self {
            host: [0; 24],
            host_len: 0,
            up: [0; 20],
            up_len: 0,
            clock: [0; 10],
            clock_len: 0,
            msg: [0; 20],
            msg_len: 0,
            cpu: 42,
            mem: 64,
            net: 31,
            temp: 48,
            hist: [
                18, 24, 22, 30, 35, 28, 41, 46, 44, 52, 58, 51, 47, 39, 43, 49, 61, 67, 59, 53, 48, 44, 40,
                42,
            ],
            hist_len: HIST_LEN,
            online: false,
            fetches: 0,
        };
        set_field(&mut m.host, &mut m.host_len, b"ps2-model25");
        set_field(&mut m.up, &mut m.up_len, b"0d 00:42");
        set_field(&mut m.clock, &mut m.clock_len, b"12:00:00");
        set_field(&mut m.msg, &mut m.msg_len, b"DEMO MODE");
        m
    }
}

fn set_field(dst: &mut [u8], len: &mut usize, src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    *len = n;
}

fn as_ascii(buf: &[u8], len: usize) -> &str {
    // SAFETY: sanitized to printable ASCII on write or statically ASCII.
    core::str::from_utf8(&buf[..len]).unwrap_or("?")
}

fn sanitize_copy(dst: &mut [u8], len: &mut usize, src: &[u8]) {
    let mut n = 0usize;
    for &b in src {
        if n >= dst.len() {
            break;
        }
        if (0x20..=0x7E).contains(&b) {
            dst[n] = b;
            n += 1;
        }
    }
    *len = n;
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut n = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(n)
}

fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut part = 0usize;
    let mut val = 0u16;
    let mut digits = 0usize;
    for &b in s {
        if b == b'.' {
            if digits == 0 || part >= 3 || val > 255 {
                return None;
            }
            out[part] = val as u8;
            part += 1;
            val = 0;
            digits = 0;
        } else if b.is_ascii_digit() {
            val = val * 10 + (b - b'0') as u16;
            digits += 1;
            if digits > 3 || val > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if part != 3 || digits == 0 || val > 255 {
        return None;
    }
    out[3] = val as u8;
    Some(out)
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn find_default_gateway() -> [u8; 4] {
    let mut ebuf = [0u8; 32];
    if let Some(ip) = elks::getenv(b"GATEWAY", &mut ebuf).and_then(parse_ipv4) {
        return ip;
    }
    if let Ok(fd) = elks::open(b"/bootopts", O_RDONLY, 0) {
        let mut buf = [0u8; 512];
        let n = elks::read(fd, &mut buf).unwrap_or(0);
        elks::close(fd);
        let mut pos = 0usize;
        while pos < n {
            let mut end = pos;
            while end < n && buf[end] != b'\n' {
                end += 1;
            }
            let line = trim_ws(&buf[pos..end]);
            pos = if end < n { end + 1 } else { n };
            if line.len() > 8 && &line[..8] == b"GATEWAY=" {
                if let Some(ip) = parse_ipv4(&line[8..]) {
                    return ip;
                }
            }
        }
    }
    [10, 0, 2, 2]
}

fn fmt_u32(mut v: u32, out: &mut [u8], pos: &mut usize) {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }
    while n > 0 && *pos < out.len() {
        n -= 1;
        out[*pos] = tmp[n];
        *pos += 1;
    }
}

fn fmt_bytes(src: &[u8], out: &mut [u8], pos: &mut usize) {
    for &b in src {
        if *pos >= out.len() {
            break;
        }
        out[*pos] = b;
        *pos += 1;
    }
}

fn fmt_ip_port(ip: [u8; 4], port: u16, out: &mut [u8]) -> usize {
    let mut p = 0usize;
    for (idx, &oct) in ip.iter().enumerate() {
        if idx > 0 {
            fmt_bytes(b".", out, &mut p);
        }
        fmt_u32(oct as u32, out, &mut p);
    }
    fmt_bytes(b":", out, &mut p);
    fmt_u32(port as u32, out, &mut p);
    p
}

#[inline(never)]
fn parse_metrics_body(body: &[u8], m: &mut Metrics) -> bool {
    let mut got_any = false;
    let mut pos = 0usize;
    while pos < body.len() {
        let mut end = pos;
        while end < body.len() && body[end] != b'\n' {
            end += 1;
        }
        let line = trim_ws(&body[pos..end]);
        pos = if end < body.len() { end + 1 } else { body.len() };
        if let Some(eq) = line.iter().position(|&b| b == b'=') {
            let key = trim_ws(&line[..eq]);
            let val = trim_ws(&line[eq + 1..]);
            match key {
                b"host" => {
                    sanitize_copy(&mut m.host, &mut m.host_len, val);
                    got_any = true;
                }
                b"up" => {
                    sanitize_copy(&mut m.up, &mut m.up_len, val);
                    got_any = true;
                }
                b"clock" => {
                    sanitize_copy(&mut m.clock, &mut m.clock_len, val);
                    got_any = true;
                }
                b"msg" => {
                    sanitize_copy(&mut m.msg, &mut m.msg_len, val);
                    got_any = true;
                }
                b"cpu" => {
                    if let Some(v) = parse_u32(val) {
                        m.cpu = v.min(100) as u8;
                        got_any = true;
                    }
                }
                b"mem" => {
                    if let Some(v) = parse_u32(val) {
                        m.mem = v.min(100) as u8;
                        got_any = true;
                    }
                }
                b"net" => {
                    if let Some(v) = parse_u32(val) {
                        m.net = v.min(100) as u8;
                        got_any = true;
                    }
                }
                b"temp" => {
                    if let Some(v) = parse_u32(val) {
                        m.temp = v.min(100) as u8;
                        got_any = true;
                    }
                }
                b"hist" => {
                    let mut cnt = 0usize;
                    let mut cur = 0usize;
                    while cur < val.len() && cnt < HIST_LEN {
                        let mut comma = cur;
                        while comma < val.len() && val[comma] != b',' {
                            comma += 1;
                        }
                        if let Some(v) = parse_u32(trim_ws(&val[cur..comma])) {
                            m.hist[cnt] = v.min(100) as u8;
                            cnt += 1;
                        }
                        cur = if comma < val.len() { comma + 1 } else { val.len() };
                    }
                    if cnt > 0 {
                        m.hist_len = cnt;
                        got_any = true;
                    }
                }
                _ => {}
            }
        }
    }
    got_any
}

#[inline(never)]
fn fetch_metrics(ip: [u8; 4], port: u16, path: &[u8], m: &mut Metrics) -> bool {
    let Ok(mut tcp) = TcpStream::connect(ip, port) else {
        m.online = false;
        set_field(&mut m.msg, &mut m.msg_len, b"TCP CONNECT ERR");
        return false;
    };

    let mut req = [0u8; 160];
    let mut rlen = 0usize;
    fmt_bytes(b"GET ", &mut req, &mut rlen);
    fmt_bytes(path, &mut req, &mut rlen);
    fmt_bytes(b" HTTP/1.0\r\nHost: ", &mut req, &mut rlen);
    let mut hp = [0u8; 24];
    let hplen = fmt_ip_port(ip, port, &mut hp);
    fmt_bytes(&hp[..hplen], &mut req, &mut rlen);
    fmt_bytes(b"\r\nUser-Agent: dash86/0.1\r\nConnection: close\r\n\r\n", &mut req, &mut rlen);

    if tcp.write_all(&req[..rlen]).is_err() {
        m.online = false;
        set_field(&mut m.msg, &mut m.msg_len, b"TCP WRITE ERR");
        return false;
    }

    let mut resp = [0u8; 1024];
    let mut total = 0usize;
    while total < resp.len() {
        match tcp.read(&mut resp[total..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n,
        }
    }

    // Locate HTTP header/body boundary (`\r\n\r\n` or `\n\n`).
    let mut body_start = 0usize;
    let mut i = 0usize;
    while i + 3 < total {
        if &resp[i..i + 4] == b"\r\n\r\n" {
            body_start = i + 4;
            break;
        }
        i += 1;
    }
    if body_start == 0 {
        i = 0;
        while i + 1 < total {
            if &resp[i..i + 2] == b"\n\n" {
                body_start = i + 2;
                break;
            }
            i += 1;
        }
    }

    if parse_metrics_body(&resp[body_start..total], m) {
        m.online = true;
        m.fetches = m.fetches.wrapping_add(1);
        true
    } else {
        m.online = false;
        set_field(&mut m.msg, &mut m.msg_len, b"BAD PAYLOAD");
        false
    }
}

fn load_color(pct: u8, normal: u8) -> u8 {
    if pct >= 85 {
        C_RED
    } else if pct >= 65 {
        C_AMBER
    } else {
        normal
    }
}

fn draw_gauge(mcga: &mut Mcga13h, y: i32, label: &str, pct: u8, suffix: u8, base_col: u8) {
    draw_text_5x7(mcga, 12, y, label, C_ICE, None);
    fill_rect(mcga, 34, y, 88, 7, C_TRACK);
    draw_rect(mcga, 34, y, 88, 7, C_BORDER);
    let fill_w = ((pct as i32) * 86) / 100;
    if fill_w > 0 {
        let col = load_color(pct, base_col);
        fill_rect(mcga, 35, y + 1, fill_w, 5, col);
    }
    let mut vbuf = [0u8; 6];
    let mut p = 0usize;
    if pct < 100 {
        fmt_bytes(b" ", &mut vbuf, &mut p);
    }
    if pct < 10 {
        fmt_bytes(b" ", &mut vbuf, &mut p);
    }
    fmt_u32(pct as u32, &mut vbuf, &mut p);
    fmt_bytes(&[suffix], &mut vbuf, &mut p);
    draw_text_5x7(mcga, 126, y, as_ascii(&vbuf, p), C_WHITE, None);
}

// 17-step dial needle vectors (radius 13) sweeping from -135 deg (0%) to +135 deg (100%).
const DIAL_DX: [i8; 17] = [-9, -11, -13, -13, -12, -10, -7, -4, 0, 4, 7, 10, 12, 13, 13, 11, 9];
const DIAL_DY: [i8; 17] = [9, 6, 3, -1, -5, -8, -11, -12, -13, -12, -11, -8, -5, -1, 3, 6, 9];

#[inline(never)]
fn render_dashboard(mcga: &mut Mcga13h, m: &Metrics, ip: [u8; 4], port: u16) {
    mcga.clear(C_BG);

    // Top header bar.
    fill_rect(mcga, 0, 0, 320, 17, C_HDR);
    mcga.draw_hline(0, 319, 17, C_BORDER);
    fill_rect(mcga, 4, 3, 24, 11, C_IBM);
    draw_text_5x7(mcga, 7, 5, "IBM", C_WHITE, None);
    draw_text_5x7(mcga, 34, 5, "DASH86 ELKS MCGA", C_WHITE, None);
    fill_circle(mcga, 254, 8, 3, if m.online { C_GREEN } else { C_AMBER });
    draw_text_5x7(mcga, 264, 5, as_ascii(&m.clock, m.clock_len), C_CYAN, None);

    // Left panel: SYSTEM TELEMETRY.
    fill_rect(mcga, 6, 22, 152, 90, C_PANEL);
    draw_rect(mcga, 6, 22, 152, 90, C_BORDER);
    fill_rect(mcga, 7, 23, 150, 11, C_HDR);
    draw_text_5x7(mcga, 12, 25, "SYSTEM TELEMETRY", C_CYAN, None);

    draw_text_5x7(mcga, 12, 38, "HOST:", C_DIM, None);
    draw_text_5x7(mcga, 44, 38, as_ascii(&m.host, m.host_len.min(18)), C_WHITE, None);
    draw_text_5x7(mcga, 12, 48, "UP  :", C_DIM, None);
    draw_text_5x7(mcga, 44, 48, as_ascii(&m.up, m.up_len.min(18)), C_ICE, None);

    draw_gauge(mcga, 61, "CPU", m.cpu, b'%', C_GREEN);
    draw_gauge(mcga, 74, "MEM", m.mem, b'%', C_MAGENTA);
    draw_gauge(mcga, 87, "NET", m.net, b'%', C_CYAN);
    draw_gauge(mcga, 100, "TMP", m.temp, b'C', C_GREEN);

    // Right panel: 8086 NODE & LINK + analog CPU dial.
    fill_rect(mcga, 162, 22, 152, 90, C_PANEL);
    draw_rect(mcga, 162, 22, 152, 90, C_BORDER);
    fill_rect(mcga, 163, 23, 150, 11, C_HDR);
    draw_text_5x7(mcga, 168, 25, "8086 NODE & LINK", C_CYAN, None);

    let mut peer_buf = [0u8; 24];
    let peer_len = fmt_ip_port(ip, port, &mut peer_buf);
    draw_text_5x7(mcga, 168, 38, "PEER:", C_DIM, None);
    draw_text_5x7(mcga, 200, 38, as_ascii(&peer_buf, peer_len.min(18)), C_WHITE, None);
    draw_text_5x7(mcga, 168, 48, "MODE:", C_DIM, None);
    draw_text_5x7(mcga, 200, 48, "MCGA 320x200x256", C_ICE, None);
    draw_text_5x7(mcga, 168, 58, "LINK:", C_DIM, None);
    draw_text_5x7(
        mcga,
        200,
        58,
        as_ascii(&m.msg, m.msg_len.min(18)),
        if m.online { C_GREEN } else { C_AMBER },
        None,
    );

    draw_text_5x7(mcga, 168, 74, "CPU : 8086 8MHz", C_ICE, None);
    draw_text_5x7(mcga, 168, 85, "OS  : ELKS 8086", C_ICE, None);
    let mut fbuf = [0u8; 16];
    let mut fp = 0usize;
    fmt_bytes(b"SYNC: #", &mut fbuf, &mut fp);
    fmt_u32(m.fetches as u32, &mut fbuf, &mut fp);
    draw_text_5x7(mcga, 168, 96, as_ascii(&fbuf, fp), C_CYAN, None);

    // Analog CPU load dial centered at (288, 90), radius 17.
    let cx = 288;
    let cy = 90;
    fill_circle(mcga, cx, cy, 17, C_TRACK);
    draw_circle(mcga, cx, cy, 17, C_BORDER);
    let idx = (((m.cpu as usize) * 16) / 100).min(16);
    let ncol = load_color(m.cpu, C_GREEN);
    draw_line(mcga, cx, cy, cx + DIAL_DX[idx] as i32, cy + DIAL_DY[idx] as i32, ncol);
    fill_circle(mcga, cx, cy, 2, C_WHITE);

    // Bottom panel: CPU HISTORY sparkline chart.
    fill_rect(mcga, 6, 117, 308, 68, C_PANEL);
    draw_rect(mcga, 6, 117, 308, 68, C_BORDER);
    fill_rect(mcga, 7, 118, 306, 11, C_HDR);
    draw_text_5x7(mcga, 12, 120, "CPU HISTORY (24 SAMPLES)", C_CYAN, None);

    let mut peak = 0u8;
    let mut sum = 0u32;
    for &v in &m.hist[..m.hist_len] {
        if v > peak {
            peak = v;
        }
        sum += v as u32;
    }
    let avg = if m.hist_len > 0 { (sum / m.hist_len as u32) as u8 } else { 0 };
    let mut sbuf = [0u8; 24];
    let mut sp = 0usize;
    fmt_bytes(b"PK:", &mut sbuf, &mut sp);
    fmt_u32(peak as u32, &mut sbuf, &mut sp);
    fmt_bytes(b"% AV:", &mut sbuf, &mut sp);
    fmt_u32(avg as u32, &mut sbuf, &mut sp);
    fmt_bytes(b"%", &mut sbuf, &mut sp);
    draw_text_5x7(mcga, 214, 120, as_ascii(&sbuf, sp), C_AMBER, None);

    // Plot area: x = 34..306 (w = 272), y = 132..179 (h = 47).
    fill_rect(mcga, 34, 132, 272, 48, C_TRACK);
    draw_rect(mcga, 34, 132, 272, 48, C_BORDER);
    draw_text_5x7(mcga, 10, 132, "100", C_DIM, None);
    draw_text_5x7(mcga, 16, 152, "50", C_DIM, None);
    draw_text_5x7(mcga, 22, 172, "0", C_DIM, None);
    mcga.draw_hline(35, 304, 144, C_GRID);
    mcga.draw_hline(35, 304, 156, C_GRID);
    mcga.draw_hline(35, 304, 168, C_GRID);

    if m.hist_len > 1 {
        let mut prev_x = 0i32;
        let mut prev_y = 0i32;
        for (i, &v) in m.hist[..m.hist_len].iter().enumerate() {
            let px = 38 + ((i as i32) * 264) / ((m.hist_len - 1) as i32);
            let py = 178 - ((v as i32) * 44) / 100;
            if py < 178 {
                draw_line(mcga, px, py + 1, px, 178, C_AREA);
            }
            if i > 0 {
                draw_line(mcga, prev_x, prev_y, px, py, C_CYAN);
            }
            let pcol = if v == peak && peak > 0 { C_AMBER } else { C_WHITE };
            mcga.draw_pixel(px, py, pcol);
            mcga.draw_pixel(px + 1, py, pcol);
            prev_x = px;
            prev_y = py;
        }
    }

    // Footer status bar.
    fill_rect(mcga, 0, 188, 320, 12, C_HDR);
    mcga.draw_hline(0, 319, 188, C_BORDER);
    draw_text_5x7(mcga, 6, 191, "[R] REFRESH [Q] QUIT", C_ICE, None);
    draw_text_5x7(mcga, 156, 191, "TCP ", C_DIM, None);
    draw_text_5x7(
        mcga,
        180,
        191,
        as_ascii(&peer_buf, peer_len.min(22)),
        if m.online { C_GREEN } else { C_AMBER },
        None,
    );
}

fn load_palette() {
    for (i, &(r, g, b)) in PALETTE.iter().enumerate() {
        video::set_palette(i as u8, r, g, b);
    }
}

fn main() {
    let mut ip = find_default_gateway();
    let mut port = 8080u16;
    let mut path = [0u8; 64];
    let mut path_len = 8usize;
    path[..8].copy_from_slice(b"/metrics");
    let mut once = false;
    let mut demo = false;
    let mut positional = 0usize;

    let argc = elks::argc();
    let mut i = 1usize;
    while i < argc {
        let mut abuf = [0u8; 64];
        if let Some(a) = elks::argv(i, &mut abuf) {
            if a == b"-h" || a == b"--help" {
                let _ = elks::write_all(
                    1,
                    b"Usage: dash86 [HOST_IP] [PORT] [--path /metrics] [--once] [--demo]\n",
                );
                elks::exit(0);
            } else if a == b"--once" {
                once = true;
            } else if a == b"--demo" {
                demo = true;
            } else if a == b"--path" && i + 1 < argc {
                i += 1;
                let mut pbuf = [0u8; 64];
                if let Some(v) = elks::argv(i, &mut pbuf) {
                    set_field(&mut path, &mut path_len, v);
                }
            } else if positional == 0 {
                if let Some(parsed) = parse_ipv4(a) {
                    ip = parsed;
                }
                positional += 1;
            } else if positional == 1 {
                if let Some(p) = parse_u32(a) {
                    port = p.min(65535) as u16;
                }
                positional += 1;
            }
        }
        i += 1;
    }

    let mut metrics = Metrics::demo();
    if !demo {
        fetch_metrics(ip, port, &path[..path_len], &mut metrics);
    }

    let mut mcga = Mcga13h::enter();
    load_palette();
    render_dashboard(&mut mcga, &metrics, ip, port);

    if once {
        elks::exit(0);
    }

    // Interactive console key loop over ELKS stdin (raw termios): 'r' refreshes, 'q'/ESC quits.
    let saved_tty = elks::tcgetattr(0).ok();
    if let Some(mut raw) = saved_tty {
        raw.c_lflag &= !(0o000002 | 0o000010); // !ICANON & !ECHO
        let _ = elks::tcsetattr(0, &raw);
    }

    loop {
        let mut key = [0u8; 1];
        match elks::read(0, &mut key) {
            Ok(0) | Err(_) => break,
            Ok(_) => match key[0] {
                b'q' | b'Q' | 0x1B => break,
                b'r' | b'R' | b' ' => {
                    if !demo {
                        fetch_metrics(ip, port, &path[..path_len], &mut metrics);
                    }
                    render_dashboard(&mut mcga, &metrics, ip, port);
                }
                _ => {}
            },
        }
    }

    if let Some(ref orig) = saved_tty {
        let _ = elks::tcsetattr(0, orig);
    }
    video::enter_text_mode();
}
