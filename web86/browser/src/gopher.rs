//! Compact streaming RFC 1436 Gopher menu parser & renderer.

use crate::html::{
    Document, InputKind, PageStorage, STYLE_BOLD, STYLE_FORM_FIELD, STYLE_LINK_END,
    STYLE_LINK_START, STYLE_NORMAL, VIEW_COLS,
};
use crate::http::Method;
use crate::url::Url;
use crate::util::{
    append_byte, append_bytes, append_u32, copy_truncated, parse_u16_dec, split_once_byte,
    starts_with_ignore_ascii_case, trim_ascii,
};

#[inline(never)]
pub fn gopher_request_selector(url: &Url, out: &mut [u8]) -> (u8, usize) {
    let p = url.path();
    let (item_type, sel) = if p.len() >= 2 && p[0] == b'/' {
        (p[1], &p[2..])
    } else {
        (b'1', &[][..])
    };
    let mut pos = 0;
    let mut i = 0;
    while i < sel.len() && pos + 2 < out.len() {
        if sel[i..].starts_with(b"%09") {
            append_byte(out, &mut pos, b'\t');
            i += 3;
        } else {
            append_byte(out, &mut pos, sel[i]);
            i += 1;
        }
    }
    append_bytes(out, &mut pos, b"\r\n");
    (item_type, pos)
}

pub struct GopherRenderer<'a, S: PageStorage + ?Sized> {
    doc: &'a mut Document,
    storage: &'a mut S,
    line_buf: [u8; 256],
    line_len: usize,
    done: bool,
}

impl<'a, S: PageStorage + ?Sized> GopherRenderer<'a, S> {
    pub fn new(doc: &'a mut Document, storage: &'a mut S, title: &[u8]) -> Self {
        doc.clear();
        doc.set_title(title);
        Self {
            doc,
            storage,
            line_buf: [0; 256],
            line_len: 0,
            done: false,
        }
    }

    #[inline(never)]
    pub fn feed(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if self.done {
                break;
            }
            if b == b'\n' {
                self.flush_menu_line();
            } else if b != b'\r' && self.line_len < self.line_buf.len() {
                self.line_buf[self.line_len] = b;
                self.line_len += 1;
            }
        }
    }

    pub fn finish(&mut self) {
        if !self.done && self.line_len > 0 {
            self.flush_menu_line();
        }
        self.done = true;
    }

    #[inline(never)]
    fn flush_menu_line(&mut self) {
        let n = self.line_len;
        self.line_len = 0;
        if n == 0 || (n == 1 && self.line_buf[0] == b'.') {
            self.done = n == 1;
            return;
        }
        let mut raw = [0u8; 256];
        let rlen = copy_truncated(&mut raw, &self.line_buf[..n]);
        let kind = raw[0];
        let (disp, a1) = split_once_byte(&raw[1..rlen], b'\t');
        let (sel, a2) = split_once_byte(a1, b'\t');
        let (host, a3) = split_once_byte(a2, b'\t');
        let (port_b, _) = split_once_byte(a3, b'\t');

        if kind == b'i' || kind == b'3' {
            let pfx: &[u8] = if kind == b'3' { b"[ERR] " } else { b"" };
            let st = if kind == b'3' {
                STYLE_BOLD
            } else {
                STYLE_NORMAL
            };
            self.push_styled(st, pfx, disp);
            return;
        }

        let mut ubuf = [0u8; 224];
        let ulen = if kind == b'h' && starts_with_ignore_ascii_case(sel, b"URL:") {
            copy_truncated(&mut ubuf, trim_ascii(&sel[4..]))
        } else {
            format_gopher_url(kind, sel, host, port_b, &mut ubuf)
        };

        if kind == b'7' {
            if let Some(fi) = self.doc.add_form(Method::Get, &ubuf[..ulen]) {
                self.push_styled(STYLE_BOLD, b"[SEARCH] ", disp);
                let row = [
                    b' ',
                    b' ',
                    STYLE_FORM_FIELD,
                    b'[',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b'_',
                    b']',
                    STYLE_NORMAL,
                    b' ',
                    STYLE_FORM_FIELD,
                    b'[',
                    b' ',
                    b'S',
                    b'e',
                    b'a',
                    b'r',
                    b'c',
                    b'h',
                    b' ',
                    b']',
                    STYLE_NORMAL,
                ];
                if let Some(li) = self.doc.push_line(self.storage, &row) {
                    let _ = self.doc.push_input(
                        fi as u8,
                        InputKind::Search,
                        li,
                        2,
                        22,
                        false,
                        b"q",
                        b"",
                    );
                    let _ = self.doc.push_input(
                        fi as u8,
                        InputKind::Submit,
                        li,
                        23,
                        33,
                        false,
                        b"",
                        b"Search",
                    );
                }
            }
            return;
        }

        let tag: &[u8] = match kind {
            b'0' => b"[TXT] ",
            b'1' => b"[DIR] ",
            b'h' => b"[WEB] ",
            _ => b"[BIN] ",
        };
        let mut out = [0u8; 112];
        let mut pos = 0;
        append_byte(&mut out, &mut pos, STYLE_LINK_START);
        append_byte(&mut out, &mut pos, b'[');
        append_u32(&mut out, &mut pos, self.doc.link_count as u32 + 1);
        append_bytes(&mut out, &mut pos, b"] ");
        append_bytes(&mut out, &mut pos, tag);
        let vis_pfx = pos - 1;
        let b0 = pos;
        append_clean(&mut out, &mut pos, disp, VIEW_COLS.saturating_sub(vis_pfx));
        let vis = (vis_pfx + (pos - b0)).min(VIEW_COLS);
        append_bytes(&mut out, &mut pos, &[STYLE_LINK_END, STYLE_NORMAL]);
        if let Some(li) = self.doc.push_line(self.storage, &out[..pos]) {
            let _ = self.doc.add_link(li, 0, vis as u8, &ubuf[..ulen]);
        }
    }

    #[inline(never)]
    fn push_styled(&mut self, style: u8, prefix: &[u8], text: &[u8]) {
        let mut out = [0u8; 96];
        let mut pos = 0;
        if style != STYLE_NORMAL {
            append_byte(&mut out, &mut pos, style);
        }
        append_bytes(&mut out, &mut pos, prefix);
        append_clean(
            &mut out,
            &mut pos,
            text,
            VIEW_COLS.saturating_sub(prefix.len()),
        );
        if style != STYLE_NORMAL {
            append_byte(&mut out, &mut pos, STYLE_NORMAL);
        }
        let _ = self.doc.push_line(self.storage, &out[..pos]);
    }
}

fn append_clean(dst: &mut [u8], pos: &mut usize, src: &[u8], max_chars: usize) {
    for &b in &src[..src.len().min(max_chars)] {
        append_byte(dst, pos, if (0x20..=0x7E).contains(&b) { b } else { b' ' });
    }
}

#[inline(never)]
fn format_gopher_url(kind: u8, sel: &[u8], host: &[u8], port_b: &[u8], out: &mut [u8]) -> usize {
    let mut pos = 0;
    append_bytes(out, &mut pos, b"gopher://");
    append_bytes(out, &mut pos, trim_ascii(host));
    let port = parse_u16_dec(trim_ascii(port_b)).unwrap_or(70);
    if port != 70 && port != 0 {
        append_byte(out, &mut pos, b':');
        append_u32(out, &mut pos, port as u32);
    }
    append_bytes(out, &mut pos, &[b'/', kind]);
    append_bytes(out, &mut pos, sel);
    pos
}
