//! Compact 80x25 ANSI/VT100 terminal renderer and escape-sequence keyboard decoder.

use crate::html::{
    is_style_byte, Document, InputKind, PageStorage, STYLE_BOLD, STYLE_DIM, STYLE_FORM_FIELD,
    STYLE_HEADING, STYLE_LINK_END, STYLE_LINK_START, STYLE_NORMAL,
};
use crate::util::{append_byte, append_bytes, append_u32, find_subslice_icase};

pub const TERM_COLS: usize = 80;
pub const TERM_ROWS: usize = 25;
pub const VIEWPORT_ROWS: usize = 22;

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Key {
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Tab,
    BackTab,
    Enter,
    Backspace,
    Esc,
    Char(u8),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EscState {
    Normal,
    Esc,
    Csi,
    Ss3,
}

/// Streaming VT100/ANSI byte-to-`Key` decoder.
pub struct AnsiKeyDecoder {
    state: EscState,
    param: u16,
    has_param: bool,
}

impl Default for AnsiKeyDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl AnsiKeyDecoder {
    pub const fn new() -> Self {
        Self {
            state: EscState::Normal,
            param: 0,
            has_param: false,
        }
    }

    pub const fn is_esc_pending(&self) -> bool {
        matches!(self.state, EscState::Esc)
    }

    pub fn flush_esc(&mut self) -> Option<Key> {
        if matches!(self.state, EscState::Esc) {
            self.state = EscState::Normal;
            Some(Key::Esc)
        } else {
            None
        }
    }

    #[inline(never)]
    pub fn feed(&mut self, b: u8) -> Option<Key> {
        match self.state {
            EscState::Normal => match b {
                0x1B => {
                    self.state = EscState::Esc;
                    None
                }
                b'\r' | b'\n' => Some(Key::Enter),
                b'\t' => Some(Key::Tab),
                0x08 | 0x7F => Some(Key::Backspace),
                0x03 | 0x07 => Some(Key::Esc),
                0x20..=0x7E => Some(Key::Char(b)),
                _ => None,
            },
            EscState::Esc => match b {
                b'[' => {
                    self.state = EscState::Csi;
                    self.param = 0;
                    self.has_param = false;
                    None
                }
                b'O' => {
                    self.state = EscState::Ss3;
                    None
                }
                _ => {
                    self.state = EscState::Normal;
                    Some(Key::Esc)
                }
            },
            EscState::Ss3 => {
                self.state = EscState::Normal;
                arrow_key(b)
            }
            EscState::Csi => {
                if b.is_ascii_digit() {
                    self.param = self
                        .param
                        .saturating_mul(10)
                        .saturating_add((b - b'0') as u16);
                    self.has_param = true;
                    return None;
                }
                if b == b';' || b == b'?' {
                    return None;
                }
                let (p, hp) = (self.param, self.has_param);
                self.state = EscState::Normal;
                if (0x40..=0x7E).contains(&b) {
                    match b {
                        b'Z' => Some(Key::BackTab),
                        b'~' if hp && p == 5 => Some(Key::PageUp),
                        b'~' if hp && p == 6 => Some(Key::PageDown),
                        _ => arrow_key(b),
                    }
                } else {
                    None
                }
            }
        }
    }
}

fn arrow_key(b: u8) -> Option<Key> {
    match b {
        b'A' => Some(Key::Up),
        b'B' => Some(Key::Down),
        b'C' => Some(Key::Right),
        b'D' => Some(Key::Left),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum FocusItem {
    None,
    Link(u8),
    Input(u8),
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum PromptKind {
    None,
    GoUrl,
    Find,
    SaveFile,
    EditInput(u8),
}

pub struct RenderContext<'a> {
    pub scroll: u16,
    pub focus: FocusItem,
    pub is_tls: bool,
    pub view_source: bool,
    pub current_url: &'a [u8],
    pub status_msg: &'a [u8],
    pub tls_info: &'a [u8],
    pub search_query: &'a [u8],
    pub prompt_kind: PromptKind,
    pub prompt_buf: &'a [u8],
    pub jump_num: u16,
    pub jump_digits: u8,
}

struct AnsiWriter<'a> {
    emit: &'a mut dyn FnMut(&[u8]),
    buf: [u8; 192],
    len: usize,
}

impl<'a> AnsiWriter<'a> {
    fn flush(&mut self) {
        if self.len > 0 {
            (self.emit)(&self.buf[..self.len]);
            self.len = 0;
        }
    }

    #[inline(never)]
    fn put_bytes(&mut self, s: &[u8]) {
        let mut off = 0;
        while off < s.len() {
            if self.len >= self.buf.len() {
                self.flush();
            }
            let take = (s.len() - off).min(self.buf.len() - self.len);
            self.buf[self.len..self.len + take].copy_from_slice(&s[off..off + take]);
            self.len += take;
            off += take;
        }
    }

    fn put_byte(&mut self, b: u8) {
        self.put_bytes(&[b]);
    }

    #[inline(never)]
    fn put_rep(&mut self, b: u8, mut n: usize) {
        while n > 0 {
            self.put_byte(b);
            n -= 1;
        }
    }

    #[inline(never)]
    fn put_u32(&mut self, v: u32) {
        let mut tmp = [0u8; 10];
        let mut pos = 0;
        append_u32(&mut tmp, &mut pos, v);
        self.put_bytes(&tmp[..pos]);
    }

    #[inline(never)]
    fn goto(&mut self, row1: u8) {
        self.put_bytes(b"\x1b[");
        self.put_u32(row1 as u32);
        self.put_bytes(b";1H");
    }
}

const SGR_TABLE: &[&[u8]; 8] = &[
    b"\x1b[0m",      // 0 Normal
    b"\x1b[0;1m",    // 1 Bold
    b"\x1b[0;1;33m", // 2 Heading
    b"\x1b[0;36m",   // 3 Link
    b"\x1b[0;7;36m", // 4 ActiveFocus
    b"\x1b[0;33m",   // 5 FormField
    b"\x1b[0;2m",    // 6 Dim
    b"\x1b[0;7;33m", // 7 SearchHit
];

const VS_NORMAL: u8 = 0;
const VS_BOLD: u8 = 1;
const VS_HEADING: u8 = 2;
const VS_LINK: u8 = 3;
const VS_ACTIVE: u8 = 4;
const VS_FORM: u8 = 5;
const VS_DIM: u8 = 6;
const VS_HIT: u8 = 7;

#[inline(never)]
pub fn render_screen(
    emit: &mut dyn FnMut(&[u8]),
    doc: &Document,
    storage: &dyn PageStorage,
    ctx: &RenderContext<'_>,
) {
    let mut w = AnsiWriter {
        emit,
        buf: [0; 192],
        len: 0,
    };
    render_top_bar(&mut w, doc, ctx);
    for row in 0..VIEWPORT_ROWS {
        render_viewport_row(
            &mut w,
            (row + 2) as u8,
            ctx.scroll as usize + row,
            doc,
            storage,
            ctx,
        );
    }
    render_status_bar(&mut w, doc, ctx);
    render_footer_bar(&mut w, doc, ctx);
    w.flush();
}

#[inline(never)]
fn render_top_bar(w: &mut AnsiWriter<'_>, doc: &Document, ctx: &RenderContext<'_>) {
    w.goto(1);
    w.put_bytes(b"\x1b[0;7m");

    let mut right = [0u8; 16];
    let mut rpos = 0;
    if ctx.is_tls {
        append_bytes(&mut right, &mut rpos, b"[TLS] ");
    }
    let total = doc.line_count as usize;
    if total <= VIEWPORT_ROWS {
        append_bytes(&mut right, &mut rpos, b"All ");
    } else if ctx.scroll == 0 {
        append_bytes(&mut right, &mut rpos, b"Top ");
    } else if ctx.scroll as usize + VIEWPORT_ROWS >= total {
        append_bytes(&mut right, &mut rpos, b"Bot ");
    } else {
        let pct = (((ctx.scroll as u32 + VIEWPORT_ROWS as u32) * 100) / total as u32).min(99);
        append_u32(&mut right, &mut rpos, pct);
        append_bytes(&mut right, &mut rpos, b"% ");
    }

    let mut left = [0u8; TERM_COLS];
    let mut lpos = 0;
    append_bytes(&mut left, &mut lpos, b" Web86");
    if ctx.view_source {
        append_bytes(&mut left, &mut lpos, b" [SRC]");
    }
    append_bytes(&mut left, &mut lpos, b" | ");
    let title = if doc.title_len > 0 {
        doc.title()
    } else {
        ctx.current_url
    };
    let cap = TERM_COLS.saturating_sub(rpos + 1);
    let take = title.len().min(cap.saturating_sub(lpos));
    append_bytes(&mut left, &mut lpos, &title[..take]);

    w.put_bytes(&left[..lpos]);
    w.put_rep(b' ', TERM_COLS.saturating_sub(lpos + rpos));
    w.put_bytes(&right[..rpos]);
    w.put_bytes(b"\x1b[0m");
}

#[inline(never)]
fn render_viewport_row(
    w: &mut AnsiWriter<'_>,
    term_row: u8,
    line_idx: usize,
    doc: &Document,
    storage: &dyn PageStorage,
    ctx: &RenderContext<'_>,
) {
    w.goto(term_row);
    w.put_bytes(b"\x1b[0m");
    if line_idx >= doc.line_count as usize {
        w.put_bytes(b"\x1b[K");
        return;
    }

    let mut raw = [0u8; 144];
    let rlen = doc.read_line(storage, line_idx, &mut raw);

    let (mut hit0, mut hit1) = (255u8, 0u8);
    if !ctx.search_query.is_empty() {
        let mut plain = [0u8; TERM_COLS];
        let plen = doc.read_line_plain(storage, line_idx, &mut plain);
        if let Some(p) = find_subslice_icase(&plain[..plen], ctx.search_query) {
            hit0 = p as u8;
            hit1 = (p + ctx.search_query.len()).min(TERM_COLS) as u8;
        }
    }

    let active_link = match ctx.focus {
        FocusItem::Link(li) if (li as usize) < doc.link_count as usize => {
            let l = &doc.links[li as usize];
            (l.line_idx as usize == line_idx).then_some((l.col_start, l.col_end))
        }
        _ => None,
    };

    let (mut cur_vs, mut base_st, mut in_link, mut col, mut i) =
        (VS_NORMAL, STYLE_NORMAL, false, 0u8, 0usize);

    while i < rlen && (col as usize) < TERM_COLS {
        let b = raw[i];
        if is_style_byte(b) {
            match b {
                STYLE_LINK_START => in_link = true,
                STYLE_LINK_END => in_link = false,
                _ => base_st = b,
            }
            i += 1;
            continue;
        }

        if let Some(ii) = find_input_at(doc, line_idx as u16, col) {
            let inp = &doc.inputs[ii];
            let want = if ctx.focus == FocusItem::Input(ii as u8) {
                VS_ACTIVE
            } else {
                VS_FORM
            };
            if cur_vs != want {
                w.put_bytes(SGR_TABLE[want as usize]);
                cur_vs = want;
            }
            write_live_widget(
                w,
                doc,
                ii,
                inp.col_end.saturating_sub(inp.col_start) as usize,
            );
            while i < rlen && col < inp.col_end {
                let c = raw[i];
                if is_style_byte(c) {
                    match c {
                        STYLE_LINK_START => in_link = true,
                        STYLE_LINK_END => in_link = false,
                        _ => base_st = c,
                    }
                } else {
                    col = col.saturating_add(1);
                }
                i += 1;
            }
            continue;
        }

        let want = if active_link.is_some_and(|(c0, c1)| col >= c0 && col < c1) {
            VS_ACTIVE
        } else if col >= hit0 && col < hit1 {
            VS_HIT
        } else if in_link {
            VS_LINK
        } else {
            match base_st {
                STYLE_HEADING => VS_HEADING,
                STYLE_BOLD => VS_BOLD,
                STYLE_FORM_FIELD => VS_FORM,
                STYLE_DIM => VS_DIM,
                _ => VS_NORMAL,
            }
        };
        if cur_vs != want {
            w.put_bytes(SGR_TABLE[want as usize]);
            cur_vs = want;
        }
        w.put_byte(b);
        col = col.saturating_add(1);
        i += 1;
    }
    if cur_vs != VS_NORMAL {
        w.put_bytes(b"\x1b[0m");
    }
    w.put_bytes(b"\x1b[K");
}

fn find_input_at(doc: &Document, line_idx: u16, col: u8) -> Option<usize> {
    (0..doc.input_count as usize).find(|&i| {
        let inp = &doc.inputs[i];
        inp.is_visible() && inp.line_idx == line_idx && inp.col_start == col && inp.col_end > col
    })
}

#[inline(never)]
fn write_live_widget(w: &mut AnsiWriter<'_>, doc: &Document, inp_idx: usize, width: usize) {
    let inp = &doc.inputs[inp_idx];
    match inp.kind {
        InputKind::Checkbox => w.put_bytes(if inp.checked { b"[X]" } else { b"[ ]" }),
        InputKind::Radio => w.put_bytes(if inp.checked { b"(*)" } else { b"( )" }),
        InputKind::Submit => {
            let v = if inp.value_len > 0 {
                inp.value()
            } else {
                b"Submit"
            };
            let inner = width.saturating_sub(4);
            let take = v.len().min(inner);
            w.put_bytes(b"[ ");
            w.put_bytes(&v[..take]);
            w.put_rep(b' ', inner - take);
            w.put_bytes(b" ]");
        }
        InputKind::Select => {
            let mut lbl = [0u8; 32];
            let llen = doc.select_option_label(inp_idx, &mut lbl);
            let inner = width.saturating_sub(3);
            let take = llen.min(inner);
            w.put_byte(b'<');
            w.put_bytes(&lbl[..take]);
            w.put_rep(b'_', inner - take);
            w.put_bytes(b"v>");
        }
        InputKind::Password => {
            let inner = width.saturating_sub(2);
            let n = (inp.value_len as usize).min(inner);
            w.put_byte(b'[');
            w.put_rep(b'*', n);
            w.put_rep(b'_', inner - n);
            w.put_byte(b']');
        }
        _ => {
            let inner = width.saturating_sub(2);
            let val = inp.value();
            let s = &val[val.len().saturating_sub(inner)..];
            w.put_byte(b'[');
            w.put_bytes(s);
            w.put_rep(b'_', inner - s.len());
            w.put_byte(b']');
        }
    }
}

#[inline(never)]
fn render_status_bar(w: &mut AnsiWriter<'_>, doc: &Document, ctx: &RenderContext<'_>) {
    w.goto(24);
    w.put_bytes(b"\x1b[0;7m");

    let mut line = [0u8; TERM_COLS];
    let mut pos = 0;
    append_byte(&mut line, &mut pos, b' ');
    if !ctx.status_msg.is_empty() {
        append_bytes(&mut line, &mut pos, ctx.status_msg);
        if !ctx.tls_info.is_empty() {
            append_bytes(&mut line, &mut pos, b" | ");
            append_bytes(&mut line, &mut pos, ctx.tls_info);
        }
    } else if let FocusItem::Link(li) = ctx.focus {
        if (li as usize) < doc.link_count as usize {
            append_bytes(&mut line, &mut pos, b"Link [");
            append_u32(&mut line, &mut pos, li as u32 + 1);
            append_bytes(&mut line, &mut pos, b"]: ");
            append_bytes(&mut line, &mut pos, doc.link_url(li as usize));
        }
    } else if let FocusItem::Input(ii) = ctx.focus {
        if (ii as usize) < doc.input_count as usize {
            let inp = &doc.inputs[ii as usize];
            let hint: &[u8] = match inp.kind {
                InputKind::Password => b"Password: ",
                InputKind::Checkbox => b"Checkbox (Enter toggle): ",
                InputKind::Radio => b"Radio (Enter select): ",
                InputKind::Select => b"Select (Enter cycle): ",
                InputKind::Submit => b"Submit (Enter): ",
                _ => b"Input (Enter edit): ",
            };
            append_bytes(&mut line, &mut pos, hint);
            append_bytes(
                &mut line,
                &mut pos,
                if inp.name_len > 0 {
                    inp.name()
                } else {
                    inp.value()
                },
            );
        }
    } else {
        if !ctx.tls_info.is_empty() {
            append_bytes(&mut line, &mut pos, b"TLS: ");
            append_bytes(&mut line, &mut pos, ctx.tls_info);
            append_bytes(&mut line, &mut pos, b" | ");
        }
        append_bytes(&mut line, &mut pos, ctx.current_url);
    }

    w.put_bytes(&line[..pos]);
    w.put_rep(b' ', TERM_COLS.saturating_sub(pos));
    w.put_bytes(b"\x1b[0m");
}

#[inline(never)]
fn render_footer_bar(w: &mut AnsiWriter<'_>, doc: &Document, ctx: &RenderContext<'_>) {
    w.goto(25);
    w.put_bytes(b"\x1b[0m");
    match ctx.prompt_kind {
        PromptKind::None if ctx.jump_digits > 0 => {
            w.put_bytes(b"Jump to link #");
            w.put_u32(ctx.jump_num as u32);
            w.put_bytes(b"_ (Enter: go, Esc: cancel)");
        }
        PromptKind::None => {
            w.put_bytes(
                b"g:Go Tab:Link Ret:Act b/f:Hist /:Find m:Bmk a:Add \\:Src d:Save h:Help q:Quit",
            );
        }
        kind => {
            let (label, mask) = match kind {
                PromptKind::GoUrl => (&b"Go URL: "[..], false),
                PromptKind::Find => (&b"Find: "[..], false),
                PromptKind::SaveFile => (&b"Save file: "[..], false),
                PromptKind::EditInput(ii)
                    if (ii as usize) < doc.input_count as usize
                        && doc.inputs[ii as usize].kind == InputKind::Password =>
                {
                    (&b"Password: "[..], true)
                }
                _ => (&b"Edit: "[..], false),
            };
            w.put_bytes(label);
            let max_vis = TERM_COLS.saturating_sub(label.len() + 1);
            let vis = &ctx.prompt_buf[ctx.prompt_buf.len().saturating_sub(max_vis)..];
            if mask {
                w.put_rep(b'*', vis.len());
            } else {
                w.put_bytes(vis);
            }
            w.put_byte(b'_');
        }
    }
    w.put_bytes(b"\x1b[K");
}
