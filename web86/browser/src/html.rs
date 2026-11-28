//! Streaming `#![no_std]` HTML parser, 80-column word-wrapping layout engine,
//! form model, plain-text renderer, and pluggable `PageStorage` abstraction.
//! Uses data-driven lookup tables and `#[inline(never)]` to keep 8086 `.text` ultra-compact.

use crate::http::Method;
use crate::url::{form_urlencode, percent_encode, Scheme, Url};
use crate::util::{
    append_byte, append_bytes, append_u32, copy_truncated, eq_ignore_ascii_case, find_byte,
    is_ascii_alnum, is_ascii_alpha, is_ascii_ws, parse_u32_dec, parse_u32_hex, to_ascii_lower,
    trim_ascii, Utf8Decoder,
};

pub const VIEW_COLS: usize = 80;
pub const MAX_TITLE_LEN: usize = 72;
pub const MAX_LINES: usize = 512;
pub const MAX_LINKS: usize = 96;
pub const URL_ARENA_CAP: usize = 4096;
pub const MAX_FORMS: usize = 8;
pub const MAX_INPUTS: usize = 24;
pub const SELECT_POOL_CAP: usize = 512;

/// Inline style escape bytes embedded in rendered lines (all < 0x20, single byte each).
pub const STYLE_NORMAL: u8 = 0x01;
pub const STYLE_BOLD: u8 = 0x02;
pub const STYLE_HEADING: u8 = 0x03;
pub const STYLE_LINK_START: u8 = 0x04;
pub const STYLE_LINK_END: u8 = 0x05;
pub const STYLE_FORM_FIELD: u8 = 0x06;
pub const STYLE_DIM: u8 = 0x07;

#[inline]
pub const fn is_style_byte(b: u8) -> bool {
    b >= STYLE_NORMAL && b <= STYLE_DIM
}

/// Pluggable byte buffer for rendered document lines (allows far-RAM `fmemalloc` storage on ELKS).
pub trait PageStorage {
    fn capacity(&self) -> usize;
    fn write_byte(&mut self, off: usize, b: u8);
    fn read_byte(&self, off: usize) -> u8;
}

impl<S: PageStorage + ?Sized> PageStorage for &mut S {
    #[inline]
    fn capacity(&self) -> usize {
        (**self).capacity()
    }

    #[inline]
    fn write_byte(&mut self, off: usize, b: u8) {
        (**self).write_byte(off, b);
    }

    #[inline]
    fn read_byte(&self, off: usize) -> u8 {
        (**self).read_byte(off)
    }
}

/// Simple slice-backed `PageStorage`.
pub struct SliceStorage<'a>(pub &'a mut [u8]);

impl PageStorage for SliceStorage<'_> {
    #[inline]
    fn capacity(&self) -> usize {
        self.0.len()
    }

    #[inline]
    fn write_byte(&mut self, off: usize, b: u8) {
        if off < self.0.len() {
            self.0[off] = b;
        }
    }

    #[inline]
    fn read_byte(&self, off: usize) -> u8 {
        if off < self.0.len() {
            self.0[off]
        } else {
            0
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Link {
    pub line_idx: u16,
    pub col_start: u8,
    pub col_end: u8,
    pub url_off: u16,
    pub url_len: u16,
}

impl Link {
    pub const fn empty() -> Self {
        Self {
            line_idx: 0,
            col_start: 0,
            col_end: 0,
            url_off: 0,
            url_len: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Form {
    pub method: Method,
    pub action_off: u16,
    pub action_len: u16,
    pub input_start: u8,
    pub input_count: u8,
}

impl Form {
    pub const fn empty() -> Self {
        Self {
            method: Method::Get,
            action_off: 0,
            action_len: 0,
            input_start: 0,
            input_count: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum InputKind {
    Text,
    Search,
    Password,
    Hidden,
    Checkbox,
    Radio,
    Submit,
    Textarea,
    Select,
}

#[derive(Clone, Copy)]
pub struct FormInput {
    pub form_idx: u8,
    pub kind: InputKind,
    pub line_idx: u16,
    pub col_start: u8,
    pub col_end: u8,
    pub checked: bool,
    pub name: [u8; 32],
    pub name_len: u8,
    pub value: [u8; 64],
    pub value_len: u8,
    pub opt_off: u16,
    pub opt_len: u16,
    pub opt_count: u8,
    pub selected_opt: u8,
}

impl FormInput {
    pub const fn empty() -> Self {
        Self {
            form_idx: 0,
            kind: InputKind::Text,
            line_idx: 0,
            col_start: 0,
            col_end: 0,
            checked: false,
            name: [0; 32],
            name_len: 0,
            value: [0; 64],
            value_len: 0,
            opt_off: 0,
            opt_len: 0,
            opt_count: 0,
            selected_opt: 0,
        }
    }

    #[inline]
    pub fn name(&self) -> &[u8] {
        &self.name[..(self.name_len as usize).min(32)]
    }

    #[inline]
    pub fn value(&self) -> &[u8] {
        &self.value[..(self.value_len as usize).min(64)]
    }

    #[inline(never)]
    pub fn set_value(&mut self, v: &[u8]) {
        self.value_len = copy_truncated(&mut self.value, v) as u8;
    }

    #[inline]
    pub const fn is_visible(&self) -> bool {
        !matches!(self.kind, InputKind::Hidden)
    }
}

/// Caller-owned rendered document index (lines live in `PageStorage`).
pub struct Document {
    pub title: [u8; MAX_TITLE_LEN],
    pub title_len: u8,
    pub line_offs: [u16; MAX_LINES],
    pub line_count: u16,
    pub storage_used: u16,
    pub truncated: bool,
    pub links: [Link; MAX_LINKS],
    pub link_count: u8,
    pub url_arena: [u8; URL_ARENA_CAP],
    pub url_arena_len: u16,
    pub forms: [Form; MAX_FORMS],
    pub form_count: u8,
    pub inputs: [FormInput; MAX_INPUTS],
    pub input_count: u8,
    pub select_pool: [u8; SELECT_POOL_CAP],
    pub select_pool_len: u16,
}

impl Default for Document {
    fn default() -> Self {
        Self::new()
    }
}

impl Document {
    pub const fn new() -> Self {
        Self {
            title: [0; MAX_TITLE_LEN],
            title_len: 0,
            line_offs: [0; MAX_LINES],
            line_count: 0,
            storage_used: 0,
            truncated: false,
            links: [Link::empty(); MAX_LINKS],
            link_count: 0,
            url_arena: [0; URL_ARENA_CAP],
            url_arena_len: 0,
            forms: [Form::empty(); MAX_FORMS],
            form_count: 0,
            inputs: [FormInput::empty(); MAX_INPUTS],
            input_count: 0,
            select_pool: [0; SELECT_POOL_CAP],
            select_pool_len: 0,
        }
    }

    #[inline(never)]
    pub fn clear(&mut self) {
        self.title_len = 0;
        self.line_count = 0;
        self.storage_used = 0;
        self.truncated = false;
        self.link_count = 0;
        self.url_arena_len = 0;
        self.form_count = 0;
        self.input_count = 0;
        self.select_pool_len = 0;
    }

    #[inline]
    pub fn title(&self) -> &[u8] {
        &self.title[..(self.title_len as usize).min(MAX_TITLE_LEN)]
    }

    #[inline(never)]
    pub fn set_title(&mut self, t: &[u8]) {
        self.title_len = copy_truncated(&mut self.title, trim_ascii(t)) as u8;
    }

    /// Returns `(start_off, end_off)` in `PageStorage` for `line_idx`.
    #[inline(never)]
    pub fn line_range(&self, line_idx: usize) -> (usize, usize) {
        let count = self.line_count as usize;
        if line_idx >= count {
            return (0, 0);
        }
        let start = self.line_offs[line_idx] as usize;
        let end = if line_idx + 1 < count {
            self.line_offs[line_idx + 1] as usize
        } else {
            self.storage_used as usize
        };
        (start, end)
    }

    /// Reads raw line bytes (including inline style markers) into `out`.
    #[inline(never)]
    pub fn read_line(&self, storage: &dyn PageStorage, line_idx: usize, out: &mut [u8]) -> usize {
        let (start, end) = self.line_range(line_idx);
        let take = end.saturating_sub(start).min(out.len());
        let mut i = 0;
        while i < take {
            out[i] = storage.read_byte(start + i);
            i += 1;
        }
        take
    }

    /// Reads visible line bytes (stripping style markers `0x01..=0x07`) into `out`.
    #[inline(never)]
    pub fn read_line_plain(
        &self,
        storage: &dyn PageStorage,
        line_idx: usize,
        out: &mut [u8],
    ) -> usize {
        let (start, end) = self.line_range(line_idx);
        let mut pos = 0;
        let mut off = start;
        while off < end && pos < out.len() {
            let b = storage.read_byte(off);
            if !is_style_byte(b) {
                out[pos] = b;
                pos += 1;
            }
            off += 1;
        }
        pos
    }

    /// Appends one rendered line to `storage` and records its index in `line_offs`.
    pub fn push_line<S: PageStorage + ?Sized>(
        &mut self,
        mut storage: &mut S,
        line: &[u8],
    ) -> Option<u16> {
        self.push_line_dyn(&mut storage, line)
    }

    #[inline(never)]
    fn push_line_dyn(&mut self, storage: &mut dyn PageStorage, line: &[u8]) -> Option<u16> {
        let lc = self.line_count as usize;
        if lc >= MAX_LINES {
            self.truncated = true;
            return None;
        }
        let cap = storage.capacity().min(u16::MAX as usize);
        let start = self.storage_used as usize;
        if start + line.len() > cap {
            self.truncated = true;
            return None;
        }
        let mut i = 0;
        while i < line.len() {
            storage.write_byte(start + i, line[i]);
            i += 1;
        }
        self.line_offs[lc] = start as u16;
        self.line_count += 1;
        self.storage_used = (start + line.len()) as u16;
        Some(lc as u16)
    }

    /// Stores a URL byte slice in `url_arena` and returns `(off, len)`.
    #[inline(never)]
    pub fn intern_url(&mut self, url_bytes: &[u8]) -> Option<(u16, u16)> {
        let start = self.url_arena_len as usize;
        let end = start + url_bytes.len();
        if end > URL_ARENA_CAP {
            return None;
        }
        self.url_arena[start..end].copy_from_slice(url_bytes);
        self.url_arena_len = end as u16;
        Some((start as u16, url_bytes.len() as u16))
    }

    #[inline(never)]
    pub fn add_link(
        &mut self,
        line_idx: u16,
        col_start: u8,
        col_end: u8,
        url_bytes: &[u8],
    ) -> Option<usize> {
        let idx = self.link_count as usize;
        if idx >= MAX_LINKS {
            return None;
        }
        let (off, len) = self.intern_url(url_bytes)?;
        self.links[idx] = Link {
            line_idx,
            col_start,
            col_end,
            url_off: off,
            url_len: len,
        };
        self.link_count += 1;
        Some(idx)
    }

    #[inline(never)]
    pub fn link_url(&self, link_idx: usize) -> &[u8] {
        if link_idx >= self.link_count as usize {
            return &[];
        }
        let l = &self.links[link_idx];
        let s = l.url_off as usize;
        let e = s + l.url_len as usize;
        if e <= URL_ARENA_CAP {
            &self.url_arena[s..e]
        } else {
            &[]
        }
    }

    #[inline(never)]
    pub fn add_form(&mut self, method: Method, action_bytes: &[u8]) -> Option<usize> {
        let idx = self.form_count as usize;
        if idx >= MAX_FORMS {
            return None;
        }
        let (off, len) = if action_bytes.is_empty() {
            (0, 0)
        } else {
            self.intern_url(action_bytes).unwrap_or((0, 0))
        };
        self.forms[idx] = Form {
            method,
            action_off: off,
            action_len: len,
            input_start: self.input_count,
            input_count: 0,
        };
        self.form_count += 1;
        Some(idx)
    }

    #[inline(never)]
    pub fn add_input(&mut self, input: FormInput) -> Option<usize> {
        let idx = self.input_count as usize;
        if idx >= MAX_INPUTS {
            return None;
        }
        let fi = input.form_idx as usize;
        self.inputs[idx] = input;
        self.input_count += 1;
        if fi < self.form_count as usize {
            self.forms[fi].input_count = self.forms[fi].input_count.saturating_add(1);
        }
        Some(idx)
    }

    /// Allocates and initializes a `FormInput` directly in place to avoid 112-byte stack copies.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    pub fn push_input(
        &mut self,
        form_idx: u8,
        kind: InputKind,
        line_idx: u16,
        col_start: u8,
        col_end: u8,
        checked: bool,
        name: &[u8],
        value: &[u8],
    ) -> Option<usize> {
        let idx = self.input_count as usize;
        if idx >= MAX_INPUTS {
            return None;
        }
        let inp = &mut self.inputs[idx];
        inp.form_idx = form_idx;
        inp.kind = kind;
        inp.line_idx = line_idx;
        inp.col_start = col_start;
        inp.col_end = col_end;
        inp.checked = checked;
        inp.name_len = copy_truncated(&mut inp.name, name) as u8;
        inp.value_len = copy_truncated(&mut inp.value, value) as u8;
        inp.opt_off = 0;
        inp.opt_len = 0;
        inp.opt_count = 0;
        inp.selected_opt = 0;
        self.input_count += 1;
        let fi = form_idx as usize;
        if fi < self.form_count as usize {
            self.forms[fi].input_count = self.forms[fi].input_count.saturating_add(1);
        }
        Some(idx)
    }

    #[inline(never)]
    pub fn toggle_checkbox(&mut self, input_idx: usize) {
        if input_idx < self.input_count as usize
            && self.inputs[input_idx].kind == InputKind::Checkbox
        {
            self.inputs[input_idx].checked = !self.inputs[input_idx].checked;
        }
    }

    #[inline(never)]
    pub fn select_radio(&mut self, input_idx: usize) {
        if input_idx >= self.input_count as usize || self.inputs[input_idx].kind != InputKind::Radio
        {
            return;
        }
        let fi = self.inputs[input_idx].form_idx;
        let mut target_name = [0u8; 32];
        let tlen = copy_truncated(&mut target_name, self.inputs[input_idx].name());
        let mut i = 0;
        while i < self.input_count as usize {
            if self.inputs[i].form_idx == fi
                && self.inputs[i].kind == InputKind::Radio
                && self.inputs[i].name() == &target_name[..tlen]
            {
                self.inputs[i].checked = i == input_idx;
            }
            i += 1;
        }
    }

    #[inline(never)]
    pub fn cycle_select(&mut self, input_idx: usize) {
        if input_idx >= self.input_count as usize {
            return;
        }
        let opt_count = self.inputs[input_idx].opt_count;
        if self.inputs[input_idx].kind != InputKind::Select || opt_count == 0 {
            return;
        }
        let next = (self.inputs[input_idx].selected_opt + 1) % opt_count;
        self.inputs[input_idx].selected_opt = next;
        let mut val_tmp = [0u8; 64];
        let vlen = self.select_option_field(input_idx, next, false, &mut val_tmp);
        self.inputs[input_idx].set_value(&val_tmp[..vlen]);
    }

    /// Reads the displayed label of the currently selected `<option>` into `out`.
    #[inline(never)]
    pub fn select_option_label(&self, input_idx: usize, out: &mut [u8]) -> usize {
        if input_idx >= self.input_count as usize {
            return 0;
        }
        let sel = self.inputs[input_idx].selected_opt;
        let n = self.select_option_field(input_idx, sel, true, out);
        if n > 0 {
            n
        } else {
            copy_truncated(out, self.inputs[input_idx].value())
        }
    }

    #[inline(never)]
    fn select_option_field(
        &self,
        input_idx: usize,
        opt_idx: u8,
        want_label: bool,
        out: &mut [u8],
    ) -> usize {
        let inp = &self.inputs[input_idx];
        let start = inp.opt_off as usize;
        let end = (start + inp.opt_len as usize).min(SELECT_POOL_CAP);
        let pool = &self.select_pool[start..end];
        let mut cur: u8 = 0;
        let mut i = 0;
        while i < pool.len() {
            let entry_start = i;
            while i < pool.len() && pool[i] != 0 {
                i += 1;
            }
            let entry = &pool[entry_start..i];
            if cur == opt_idx {
                if let Some(sep) = find_byte(entry, 0x1F) {
                    let part = if want_label {
                        &entry[sep + 1..]
                    } else {
                        &entry[..sep]
                    };
                    return copy_truncated(out, part);
                }
                return copy_truncated(out, entry);
            }
            cur = cur.saturating_add(1);
            if i < pool.len() && pool[i] == 0 {
                i += 1;
            }
        }
        0
    }

    #[inline(never)]
    fn append_select_option(&mut self, input_idx: usize, val: &[u8], label: &[u8], selected: bool) {
        if input_idx >= self.input_count as usize {
            return;
        }
        let need = val.len() + 1 + label.len() + 1;
        let start = self.select_pool_len as usize;
        if start + need > SELECT_POOL_CAP {
            return;
        }
        let mut pos = start;
        append_bytes(&mut self.select_pool, &mut pos, val);
        append_byte(&mut self.select_pool, &mut pos, 0x1F);
        append_bytes(&mut self.select_pool, &mut pos, label);
        append_byte(&mut self.select_pool, &mut pos, 0);
        self.select_pool_len = pos as u16;

        let inp = &mut self.inputs[input_idx];
        let idx = inp.opt_count;
        inp.opt_count = inp.opt_count.saturating_add(1);
        inp.opt_len = (pos - inp.opt_off as usize) as u16;
        if selected || idx == 0 {
            inp.selected_opt = idx;
            inp.set_value(val);
        }
    }

    /// Builds a form submission for `form_idx` (and optional `submit_idx` button).
    /// Populates `out_url` and (for POST) `out_post_body`, returning `Some((method, body_len))`.
    #[inline(never)]
    pub fn build_form_submission(
        &self,
        form_idx: usize,
        submit_idx: Option<usize>,
        base_url: &Url,
        out_url: &mut Url,
        out_post_body: &mut [u8],
    ) -> Option<(Method, usize)> {
        if form_idx >= self.form_count as usize {
            return None;
        }
        let form = &self.forms[form_idx];
        let action_s = form.action_off as usize;
        let action_e = (action_s + form.action_len as usize).min(URL_ARENA_CAP);
        let action = &self.url_arena[action_s..action_e];

        let rel = if action.is_empty() { b"" } else { action };
        if !base_url.resolve_relative_into(rel, out_url) {
            return None;
        }
        out_url.fragment_len = 0;

        // Special handling for Gopher type-7 search forms: append "%09<query>"
        if out_url.scheme == Scheme::Gopher {
            let mut i = 0;
            while i < self.input_count as usize {
                let inp = &self.inputs[i];
                if inp.form_idx as usize == form_idx
                    && matches!(inp.kind, InputKind::Search | InputKind::Text)
                {
                    let mut p = out_url.path_len as usize;
                    append_bytes(&mut out_url.path, &mut p, b"%09");
                    let n = percent_encode(inp.value(), &mut out_url.path[p..]);
                    out_url.path_len = (p + n) as u8;
                    break;
                }
                i += 1;
            }
            return Some((Method::Get, 0));
        }

        match form.method {
            Method::Post => {
                let blen = self.encode_form_fields(form_idx, submit_idx, out_post_body);
                Some((Method::Post, blen))
            }
            Method::Get => {
                let base_path_len =
                    find_byte(out_url.path(), b'?').unwrap_or(out_url.path_len as usize);
                let mut qbuf = [0u8; 192];
                let qlen = self.encode_form_fields(form_idx, submit_idx, &mut qbuf);
                let mut pos = base_path_len;
                if qlen > 0 {
                    append_byte(&mut out_url.path, &mut pos, b'?');
                    append_bytes(&mut out_url.path, &mut pos, &qbuf[..qlen]);
                }
                out_url.path_len = pos as u8;
                Some((Method::Get, 0))
            }
        }
    }

    #[inline(never)]
    fn encode_form_fields(
        &self,
        form_idx: usize,
        submit_idx: Option<usize>,
        out: &mut [u8],
    ) -> usize {
        let mut pos = 0;
        let mut first = true;
        let mut i = 0;
        while i < self.input_count as usize {
            let inp = &self.inputs[i];
            if inp.form_idx as usize == form_idx && inp.name_len > 0 {
                let include = match inp.kind {
                    InputKind::Checkbox | InputKind::Radio => inp.checked,
                    InputKind::Submit => submit_idx == Some(i),
                    _ => true,
                };
                if include {
                    if !first {
                        append_byte(out, &mut pos, b'&');
                    }
                    pos += form_urlencode(inp.name(), &mut out[pos..]);
                    append_byte(out, &mut pos, b'=');
                    let val: &[u8] = if inp.kind == InputKind::Checkbox && inp.value_len == 0 {
                        b"on"
                    } else {
                        inp.value()
                    };
                    pos += form_urlencode(val, &mut out[pos..]);
                    first = false;
                }
            }
            i += 1;
        }
        pos
    }
}

/// Latin-1 `0x00C0..=0x00FF` direct ASCII fold table (64 bytes).
const LATIN1_FOLD: &[u8; 64] = b"AAAAAAACEEEEIIIIDNOOOOOxOUUUUYPsaaaaaaaceeeeiiiionooooo/ouuuuypy";

/// Compact data table for common Unicode -> ASCII transliterations.
const TRANSLIT_MAP: &[(u16, &[u8])] = &[
    (0x00A0, b" "),
    (0x00A9, b"(c)"),
    (0x00AB, b"<<"),
    (0x00AD, b""),
    (0x00AE, b"(R)"),
    (0x00B0, b" deg"),
    (0x00B1, b"+/-"),
    (0x00B7, b"."),
    (0x00BB, b">>"),
    (0x00C6, b"AE"),
    (0x00DF, b"ss"),
    (0x00E6, b"ae"),
    (0x0152, b"OE"),
    (0x0153, b"oe"),
    (0x2013, b"-"),
    (0x2014, b"--"),
    (0x2015, b"--"),
    (0x2018, b"'"),
    (0x2019, b"'"),
    (0x201C, b"\""),
    (0x201D, b"\""),
    (0x2022, b"*"),
    (0x2026, b"..."),
    (0x20AC, b"EUR"),
    (0x2122, b"(TM)"),
    (0x2190, b"<-"),
    (0x2192, b"->"),
    (0x2212, b"-"),
    (0xFEFF, b""),
];

/// Transliterates a Unicode codepoint to clean ASCII bytes.
#[inline(never)]
pub fn transliterate_codepoint(cp: u32) -> &'static [u8] {
    if cp <= 0xFFFF {
        let key = cp as u16;
        for &(k, v) in TRANSLIT_MAP {
            if k == key {
                return v;
            }
        }
        if (0x00C0..=0x00FF).contains(&key) {
            let idx = (key - 0x00C0) as usize;
            return &LATIN1_FOLD[idx..idx + 1];
        }
        if (0x2000..=0x200A).contains(&key) {
            return b" ";
        }
        if (0x200B..=0x200F).contains(&key) {
            return b"";
        }
        if (0x2500..=0x257F).contains(&key) {
            return if key == 0x2500 || key == 0x2550 {
                b"-"
            } else if key == 0x2502 || key == 0x2551 {
                b"|"
            } else {
                b"+"
            };
        }
    }
    b"?"
}

const ENTITIES: &[(&[u8], &[u8])] = &[
    (b"amp", b"&"),
    (b"lt", b"<"),
    (b"gt", b">"),
    (b"quot", b"\""),
    (b"apos", b"'"),
    (b"nbsp", b" "),
    (b"mdash", b"--"),
    (b"ndash", b"-"),
    (b"minus", b"-"),
    (b"hellip", b"..."),
    (b"copy", b"(c)"),
    (b"reg", b"(R)"),
    (b"trade", b"(TM)"),
    (b"bull", b"*"),
    (b"middot", b"."),
    (b"laquo", b"<<"),
    (b"raquo", b">>"),
    (b"lsquo", b"'"),
    (b"rsquo", b"'"),
    (b"ldquo", b"\""),
    (b"rdquo", b"\""),
    (b"times", b"x"),
    (b"rarr", b"->"),
    (b"larr", b"<-"),
];

#[inline(never)]
fn decode_entity(ent: &[u8], out: &mut [u8; 8]) -> Option<usize> {
    if ent.is_empty() {
        return None;
    }
    if ent[0] == b'#' {
        let cp = if ent.len() >= 2 && (ent[1] == b'x' || ent[1] == b'X') {
            parse_u32_hex(&ent[2..])?
        } else {
            parse_u32_dec(&ent[1..])?
        };
        if (0x20..=0x7E).contains(&cp) {
            out[0] = cp as u8;
            return Some(1);
        }
        if cp == 0x09 || cp == 0x0A || cp == 0x0D {
            out[0] = b' ';
            return Some(1);
        }
        return Some(copy_truncated(out, transliterate_codepoint(cp)));
    }
    for &(name, rep) in ENTITIES {
        if ent == name {
            return Some(copy_truncated(out, rep));
        }
    }
    None
}

// Compact tag IDs for table-driven HTML tag dispatch
const TAG_NONE: u8 = 0;
const TAG_SCRIPT: u8 = 1;
const TAG_STYLE: u8 = 2;
const TAG_SVG: u8 = 3;
const TAG_NOSCRIPT: u8 = 4;
const TAG_HEAD: u8 = 5;
const TAG_BODY: u8 = 6;
const TAG_TITLE: u8 = 7;
const TAG_P: u8 = 8;
const TAG_BR: u8 = 9;
const TAG_HR: u8 = 10;
const TAG_BLOCK: u8 = 11;
const TAG_UL: u8 = 12;
const TAG_OL: u8 = 13;
const TAG_LI: u8 = 14;
const TAG_QUOTE: u8 = 15;
const TAG_PRE: u8 = 16;
const TAG_BOLD: u8 = 17;
const TAG_DIM: u8 = 18;
const TAG_TABLE: u8 = 19;
const TAG_TR: u8 = 20;
const TAG_TD: u8 = 21;
const TAG_TH: u8 = 22;
const TAG_A: u8 = 23;
const TAG_IMG: u8 = 24;
const TAG_FORM: u8 = 25;
const TAG_INPUT: u8 = 26;
const TAG_BUTTON: u8 = 27;
const TAG_TEXTAREA: u8 = 28;
const TAG_SELECT: u8 = 29;
const TAG_OPTION: u8 = 30;

const TAG_MAP: &[(&[u8], u8)] = &[
    (b"script", TAG_SCRIPT),
    (b"style", TAG_STYLE),
    (b"svg", TAG_SVG),
    (b"noscript", TAG_NOSCRIPT),
    (b"head", TAG_HEAD),
    (b"body", TAG_BODY),
    (b"title", TAG_TITLE),
    (b"p", TAG_P),
    (b"br", TAG_BR),
    (b"hr", TAG_HR),
    (b"div", TAG_BLOCK),
    (b"section", TAG_BLOCK),
    (b"article", TAG_BLOCK),
    (b"header", TAG_BLOCK),
    (b"footer", TAG_BLOCK),
    (b"main", TAG_BLOCK),
    (b"nav", TAG_BLOCK),
    (b"aside", TAG_BLOCK),
    (b"dt", TAG_BLOCK),
    (b"dd", TAG_BLOCK),
    (b"dl", TAG_BLOCK),
    (b"center", TAG_BLOCK),
    (b"ul", TAG_UL),
    (b"ol", TAG_OL),
    (b"li", TAG_LI),
    (b"blockquote", TAG_QUOTE),
    (b"pre", TAG_PRE),
    (b"b", TAG_BOLD),
    (b"strong", TAG_BOLD),
    (b"i", TAG_DIM),
    (b"em", TAG_DIM),
    (b"small", TAG_DIM),
    (b"cite", TAG_DIM),
    (b"table", TAG_TABLE),
    (b"tr", TAG_TR),
    (b"td", TAG_TD),
    (b"th", TAG_TH),
    (b"a", TAG_A),
    (b"img", TAG_IMG),
    (b"form", TAG_FORM),
    (b"input", TAG_INPUT),
    (b"button", TAG_BUTTON),
    (b"textarea", TAG_TEXTAREA),
    (b"select", TAG_SELECT),
    (b"option", TAG_OPTION),
];

#[inline(never)]
fn lookup_tag_id(name: &[u8]) -> u8 {
    for &(t, id) in TAG_MAP {
        if name == t {
            return id;
        }
    }
    TAG_NONE
}

const INPUT_TYPE_MAP: &[(&[u8], InputKind)] = &[
    (b"search", InputKind::Search),
    (b"password", InputKind::Password),
    (b"hidden", InputKind::Hidden),
    (b"checkbox", InputKind::Checkbox),
    (b"radio", InputKind::Radio),
    (b"submit", InputKind::Submit),
    (b"image", InputKind::Submit),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Text,
    TagOpen,
    Bang1,
    Bang2,
    Comment,
    CommentDash1,
    CommentDash2,
    Doctype,
    ProcInstr,
    TagName,
    AttrWait,
    AttrName,
    AttrAfterName,
    AttrValStart,
    AttrValQuoted(u8),
    AttrValUnquoted,
    SkipRaw,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrTarget {
    Ignore,
    Href,
    Name,
    Val,
    Placeholder,
    Type,
}

#[derive(Clone, Copy)]
struct ListLevel {
    ordered: bool,
    counter: u16,
}

/// Streaming HTML parser & 80-column layout engine writing into `Document` + `PageStorage`.
pub struct HtmlRenderer<'a, S: PageStorage + ?Sized> {
    doc: &'a mut Document,
    storage: &'a mut S,
    base_url: &'a Url,

    state: ParseState,
    skip_tag: u8, // TAG_SCRIPT..=TAG_NOSCRIPT or TAG_NONE
    skip_step: u8,
    utf8: Utf8Decoder,

    in_entity: bool,
    ent_buf: [u8; 16],
    ent_len: u8,

    tag_closing: bool,
    tag_name: [u8; 16],
    tag_name_len: u8,
    attr_name: [u8; 16],
    attr_name_len: u8,
    attr_target: AttrTarget,

    tag_href: [u8; 192],
    tag_href_len: u8,
    tag_name_attr: [u8; 32],
    tag_name_attr_len: u8,
    tag_val_attr: [u8; 64],
    tag_val_attr_len: u8,
    tag_type_attr: [u8; 16],
    tag_type_attr_len: u8,
    tag_checked: bool,
    tag_selected: bool,
    tag_has_val: bool,

    line_buf: [u8; 128],
    line_len: u8,
    line_col: u8,
    pending_space: bool,
    last_blank: bool,
    in_head: bool,
    in_title: bool,
    in_pre: bool,
    table_row_has_cell: bool,
    heading_level: u8,
    bold_depth: u8,
    dim_depth: u8,
    quote_depth: u8,
    list_stack: [ListLevel; 4],
    list_depth: u8,
    active_link: Option<u8>,

    active_form: Option<u8>,
    in_textarea: bool,
    in_button: bool,
    active_select: Option<u8>,
    in_option: bool,
    opt_selected: bool,
    opt_has_val: bool,
    sub_name: [u8; 32],
    sub_name_len: u8,
    sub_buf: [u8; 64],
    sub_len: u8,
    opt_val: [u8; 64],
    opt_val_len: u8,
}

impl<'a, S: PageStorage + ?Sized> HtmlRenderer<'a, S> {
    #[inline(never)]
    pub fn new(doc: &'a mut Document, storage: &'a mut S, base_url: &'a Url) -> Self {
        doc.clear();
        Self {
            doc,
            storage,
            base_url,
            state: ParseState::Text,
            skip_tag: TAG_NONE,
            skip_step: 0,
            utf8: Utf8Decoder::new(),
            in_entity: false,
            ent_buf: [0; 16],
            ent_len: 0,
            tag_closing: false,
            tag_name: [0; 16],
            tag_name_len: 0,
            attr_name: [0; 16],
            attr_name_len: 0,
            attr_target: AttrTarget::Ignore,
            tag_href: [0; 192],
            tag_href_len: 0,
            tag_name_attr: [0; 32],
            tag_name_attr_len: 0,
            tag_val_attr: [0; 64],
            tag_val_attr_len: 0,
            tag_type_attr: [0; 16],
            tag_type_attr_len: 0,
            tag_checked: false,
            tag_selected: false,
            tag_has_val: false,
            line_buf: [0; 128],
            line_len: 0,
            line_col: 0,
            pending_space: false,
            last_blank: true,
            in_head: false,
            in_title: false,
            in_pre: false,
            table_row_has_cell: false,
            heading_level: 0,
            bold_depth: 0,
            dim_depth: 0,
            quote_depth: 0,
            list_stack: [ListLevel {
                ordered: false,
                counter: 0,
            }; 4],
            list_depth: 0,
            active_link: None,
            active_form: None,
            in_textarea: false,
            in_button: false,
            active_select: None,
            in_option: false,
            opt_selected: false,
            opt_has_val: false,
            sub_name: [0; 32],
            sub_name_len: 0,
            sub_buf: [0; 64],
            sub_len: 0,
            opt_val: [0; 64],
            opt_val_len: 0,
        }
    }

    /// Feeds an arbitrary chunk of HTML bytes into the streaming parser.
    #[inline(never)]
    pub fn feed(&mut self, chunk: &[u8]) {
        for &b in chunk {
            match self.state {
                ParseState::SkipRaw => {
                    self.feed_skip_raw(b);
                    continue;
                }
                ParseState::Comment => {
                    if b == b'-' {
                        self.state = ParseState::CommentDash1;
                    }
                    continue;
                }
                ParseState::CommentDash1 => {
                    self.state = if b == b'-' {
                        ParseState::CommentDash2
                    } else {
                        ParseState::Comment
                    };
                    continue;
                }
                ParseState::CommentDash2 => {
                    if b == b'>' {
                        self.state = ParseState::Text;
                    } else if b != b'-' {
                        self.state = ParseState::Comment;
                    }
                    continue;
                }
                ParseState::Doctype | ParseState::ProcInstr => {
                    if b == b'>' {
                        self.state = ParseState::Text;
                    }
                    continue;
                }
                _ => {}
            }

            if let Some(cp) = self.utf8.feed(b) {
                if cp < 0x80 {
                    self.feed_ascii(cp as u8);
                } else {
                    for &c in transliterate_codepoint(cp) {
                        self.feed_ascii(c);
                    }
                }
            }
        }
    }

    /// Flushes any buffered trailing text or line to the `Document`.
    #[inline(never)]
    pub fn finish(&mut self) {
        self.flush_pending_entity(false);
        if self.line_len > 0 {
            self.flush_line(false);
        }
        if self.doc.title_len > 0 {
            let mut tmp = [0u8; MAX_TITLE_LEN];
            let n = copy_truncated(&mut tmp, self.doc.title());
            self.doc.set_title(&tmp[..n]);
        }
    }

    #[inline(never)]
    fn feed_skip_raw(&mut self, b: u8) {
        let tag: &[u8] = match self.skip_tag {
            TAG_SCRIPT => b"script",
            TAG_STYLE => b"style",
            TAG_SVG => b"svg",
            TAG_NOSCRIPT => b"noscript",
            _ => b"",
        };
        if self.skip_step == 0xFE {
            if b == b'>' {
                self.skip_tag = TAG_NONE;
                self.skip_step = 0;
                self.state = ParseState::Text;
            }
            return;
        }
        if b == b'<' {
            self.skip_step = 1;
            return;
        }
        match self.skip_step {
            0 => {}
            1 => self.skip_step = if b == b'/' { 2 } else { 0 },
            step => {
                let idx = (step - 2) as usize;
                if idx < tag.len() {
                    self.skip_step = if to_ascii_lower(b) == tag[idx] {
                        step + 1
                    } else {
                        0
                    };
                } else if b == b'>' {
                    self.skip_tag = TAG_NONE;
                    self.skip_step = 0;
                    self.state = ParseState::Text;
                } else if is_ascii_ws(b) || b == b'/' {
                    self.skip_step = 0xFE;
                } else {
                    self.skip_step = 0;
                }
            }
        }
    }

    #[inline(never)]
    fn feed_ascii(&mut self, b: u8) {
        match self.state {
            ParseState::Text => {
                if b == b'<' {
                    self.flush_pending_entity(false);
                    self.state = ParseState::TagOpen;
                } else {
                    self.feed_entity_or_char(b, false);
                }
            }
            ParseState::TagOpen => {
                if b == b'!' {
                    self.state = ParseState::Bang1;
                } else if b == b'?' {
                    self.state = ParseState::ProcInstr;
                } else if b == b'/' {
                    self.reset_tag(true);
                    self.state = ParseState::TagName;
                } else if is_ascii_alpha(b) {
                    self.reset_tag(false);
                    self.tag_name[0] = to_ascii_lower(b);
                    self.tag_name_len = 1;
                    self.state = ParseState::TagName;
                } else {
                    self.state = ParseState::Text;
                    self.emit_text_byte(b'<');
                    self.feed_entity_or_char(b, false);
                }
            }
            ParseState::Bang1 => {
                self.state = if b == b'-' {
                    ParseState::Bang2
                } else if b == b'>' {
                    ParseState::Text
                } else {
                    ParseState::Doctype
                };
            }
            ParseState::Bang2 => {
                self.state = if b == b'-' {
                    ParseState::Comment
                } else if b == b'>' {
                    ParseState::Text
                } else {
                    ParseState::Doctype
                };
            }
            ParseState::TagName => {
                if b == b'>' {
                    self.state = ParseState::Text;
                    self.on_tag_complete();
                } else if is_ascii_ws(b) || b == b'/' {
                    self.state = ParseState::AttrWait;
                } else if (self.tag_name_len as usize) < self.tag_name.len() {
                    self.tag_name[self.tag_name_len as usize] = to_ascii_lower(b);
                    self.tag_name_len += 1;
                }
            }
            ParseState::AttrWait => {
                if b == b'>' {
                    self.state = ParseState::Text;
                    self.on_tag_complete();
                } else if !is_ascii_ws(b) && b != b'/' {
                    self.start_attr(b);
                }
            }
            ParseState::AttrName => {
                if b == b'>' {
                    self.commit_bool_attr();
                    self.state = ParseState::Text;
                    self.on_tag_complete();
                } else if b == b'=' {
                    self.begin_attr_val();
                    self.state = ParseState::AttrValStart;
                } else if is_ascii_ws(b) {
                    self.state = ParseState::AttrAfterName;
                } else if b == b'/' {
                    self.commit_bool_attr();
                    self.state = ParseState::AttrWait;
                } else if (self.attr_name_len as usize) < self.attr_name.len() {
                    self.attr_name[self.attr_name_len as usize] = to_ascii_lower(b);
                    self.attr_name_len += 1;
                }
            }
            ParseState::AttrAfterName => {
                if b == b'=' {
                    self.begin_attr_val();
                    self.state = ParseState::AttrValStart;
                } else if b == b'>' {
                    self.commit_bool_attr();
                    self.state = ParseState::Text;
                    self.on_tag_complete();
                } else if !is_ascii_ws(b) {
                    self.commit_bool_attr();
                    if b == b'/' {
                        self.state = ParseState::AttrWait;
                    } else {
                        self.start_attr(b);
                    }
                }
            }
            ParseState::AttrValStart => {
                if b == b'"' || b == b'\'' {
                    self.state = ParseState::AttrValQuoted(b);
                } else if b == b'>' {
                    self.state = ParseState::Text;
                    self.on_tag_complete();
                } else if !is_ascii_ws(b) {
                    self.state = ParseState::AttrValUnquoted;
                    self.feed_entity_or_char(b, true);
                }
            }
            ParseState::AttrValQuoted(q) => {
                if b == q {
                    self.flush_pending_entity(true);
                    self.state = ParseState::AttrWait;
                } else {
                    self.feed_entity_or_char(b, true);
                }
            }
            ParseState::AttrValUnquoted => {
                if b == b'>' {
                    self.flush_pending_entity(true);
                    self.state = ParseState::Text;
                    self.on_tag_complete();
                } else if is_ascii_ws(b) {
                    self.flush_pending_entity(true);
                    self.state = ParseState::AttrWait;
                } else {
                    self.feed_entity_or_char(b, true);
                }
            }
            _ => {}
        }
    }

    fn start_attr(&mut self, first: u8) {
        self.attr_name[0] = to_ascii_lower(first);
        self.attr_name_len = 1;
        self.attr_target = AttrTarget::Ignore;
        self.in_entity = false;
        self.ent_len = 0;
        self.state = ParseState::AttrName;
    }

    #[inline(never)]
    fn reset_tag(&mut self, closing: bool) {
        self.tag_closing = closing;
        self.tag_name_len = 0;
        self.attr_name_len = 0;
        self.attr_target = AttrTarget::Ignore;
        self.tag_href_len = 0;
        self.tag_name_attr_len = 0;
        self.tag_val_attr_len = 0;
        self.tag_type_attr_len = 0;
        self.tag_checked = false;
        self.tag_selected = false;
        self.tag_has_val = false;
        self.in_entity = false;
        self.ent_len = 0;
    }

    #[inline(never)]
    fn emit_decoded_slice(&mut self, s: &[u8], into_attr: bool) {
        for &c in s {
            if into_attr {
                match self.attr_target {
                    AttrTarget::Href if (self.tag_href_len as usize) < self.tag_href.len() => {
                        self.tag_href[self.tag_href_len as usize] = c;
                        self.tag_href_len += 1;
                    }
                    AttrTarget::Name
                        if (self.tag_name_attr_len as usize) < self.tag_name_attr.len() =>
                    {
                        self.tag_name_attr[self.tag_name_attr_len as usize] = c;
                        self.tag_name_attr_len += 1;
                    }
                    AttrTarget::Val | AttrTarget::Placeholder
                        if (self.tag_val_attr_len as usize) < self.tag_val_attr.len() =>
                    {
                        self.tag_val_attr[self.tag_val_attr_len as usize] = c;
                        self.tag_val_attr_len += 1;
                    }
                    AttrTarget::Type
                        if (self.tag_type_attr_len as usize) < self.tag_type_attr.len() =>
                    {
                        self.tag_type_attr[self.tag_type_attr_len as usize] = c;
                        self.tag_type_attr_len += 1;
                    }
                    _ => {}
                }
            } else {
                self.emit_text_byte(c);
            }
        }
    }

    #[inline(never)]
    fn feed_entity_or_char(&mut self, b: u8, into_attr: bool) {
        if self.in_entity {
            if b == b';' {
                let mut decoded = [0u8; 8];
                let mut ent_copy = [0u8; 16];
                let elen = copy_truncated(&mut ent_copy, &self.ent_buf[..self.ent_len as usize]);
                self.in_entity = false;
                self.ent_len = 0;
                if let Some(n) = decode_entity(&ent_copy[..elen], &mut decoded) {
                    self.emit_decoded_slice(&decoded[..n], into_attr);
                } else {
                    self.emit_decoded_slice(b"&", into_attr);
                    self.emit_decoded_slice(&ent_copy[..elen], into_attr);
                    self.emit_decoded_slice(b";", into_attr);
                }
                return;
            }
            if (is_ascii_alnum(b) || b == b'#') && (self.ent_len as usize) < 12 {
                self.ent_buf[self.ent_len as usize] = b;
                self.ent_len += 1;
                return;
            }
            self.flush_pending_entity(into_attr);
        }
        if b == b'&' {
            self.in_entity = true;
            self.ent_len = 0;
        } else {
            self.emit_decoded_slice(&[b], into_attr);
        }
    }

    #[inline(never)]
    fn flush_pending_entity(&mut self, into_attr: bool) {
        if !self.in_entity {
            return;
        }
        let mut ent_copy = [0u8; 16];
        let elen = copy_truncated(&mut ent_copy, &self.ent_buf[..self.ent_len as usize]);
        self.in_entity = false;
        self.ent_len = 0;
        self.emit_decoded_slice(b"&", into_attr);
        self.emit_decoded_slice(&ent_copy[..elen], into_attr);
    }

    #[inline(never)]
    fn commit_bool_attr(&mut self) {
        let an = &self.attr_name[..(self.attr_name_len as usize).min(16)];
        if an == b"checked" {
            self.tag_checked = true;
        } else if an == b"selected" {
            self.tag_selected = true;
        }
        self.attr_name_len = 0;
        self.attr_target = AttrTarget::Ignore;
    }

    #[inline(never)]
    fn begin_attr_val(&mut self) {
        let an = &self.attr_name[..(self.attr_name_len as usize).min(16)];
        self.attr_target = if an == b"href" || an == b"action" || an == b"alt" {
            self.tag_href_len = 0;
            AttrTarget::Href
        } else if an == b"name" {
            self.tag_name_attr_len = 0;
            AttrTarget::Name
        } else if an == b"value" {
            self.tag_val_attr_len = 0;
            self.tag_has_val = true;
            AttrTarget::Val
        } else if an == b"placeholder" && !self.tag_has_val && self.tag_val_attr_len == 0 {
            AttrTarget::Placeholder
        } else if an == b"type" || an == b"method" {
            self.tag_type_attr_len = 0;
            AttrTarget::Type
        } else {
            if an == b"checked" {
                self.tag_checked = true;
            } else if an == b"selected" {
                self.tag_selected = true;
            }
            AttrTarget::Ignore
        };
        self.attr_name_len = 0;
    }

    #[inline(never)]
    fn emit_text_byte(&mut self, b: u8) {
        if self.in_title {
            let c = if is_ascii_ws(b) { b' ' } else { b };
            if c == b' '
                && (self.doc.title_len == 0
                    || self.doc.title[self.doc.title_len as usize - 1] == b' ')
            {
                return;
            }
            if (0x20..=0x7E).contains(&c) && (self.doc.title_len as usize) < MAX_TITLE_LEN {
                self.doc.title[self.doc.title_len as usize] = c;
                self.doc.title_len += 1;
            }
            return;
        }
        if self.in_head {
            return;
        }
        if self.in_textarea || self.in_option || self.in_button {
            let c = if is_ascii_ws(b) { b' ' } else { b };
            if (0x20..=0x7E).contains(&c) && (self.sub_len as usize) < self.sub_buf.len() {
                if c == b' '
                    && !self.in_textarea
                    && (self.sub_len == 0 || self.sub_buf[self.sub_len as usize - 1] == b' ')
                {
                    return;
                }
                self.sub_buf[self.sub_len as usize] = c;
                self.sub_len += 1;
            }
            return;
        }
        if self.active_select.is_some() {
            return;
        }
        if self.in_pre {
            if b == b'\r' {
                return;
            }
            if b == b'\n' {
                self.flush_line(true);
                return;
            }
            if b == b'\t' {
                let spaces = 4 - (self.line_col % 4);
                let mut k = 0;
                while k < spaces {
                    self.put_char(b' ');
                    k += 1;
                }
                return;
            }
            if (0x20..=0x7E).contains(&b) {
                self.put_char(b);
            }
            return;
        }
        if is_ascii_ws(b) {
            if self.line_col > self.line_margin() {
                self.pending_space = true;
            }
            return;
        }
        if !(0x20..=0x7E).contains(&b) {
            return;
        }
        if self.pending_space {
            self.pending_space = false;
            if self.line_col > self.line_margin() {
                self.put_char(b' ');
            }
        }
        self.put_char(b);
    }

    fn current_style(&self) -> u8 {
        if self.heading_level > 0 {
            STYLE_HEADING
        } else if self.bold_depth > 0 {
            STYLE_BOLD
        } else if self.dim_depth > 0 || self.quote_depth > 0 {
            STYLE_DIM
        } else {
            STYLE_NORMAL
        }
    }

    fn line_margin(&self) -> u8 {
        let m = self.list_depth.saturating_mul(2) + self.quote_depth.saturating_mul(2);
        m.min(16)
    }

    #[inline(never)]
    fn ensure_line_prefix(&mut self) {
        if self.line_len > 0 {
            return;
        }
        let mut q = 0;
        while q < self.quote_depth && self.line_col + 2 < VIEW_COLS as u8 {
            self.push_raw_style(STYLE_DIM);
            self.push_raw_vis(b'|');
            self.push_raw_vis(b' ');
            q += 1;
        }
        let target = self.line_margin();
        while self.line_col < target {
            self.push_raw_vis(b' ');
        }
        let st = self.current_style();
        if st != STYLE_NORMAL {
            self.push_raw_style(st);
        }
        if self.active_link.is_some() {
            self.push_raw_style(STYLE_LINK_START);
        }
    }

    fn push_raw_style(&mut self, style: u8) {
        if (self.line_len as usize) < self.line_buf.len() {
            self.line_buf[self.line_len as usize] = style;
            self.line_len += 1;
        }
    }

    fn push_raw_vis(&mut self, b: u8) {
        if (self.line_len as usize) < self.line_buf.len() {
            self.line_buf[self.line_len as usize] = b;
            self.line_len += 1;
            self.line_col = self.line_col.saturating_add(1);
        }
    }

    #[inline(never)]
    fn put_char(&mut self, b: u8) {
        self.ensure_line_prefix();
        if (self.line_col as usize) >= VIEW_COLS
            || (self.line_len as usize) + 2 >= self.line_buf.len()
        {
            if b == b' ' {
                self.flush_line(false);
                return;
            }
            self.wrap_before_char();
            self.ensure_line_prefix();
        }
        self.push_raw_vis(b);
    }

    #[inline(never)]
    fn put_str(&mut self, s: &[u8]) {
        for &c in s {
            self.put_char(c);
        }
    }

    #[inline(never)]
    fn wrap_before_char(&mut self) {
        let margin = self.line_margin() as usize;
        let mut split_byte: Option<usize> = None;
        let mut split_col: usize = 0;
        let mut vis_col: usize = 0;
        let mut i = 0;
        while i < self.line_len as usize {
            let c = self.line_buf[i];
            if !is_style_byte(c) {
                if c == b' ' && vis_col > margin {
                    split_byte = Some(i);
                    split_col = vis_col;
                }
                vis_col += 1;
            }
            i += 1;
        }

        if let Some(sb) = split_byte {
            let mut tail = [0u8; 80];
            let tlen = copy_truncated(&mut tail, &self.line_buf[sb + 1..self.line_len as usize]);
            self.line_len = sb as u8;
            self.line_col = split_col as u8;

            let moved_link = match self.active_link {
                Some(li) => {
                    let l = &self.doc.links[li as usize];
                    l.line_idx == self.doc.line_count && (l.col_start as usize) > split_col
                }
                None => false,
            };

            self.flush_line(false);
            self.ensure_line_prefix();
            if moved_link {
                if let Some(li) = self.active_link {
                    self.doc.links[li as usize].line_idx = self.doc.line_count;
                    self.doc.links[li as usize].col_start = self.line_col;
                }
            }
            for &c in &tail[..tlen] {
                if is_style_byte(c) {
                    self.push_raw_style(c);
                } else {
                    self.push_raw_vis(c);
                }
            }
        } else {
            self.flush_line(false);
        }
    }

    #[inline(never)]
    fn flush_line(&mut self, allow_empty: bool) {
        self.pending_space = false;
        if !self.in_pre {
            while self.line_len > 0 && self.line_buf[self.line_len as usize - 1] == b' ' {
                self.line_len -= 1;
                self.line_col = self.line_col.saturating_sub(1);
            }
        }
        if self.line_col == 0 && !allow_empty {
            self.line_len = 0;
            return;
        }
        let target_line = self.doc.line_count;
        if let Some(li) = self.active_link {
            let l = &mut self.doc.links[li as usize];
            if l.line_idx == target_line && self.line_col > l.col_start {
                l.col_end = self.line_col;
            }
        }
        let mut tmp = [0u8; 128];
        let n = copy_truncated(&mut tmp, &self.line_buf[..self.line_len as usize]);
        let _ = self.doc.push_line(self.storage, &tmp[..n]);
        self.last_blank = self.line_col == 0;
        self.line_len = 0;
        self.line_col = 0;
    }

    #[inline(never)]
    fn break_line(&mut self) {
        if self.line_col > self.line_margin() || self.line_len > 0 {
            self.flush_line(false);
        }
    }

    #[inline(never)]
    fn blank_line(&mut self) {
        self.break_line();
        if !self.last_blank && self.doc.line_count > 0 {
            let _ = self.doc.push_line(self.storage, &[]);
            self.last_blank = true;
        }
    }

    #[inline(never)]
    fn push_rule_line(&mut self, style: u8, ch: u8, count: usize) {
        let mut rule = [0u8; 78];
        let c = count.min(76);
        rule[0] = style;
        rule[1..1 + c].fill(ch);
        rule[1 + c] = STYLE_NORMAL;
        let _ = self.doc.push_line(self.storage, &rule[..c + 2]);
        self.last_blank = false;
    }

    fn apply_style_change(&mut self) {
        if self.line_len > 0 {
            let st = self.current_style();
            self.push_raw_style(st);
        }
    }

    #[inline(never)]
    fn ensure_active_form(&mut self) -> Option<u8> {
        if let Some(fi) = self.active_form {
            return Some(fi);
        }
        let mut ubuf = [0u8; 224];
        let ulen = self.base_url.format(&mut ubuf);
        let fi = self.doc.add_form(Method::Get, &ubuf[..ulen])? as u8;
        self.active_form = Some(fi);
        Some(fi)
    }

    #[inline(never)]
    fn finish_pending_option(&mut self) {
        if !self.in_option {
            return;
        }
        self.in_option = false;
        if let Some(sel_idx) = self.active_select {
            let mut lbl = [0u8; 64];
            let llen = copy_truncated(&mut lbl, trim_ascii(&self.sub_buf[..self.sub_len as usize]));
            let mut val = [0u8; 64];
            let vlen = if self.opt_has_val {
                copy_truncated(&mut val, &self.opt_val[..self.opt_val_len as usize])
            } else {
                copy_truncated(&mut val, &lbl[..llen])
            };
            self.doc.append_select_option(
                sel_idx as usize,
                &val[..vlen],
                &lbl[..llen],
                self.opt_selected,
            );
        }
        self.sub_len = 0;
        self.opt_val_len = 0;
        self.opt_selected = false;
        self.opt_has_val = false;
    }

    #[inline(never)]
    fn emit_widget_slot(&mut self, placeholder: &[u8]) -> (u16, u8, u8) {
        let width = placeholder.len();
        if self.pending_space && self.line_col > self.line_margin() {
            self.pending_space = false;
            if (self.line_col as usize) + 1 + width <= VIEW_COLS {
                self.put_char(b' ');
            } else {
                self.flush_line(false);
            }
        }
        self.ensure_line_prefix();
        if (self.line_col as usize) + width > VIEW_COLS {
            self.flush_line(false);
            self.ensure_line_prefix();
        }
        let line_idx = self.doc.line_count;
        let col_start = self.line_col;
        self.push_raw_style(STYLE_FORM_FIELD);
        for &c in placeholder {
            self.push_raw_vis(c);
        }
        let col_end = self.line_col;
        let st = self.current_style();
        self.push_raw_style(st);
        self.pending_space = true;
        (line_idx, col_start, col_end)
    }

    #[inline(never)]
    fn emit_submit_slot(&mut self, label: &[u8]) -> (u16, u8, u8) {
        let mut lbl = [0u8; 24];
        let mut pos = 0;
        append_bytes(&mut lbl, &mut pos, b"[ ");
        let take = label.len().min(20);
        append_bytes(&mut lbl, &mut pos, &label[..take]);
        append_bytes(&mut lbl, &mut pos, b" ]");
        self.emit_widget_slot(&lbl[..pos])
    }

    #[inline(never)]
    fn on_tag_complete(&mut self) {
        let tlen = self.tag_name_len as usize;
        if tlen == 0 {
            return;
        }
        let closing = self.tag_closing;

        // Fast check for headings h1..h6
        if tlen == 2
            && self.tag_name[0] == b'h'
            && self.tag_name[1] >= b'1'
            && self.tag_name[1] <= b'6'
        {
            let lvl = self.tag_name[1] - b'0';
            if !closing {
                self.blank_line();
                self.heading_level = lvl;
                self.apply_style_change();
            } else {
                let was_lvl = self.heading_level;
                self.break_line();
                self.heading_level = 0;
                if was_lvl == 1 || was_lvl == 2 {
                    self.push_rule_line(STYLE_HEADING, if was_lvl == 1 { b'=' } else { b'-' }, 40);
                }
                self.blank_line();
            }
            return;
        }

        let id = lookup_tag_id(&self.tag_name[..tlen]);
        if id == TAG_NONE {
            return;
        }

        if !closing && id <= TAG_NOSCRIPT {
            self.skip_tag = id;
            self.skip_step = 0;
            self.state = ParseState::SkipRaw;
            return;
        }
        if id == TAG_HEAD {
            self.in_head = !closing;
            return;
        }
        if id == TAG_BODY {
            if !closing {
                self.in_head = false;
                self.in_title = false;
            }
            return;
        }
        if id == TAG_TITLE {
            self.in_title = !closing;
            return;
        }
        if self.in_head {
            return;
        }

        if self.in_textarea && closing && id == TAG_TEXTAREA {
            self.finish_textarea();
            return;
        }
        if self.in_button && closing && id == TAG_BUTTON {
            self.finish_button();
            return;
        }
        if self.active_select.is_some() {
            if id == TAG_OPTION {
                if !closing {
                    self.finish_pending_option();
                    self.in_option = true;
                    self.opt_selected = self.tag_selected;
                    self.opt_has_val = self.tag_has_val;
                    self.opt_val_len = copy_truncated(
                        &mut self.opt_val,
                        &self.tag_val_attr[..self.tag_val_attr_len as usize],
                    ) as u8;
                    self.sub_len = 0;
                } else {
                    self.finish_pending_option();
                }
                return;
            }
            if closing && id == TAG_SELECT {
                self.finish_pending_option();
                if let Some(sel_idx) = self.active_select.take() {
                    let (lidx, c0, c1) = self.emit_widget_slot(b"<select___________v>");
                    let inp = &mut self.doc.inputs[sel_idx as usize];
                    inp.line_idx = lidx;
                    inp.col_start = c0;
                    inp.col_end = c1;
                }
                return;
            }
        }

        match id {
            TAG_P => self.blank_line(),
            TAG_BR if !closing => self.flush_line(true),
            TAG_HR if !closing => {
                self.break_line();
                self.push_rule_line(STYLE_DIM, b'-', 76);
            }
            TAG_BLOCK => self.break_line(),
            TAG_UL | TAG_OL => {
                self.break_line();
                if !closing {
                    if (self.list_depth as usize) < self.list_stack.len() {
                        self.list_stack[self.list_depth as usize] = ListLevel {
                            ordered: id == TAG_OL,
                            counter: 0,
                        };
                        self.list_depth += 1;
                    }
                } else {
                    self.list_depth = self.list_depth.saturating_sub(1);
                    if self.list_depth == 0 {
                        self.blank_line();
                    }
                }
            }
            TAG_LI => self.handle_li(closing),
            TAG_QUOTE => {
                self.break_line();
                if !closing {
                    self.quote_depth = self.quote_depth.saturating_add(1).min(4);
                } else {
                    self.quote_depth = self.quote_depth.saturating_sub(1);
                    self.blank_line();
                }
            }
            TAG_PRE => {
                if !closing {
                    self.blank_line();
                    self.in_pre = true;
                } else {
                    self.break_line();
                    self.in_pre = false;
                    self.blank_line();
                }
            }
            TAG_BOLD => {
                self.bold_depth = if !closing {
                    self.bold_depth.saturating_add(1)
                } else {
                    self.bold_depth.saturating_sub(1)
                };
                self.apply_style_change();
            }
            TAG_DIM => {
                self.dim_depth = if !closing {
                    self.dim_depth.saturating_add(1)
                } else {
                    self.dim_depth.saturating_sub(1)
                };
                self.apply_style_change();
            }
            TAG_TABLE => {
                self.break_line();
                if closing {
                    self.table_row_has_cell = false;
                    self.blank_line();
                }
            }
            TAG_TR => {
                self.break_line();
                self.table_row_has_cell = false;
            }
            TAG_TD | TAG_TH => {
                if !closing {
                    if self.table_row_has_cell {
                        self.pending_space = false;
                        self.put_str(b" | ");
                    }
                    self.table_row_has_cell = true;
                    if id == TAG_TH {
                        self.bold_depth = self.bold_depth.saturating_add(1);
                        self.apply_style_change();
                    }
                } else if id == TAG_TH {
                    self.bold_depth = self.bold_depth.saturating_sub(1);
                    self.apply_style_change();
                }
            }
            TAG_A => self.handle_anchor(closing),
            TAG_IMG if !closing => self.handle_img(),
            TAG_FORM => self.handle_form_tag(closing),
            TAG_INPUT if !closing => self.handle_input_tag(),
            TAG_BUTTON if !closing => {
                let t = trim_ascii(&self.tag_type_attr[..self.tag_type_attr_len as usize]);
                if t.is_empty() || eq_ignore_ascii_case(t, b"submit") {
                    self.in_button = true;
                    self.sub_len = 0;
                    self.sub_name_len = copy_truncated(
                        &mut self.sub_name,
                        &self.tag_name_attr[..self.tag_name_attr_len as usize],
                    ) as u8;
                    self.opt_val_len = copy_truncated(
                        &mut self.opt_val,
                        &self.tag_val_attr[..self.tag_val_attr_len as usize],
                    ) as u8;
                }
            }
            TAG_TEXTAREA if !closing => {
                self.in_textarea = true;
                self.sub_len = 0;
                self.sub_name_len = copy_truncated(
                    &mut self.sub_name,
                    &self.tag_name_attr[..self.tag_name_attr_len as usize],
                ) as u8;
            }
            TAG_SELECT if !closing => {
                if let Some(fi) = self.ensure_active_form() {
                    let pool_off = self.doc.select_pool_len;
                    if let Some(idx) = self.doc.push_input(
                        fi,
                        InputKind::Select,
                        0,
                        0,
                        0,
                        false,
                        &self.tag_name_attr[..self.tag_name_attr_len as usize],
                        b"",
                    ) {
                        self.doc.inputs[idx].opt_off = pool_off;
                        self.active_select = Some(idx as u8);
                    }
                }
            }
            _ => {}
        }
    }

    #[inline(never)]
    fn handle_li(&mut self, closing: bool) {
        self.break_line();
        if closing {
            return;
        }
        self.ensure_line_prefix();
        if self.list_depth > 0 {
            let top = &mut self.list_stack[(self.list_depth - 1) as usize];
            if top.ordered {
                top.counter = top.counter.saturating_add(1);
                let num = top.counter as u32;
                let mut nbuf = [0u8; 10];
                let mut npos = 0;
                append_u32(&mut nbuf, &mut npos, num);
                append_bytes(&mut nbuf, &mut npos, b". ");
                self.put_str(&nbuf[..npos]);
                return;
            }
        }
        self.put_str(b"* ");
    }

    #[inline(never)]
    fn handle_anchor(&mut self, closing: bool) {
        if !closing {
            if self.tag_href_len == 0 {
                return;
            }
            let mut resolved = Url::empty();
            if !self
                .base_url
                .resolve_relative_into(&self.tag_href[..self.tag_href_len as usize], &mut resolved)
            {
                return;
            }
            let mut ubuf = [0u8; 224];
            let ulen = resolved.format(&mut ubuf);
            if self.pending_space && self.line_col > self.line_margin() {
                self.pending_space = false;
                self.put_char(b' ');
            }
            self.ensure_line_prefix();
            if (self.line_col as usize) + 5 > VIEW_COLS {
                self.flush_line(false);
                self.ensure_line_prefix();
            }
            let line_idx = self.doc.line_count;
            let col_start = self.line_col;
            if let Some(li) = self
                .doc
                .add_link(line_idx, col_start, col_start, &ubuf[..ulen])
            {
                self.active_link = Some(li as u8);
                self.push_raw_style(STYLE_LINK_START);
                let mut nbuf = [0u8; 8];
                let mut npos = 0;
                append_byte(&mut nbuf, &mut npos, b'[');
                append_u32(&mut nbuf, &mut npos, (li + 1) as u32);
                append_byte(&mut nbuf, &mut npos, b']');
                self.put_str(&nbuf[..npos]);
            }
        } else if let Some(li) = self.active_link.take() {
            let l = &mut self.doc.links[li as usize];
            if l.line_idx == self.doc.line_count {
                l.col_end = self.line_col;
            }
            self.push_raw_style(STYLE_LINK_END);
            let st = self.current_style();
            self.push_raw_style(st);
        }
    }

    #[inline(never)]
    fn handle_img(&mut self) {
        let alt = trim_ascii(&self.tag_href[..self.tag_href_len as usize]);
        if alt.is_empty() {
            return;
        }
        let mut ibuf = [0u8; 64];
        let mut ipos = 0;
        append_bytes(&mut ibuf, &mut ipos, b"[IMG: ");
        append_bytes(&mut ibuf, &mut ipos, &alt[..alt.len().min(54)]);
        append_byte(&mut ibuf, &mut ipos, b']');
        if self.pending_space && self.line_col > self.line_margin() {
            self.pending_space = false;
            self.put_char(b' ');
        }
        self.ensure_line_prefix();
        self.push_raw_style(STYLE_DIM);
        self.put_str(&ibuf[..ipos]);
        let st = self.current_style();
        self.push_raw_style(st);
        self.pending_space = true;
    }

    #[inline(never)]
    fn handle_form_tag(&mut self, closing: bool) {
        self.break_line();
        if closing {
            self.active_form = None;
            self.blank_line();
            return;
        }
        let method = if eq_ignore_ascii_case(
            &self.tag_type_attr[..self.tag_type_attr_len as usize],
            b"post",
        ) {
            Method::Post
        } else {
            Method::Get
        };
        let mut resolved = Url::empty();
        let action = trim_ascii(&self.tag_href[..self.tag_href_len as usize]);
        let mut ubuf = [0u8; 224];
        let ulen =
            if !action.is_empty() && self.base_url.resolve_relative_into(action, &mut resolved) {
                resolved.format(&mut ubuf)
            } else {
                self.base_url.format(&mut ubuf)
            };
        self.active_form = self.doc.add_form(method, &ubuf[..ulen]).map(|x| x as u8);
    }

    #[inline(never)]
    fn finish_textarea(&mut self) {
        self.in_textarea = false;
        if let Some(fi) = self.ensure_active_form() {
            let (lidx, c0, c1) = self.emit_widget_slot(b"[__________________]");
            let val = trim_ascii(&self.sub_buf[..self.sub_len as usize]);
            let _ = self.doc.push_input(
                fi,
                InputKind::Textarea,
                lidx,
                c0,
                c1,
                false,
                &self.sub_name[..self.sub_name_len as usize],
                val,
            );
        }
        self.sub_len = 0;
        self.sub_name_len = 0;
    }

    #[inline(never)]
    fn finish_button(&mut self) {
        self.in_button = false;
        if let Some(fi) = self.ensure_active_form() {
            let mut raw_copy = [0u8; 64];
            let rlen = {
                let trimmed = trim_ascii(&self.sub_buf[..self.sub_len as usize]);
                copy_truncated(
                    &mut raw_copy,
                    if trimmed.is_empty() {
                        b"Submit"
                    } else {
                        trimmed
                    },
                )
            };
            let (lidx, c0, c1) = self.emit_submit_slot(&raw_copy[..rlen]);
            let val_src = if self.opt_val_len > 0 {
                &self.opt_val[..self.opt_val_len as usize]
            } else {
                &raw_copy[..rlen]
            };
            let _ = self.doc.push_input(
                fi,
                InputKind::Submit,
                lidx,
                c0,
                c1,
                false,
                &self.sub_name[..self.sub_name_len as usize],
                val_src,
            );
        }
        self.sub_len = 0;
        self.sub_name_len = 0;
        self.opt_val_len = 0;
    }

    #[inline(never)]
    fn handle_input_tag(&mut self) {
        let t = trim_ascii(&self.tag_type_attr[..self.tag_type_attr_len as usize]);
        if eq_ignore_ascii_case(t, b"button") || eq_ignore_ascii_case(t, b"reset") {
            return;
        }
        let mut kind = InputKind::Text;
        for &(kname, k) in INPUT_TYPE_MAP {
            if eq_ignore_ascii_case(t, kname) {
                kind = k;
                break;
            }
        }
        let fi = match self.ensure_active_form() {
            Some(f) => f,
            None => return,
        };

        let raw_val = &self.tag_val_attr[..self.tag_val_attr_len as usize];
        let val_slice: &[u8] = if kind == InputKind::Checkbox && !self.tag_has_val {
            b"on"
        } else if kind == InputKind::Submit && raw_val.is_empty() {
            b"Submit"
        } else if self.tag_has_val || kind == InputKind::Submit || kind == InputKind::Hidden {
            raw_val
        } else {
            b""
        };
        let mut val_copy = [0u8; 64];
        let vlen = copy_truncated(&mut val_copy, val_slice);

        let (lidx, c0, c1) = match kind {
            InputKind::Hidden => (0, 0, 0),
            InputKind::Checkbox => {
                self.emit_widget_slot(if self.tag_checked { b"[X]" } else { b"[ ]" })
            }
            InputKind::Radio => {
                self.emit_widget_slot(if self.tag_checked { b"(*)" } else { b"( )" })
            }
            InputKind::Submit => self.emit_submit_slot(&val_copy[..vlen]),
            _ => self.emit_widget_slot(b"[__________________]"),
        };

        let _ = self.doc.push_input(
            fi,
            kind,
            lidx,
            c0,
            c1,
            self.tag_checked,
            &self.tag_name_attr[..self.tag_name_attr_len as usize],
            &val_copy[..vlen],
        );
    }
}

/// Streaming plain-text renderer for `text/plain`, `file://`, Gopher type `0`, and View Source (`\`).
pub struct PlainTextRenderer<'a, S: PageStorage + ?Sized> {
    doc: &'a mut Document,
    storage: &'a mut S,
    line_buf: [u8; VIEW_COLS],
    line_len: usize,
    utf8: Utf8Decoder,
}

impl<'a, S: PageStorage + ?Sized> PlainTextRenderer<'a, S> {
    #[inline(never)]
    pub fn new(doc: &'a mut Document, storage: &'a mut S, title: &[u8]) -> Self {
        doc.clear();
        doc.set_title(title);
        Self {
            doc,
            storage,
            line_buf: [0; VIEW_COLS],
            line_len: 0,
            utf8: Utf8Decoder::new(),
        }
    }

    #[inline(never)]
    pub fn feed(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if let Some(cp) = self.utf8.feed(b) {
                if cp < 0x80 {
                    self.push_ascii(cp as u8);
                } else {
                    for &c in transliterate_codepoint(cp) {
                        self.push_ascii(c);
                    }
                }
            }
        }
    }

    #[inline(never)]
    pub fn finish(&mut self) {
        if self.line_len > 0 {
            self.flush();
        }
    }

    #[inline(never)]
    fn push_ascii(&mut self, b: u8) {
        if b == b'\r' {
            return;
        }
        if b == b'\n' {
            self.flush();
            return;
        }
        if b == b'\t' {
            let spaces = 4 - (self.line_len % 4);
            let mut k = 0;
            while k < spaces {
                self.push_vis(b' ');
                k += 1;
            }
            return;
        }
        self.push_vis(if (0x20..=0x7E).contains(&b) { b } else { b'.' });
    }

    fn push_vis(&mut self, c: u8) {
        if self.line_len >= VIEW_COLS {
            self.flush();
        }
        self.line_buf[self.line_len] = c;
        self.line_len += 1;
    }

    #[inline(never)]
    fn flush(&mut self) {
        let mut tmp = [0u8; VIEW_COLS];
        let n = copy_truncated(&mut tmp, &self.line_buf[..self.line_len]);
        let _ = self.doc.push_line(self.storage, &tmp[..n]);
        self.line_len = 0;
    }
}
