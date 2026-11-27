//! MCGA Mode `13h` (`320x200x256`) live neural training dashboard.
//!
//! Renders a compact 5x8 bitmap font, real-time scrolling loss curve (3 px/step)
//! with shaded area fill and `ln(V)` reference baseline, live generated text
//! panel, and key controls bar using fast strip blits so startup and per-step
//! UI updates take only milliseconds on an 8 MHz Intel 8086.

#![allow(unknown_lints, clippy::manual_is_multiple_of, clippy::needless_range_loop)]

use wasm86_sdk::fixed::Fix16;
use wasm86_sdk::video;

use crate::model::BASELINE_LOSS;

const W: usize = video::WIDTH;
const H: usize = video::HEIGHT;

// Palette indices (16 custom colors programmed via VGA/MCGA DAC).
const C_BG: u8 = 0; // Deep midnight navy
const C_PANEL: u8 = 1; // Dark panel slate
const C_HEADER: u8 = 2; // Top bar indigo
const C_BORDER: u8 = 3; // Crisp steel blue frame
const C_GRID: u8 = 4; // Dim plot gridlines
const C_BASE: u8 = 5; // Baseline ln(V) amber-red
const C_WHITE: u8 = 6; // Bright white text
const C_GOLD: u8 = 7; // Warm gold title & accents
const C_CYAN: u8 = 8; // Electric cyan badges
const C_EMERALD: u8 = 9; // Primary loss curve emerald
const C_FILL_HI: u8 = 10; // Upper area-under-curve teal
const C_FILL_LO: u8 = 11; // Lower area-under-curve dark teal
const C_ICE: u8 = 12; // Secondary HUD & axis labels
const C_MUTED: u8 = 13; // Muted status badges
const C_CORAL: u8 = 14; // High-loss / PAUSED highlight
const C_LIME: u8 = 15; // Active status LED & cursor head

/// 16-entry 6-bit RGB DAC palette (`0..=63`).
#[rustfmt::skip]
const PALETTE: [u8; 16 * 3] = [
     3,  5, 11, //  0: C_BG
     6,  9, 18, //  1: C_PANEL
    10, 16, 32, //  2: C_HEADER
    20, 30, 48, //  3: C_BORDER
    12, 18, 30, //  4: C_GRID
    44, 18, 18, //  5: C_BASE
    63, 63, 63, //  6: C_WHITE
    63, 48, 14, //  7: C_GOLD
    14, 58, 63, //  8: C_CYAN
    16, 63, 34, //  9: C_EMERALD
     8, 32, 26, // 10: C_FILL_HI
     6, 17, 22, // 11: C_FILL_LO
    36, 46, 58, // 12: C_ICE
    24, 32, 46, // 13: C_MUTED
    63, 24, 20, // 14: C_CORAL
    42, 63, 20, // 15: C_LIME
];

// Plot geometry: inner area x in 28..313 (285 px = 95 steps * 3 px/step), y in 30..130 (100 px).
const PLOT_X: usize = 28;
const PLOT_Y: usize = 30;
const STEP_PX: usize = 3;
const MAX_PTS: usize = 95;
const PLOT_W: usize = MAX_PTS * STEP_PX; // 285 px
const PLOT_H: usize = 100;
const SCROLL_PTS: usize = 16;

/// Maximum plotted loss value (`3.8` nats in Q16.16 = `249_037`), giving room
/// above `ln(26) = 3.26` for its crisp label without overlapping the 3.0 grid.
const MAX_PLOT_LOSS: i32 = 249_037;
const GRID_Y0: usize = loss_to_plot_y_const(3 << 16);
const GRID_Y1: usize = loss_to_plot_y_const(2 << 16);
const GRID_Y2: usize = loss_to_plot_y_const(1 << 16);
const BASE_Y: usize = loss_to_plot_y_const(BASELINE_LOSS.0);

// Sample panel geometry: frame at x=6..314, y=135..187.
const SAMP_X: usize = 6;
const SAMP_Y: usize = 135;
const SAMP_W: usize = 308;
const SAMP_H: usize = 52;
const SAMP_COLS: usize = 49;

/// Height of the reusable horizontal strip buffer (covers any 8px text row + padding).
const STRIP_H: usize = 10;

const fn loss_to_plot_y_const(raw: i32) -> usize {
    let clamped = if raw < 0 {
        0u32
    } else if raw > MAX_PLOT_LOSS {
        MAX_PLOT_LOSS as u32
    } else {
        raw as u32
    };
    let span = (PLOT_H - 5) as u32;
    let from_bot = ((clamped >> 4) * span) / ((MAX_PLOT_LOSS as u32) >> 4);
    (PLOT_H - 3) - (from_bot as usize)
}

/// Persistent UI state (~3.4 KB, all-zero so it stays in BSS).
pub struct Dashboard {
    hist_y: [u8; MAX_PTS],
    count: usize,
    base_step: u32,
    strip: [u8; W * STRIP_H],
}

impl Dashboard {
    /// Zero-initialized dashboard suitable for static BSS storage.
    pub const fn zeroed() -> Self {
        Self { hist_y: [0; MAX_PTS], count: 0, base_step: 0, strip: [0; W * STRIP_H] }
    }

    /// Switches to Mode `13h`, programs the custom DAC palette, and draws static chrome.
    #[inline(never)]
    pub fn enter(&mut self) {
        video::enter_mode13();
        video::set_palette_block(0, &PALETTE);
        self.count = 0;
        self.base_step = 0;
        self.draw_full_chrome();
    }

    /// Resets the loss curve history and clears the plot panel.
    #[inline(never)]
    pub fn reset_plot(&mut self) {
        self.count = 0;
        self.base_step = 0;
        self.redraw_plot_all();
    }

    #[inline(never)]
    fn draw_full_chrome(&mut self) {
        // Fill 320x200 screen with C_BG in 20 strip blits.
        self.strip.fill(C_BG);
        let mut y = 0;
        while y < H {
            video::blit((y * W) as u16, &self.strip);
            y += STRIP_H;
        }

        // Top title bar (y = 0..13).
        self.strip.fill(C_HEADER);
        self.draw_str_strip(16, 2, b"8086 NEURAL TRAINER", C_GOLD);
        self.draw_str_strip(212, 2, b"1902P FIX16 LM", C_CYAN);
        video::blit(0, &self.strip);
        self.fill_rect_solid(0, 10, W, 3, C_HEADER);
        self.fill_rect_solid(0, 13, W, 1, C_BORDER);

        // Plot frame & aligned Y-axis labels (3.0, 2.0, 1.0, 0.0).
        self.draw_frame(PLOT_X - 1, PLOT_Y - 1, PLOT_W + 2, PLOT_H + 2, C_BORDER);
        const Y_TICKS: [(usize, &[u8; 3]); 4] = [
            (PLOT_Y + GRID_Y0 - 3, b"3.0"),
            (PLOT_Y + GRID_Y1 - 3, b"2.0"),
            (PLOT_Y + GRID_Y2 - 3, b"1.0"),
            (PLOT_Y + PLOT_H - 7, b"0.0"),
        ];
        for &(ty, label) in &Y_TICKS {
            self.draw_str_direct(4, ty, label, C_ICE, C_BG);
        }
        self.redraw_plot_all();

        // Sample panel frame + header.
        self.draw_frame(SAMP_X, SAMP_Y, SAMP_W, SAMP_H, C_BORDER);
        self.fill_rect_solid(SAMP_X + 1, SAMP_Y + 1, SAMP_W - 2, SAMP_H - 2, C_PANEL);
        self.prep_samp_strip(true);
        self.draw_str_strip(SAMP_X + 6, 1, b"LIVE 8086 OUTPUT", C_GOLD);
        self.draw_str_strip(SAMP_X + SAMP_W - 84, 1, b"C:4 H:4 V:26", C_ICE);
        video::blit(((SAMP_Y + 2) * W) as u16, &self.strip);

        // Bottom controls bar (y = 189..199).
        self.strip.fill(C_BG);
        self.draw_str_strip(8, 2, b"[SPC]Sample [R]Reset [P]Pause [M]Snd [ESC]Quit", C_ICE);
        video::blit((189 * W) as u16, &self.strip);
    }

    /// Updates the status LED and telemetry strip (`y = 17..27`).
    #[inline(never)]
    pub fn draw_hud(
        &mut self,
        step: u32,
        loss: Fix16,
        min_loss: Fix16,
        sps_tenths: u32,
        paused: bool,
        sound_on: bool,
    ) {
        let led = if paused {
            C_CORAL
        } else if (step & 1) == 0 {
            C_LIME
        } else {
            C_EMERALD
        };
        self.fill_rect_solid(7, 4, 5, 5, led);

        self.strip.fill(C_BG);
        let mut buf = [0u8; 16];

        self.draw_str_strip(6, 1, b"STEP:", C_ICE);
        let n = fmt_u32_pad4(&mut buf, step);
        self.draw_str_strip(36, 1, &buf[..n], C_WHITE);

        self.draw_str_strip(68, 1, b"LOSS:", C_ICE);
        let ln = fmt_fix2(&mut buf, loss);
        let lcol = if loss.0 > (2 << 16) {
            C_CORAL
        } else if loss.0 > Fix16::ONE.0 {
            C_GOLD
        } else {
            C_EMERALD
        };
        self.draw_str_strip(98, 1, &buf[..ln], lcol);

        self.draw_str_strip(134, 1, b"MIN:", C_ICE);
        let mn = fmt_fix2(&mut buf, min_loss);
        self.draw_str_strip(158, 1, &buf[..mn], C_CYAN);

        let rn = fmt_rate(&mut buf, sps_tenths);
        self.draw_str_strip(196, 1, &buf[..rn], C_ICE);

        let (badge, bcol) = if paused {
            (&b"[PAUSED]"[..], C_CORAL)
        } else if sound_on {
            (&b"[SND]   "[..], C_LIME)
        } else {
            (&b"[MUTE]  "[..], C_MUTED)
        };
        self.draw_str_strip(262, 1, badge, bcol);
        video::blit((17 * W) as u16, &self.strip);
    }

    /// Appends one loss point (`3` px wide) to the live curve and draws it incrementally.
    #[inline(never)]
    pub fn push_loss(&mut self, loss: Fix16) {
        let py = loss_to_plot_y_const(loss.0) as u8;
        if self.count >= MAX_PTS {
            let keep = MAX_PTS - SCROLL_PTS;
            for i in 0..keep {
                self.hist_y[i] = self.hist_y[i + SCROLL_PTS];
            }
            self.count = keep;
            self.base_step = self.base_step.wrapping_add(SCROLL_PTS as u32);
            self.hist_y[self.count] = py;
            self.count += 1;
            self.redraw_plot_all();
        } else {
            let idx = self.count;
            self.hist_y[idx] = py;
            self.count += 1;
            if idx > 0 {
                self.draw_plot_step(idx - 1, false);
            }
            self.draw_plot_step(idx, true);
        }
    }

    /// Renders a 3-line generated text sample inside the bottom output panel.
    #[inline(never)]
    pub fn draw_sample(&mut self, sample: &[u8]) {
        let mut lines = [[b' '; SAMP_COLS]; 3];
        let mut row = 0usize;
        let mut col = 0usize;
        for &ch in sample {
            if row >= 3 {
                break;
            }
            if ch == b'\n' {
                row += 1;
                col = 0;
            } else {
                lines[row][col] = if (0x20..=0x7A).contains(&ch) { ch } else { b' ' };
                col += 1;
                if col >= SAMP_COLS {
                    row += 1;
                    col = 0;
                }
            }
        }
        for r in 0..3 {
            self.prep_samp_strip(false);
            let fg = if r == 0 { C_WHITE } else { C_CYAN };
            self.draw_str_strip(SAMP_X + 6, 1, &lines[r], fg);
            video::blit(((SAMP_Y + 14 + r * 11) * W) as u16, &self.strip);
        }
    }

    /// Fast full plot redraw: paints the empty grid/baseline in row blits, then
    /// replays any visible curve points via [`Self::draw_plot_step`].
    #[inline(never)]
    fn redraw_plot_all(&mut self) {
        let phase = (self.base_step as usize) & 15;
        let first_vgrid = if phase == 0 { 0 } else { (16 - phase) * STEP_PX };

        for ry in 0..PLOT_H {
            let is_hgrid = ry == GRID_Y0 || ry == GRID_Y1 || ry == GRID_Y2;
            let row = &mut self.strip[..PLOT_W];
            row.fill(if is_hgrid { C_GRID } else { C_PANEL });

            if !is_hgrid {
                let mut gx = first_vgrid;
                while gx < PLOT_W {
                    row[gx] = C_GRID;
                    gx += 16 * STEP_PX;
                }
            }
            if ry == BASE_Y {
                for x in 0..PLOT_W {
                    if (x & 3) < 2 {
                        row[x] = C_BASE;
                    }
                }
            }
            video::blit(((PLOT_Y + ry) * W + PLOT_X) as u16, &self.strip[..PLOT_W]);
        }

        // Draw crisp `ln(26)=3.26` label cleanly ABOVE the dashed baseline (zero grid overlap).
        self.draw_str_direct(PLOT_X + PLOT_W - 68, PLOT_Y + BASE_Y - 9, b"ln(26)=3.26", C_BASE, C_PANEL);

        for i in 0..self.count {
            self.draw_plot_step(i, i + 1 == self.count);
        }
    }

    /// Draws one 3-pixel-wide step column directly into VRAM (~0.5 ms on 8086).
    #[inline(never)]
    fn draw_plot_step(&mut self, i: usize, is_head: bool) {
        let y_cur = self.hist_y[i] as usize;
        let y_prev = if i > 0 { self.hist_y[i - 1] as usize } else { y_cur };
        let lo = y_cur.min(y_prev);
        let hi = y_cur.max(y_prev);
        let stroke_hi = (hi + 1).min(PLOT_H - 1);
        let stroke_col = if is_head { C_LIME } else { curve_col(y_cur) };
        let x0 = i * STEP_PX;
        let sx = PLOT_X + x0;
        let is_vgrid = ((i + self.base_step as usize) & 15) == 0;

        for ry in 0..PLOT_H {
            let mut px3 = if ry >= lo && ry <= stroke_hi {
                [stroke_col; STEP_PX]
            } else if ry > stroke_hi {
                [if ry - hi < 14 { C_FILL_HI } else { C_FILL_LO }; STEP_PX]
            } else {
                if ry < BASE_Y && x0 + STEP_PX > PLOT_W - 70 {
                    continue;
                }
                let bg = if ry == GRID_Y0 || ry == GRID_Y1 || ry == GRID_Y2 { C_GRID } else { C_PANEL };
                [bg; STEP_PX]
            };
            if ry < lo {
                if is_vgrid {
                    px3[0] = C_GRID;
                }
                if ry == BASE_Y {
                    for dx in 0..STEP_PX {
                        if ((x0 + dx) & 3) < 2 {
                            px3[dx] = C_BASE;
                        }
                    }
                }
            }
            video::blit(((PLOT_Y + ry) * W + sx) as u16, &px3);
        }
    }

    #[inline(never)]
    fn prep_samp_strip(&mut self, divider: bool) {
        self.strip.fill(C_BG);
        for sy in 0..STRIP_H {
            let base = sy * W;
            self.strip[base + SAMP_X] = C_BORDER;
            self.strip[base + SAMP_X + SAMP_W - 1] = C_BORDER;
            let fill = if divider && sy == 9 { C_GRID } else { C_PANEL };
            self.strip[base + SAMP_X + 1..base + SAMP_X + SAMP_W - 1].fill(fill);
        }
    }

    #[inline(never)]
    fn fill_rect_solid(&mut self, x: usize, y: usize, w: usize, h: usize, color: u8) {
        let w = w.min(W.saturating_sub(x));
        if w == 0 {
            return;
        }
        self.strip[..w].fill(color);
        for dy in 0..h {
            if y + dy < H {
                video::blit(((y + dy) * W + x) as u16, &self.strip[..w]);
            }
        }
    }

    #[inline(never)]
    fn draw_frame(&mut self, x: usize, y: usize, w: usize, h: usize, color: u8) {
        self.fill_rect_solid(x, y, w, 1, color);
        self.fill_rect_solid(x, y + h - 1, w, 1, color);
        for dy in 1..h - 1 {
            video::put_pixel(x, y + dy, color);
            video::put_pixel(x + w - 1, y + dy, color);
        }
    }

    #[inline(never)]
    fn draw_str_strip(&mut self, mut x: usize, y: usize, text: &[u8], fg: u8) {
        for &ch in text {
            if x + 5 > W {
                break;
            }
            let glyph = glyph_for(ch);
            for col in 0..5 {
                let bits = glyph[col];
                if bits == 0 {
                    continue;
                }
                for row in 0..8 {
                    if (bits & (1 << row)) != 0 && y + row < STRIP_H {
                        self.strip[(y + row) * W + x + col] = fg;
                    }
                }
            }
            x += 6;
        }
    }

    #[inline(never)]
    fn draw_str_direct(&self, mut x: usize, y: usize, text: &[u8], fg: u8, bg: u8) {
        for &ch in text {
            if x + 5 > W {
                break;
            }
            let glyph = glyph_for(ch);
            for col in 0..5 {
                let bits = glyph[col];
                for row in 0..8 {
                    let color = if (bits & (1 << row)) != 0 { fg } else { bg };
                    video::put_pixel(x + col, y + row, color);
                }
            }
            x += 6;
        }
    }
}

#[inline]
fn curve_col(py: usize) -> u8 {
    if py < 38 {
        C_GOLD
    } else if py < 64 {
        C_CYAN
    } else {
        C_EMERALD
    }
}

/// Formats `Fix16` loss as `X.XX` without pulling in `core::fmt`.
#[inline(never)]
pub fn fmt_fix2(out: &mut [u8], val: Fix16) -> usize {
    let mag = val.0.max(0) as u32;
    let whole = mag >> 16;
    let hund = ((mag & 0xFFFF) * 100 + 32_768) >> 16;
    let (whole, hund) = if hund >= 100 { (whole + 1, 0) } else { (whole, hund) };
    let mut i = fmt_u32(out, whole);
    out[i] = b'.';
    out[i + 1] = b'0' + (hund / 10) as u8;
    out[i + 2] = b'0' + (hund % 10) as u8;
    i += 3;
    i
}

/// Formats an unsigned integer into `out`, returning the byte count.
#[inline(never)]
pub fn fmt_u32(out: &mut [u8], mut n: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut k = tmp.len();
    loop {
        k -= 1;
        tmp[k] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let len = (tmp.len() - k).min(out.len());
    out[..len].copy_from_slice(&tmp[k..k + len]);
    len
}

#[inline(never)]
fn fmt_u32_pad4(out: &mut [u8], n: u32) -> usize {
    let mut tmp = [0u8; 10];
    let len = fmt_u32(&mut tmp, n);
    let pad = 4usize.saturating_sub(len);
    for i in 0..pad {
        out[i] = b'0';
    }
    out[pad..pad + len].copy_from_slice(&tmp[..len]);
    pad + len
}

#[inline(never)]
fn fmt_rate(out: &mut [u8], tenths: u32) -> usize {
    let mut i = fmt_u32(out, tenths / 10);
    out[i] = b'.';
    out[i + 1] = b'0' + (tenths % 10) as u8;
    out[i + 2..i + 6].copy_from_slice(b" S/S");
    i += 6;
    i
}

#[inline]
fn glyph_for(ch: u8) -> [u8; 5] {
    if (0x20..=0x7A).contains(&ch) {
        FONT_5X8[(ch - 0x20) as usize]
    } else {
        FONT_5X8[0]
    }
}

/// Compact 5x8 column-major ASCII bitmap font (`0x20..=0x7A`, 91 chars = 455 bytes).
#[rustfmt::skip]
const FONT_5X8: [[u8; 5]; 91] = [
    [0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x00, 0x00, 0x5F, 0x00, 0x00], // '!'
    [0x00, 0x07, 0x00, 0x07, 0x00], // '"'
    [0x14, 0x7F, 0x14, 0x7F, 0x14], // '#'
    [0x24, 0x2A, 0x7F, 0x2A, 0x12], // '$'
    [0x23, 0x13, 0x08, 0x64, 0x62], // '%'
    [0x36, 0x49, 0x55, 0x22, 0x50], // '&'
    [0x00, 0x05, 0x03, 0x00, 0x00], // '''
    [0x00, 0x1C, 0x22, 0x41, 0x00], // '('
    [0x00, 0x41, 0x22, 0x1C, 0x00], // ')'
    [0x14, 0x08, 0x3E, 0x08, 0x14], // '*'
    [0x08, 0x08, 0x3E, 0x08, 0x08], // '+'
    [0x00, 0x80, 0x70, 0x30, 0x00], // ','
    [0x08, 0x08, 0x08, 0x08, 0x08], // '-'
    [0x00, 0x60, 0x60, 0x00, 0x00], // '.'
    [0x20, 0x10, 0x08, 0x04, 0x02], // '/'
    [0x3E, 0x51, 0x49, 0x45, 0x3E], // '0'
    [0x00, 0x42, 0x7F, 0x40, 0x00], // '1'
    [0x42, 0x61, 0x51, 0x49, 0x46], // '2'
    [0x21, 0x41, 0x45, 0x4B, 0x31], // '3'
    [0x18, 0x14, 0x12, 0x7F, 0x10], // '4'
    [0x27, 0x45, 0x45, 0x45, 0x39], // '5'
    [0x3C, 0x4A, 0x49, 0x49, 0x30], // '6'
    [0x01, 0x71, 0x09, 0x05, 0x03], // '7'
    [0x36, 0x49, 0x49, 0x49, 0x36], // '8'
    [0x06, 0x49, 0x49, 0x29, 0x1E], // '9'
    [0x00, 0x36, 0x36, 0x00, 0x00], // ':'
    [0x00, 0x56, 0x36, 0x00, 0x00], // ';'
    [0x08, 0x14, 0x22, 0x41, 0x00], // '<'
    [0x14, 0x14, 0x14, 0x14, 0x14], // '='
    [0x00, 0x41, 0x22, 0x14, 0x08], // '>'
    [0x02, 0x01, 0x51, 0x09, 0x06], // '?'
    [0x32, 0x49, 0x79, 0x41, 0x3E], // '@'
    [0x7E, 0x11, 0x11, 0x11, 0x7E], // 'A'
    [0x7F, 0x49, 0x49, 0x49, 0x36], // 'B'
    [0x3E, 0x41, 0x41, 0x41, 0x22], // 'C'
    [0x7F, 0x41, 0x41, 0x22, 0x1C], // 'D'
    [0x7F, 0x49, 0x49, 0x49, 0x41], // 'E'
    [0x7F, 0x09, 0x09, 0x09, 0x01], // 'F'
    [0x3E, 0x41, 0x49, 0x49, 0x7A], // 'G'
    [0x7F, 0x08, 0x08, 0x08, 0x7F], // 'H'
    [0x00, 0x41, 0x7F, 0x41, 0x00], // 'I'
    [0x20, 0x40, 0x41, 0x3F, 0x01], // 'J'
    [0x7F, 0x08, 0x14, 0x22, 0x41], // 'K'
    [0x7F, 0x40, 0x40, 0x40, 0x40], // 'L'
    [0x7F, 0x02, 0x0C, 0x02, 0x7F], // 'M'
    [0x7F, 0x04, 0x08, 0x10, 0x7F], // 'N'
    [0x3E, 0x41, 0x41, 0x41, 0x3E], // 'O'
    [0x7F, 0x09, 0x09, 0x09, 0x06], // 'P'
    [0x3E, 0x41, 0x51, 0x21, 0x5E], // 'Q'
    [0x7F, 0x09, 0x19, 0x29, 0x46], // 'R'
    [0x46, 0x49, 0x49, 0x49, 0x31], // 'S'
    [0x01, 0x01, 0x7F, 0x01, 0x01], // 'T'
    [0x3F, 0x40, 0x40, 0x40, 0x3F], // 'U'
    [0x1F, 0x20, 0x40, 0x20, 0x1F], // 'V'
    [0x3F, 0x40, 0x38, 0x40, 0x3F], // 'W'
    [0x63, 0x14, 0x08, 0x14, 0x63], // 'X'
    [0x07, 0x08, 0x70, 0x08, 0x07], // 'Y'
    [0x61, 0x51, 0x49, 0x45, 0x43], // 'Z'
    [0x00, 0x7F, 0x41, 0x41, 0x00], // '['
    [0x02, 0x04, 0x08, 0x10, 0x20], // '\'
    [0x00, 0x41, 0x41, 0x7F, 0x00], // ']'
    [0x04, 0x02, 0x01, 0x02, 0x04], // '^'
    [0x40, 0x40, 0x40, 0x40, 0x40], // '_'
    [0x00, 0x01, 0x02, 0x04, 0x00], // '`'
    [0x20, 0x54, 0x54, 0x54, 0x78], // 'a'
    [0x7F, 0x48, 0x44, 0x44, 0x38], // 'b'
    [0x38, 0x44, 0x44, 0x44, 0x20], // 'c'
    [0x38, 0x44, 0x44, 0x48, 0x7F], // 'd'
    [0x38, 0x54, 0x54, 0x54, 0x18], // 'e'
    [0x08, 0x7E, 0x09, 0x01, 0x02], // 'f'
    [0x18, 0xA4, 0xA4, 0xA4, 0x7C], // 'g'
    [0x7F, 0x08, 0x04, 0x04, 0x78], // 'h'
    [0x00, 0x44, 0x7D, 0x40, 0x00], // 'i'
    [0x40, 0x80, 0x84, 0x7D, 0x00], // 'j'
    [0x7F, 0x10, 0x28, 0x44, 0x00], // 'k'
    [0x00, 0x41, 0x7F, 0x40, 0x00], // 'l'
    [0x7C, 0x04, 0x18, 0x04, 0x78], // 'm'
    [0x7C, 0x08, 0x04, 0x04, 0x78], // 'n'
    [0x38, 0x44, 0x44, 0x44, 0x38], // 'o'
    [0xFC, 0x24, 0x24, 0x24, 0x18], // 'p'
    [0x18, 0x24, 0x24, 0x28, 0xFC], // 'q'
    [0x7C, 0x08, 0x04, 0x04, 0x08], // 'r'
    [0x48, 0x54, 0x54, 0x54, 0x20], // 's'
    [0x04, 0x3F, 0x44, 0x40, 0x20], // 't'
    [0x3C, 0x40, 0x40, 0x20, 0x7C], // 'u'
    [0x1C, 0x20, 0x40, 0x20, 0x1C], // 'v'
    [0x3C, 0x40, 0x30, 0x40, 0x3C], // 'w'
    [0x44, 0x28, 0x10, 0x28, 0x44], // 'x'
    [0x1C, 0xA0, 0xA0, 0xA0, 0x7C], // 'y'
    [0x44, 0x64, 0x54, 0x4C, 0x44], // 'z'
];
