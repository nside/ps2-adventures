#![no_std]
#![no_main]

//! Interactive Mandelbrot & Julia fractal explorer in MCGA mode 13h
//! (320x200, 256 colors) with interleaved progressive coarse-to-fine rendering:
//!   - Pass 1: quick `80x50` preview streamed row-by-row via [`video::blit_x4`]
//!   - Pass 2: crisp `160x100` (2x2) refinement reusing Pass 1 samples while idle
//!   - Pass 3: full native `320x200` detail while idle
//!
//! Any keypress immediately interrupts refinement. Uses pure Q16.16 fixed-point
//! arithmetic (`Fix16`), half-scaled Q1.15 orbit evaluation so every `fix16_mul`
//! hits `wasm86`'s single-`MUL` 8086 fast path, O(1) cardioid + period-2 +
//! period-3 bulb quick-rejects, Mandelbrot X-axis and Julia 180-degree point
//! symmetry, periodicity detection, smooth coloring, and 60+ Hz VGA palette
//! cycling.
//!
//! Controls:
//!   Arrows / `WASD`     -> pan
//!   `+` / `=` / `Enter` -> zoom in 2x
//!   `-` / `Backspace`   -> zoom out 2x
//!   `J`                 -> toggle Julia set at current center
//!   `1`..`4`            -> iconic bookmarks (Full, Seahorse, Elephant, Julia Spiral)
//!   `C`                 -> cycle color palette (Rainbow / Fire / Ocean / Plasma)
//!   `P`                 -> toggle animated VGA palette cycling
//!   `R`                 -> reset to Full Mandelbrot Set
//!   `Esc`               -> exit cleanly to text mode

use wasm86_sdk::fixed::Fix16;
use wasm86_sdk::keyboard::Key;
use wasm86_sdk::{bios, entry, keyboard, println, speaker, video};

entry!(main);

const PREVIEW_W: usize = 80;
const PREVIEW_H: usize = 50;
const MED_H: usize = 100;
const FULL_W: usize = video::WIDTH;
const FULL_H: usize = video::HEIGHT;

const ONE_RAW: i32 = 1 << 16;
/// Minimum half-width (~180x zoom, 2 Q1.15 units per pixel across 320px).
const MIN_HALF_W: i32 = 640;
const MAX_HALF_W: i32 = 4 << 16;

const PAL_COUNT: usize = 255; // entries 1..=255; entry 0 is always pure black interior
const NUM_SCHEMES: usize = 4;

/// Control-point keyframes (8 stops, cyclic) for the 4 color schemes (6-bit RGB 0..=63).
#[rustfmt::skip]
const PALETTE_STOPS: [[[u8; 3]; 8]; NUM_SCHEMES] = [
    // 0: Electric Rainbow / Ultra Fractal
    [
        [ 4,  8, 34], [ 8, 28, 60], [12, 56, 63], [48, 63, 44],
        [63, 52,  8], [63, 22,  6], [48,  6, 40], [18,  4, 48],
    ],
    // 1: Solar Fire
    [
        [ 8,  0,  4], [28,  2,  0], [52,  8,  0], [63, 24,  2],
        [63, 48,  8], [63, 62, 42], [58, 30,  6], [24,  4,  8],
    ],
    // 2: Deep Ocean / Aurora
    [
        [ 2,  6, 20], [ 4, 18, 44], [ 6, 40, 56], [14, 58, 52],
        [46, 63, 60], [22, 52, 63], [ 8, 28, 54], [ 4, 12, 34],
    ],
    // 3: Cyber Plasma
    [
        [ 8,  4, 24], [14, 18, 54], [16, 46, 63], [44, 26, 63],
        [63, 14, 52], [63, 44, 62], [38, 12, 56], [16,  6, 38],
    ],
];

#[derive(Clone, Copy)]
struct View {
    cx: Fix16,
    cy: Fix16,
    half_w: Fix16,
    julia: bool,
    jr: Fix16,
    ji: Fix16,
}

impl View {
    const FULL_SET: Self = Self {
        cx: Fix16::from_raw(-36_045), // -0.55
        cy: Fix16::ZERO,
        half_w: Fix16::from_raw(114_688), // 1.75
        julia: false,
        jr: Fix16::ZERO,
        ji: Fix16::ZERO,
    };

    const SEAHORSE: Self = Self {
        cx: Fix16::from_raw(-48_824), // -0.745
        cy: Fix16::from_raw(8_650),   // +0.132
        half_w: Fix16::from_raw(3_277),
        julia: false,
        jr: Fix16::ZERO,
        ji: Fix16::ZERO,
    };

    const ELEPHANT: Self = Self {
        cx: Fix16::from_raw(18_678), // +0.285
        cy: Fix16::from_raw(786),    // +0.012
        half_w: Fix16::from_raw(3_604),
        julia: false,
        jr: Fix16::ZERO,
        ji: Fix16::ZERO,
    };

    const JULIA_SPIRAL: Self = Self {
        cx: Fix16::ZERO,
        cy: Fix16::ZERO,
        half_w: Fix16::from_raw(108_134), // 1.65
        julia: true,
        jr: Fix16::from_raw(-47_638), // -0.7269
        ji: Fix16::from_raw(12_380),  // +0.1889
    };

    /// Half-height matching 320x200 aspect (`half_w * 5 / 8`).
    #[inline]
    fn half_h(&self) -> Fix16 {
        Fix16((self.half_w.0 >> 3) * 5)
    }

    /// Iteration budget scales with zoom level so wide views feel instant on
    /// an 8 MHz 8086 while zoomed valleys resolve deep spiral filaments.
    fn max_iter(&self) -> u32 {
        if self.half_w.0 <= 2_048 {
            72
        } else if self.half_w.0 <= 8_192 {
            52
        } else if self.half_w.0 <= 32_768 {
            40
        } else {
            28
        }
    }

    /// Approximate zoom factor relative to the full Mandelbrot view.
    fn zoom_factor(&self) -> u32 {
        (Self::FULL_SET.half_w.0 as u32 / (self.half_w.0.max(1) as u32)).max(1)
    }
}

/// Builds a smooth 255-entry cyclic palette (for DAC indices `1..=255`).
#[inline(never)]
fn build_scheme(scheme: usize, pal: &mut [u8; PAL_COUNT * 3]) {
    let stops = &PALETTE_STOPS[scheme % NUM_SCHEMES];
    for i in 0..PAL_COUNT {
        let pos = i * 8;
        let seg = pos / PAL_COUNT;
        let rem = pos % PAL_COUNT;
        let a = stops[seg & 7];
        let b = stops[(seg + 1) & 7];
        let base = i * 3;
        for c in 0..3 {
            let v = a[c] as i32 + ((b[c] as i32 - a[c] as i32) * rem as i32) / PAL_COUNT as i32;
            pal[base + c] = v.clamp(0, 63) as u8;
        }
    }
}

/// Uploads palette indices `1..=255` rotated by `phase` (entry 0 stays black).
#[inline(never)]
fn upload_palette(pal: &[u8; PAL_COUNT * 3], phase: u8) {
    let shift = (phase as usize) % PAL_COUNT;
    let first_len = PAL_COUNT - shift;
    video::set_palette_block(1, &pal[shift * 3..]);
    if shift > 0 {
        video::set_palette_block(1 + first_len as u8, &pal[..shift * 3]);
    }
}

/// Maps `(iter, sub)` into palette index `1..=255` with zero division, spanning
/// the full 255-color rainbow smoothly across ~32 iterations per cycle.
#[inline]
fn smooth_color(iter: u32, sub: u32) -> u8 {
    let mut idx = (iter << 3) + (sub << 1);
    while idx >= PAL_COUNT as u32 {
        idx -= PAL_COUNT as u32;
    }
    (idx as u8) + 1
}

/// Fast half-scaled orbit loop (`z_h = z / 2`, so `1.0 = 32768`, `|z| < 2.0`
/// means `|z_h| < 65536`): EVERY `fix16_mul` hits `wasm86`'s single-`MUL` 8086
/// fast path (~3.5x faster than full 32x32 multiply!).
#[inline(never)]
fn iterate_half(mut zr_h: Fix16, mut zi_h: Fix16, cr_h: Fix16, ci_h: Fix16, max_iter: u32) -> u8 {
    let mut old_r = zr_h;
    let mut old_i = zi_h;
    let mut rem = max_iter;

    while rem > 0 {
        let zr2 = zr_h * zr_h; // zr^2 / 4 in Q16.16
        let zi2 = zi_h * zi_h; // zi^2 / 4 in Q16.16
        let mag2 = zr2.0.wrapping_add(zi2.0);
        if mag2 > ONE_RAW {
            let sub: u32 = if mag2 < 86_835 {
                3
            } else if mag2 < 122_880 {
                2
            } else if mag2 < 185_139 {
                1
            } else {
                0
            };
            return smooth_color(max_iter - rem, sub);
        }
        let zri = zr_h * zi_h;
        let zri2 = zri.0.wrapping_add(zri.0);
        zi_h = Fix16(zri2.wrapping_add(zri2).wrapping_add(ci_h.0));
        let diff = zr2.0.wrapping_sub(zi2.0);
        zr_h = Fix16(diff.wrapping_add(diff).wrapping_add(cr_h.0));

        rem -= 1;
        if zr_h == old_r && zi_h == old_i {
            return 0;
        }
        if (rem & 15) == 0 {
            old_r = zr_h;
            old_i = zi_h;
        }
    }
    0
}

/// Evaluates one Mandelbrot or Julia pixel with O(1) bounding-box-guarded
/// cardioid, period-2 bulb, and period-3 bulb quick-rejects.
#[inline(never)]
fn eval_pixel(x0: Fix16, y0: Fix16, view: &View, max_iter: u32) -> u8 {
    let xh = Fix16(x0.0 >> 1);
    let yh = Fix16(y0.0 >> 1);

    if view.julia {
        return iterate_half(xh, yh, Fix16(view.jr.0 >> 1), Fix16(view.ji.0 >> 1), max_iter);
    }

    let ayh = yh.0.abs();
    // Cardioid + period-2 bulb live in x in [-1.25, 0.38], |y| <= 0.66.
    if (-40_960..=12_500).contains(&xh.0) && ayh <= 21_600 {
        let y2_q = yh * yh;
        if xh.0 >= -24_576 {
            let xm_h = Fix16(xh.0.wrapping_sub(8_192)); // (x0 - 0.25) / 2
            let q_h = Fix16(((xm_h * xm_h).0.wrapping_add(y2_q.0)) << 1);
            if q_h.0 <= 32_768 && (q_h * Fix16(q_h.0.wrapping_add(xm_h.0))).0 <= (y2_q.0 >> 2) - 4 {
                return 0;
            }
        } else if ayh <= 8_192 {
            let xp1_h = Fix16(xh.0.wrapping_add(32_768)); // (x0 + 1.0) / 2
            if (xp1_h * xp1_h).0.wrapping_add(y2_q.0) <= 1_020 {
                return 0;
            }
        }
    } else if (-7_200..=-1_000).contains(&xh.0) && (21_500..=27_300).contains(&ayh) {
        // Inscribed disk inside the top & bottom period-3 bulbs at (-0.125, +/-0.744).
        let dx = Fix16(xh.0.wrapping_add(4_096));
        let dy = Fix16(ayh.wrapping_sub(24_379));
        if (dx * dx).0.wrapping_add((dy * dy).0) <= 96 {
            return 0;
        }
    }

    iterate_half(xh, yh, xh, yh, max_iter)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Preview80,
    Medium160,
    Full320,
    Done,
}

impl Pass {
    fn label(self) -> &'static str {
        match self {
            Pass::Preview80 => "80x50 preview",
            Pass::Medium160 => "160x100 refined",
            Pass::Full320 => "320x200 refining",
            Pass::Done => "320x200 complete",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Symmetry {
    None,
    /// Mandelbrot with `cy == 0`: top row `y` mirrors bottom row `h - 1 - y`.
    MirrorY,
    /// Julia with `cx == 0 && cy == 0`: 180-degree point symmetry (`f(-z) = f(z)`).
    Point180,
}

/// Precomputed grid stepper aligned across passes so Pass 2 (`160x100`) reuses
/// 100% of Pass 1's (`80x50`) even-coordinate samples.
#[derive(Clone, Copy)]
struct Grid {
    min_x: i32,
    cy: i32,
    dx: i32,
    dy: i32,
    max_iter: u32,
    sym: Symmetry,
}

impl Grid {
    fn for_pass(view: &View, pass: Pass) -> Self {
        let half_w = view.half_w.0;
        let half_h = view.half_h().0;
        let dx320 = (half_w << 1) / (FULL_W as i32);
        let dy320 = (half_h << 1) / (FULL_H as i32);
        let base_x = view.cx.0 - half_w + (dx320 >> 1);
        let base_y = view.cy.0 - half_h + (dy320 >> 1);
        let (dx, dy, max_iter) = match pass {
            Pass::Preview80 => (dx320 << 2, dy320 << 2, view.max_iter()),
            Pass::Medium160 => (dx320 << 1, dy320 << 1, view.max_iter()),
            Pass::Full320 | Pass::Done => (dx320, dy320, view.max_iter() + 12),
        };
        let sym = if !view.julia && view.cy == Fix16::ZERO {
            Symmetry::MirrorY
        } else if view.julia && view.cx == Fix16::ZERO && view.cy == Fix16::ZERO {
            Symmetry::Point180
        } else {
            Symmetry::None
        };
        Self { min_x: base_x, cy: base_y, dx, dy, max_iter, sym }
    }
}

struct App {
    view: View,
    saved_mandel: View,
    scheme: usize,
    cycling: bool,
    phase: u8,
    last_cycle_tick: u32,
    pass: Pass,
    row: usize,
    grid: Grid,
    sound_active: bool,
    sound_stop_tick: u32,
}

impl App {
    fn new() -> Self {
        let view = View::FULL_SET;
        Self {
            view,
            saved_mandel: view,
            scheme: 0,
            cycling: false,
            phase: 0,
            last_cycle_tick: 0,
            pass: Pass::Preview80,
            row: 0,
            grid: Grid::for_pass(&view, Pass::Preview80),
            sound_active: false,
            sound_stop_tick: 0,
        }
    }

    fn start_pass(&mut self, pass: Pass) {
        self.pass = pass;
        self.row = 0;
        if pass != Pass::Done {
            self.grid = Grid::for_pass(&self.view, pass);
        }
    }

    fn restart_render(&mut self) {
        self.start_pass(Pass::Preview80);
    }

    fn chirp(&mut self, hz: u16) {
        speaker::tone(hz);
        self.sound_active = true;
        self.sound_stop_tick = bios::ticks().wrapping_add(1);
    }

    fn update_sound(&mut self) {
        if self.sound_active && bios::ticks().wrapping_sub(self.sound_stop_tick) < 0x8000_0000 {
            speaker::off();
            self.sound_active = false;
        }
    }

    fn maybe_cycle_palette(&mut self, pal: &[u8; PAL_COUNT * 3]) {
        if !self.cycling {
            return;
        }
        let now = bios::ticks();
        if now != self.last_cycle_tick {
            self.last_cycle_tick = now;
            self.phase = self.phase.wrapping_add(2);
            if self.phase as usize >= PAL_COUNT {
                self.phase -= PAL_COUNT as u8;
            }
            upload_palette(pal, self.phase);
        }
    }

    /// Handles a keypress; returns `true` to quit.
    fn handle_key(&mut self, k: Key, pal: &mut [u8; PAL_COUNT * 3]) -> bool {
        if k.is_esc() {
            return true;
        }
        let pan_x = Fix16(self.view.half_w.0 >> 2);
        let pan_y = Fix16(self.view.half_h().0 >> 2);

        match (k.ascii, k.scancode) {
            (b'w' | b'W', _) | (0 | 0xE0, 0x48) => {
                self.view.cy = self.view.cy - pan_y;
                self.restart_render();
            }
            (b's' | b'S', _) | (0 | 0xE0, 0x50) => {
                self.view.cy = self.view.cy + pan_y;
                self.restart_render();
            }
            (b'a' | b'A', _) | (0 | 0xE0, 0x4B) => {
                self.view.cx = self.view.cx - pan_x;
                self.restart_render();
            }
            (b'd' | b'D', _) | (0 | 0xE0, 0x4D) => {
                self.view.cx = self.view.cx + pan_x;
                self.restart_render();
            }
            (b'+' | b'=' | 0x0D, _) => {
                let next = (self.view.half_w.0 >> 1).max(MIN_HALF_W);
                if next != self.view.half_w.0 {
                    self.view.half_w = Fix16(next);
                    self.chirp(740);
                    self.restart_render();
                }
            }
            (b'-' | b'_' | 0x08, _) => {
                let next = (self.view.half_w.0 << 1).min(MAX_HALF_W);
                if next != self.view.half_w.0 {
                    self.view.half_w = Fix16(next);
                    self.chirp(370);
                    self.restart_render();
                }
            }
            (b'j' | b'J', _) => {
                if self.view.julia {
                    self.view = self.saved_mandel;
                } else {
                    self.saved_mandel = self.view;
                    self.view = View {
                        cx: Fix16::ZERO,
                        cy: Fix16::ZERO,
                        half_w: Fix16::from_raw(108_134),
                        julia: true,
                        jr: self.saved_mandel.cx,
                        ji: self.saved_mandel.cy,
                    };
                }
                self.chirp(587);
                self.restart_render();
            }
            (b'1' | b'r' | b'R', _) => {
                self.view = View::FULL_SET;
                self.chirp(523);
                self.restart_render();
            }
            (b'2', _) => {
                self.view = View::SEAHORSE;
                self.chirp(587);
                self.restart_render();
            }
            (b'3', _) => {
                self.view = View::ELEPHANT;
                self.chirp(659);
                self.restart_render();
            }
            (b'4', _) => {
                self.view = View::JULIA_SPIRAL;
                self.chirp(784);
                self.restart_render();
            }
            (b'c' | b'C', _) => {
                self.scheme = (self.scheme + 1) % NUM_SCHEMES;
                build_scheme(self.scheme, pal);
                upload_palette(pal, self.phase);
                self.chirp(880);
            }
            (b'p' | b'P', _) => {
                self.cycling = !self.cycling;
                self.chirp(if self.cycling { 660 } else { 440 });
            }
            _ => {}
        }
        false
    }
}

/// Reverses a byte slice in place without pulling in extra generic slice helpers.
#[inline(never)]
fn reverse_bytes(buf: &mut [u8]) {
    let mut lo = 0;
    let mut hi = buf.len().saturating_sub(1);
    while lo < hi {
        buf.swap(lo, hi);
        lo += 1;
        hi -= 1;
    }
}

/// Blits a `320`-byte scanline plus its mirrored partner when symmetric.
#[inline(never)]
fn blit_sym_row(sym: Symmetry, y: usize, height: usize, scale: usize, row_buf: &mut [u8; FULL_W]) {
    let sy = y * scale;
    for dy in 0..scale {
        video::blit(((sy + dy) * FULL_W) as u16, row_buf);
    }
    if sym != Symmetry::None {
        let mirror_sy = (height - 1 - y) * scale;
        if mirror_sy != sy {
            if sym == Symmetry::Point180 {
                reverse_bytes(row_buf);
            }
            for dy in 0..scale {
                video::blit(((mirror_sy + dy) * FULL_W) as u16, row_buf);
            }
        }
    }
}

/// Renders one row of Pass 1 (`80x50` preview) and immediately blits the row
/// (and its symmetric twin) via [`video::blit_x4`] for instant visual feedback.
fn step_preview_row(app: &mut App, fb80: &mut [u8; PREVIEW_W * PREVIEW_H]) {
    let y = app.row;
    let cy = Fix16(app.grid.cy);
    let dx = app.grid.dx;
    let max_iter = app.grid.max_iter;
    let row_off = y * PREVIEW_W;

    let mut cx_raw = app.grid.min_x;
    for slot in &mut fb80[row_off..row_off + PREVIEW_W] {
        *slot = eval_pixel(Fix16(cx_raw), cy, &app.view, max_iter);
        cx_raw = cx_raw.wrapping_add(dx);
    }
    video::blit_x4(y, PREVIEW_W, 1, &fb80[row_off..row_off + PREVIEW_W]);

    let limit = if app.grid.sym != Symmetry::None {
        let mirror_y = PREVIEW_H - 1 - y;
        let mirror_off = mirror_y * PREVIEW_W;
        if mirror_off != row_off {
            let (top, bot) = fb80.split_at_mut(mirror_off);
            let dst = &mut bot[..PREVIEW_W];
            dst.copy_from_slice(&top[row_off..row_off + PREVIEW_W]);
            if app.grid.sym == Symmetry::Point180 {
                reverse_bytes(dst);
            }
            video::blit_x4(mirror_y, PREVIEW_W, 1, dst);
        }
        PREVIEW_H / 2
    } else {
        PREVIEW_H
    };

    app.row += 1;
    app.grid.cy = app.grid.cy.wrapping_add(app.grid.dy);
    if app.row >= limit {
        app.start_pass(Pass::Medium160);
    }
}

/// Renders one row of Pass 2 (`160x100`, 2x2 blocks) or Pass 3 (`320x200`,
/// native 1x1), reusing Pass 1's samples and solid-guessing uniform 4-corner
/// `fb80` cells so boundaries refine rapidly while flat regions cost ~0 cycles.
#[inline(never)]
fn step_refined_row(
    app: &mut App,
    fb80: &[u8; PREVIEW_W * PREVIEW_H],
    row_buf: &mut [u8; FULL_W],
    full: bool,
) {
    let y = app.row;
    let cy = Fix16(app.grid.cy);
    let dx = app.grid.dx;
    let max_iter = app.grid.max_iter;

    let gy = if full { y >> 2 } else { y >> 1 };
    let gy_next = (gy + 1).min(PREVIEW_H - 1);
    let g_row = gy * PREVIEW_W;
    let g_row_next = gy_next * PREVIEW_W;
    let even_y = !full && (y & 1) == 0;

    let mut cx_raw = app.grid.min_x;
    for gx in 0..PREVIEW_W {
        let dst = gx << 2;
        let gx_next = (gx + 1).min(PREVIEW_W - 1);
        let c_tl = fb80[g_row + gx];
        let c_tr = fb80[g_row + gx_next];
        let c_bl = fb80[g_row_next + gx];
        let c_br = fb80[g_row_next + gx_next];

        if c_tl == c_tr && c_tl == c_bl && c_tl == c_br {
            row_buf[dst] = c_tl;
            row_buf[dst + 1] = c_tl;
            row_buf[dst + 2] = c_tl;
            row_buf[dst + 3] = c_tl;
            cx_raw = cx_raw.wrapping_add(if full { dx << 2 } else { dx << 1 });
        } else if !full {
            let c0 = if even_y || c_tl == c_bl {
                c_tl
            } else {
                eval_pixel(Fix16(cx_raw), cy, &app.view, max_iter)
            };
            cx_raw = cx_raw.wrapping_add(dx);
            let c1 = if even_y && c_tl == c_tr {
                c_tl
            } else {
                eval_pixel(Fix16(cx_raw), cy, &app.view, max_iter)
            };
            cx_raw = cx_raw.wrapping_add(dx);
            row_buf[dst] = c0;
            row_buf[dst + 1] = c0;
            row_buf[dst + 2] = c1;
            row_buf[dst + 3] = c1;
        } else {
            for k in 0..4 {
                row_buf[dst + k] = eval_pixel(Fix16(cx_raw), cy, &app.view, max_iter);
                cx_raw = cx_raw.wrapping_add(dx);
            }
        }
    }

    let (height, scale, next_pass) = if full { (FULL_H, 1, Pass::Done) } else { (MED_H, 2, Pass::Full320) };
    blit_sym_row(app.grid.sym, y, height, scale, row_buf);
    app.row += 1;
    app.grid.cy = app.grid.cy.wrapping_add(app.grid.dy);
    let limit = if app.grid.sym != Symmetry::None { height / 2 } else { height };
    if app.row >= limit {
        app.start_pass(next_pass);
    }
}

fn main() {
    let mut pal = [0u8; PAL_COUNT * 3];
    let mut fb80 = [0u8; PREVIEW_W * PREVIEW_H];
    let mut row_buf = [0u8; FULL_W];
    let mut app = App::new();

    video::enter_mode13();
    video::set_palette(0, 0, 0, 0);
    build_scheme(app.scheme, &mut pal);
    upload_palette(&pal, app.phase);

    let start = bios::ticks();
    let mut completed_pass = Pass::Preview80;

    loop {
        // Poll keyboard before every single scanline so refinement interrupts instantly.
        let mut quit = false;
        while let Some(k) = keyboard::poll() {
            if app.handle_key(k, &mut pal) {
                quit = true;
                break;
            }
        }
        if quit {
            break;
        }
        app.update_sound();

        match app.pass {
            Pass::Preview80 => {
                step_preview_row(&mut app, &mut fb80);
                app.maybe_cycle_palette(&pal);
                if app.pass == Pass::Medium160 {
                    completed_pass = Pass::Preview80;
                }
            }
            Pass::Medium160 => {
                step_refined_row(&mut app, &fb80, &mut row_buf, false);
                app.maybe_cycle_palette(&pal);
                if app.pass == Pass::Full320 {
                    completed_pass = Pass::Medium160;
                }
            }
            Pass::Full320 => {
                step_refined_row(&mut app, &fb80, &mut row_buf, true);
                app.maybe_cycle_palette(&pal);
                if app.pass == Pass::Done {
                    completed_pass = Pass::Done;
                }
            }
            Pass::Done => {
                video::wait_vsync();
                if app.cycling {
                    app.phase = app.phase.wrapping_add(1);
                    if app.phase as usize >= PAL_COUNT {
                        app.phase = 0;
                    }
                    upload_palette(&pal, app.phase);
                }
            }
        }
    }

    speaker::off();
    let elapsed = bios::ticks().wrapping_sub(start).max(1);
    let mode_name = if app.view.julia { "Julia" } else { "Mandelbrot" };
    let reached = if app.pass == Pass::Done { Pass::Done } else { completed_pass };
    video::enter_text_mode();
    println!(
        "MANDEL.COM ({}, center {},{}, {}x zoom, {}, {} ticks)",
        mode_name,
        app.view.cx,
        app.view.cy,
        app.view.zoom_factor(),
        reached.label(),
        elapsed
    );
}
