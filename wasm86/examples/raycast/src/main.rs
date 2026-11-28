#![no_std]
#![no_main]

//! Wolf3D-style textured DDA raycaster in MCGA mode 13h (320x200, 256 colors),
//! rendered at 80x50 and scaled 4x4 via [`video::blit_x4`].
//!
//! Uses pure Q16.16 fixed-point arithmetic (`Fix16`) with zero floating point,
//! pre-shaded 16-bit texture columns, single-pointer DDA traversal, adaptive
//! even/odd column coherence (emitting aligned 16-bit pixel pairs across flat
//! walls while casting exact 80-column rays on every corner, pillar, and
//! doorway), and 16-bit hardware-friendly reciprocals for smooth interactive
//! frame rates on an 8 MHz IBM PS/2 Model 25 (8086).
//!
//! Controls:
//!   `W`/`S` or `Up`/`Down`    -> move forward / backward (with wall sliding)
//!   `A`/`D` or `Left`/`Right` -> turn left / right
//!   `Q`/`E`                   -> strafe left / right
//!   `M`                       -> toggle mini-map overlay
//!   `Esc`                     -> exit back to text mode with FPS summary

use core::cell::UnsafeCell;

use wasm86_sdk::fixed::Fix16;
use wasm86_sdk::{bios, entry, keyboard, println, speaker, video};

entry!(main);

const FB_W: usize = 80;
const FB_H: usize = 50;
const HALF_H: i32 = (FB_H / 2) as i32;
const MAP_SIZE: usize = 16;
const MINIMAP_SIZE: usize = MAP_SIZE + 2;
const MAX_LINE_H: usize = 400;

/// Field of view camera-plane scale (~66 degrees horizontal FOV).
const FOV_SCALE: Fix16 = Fix16::from_raw(43_254);
/// Forward/backward and strafe step per key press (0.28 tiles).
const MOVE_STEP: Fix16 = Fix16::from_raw(18_350);
/// Turn increment per key press (~11.25 degrees = 65536 / 32).
const TURN_STEP: u16 = 2_048;
/// Collision margin from solid walls (0.25 tiles).
const WALL_MARGIN: Fix16 = Fix16::from_raw(16_384);

/// 4 textures x 6 brightness levels x 8 tones = 192 palette entries (`0..192`).
const PAL_CEIL_BASE: u8 = 192;
const PAL_FLOOR_BASE: u8 = 217;
const PAL_MAP_BG: u8 = 242;
const PAL_MAP_BORDER: u8 = 243;
const PAL_MAP_WALL_BASE: u8 = 244; // 244..=247 for wall types 1..=4
const PAL_MAP_PLAYER: u8 = 248;
const PAL_MAP_DIR: u8 = 249;

/// 16x16 dungeon maze (all outer border cells are solid walls):
///   0 = open floor
///   1 = red brick
///   2 = mossy stone
///   3 = timber planks
///   4 = IBM PS/2 blue emblem tile
#[rustfmt::skip]
const MAP: [u8; MAP_SIZE * MAP_SIZE] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    1, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    1, 0, 4, 0, 0, 0, 0, 0, 2, 2, 0, 2, 2, 0, 0, 2,
    1, 0, 0, 0, 0, 1, 2, 0, 2, 0, 0, 0, 2, 0, 0, 2,
    1, 1, 0, 1, 1, 1, 2, 0, 0, 0, 4, 0, 0, 0, 0, 2,
    3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 2, 2, 0, 2,
    3, 0, 3, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
    3, 0, 3, 0, 0, 0, 0, 2, 0, 1, 0, 4, 0, 4, 0, 4,
    3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
    3, 0, 3, 3, 0, 3, 0, 1, 0, 2, 0, 4, 0, 4, 0, 4,
    3, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
    3, 3, 0, 3, 3, 3, 1, 1, 0, 1, 1, 4, 4, 0, 4, 4,
    3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
    3, 0, 3, 0, 0, 1, 0, 4, 0, 0, 0, 2, 0, 4, 0, 4,
    3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
    3, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 4, 4, 4, 4, 4,
];

/// Base 6-bit RGB (0..=63) palettes for the 4 wall textures (8 tones each).
#[rustfmt::skip]
const TEX_COLORS: [[[u8; 3]; 8]; 4] = [
    // 0: Red brick (mortar -> dark crimson -> terracotta -> warm highlight)
    [
        [14, 11, 10], [26, 23, 21], [34, 10,  7], [44, 14,  9],
        [52, 18, 11], [58, 24, 14], [62, 32, 19], [48, 22, 16],
    ],
    // 1: Mossy stone (crevice -> slate -> ashlar -> bevel + forest/emerald moss)
    [
        [10, 12, 11], [22, 24, 25], [33, 35, 36], [44, 46, 47],
        [55, 57, 58], [12, 28, 12], [19, 44, 16], [32, 54, 22],
    ],
    // 2: Timber planks (gap -> walnut -> oak -> golden pine + wrought iron)
    [
        [12,  8,  4], [26, 17,  9], [36, 24, 12], [46, 31, 15],
        [55, 39, 19], [61, 47, 25], [22, 24, 27], [38, 40, 44],
    ],
    // 3: IBM PS/2 blue tile (recess -> navy -> cobalt -> azure + steel/white emblem)
    [
        [ 6, 11, 22], [10, 20, 40], [14, 30, 56], [20, 42, 63],
        [34, 53, 63], [40, 44, 50], [54, 57, 61], [63, 63, 63],
    ],
];

/// Distance/side brightness scales (out of 64) for the 6 shade levels.
const SHADE_SCALE: [u16; 6] = [64, 52, 42, 33, 25, 18];

/// Frame-constant raycast parameters cached in BSS to keep `trace_ray` at 2 args.
struct FrameCtx {
    start_idx: usize,
    px: i32,
    py: i32,
    frac_x: i32,
    frac_y: i32,
    inv_frac_x: i32,
    inv_frac_y: i32,
}

/// Zero-initialized BSS buffers (0 bytes in the `.COM` file, off the stack).
/// `shaded_tex` is padded to 8 shades per texture (`4 * 8 * 16 * 16 = 8192`)
/// and stored as `u16` (`c | (c << 8)`) so 2-pixel horizontal pairs write with
/// a single aligned 16-bit store, and single columns read the low byte.
#[repr(align(2))]
struct BssState {
    fb: [u8; FB_W * FB_H],
    bg: [u8; FB_W * FB_H],
    shaded_tex: [u16; 4 * 8 * 16 * 16],
    minimap_bg: [[u8; MINIMAP_SIZE]; MINIMAP_SIZE],
    tex_step_lut: [u32; MAX_LINE_H + 1],
    ctx: FrameCtx,
}

struct BssCell(UnsafeCell<BssState>);

// SAFETY: DOS real-mode 8086 is strictly single-threaded with no reentrant calls.
unsafe impl Sync for BssCell {}

static BSS: BssCell = BssCell(UnsafeCell::new(BssState {
    fb: [0; FB_W * FB_H],
    bg: [0; FB_W * FB_H],
    shaded_tex: [0; 4 * 8 * 16 * 16],
    minimap_bg: [[0; MINIMAP_SIZE]; MINIMAP_SIZE],
    tex_step_lut: [0; MAX_LINE_H + 1],
    ctx: FrameCtx { start_idx: 0, px: 0, py: 0, frac_x: 0, frac_y: 0, inv_frac_x: 0, inv_frac_y: 0 },
}));

#[inline(never)]
fn init_palette() {
    let mut pal = [0u8; 256 * 3];

    for (tex_id, tones) in TEX_COLORS.iter().enumerate() {
        for (shade, &scale) in SHADE_SCALE.iter().enumerate() {
            for (tone, &[r, g, b]) in tones.iter().enumerate() {
                let idx = (tex_id * 48 + shade * 8 + tone) * 3;
                pal[idx] = ((r as u16 * scale) >> 6) as u8;
                pal[idx + 1] = ((g as u16 * scale) >> 6) as u8;
                pal[idx + 2] = ((b as u16 * scale) >> 6) as u8;
            }
        }
    }

    for row in 0..25usize {
        let t = (24 - row) as u16;
        let idx = (PAL_CEIL_BASE as usize + row) * 3;
        pal[idx] = (4 + (t * 9) / 24) as u8;
        pal[idx + 1] = (5 + (t * 13) / 24) as u8;
        pal[idx + 2] = (10 + (t * 21) / 24) as u8;
    }

    for row in 0..25usize {
        let t = row as u16;
        let idx = (PAL_FLOOR_BASE as usize + row) * 3;
        pal[idx] = (5 + (t * 22) / 24) as u8;
        pal[idx + 1] = (5 + (t * 18) / 24) as u8;
        pal[idx + 2] = (7 + (t * 14) / 24) as u8;
    }

    let ui: [(u8, [u8; 3]); 8] = [
        (PAL_MAP_BG, [5, 6, 9]),
        (PAL_MAP_BORDER, [24, 34, 48]),
        (PAL_MAP_WALL_BASE, [52, 18, 12]),
        (PAL_MAP_WALL_BASE + 1, [26, 44, 28]),
        (PAL_MAP_WALL_BASE + 2, [48, 34, 15]),
        (PAL_MAP_WALL_BASE + 3, [18, 38, 63]),
        (PAL_MAP_PLAYER, [63, 58, 12]),
        (PAL_MAP_DIR, [63, 63, 63]),
    ];
    for (entry, rgb) in ui {
        let idx = entry as usize * 3;
        pal[idx] = rgb[0];
        pal[idx + 1] = rgb[1];
        pal[idx + 2] = rgb[2];
    }

    video::set_palette_block(0, &pal);
}

#[inline(never)]
fn init_tables(state: &mut BssState) {
    let mut base_tex = [[0u8; 256]; 4];
    for x in 0..16usize {
        let xoff = x << 4;
        for y in 0..16usize {
            let h = (x.wrapping_mul(37) ^ y.wrapping_mul(73) ^ (x * y).wrapping_mul(19)) & 7;

            // 0: Red brick (4 staggered courses of 4px tall bricks).
            let course = y >> 2;
            let local_y = y & 3;
            let shift_x = (x + ((course & 1) << 2)) & 7;
            let brick_id = ((x + ((course & 1) << 2)) >> 3) + course * 3;
            base_tex[0][xoff | y] = if local_y == 0 || shift_x == 0 {
                if local_y == 0 && shift_x == 0 {
                    0
                } else {
                    1
                }
            } else if local_y == 1 {
                if (brick_id & 1) == 0 {
                    6
                } else {
                    5
                }
            } else if local_y == 3 {
                if shift_x == 7 {
                    2
                } else {
                    3
                }
            } else {
                match (brick_id + h) & 3 {
                    0 => 3,
                    1 => 4,
                    2 => 5,
                    _ => 7,
                }
            };

            // 1: Mossy stone (chiseled ashlar blocks with hanging/creeping moss).
            let sy = y & 7;
            let sx = (x + (((y >> 3) & 1) << 2)) & 7;
            let mut t1 = if sy == 0 || sx == 0 {
                0
            } else if sy == 1 || sx == 1 {
                4
            } else if sy == 7 || sx == 7 || h < 2 {
                1
            } else if h < 5 {
                2
            } else {
                3
            };
            let moss_reach = ((x * 5 + 3) & 3) + ((x ^ 5) & 1) + 1;
            if (y <= moss_reach && y > 0 && ((x + y) & 3) != 0)
                || (y >= 7 && y <= 9 + (moss_reach >> 1) && (x & 3) != 2 && h > 1)
            {
                t1 = if y == 1 || (h & 3) == 3 {
                    7
                } else if (h & 1) == 0 {
                    6
                } else {
                    5
                };
            }
            base_tex[1][xoff | y] = t1;

            // 2: Timber planks with iron-riveted cross-braces.
            let px = x & 3;
            let plank = x >> 2;
            base_tex[2][xoff | y] = if y == 2 || y == 3 || y == 12 || y == 13 {
                if px == 2 && (y == 3 || y == 12) {
                    7
                } else if px == 2 && (y == 2 || y == 13) {
                    6
                } else if y == 2 || y == 12 {
                    4
                } else {
                    1
                }
            } else if px == 0 {
                0
            } else if px == 1 {
                if ((y + plank * 3) & 3) == 0 {
                    4
                } else {
                    5
                }
            } else if px == 3 {
                if ((y + plank) & 3) == 0 {
                    1
                } else {
                    2
                }
            } else if ((y + plank * 5) & 7) == 0 {
                1
            } else {
                3
            };

            // 3: IBM PS/2 blue architectural tile with crisp striped emblem.
            let border = x == 0 || y == 0 || x == 15 || y == 15;
            let recess = x == 1 || y == 1 || x == 14 || y == 14;
            let in_stripe_y = (4..=11).contains(&y) && (y & 1) == 0;
            let letter_px = match x {
                2 | 3 => y == 4 || y == 10 || x == 2,
                5..=8 => x == 5 || (x == 8 && (y == 6 || y == 8)) || ((y == 4 || y == 6 || y == 10) && x < 8),
                10..=13 => x == 10 || x == 13 || (y == 6 && (x == 11 || x == 12)),
                _ => false,
            };
            base_tex[3][xoff | y] = if border {
                if x == 0 || y == 0 {
                    6
                } else {
                    5
                }
            } else if recess {
                0
            } else if in_stripe_y && letter_px {
                7
            } else if (4..=11).contains(&y) && (y & 1) == 1 && letter_px {
                4
            } else if x == 2 || y == 2 {
                3
            } else if x == 13 || y == 13 {
                1
            } else if ((x + y) & 3) == 0 {
                3
            } else {
                2
            };
        }
    }

    // Expand the 4 base textures across 6 shade levels into duplicated `u16` pairs.
    for (tex_id, src) in base_tex.iter().enumerate() {
        for shade in 0..6usize {
            let base_c = (tex_id * 48 + shade * 8) as u16;
            let dst_off = ((tex_id << 3) | shade) << 8;
            let dst = &mut state.shaded_tex[dst_off..dst_off + 256];
            for (slot, &tone) in dst.iter_mut().zip(src.iter()) {
                let c = base_c + tone as u16;
                *slot = c | (c << 8);
            }
        }
    }

    for y in 0..25usize {
        state.bg[y * FB_W..(y + 1) * FB_W].fill(PAL_CEIL_BASE + y as u8);
    }
    for y in 0..25usize {
        state.bg[(y + 25) * FB_W..(y + 26) * FB_W].fill(PAL_FLOOR_BASE + y as u8);
    }

    state.minimap_bg[0].fill(PAL_MAP_BORDER);
    state.minimap_bg[MINIMAP_SIZE - 1].fill(PAL_MAP_BORDER);
    for my in 0..MAP_SIZE {
        state.minimap_bg[my + 1][0] = PAL_MAP_BORDER;
        state.minimap_bg[my + 1][MINIMAP_SIZE - 1] = PAL_MAP_BORDER;
        for mx in 0..MAP_SIZE {
            let cell = MAP[(my << 4) | mx];
            state.minimap_bg[my + 1][mx + 1] =
                if cell == 0 { PAL_MAP_BG } else { PAL_MAP_WALL_BASE + ((cell - 1) & 3) };
        }
    }

    state.tex_step_lut[0] = (16u32 << 16) - 1;
    for (i, slot) in state.tex_step_lut[1..=MAX_LINE_H].iter_mut().enumerate() {
        *slot = ((16u32 << 16) - 1) / ((i + 1) as u32);
    }
}

/// Fast Q16.16 reciprocal `1.0 / |v|` using 16-bit divisors so `wasm86`'s
/// `__rt_udivrem32` always takes the 2-instruction hardware `DIV` path.
#[inline]
fn inv_abs_fix16(v: i32) -> i32 {
    let d = v.unsigned_abs();
    if d < 64 {
        0x0400_0000
    } else if d < 65_536 {
        (0xFFFF_FFFFu32 / d) as i32
    } else {
        (0x4000_0000u32 / (d >> 2)) as i32
    }
}

/// Draws ONE vertical wall column (`u8` store per pixel) with 2x unrolling.
#[inline(never)]
fn draw_wall_col(mut dst: *mut u8, end: *mut u8, col_tex: *const u16, mut tex_pos: u32, tex_step: u32) {
    // SAFETY: Caller guarantees `dst <= end` on one column inside `fb`,
    // `col_tex` has 16 entries, and `tex_pos >> 16 <= 15`.
    unsafe {
        while dst < end {
            *dst = *col_tex.add((tex_pos >> 16) as usize) as u8;
            tex_pos = tex_pos.wrapping_add(tex_step);
            *dst.add(FB_W) = *col_tex.add((tex_pos >> 16) as usize) as u8;
            tex_pos = tex_pos.wrapping_add(tex_step);
            dst = dst.add(FB_W * 2);
        }
        if dst == end {
            *dst = *col_tex.add((tex_pos >> 16) as usize) as u8;
        }
    }
}

/// Draws TWO adjacent wall columns (`col` and `col + 1`, where `col` is even)
/// using aligned 16-bit `u16` stores with 2x vertical unrolling.
#[inline(never)]
fn draw_wall_pair(mut dst: *mut u16, end: *mut u16, col_tex: *const u16, mut tex_pos: u32, tex_step: u32) {
    const S: usize = FB_W / 2;
    // SAFETY: `fb` is 2-byte aligned, `col` is even, `FB_W` is even, and
    // `dst..=end` stay within `fb`. `col_tex` has 16 entries and `tex_pos >> 16 <= 15`.
    unsafe {
        while dst < end {
            *dst = *col_tex.add((tex_pos >> 16) as usize);
            tex_pos = tex_pos.wrapping_add(tex_step);
            *dst.add(S) = *col_tex.add((tex_pos >> 16) as usize);
            tex_pos = tex_pos.wrapping_add(tex_step);
            dst = dst.add(S * 2);
        }
        if dst == end {
            *dst = *col_tex.add((tex_pos >> 16) as usize);
        }
    }
}

/// Casts one DDA ray using frame context in `state.ctx`, returning packed `u32`:
///   - bits `0..9`:   `line_h` (`1..=400`)
///   - bits `9..13`:  `tx` (`0..=15`)
///   - bits `13..16`: `shade` (`0..=5`)
///   - bits `16..18`: `tex_id` (`0..=3`)
///   - bit  `18`:     `side` (`0` = E/W, `1` = N/S)
#[inline(never)]
fn trace_ray(ctx: &FrameCtx, ray_x: i32, ray_y: i32) -> u32 {
    let delta_x = inv_abs_fix16(ray_x);
    let delta_y = inv_abs_fix16(ray_y);

    let (step_ptr_x, mut side_x) = if ray_x < 0 {
        (-1isize, (Fix16(ctx.frac_x) * Fix16(delta_x)).0)
    } else {
        (1isize, (Fix16(ctx.inv_frac_x) * Fix16(delta_x)).0)
    };
    let (step_ptr_y, mut side_y) = if ray_y < 0 {
        (-(MAP_SIZE as isize), (Fix16(ctx.frac_y) * Fix16(delta_y)).0)
    } else {
        (MAP_SIZE as isize, (Fix16(ctx.inv_frac_y) * Fix16(delta_y)).0)
    };

    let mut map_ptr = MAP.as_ptr().wrapping_add(ctx.start_idx);
    let perp: i32;
    let hit: u8;
    let side: bool;

    // SAFETY: `MAP` has solid walls on all 4 outer borders and `start_idx`
    // is inside the interior, so the march always terminates within `MAP`.
    unsafe {
        loop {
            if side_x < side_y {
                side_x = side_x.wrapping_add(delta_x);
                map_ptr = map_ptr.offset(step_ptr_x);
                let c = *map_ptr;
                if c != 0 {
                    perp = (side_x - delta_x).max(4_096);
                    hit = c;
                    side = false;
                    break;
                }
            } else {
                side_y = side_y.wrapping_add(delta_y);
                map_ptr = map_ptr.offset(step_ptr_y);
                let c = *map_ptr;
                if c != 0 {
                    perp = (side_y - delta_y).max(4_096);
                    hit = c;
                    side = true;
                    break;
                }
            }
        }
    }

    let wall_hit = if !side {
        ctx.py.wrapping_add((Fix16(perp) * Fix16(ray_y)).0)
    } else {
        ctx.px.wrapping_add((Fix16(perp) * Fix16(ray_x)).0)
    };
    let mut tx = ((wall_hit >> 12) & 15) as u32;
    if (!side && ray_x > 0) || (side && ray_y < 0) {
        tx = 15 - tx;
    }

    let denom = ((perp as u32) >> 5).max(1);
    let line_h = (((FB_H as u32) << 11) / denom).clamp(1, MAX_LINE_H as u32);

    let dist_shade: u32 = if perp < 131_072 {
        0
    } else if perp < 245_760 {
        1
    } else if perp < 393_216 {
        2
    } else if perp < 589_824 {
        3
    } else {
        4
    };
    let shade = dist_shade + u32::from(side);
    let tex_id = ((hit - 1) & 3) as u32;

    line_h | (tx << 9) | (shade << 13) | (tex_id << 16) | (u32::from(side) << 18)
}

#[inline(never)]
fn blit_packed(state: &mut BssState, col: usize, packed: u32, pair: bool) {
    let line_h = (packed & 0x1FF) as i32;
    let tx = ((packed >> 9) & 15) as usize;
    let shade = ((packed >> 13) & 7) as usize;
    let tex_id = ((packed >> 16) & 3) as usize;

    let half_line = line_h >> 1;
    let draw_start = (HALF_H - half_line).max(0) as usize;
    let draw_end = (HALF_H - 1 + ((line_h + 1) >> 1)).min(FB_H as i32 - 1) as usize;

    // SAFETY: `line_h` is clamped to `1..=MAX_LINE_H` in `trace_ray`.
    let tex_step = unsafe { *state.tex_step_lut.as_ptr().add(line_h as usize) };
    let tex_pos = ((draw_start as i32 - HALF_H + half_line) as u32).wrapping_mul(tex_step);

    let tex_off = (((tex_id << 3) | shade) << 8) | (tx << 4);
    let col_tex = state.shaded_tex.as_ptr().wrapping_add(tex_off);
    let fb_ptr = state.fb.as_mut_ptr();
    let dst = fb_ptr.wrapping_add(draw_start * FB_W + col);
    let end = fb_ptr.wrapping_add(draw_end * FB_W + col);

    if pair {
        draw_wall_pair(dst as *mut u16, end as *mut u16, col_tex, tex_pos, tex_step);
    } else {
        draw_wall_col(dst, end, col_tex, tex_pos, tex_step);
    }
}

#[inline]
fn is_wall(x: Fix16, y: Fix16) -> bool {
    let mx = x.to_int();
    let my = y.to_int();
    if !(0..MAP_SIZE as i32).contains(&mx) || !(0..MAP_SIZE as i32).contains(&my) {
        return true;
    }
    MAP[((my as usize) << 4) | (mx as usize)] != 0
}

fn can_stand(x: Fix16, y: Fix16) -> bool {
    !is_wall(x - WALL_MARGIN, y - WALL_MARGIN)
        && !is_wall(x + WALL_MARGIN, y - WALL_MARGIN)
        && !is_wall(x - WALL_MARGIN, y + WALL_MARGIN)
        && !is_wall(x + WALL_MARGIN, y + WALL_MARGIN)
}

struct Player {
    x: Fix16,
    y: Fix16,
    angle: u16,
}

impl Player {
    /// Moves by `(dx, dy)` with independent-axis wall sliding; returns true on bump.
    fn try_move(&mut self, dx: Fix16, dy: Fix16) -> bool {
        let mut bumped = false;
        let nx = self.x + dx;
        if can_stand(nx, self.y) {
            self.x = nx;
        } else {
            bumped = true;
        }
        let ny = self.y + dy;
        if can_stand(self.x, ny) {
            self.y = ny;
        } else {
            bumped = true;
        }
        bumped
    }
}

#[inline(never)]
fn render_frame(state: &mut BssState, player: &Player, show_map: bool) {
    // Single REP MOVSB copy of pre-shaded ceiling & floor gradient (~72k cycles).
    state.fb.copy_from_slice(&state.bg);

    let dir_x = Fix16::cos_u16(player.angle);
    let dir_y = Fix16::sin_u16(player.angle);
    let plane_x = -(dir_y * FOV_SCALE);
    let plane_y = dir_x * FOV_SCALE;

    let step_x = (plane_x.0 << 1) / FB_W as i32;
    let step_y = (plane_y.0 << 1) / FB_W as i32;
    let step2_x = step_x << 1;
    let step2_y = step_y << 1;

    let px = player.x.0;
    let py = player.y.0;
    let frac_x = px & 0xFFFF;
    let frac_y = py & 0xFFFF;
    state.ctx = FrameCtx {
        start_idx: ((player.y.to_int() as usize) << 4) | (player.x.to_int() as usize),
        px,
        py,
        frac_x,
        frac_y,
        inv_frac_x: 65_536 - frac_x,
        inv_frac_y: 65_536 - frac_y,
    };

    // Adaptive 40->80 raycast: cast even columns (`0, 2, ..., 78`). Across any
    // continuous flat wall surface (same texture, same orientation, smooth height),
    // emit an aligned 16-bit pair directly; on every corner, pillar silhouette,
    // doorway, or texture boundary, cast the exact odd ray for sharp 80-col edges.
    let mut ray_x = dir_x.0 - plane_x.0 + (step_x >> 1);
    let mut ray_y = dir_y.0 - plane_y.0 + (step_y >> 1);
    let mut left = trace_ray(&state.ctx, ray_x, ray_y);

    let mut col = 0usize;
    while col < FB_W - 2 {
        let next_ray_x = ray_x.wrapping_add(step2_x);
        let next_ray_y = ray_y.wrapping_add(step2_y);
        let right = trace_ray(&state.ctx, next_ray_x, next_ray_y);

        let same_surf = (left >> 16) == (right >> 16);
        let dh = ((left & 0x1FF) as i32 - (right & 0x1FF) as i32).abs();
        if same_surf && dh <= 12 {
            blit_packed(state, col, left, true);
        } else {
            blit_packed(state, col, left, false);
            let mid = trace_ray(&state.ctx, ray_x.wrapping_add(step_x), ray_y.wrapping_add(step_y));
            blit_packed(state, col + 1, mid, false);
        }

        left = right;
        ray_x = next_ray_x;
        ray_y = next_ray_y;
        col += 2;
    }

    blit_packed(state, FB_W - 2, left, true);

    if show_map {
        draw_minimap(state, player, dir_x, dir_y);
    }
}

#[inline(never)]
fn draw_minimap(state: &mut BssState, player: &Player, dir_x: Fix16, dir_y: Fix16) {
    const OX: usize = 1;
    const OY: usize = 1;

    for (dy, src_row) in state.minimap_bg.iter().enumerate() {
        let dst = (OY + dy) * FB_W + OX;
        state.fb[dst..dst + MINIMAP_SIZE].copy_from_slice(src_row);
    }

    let px = (player.x.to_int() as usize) & 15;
    let py = (player.y.to_int() as usize) & 15;
    let fx = (player.x + dir_x).to_int().clamp(0, 15) as usize;
    let fy = (player.y + dir_y).to_int().clamp(0, 15) as usize;
    if fx != px || fy != py {
        state.fb[(OY + 1 + fy) * FB_W + (OX + 1 + fx)] = PAL_MAP_DIR;
    }
    state.fb[(OY + 1 + py) * FB_W + (OX + 1 + px)] = PAL_MAP_PLAYER;
}

fn main() {
    video::enter_mode13();
    init_palette();

    // SAFETY: Single-threaded DOS main; only `main` creates this unique `&mut`.
    let state = unsafe { &mut *BSS.0.get() };
    init_tables(state);

    // Start in the main hall looking east-northeast down the central colonnade
    // so mossy stone, red brick, timber planks, and IBM PS/2 blue walls are all visible.
    let mut player = Player { x: Fix16::from_ratio(43, 10), y: Fix16::from_ratio(84, 10), angle: 63_700 };
    let mut show_map = true;
    let mut sound_active = false;
    let mut sound_stop_tick = 0u32;
    let mut frames: u32 = 0;
    let start = bios::ticks();

    loop {
        let mut quit = false;
        let mut bumped = false;

        while let Some(k) = keyboard::poll() {
            if k.is_esc() {
                quit = true;
                break;
            }
            let dir_x = Fix16::cos_u16(player.angle);
            let dir_y = Fix16::sin_u16(player.angle);
            match (k.ascii, k.scancode) {
                // Forward
                (b'w' | b'W', _) | (0 | 0xE0, 0x48) => {
                    bumped |= player.try_move(dir_x * MOVE_STEP, dir_y * MOVE_STEP);
                }
                // Backward
                (b's' | b'S', _) | (0 | 0xE0, 0x50) => {
                    bumped |= player.try_move(-(dir_x * MOVE_STEP), -(dir_y * MOVE_STEP));
                }
                // Turn left
                (b'a' | b'A', _) | (0 | 0xE0, 0x4B) => {
                    player.angle = player.angle.wrapping_sub(TURN_STEP);
                }
                // Turn right
                (b'd' | b'D', _) | (0 | 0xE0, 0x4D) => {
                    player.angle = player.angle.wrapping_add(TURN_STEP);
                }
                // Strafe left
                (b'q' | b'Q', _) => {
                    bumped |= player.try_move(dir_y * MOVE_STEP, -(dir_x * MOVE_STEP));
                }
                // Strafe right
                (b'e' | b'E', _) => {
                    bumped |= player.try_move(-(dir_y * MOVE_STEP), dir_x * MOVE_STEP);
                }
                // Toggle mini-map
                (b'm' | b'M', _) => {
                    show_map = !show_map;
                    speaker::tone(if show_map { 660 } else { 440 });
                    sound_active = true;
                    sound_stop_tick = bios::ticks().wrapping_add(1);
                }
                _ => {}
            }
        }
        if quit {
            break;
        }
        if bumped {
            speaker::tone(110);
            sound_active = true;
            sound_stop_tick = bios::ticks().wrapping_add(1);
        }

        render_frame(state, &player, show_map);
        video::blit_x4(0, FB_W, FB_H, &state.fb);
        frames += 1;

        if sound_active && bios::ticks().wrapping_sub(sound_stop_tick) < 0x8000_0000 {
            speaker::off();
            sound_active = false;
        }
    }

    speaker::off();
    let elapsed = bios::ticks().wrapping_sub(start).max(1);
    video::enter_text_mode();
    println!(
        "RAYCAST.COM (#![no_std] Rust on 8086): {} frames in {} ticks ({}.{} fps)",
        frames,
        elapsed,
        frames * bios::TICKS_PER_10_SECONDS / (elapsed * 10),
        frames * bios::TICKS_PER_10_SECONDS / elapsed % 10
    );
}
