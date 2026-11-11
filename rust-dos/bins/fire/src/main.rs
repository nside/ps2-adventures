#![no_std]
#![no_main]

//! Real-time MCGA Mode `13h` (`320x200`, 256-color) Doom Fire written in safe
//! `#![no_std]` Rust for the 8 MHz Intel 8086.
//!
//! Controls:
//!   `Space` -> toggle flame source on/off (watch the fire die down & reignite)
//!   `W`     -> toggle wind direction
//!   `Esc` / `Q` -> exit cleanly back to `80x25` DOS text mode

use ps2_sdk::{entry, input, println, sys, video};

entry!(main);

const GRID_W: usize = 80;
const GRID_H: usize = 50;
const MAX_HEAT: u8 = 36;

/// 37-entry Doom fire palette (`37 * 3 = 111` bytes, 6-bit RGB `0..=63`).
const FIRE_PALETTE: [u8; 37 * 3] = [
     0,  0,  0,   2,  0,  0,   6,  1,  0,  11,  2,  0,  16,  3,  0,
    21,  4,  0,  26,  5,  0,  32,  6,  0,  38,  8,  0,  44, 10,  0,
    50, 12,  0,  55, 14,  0,  59, 16,  0,  63, 19,  0,  63, 22,  0,
    63, 25,  0,  63, 28,  0,  63, 31,  0,  63, 35,  1,  63, 38,  2,
    63, 41,  3,  63, 44,  4,  63, 47,  6,  63, 50,  8,  63, 52, 11,
    63, 55, 14,  63, 57, 18,  63, 59, 22,  63, 60, 27,  63, 61, 32,
    63, 62, 37,  63, 62, 42,  63, 63, 47,  63, 63, 52,  63, 63, 56,
    63, 63, 60,  63, 63, 63,
];

#[inline]
fn xorshift16(rng: &mut u16) -> u16 {
    let mut x = *rng;
    x ^= x << 7;
    x ^= x >> 9;
    x ^= x << 8;
    *rng = x;
    x
}

fn main() {
    video::enter_mode13();
    video::set_palette_block(0, &FIRE_PALETTE);

    let mut heat = [0u8; GRID_W * GRID_H];
    let mut band = [0u8; 320 * 4]; // 4 scanlines (`1,280` bytes) per row blit

    // Seed bottom coal bed with max heat
    let bottom = (GRID_H - 1) * GRID_W;
    for slot in &mut heat[bottom..bottom + GRID_W] {
        *slot = MAX_HEAT;
    }

    let mut rng: u16 = (sys::ticks() as u16) | 1;
    let mut ignited = true;
    let mut windy = true;

    loop {
        if let Some(k) = input::poll_key() {
            if k.is_esc() || k.ascii == b'q' || k.ascii == b'Q' {
                break;
            }
            if k.ascii == b' ' {
                ignited = !ignited;
                let fill = if ignited { MAX_HEAT } else { 0 };
                for slot in &mut heat[bottom..bottom + GRID_W] {
                    *slot = fill;
                }
            } else if k.ascii == b'w' || k.ascii == b'W' {
                windy = !windy;
            }
        }

        // Propagate fire upward across the 80x50 heat buffer
        let mut y = 0usize;
        while y < GRID_H - 1 {
            let src_row = (y + 1) * GRID_W;
            let dst_row = y * GRID_W;
            let mut x = 0usize;
            while x < GRID_W {
                let r = xorshift16(&mut rng);
                let decay = (r & 1) as u8 + ((r >> 3) & 1) as u8;
                let below = heat[src_row + x];
                let cooled = below.saturating_sub(decay);
                let dst_x = if windy {
                    let drift = ((r >> 1) & 3) as usize;
                    (x + GRID_W + drift - 1) % GRID_W
                } else {
                    x
                };
                heat[dst_row + dst_x] = cooled;
                x += 1;
            }
            y += 1;
        }

        video::wait_vsync();

        // Upscale 80x50 -> 320x200 (4x4 blocks) and word-blit 4 scanlines at a time
        let mut gy = 0usize;
        while gy < GRID_H {
            let row_base = gy * GRID_W;
            let mut gx = 0usize;
            while gx < GRID_W {
                let c = heat[row_base + gx];
                let px = gx * 4;
                band[px] = c;
                band[px + 1] = c;
                band[px + 2] = c;
                band[px + 3] = c;
                gx += 1;
            }
            // Copy first scanline into scanlines 1, 2, 3 of the 4-line band
            band.copy_within(0..320, 320);
            band.copy_within(0..640, 640);
            video::blit_vram((gy * 4 * 320) as u16, &band);
            gy += 1;
        }
    }

    video::enter_text_mode();
    println!("FIRE.COM (#![no_std] Rust on 8086) exited cleanly.");
}
