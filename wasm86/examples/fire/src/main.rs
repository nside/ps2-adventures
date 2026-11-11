#![no_std]
#![no_main]

//! The Doom fire effect in mode 13h (320x200, 256 colors), drawn as an 80x50
//! grid of 4x4 blocks. Needs MCGA or VGA.
//!
//! Controls:
//!   `Space` -> toggle flame source on/off (watch the fire die down & reignite)
//!   `W`     -> toggle wind direction
//!   `Esc` / `Q` -> exit cleanly back to `80x25` DOS text mode

use wasm86_sdk::{bios, entry, keyboard, println, video};

entry!(main);

const GRID_W: usize = 80;
const GRID_H: usize = 50;
const MAX_HEAT: u8 = 36;

/// 37-entry Doom fire palette (`37 * 3 = 111` bytes, 6-bit RGB `0..=63`).
#[rustfmt::skip]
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

fn main() {
    video::enter_mode13();
    video::set_palette_block(0, &FIRE_PALETTE);

    // Per-cell randomness comes from a table walked with a wrapping index:
    // a 32-bit xorshift per cell is far too slow on an 8086.
    let mut rand = [0u8; 256];
    let mut x = (bios::ticks() as u16) | 1;
    for slot in rand.iter_mut() {
        x ^= x << 7;
        x ^= x >> 9;
        x ^= x << 8;
        *slot = x as u8;
    }

    let mut heat = [0u8; GRID_W * GRID_H];
    let bottom = (GRID_H - 1) * GRID_W;
    heat[bottom..].fill(MAX_HEAT);

    let mut ri: u8 = 0;
    let mut ignited = true;
    let mut windy = true;
    let mut frames: u32 = 0;
    let start = bios::ticks();

    loop {
        if let Some(k) = keyboard::poll() {
            if k.is_esc() || k.ascii == b'q' || k.ascii == b'Q' {
                break;
            }
            if k.ascii == b' ' {
                ignited = !ignited;
                heat[bottom..].fill(if ignited { MAX_HEAT } else { 0 });
            } else if k.ascii == b'w' || k.ascii == b'W' {
                windy = !windy;
            }
        }

        // Each cell takes the heat below it, cooled by 0..2 and blown 0..3 columns.
        for y in 0..GRID_H - 1 {
            let (upper, lower) = heat.split_at_mut((y + 1) * GRID_W);
            let dst = &mut upper[y * GRID_W..];
            let src = &lower[..GRID_W];
            for (x, &below) in src.iter().enumerate() {
                let r = rand[ri as usize];
                ri = ri.wrapping_add(1);
                let cooled = below.saturating_sub((r & 1) + ((r >> 3) & 1));
                let mut dx = x;
                if windy {
                    dx += ((r >> 1) & 3) as usize;
                    if dx >= GRID_W {
                        dx -= GRID_W;
                    }
                }
                dst[dx] = cooled;
            }
        }
        ri = ri.wrapping_add(37);

        video::wait_vsync();
        video::blit_x4(0, GRID_W, GRID_H, &heat);
        frames += 1;
    }

    let elapsed = bios::ticks().wrapping_sub(start).max(1);
    video::enter_text_mode();
    println!(
        "FIRE.COM (#![no_std] Rust on 8086): {} frames in {} ticks ({}.{} fps)",
        frames,
        elapsed,
        frames * bios::TICKS_PER_10_SECONDS / (elapsed * 10),
        frames * bios::TICKS_PER_10_SECONDS / elapsed % 10
    );
}
