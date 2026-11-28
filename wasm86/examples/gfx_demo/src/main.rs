#![no_std]
#![no_main]

//! MCGA Mode 13h (320x200x256) demo exercising `wasm86_sdk::gfx` (`DrawTarget`,
//! Bresenham lines, rectangles, circles, and built-in 5x7 ASCII bitmap font).
//!
//! Pass `/EXIT` on the DOS command line to render one frame and exit without
//! waiting for a key (useful for headless `dosemu.py --vram-png` verification).

use wasm86_sdk::gfx::{
    draw_circle, draw_line, draw_rect, draw_text_5x7, fill_circle, fill_rect, DrawTarget, Mcga13h,
};
use wasm86_sdk::{dos, entry, keyboard, video};

entry!(main);

fn main() {
    let mut cmd_buf = [0u8; 127];
    let cmd = dos::command_line(&mut cmd_buf);
    let immediate_exit = cmd.windows(5).any(|w| w.eq_ignore_ascii_case(b"/EXIT"));

    let mut screen = Mcga13h::enter();
    screen.clear(1); // classic IBM PS/2 deep blue

    // Title banner
    fill_rect(&mut screen, 8, 8, 304, 22, 9);
    draw_rect(&mut screen, 8, 8, 304, 22, 15);
    draw_text_5x7(&mut screen, 22, 16, "IBM PS/2 MODEL 25 - WASM86::GFX", 15, None);

    // Geometric showcase frame
    draw_rect(&mut screen, 8, 38, 304, 134, 11);
    fill_rect(&mut screen, 18, 48, 86, 54, 4);
    draw_rect(&mut screen, 18, 48, 86, 54, 14);
    draw_text_5x7(&mut screen, 26, 71, "MCGA 13H", 15, None);

    // Concentric circles
    fill_circle(&mut screen, 168, 84, 34, 2);
    draw_circle(&mut screen, 168, 84, 34, 10);
    fill_circle(&mut screen, 168, 84, 20, 14);
    draw_circle(&mut screen, 168, 84, 8, 1);

    // Vector starburst lines
    let cx = 262;
    let cy = 84;
    let spokes: [(i32, i32, u8); 8] = [
        (34, 0, 12),
        (24, 24, 13),
        (0, 34, 14),
        (-24, 24, 10),
        (-34, 0, 11),
        (-24, -24, 15),
        (0, -34, 14),
        (24, -24, 12),
    ];
    for &(dx, dy, c) in &spokes {
        draw_line(&mut screen, cx, cy, cx + dx, cy + dy, c);
    }
    draw_circle(&mut screen, cx, cy, 36, 15);

    // Color swatch bar + status line
    for i in 0..16i32 {
        fill_rect(&mut screen, 18 + i * 18, 136, 14, 24, i as u8);
        draw_rect(&mut screen, 18 + i * 18, 136, 14, 24, 15);
    }
    draw_text_5x7(&mut screen, 14, 182, "PURE 8086 RUST  |  NO_STD  |  320X200", 14, None);

    if !immediate_exit {
        let _ = keyboard::wait();
        video::enter_text_mode();
    }
}
