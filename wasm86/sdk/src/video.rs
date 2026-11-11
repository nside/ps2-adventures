//! BIOS video modes, text mode, and 320x200 256-color graphics (mode `13h`).
//!
//! Mode `13h` and the DAC palette need MCGA or VGA; text mode works everywhere.

use crate::raw;

/// Segment of color text video memory.
pub const TEXT_SEG: u16 = 0xB800;
/// Segment of mode `13h` video memory.
pub const GRAPHICS_SEG: u16 = 0xA000;
/// 80x25 16-color text.
pub const MODE_TEXT_80X25: u8 = 0x03;
/// 640x480 monochrome (MCGA/VGA).
pub const MODE_640X480_MONO: u8 = 0x11;
/// 320x200 256 colors (MCGA/VGA).
pub const MODE_320X200_256: u8 = 0x13;
/// Mode `13h` width in pixels.
pub const WIDTH: usize = 320;
/// Mode `13h` height in pixels.
pub const HEIGHT: usize = 200;

/// Sets a BIOS video mode, clearing the screen.
pub fn set_mode(mode: u8) {
    // SAFETY: plain value; the BIOS call preserves the runtime's registers.
    unsafe { raw::video_mode(mode as i32) }
}

/// Switches to 320x200 256-color graphics.
pub fn enter_mode13() {
    set_mode(MODE_320X200_256);
}

/// Switches to 80x25 text.
pub fn enter_text_mode() {
    set_mode(MODE_TEXT_80X25);
}

/// Clears the text screen to `attr` (background << 4 | foreground) and homes the cursor.
pub fn clear_text(attr: u8) {
    // SAFETY: plain value.
    unsafe { raw::clear_text(attr as i32) }
}

/// Moves the text cursor.
pub fn set_cursor(row: u8, col: u8) {
    // SAFETY: plain values.
    unsafe { raw::set_cursor(row as i32, col as i32) }
}

/// Writes a character and attribute straight to text video memory;
/// out-of-range positions are ignored.
pub fn put_text_cell(row: usize, col: usize, ch: u8, attr: u8) {
    if row < 25 && col < 80 {
        let off = ((row * 80 + col) * 2) as u16;
        // SAFETY: the offset is inside the 4000-byte text page at B800h.
        unsafe { crate::far::poke16(TEXT_SEG, off, u16::from_le_bytes([ch, attr])) }
    }
}

/// Waits for the start of the next vertical retrace, to pace animation and
/// avoid tearing.
pub fn wait_vsync() {
    // SAFETY: no arguments; only reads port 3DAh.
    unsafe { raw::wait_vsync() }
}

/// Sets one palette entry; `r`, `g`, `b` are 6-bit (`0..=63`).
pub fn set_palette(idx: u8, r: u8, g: u8, b: u8) {
    // SAFETY: plain values.
    unsafe { raw::set_palette(idx as i32, (r & 63) as i32, (g & 63) as i32, (b & 63) as i32) }
}

/// Loads consecutive palette entries starting at `first` from 6-bit RGB triples.
pub fn set_palette_block(first: u8, rgb_triples: &[u8]) {
    let count = (rgb_triples.len() / 3).min(256 - first as usize);
    if count > 0 {
        // SAFETY: `count * 3` bytes of the slice are readable.
        unsafe { raw::set_palette_block(rgb_triples.as_ptr(), first as i32, count as i32) }
    }
}

/// Plots one mode `13h` pixel; out-of-range coordinates are ignored.
pub fn put_pixel(x: usize, y: usize, color: u8) {
    if x < WIDTH && y < HEIGHT {
        // SAFETY: the offset is inside the 64,000-byte frame at A000h.
        unsafe { crate::far::poke8(GRAPHICS_SEG, (y * WIDTH + x) as u16, color) }
    }
}

/// Copies `bytes` into mode `13h` video memory at `offset` (`y * 320 + x`),
/// truncated at the end of the frame.
pub fn blit(offset: u16, bytes: &[u8]) {
    let n = bytes.len().min((WIDTH * HEIGHT).saturating_sub(offset as usize));
    if n > 0 {
        // SAFETY: `n` bytes of the slice are readable and fit in the frame.
        unsafe { raw::blit_vram(GRAPHICS_SEG as i32, offset as i32, bytes.as_ptr(), n as i32) }
    }
}

/// Draws a `w x h` image of palette indices scaled 4x in both directions,
/// starting at screen row `4 * y4`. `w` is limited to 80 and `h` to the rows
/// that fit; nothing is drawn if `pixels` is shorter than `w * h`.
pub fn blit_x4(y4: usize, w: usize, h: usize, pixels: &[u8]) {
    let w = w.min(WIDTH / 4);
    let h = h.min((HEIGHT / 4).saturating_sub(y4));
    if w == 0 || h == 0 || pixels.len() < w * h {
        return;
    }
    // SAFETY: `w * h` bytes are readable and the blocks stay inside the frame.
    unsafe { raw::blit_x4((y4 * 4 * WIDTH) as i32, pixels.as_ptr(), w as i32, h as i32) }
}
