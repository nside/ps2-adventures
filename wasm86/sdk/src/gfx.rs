//! Compact `#![no_std]` 2D graphics canvas (`DrawTarget`, integer geometric primitives,
//! and built-in 5x7 ASCII bitmap font) targeting IBM PS/2 MCGA/VGA modes `13h`
//! (320x200 256-color) and `11h` (640x480 monochrome).
//!
//! All rasterization uses pure 16/32-bit integer arithmetic (zero floating point) so it
//! compiles directly to fast 8086 machine code via `wasm86`.

use crate::{far, video};

/// Generic 2D pixel surface (modeled after `embedded-graphics` `DrawTarget`).
pub trait DrawTarget {
    /// Pixel color representation (`u8` palette index for Mode `13h`, `bool` for Mode `11h`).
    type Color: Copy;

    /// Width in pixels.
    fn width(&self) -> usize;
    /// Height in pixels.
    fn height(&self) -> usize;

    /// Plots a single pixel; out-of-bounds coordinates are clipped silently.
    fn draw_pixel(&mut self, x: i32, y: i32, color: Self::Color);

    /// Draws an inclusive horizontal span `[x0..=x1]` at row `y` (default loops `draw_pixel`).
    fn draw_hline(&mut self, x0: i32, x1: i32, y: i32, color: Self::Color) {
        if y < 0 || y >= self.height() as i32 {
            return;
        }
        let a = x0.min(x1).max(0);
        let b = x0.max(x1).min(self.width() as i32 - 1);
        let mut x = a;
        while x <= b {
            self.draw_pixel(x, y, color);
            x += 1;
        }
    }

    /// Clears the entire canvas to `color`.
    fn clear(&mut self, color: Self::Color) {
        let w = self.width() as i32;
        let h = self.height() as i32;
        let mut y = 0;
        while y < h {
            self.draw_hline(0, w - 1, y, color);
            y += 1;
        }
    }
}

/// Direct MCGA / VGA Mode `13h` (320x200, 256-color) framebuffer at `A000:0000`.
pub struct Mcga13h;

impl Mcga13h {
    /// Enters BIOS video mode `13h` (320x200x256) and returns a drawing handle.
    pub fn enter() -> Self {
        video::enter_mode13();
        Self
    }
}

impl DrawTarget for Mcga13h {
    type Color = u8;

    #[inline]
    fn width(&self) -> usize {
        video::WIDTH
    }

    #[inline]
    fn height(&self) -> usize {
        video::HEIGHT
    }

    #[inline]
    fn draw_pixel(&mut self, x: i32, y: i32, color: u8) {
        if x >= 0 && y >= 0 && (x as usize) < video::WIDTH && (y as usize) < video::HEIGHT {
            video::put_pixel(x as usize, y as usize, color);
        }
    }

    fn draw_hline(&mut self, x0: i32, x1: i32, y: i32, color: u8) {
        if y < 0 || y >= video::HEIGHT as i32 {
            return;
        }
        let a = x0.min(x1).max(0) as usize;
        let b = x0.max(x1).min(video::WIDTH as i32 - 1);
        if b < a as i32 {
            return;
        }
        let len = b as usize - a + 1;
        let row_buf = [color; 320];
        let off = (y as usize * video::WIDTH + a) as u16;
        video::blit(off, &row_buf[..len]);
    }
}

/// Direct IBM PS/2 MCGA / VGA Mode `11h` (640x480 monochrome, 1 bit per pixel, 80 bytes/row)
/// framebuffer at `A000:0000`.
pub struct Mcga11h;

impl Mcga11h {
    /// Width of Mode `11h` in pixels.
    pub const WIDTH: usize = 640;
    /// Height of Mode `11h` in pixels.
    pub const HEIGHT: usize = 480;

    /// Enters BIOS video mode `11h` (640x480 mono) and returns a drawing handle.
    pub fn enter() -> Self {
        video::set_mode(video::MODE_640X480_MONO);
        Self
    }
}

impl DrawTarget for Mcga11h {
    type Color = bool;

    #[inline]
    fn width(&self) -> usize {
        Self::WIDTH
    }

    #[inline]
    fn height(&self) -> usize {
        Self::HEIGHT
    }

    #[inline]
    fn draw_pixel(&mut self, x: i32, y: i32, color: bool) {
        if x >= 0 && y >= 0 && (x as usize) < Self::WIDTH && (y as usize) < Self::HEIGHT {
            let off = ((y as usize) * 80 + (x as usize >> 3)) as u16;
            let mask = 0x80u8 >> (x as usize & 7);
            let cur = far::peek8(video::GRAPHICS_SEG, off);
            let next = if color { cur | mask } else { cur & !mask };
            // SAFETY: `off` < 480 * 80 = 38,400 bytes inside Mode 11h VRAM at A000h.
            unsafe { far::poke8(video::GRAPHICS_SEG, off, next) };
        }
    }

    fn clear(&mut self, color: bool) {
        let fill = if color { 0xFFu8 } else { 0x00u8 };
        let row = [fill; 80];
        let mut y = 0usize;
        while y < Self::HEIGHT {
            let off = (y * 80) as u16;
            // SAFETY: 80 bytes per scanline within 38,400-byte Mode 11h VRAM.
            unsafe { far::write_bytes(video::GRAPHICS_SEG, off, &row) };
            y += 1;
        }
    }
}

/// Software 8-bpp framebuffer useful for off-screen sprites and host unit tests.
pub struct MemoryCanvas<const W: usize, const H: usize, const N: usize> {
    /// Raw row-major pixel buffer (must have `N >= W * H`).
    pub buf: [u8; N],
}

impl<const W: usize, const H: usize, const N: usize> MemoryCanvas<W, H, N> {
    /// Creates a zero-filled software canvas.
    pub const fn new() -> Self {
        Self { buf: [0u8; N] }
    }

    /// Reads the pixel at `(x, y)` (returns `0` if out of bounds).
    pub fn get_pixel(&self, x: usize, y: usize) -> u8 {
        if x < W && y < H {
            self.buf[y * W + x]
        } else {
            0
        }
    }
}

impl<const W: usize, const H: usize, const N: usize> Default for MemoryCanvas<W, H, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const W: usize, const H: usize, const N: usize> DrawTarget for MemoryCanvas<W, H, N> {
    type Color = u8;

    fn width(&self) -> usize {
        W
    }

    fn height(&self) -> usize {
        H
    }

    fn draw_pixel(&mut self, x: i32, y: i32, color: u8) {
        if x >= 0 && y >= 0 && (x as usize) < W && (y as usize) < H {
            let idx = (y as usize) * W + (x as usize);
            if idx < N {
                self.buf[idx] = color;
            }
        }
    }
}

/// Draws a Bresenham integer line segment from `(x0, y0)` to `(x1, y1)`.
pub fn draw_line<T: DrawTarget>(target: &mut T, mut x0: i32, mut y0: i32, x1: i32, y1: i32, color: T::Color) {
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        target.draw_pixel(x0, y0, color);
        if x0 == x1 && y0 == y1 {
            break;
        }
        let e2 = err * 2;
        if e2 >= dy {
            err += dy;
            x0 += sx;
        }
        if e2 <= dx {
            err += dx;
            y0 += sy;
        }
    }
}

/// Draws a 1-pixel rectangle outline at `(x, y)` with width `w` and height `h`.
pub fn draw_rect<T: DrawTarget>(target: &mut T, x: i32, y: i32, w: i32, h: i32, color: T::Color) {
    if w <= 0 || h <= 0 {
        return;
    }
    let x1 = x + w - 1;
    let y1 = y + h - 1;
    target.draw_hline(x, x1, y, color);
    target.draw_hline(x, x1, y1, color);
    let mut cy = y + 1;
    while cy < y1 {
        target.draw_pixel(x, cy, color);
        target.draw_pixel(x1, cy, color);
        cy += 1;
    }
}

/// Draws a solid filled rectangle at `(x, y)` with width `w` and height `h`.
pub fn fill_rect<T: DrawTarget>(target: &mut T, x: i32, y: i32, w: i32, h: i32, color: T::Color) {
    if w <= 0 || h <= 0 {
        return;
    }
    let x1 = x + w - 1;
    let mut cy = y;
    let end = y + h;
    while cy < end {
        target.draw_hline(x, x1, cy, color);
        cy += 1;
    }
}

/// Draws a circle outline centered at `(cx, cy)` with radius `r` (midpoint integer algorithm).
pub fn draw_circle<T: DrawTarget>(target: &mut T, cx: i32, cy: i32, r: i32, color: T::Color) {
    if r < 0 {
        return;
    }
    let mut x = r;
    let mut y = 0;
    let mut err = 1 - r;
    while x >= y {
        target.draw_pixel(cx + x, cy + y, color);
        target.draw_pixel(cx + y, cy + x, color);
        target.draw_pixel(cx - y, cy + x, color);
        target.draw_pixel(cx - x, cy + y, color);
        target.draw_pixel(cx - x, cy - y, color);
        target.draw_pixel(cx - y, cy - x, color);
        target.draw_pixel(cx + y, cy - x, color);
        target.draw_pixel(cx + x, cy - y, color);
        y += 1;
        if err < 0 {
            err += 2 * y + 1;
        } else {
            x -= 1;
            err += 2 * (y - x) + 1;
        }
    }
}

/// Draws a solid filled circle centered at `(cx, cy)` with radius `r`.
pub fn fill_circle<T: DrawTarget>(target: &mut T, cx: i32, cy: i32, r: i32, color: T::Color) {
    if r < 0 {
        return;
    }
    let mut x = r;
    let mut y = 0;
    let mut err = 1 - r;
    while x >= y {
        target.draw_hline(cx - x, cx + x, cy + y, color);
        target.draw_hline(cx - x, cx + x, cy - y, color);
        target.draw_hline(cx - y, cx + y, cy + x, color);
        target.draw_hline(cx - y, cx + y, cy - x, color);
        y += 1;
        if err < 0 {
            err += 2 * y + 1;
        } else {
            x -= 1;
            err += 2 * (y - x) + 1;
        }
    }
}

/// Compact 5x7 column-major printable ASCII bitmap font (`0x20..=0x7E`, 5 bytes/glyph;
/// bit 0 = top row, bit 6 = bottom row).
const FONT_5X7: [[u8; 5]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x00, 0x00, 0x5F, 0x00, 0x00], // '!'
    [0x00, 0x07, 0x00, 0x07, 0x00], // '"'
    [0x14, 0x7F, 0x14, 0x7F, 0x14], // '#'
    [0x24, 0x2A, 0x7F, 0x2A, 0x12], // '$'
    [0x23, 0x13, 0x08, 0x64, 0x62], // '%'
    [0x36, 0x49, 0x55, 0x22, 0x50], // '&'
    [0x00, 0x05, 0x03, 0x00, 0x00], // '\''
    [0x00, 0x1C, 0x22, 0x41, 0x00], // '('
    [0x00, 0x41, 0x22, 0x1C, 0x00], // ')'
    [0x14, 0x08, 0x3E, 0x08, 0x14], // '*'
    [0x08, 0x08, 0x3E, 0x08, 0x08], // '+'
    [0x00, 0x50, 0x30, 0x00, 0x00], // ','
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
    [0x02, 0x04, 0x08, 0x10, 0x20], // '\\'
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
    [0x0C, 0x52, 0x52, 0x52, 0x3E], // 'g'
    [0x7F, 0x08, 0x04, 0x04, 0x78], // 'h'
    [0x00, 0x44, 0x7D, 0x40, 0x00], // 'i'
    [0x20, 0x40, 0x44, 0x3D, 0x00], // 'j'
    [0x7F, 0x10, 0x28, 0x44, 0x00], // 'k'
    [0x00, 0x41, 0x7F, 0x40, 0x00], // 'l'
    [0x7C, 0x04, 0x18, 0x04, 0x78], // 'm'
    [0x7C, 0x08, 0x04, 0x04, 0x78], // 'n'
    [0x38, 0x44, 0x44, 0x44, 0x38], // 'o'
    [0x7C, 0x14, 0x14, 0x14, 0x08], // 'p'
    [0x08, 0x14, 0x14, 0x18, 0x7C], // 'q'
    [0x7C, 0x08, 0x04, 0x04, 0x08], // 'r'
    [0x48, 0x54, 0x54, 0x54, 0x20], // 's'
    [0x04, 0x3F, 0x44, 0x40, 0x20], // 't'
    [0x3C, 0x40, 0x40, 0x20, 0x7C], // 'u'
    [0x1C, 0x20, 0x40, 0x20, 0x1C], // 'v'
    [0x3C, 0x40, 0x30, 0x40, 0x3C], // 'w'
    [0x44, 0x28, 0x10, 0x28, 0x44], // 'x'
    [0x0C, 0x50, 0x50, 0x50, 0x3C], // 'y'
    [0x44, 0x64, 0x54, 0x4C, 0x44], // 'z'
    [0x00, 0x08, 0x36, 0x41, 0x00], // '{'
    [0x00, 0x00, 0x7F, 0x00, 0x00], // '|'
    [0x00, 0x41, 0x36, 0x08, 0x00], // '}'
    [0x10, 0x08, 0x08, 0x10, 0x08], // '~'
];

/// Draws one 5x7 ASCII glyph at `(x, y)` (6px advance with 1px spacing).
pub fn draw_char_5x7<T: DrawTarget>(
    target: &mut T,
    x: i32,
    y: i32,
    ch: u8,
    fg: T::Color,
    bg: Option<T::Color>,
) {
    let idx = if (0x20..=0x7E).contains(&ch) { (ch - 0x20) as usize } else { (b'?' - 0x20) as usize };
    let cols = FONT_5X7[idx];
    for (col_i, &bits) in cols.iter().enumerate() {
        for row_i in 0..7 {
            if (bits & (1 << row_i)) != 0 {
                target.draw_pixel(x + col_i as i32, y + row_i, fg);
            } else if let Some(b) = bg {
                target.draw_pixel(x + col_i as i32, y + row_i, b);
            }
        }
    }
    if let Some(b) = bg {
        for row_i in 0..7 {
            target.draw_pixel(x + 5, y + row_i, b);
        }
    }
}

/// Draws a single-line ASCII string using the built-in 5x7 font (6px cell width).
pub fn draw_text_5x7<T: DrawTarget>(
    target: &mut T,
    mut x: i32,
    y: i32,
    text: &str,
    fg: T::Color,
    bg: Option<T::Color>,
) {
    for b in text.bytes() {
        draw_char_5x7(target, x, y, b, fg, bg);
        x += 6;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_canvas_primitives_and_font() {
        let mut c: MemoryCanvas<64, 32, 2048> = MemoryCanvas::new();
        c.clear(1);
        assert_eq!(c.get_pixel(0, 0), 1);
        fill_rect(&mut c, 4, 4, 10, 6, 2);
        assert_eq!(c.get_pixel(4, 4), 2);
        assert_eq!(c.get_pixel(13, 9), 2);
        assert_eq!(c.get_pixel(14, 9), 1);
        draw_rect(&mut c, 2, 2, 14, 10, 3);
        assert_eq!(c.get_pixel(2, 2), 3);
        assert_eq!(c.get_pixel(15, 11), 3);
        draw_line(&mut c, 0, 0, 15, 15, 4);
        assert_eq!(c.get_pixel(7, 7), 4);
        draw_circle(&mut c, 40, 16, 6, 5);
        assert_eq!(c.get_pixel(46, 16), 5);
        fill_circle(&mut c, 40, 16, 4, 6);
        assert_eq!(c.get_pixel(40, 16), 6);
        draw_text_5x7(&mut c, 4, 20, "8086", 7, Some(0));
        // Verify '8' has lit pixels and background pixels
        assert_eq!(c.get_pixel(5, 20), 7);
        assert_eq!(c.get_pixel(4, 20), 0);
    }
}
