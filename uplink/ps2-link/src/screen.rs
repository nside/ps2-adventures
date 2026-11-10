//! Reading what is on the PS/2's display.

use std::time::Duration;

use crate::client::{Client, Error, Result};
use crate::cp437;
use crate::proto::Regs;

const DAC_READ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/dac_read.bin"));

/// The 16 CGA colours as RGB.
const CGA_RGB: [[u8; 3]; 16] = [
    [0x00, 0x00, 0x00], [0x00, 0x00, 0xAA], [0x00, 0xAA, 0x00], [0x00, 0xAA, 0xAA],
    [0xAA, 0x00, 0x00], [0xAA, 0x00, 0xAA], [0xAA, 0x55, 0x00], [0xAA, 0xAA, 0xAA],
    [0x55, 0x55, 0x55], [0x55, 0x55, 0xFF], [0x55, 0xFF, 0x55], [0x55, 0xFF, 0xFF],
    [0xFF, 0x55, 0x55], [0xFF, 0x55, 0xFF], [0xFF, 0xFF, 0x55], [0xFF, 0xFF, 0xFF],
];

/// Display state from the BIOS data area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoState {
    pub mode: u8,
    pub cols: u16,
    pub rows: u16,
    pub page: u8,
    /// Byte offset of the active page within the text segment.
    pub page_offset: u16,
    pub cursor_row: u8,
    pub cursor_col: u8,
    /// CGA colour-select register shadow (0040:0066).
    pub cga_palette: u8,
}

impl VideoState {
    pub fn is_text(&self) -> bool {
        matches!(self.mode, 0..=3 | 7)
    }

    pub fn describe(&self) -> String {
        let what = match self.mode {
            0 | 1 => "40x25 text",
            2 | 3 => "80x25 text",
            4 | 5 => "320x200, 4 colours",
            6 => "640x200, 2 colours",
            7 => "80x25 monochrome text",
            0x11 => "640x480, 2 colours",
            0x13 => "320x200, 256 colours",
            _ => "not a mode the Model 25 has",
        };
        format!("mode {:02X}h ({what})", self.mode)
    }
}

#[derive(Clone, Debug)]
pub struct TextScreen {
    pub state: VideoState,
    /// One string per row, trailing blanks removed.
    pub lines: Vec<String>,
    /// Raw character/attribute pairs, row by row.
    pub cells: Vec<u8>,
}

impl TextScreen {
    /// The rows joined with newlines, without trailing empty rows.
    pub fn text(&self) -> String {
        let last = self.lines.iter().rposition(|l| !l.is_empty()).map_or(0, |i| i + 1);
        self.lines[..last].join("\n")
    }
}

#[derive(Clone, Debug)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub png: Vec<u8>,
}

impl Client {
    pub fn video_state(&mut self) -> Result<VideoState> {
        // 0040:0049 .. 0040:0084
        let bda = self.peek(0x0040, 0x0049, 0x3C)?;
        let word = |i: usize| u16::from_le_bytes([bda[i], bda[i + 1]]);
        let page = bda[0x19] & 7;
        let cols = match word(1) {
            0 => 80,
            c => c,
        };
        // Rows minus one lives at 0040:0084 on MCGA/EGA/VGA; older BIOSes leave it 0.
        let rows = match bda[0x3B] {
            r @ 24..=59 => r as u16 + 1,
            _ => 25,
        };
        Ok(VideoState {
            mode: bda[0] & 0x7F,
            cols,
            rows,
            page,
            page_offset: word(5),
            cursor_col: bda[7 + page as usize * 2],
            cursor_row: bda[8 + page as usize * 2],
            cga_palette: bda[0x1D],
        })
    }

    /// The text screen. Fails with `Invalid` in a graphics mode.
    pub fn read_text_screen(&mut self) -> Result<TextScreen> {
        let state = self.video_state()?;
        if !state.is_text() {
            return Err(Error::Invalid(format!(
                "the display is in a graphics mode: {}",
                state.describe()
            )));
        }
        let seg = if state.mode == 7 { 0xB000 } else { 0xB800 };
        let (cols, rows) = (state.cols as usize, state.rows as usize);
        let cells = self.peek(seg, state.page_offset, cols * rows * 2)?;
        let lines = cells
            .chunks(cols * 2)
            .map(|row| {
                let s: String = row.chunks(2).map(|c| cp437::glyph(c[0])).collect();
                s.trim_end().to_string()
            })
            .collect();
        Ok(TextScreen { state, lines, cells })
    }

    /// The DAC palette as 256 RGB triples scaled to 8 bits per channel.
    pub fn read_palette(&mut self) -> Result<Vec<u8>> {
        let seg = self.info.mon_seg;
        let code = self.info.scratch_off;
        let data = code + crate::dos::HELPER_AREA;
        self.poke(seg, code, DAC_READ)?;
        let regs = Regs { di: data, cx: 256, bx: 0, ds: seg, es: seg, ..Default::default() };
        self.call(seg, code, &regs, false, Duration::from_secs(1))?;
        let raw = self.peek(seg, data, 768)?;
        Ok(raw.iter().map(|&v| (v << 2) | (v >> 4)).collect())
    }

    /// A PNG of the display in any graphics mode the Model 25 has.
    pub fn screenshot(&mut self) -> Result<Image> {
        let state = self.video_state()?;
        match state.mode {
            0x13 => {
                let palette = self.read_palette()?;
                let pixels = self.peek(0xA000, 0, 320 * 200)?;
                encode_png(320, 200, &palette, &pixels)
            }
            0x11 => {
                let bits = self.peek(0xA000, 0, 640 * 480 / 8)?;
                let pixels: Vec<u8> = unpack_bits(&bits, 1);
                encode_png(640, 480, &[0, 0, 0, 255, 255, 255], &pixels)
            }
            4 | 5 => {
                let raw = self.peek(0xB800, 0, 0x4000)?;
                let rows = deinterlace(&raw, 80, 200);
                let pixels = unpack_bits(&rows, 2);
                encode_png(320, 200, &cga_palette(state.mode, state.cga_palette), &pixels)
            }
            6 => {
                let raw = self.peek(0xB800, 0, 0x4000)?;
                let rows = deinterlace(&raw, 80, 200);
                let pixels = unpack_bits(&rows, 1);
                let fg = CGA_RGB[match state.cga_palette & 0x0F {
                    0 => 15,
                    c => c as usize,
                }];
                let palette = [0, 0, 0, fg[0], fg[1], fg[2]];
                encode_png(640, 200, &palette, &pixels)
            }
            _ if state.is_text() => Err(Error::Invalid(
                "the display is in a text mode; read it as text instead".into(),
            )),
            _ => Err(Error::Invalid(format!(
                "no screenshot support for {}",
                state.describe()
            ))),
        }
    }
}

/// CGA stores even scan lines at offset 0 and odd ones at 0x2000.
fn deinterlace(raw: &[u8], bytes_per_row: usize, rows: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes_per_row * rows);
    for y in 0..rows {
        let base = (y & 1) * 0x2000 + (y / 2) * bytes_per_row;
        out.extend_from_slice(&raw[base..base + bytes_per_row]);
    }
    out
}

/// Expands packed pixels (1 or 2 bits each, most significant first) to bytes.
fn unpack_bits(packed: &[u8], bits: u32) -> Vec<u8> {
    let per_byte = 8 / bits;
    let mask = (1u8 << bits) - 1;
    let mut out = Vec::with_capacity(packed.len() * per_byte as usize);
    for &b in packed {
        for i in (0..per_byte).rev() {
            out.push((b >> (i * bits)) & mask);
        }
    }
    out
}

fn cga_palette(mode: u8, reg: u8) -> Vec<u8> {
    let bright = if reg & 0x10 != 0 { 8 } else { 0 };
    let fg: [usize; 3] = if mode == 5 {
        [3, 4, 7]
    } else if reg & 0x20 != 0 {
        [3, 5, 7]
    } else {
        [2, 4, 6]
    };
    let mut out = CGA_RGB[(reg & 0x0F) as usize].to_vec();
    for c in fg {
        out.extend_from_slice(&CGA_RGB[c + bright]);
    }
    out
}

fn encode_png(width: u32, height: u32, palette: &[u8], pixels: &[u8]) -> Result<Image> {
    let mut png = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut png, width, height);
        enc.set_color(png::ColorType::Indexed);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_palette(palette.to_vec());
        let mut writer = enc
            .write_header()
            .map_err(|e| Error::Invalid(format!("PNG encoding failed: {e}")))?;
        writer
            .write_image_data(pixels)
            .map_err(|e| Error::Invalid(format!("PNG encoding failed: {e}")))?;
    }
    Ok(Image { width, height, png })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacks_most_significant_pixel_first() {
        assert_eq!(unpack_bits(&[0b1010_0001], 1), vec![1, 0, 1, 0, 0, 0, 0, 1]);
        assert_eq!(unpack_bits(&[0b11_10_01_00], 2), vec![3, 2, 1, 0]);
    }

    #[test]
    fn deinterlaces_even_and_odd_banks() {
        let mut raw = vec![0u8; 0x4000];
        raw[0] = 1; // line 0
        raw[0x2000] = 2; // line 1
        raw[80] = 3; // line 2
        let rows = deinterlace(&raw, 80, 200);
        assert_eq!((rows[0], rows[80], rows[160]), (1, 2, 3));
    }

    #[test]
    fn png_has_signature() {
        let img = encode_png(2, 1, &[0, 0, 0, 255, 255, 255], &[0, 1]).unwrap();
        assert_eq!(&img.png[..8], b"\x89PNG\r\n\x1a\n");
    }
}
