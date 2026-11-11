#![no_std]
#![no_main]

//! A CHIP-8 emulator for DOS: the unmodified `chip8_core` crate with a mode
//! 13h display, PC speaker sound, and the usual keyboard mapping.
//!
//! Usage: `CHIP8 [ROM.CH8] [/S instructions-per-second]`. Without a ROM it
//! plays the built-in Br8kout. Esc quits.
//!
//! Redrawing all 2048 pixels every frame is too slow for an 8 MHz 8086, so the
//! frontend decodes each opcode before running it and redraws only the area
//! touched by `DXYN` sprites and `00E0` clears.
//!
//! ```text
//! CHIP-8 keypad    PC keys
//!   1 2 3 C        1 2 3 4
//!   4 5 6 D        Q W E R
//!   7 8 9 E        A S D F
//!   A 0 B F        Z X C V
//! ```

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use chip8_core::{Chip8, Key, KeyState, FRAME_HEIGHT, FRAME_WIDTH};
use wasm86_sdk::bios::{self, FineClock};
use wasm86_sdk::heap::BumpHeap;
use wasm86_sdk::{dos, entry, keyboard, port, println, process, speaker, video};

#[global_allocator]
static HEAP: BumpHeap<{ 16 * 1024 }> = BumpHeap::new();

entry!(main);

/// Br8kout by SharpenedSpoon, from the CC0 Chip8 Community Archive.
static BUILTIN_ROM: &[u8] = include_bytes!("../roms/br8kout.ch8");

const MAX_ROM: usize = 4096 - 0x200;
const SCALE: usize = 5;
const TOP: usize = (video::HEIGHT - FRAME_HEIGHT * SCALE) / 2;
const BG: u8 = 0;
const FG: u8 = 1;
const BORDER: u8 = 2;
/// Longest time slice emulated at once, so a slow frame does not snowball.
const MAX_SLICE_US: u32 = 50_000;
/// Compare the whole screen this often, in case a program rewrites its own code.
const FULL_CHECK_EVERY: u32 = 30;

/// Set 1 scan codes for the keys standing in for the CHIP-8 keypad.
const KEYMAP: [(u8, u8); 16] = [
    (0x02, 0x1),
    (0x03, 0x2),
    (0x04, 0x3),
    (0x05, 0xC),
    (0x10, 0x4),
    (0x11, 0x5),
    (0x12, 0x6),
    (0x13, 0xD),
    (0x1E, 0x7),
    (0x1F, 0x8),
    (0x20, 0x9),
    (0x21, 0xE),
    (0x2C, 0xA),
    (0x2D, 0x0),
    (0x2E, 0xB),
    (0x2F, 0xF),
];
const SCAN_ESC: u8 = 0x01;
/// How long a key seen only in the BIOS buffer stays pressed, in emulated
/// tenths of a second, so slow hosts still give the program time to see it.
const TAP_TENTHS: u32 = 1;

fn chip_key(scancode: u8) -> Option<Key> {
    KEYMAP.iter().find(|(s, _)| *s == scancode).map(|&(_, k)| Key::from(k))
}

struct Options<'a> {
    rom: Option<&'a [u8]>,
    speed: u32,
}

fn parse_args(args: &[u8]) -> Result<Options<'_>, &'static str> {
    let mut opts = Options { rom: None, speed: 700 };
    let mut words = args.split(|&b| b == b' ' || b == b'\t').filter(|w| !w.is_empty());
    while let Some(word) = words.next() {
        if word.eq_ignore_ascii_case(b"/S") || word.eq_ignore_ascii_case(b"-s") {
            let n = words.next().ok_or("/S needs a number")?;
            opts.speed = parse_u32(n).filter(|s| (1..=100_000).contains(s)).ok_or("bad /S value")?;
        } else if word.starts_with(b"/") || word.starts_with(b"-") {
            return Err("usage: CHIP8 [ROM.CH8] [/S instructions-per-second]");
        } else {
            opts.rom = Some(word);
        }
    }
    Ok(opts)
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    s.iter().try_fold(0u32, |n, &c| c.is_ascii_digit().then(|| n.saturating_mul(10) + (c - b'0') as u32))
}

fn fail(msg: impl core::fmt::Display) -> ! {
    println!("CHIP8: {msg}");
    process::exit(1)
}

fn fill_rect(x: usize, y: usize, w: usize, h: usize, color: u8) {
    let row = [color; video::WIDTH];
    for dy in 0..h {
        video::blit(((y + dy) * video::WIDTH + x) as u16, &row[..w]);
    }
}

fn draw_pixel(x: usize, y: usize, on: bool) {
    fill_rect(x * SCALE, TOP + y * SCALE, SCALE, SCALE, if on { FG } else { BG });
}

/// Builds the machine on the heap. `Chip8` is 12 KB, so it must not share a
/// stack frame with the 8 KB frame buffer copies made in `run`.
#[inline(never)]
fn new_machine(speed: u32) -> Box<Chip8> {
    let mut chip = Box::new(Chip8::new(bios::ticks()));
    chip.set_speed(speed);
    chip
}

/// Loads the ROM into the machine and returns a copy for decoding opcodes.
#[inline(never)]
fn load_rom(chip: &mut Chip8, path: Option<&[u8]>) -> Vec<u8> {
    let rom = match path {
        None => BUILTIN_ROM.to_vec(),
        Some(path) => {
            let name = core::str::from_utf8(path).unwrap_or("ROM");
            let mut rom = vec![0u8; MAX_ROM + 1];
            let mut file = dos::File::open(path).unwrap_or_else(|e| fail(format_args!("{name}: {e}")));
            let n = file.read_all(&mut rom).unwrap_or_else(|e| fail(format_args!("{name}: {e}")));
            if n > MAX_ROM {
                fail(format_args!("{name}: larger than {MAX_ROM} bytes"));
            }
            rom.truncate(n);
            rom.shrink_to_fit();
            rom
        }
    };
    chip.load(&rom);
    rom
}

/// The part of the CHIP-8 screen that may have changed since the last update.
struct Dirty {
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
}

impl Dirty {
    const NONE: Dirty = Dirty { x0: FRAME_WIDTH, y0: FRAME_HEIGHT, x1: 0, y1: 0 };
    const ALL: Dirty = Dirty { x0: 0, y0: 0, x1: FRAME_WIDTH, y1: FRAME_HEIGHT };

    fn is_empty(&self) -> bool {
        self.x0 >= self.x1
    }

    /// Adds a sprite drawn at (`x`, `y`); `chip8_core` clips sprites at the edges.
    fn add_sprite(&mut self, x: u8, y: u8, rows: usize) {
        let (x, y) = (x as usize % FRAME_WIDTH, y as usize % FRAME_HEIGHT);
        self.x0 = self.x0.min(x);
        self.y0 = self.y0.min(y);
        self.x1 = self.x1.max((x + 8).min(FRAME_WIDTH));
        self.y1 = self.y1.max((y + rows).min(FRAME_HEIGHT));
    }
}

/// Runs `count` instructions, recording what they draw. Opcodes are decoded
/// from the ROM copy; code running outside it marks the whole screen dirty.
fn step(chip: &mut Chip8, rom: &[u8], count: u32, dirty: &mut Dirty) {
    for _ in 0..count {
        let regs = chip.registers();
        let at = (regs.pc as usize).wrapping_sub(0x200);
        match rom.get(at..at + 2) {
            Some(&[hi, lo]) => match (hi >> 4, hi, lo) {
                (0x0, 0x00, 0xE0) => *dirty = Dirty::ALL,
                (0xD, _, _) => {
                    let (vx, vy) = (regs.v[(hi & 0xF) as usize], regs.v[(lo >> 4) as usize]);
                    dirty.add_sprite(vx, vy, (lo & 0xF) as usize);
                }
                _ => {}
            },
            _ => *dirty = Dirty::ALL,
        }
        chip.step();
    }
}

fn main() {
    let mut line = [0u8; 127];
    let opts = parse_args(dos::command_line(&mut line)).unwrap_or_else(|e| fail(e));
    let mut chip = new_machine(opts.speed);
    let rom = load_rom(&mut chip, opts.rom);

    video::enter_mode13();
    video::set_palette(BG, 10, 2, 6);
    video::set_palette(FG, 63, 33, 63);
    video::set_palette(BORDER, 20, 6, 14);
    fill_rect(0, TOP - 2, video::WIDTH, 2, BORDER);
    fill_rect(0, TOP + FRAME_HEIGHT * SCALE, video::WIDTH, 2, BORDER);
    fill_rect(0, TOP, video::WIDTH, FRAME_HEIGHT * SCALE, BG);

    let started = bios::ticks();
    let stats = run(&mut chip, &rom, opts.speed);
    let secs10 = (bios::ticks().wrapping_sub(started) * 100 / bios::TICKS_PER_10_SECONDS).max(1);
    video::enter_text_mode();
    println!(
        "CHIP8: {} instructions ({}/s), {} display updates in {}.{} s",
        stats.instructions,
        stats.instructions * 10 / secs10,
        stats.updates,
        secs10 / 10,
        secs10 % 10
    );
}

struct Stats {
    instructions: u32,
    updates: u32,
}

/// Runs until Esc.
#[inline(never)]
fn run(chip: &mut Chip8, rom: &[u8], speed: u32) -> Stats {
    let clock = FineClock::start();
    let mut shown = vec![false; FRAME_WIDTH * FRAME_HEIGHT];
    let mut last_scan = 0u8;
    let mut sounding = false;
    let mut last = clock.now();
    // Microseconds x instructions-per-second not yet turned into instructions.
    let mut owed = 0u64;
    let mut dirty = Dirty::ALL;
    let mut tapped: Option<(Key, u32)> = None;
    let mut frames = 0u32;
    let mut instructions = 0u32;
    let mut until_full_check = 0;

    loop {
        // Port 60h holds the last scan code: make codes on press, make | 80h on release.
        let scan = port::in8(0x60);
        if scan != last_scan {
            last_scan = scan;
            if scan == SCAN_ESC {
                break;
            }
            let state = if scan & 0x80 == 0 { KeyState::Pressed } else { KeyState::Released };
            if let Some(k) = chip_key(scan & 0x7F) {
                chip.handle_key_event(k, state);
            }
        }
        // Keys that reach the BIOS buffer without passing through port 60h
        // (stuffed by a TSR or a remote control) become short taps.
        let mut quit = false;
        while let Some(key) = keyboard::poll() {
            if key.scancode == last_scan {
                continue;
            }
            if key.scancode == SCAN_ESC {
                quit = true;
            } else if let Some(k) = chip_key(key.scancode) {
                if let Some((held, _)) = tapped.take() {
                    chip.handle_key_event(held, KeyState::Released);
                }
                chip.handle_key_event(k, KeyState::Pressed);
                tapped = Some((k, speed * TAP_TENTHS / 10));
            }
        }
        if quit {
            break;
        }

        let now = clock.now();
        let slice = FineClock::to_micros(now.wrapping_sub(last)).min(MAX_SLICE_US);
        last = now;
        owed += slice as u64 * speed as u64;
        let due = (owed / 1_000_000) as u32;
        owed %= 1_000_000;
        step(chip, rom, due, &mut dirty);
        instructions = instructions.wrapping_add(due);
        if let Some((k, left)) = tapped {
            let left = left.saturating_sub(due);
            tapped = Some((k, left));
            if left == 0 {
                chip.handle_key_event(k, KeyState::Released);
                tapped = None;
            }
        }

        let beep = chip.registers().st > 0;
        if beep != sounding {
            sounding = beep;
            if beep {
                speaker::tone(440);
            } else {
                speaker::off();
            }
        }

        if until_full_check == 0 {
            until_full_check = FULL_CHECK_EVERY;
            dirty = Dirty::ALL;
        }
        until_full_check -= 1;
        if !dirty.is_empty() {
            let frame = chip.frame();
            for y in dirty.y0..dirty.y1 {
                for x in dirty.x0..dirty.x1 {
                    let i = y * FRAME_WIDTH + x;
                    let on = frame.buffer[i * 4] != 0;
                    if on != shown[i] {
                        shown[i] = on;
                        draw_pixel(x, y, on);
                    }
                }
            }
            dirty = Dirty::NONE;
        }
        frames += 1;
    }

    speaker::off();
    Stats { instructions, updates: frames }
}
