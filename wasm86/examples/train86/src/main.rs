#![no_std]
#![no_main]

//! Live on-device neural network trainer (`TRAIN86.COM`) for the Intel 8086.
//!
//! Trains a compact Bengio-style character language model entirely in `Fix16`
//! fixed-point arithmetic (forward pass, exact `-Fix16::ln(prob)` cross-entropy
//! loss, analytical backpropagation, and sparse-row SGD with momentum) on an
//! embedded Shakespeare + IBM PS/2 corpus, with a real-time MCGA Mode `13h`
//! loss curve and text generation dashboard.
//!
//! Usage:
//!   `TRAIN86 [/T] [/N steps] [/S seed] [/M]`
//!
//!   `/T`        Text mode (prints step, loss, and generated text to stdout)
//!   `/N steps`  Stop after `steps` training steps (default 40 in `/T` mode)
//!   `/S seed`   Deterministic RNG seed (default 42)
//!   `/M`        Enable gentle PC speaker loss-pitch ticks in MCGA mode
//!
//! MCGA Mode `13h` Controls:
//!   `Space` -> generate a fresh sample immediately
//!   `R`     -> re-initialize random weights and restart training
//!   `P`     -> pause / resume training
//!   `M`     -> toggle PC speaker audio feedback
//!   `Esc`   -> exit cleanly to text mode and print final stats & sample

#![allow(unknown_lints, clippy::manual_is_multiple_of)]

mod model;
mod ui;

use core::cell::UnsafeCell;

use model::{Trainer, BATCH_SIZE, CORPUS_LEN, CTX, HIDDEN, N_PARAMS, VOCAB};
use ui::{fmt_fix2, fmt_u32, Dashboard};
use wasm86_sdk::fixed::Fix16;
use wasm86_sdk::{bios, dos, keyboard, process, raw, speaker, video};

struct AppState {
    trainer: Trainer,
    dash: Dashboard,
}

struct StaticApp(UnsafeCell<AppState>);
// SAFETY: 8086 DOS is single-threaded.
unsafe impl Sync for StaticApp {}

static APP: StaticApp =
    StaticApp(UnsafeCell::new(AppState { trainer: Trainer::zeroed(), dash: Dashboard::zeroed() }));

// Compact entry + panic handler without `core::fmt`, keeping TRAIN86.COM well
// below the 65,024-byte DOS limit even with `--no-peephole`.
#[no_mangle]
pub extern "C" fn _start() {
    main();
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    speaker::off();
    video::enter_text_mode();
    puts("\n[PANIC]\n");
    process::exit(0xFF)
}

#[inline(never)]
fn put_bytes(b: &[u8]) {
    if !b.is_empty() {
        // SAFETY: `b` is a live slice in linear memory.
        unsafe { raw::print_bytes(b.as_ptr(), b.len()) }
    }
}

#[inline(never)]
fn puts(s: &str) {
    put_bytes(s.as_bytes());
}

#[inline(never)]
fn put_byte(b: u8) {
    let buf = [b];
    put_bytes(&buf);
}

#[inline(never)]
fn put_u32(n: u32) {
    let mut buf = [0u8; 10];
    let len = fmt_u32(&mut buf, n);
    put_bytes(&buf[..len]);
}

#[inline(never)]
fn put_fix2(v: Fix16) {
    let mut buf = [0u8; 12];
    let len = fmt_fix2(&mut buf, v);
    put_bytes(&buf[..len]);
}

#[inline(never)]
fn put_tenths(tenths: u32) {
    put_u32(tenths / 10);
    put_byte(b'.');
    put_u32(tenths % 10);
}

#[inline(never)]
fn put_sample_inline(sample: &[u8]) {
    for &b in sample {
        if b == b'\n' {
            puts(" / ");
        } else {
            put_byte(b);
        }
    }
}

struct Options {
    text_mode: bool,
    max_steps: u32,
    seed: u32,
    sound_on: bool,
}

#[inline(never)]
fn parse_args(args: &[u8]) -> Options {
    let mut opts = Options { text_mode: false, max_steps: 0, seed: 42, sound_on: false };
    let n = args.len();
    let mut i = 0usize;
    while i < n {
        let b = args[i];
        i += 1;
        if (b == b'/' || b == b'-') && i < n {
            let flag = args[i] | 0x20;
            i += 1;
            match flag {
                b't' => opts.text_mode = true,
                b'm' => opts.sound_on = true,
                b'n' | b's' => {
                    while i < n && (args[i] == b' ' || args[i] == b'\t') {
                        i += 1;
                    }
                    let mut val = 0u32;
                    let mut any = false;
                    while i < n && args[i].is_ascii_digit() {
                        any = true;
                        if val < 100_000 {
                            val = val * 10 + (args[i] - b'0') as u32;
                        }
                        i += 1;
                    }
                    if any {
                        if flag == b'n' {
                            opts.max_steps = val.clamp(1, 10_000);
                        } else {
                            opts.seed = val;
                        }
                    }
                }
                b'h' | b'?' => {
                    puts("Usage: TRAIN86 [/T] [/N steps] [/S seed] [/M]\n");
                    process::exit(0);
                }
                _ => {}
            }
        }
    }
    if opts.text_mode && opts.max_steps == 0 {
        opts.max_steps = 40;
    }
    opts
}

#[inline(never)]
fn print_banner(seed: u32) {
    puts("TRAIN86: On-device Fix16 Neural LM (C=");
    put_u32(CTX as u32);
    puts(" H=");
    put_u32(HIDDEN as u32);
    puts(" V=");
    put_u32(VOCAB as u32);
    puts(" B=");
    put_u32(BATCH_SIZE as u32);
    puts(" params=");
    put_u32(N_PARAMS as u32);
    puts(" corpus=");
    put_u32(CORPUS_LEN as u32);
    puts("B seed=");
    put_u32(seed);
    puts(")\n");
}

#[inline(never)]
fn print_summary(trainer: &Trainer, run_steps: u32, start_tick: u32) {
    let dt = bios::ticks().wrapping_sub(start_tick).max(1);
    let secs10 = (dt * 100 / bios::TICKS_PER_10_SECONDS).max(1);
    let sps10 = steps_per_sec_tenths(run_steps, dt);
    puts("Done: ");
    put_u32(trainer.step);
    puts(" steps, loss ");
    put_fix2(trainer.init_loss);
    puts(" -> ");
    put_fix2(trainer.ema_loss);
    puts(" (min ");
    put_fix2(trainer.min_loss);
    puts(") in ");
    put_tenths(secs10);
    puts("s (");
    put_tenths(sps10);
    puts(" st/s)\n");
}

#[inline(never)]
fn steps_per_sec_tenths(steps: u32, elapsed_ticks: u32) -> u32 {
    if steps == 0 {
        return 0;
    }
    let dt = elapsed_ticks.max(1);
    let capped = steps.min(20_000_000);
    (capped * bios::TICKS_PER_10_SECONDS) / dt
}

/// Emits a brief gentle pitch tick mapped inversely to loss (lower loss -> higher note).
#[inline(never)]
fn chime_loss(loss: Fix16) {
    let clamped = loss.0.clamp(0, 229_376) as u32;
    let inv = 229_376 - clamped;
    let hz = (240 + ((inv >> 8) * 840) / 896).clamp(240, 1080) as u16;
    speaker::tone(hz);
    let start = bios::ticks();
    let mut spin = 0u16;
    while bios::ticks() == start && spin < 2_500 {
        core::hint::black_box(spin);
        spin += 1;
    }
    speaker::off();
}

#[inline(never)]
fn run_text_mode(trainer: &mut Trainer, opts: &Options) {
    print_banner(opts.seed);
    trainer.init(opts.seed);

    let mut sample = [0u8; 48];
    let mut srng = opts.seed ^ 0xA5A5_5A5A;
    trainer.generate(&mut sample, 0, 2, &mut srng);
    puts("step   0 | loss=3.26 (init) | ");
    put_sample_inline(&sample);
    put_byte(b'\n');

    let t0 = bios::ticks();
    for step in 1..=opts.max_steps {
        if let Some(k) = keyboard::poll() {
            if k.is_esc() {
                break;
            }
        }
        let ema = trainer.train_step();
        let show = step == 1 || step == opts.max_steps || (step % 5) == 0;
        if show {
            puts("step ");
            if step < 10 {
                puts("  ");
            } else if step < 100 {
                put_byte(b' ');
            }
            put_u32(step);
            puts(" | loss=");
            put_fix2(ema);
            puts(" (b=");
            put_fix2(trainer.last_batch_loss);
            puts(") | ");
            let mut gen_rng = opts.seed.wrapping_add(step.wrapping_mul(17));
            trainer.generate(&mut sample, 0, 2, &mut gen_rng);
            put_sample_inline(&sample);
            put_byte(b'\n');
        }
    }

    put_byte(b'\n');
    print_summary(trainer, trainer.step, t0);
}

#[inline(never)]
fn refresh_hud(app: &mut AppState, run_steps: u32, run_start: u32, paused: bool, sound_on: bool) {
    let dt = bios::ticks().wrapping_sub(run_start);
    let sps = steps_per_sec_tenths(run_steps, dt);
    app.dash.draw_hud(app.trainer.step, app.trainer.ema_loss, app.trainer.min_loss, sps, paused, sound_on);
}

#[inline(never)]
fn run_mcga_mode(app: &mut AppState, opts: &Options) {
    let mut cur_seed = opts.seed;
    let mut sound_on = opts.sound_on;
    let mut paused = false;
    let mut sample_slot = 0usize;
    let mut sample_rng = cur_seed ^ 0x55AA_1234;
    let mut sample = [0u8; 88];

    app.trainer.init(cur_seed);
    app.dash.enter();

    let mut run_start = bios::ticks();
    let mut run_steps = 0u32;

    app.trainer.generate(&mut sample, 0, 2, &mut sample_rng);
    refresh_hud(app, 0, run_start, paused, sound_on);
    app.dash.draw_sample(&sample);

    loop {
        let key = if paused { Some(keyboard::wait()) } else { keyboard::poll() };
        if let Some(k) = key {
            if k.is_esc() || k.ascii == b'q' || k.ascii == b'Q' {
                break;
            }
            match k.ascii {
                b' ' => {
                    sample_slot = sample_slot.wrapping_add(1);
                    sample_rng ^= bios::ticks().wrapping_mul(2_654_435_761);
                    app.trainer.generate(&mut sample, sample_slot, 2, &mut sample_rng);
                    app.dash.draw_sample(&sample);
                }
                b'r' | b'R' => {
                    speaker::off();
                    cur_seed = cur_seed.wrapping_add(1).wrapping_add(bios::ticks());
                    app.trainer.init(cur_seed);
                    app.dash.reset_plot();
                    paused = false;
                    sample_slot = 0;
                    sample_rng = cur_seed ^ 0x55AA_1234;
                    run_start = bios::ticks();
                    run_steps = 0;
                    app.trainer.generate(&mut sample, 0, 2, &mut sample_rng);
                    refresh_hud(app, 0, run_start, false, sound_on);
                    app.dash.draw_sample(&sample);
                }
                b'p' | b'P' => {
                    paused = !paused;
                    if paused {
                        speaker::off();
                    }
                    refresh_hud(app, run_steps, run_start, paused, sound_on);
                }
                b'm' | b'M' => {
                    sound_on = !sound_on;
                    if !sound_on {
                        speaker::off();
                    }
                    refresh_hud(app, run_steps, run_start, paused, sound_on);
                }
                _ => {}
            }
        }

        if paused {
            continue;
        }

        let ema = app.trainer.train_step();
        run_steps = run_steps.wrapping_add(1);

        app.dash.push_loss(ema);
        refresh_hud(app, run_steps, run_start, paused, sound_on);

        let step = app.trainer.step;
        if step == 5 || (step >= 10 && (step % 10) == 0) || (opts.max_steps > 0 && step >= opts.max_steps) {
            let mut gen_rng = cur_seed.wrapping_add(step.wrapping_mul(31));
            app.trainer.generate(&mut sample, 0, 2, &mut gen_rng);
            app.dash.draw_sample(&sample);
        }

        if sound_on {
            chime_loss(ema);
        }

        if opts.max_steps > 0 && step >= opts.max_steps {
            break;
        }
    }

    speaker::off();
    video::enter_text_mode();
    print_banner(cur_seed);
    print_summary(&app.trainer, run_steps, run_start);
    puts("Sample:\n");
    let mut final_rng = cur_seed.wrapping_add(app.trainer.step.wrapping_mul(13));
    app.trainer.generate(&mut sample, 0, 2, &mut final_rng);
    put_bytes(&sample);
    put_byte(b'\n');
}

fn main() {
    let mut line = [0u8; 127];
    let opts = parse_args(dos::command_line(&mut line));
    // SAFETY: `main` runs once on single-threaded DOS and holds the only reference.
    let app = unsafe { &mut *APP.0.get() };
    if opts.text_mode {
        run_text_mode(&mut app.trainer, &opts);
    } else {
        run_mcga_mode(app, &opts);
    }
}
