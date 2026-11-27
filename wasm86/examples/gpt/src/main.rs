#![no_std]
#![no_main]

//! A character-level Transformer (Mini-GPT) running natively on an Intel 8086
//! under DOS.
//!
//! Uses `Fix16` fixed-point math and row-split Q8_0 quantized weights with
//! 8086 quarter-squares matmul (`far::q8_matmul`), quantization, and vector
//! kernels, inspired by `alesha-pro/llm.asm`.
//!
//! Usage:
//!   `GPT [MODEL.BIN] [/P "prompt"] [/N tokens] [/T 0..30] [/S seed] [/I]`
//!
//! Without a model file it runs the built-in 18 KB TinyShakespeare checkpoint.
//! Passing an external `.GPT8` file loads it into DOS conventional RAM
//! (`INT 21h AH=48h`), supporting models up to ~400 KB on a 640 KB PC.

mod model;

use core::cell::UnsafeCell;

use model::{Config, KvStore, Mem, State, HEADER_SIZE};
use wasm86_sdk::dos::{self, FarBlock, File};
use wasm86_sdk::fixed::Fix16;
use wasm86_sdk::{bios, far, keyboard, process, raw, video};

static BUILTIN_MODEL: &[u8] = include_bytes!("../shakespeare.gpt8");

struct StaticState(UnsafeCell<State>);
// SAFETY: 8086 DOS is single-threaded.
unsafe impl Sync for StaticState {}

static STATE: StaticState = StaticState(UnsafeCell::new(State::zeroed()));

// Compact entry + panic handler without pulling in `core::fmt`, keeping
// GPT.COM + its embedded 24 KB weights under the 65,024-byte DOS limit
// even when compiled with `--no-peephole`.
#[no_mangle]
pub extern "C" fn _start() {
    main();
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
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
fn put_u32(mut n: u32) {
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    put_bytes(&buf[i..]);
}

#[inline(never)]
fn put_kv(label: &str, val: u32) {
    puts(label);
    put_u32(val);
}

#[inline(never)]
fn put_tenths(tenths: u32) {
    put_u32(tenths / 10);
    put_byte(b'.');
    put_u32(tenths % 10);
}

#[inline(never)]
fn fail(msg: &str) -> ! {
    puts("GPT: ");
    puts(msg);
    put_byte(b'\n');
    process::exit(1)
}

struct FarMem {
    base_seg: u16,
    base_off: u16,
}

impl FarMem {
    fn from_linear(slice: &[u8]) -> Self {
        Self { base_seg: far::linear_seg(), base_off: slice.as_ptr() as u16 }
    }

    fn from_block(block: &FarBlock) -> Self {
        Self { base_seg: block.seg(), base_off: 0 }
    }

    #[inline]
    fn addr(&self, off: u32) -> (u16, u16) {
        let total = (self.base_off as u32) + off;
        (self.base_seg.wrapping_add((total >> 4) as u16), (total & 0xF) as u16)
    }
}

impl Mem for FarMem {
    #[inline(never)]
    fn read_u8(&self, addr: u32) -> u8 {
        let (seg, off) = self.addr(addr);
        far::peek8(seg, off)
    }

    #[inline(never)]
    fn read_u16(&self, addr: u32) -> u16 {
        let (seg, off) = self.addr(addr);
        far::peek16(seg, off)
    }

    #[inline(never)]
    fn read_bytes(&self, addr: u32, dst: &mut [u8]) {
        let (seg, off) = self.addr(addr);
        far::read_bytes(seg, off, dst);
    }

    #[inline(never)]
    fn q8_matmul(
        &self,
        w_addr: u32,
        m: usize,
        k: usize,
        xq: &[i8],
        sx_mant: &[u16],
        sx_exp: &[u8],
        out: &mut [Fix16],
    ) {
        let (seg, off) = self.addr(w_addr);
        // SAFETY: `Fix16` is `#[repr(transparent)]` over `i32`.
        let out_raw = unsafe { core::slice::from_raw_parts_mut(out.as_mut_ptr() as *mut i32, out.len()) };
        far::q8_matmul(seg, off, m, k, xq, sx_mant, sx_exp, out_raw);
    }
}

struct FarKv(FarBlock);

impl KvStore for FarKv {
    #[inline(never)]
    fn write_bytes(&mut self, addr: u32, data: &[u8]) {
        let (seg, off) = self.0.addr(addr);
        // SAFETY: `addr + data.len()` is bounded by `cfg.kv_bytes() <= block.len_bytes()`,
        // and `off < 16` so `data` (<= 36 B) never wraps a 64 KB segment.
        unsafe { far::write_bytes(seg, off, data) }
    }

    #[inline(never)]
    fn read_bytes(&self, addr: u32, dst: &mut [u8]) {
        let (seg, off) = self.0.addr(addr);
        far::read_bytes(seg, off, dst);
    }

    #[inline(never)]
    fn dot_i8(&self, addr: u32, x: &[i8]) -> i32 {
        let (seg, off) = self.0.addr(addr);
        far::dot_i8(seg, off, x)
    }

    #[inline(never)]
    fn saxpy_i8(&self, addr: u32, scale: i32, acc: &mut [i32]) {
        let (seg, off) = self.0.addr(addr);
        far::i8_saxpy(seg, off, scale, acc);
    }
}

struct Options<'a> {
    model_path: Option<&'a [u8]>,
    prompt: &'a [u8],
    prompt_from_cli: bool,
    tokens: usize,
    temp_tenths: u32,
    seed: u32,
    interactive: bool,
}

#[inline(never)]
fn parse_u32(s: &[u8]) -> u32 {
    let mut n = 0u32;
    for &c in s {
        if !c.is_ascii_digit() {
            fail("bad arg");
        }
        n = n.saturating_mul(10).saturating_add((c - b'0') as u32);
    }
    n
}

#[inline(never)]
fn parse_args(args: &[u8]) -> Options<'_> {
    let mut opts = Options {
        model_path: None,
        prompt: b"ROMEO:\n",
        prompt_from_cli: false,
        tokens: 120,
        temp_tenths: 7,
        seed: 42,
        interactive: false,
    };
    let mut words = args.split(|&b| b == b' ' || b == b'\t').filter(|w| !w.is_empty());
    while let Some(word) = words.next() {
        if word.len() != 2 || (word[0] != b'/' && word[0] != b'-') {
            opts.model_path = Some(word);
            continue;
        }
        match word[1] | 0x20 {
            b'i' => opts.interactive = true,
            b'n' => opts.tokens = parse_u32(words.next().unwrap_or(b"120")).clamp(1, 4096) as usize,
            b't' => opts.temp_tenths = parse_u32(words.next().unwrap_or(b"7")).min(30),
            b's' => opts.seed = parse_u32(words.next().unwrap_or(b"42")),
            b'p' => {
                if let Some(p) = words.next() {
                    opts.prompt = p;
                    opts.prompt_from_cli = true;
                }
            }
            _ => fail("usage: GPT [MODEL] [/P text] [/N toks] [/T 0..30] [/S seed] [/I]"),
        }
    }
    opts
}

#[inline(never)]
fn load_external_model(path: &[u8]) -> Result<(FarBlock, Config), &'static str> {
    let mut file = File::open(path).map_err(|_| "open failed")?;
    let mut hdr = [0u8; HEADER_SIZE];
    if file.read_all(&mut hdr).unwrap_or(0) < HEADER_SIZE {
        return Err("short header");
    }
    let cfg = Config::parse_header(&hdr)?;
    let block = FarBlock::alloc_bytes(cfg.total_bytes).map_err(|_| "no DOS RAM")?;

    let (hseg, hoff) = block.addr(0);
    // SAFETY: `block` holds `cfg.total_bytes >= HEADER_SIZE` bytes; `hoff == 0`.
    unsafe { far::write_bytes(hseg, hoff, &hdr) };

    let mut loaded = HEADER_SIZE as u32;
    while loaded < cfg.total_bytes {
        let rem = (cfg.total_bytes - loaded).min(32_768) as u16;
        let (seg, off) = block.addr(loaded);
        // SAFETY: `off < 16` and `rem <= 32768`, so `off + rem < 65536` and stays inside `block`.
        let got = unsafe { file.read_far(seg, off, rem) }.unwrap_or(0);
        if got == 0 {
            return Err("short read");
        }
        loaded += got as u32;
    }
    Ok((block, cfg))
}

struct GenCfg<'a> {
    prompt: &'a [u8],
    expand_escapes: bool,
    n_tokens: usize,
    temp: Fix16,
}

#[inline(never)]
fn generate(cfg: &Config, mem: &FarMem, kv: &mut FarKv, st: &mut State, g: &GenCfg<'_>, rng: &mut u32) {
    let mut ids = [0usize; model::MAX_SEQ];
    let mut n_prompt = 0usize;
    let mut i = 0usize;
    while i < g.prompt.len() && n_prompt < cfg.max_seq {
        let b = if g.expand_escapes
            && g.prompt[i] == b'\\'
            && i + 1 < g.prompt.len()
            && g.prompt[i + 1] == b'n'
        {
            i += 2;
            b'\n'
        } else {
            let c = g.prompt[i];
            i += 1;
            c
        };
        if let Some(id) = st.encode_byte(b) {
            ids[n_prompt] = id;
            n_prompt += 1;
            put_byte(b);
        }
    }
    if n_prompt == 0 {
        ids[0] = 0;
        n_prompt = 1;
    }

    let t0 = bios::ticks();
    let mut pos = 0usize;
    while pos < n_prompt {
        model::forward(cfg, mem, kv, st, ids[pos], pos, pos + 1 == n_prompt);
        pos += 1;
    }

    let mut generated = 0usize;
    let max_gen = g.n_tokens.min(cfg.max_seq.saturating_sub(pos));
    while generated < max_gen {
        if let Some(k) = keyboard::poll() {
            if k.is_esc() {
                break;
            }
        }
        let next = model::sample(&mut st.logits, cfg.vocab, g.temp, rng);
        put_byte(st.decode_id(next));
        generated += 1;
        if generated < max_gen {
            model::forward(cfg, mem, kv, st, next, pos, true);
            pos += 1;
        }
    }

    let dt = bios::ticks().wrapping_sub(t0).max(1);
    let secs10 = (dt * 100 / bios::TICKS_PER_10_SECONDS).max(1);
    let tps10 = ((n_prompt + generated) as u32) * 100 / secs10;
    put_kv("\n\n[", n_prompt as u32);
    put_kv("+", generated as u32);
    puts(" tok in ");
    put_tenths(secs10);
    puts("s, ");
    put_tenths(tps10);
    puts(" tok/s]\n");
}

#[inline(never)]
fn read_line(buf: &mut [u8]) -> Option<usize> {
    puts("Prompt> ");
    let mut len = 0usize;
    loop {
        let key = keyboard::wait();
        if key.is_esc() {
            put_byte(b'\n');
            return None;
        }
        match key.ascii {
            0x0D | 0x0A => {
                put_byte(b'\n');
                return Some(len);
            }
            0x08 if len > 0 => {
                len -= 1;
                puts("\x08 \x08");
            }
            0x20..=0x7E if len < buf.len() => {
                buf[len] = key.ascii;
                len += 1;
                put_byte(key.ascii);
            }
            _ => {}
        }
    }
}

fn main() {
    let mut line = [0u8; 127];
    let opts = parse_args(dos::command_line(&mut line));

    let (_ext_block, mem, cfg) = match opts.model_path {
        None => {
            let m = FarMem::from_linear(BUILTIN_MODEL);
            let c = Config::from_mem(&m).unwrap_or_else(|e| fail(e));
            (None, m, c)
        }
        Some(path) => {
            let (blk, c) = load_external_model(path).unwrap_or_else(|e| fail(e));
            let m = FarMem::from_block(&blk);
            (Some(blk), m, c)
        }
    };

    let kv_bytes = cfg.kv_bytes();
    let kv_block = FarBlock::alloc_bytes(kv_bytes).unwrap_or_else(|_| fail("no DOS RAM"));
    let mut kv = FarKv(kv_block);

    // SAFETY: `main` runs once on single-threaded DOS and holds the only reference.
    let st = unsafe { &mut *STATE.0.get() };
    st.load_tables(&cfg, &mem);

    let temp = Fix16((opts.temp_tenths as i32) * 6_554);
    let mut rng = opts.seed;

    put_kv("8086 GPT L=", cfg.n_layers as u32);
    put_kv(" D=", cfg.dim as u32);
    put_kv(" FF=", cfg.hidden_dim as u32);
    put_kv(" (", cfg.total_bytes.div_ceil(1024));
    puts(" KB)\n\n");

    if !opts.interactive {
        let g =
            GenCfg { prompt: opts.prompt, expand_escapes: opts.prompt_from_cli, n_tokens: opts.tokens, temp };
        generate(&cfg, &mem, &mut kv, st, &g, &mut rng);
        return;
    }

    let mut prompt_buf = [0u8; 60];
    while let Some(len) = read_line(&mut prompt_buf) {
        if len == 0 {
            continue;
        }
        let mut p_len = len;
        if prompt_buf[len - 1] == b':' && p_len < prompt_buf.len() {
            prompt_buf[p_len] = b'\n';
            p_len += 1;
        }
        let g = GenCfg { prompt: &prompt_buf[..p_len], expand_escapes: false, n_tokens: opts.tokens, temp };
        generate(&cfg, &mem, &mut kv, st, &g, &mut rng);
    }
}
