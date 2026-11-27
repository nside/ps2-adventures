#![no_std]
#![no_main]

//! A Transformer (Mini-GPT) running natively on an Intel 8086 under DOS.
//!
//! Uses `Fix16` fixed-point math, byte-level BPE-256 (or raw-byte v1)
//! tokenization, and row-split Q4_0 / Q8_0 quantized weights with 8086 LUT
//! matmul (`far::q4_matmul`, `far::q8_matmul`), quantization, and vector
//! kernels, inspired by `alesha-pro/llm.asm`.
//!
//! Usage:
//!   `GPT [MODEL.BIN] [/P "prompt"] [/N tokens] [/T 0..30] [/S seed] [/I]`
//!
//! Without a model file it runs the built-in Q4_0 + BPE-256 TinyShakespeare
//! checkpoint. Passing an external `.GPT8` file loads it into DOS conventional
//! RAM (`INT 21h AH=48h`), supporting models up to ~350 KB + KV cache on a 640 KB PC.

mod model;

use core::cell::UnsafeCell;

use model::{Config, KvStore, Mem, State, HEADER_SIZE};
use wasm86_sdk::dos;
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
fn put_rate(count: usize, secs10: u32, unit: &str) {
    put_tenths((count as u32) * 100 / secs10);
    puts(unit);
}

#[inline(never)]
fn fail(msg: &str) -> ! {
    puts("GPT: ");
    puts(msg);
    put_byte(b'\n');
    process::exit(1)
}

#[inline]
fn far_addr(base_seg: u16, base_off: u16, off: u32) -> (u16, u16) {
    let total = (base_off as u32) + off;
    (base_seg.wrapping_add((total >> 4) as u16), (total & 0xF) as u16)
}

struct FarMem {
    base_seg: u16,
    base_off: u16,
}

impl FarMem {
    fn from_linear(slice: &[u8]) -> Self {
        Self { base_seg: far::linear_seg(), base_off: slice.as_ptr() as u16 }
    }

    fn from_seg(seg: u16) -> Self {
        Self { base_seg: seg, base_off: 0 }
    }
}

impl Mem for FarMem {
    #[inline(never)]
    fn read_u8(&self, addr: u32) -> u8 {
        let (seg, off) = far_addr(self.base_seg, self.base_off, addr);
        far::peek8(seg, off)
    }

    #[inline(never)]
    fn read_u16(&self, addr: u32) -> u16 {
        let (seg, off) = far_addr(self.base_seg, self.base_off, addr);
        far::peek16(seg, off)
    }

    #[inline(never)]
    fn read_bytes(&self, addr: u32, dst: &mut [u8]) {
        let (seg, off) = far_addr(self.base_seg, self.base_off, addr);
        far::read_bytes(seg, off, dst);
    }

    #[inline(never)]
    fn matmul(
        &self,
        is_q4: bool,
        w_addr: u32,
        m: usize,
        k: usize,
        xq: &[i8],
        sx_mant: &[u16],
        sx_exp: &[u8],
        out: &mut [Fix16],
    ) {
        let (seg, off) = far_addr(self.base_seg, self.base_off, w_addr);
        // SAFETY: `Fix16` is `#[repr(transparent)]` over `i32`.
        let out_raw = unsafe { core::slice::from_raw_parts_mut(out.as_mut_ptr() as *mut i32, out.len()) };
        if is_q4 {
            far::q4_matmul(seg, off, m, k, xq, sx_mant, sx_exp, out_raw);
        } else {
            far::q8_matmul(seg, off, m, k, xq, sx_mant, sx_exp, out_raw);
        }
    }
}

struct FarKv(u16);

impl KvStore for FarKv {
    #[inline(never)]
    fn write_bytes(&mut self, addr: u32, data: &[u8]) {
        let (seg, off) = far_addr(self.0, 0, addr);
        // SAFETY: `addr + data.len()` is bounded by `cfg.kv_bytes()`, and `off < 16`
        // so `data` (<= 36 B) never wraps a 64 KB segment.
        unsafe { far::write_bytes(seg, off, data) }
    }

    #[inline(never)]
    fn read_bytes(&self, addr: u32, dst: &mut [u8]) {
        let (seg, off) = far_addr(self.0, 0, addr);
        far::read_bytes(seg, off, dst);
    }

    #[inline(never)]
    fn dot_i8(&self, addr: u32, x: &[i8]) -> i32 {
        let (seg, off) = far_addr(self.0, 0, addr);
        far::dot_i8(seg, off, x)
    }

    #[inline(never)]
    fn saxpy_i8(&self, addr: u32, scale: i32, acc: &mut [i32]) {
        let (seg, off) = far_addr(self.0, 0, addr);
        far::i8_saxpy(seg, off, scale, acc);
    }
}

struct Options<'a> {
    model_path: &'a [u8],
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
        n = n.wrapping_mul(10).wrapping_add((c - b'0') as u32);
    }
    n
}

#[inline(never)]
fn next_word<'a>(args: &'a [u8], pos: &mut usize) -> &'a [u8] {
    let n = args.len();
    let mut p = *pos;
    while p < n && (args[p] == b' ' || args[p] == b'\t') {
        p += 1;
    }
    let start = p;
    while p < n && args[p] != b' ' && args[p] != b'\t' {
        p += 1;
    }
    *pos = p;
    &args[start..p]
}

#[inline(never)]
fn parse_args<'a>(args: &'a [u8], opts: &mut Options<'a>) {
    let mut pos = 0usize;
    loop {
        let word = next_word(args, &mut pos);
        if word.is_empty() {
            break;
        }
        if word.len() != 2 || (word[0] != b'/' && word[0] != b'-') {
            opts.model_path = word;
            continue;
        }
        let flag = word[1] | 0x20;
        if flag == b'i' {
            opts.interactive = true;
            continue;
        }
        let val = next_word(args, &mut pos);
        if val.is_empty() {
            continue;
        }
        match flag {
            b'n' => opts.tokens = parse_u32(val).clamp(1, 4096) as usize,
            b't' => opts.temp_tenths = parse_u32(val).min(30),
            b's' => opts.seed = parse_u32(val),
            b'p' => {
                opts.prompt = val;
                opts.prompt_from_cli = true;
            }
            _ => fail("usage: GPT [MODEL] [/P text] [/N toks] [/T 0..30] [/S seed] [/I]"),
        }
    }
}

#[inline(never)]
fn alloc_far_seg(bytes: u32) -> u16 {
    let paras = bytes.div_ceil(16);
    if paras == 0 || paras > 0xFFFF {
        fail("no DOS RAM");
    }
    // SAFETY: DOS allocates conventional memory; DOS reclaims all blocks on process exit.
    let seg = unsafe { raw::dos_alloc(paras as i32) };
    if seg < 0 {
        fail("no DOS RAM");
    }
    seg as u16
}

#[inline(never)]
fn load_external_model(path: &[u8], cfg: &mut Config) -> u16 {
    let mut zpath = [0u8; 128];
    if path.len() >= zpath.len() {
        fail("open failed");
    }
    zpath[..path.len()].copy_from_slice(path);
    // SAFETY: `zpath` is NUL-terminated in linear memory.
    let fd = unsafe { raw::file_open(zpath.as_ptr()) };
    if fd < 0 {
        fail("open failed");
    }
    let mut hdr = [0u8; HEADER_SIZE];
    // SAFETY: `fd` is an open DOS handle and `hdr` holds `HEADER_SIZE` bytes.
    if unsafe { raw::file_read(fd, hdr.as_mut_ptr(), HEADER_SIZE as i32) } < HEADER_SIZE as i32 {
        fail("short header");
    }
    if !cfg.parse_header(&hdr) {
        fail("bad GPT8");
    }
    let base_seg = alloc_far_seg(cfg.total_bytes);

    // SAFETY: `base_seg` holds `cfg.total_bytes >= HEADER_SIZE` bytes; offset is 0.
    unsafe { far::write_bytes(base_seg, 0, &hdr) };

    let mut loaded = HEADER_SIZE as u32;
    while loaded < cfg.total_bytes {
        let rem = (cfg.total_bytes - loaded).min(32_768) as i32;
        let (seg, off) = far_addr(base_seg, 0, loaded);
        // SAFETY: `off < 16` and `rem <= 32768`, so `off + rem < 65536` and stays inside the block.
        let got = unsafe { raw::file_read_far(fd, seg as i32, off as i32, rem) };
        if got <= 0 {
            fail("short read");
        }
        loaded += got as u32;
    }
    // SAFETY: `fd` is an open DOS handle.
    unsafe { raw::file_close(fd) };
    base_seg
}

struct GenCfg<'a> {
    prompt: &'a [u8],
    expand_escapes: bool,
    n_tokens: usize,
    temp: Fix16,
}

#[inline(never)]
fn expand_prompt(src: &[u8], dst: &mut [u8]) -> usize {
    let mut out = 0usize;
    let mut i = 0usize;
    while i < src.len() && out < dst.len() {
        let b = if src[i] == b'\\' && i + 1 < src.len() && src[i + 1] == b'n' {
            i += 2;
            b'\n'
        } else {
            let c = src[i];
            i += 1;
            c
        };
        dst[out] = b;
        out += 1;
    }
    out
}

#[inline(never)]
fn generate(cfg: &Config, mem: &FarMem, kv: &mut FarKv, st: &mut State, g: &GenCfg<'_>, rng: &mut u32) {
    let mut raw_prompt = [0u8; 128];
    let prompt = if g.expand_escapes {
        let len = expand_prompt(g.prompt, &mut raw_prompt);
        &raw_prompt[..len]
    } else {
        g.prompt
    };
    let mut ids = [0u8; model::MAX_SEQ];
    let mut n_prompt = st.encode_prompt(cfg.vocab, prompt, &mut ids[..cfg.max_seq]);
    let mut total_chars = 0usize;
    if n_prompt == 0 {
        ids[0] = 0;
        n_prompt = 1;
    } else {
        for &id in &ids[..n_prompt] {
            let bytes = st.token_bytes(id as usize);
            put_bytes(bytes);
            total_chars += bytes.len();
        }
    }

    let t0 = bios::ticks();
    for (pos, &id) in ids[..n_prompt].iter().enumerate() {
        model::forward(cfg, mem, kv, st, id as usize, pos, pos + 1 == n_prompt);
    }

    let mut pos = n_prompt;
    let mut generated = 0usize;
    let max_gen = g.n_tokens.min(cfg.max_seq.saturating_sub(pos));
    while generated < max_gen {
        if let Some(k) = keyboard::poll() {
            if k.is_esc() {
                break;
            }
        }
        let next = model::sample(&mut st.logits, cfg.vocab, g.temp, rng);
        let bytes = st.token_bytes(next);
        put_bytes(bytes);
        total_chars += bytes.len();
        generated += 1;
        if generated < max_gen {
            model::forward(cfg, mem, kv, st, next, pos, true);
            pos += 1;
        }
    }

    let dt = bios::ticks().wrapping_sub(t0).max(1);
    let secs10 = (dt * 100 / bios::TICKS_PER_10_SECONDS).max(1);
    put_kv("\n\n[", n_prompt as u32);
    put_kv("+", generated as u32);
    puts(" tok");
    if cfg.is_bpe() {
        put_kv(" (", total_chars as u32);
        puts(" ch)");
    }
    puts(" in ");
    put_tenths(secs10);
    puts("s, ");
    put_rate(n_prompt + generated, secs10, " tok/s");
    if cfg.is_bpe() {
        puts(", ");
        put_rate(total_chars, secs10, " ch/s");
    }
    puts("]\n");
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
    let mut opts = Options {
        model_path: b"",
        prompt: b"ROMEO:\n",
        prompt_from_cli: false,
        tokens: 120,
        temp_tenths: 7,
        seed: 42,
        interactive: false,
    };
    parse_args(dos::command_line(&mut line), &mut opts);

    let mut cfg = Config::zeroed();
    let mem = if opts.model_path.is_empty() {
        let m = FarMem::from_linear(BUILTIN_MODEL);
        if !cfg.load_from_mem(&m) {
            fail("bad GPT8");
        }
        m
    } else {
        FarMem::from_seg(load_external_model(opts.model_path, &mut cfg))
    };

    let mut kv = FarKv(alloc_far_seg(cfg.kv_bytes()));

    // SAFETY: `main` runs once on single-threaded DOS and holds the only reference.
    let st = unsafe { &mut *STATE.0.get() };
    if !st.load_tables(&cfg, &mem) {
        fail("bad vocab");
    }

    let temp = Fix16((opts.temp_tenths as i32) * 6_554);
    let mut rng = opts.seed;

    put_kv("8086 GPT L=", cfg.n_layers as u32);
    put_kv(" D=", cfg.dim as u32);
    put_kv(" FF=", cfg.hidden_dim as u32);
    puts(if cfg.is_q4() { " Q4" } else { " Q8" });
    if cfg.is_bpe() {
        puts(" BPE");
    }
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
