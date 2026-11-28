#![no_std]
#![no_main]

//! Native ELKS Linux-8086 Mini-GPT Transformer (`/bin/gpt`), sharing the exact
//! Q4_0 / Q8_0 BPE-256 Transformer engine and 8086 LUT matmul kernels (`far::q4_matmul`,
//! `far::q8_matmul`, `far::q8_quantize`) with the DOS `gpt` example!
//!
//! Usage on ELKS:
//!   `gpt [MODEL.GPT8] [-p "prompt"] [-n tokens] [-t 0..30] [-s seed] [-i]`

#[path = "../../gpt/src/model.rs"]
mod model;

use core::cell::UnsafeCell;

use model::{Config, KvStore, Mem, State, HEADER_SIZE};
use wasm86_sdk::elks::{self, O_RDONLY};
use wasm86_sdk::fixed::Fix16;
use wasm86_sdk::{elks_entry, far};

static BUILTIN_MODEL: &[u8] = include_bytes!("../../gpt/shakespeare.gpt8");

struct StaticState(UnsafeCell<State>);
// SAFETY: ELKS single-threaded process.
unsafe impl Sync for StaticState {}

static STATE: StaticState = StaticState(UnsafeCell::new(State::zeroed()));

elks_entry!(main);

#[inline(never)]
fn put_bytes(b: &[u8]) {
    let _ = elks::write_all(1, b);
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
fn fail(msg: &str) -> ! {
    let _ = elks::write_all(2, b"gpt: ");
    let _ = elks::write_all(2, msg.as_bytes());
    let _ = elks::write_all(2, b"\n");
    elks::exit(1)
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
        elks::write_far(seg, off, data);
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

#[inline(never)]
fn parse_u32(s: &[u8]) -> u32 {
    let mut n = 0u32;
    for &c in s {
        if !c.is_ascii_digit() {
            fail("bad integer arg");
        }
        n = n.wrapping_mul(10).wrapping_add((c - b'0') as u32);
    }
    n
}

#[inline(never)]
fn alloc_far_seg(bytes: u32) -> u16 {
    elks::fmemalloc_bytes(bytes).unwrap_or_else(|_| fail("out of ELKS far RAM"))
}

#[inline(never)]
fn load_external_model(path: &[u8], cfg: &mut Config) -> u16 {
    let fd = elks::open(path, O_RDONLY, 0).unwrap_or_else(|_| fail("open failed"));
    let mut hdr = [0u8; HEADER_SIZE];
    let mut hpos = 0usize;
    while hpos < HEADER_SIZE {
        match elks::read(fd, &mut hdr[hpos..]) {
            Ok(0) | Err(_) => fail("short header"),
            Ok(n) => hpos += n,
        }
    }
    if !cfg.parse_header(&hdr) {
        fail("bad GPT8");
    }
    let base_seg = alloc_far_seg(cfg.total_bytes);
    elks::write_far(base_seg, 0, &hdr);
    let mut buf = [0u8; 512];
    let mut loaded = HEADER_SIZE as u32;
    while loaded < cfg.total_bytes {
        let want = (cfg.total_bytes - loaded).min(512) as usize;
        match elks::read(fd, &mut buf[..want]) {
            Ok(0) | Err(_) => fail("short read"),
            Ok(n) => {
                let (seg, off) = far_addr(base_seg, 0, loaded);
                elks::write_far(seg, off, &buf[..n]);
                loaded += n as u32;
            }
        }
    }
    elks::close(fd);
    base_seg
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
fn generate(
    cfg: &Config,
    mem: &FarMem,
    kv: &mut FarKv,
    st: &mut State,
    prompt_raw: &[u8],
    expand: bool,
    n_tokens: usize,
    temp: Fix16,
    rng: &mut u32,
) {
    let mut pbuf = [0u8; 128];
    let prompt = if expand {
        let n = expand_prompt(prompt_raw, &mut pbuf);
        &pbuf[..n]
    } else {
        prompt_raw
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

    let (t0_sec, _) = elks::gettimeofday();
    for (pos, &id) in ids[..n_prompt].iter().enumerate() {
        model::forward(cfg, mem, kv, st, id as usize, pos, pos + 1 == n_prompt);
    }

    let mut pos = n_prompt;
    let mut generated = 0usize;
    let max_gen = n_tokens.min(cfg.max_seq.saturating_sub(pos));
    while generated < max_gen {
        let next = model::sample(&mut st.logits, cfg.vocab, temp, rng);
        let bytes = st.token_bytes(next);
        put_bytes(bytes);
        total_chars += bytes.len();
        generated += 1;
        if generated < max_gen {
            model::forward(cfg, mem, kv, st, next, pos, true);
            pos += 1;
        }
    }

    let (t1_sec, _) = elks::gettimeofday();
    let secs = t1_sec.wrapping_sub(t0_sec);
    put_kv("\n\n[", n_prompt as u32);
    put_kv("+", generated as u32);
    puts(" tok");
    if cfg.is_bpe() {
        put_kv(" (", total_chars as u32);
        puts(" ch)");
    }
    put_kv(" in ", secs);
    puts("s]\n");
}

fn main() {
    let mut model_path = [0u8; 128];
    let mut model_len = 0usize;
    let mut prompt = [0u8; 128];
    let mut prompt_len = 0usize;
    let mut prompt_from_cli = false;
    let mut tokens = 64usize;
    let mut temp_tenths = 7u32;
    let mut seed = 42u32;
    let mut interactive = false;

    let argc = elks::argc();
    let mut i = 1usize;
    while i < argc {
        let mut abuf = [0u8; 128];
        if let Some(a) = elks::argv(i, &mut abuf) {
            if a == b"-h" || a == b"--help" {
                puts("Usage: gpt [MODEL.GPT8] [-p prompt] [-n toks] [-t 0..30] [-s seed] [-i]\n");
                elks::exit(0);
            } else if a == b"-i" {
                interactive = true;
            } else if a.len() == 2 && (a[0] == b'-' || a[0] == b'/') && i + 1 < argc {
                let flag = a[1] | 0x20;
                i += 1;
                let mut vbuf = [0u8; 128];
                if let Some(v) = elks::argv(i, &mut vbuf) {
                    match flag {
                        b'n' => tokens = parse_u32(v).clamp(1, 4096) as usize,
                        b't' => temp_tenths = parse_u32(v).min(30),
                        b's' => seed = parse_u32(v),
                        b'p' => {
                            let n = v.len().min(prompt.len());
                            prompt[..n].copy_from_slice(&v[..n]);
                            prompt_len = n;
                            prompt_from_cli = true;
                        }
                        _ => fail("unknown option"),
                    }
                }
            } else if model_len == 0 {
                let n = a.len().min(model_path.len());
                model_path[..n].copy_from_slice(&a[..n]);
                model_len = n;
            }
        }
        i += 1;
    }

    let mut cfg = Config::zeroed();
    let mut ext_seg = 0u16;
    let mem = if model_len == 0 {
        let m = FarMem::from_linear(BUILTIN_MODEL);
        if !cfg.load_from_mem(&m) {
            fail("bad GPT8");
        }
        m
    } else {
        ext_seg = load_external_model(&model_path[..model_len], &mut cfg);
        FarMem::from_seg(ext_seg)
    };

    let kv_seg = alloc_far_seg(cfg.kv_bytes());
    let mut kv = FarKv(kv_seg);

    // SAFETY: single-threaded ELKS process.
    let st = unsafe { &mut *STATE.0.get() };
    if !st.load_tables(&cfg, &mem) {
        fail("bad vocab");
    }

    let temp = Fix16((temp_tenths as i32) * 6_554);
    let mut rng = seed;

    put_kv("8086 ELKS GPT L=", cfg.n_layers as u32);
    put_kv(" D=", cfg.dim as u32);
    put_kv(" FF=", cfg.hidden_dim as u32);
    puts(if cfg.is_q4() { " Q4" } else { " Q8" });
    if cfg.is_bpe() {
        puts(" BPE");
    }
    put_kv(" (", cfg.total_bytes.div_ceil(1024));
    puts(" KB)\n\n");

    if !interactive {
        let p = if prompt_from_cli { &prompt[..prompt_len] } else { b"ROMEO:\n" };
        generate(&cfg, &mem, &mut kv, st, p, prompt_from_cli, tokens, temp, &mut rng);
    } else {
        let mut line = [0u8; 96];
        loop {
            puts("Prompt> ");
            let mut llen = 0usize;
            let mut eof = false;
            loop {
                let mut b = [0u8; 1];
                match elks::read(0, &mut b) {
                    Ok(0) | Err(_) => {
                        eof = true;
                        break;
                    }
                    Ok(_) => {
                        if b[0] == b'\n' || b[0] == b'\r' {
                            break;
                        }
                        if llen < line.len() {
                            line[llen] = b[0];
                            llen += 1;
                        }
                    }
                }
            }
            if eof && llen == 0 {
                break;
            }
            if llen == 0 {
                continue;
            }
            if line[llen - 1] == b':' && llen < line.len() {
                line[llen] = b'\n';
                llen += 1;
            }
            generate(&cfg, &mem, &mut kv, st, &line[..llen], false, tokens, temp, &mut rng);
            if eof {
                break;
            }
        }
    }

    elks::fmemfree(kv_seg);
    if ext_seg != 0 {
        elks::fmemfree(ext_seg);
    }
}
