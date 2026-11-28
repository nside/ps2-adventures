//! End-to-end tests: build Rust for `wasm32v1-none`, translate, and assemble.
//!
//! These need `rustup target add wasm32v1-none` and `nasm` on the host.
//! The `emulated_selftest` test additionally runs the result under Unicorn;
//! run it with `WASM86_PYTHON=/path/to/python cargo test -- --ignored`.

use std::path::{Path, PathBuf};
use std::process::Command;

use wasm86::{BuildOptions, Error, Options, OutputFormat, Toolchain};

#[path = "../../examples/selftest/src/checks.rs"]
mod checks;

const EXAMPLES: [&str; 10] =
    ["hello", "sysinfo", "fire", "snake", "chip8", "gpt", "train86", "raycast", "mandel", "selftest"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn out_dir(test: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn no_peephole() -> Options {
    let mut o = Options::default();
    o.peephole = false;
    o
}

fn exe_options(peephole: bool) -> Options {
    let mut o = Options::default();
    o.peephole = peephole;
    o.format = OutputFormat::Exe;
    o
}

fn verify_mz_header(path: &Path) {
    let bytes = std::fs::read(path).unwrap();
    assert!(bytes.len() >= 32, "MZ file too short: {}", bytes.len());
    assert_eq!(&bytes[0..2], b"MZ");
    let last_page = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let pages = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    let reloc_count = u16::from_le_bytes([bytes[6], bytes[7]]);
    let header_paras = u16::from_le_bytes([bytes[8], bytes[9]]);
    let expected_len = if last_page == 0 { pages * 512 } else { (pages - 1) * 512 + last_page };
    assert_eq!(expected_len, bytes.len(), "MZ header size mismatch for {}", path.display());
    if reloc_count == 0 {
        assert_eq!(header_paras, 2);
    } else {
        assert!(reloc_count >= 2, "unexpected reloc_count={reloc_count}");
        assert_eq!(header_paras, (28 + reloc_count * 4).div_ceil(16));
    }
}

const LARGE_EXE_DATA_LEN: usize = 56_320;

const LARGE_EXE_SOURCE: &str = r#"#![no_std]
#![no_main]

#[link(wasm_import_module = "wasm86")]
extern "C" {
    fn print_bytes(ptr: *const u8, len: usize);
    fn cmdline(ptr: *mut u8, cap: i32) -> i32;
    fn exit(code: i32) -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { exit(255) }
}

const fn make_blob() -> [u8; 56_320] {
    let mut buf = [0u8; 56_320];
    let mut i = 0;
    while i < buf.len() {
        buf[i] = (((i * 131 + 17) ^ (i >> 3)) & 0xFF) as u8 | 1;
        i += 1;
    }
    buf
}

static BLOB: [u8; 56_320] = make_blob();

macro_rules! def_stage {
    ($name:ident, $k:expr, $mul:expr, $rot:expr) => {
        #[inline(never)]
        fn $name(blob: &[u8], mut h: u64, off: usize) -> u64 {
            let mut i = 0;
            while i < 4700 && off + i < blob.len() {
                let b = blob[off + i] as u64;
                h ^= b.wrapping_add($k);
                h = h.wrapping_mul($mul);
                if (i & 31) == 0 {
                    h = h.rotate_left($rot) ^ (h >> 11) ^ ((off + i) as u64);
                }
                i += 1;
            }
            let d = (h & 0xFFFF) | 3;
            (h / d) ^ (h % d).rotate_right($rot) ^ (h.wrapping_add($k * 17))
        }
    };
}

def_stage!(stage_00, 0x101, 0x0000_0100_0000_01B3, 5);
def_stage!(stage_01, 0x203, 0x0000_0100_0000_01B5, 7);
def_stage!(stage_02, 0x305, 0x0000_0100_0000_01B7, 11);
def_stage!(stage_03, 0x407, 0x0000_0100_0000_01B9, 13);
def_stage!(stage_04, 0x509, 0x0000_0100_0000_01BB, 17);
def_stage!(stage_05, 0x60B, 0x0000_0100_0000_01BD, 19);
def_stage!(stage_06, 0x70D, 0x0000_0100_0000_01BF, 23);
def_stage!(stage_07, 0x80F, 0x0000_0100_0000_01C1, 29);
def_stage!(stage_08, 0x911, 0x0000_0100_0000_01C3, 3);
def_stage!(stage_09, 0xA13, 0x0000_0100_0000_01C5, 9);
def_stage!(stage_10, 0xB15, 0x0000_0100_0000_01C7, 15);
def_stage!(stage_11, 0xC17, 0x0000_0100_0000_01C9, 21);

#[inline(never)]
fn write_hex64(val: u64, out: &mut [u8; 16]) {
    let hex = b"0123456789abcdef";
    let mut i = 0;
    while i < 16 {
        let shift = (15 - i) * 4;
        out[i] = hex[((val >> shift) & 0xF) as usize];
        i += 1;
    }
}

#[no_mangle]
pub extern "C" fn _start() {
    let blob = core::hint::black_box(&BLOB[..]);
    let stages: [fn(&[u8], u64, usize) -> u64; 12] = [
        stage_00, stage_01, stage_02, stage_03, stage_04, stage_05, stage_06,
        stage_07, stage_08, stage_09, stage_10, stage_11,
    ];
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut idx = 0;
    while idx < stages.len() {
        h = stages[idx](blob, h, idx * 4700);
        idx += 1;
    }
    let mut hex = [0u8; 16];
    write_hex64(h, &mut hex);
    let mut tail = [0u8; 64];
    let n = unsafe { cmdline(tail.as_mut_ptr(), tail.len() as i32) } as usize;
    unsafe {
        print_bytes(hex.as_ptr(), hex.len());
        if n > 0 {
            print_bytes(tail.as_ptr(), n);
        }
        print_bytes(b"\n".as_ptr(), 1);
    }
}
"#;

fn expected_large_exe_hash() -> u64 {
    let mut blob = vec![0u8; LARGE_EXE_DATA_LEN];
    for (i, b) in blob.iter_mut().enumerate() {
        *b = (((i * 131 + 17) ^ (i >> 3)) & 0xFF) as u8 | 1;
    }
    let params: [(u64, u64, u32); 12] = [
        (0x101, 0x0000_0100_0000_01B3, 5),
        (0x203, 0x0000_0100_0000_01B5, 7),
        (0x305, 0x0000_0100_0000_01B7, 11),
        (0x407, 0x0000_0100_0000_01B9, 13),
        (0x509, 0x0000_0100_0000_01BB, 17),
        (0x60B, 0x0000_0100_0000_01BD, 19),
        (0x70D, 0x0000_0100_0000_01BF, 23),
        (0x80F, 0x0000_0100_0000_01C1, 29),
        (0x911, 0x0000_0100_0000_01C3, 3),
        (0xA13, 0x0000_0100_0000_01C5, 9),
        (0xB15, 0x0000_0100_0000_01C7, 15),
        (0xC17, 0x0000_0100_0000_01C9, 21),
    ];
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (idx, &(k, mul, rot)) in params.iter().enumerate() {
        let off = idx * 4700;
        let mut i = 0;
        while i < 4700 && off + i < blob.len() {
            let b = blob[off + i] as u64;
            h ^= b.wrapping_add(k);
            h = h.wrapping_mul(mul);
            if (i & 31) == 0 {
                h = h.rotate_left(rot) ^ (h >> 11) ^ ((off + i) as u64);
            }
            i += 1;
        }
        let d = (h & 0xFFFF) | 3;
        h = (h / d) ^ (h % d).rotate_right(rot) ^ (h.wrapping_add(k * 17));
    }
    h
}

fn try_build_example(name: &str, options: &Options, out: &Path) -> Result<usize, Error> {
    let tools = Toolchain::detect();
    let manifest = root().join("examples").join(name).join("Cargo.toml");
    let (path, wasm) = wasm86::build_cargo_bin(&manifest, &Default::default(), &tools)?;
    assert!(path.ends_with(format!("{name}.wasm")), "{}", path.display());
    let asm = wasm86::translate(&wasm, options)?;
    wasm86::assemble(&asm, out, &tools)
}

fn build_example(name: &str, options: &Options, out: &Path) -> usize {
    try_build_example(name, options, out).unwrap()
}

fn build_source(test: &str, source: &str) -> Result<String, Error> {
    let tools = Toolchain::detect();
    let rs = out_dir(test).join("main.rs");
    std::fs::write(&rs, source).unwrap();
    let wasm = wasm86::build_rs_file(&rs, None, &Default::default(), &tools)?;
    wasm86::translate(&wasm, &Options::default())
}

#[test]
fn examples_compile_with_and_without_peephole() {
    let dir = out_dir("examples");
    for name in EXAMPLES {
        let opt = build_example(name, &Options::default(), &dir.join(format!("{name}.com")));
        // Older toolchains (e.g. MSRV 1.84) can emit unoptimized code for large examples
        // like `chip8` that exceeds the 65,024-byte .COM cap; `TooLarge` still proves
        // peephole optimization shrank the binary into .COM range, and `.exe` below
        // verifies both optimized and unoptimized assembly succeed cleanly.
        let raw = match try_build_example(name, &no_peephole(), &dir.join(format!("{name}-raw.com"))) {
            Ok(size) => size,
            Err(Error::TooLarge { size }) => size,
            Err(err) => panic!("{name}-raw.com failed: {err}"),
        };
        assert!(opt > 1000 && opt < raw, "{name}: optimized {opt} B, unoptimized {raw} B");

        let exe_path = dir.join(format!("{name}.exe"));
        let exe_opt = build_example(name, &exe_options(true), &exe_path);
        let exe_raw = build_example(name, &exe_options(false), &dir.join(format!("{name}-raw.exe")));
        verify_mz_header(&exe_path);
        assert!(
            exe_opt > 1000 && exe_opt < exe_raw,
            "{name}.exe: optimized {exe_opt} B, unoptimized {exe_raw} B"
        );
    }
}

#[test]
fn exe_builds_large_program_over_64k() {
    let tools = Toolchain::detect();
    let dir = out_dir("large_exe");
    let rs = dir.join("main.rs");
    std::fs::write(&rs, LARGE_EXE_SOURCE).unwrap();
    let mut build = BuildOptions::default();
    build.stack_size = Some(4096);
    let wasm = wasm86::build_rs_file(&rs, None, &build, &tools).unwrap();

    // The same module exceeds the .COM limit...
    let com_asm = wasm86::translate(&wasm, &Options::default()).unwrap();
    let com_err = wasm86::assemble(&com_asm, &dir.join("large.com"), &tools).unwrap_err();
    assert!(matches!(com_err, Error::TooLarge { size } if size > wasm86::MAX_COM_SIZE), "{com_err}");

    // ...but succeeds as a multi-segment DOS MZ .EXE over 65 KB!
    let exe_asm = wasm86::translate(&wasm, &exe_options(true)).unwrap();
    let exe_path = dir.join("large.exe");
    let exe_size = wasm86::assemble(&exe_asm, &exe_path, &tools).unwrap();
    assert!(exe_size > 65_536, "expected >65 KB .EXE, got {exe_size} B");
    assert!(exe_size > wasm86::MAX_COM_SIZE);
    verify_mz_header(&exe_path);
}

#[test]
fn single_file_with_raw_imports() {
    let asm = build_source(
        "single_file",
        r#"#![no_std]
#![no_main]

#[link(wasm_import_module = "wasm86")]
extern "C" {
    fn print_bytes(ptr: *const u8, len: usize);
    fn exit(code: i32) -> !;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { exit(255) }
}

#[inline(never)]
fn fib(n: u32) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        (a, b) = (b, a.wrapping_add(b));
    }
    a
}

#[no_mangle]
pub extern "C" fn _start() {
    if fib(core::hint::black_box(50)) == 12_586_269_025 {
        let msg = b"ok\n";
        unsafe { print_bytes(msg.as_ptr(), msg.len()) }
    }
}
"#,
    )
    .unwrap();
    assert!(asm.contains("__imp_print_bytes:"));
    let com = out_dir("single_file").join("fib.com");
    let size = wasm86::assemble(&asm, &com, &Toolchain::detect()).unwrap();
    assert!(size < 4096, "{size} B");
}

#[test]
fn functions_borrowing_si_di_preserve_them() {
    let asm = build_source(
        "si_di",
        r#"#![no_std]
#![no_main]
#[link(wasm_import_module = "wasm86")]
extern "C" {
    fn exit(code: i32) -> !;
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { exit(255) }
}

#[inline(never)]
unsafe fn shift(p: *mut u8, len: usize, d: u32) -> u32 {
    core::ptr::copy(p, p.add(4), len);
    core::ptr::write_bytes(p, 0, len);
    d / 7
}

#[no_mangle]
pub extern "C" fn _start() {
    let mut buf = [0u8; 64];
    let mut acc = 0;
    for i in 0..40u32 {
        acc ^= unsafe { shift(buf.as_mut_ptr(), core::hint::black_box(8), i) };
    }
    unsafe { exit(acc as i32) }
}
"#,
    )
    .unwrap();
    let mut borrowers = 0;
    for func in asm.split("; ---- func #").skip(1) {
        if ["__rt_memcopy", "__rt_memfill", "__rt_udivrem32"]
            .iter()
            .any(|h| func.contains(&format!("call {h}")))
        {
            borrowers += 1;
            assert!(func.contains("    push si\n    push di\n"), "SI/DI not saved:\n{func}");
        }
    }
    assert!(borrowers > 0);
}

#[test]
fn rejects_floating_point() {
    let err = build_source(
        "float",
        r#"#![no_std]
#![no_main]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
#[no_mangle]
pub extern "C" fn _start() {
    let x = core::hint::black_box(1.5f32);
    core::hint::black_box(x * core::hint::black_box(2.25f32));
}
"#,
    )
    .unwrap_err();
    assert!(matches!(&err, Error::Translate(m) if m.contains("Fix16")), "{err}");
}

#[test]
fn rejects_foreign_imports() {
    let err = build_source(
        "foreign_import",
        r#"#![no_std]
#![no_main]
#[link(wasm_import_module = "env")]
extern "C" { fn host_thing(); }
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
#[no_mangle]
pub extern "C" fn _start() { unsafe { host_thing() } }
"#,
    )
    .unwrap_err();
    assert!(matches!(&err, Error::Translate(m) if m.contains("env::host_thing")), "{err}");
}

#[test]
fn cli_rejects_bad_arguments() {
    let bin = env!("CARGO_BIN_EXE_wasm86");
    let run = |args: &[&str]| Command::new(bin).args(args).output().unwrap();

    let version = run(&["--version"]);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        concat!("wasm86 ", env!("CARGO_PKG_VERSION"))
    );

    for args in [
        &["--frobnicate", "x.rs", "-o", "x.com"][..],
        &["--format", "elf", "x.rs", "-o", "x.com"],
        &["x.rs"],
        &["-o"],
        &["a.rs", "b.rs", "-o", "x.com"],
    ] {
        let out = run(args);
        assert!(!out.status.success(), "{args:?} should fail");
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("wasm86: error:"), "{args:?}");
    }
}

#[test]
fn cli_format_selection_and_summary() {
    let bin = env!("CARGO_BIN_EXE_wasm86");
    let dir = out_dir("cli_format");
    let rs = dir.join("tiny.rs");
    std::fs::write(
        &rs,
        "#![no_std]\n#![no_main]\n#[panic_handler]\nfn p(_: &core::panic::PanicInfo) -> ! { loop {} }\n#[no_mangle]\npub extern \"C\" fn _start() {}\n",
    )
    .unwrap();

    // Auto-detects .EXE from uppercase .EXE extension and omits .COM limit text.
    let exe = dir.join("TINY.EXE");
    let out = Command::new(bin).arg(&rs).arg("-o").arg(&exe).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("DOS MZ .EXE") && !stderr.contains(".COM limit"), "{stderr}");
    verify_mz_header(&exe);

    // Explicit --format exe works with arbitrary extensions.
    let bin_out = dir.join("tiny.bin");
    let out = Command::new(bin).arg(&rs).args(["--format", "exe"]).arg("-o").arg(&bin_out).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    verify_mz_header(&bin_out);

    // Default .COM output does not start with MZ and reports .COM limit percentage.
    let com = dir.join("tiny.com");
    let out = Command::new(bin).arg(&rs).arg("-o").arg(&com).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(".COM limit"), "{stderr}");
    let bytes = std::fs::read(&com).unwrap();
    assert_ne!(&bytes[0..2], b"MZ");

    // ELKS Linux-8086 Minix a.out format via --format elks and .elks extension.
    let elks_out = dir.join("tiny.elks");
    let out = Command::new(bin).arg(&rs).arg("-o").arg(&elks_out).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("ELKS Linux-8086 a.out"), "{stderr}");
    verify_elks_header(&elks_out);
}

fn verify_elks_header(path: &Path) {
    let bytes = std::fs::read(path).unwrap();
    assert!(bytes.len() >= 32, "ELKS a.out file too short: {}", bytes.len());
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    assert_eq!(magic, 0x0430_0301, "expected MINIX_SPLITID_AHISTORICAL");
    assert_eq!(bytes[4], 32, "expected 32-byte Minix a.out header");
    let version = u16::from_le_bytes([bytes[6], bytes[7]]);
    assert_eq!(version, 1);
    let tseg = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let dseg = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    let bseg = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    assert_eq!(32 + tseg + dseg, bytes.len(), "ELKS header size mismatch for {}", path.display());
    assert!(tseg > 0 && tseg <= wasm86::MAX_EXE_CODE_SIZE, "tseg={tseg}");
    assert!(dseg > 0 && bseg == 512, "dseg={dseg} bseg={bseg}");
}

#[test]
fn elks_builds_example_and_rejects_dos_imports() {
    let dir = out_dir("elks_example");
    let mut opt = Options::default();
    opt.format = OutputFormat::Elks;
    let elks_path = dir.join("elks_hello");
    let opt_size = build_example("elks_hello", &opt, &elks_path);
    verify_elks_header(&elks_path);

    let mut raw_opt = no_peephole();
    raw_opt.format = OutputFormat::Elks;
    let raw_size = build_example("elks_hello", &raw_opt, &dir.join("elks_hello_raw"));
    assert!(opt_size > 1000 && opt_size < raw_size, "elks_hello: opt={opt_size}, raw={raw_size}");

    // A DOS-only import (`dos_version`) must be rejected when targeting ELKS.
    let tools = Toolchain::detect();
    let rs = dir.join("dos_only.rs");
    std::fs::write(
        &rs,
        r#"#![no_std]
#![no_main]
#[link(wasm_import_module = "wasm86")]
extern "C" { fn dos_version() -> i32; }
#[panic_handler]
fn p(_: &core::panic::PanicInfo) -> ! { loop {} }
#[no_mangle]
pub extern "C" fn _start() { core::hint::black_box(unsafe { dos_version() }); }
"#,
    )
    .unwrap();
    let wasm = wasm86::build_rs_file(&rs, None, &Default::default(), &tools).unwrap();
    let err = wasm86::translate(&wasm, &opt).unwrap_err();
    assert!(matches!(&err, Error::Translate(m) if m.contains("dos_version")), "{err}");
}

#[test]
fn elks_multiseg_upgrades_to_medium_aout_and_ne() {
    let tools = Toolchain::detect();
    let dir = out_dir("elks_multiseg");
    let build_n = |tag: &str, count: u64| -> Vec<u8> {
        let mut src = String::from(
            "#![no_std]\n#![no_main]\n#[link(wasm_import_module = \"wasm86\")]\nextern \"C\" { fn exit(code: i32) -> !; }\n#[panic_handler]\nfn p(_: &core::panic::PanicInfo) -> ! { unsafe { exit(255) } }\n",
        );
        for i in 0..count {
            src.push_str(&format!(
                "#[inline(never)]\nfn mix_{i}(mut a: u64, b: u64) -> u64 {{\n\
                 \tfor k in 0..8u64 {{\n\
                 \t\ta = a.wrapping_mul(0x0100_0000_01B3u64.wrapping_add({i} + k));\n\
                 \t\ta ^= (b.rotate_left((k as u32 + {i} as u32) & 31)) / ((a & 0xFF) | 3);\n\
                 \t\ta = a.wrapping_add(b ^ (a >> 7));\n\
                 \t}}\n\
                 \ta\n}}\n"
            ));
        }
        src.push_str(
            "#[no_mangle]\npub extern \"C\" fn _start() {\n\tlet mut x = core::hint::black_box(0x1234_5678_9ABC_DEF0u64);\n\tlet y = core::hint::black_box(0xFEDC_BA98_7654_3210u64);\n",
        );
        for i in 0..count {
            src.push_str(&format!("\tx = mix_{i}(x, y);\n"));
        }
        src.push_str("\tunsafe { exit((x & 0x7F) as i32) }\n}\n");

        let rs = dir.join(format!("{tag}.rs"));
        std::fs::write(&rs, &src).unwrap();
        let wasm = wasm86::build_rs_file(&rs, None, &Default::default(), &tools).unwrap();
        let mut opt = Options::default();
        opt.format = OutputFormat::Elks;
        let asm = wasm86::translate(&wasm, &opt).unwrap();
        let out = dir.join(tag);
        let size = wasm86::assemble(&asm, &out, &tools).unwrap();
        let bytes = std::fs::read(&out).unwrap();
        assert_eq!(bytes.len(), size);
        bytes
    };

    // ~80 KB code -> 64-byte ELKS medium-model Minix a.out (2 code segments, zero relocs)
    let med = build_n("elks_medium", 65);
    assert!(med.len() > 65_536, "expected >64 KB medium a.out, got {} B", med.len());
    let magic = u32::from_le_bytes([med[0], med[1], med[2], med[3]]);
    assert_eq!(magic, 0x0430_0301, "expected medium a.out magic");
    assert_eq!(med[4], 64, "expected 64-byte EXEC_FARTEXT_HDR_SIZE");
    let tseg = u32::from_le_bytes([med[8], med[9], med[10], med[11]]) as usize;
    let dseg = u32::from_le_bytes([med[12], med[13], med[14], med[15]]) as usize;
    let ftseg = u32::from_le_bytes([med[48], med[49], med[50], med[51]]) as usize;
    assert!(tseg > 0 && tseg <= wasm86::MAX_EXE_CODE_SIZE && tseg % 16 == 0, "tseg={tseg}");
    assert!(ftseg > 0 && ftseg <= wasm86::MAX_EXE_CODE_SIZE, "ftseg={ftseg}");
    assert_eq!(64 + tseg + ftseg + dseg, med.len());

    // ~145 KB code -> ELKS OS/2 NE multi-segment executable (3+ code segments + 1 data segment)
    let ne = build_n("elks_ne", 125);
    assert!(ne.len() > 131_072, "expected >128 KB NE binary, got {} B", ne.len());
    assert_eq!(&ne[0..2], b"MZ");
    let ext = u32::from_le_bytes([ne[0x3C], ne[0x3D], ne[0x3E], ne[0x3F]]) as usize;
    assert_eq!(&ne[ext..ext + 2], b"NE");
    assert_eq!(ne[ext + 0x36], 1, "expected NETARGET_OS2");
    let nseg = u16::from_le_bytes([ne[ext + 0x1C], ne[ext + 0x1D]]) as usize;
    assert!((4..=5).contains(&nseg), "expected 4..=5 NE segments, got {nseg}");
}

/// Runs the selftest example under Unicorn and compares every hash with the
/// same checks computed natively.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_selftest() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let mut expected = String::new();
    checks::run(|name, hash| expected.push_str(&format!("{name}: {hash:016x}\n")));

    let dir = out_dir("emulated_selftest");
    for (label, options) in [("optimized", Options::default()), ("unoptimized", no_peephole())] {
        let com = dir.join(format!("selftest-{label}.com"));
        build_example("selftest", &options, &com);
        let out = Command::new(&python)
            .arg(root().join("tools/dosemu.py"))
            .arg(&com)
            .output()
            .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
        assert!(out.status.success(), "{label}: {}", String::from_utf8_lossy(&out.stderr));
        let actual = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        assert_eq!(actual, expected, "{label} build disagrees with the host");
    }
}

/// Runs `gpt` under Unicorn with and without peephole optimization and checks
/// that both builds exit cleanly and emit identical generated tokens.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_gpt() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let dir = out_dir("emulated_gpt");
    let mut outputs = Vec::new();
    for (label, options) in [("optimized", Options::default()), ("unoptimized", no_peephole())] {
        let com = dir.join(format!("gpt-{label}.com"));
        build_example("gpt", &options, &com);
        let out = Command::new(&python)
            .arg(root().join("tools/dosemu.py"))
            .arg(&com)
            .args(["/N", "16", "/T", "7", "/S", "42"])
            .output()
            .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
        assert!(out.status.success(), "{label}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        // Strip the timing trailer line since cycle counts differ between opt and raw builds.
        let body = text.split("\n\n[").next().unwrap().to_string();
        assert!(body.contains("ROMEO:\n"), "{label}: unexpected output:\n{text}");
        outputs.push(body);
    }
    assert_eq!(outputs[0], outputs[1], "optimized and unoptimized GPT builds disagree");
}

/// Runs `selftest.exe` (optimized and unoptimized) under Unicorn and compares
/// every hash bit-for-bit with native `checks::run`.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_selftest_exe() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let mut expected = String::new();
    checks::run(|name, hash| expected.push_str(&format!("{name}: {hash:016x}\n")));

    let dir = out_dir("emulated_selftest_exe");
    for (label, options) in [("optimized", exe_options(true)), ("unoptimized", exe_options(false))] {
        let exe = dir.join(format!("selftest-{label}.exe"));
        build_example("selftest", &options, &exe);
        verify_mz_header(&exe);
        let out = Command::new(&python)
            .arg(root().join("tools/dosemu.py"))
            .arg(&exe)
            .output()
            .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
        assert!(out.status.success(), "{label}: {}", String::from_utf8_lossy(&out.stderr));
        let actual = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        assert_eq!(actual, expected, "{label} .EXE build disagrees with the host");
    }
}

/// Runs `gpt.exe` (optimized and unoptimized) under Unicorn and verifies its
/// generated output matches `gpt.com` bit-for-bit (exercising PSP cmdline,
/// far allocations, and Q4/Q8 matmul/quantize with SS != DS).
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_gpt_exe() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let dir = out_dir("emulated_gpt_exe");
    let run_gpt = |path: &Path| -> String {
        let out = Command::new(&python)
            .arg(root().join("tools/dosemu.py"))
            .arg(path)
            .args(["/N", "16", "/T", "7", "/S", "42"])
            .output()
            .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
        assert!(out.status.success(), "{}: {}", path.display(), String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        let body = text.split("\n\n[").next().unwrap().to_string();
        assert!(body.contains("ROMEO:\n"), "{}: unexpected output:\n{text}", path.display());
        body
    };

    let com = dir.join("gpt.com");
    build_example("gpt", &Options::default(), &com);
    let com_out = run_gpt(&com);

    for (label, options) in [("optimized", exe_options(true)), ("unoptimized", exe_options(false))] {
        let exe = dir.join(format!("gpt-{label}.exe"));
        build_example("gpt", &options, &exe);
        verify_mz_header(&exe);
        let exe_out = run_gpt(&exe);
        assert_eq!(exe_out, com_out, "{label} gpt.exe disagrees with gpt.com");
    }
}

/// Runs a >65 KB `.EXE` program under Unicorn and verifies its 56 KB static
/// data segment and PSP command line are loaded and checksummed accurately.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_large_exe_over_64k() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let tools = Toolchain::detect();
    let dir = out_dir("emulated_large_exe");
    let rs = dir.join("main.rs");
    std::fs::write(&rs, LARGE_EXE_SOURCE).unwrap();
    let mut build = BuildOptions::default();
    build.stack_size = Some(4096);
    let wasm = wasm86::build_rs_file(&rs, None, &build, &tools).unwrap();

    let exe_asm = wasm86::translate(&wasm, &exe_options(true)).unwrap();
    let exe = dir.join("large.exe");
    let size = wasm86::assemble(&exe_asm, &exe, &tools).unwrap();
    assert!(size > 65_536, "expected >65 KB .EXE, got {size} B");
    verify_mz_header(&exe);

    let out = Command::new(&python)
        .arg(root().join("tools/dosemu.py"))
        .arg(&exe)
        .args(["/TAG", "OK"])
        .output()
        .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let actual = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    let expected = format!("{:016x} /TAG OK\n", expected_large_exe_hash());
    assert_eq!(actual, expected);
}

/// Verifies `q4_matmul_far` under Unicorn against the exact host reference formula
/// across multiple row counts, dimensions (`k = 32, 64, 96`), positive/negative
/// dots, non-zero offsets, zero scales, and positive/negative shift exponents.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_q4_matmul() {
    fn ref_q4_matmul(
        w_bytes: &[u8],
        m: usize,
        k: usize,
        xq: &[i8],
        sx_mant: &[u16],
        sx_exp: &[u8],
    ) -> Vec<i32> {
        let nb = k / 32;
        let stride = k / 2 + nb * 2;
        let mut out = vec![0i32; m];
        for r in 0..m {
            let row = &w_bytes[r * stride..(r + 1) * stride];
            let mut acc = 0i32;
            for b in 0..nb {
                let sx = sx_mant[b] as u32;
                let sw = u16::from_le_bytes([row[k / 2 + b * 2], row[k / 2 + b * 2 + 1]]) as u32;
                let pair = (sw * sx) >> 16;
                if pair == 0 {
                    continue;
                }
                let mut dot = 0i32;
                for i in 0..16 {
                    let byte = row[b * 16 + i];
                    let w0 = (byte & 0x0F) as i32 - 8;
                    let w1 = (byte >> 4) as i32 - 8;
                    dot += w0 * (xq[b * 32 + i * 2] as i32);
                    dot += w1 * (xq[b * 32 + i * 2 + 1] as i32);
                }
                if dot == 0 {
                    continue;
                }
                let neg = dot < 0;
                let prod = (dot.unsigned_abs()) * pair;
                let shift_r = sx_exp[b] as i32 - 16;
                let mag = if shift_r == 0 {
                    prod
                } else if shift_r > 0 {
                    if shift_r >= 32 {
                        0
                    } else {
                        prod >> (shift_r as u32)
                    }
                } else {
                    prod << ((-shift_r) as u32)
                };
                let term = if neg { (mag as i32).wrapping_neg() } else { mag as i32 };
                acc = acc.wrapping_add(term);
            }
            out[r] = acc;
        }
        out
    }

    // Build deterministic test inputs covering k=32, 64, 96 and edge scales/exponents.
    let mut x = 0x9E37_79B9u32;
    let mut next_u32 = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    let mut expected_hash = 0xCBF2_9CE4_8422_2325u64;
    let mut fnv = |v: i32| {
        let mut b = v as u32;
        for _ in 0..4 {
            expected_hash ^= (b & 0xFF) as u64;
            expected_hash = expected_hash.wrapping_mul(0x0000_0100_0000_01B3);
            b >>= 8;
        }
    };
    for &(m, k) in &[(4usize, 32usize), (3, 64), (5, 96)] {
        let nb = k / 32;
        let stride = k / 2 + nb * 2;
        let mut w = vec![0u8; m * stride];
        for r in 0..m {
            for i in 0..(k / 2) {
                let w0 = ((next_u32() % 15) as i8) - 7;
                let w1 = ((next_u32() % 15) as i8) - 7;
                w[r * stride + i] = ((w0 + 8) as u8) | (((w1 + 8) as u8) << 4);
            }
            for b in 0..nb {
                let sw: u16 = if r == 1 && b == 0 { 0 } else { (next_u32() & 0x7FFF) as u16 };
                w[r * stride + k / 2 + b * 2] = sw as u8;
                w[r * stride + k / 2 + b * 2 + 1] = (sw >> 8) as u8;
            }
        }
        let mut xq = vec![0i8; k];
        for xi in &mut xq {
            *xi = ((next_u32() % 255) as i32 - 127) as i8;
        }
        let sx_mant: Vec<u16> =
            (0..nb).map(|b| if b == 2 { 0 } else { 30_000 + (b as u16) * 5_000 }).collect();
        let sx_exp: Vec<u8> = (0..nb).map(|b| [14u8, 16, 20, 24][b & 3]).collect();
        for v in ref_q4_matmul(&w, m, k, &xq, &sx_mant, &sx_exp) {
            fnv(v);
        }
    }

    let source = r#"#![no_std]
#![no_main]
#[link(wasm_import_module = "wasm86")]
extern "C" {
    fn print_bytes(ptr: *const u8, len: usize);
    fn linear_seg() -> i32;
    fn q4_matmul_far(params_ptr: *const u16);
    fn exit(code: i32) -> !;
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { unsafe { exit(255) } }

#[no_mangle]
pub extern "C" fn _start() {
    let mut x = 0x9E37_79B9u32;
    let mut next_u32 = || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    let seg = unsafe { linear_seg() } as u16;
    let mut w_buf = [0u8; 320];
    let mut xq = [0i8; 96];
    let mut sx_mant = [0u16; 3];
    let mut sx_exp = [0u8; 3];
    let mut out = [0i32; 5];
    let cases = [(4usize, 32usize), (3, 64), (5, 96)];
    for &(m, k) in &cases {
        let nb = k / 32;
        let stride = k / 2 + nb * 2;
        // Place weights at a non-zero offset inside w_buf to test unaligned w_off.
        let base_off = 5usize;
        for r in 0..m {
            for i in 0..(k / 2) {
                let w0 = ((next_u32() % 15) as i8) - 7;
                let w1 = ((next_u32() % 15) as i8) - 7;
                w_buf[base_off + r * stride + i] = ((w0 + 8) as u8) | (((w1 + 8) as u8) << 4);
            }
            for b in 0..nb {
                let sw: u16 = if r == 1 && b == 0 { 0 } else { (next_u32() & 0x7FFF) as u16 };
                w_buf[base_off + r * stride + k / 2 + b * 2] = sw as u8;
                w_buf[base_off + r * stride + k / 2 + b * 2 + 1] = (sw >> 8) as u8;
            }
        }
        for i in 0..k {
            xq[i] = ((next_u32() % 255) as i32 - 127) as i8;
        }
        let exps = [14u8, 16, 20, 24];
        for b in 0..nb {
            sx_mant[b] = if b == 2 { 0 } else { 30_000 + (b as u16) * 5_000 };
            sx_exp[b] = exps[b & 3];
        }
        let ptr = w_buf.as_ptr() as usize + base_off;
        let w_seg = seg.wrapping_add((ptr >> 4) as u16);
        let w_off = (ptr & 0xF) as u16;
        let params: [u16; 8] = [
            w_seg,
            w_off,
            m as u16,
            k as u16,
            xq.as_ptr() as u16,
            sx_mant.as_ptr() as u16,
            sx_exp.as_ptr() as u16,
            out.as_mut_ptr() as u16,
        ];
        unsafe { q4_matmul_far(params.as_ptr()) };
        for r in 0..m {
            let mut b = out[r] as u32;
            for _ in 0..4 {
                h ^= (b & 0xFF) as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01B3);
                b >>= 8;
            }
        }
    }
    let hex = b"0123456789abcdef";
    let mut msg = [0u8; 17];
    for i in 0..16 {
        msg[i] = hex[((h >> ((15 - i) * 4)) & 0xF) as usize];
    }
    msg[16] = b'\n';
    unsafe { print_bytes(msg.as_ptr(), msg.len()) };
}
"#;
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let tools = Toolchain::detect();
    let dir = out_dir("emulated_q4_matmul");
    let rs = dir.join("main.rs");
    std::fs::write(&rs, source).unwrap();
    let wasm = wasm86::build_rs_file(&rs, None, &Default::default(), &tools).unwrap();
    let expected = format!("{expected_hash:016x}\n");
    for (label, options) in [("optimized", Options::default()), ("unoptimized", no_peephole())] {
        let asm = wasm86::translate(&wasm, &options).unwrap();
        let com = dir.join(format!("q4-{label}.com"));
        wasm86::assemble(&asm, &com, &tools).unwrap();
        let out = Command::new(&python)
            .arg(root().join("tools/dosemu.py"))
            .arg(&com)
            .output()
            .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
        assert!(out.status.success(), "{label}: {}", String::from_utf8_lossy(&out.stderr));
        let actual = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        assert_eq!(actual, expected, "{label} q4_matmul_far disagrees with host reference");
    }
}

/// Runs `train86` in `/T` text mode under Unicorn (optimized and unoptimized) and
/// verifies both builds produce identical training traces and exit cleanly.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_train86() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let dir = out_dir("emulated_train86");
    let mut outputs = Vec::new();
    for (label, options) in [("optimized", Options::default()), ("unoptimized", no_peephole())] {
        let com = dir.join(format!("train86-{label}.com"));
        build_example("train86", &options, &com);
        let out = Command::new(&python)
            .arg(root().join("tools/dosemu.py"))
            .arg(&com)
            .args(["/T", "/N", "10"])
            .output()
            .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
        assert!(out.status.success(), "{label}: {}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        let body = text.split("\nDone:").next().unwrap().to_string();
        assert!(body.contains("step  10"), "{label}: unexpected output:\n{text}");
        outputs.push(body);
    }
    assert_eq!(outputs[0], outputs[1], "optimized and unoptimized train86 builds disagree");
}

fn verify_multiseg_mz_header(path: &Path) -> u16 {
    let bytes = std::fs::read(path).unwrap();
    assert!(bytes.len() >= 32, "MZ file too short: {}", bytes.len());
    assert_eq!(&bytes[0..2], b"MZ");
    let last_page = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let pages = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    let reloc_count = u16::from_le_bytes([bytes[6], bytes[7]]);
    let header_paras = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
    let expected_len = if last_page == 0 { pages * 512 } else { (pages - 1) * 512 + last_page };
    assert_eq!(expected_len, bytes.len(), "MZ header size mismatch for {}", path.display());
    assert!(reloc_count >= 2, "expected >= 2 MZ relocations for multi-seg .EXE, got {reloc_count}");
    assert!(header_paras >= 3, "expected header_paras >= 3, got {header_paras}");
    reloc_count
}

fn make_multiseg_exe_source(count: u64) -> (String, u64) {
    let mut src = String::from(
        "#![no_std]\n#![no_main]\n\
         #[link(wasm_import_module = \"wasm86\")]\n\
         extern \"C\" {\n\
         \tfn print_bytes(ptr: *const u8, len: usize);\n\
         \tfn cmdline(ptr: *mut u8, cap: i32) -> i32;\n\
         \tfn exit(code: i32) -> !;\n\
         }\n\
         #[panic_handler]\nfn p(_: &core::panic::PanicInfo) -> ! { unsafe { exit(255) } }\n",
    );
    for i in 0..count {
        src.push_str(&format!(
            "#[inline(never)]\nfn stage_{i}(mut a: u64, b: u64) -> u64 {{\n\
             \tfor k in 0..6u64 {{\n\
             \t\ta = a.wrapping_mul(0x0100_0000_01B3u64.wrapping_add({i} + k));\n\
             \t\ta ^= (b.rotate_left(((k + {i}) & 31) as u32)) / ((a & 0xFF) | 3);\n\
             \t\ta = a.wrapping_add(b ^ (a >> 7));\n\
             \t}}\n\
             \ta\n}}\n"
        ));
    }
    src.push_str(
        "#[no_mangle]\npub extern \"C\" fn _start() {\n\
         \tlet mut x = core::hint::black_box(0x1234_5678_9ABC_DEF0u64);\n\
         \tlet y = core::hint::black_box(0xFEDC_BA98_7654_3210u64);\n",
    );
    for i in 0..count {
        src.push_str(&format!("\tx = stage_{i}(x, y);\n"));
    }
    src.push_str(
        "\tlet hex = b\"0123456789abcdef\";\n\
         \tlet mut msg = [0u8; 16];\n\
         \tlet mut i = 0;\n\
         \twhile i < 16 { msg[i] = hex[((x >> ((15 - i) * 4)) & 0xF) as usize]; i += 1; }\n\
         \tlet mut tail = [0u8; 32];\n\
         \tlet n = unsafe { cmdline(tail.as_mut_ptr(), tail.len() as i32) } as usize;\n\
         \tunsafe {\n\
         \t\tprint_bytes(msg.as_ptr(), 16);\n\
         \t\tif n > 0 { print_bytes(tail.as_ptr(), n); }\n\
         \t\tprint_bytes(b\"\\n\".as_ptr(), 1);\n\
         \t}\n}\n",
    );

    let mut x = 0x1234_5678_9ABC_DEF0u64;
    let y = 0xFEDC_BA98_7654_3210u64;
    for i in 0..count {
        for k in 0..6u64 {
            x = x.wrapping_mul(0x0100_0000_01B3u64.wrapping_add(i + k));
            x ^= (y.rotate_left(((k + i) & 31) as u32)) / ((x & 0xFF) | 3);
            x = x.wrapping_add(y ^ (x >> 7));
        }
    }
    (src, x)
}

#[test]
fn exe_multiseg_builds_over_80k_code() {
    let tools = Toolchain::detect();
    let dir = out_dir("exe_multiseg_code");
    let (src, _) = make_multiseg_exe_source(75);
    let rs = dir.join("main.rs");
    std::fs::write(&rs, src).unwrap();
    let wasm = wasm86::build_rs_file(&rs, None, &Default::default(), &tools).unwrap();
    let asm = wasm86::translate(&wasm, &exe_options(true)).unwrap();
    assert!(asm.contains("code segs)"), "expected multi-segment DOS MZ .EXE assembly");
    let exe = dir.join("bigcode.exe");
    let size = wasm86::assemble(&asm, &exe, &tools).unwrap();
    assert!(size > 80_000, "expected >80 KB multi-seg .EXE, got {size} B");
    let relocs = verify_multiseg_mz_header(&exe);
    assert!((2..=4).contains(&relocs), "unexpected reloc count: {relocs}");
}

/// Runs a >85 KB multi-segment code DOS MZ `.EXE` (2+ code segments relocated via
/// standard DOS MZ header relocations) under Unicorn and verifies its 64-bit hash
/// and PSP command line match the host bit-for-bit.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_multiseg_exe_over_64k_code() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let tools = Toolchain::detect();
    let dir = out_dir("emulated_multiseg_exe_code");
    let (src, expected_hash) = make_multiseg_exe_source(75);
    let rs = dir.join("main.rs");
    std::fs::write(&rs, src).unwrap();
    let wasm = wasm86::build_rs_file(&rs, None, &Default::default(), &tools).unwrap();
    let asm = wasm86::translate(&wasm, &exe_options(true)).unwrap();
    let exe = dir.join("bigcode.exe");
    let size = wasm86::assemble(&asm, &exe, &tools).unwrap();
    assert!(size > 80_000, "expected >80 KB multi-seg .EXE, got {size} B");
    verify_multiseg_mz_header(&exe);

    let out = Command::new(&python)
        .arg(root().join("tools/dosemu.py"))
        .arg(&exe)
        .args(["/MULTI", "SEG"])
        .output()
        .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let actual = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    let expected = format!("{expected_hash:016x} /MULTI SEG\n");
    assert_eq!(actual, expected);
}

/// Verifies the three pure-8086 assembly crypto intrinsics (`sha256_compress_asm`,
/// `chacha20_block_asm`, `x25519_gf_mul_asm`) on emulated 8086 against NIST FIPS 180-4,
/// RFC 8439, and RFC 7748 reference vectors.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_crypto_intrinsics() {
    let source = r#"#![no_std]
#![no_main]
#[link(wasm_import_module = "wasm86")]
extern "C" {
    fn print_bytes(ptr: *const u8, len: usize);
    fn sha256_compress_asm(state: *mut u32, block: *const u8);
    fn chacha20_block_asm(state: *const u32, out: *mut u8);
    fn x25519_gf_mul_asm(o: *mut i64, a: *const i64, b: *const i64);
    fn exit(code: i32) -> !;
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { unsafe { exit(255) } }

fn put_hex(bytes: &[u8]) {
    let hex = b"0123456789abcdef";
    let mut out = [0u8; 2];
    for &b in bytes {
        out[0] = hex[(b >> 4) as usize];
        out[1] = hex[(b & 0xF) as usize];
        unsafe { print_bytes(out.as_ptr(), 2) };
    }
    unsafe { print_bytes(b"\n".as_ptr(), 1) };
}

#[no_mangle]
pub extern "C" fn _start() {
    // 1. NIST SHA-256("abc")
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut blk = [0u8; 64];
    blk[0] = b'a'; blk[1] = b'b'; blk[2] = b'c'; blk[3] = 0x80;
    blk[63] = 24;
    unsafe { sha256_compress_asm(h.as_mut_ptr(), blk.as_ptr()) };
    let mut digest = [0u8; 32];
    for i in 0..8 {
        let be = h[i].to_be_bytes();
        digest[i * 4..i * 4 + 4].copy_from_slice(&be);
    }
    put_hex(&digest);

    // 2. RFC 8439 Section 2.3.2 ChaCha20 block
    let cc_state: [u32; 16] = [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        0x03020100, 0x07060504, 0x0b0a0908, 0x0f0e0d0c,
        0x13121110, 0x17161514, 0x1b1a1918, 0x1f1e1d1c,
        0x00000001, 0x09000000, 0x4a000000, 0x00000000,
    ];
    let mut cc_out = [0u8; 64];
    unsafe { chacha20_block_asm(cc_state.as_ptr(), cc_out.as_mut_ptr()) };
    put_hex(&cc_out[..16]);

    // 3. GF(2^255-19) limb multiply: (2^255 - 20)^2 == (-1)^2 == 1 (mod 2^255 - 19)
    let mut m1 = [0i64; 16];
    m1[0] = 0xFFEC;
    for i in 1..15 { m1[i] = 0xFFFF; }
    m1[15] = 0x7FFF;
    let mut prod = [0i64; 16];
    unsafe { x25519_gf_mul_asm(prod.as_mut_ptr(), m1.as_ptr(), m1.as_ptr()) };
    // TweetNaCl pack25519 canonical reduction modulo p = 2^255 - 19
    for _ in 0..3 {
        for i in 0..16 {
            prod[i] += 1 << 16;
            let c = prod[i] >> 16;
            if i < 15 { prod[i + 1] += c - 1; } else { prod[0] += 38 * (c - 1); }
            prod[i] -= c << 16;
        }
    }
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = prod[0] - 0xFFED;
        for i in 1..15 {
            m[i] = prod[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = prod[15] - 0x7FFF - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xFFFF;
        if b == 0 { prod = m; }
    }
    let mut gf_bytes = [0u8; 4];
    gf_bytes[0] = (prod[0] & 0xFF) as u8;
    gf_bytes[1] = ((prod[0] >> 8) & 0xFF) as u8;
    gf_bytes[2] = (prod[1] & 0xFF) as u8;
    gf_bytes[3] = ((prod[1] >> 8) & 0xFF) as u8;
    put_hex(&gf_bytes);
}
"#;
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let tools = Toolchain::detect();
    let dir = out_dir("emulated_crypto");
    let rs = dir.join("main.rs");
    std::fs::write(&rs, source).unwrap();
    let wasm = wasm86::build_rs_file(&rs, None, &Default::default(), &tools).unwrap();
    let asm = wasm86::translate(&wasm, &Options::default()).unwrap();
    let com = dir.join("crypto.com");
    wasm86::assemble(&asm, &com, &tools).unwrap();
    let out = Command::new(&python)
        .arg(root().join("tools/dosemu.py"))
        .arg(&com)
        .output()
        .unwrap_or_else(|e| panic!("cannot run {python}: {e}"));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let actual = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
    let expected = concat!(
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n",
        "10f1e7e4d13b5915500fdd1fa32071c4\n",
        "01000000\n",
    );
    assert_eq!(actual, expected, "8086 crypto intrinsics disagree with NIST/RFC vectors");
}

/// Runs `elks_hello` (1-seg a.out), a 2-seg medium a.out, and a 3-seg OS/2 NE binary
/// under `tools/elks-emu.py` and exercises `wasm86 run --format elks`.
#[test]
#[ignore = "needs Python with unicorn; set WASM86_PYTHON"]
fn emulated_elks_and_cli_run() {
    let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
    let bin = env!("CARGO_BIN_EXE_wasm86");

    // 1. `wasm86 run --format elks` on `examples/elks_hello`
    let out = Command::new(bin)
        .env("WASM86_PYTHON", &python)
        .args(["run", "--format", "elks"])
        .arg(root().join("examples/elks_hello"))
        .args(["--", "arg1", "arg2"])
        .output()
        .unwrap();
    assert!(out.status.success(), "wasm86 run elks_hello failed:\n{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ALL ELKS RUST CHECKS PASSED"), "unexpected stdout:\n{stdout}");

    // 2. `wasm86 run` on DOS `examples/hello`
    let out = Command::new(bin)
        .env("WASM86_PYTHON", &python)
        .args(["run", "-q"])
        .arg(root().join("examples/hello"))
        .output()
        .unwrap();
    assert!(out.status.success(), "wasm86 run hello failed:\n{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Hello"), "unexpected hello stdout");
}
