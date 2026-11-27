//! End-to-end tests: build Rust for `wasm32v1-none`, translate, and assemble.
//!
//! These need `rustup target add wasm32v1-none` and `nasm` on the host.
//! The `emulated_selftest` test additionally runs the result under Unicorn;
//! run it with `WASM86_PYTHON=/path/to/python cargo test -- --ignored`.

use std::path::{Path, PathBuf};
use std::process::Command;

use wasm86::{Error, Options, Toolchain};

#[path = "../../examples/selftest/src/checks.rs"]
mod checks;

const EXAMPLES: [&str; 7] = ["hello", "sysinfo", "fire", "snake", "chip8", "gpt", "selftest"];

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

fn build_example(name: &str, options: &Options, out: &Path) -> usize {
    let tools = Toolchain::detect();
    let manifest = root().join("examples").join(name).join("Cargo.toml");
    let (path, wasm) = wasm86::build_cargo_bin(&manifest, &Default::default(), &tools).unwrap();
    assert!(path.ends_with(format!("{name}.wasm")), "{}", path.display());
    let asm = wasm86::translate(&wasm, options).unwrap();
    wasm86::assemble(&asm, out, &tools).unwrap()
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
        let raw = build_example(name, &no_peephole(), &dir.join(format!("{name}-raw.com")));
        assert!(opt > 1000 && opt < raw, "{name}: optimized {opt} B, unoptimized {raw} B");
    }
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

    for args in
        [&["--frobnicate", "x.rs", "-o", "x.com"][..], &["x.rs"], &["-o"], &["a.rs", "b.rs", "-o", "x.com"]]
    {
        let out = run(args);
        assert!(!out.status.success(), "{args:?} should fail");
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("wasm86: error:"), "{args:?}");
    }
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
