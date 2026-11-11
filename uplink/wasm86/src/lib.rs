//! `wasm86`: `#![no_std]` Rust (`wasm32v1-none`) -> pure Intel 8086 DOS `.COM` compiler.

pub mod codegen;
pub mod peephole;
pub mod runtime;
pub mod wasm;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_dir(prefix: &str) -> Result<PathBuf, String> {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("cannot create temp dir {}: {e}", dir.display()))?;
    Ok(dir)
}

/// Translates raw `wasm32v1-none` bytes into a flat 8086 NASM assembly listing.
pub fn wasm_to_nasm(wasm_bytes: &[u8]) -> Result<String, String> {
    let module = wasm::parse(wasm_bytes)?;
    codegen::translate(&module)
}

/// Locates `nasm` on the host.
pub fn find_nasm() -> String {
    if let Ok(p) = std::env::var("NASM") {
        return p;
    }
    for cand in ["/opt/homebrew/bin/nasm", "/usr/local/bin/nasm", "/usr/bin/nasm"] {
        if Path::new(cand).exists() {
            return cand.to_string();
        }
    }
    "nasm".to_string()
}

/// Locates `cargo` on the host.
pub fn find_cargo() -> String {
    if let Ok(p) = std::env::var("CARGO") {
        return p;
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = format!("{home}/.cargo/bin/cargo");
        if Path::new(&p).exists() {
            return p;
        }
    }
    "cargo".to_string()
}

/// Locates `rustc` on the host.
pub fn find_rustc() -> String {
    if let Ok(p) = std::env::var("RUSTC") {
        return p;
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = format!("{home}/.cargo/bin/rustc");
        if Path::new(&p).exists() {
            return p;
        }
    }
    "rustc".to_string()
}

/// Assembles an 8086 NASM source string into a flat `.COM` binary.
pub fn assemble_com(asm_source: &str, out_com: &Path, keep_asm: Option<&Path>) -> Result<usize, String> {
    let tmp_dir = unique_tmp_dir("wasm86-asm")?;
    let tmp_asm = tmp_dir.join("out.asm");
    let asm_path = keep_asm.unwrap_or(&tmp_asm);

    if let Some(parent) = asm_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    if let Some(parent) = out_com.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }

    std::fs::write(asm_path, asm_source)
        .map_err(|e| format!("cannot write {}: {e}", asm_path.display()))?;

    let nasm = find_nasm();
    let out = Command::new(&nasm)
        .args(["-f", "bin", "-o"])
        .arg(out_com)
        .arg(asm_path)
        .output()
        .map_err(|e| format!("failed to run `{nasm}`: {e}"))?;

    let _ = std::fs::remove_dir_all(&tmp_dir);

    if !out.status.success() {
        return Err(format!(
            "NASM failed:\n{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let len = std::fs::metadata(out_com)
        .map_err(|e| format!("cannot stat {}: {e}", out_com.display()))?
        .len() as usize;
    if len > 0xFE00 {
        return Err(format!(
            "compiled .COM binary is {len} bytes (exceeds DOS 65,024-byte .COM limit)"
        ));
    }
    Ok(len)
}

/// Compiles a standalone `#![no_std]` `.rs` file via `rustc --target=wasm32v1-none`
/// into a `.wasm` binary.
pub fn compile_single_rs(rs_path: &Path, sdk_rlib: Option<&Path>) -> Result<Vec<u8>, String> {
    let tmp_dir = unique_tmp_dir("wasm86-rs")?;
    let out_wasm = tmp_dir.join("out.wasm");

    let mut cmd = Command::new(find_rustc());
    cmd.args([
        "--edition=2021",
        "--target=wasm32v1-none",
        "-C",
        "opt-level=z",
        "-C",
        "lto=fat",
        "-C",
        "panic=abort",
        "-C",
        "codegen-units=1",
        "-C",
        "strip=symbols",
        "-C",
        "target-feature=+bulk-memory",
        "-C",
        "link-arg=-zstack-size=16384",
        "-C",
        "link-arg=--initial-memory=65536",
        "-C",
        "link-arg=--max-memory=65536",
    ]);
    if let Some(rlib) = sdk_rlib {
        cmd.arg("--extern")
            .arg(format!("wasm86_sdk={}", rlib.display()));
    }
    cmd.arg(rs_path).arg("-o").arg(&out_wasm);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to run rustc: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "rustc failed:\n{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let bytes = std::fs::read(&out_wasm)
        .map_err(|e| format!("cannot read {}: {e}", out_wasm.display()))?;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    Ok(bytes)
}

/// Builds a Cargo binary crate targeting `wasm32v1-none` and returns the `.wasm` bytes.
pub fn compile_cargo_bin(manifest_path: &Path, bin_name: Option<&str>) -> Result<(PathBuf, Vec<u8>), String> {
    let mut cmd = Command::new(find_cargo());
    cmd.args(["build", "--release", "--target", "wasm32v1-none", "--manifest-path"])
        .arg(manifest_path);
    if let Some(bin) = bin_name {
        cmd.args(["--bin", bin]);
    }
    let flags = [
        "-C target-feature=+bulk-memory",
        "-C link-arg=-zstack-size=16384",
        "-C link-arg=--initial-memory=65536",
        "-C link-arg=--max-memory=65536",
    ]
    .join(" ");
    let merged_flags = match std::env::var("RUSTFLAGS") {
        Ok(prev) if !prev.trim().is_empty() => format!("{prev} {flags}"),
        _ => flags,
    };
    cmd.env("RUSTFLAGS", merged_flags);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to invoke cargo: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo build failed:\n{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    // Locate target directory (walk up from manifest_path to workspace root containing target/wasm32v1-none/release)
    let manifest_abs = std::fs::canonicalize(manifest_path)
        .map_err(|e| format!("cannot resolve {}: {e}", manifest_path.display()))?;
    let mut dir = manifest_abs.parent();
    let mut release_dir = None;
    while let Some(d) = dir {
        let cand = d.join("target/wasm32v1-none/release");
        if cand.is_dir() {
            release_dir = Some(cand);
            break;
        }
        dir = d.parent();
    }
    let release_dir = release_dir.ok_or_else(|| {
        format!(
            "could not find target/wasm32v1-none/release after building {}",
            manifest_path.display()
        )
    })?;

    let wasm_path = if let Some(bin) = bin_name {
        release_dir.join(format!("{bin}.wasm"))
    } else {
        // Pick package name from Cargo.toml if single bin
        let toml = std::fs::read_to_string(&manifest_abs)
            .map_err(|e| format!("cannot read {}: {e}", manifest_abs.display()))?;
        let pkg_name = toml
            .lines()
            .find_map(|l| {
                let l = l.trim();
                l.strip_prefix("name")
                    .and_then(|r| r.trim_start().strip_prefix('='))
                    .map(|v| v.trim().trim_matches('"').to_string())
            })
            .ok_or_else(|| "could not determine binary name; pass --bin NAME".to_string())?;
        release_dir.join(format!("{pkg_name}.wasm"))
    };

    let bytes = std::fs::read(&wasm_path)
        .map_err(|e| format!("cannot read built {}: {e}", wasm_path.display()))?;
    Ok((wasm_path, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_rust_arithmetic_and_control_flow_to_8086_com() {
        let tmp = unique_tmp_dir("wasm86-test").unwrap();
        let rs = tmp.join("smoke.rs");
        let com = tmp.join("smoke.com");
        let asm_file = tmp.join("smoke.asm");

        std::fs::write(
            &rs,
            r#"#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { exit(255) }
}

#[link(wasm_import_module = "ps2")]
extern "C" {
    fn print_bytes(ptr: *const u8, len: usize);
    fn exit(code: i32) -> !;
}

#[inline(never)]
fn fib64(n: u32) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    let mut i = 0;
    while i < n {
        let next = a.wrapping_add(b);
        a = b;
        b = next;
        i += 1;
    }
    a
}

#[inline(never)]
fn classify(x: i32) -> &'static [u8] {
    match x {
        0 => b"zero",
        1 | 2 => b"small",
        3..=9 => b"mid",
        _ => b"large",
    }
}

#[no_mangle]
pub extern "C" fn _start() {
    let f = core::hint::black_box(50);
    let v = fib64(f);
    let q = v / 1000;
    let r = (v % 1000) as i32;
    let tag = classify(r / 100);
    if q == 12_586_269 {
        unsafe { print_bytes(tag.as_ptr(), tag.len()); }
    }
}
"#,
        )
        .unwrap();

        let wasm = compile_single_rs(&rs, None).expect("rustc wasm32v1-none");
        let asm = wasm_to_nasm(&wasm).expect("wasm_to_nasm");
        let size = assemble_com(&asm, &com, Some(&asm_file)).expect("nasm assemble_com");
        assert!(size > 200 && size < 16384, "unexpected .COM size: {size}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_floating_point_instructions_cleanly() {
        let tmp = unique_tmp_dir("wasm86-fp").unwrap();
        let rs = tmp.join("bad_fp.rs");
        std::fs::write(
            &rs,
            r#"#![no_std]
#![no_main]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
#[no_mangle]
pub extern "C" fn _start() {
    let x = core::hint::black_box(1.5f32);
    let y = core::hint::black_box(2.25f32);
    core::hint::black_box(x * y);
}
"#,
        )
        .unwrap();

        let wasm = compile_single_rs(&rs, None).expect("rustc wasm");
        let err = wasm_to_nasm(&wasm).unwrap_err();
        assert!(err.contains("Fix16") || err.contains("FPU"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
