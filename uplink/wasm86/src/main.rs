//! CLI driver for `wasm86`: compiles `#![no_std]` Rust crates, `.rs` files, or
//! `.wasm` binaries directly into pure Intel 8086 DOS `.COM` executables.

use std::path::{Path, PathBuf};
use std::process::exit;

use wasm86::{assemble_com, compile_cargo_bin, compile_single_rs, wasm_to_nasm};

const USAGE: &str = "\
wasm86: #![no_std] Rust -> pure Intel 8086 DOS .COM compiler

usage:
  wasm86 <INPUT.rs | INPUT.wasm | Cargo.toml | CRATE_DIR> -o OUTPUT.com [options]

options:
  -o, --out FILE.com        output 16-bit DOS .COM binary path (required)
  --bin NAME                binary target name when compiling a Cargo workspace/crate
  --emit-asm FILE.asm       also save the generated 8086 NASM assembly listing
  --sdk-rlib FILE.rlib      optional libwasm86_sdk.rlib when compiling a standalone .rs file
";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("wasm86: {msg}");
    exit(1);
}

fn take_opt(args: &mut Vec<String>, short: &str, long: &str) -> Option<String> {
    let i = args.iter().position(|a| a == short || a == long)?;
    if i + 1 >= args.len() {
        fail(format!("{} requires a value", args[i]));
    }
    args.remove(i);
    Some(args.remove(i))
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return;
    }

    let out_com = PathBuf::from(
        take_opt(&mut args, "-o", "--out")
            .unwrap_or_else(|| fail("missing -o / --out FILE.com (try --help)")),
    );
    let bin_name = take_opt(&mut args, "-b", "--bin");
    let emit_asm = take_opt(&mut args, "-S", "--emit-asm").map(PathBuf::from);
    let sdk_rlib = take_opt(&mut args, "", "--sdk-rlib").map(PathBuf::from);

    let [input_str] = args.as_slice() else {
        fail(format!("expected a single input path, got {:?}", args));
    };
    let input = Path::new(input_str);
    if !input.exists() {
        fail(format!("input does not exist: {}", input.display()));
    }

    let (label, wasm_bytes) = if input.is_dir() {
        let manifest = input.join("Cargo.toml");
        if !manifest.exists() {
            fail(format!("no Cargo.toml inside {}", input.display()));
        }
        let (p, b) = compile_cargo_bin(&manifest, bin_name.as_deref()).unwrap_or_else(|e| fail(e));
        (p.display().to_string(), b)
    } else if input.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml") {
        let (p, b) = compile_cargo_bin(input, bin_name.as_deref()).unwrap_or_else(|e| fail(e));
        (p.display().to_string(), b)
    } else {
        match input.extension().and_then(|e| e.to_str()) {
            Some("wasm") => {
                let b = std::fs::read(input)
                    .unwrap_or_else(|e| fail(format!("cannot read {}: {e}", input.display())));
                (input.display().to_string(), b)
            }
            Some("rs") => {
                let b = compile_single_rs(input, sdk_rlib.as_deref()).unwrap_or_else(|e| fail(e));
                (input.display().to_string(), b)
            }
            _ => fail(format!(
                "unsupported input {} (expected .rs, .wasm, Cargo.toml, or crate directory)",
                input.display()
            )),
        }
    };

    let asm = wasm_to_nasm(&wasm_bytes).unwrap_or_else(|e| fail(e));
    let com_size =
        assemble_com(&asm, &out_com, emit_asm.as_deref()).unwrap_or_else(|e| fail(e));

    println!(
        "wasm86: {} ({} B wasm) -> {} ({} B 8086 .COM)",
        label,
        wasm_bytes.len(),
        out_com.display(),
        com_size
    );
}
