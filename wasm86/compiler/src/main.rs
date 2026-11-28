//! `wasm86` command-line driver.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use wasm86::{BuildOptions, Options, OutputFormat, Toolchain};

type BoxError = Box<dyn std::error::Error>;

const USAGE: &str = "\
Compile #![no_std] Rust to Intel 8086 DOS .COM/.EXE or ELKS Linux-8086 a.out executables.

Usage: wasm86 [OPTIONS] <INPUT>

INPUT is a Cargo.toml, a crate directory, a single .rs file, or a .wasm module.

Options:
  -o, --out <FILE>        Write the executable (.COM, .EXE, or ELKS a.out) to FILE
  -S, --emit-asm <FILE>   Write the generated NASM source to FILE
      --format <FMT>      Output format: com, exe, or elks (default: exe if --out ends
                          with .exe, elks if .elks, else com)
      --bin <NAME>        Binary to build when the package has several
      --stack-size <N>    Rust stack size in bytes (default 16384, or the package's
                          [package.metadata.wasm86] stack-size)
      --sdk-rlib <FILE>   libwasm86_sdk.rlib to link when INPUT is a .rs file
      --no-peephole       Disable the peephole optimizer
  -q, --quiet             Print nothing on success
  -h, --help              Print help
  -V, --version           Print version

At least one of --out and --emit-asm is required.

Environment:
  NASM, CARGO, RUSTC      Override the tools wasm86 runs
";

#[derive(Default)]
struct Args {
    input: Option<PathBuf>,
    out: Option<PathBuf>,
    emit_asm: Option<PathBuf>,
    format: Option<OutputFormat>,
    bin: Option<String>,
    stack_size: Option<u32>,
    sdk_rlib: Option<PathBuf>,
    no_peephole: bool,
    quiet: bool,
}

enum Parsed {
    Run(Args),
    Exit,
}

fn parse_args(raw: impl IntoIterator<Item = String>) -> Result<Parsed, String> {
    let mut args = Args::default();
    let mut it = raw.into_iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            inline.clone().or_else(|| it.next()).ok_or_else(|| format!("{name} requires a value"))
        };
        match flag.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(Parsed::Exit);
            }
            "-V" | "--version" => {
                println!("wasm86 {}", env!("CARGO_PKG_VERSION"));
                return Ok(Parsed::Exit);
            }
            "-o" | "--out" => args.out = Some(value(&flag)?.into()),
            "-S" | "--emit-asm" => args.emit_asm = Some(value(&flag)?.into()),
            "--format" => {
                let v = value(&flag)?;
                args.format = Some(match v.to_ascii_lowercase().as_str() {
                    "com" => OutputFormat::Com,
                    "exe" => OutputFormat::Exe,
                    "elks" => OutputFormat::Elks,
                    _ => return Err(format!("bad --format `{v}` (expected `com`, `exe`, or `elks`)")),
                });
            }
            "--bin" => args.bin = Some(value(&flag)?),
            "--stack-size" => {
                let v = value(&flag)?;
                args.stack_size = Some(v.parse().map_err(|_| format!("bad --stack-size `{v}`"))?);
            }
            "--sdk-rlib" => args.sdk_rlib = Some(value(&flag)?.into()),
            "--no-peephole" => args.no_peephole = true,
            "-q" | "--quiet" => args.quiet = true,
            f if f.starts_with('-') && f.len() > 1 => {
                return Err(format!("unknown option `{f}` (see --help)"))
            }
            _ if args.input.is_some() => return Err(format!("unexpected argument `{arg}`")),
            _ => args.input = Some(arg.into()),
        }
    }
    if args.input.is_none() {
        return Err("missing INPUT (see --help)".into());
    }
    if args.out.is_none() && args.emit_asm.is_none() {
        return Err("nothing to do: pass --out and/or --emit-asm".into());
    }
    Ok(Parsed::Run(args))
}

fn load_wasm(input: &Path, args: &Args, tools: &Toolchain) -> Result<Vec<u8>, BoxError> {
    let mut build = BuildOptions::default();
    build.bin = args.bin.clone();
    build.stack_size = args.stack_size;
    let manifest = if input.is_dir() {
        Some(input.join("Cargo.toml"))
    } else if input.file_name().is_some_and(|n| n == "Cargo.toml") {
        Some(input.to_path_buf())
    } else {
        None
    };
    if let Some(manifest) = manifest {
        if !manifest.is_file() {
            return Err(format!("no Cargo.toml in {}", input.display()).into());
        }
        return Ok(wasm86::build_cargo_bin(&manifest, &build, tools)?.1);
    }
    match input.extension().and_then(|e| e.to_str()) {
        Some("wasm") => std::fs::read(input).map_err(|e| format!("{}: {e}", input.display()).into()),
        Some("rs") => Ok(wasm86::build_rs_file(input, args.sdk_rlib.as_deref(), &build, tools)?),
        _ if !input.exists() => Err(format!("{}: no such file or directory", input.display()).into()),
        _ => {
            Err(format!("{}: expected a Cargo.toml, crate directory, .rs or .wasm file", input.display())
                .into())
        }
    }
}

fn run(args: Args) -> Result<(), BoxError> {
    let tools = Toolchain::detect();
    let input = args.input.as_deref().expect("checked by parse_args");
    let wasm = load_wasm(input, &args, &tools)?;

    let format = args.format.unwrap_or_else(|| {
        match args.out.as_deref().and_then(|p| p.extension()).and_then(|e| e.to_str()) {
            Some(e) if e.eq_ignore_ascii_case("exe") => OutputFormat::Exe,
            Some(e) if e.eq_ignore_ascii_case("elks") => OutputFormat::Elks,
            _ => OutputFormat::Com,
        }
    });

    let mut options = Options::default();
    options.peephole = !args.no_peephole;
    options.format = format;
    let mut asm = wasm86::translate(&wasm, &options)?;
    if args.out.is_some() {
        asm = wasm86::shorten_branches(&asm, &tools)?;
    }

    if let Some(path) = &args.emit_asm {
        wasm86::write_file(path, asm.as_bytes())?;
    }
    if let Some(out) = &args.out {
        let size = wasm86::assemble(&asm, out, &tools)?;
        if !args.quiet {
            match format {
                OutputFormat::Com => eprintln!(
                    "wasm86: {} -> {} ({size} bytes, {}% of the .COM limit)",
                    input.display(),
                    out.display(),
                    size * 100 / wasm86::MAX_COM_SIZE
                ),
                OutputFormat::Exe => {
                    eprintln!("wasm86: {} -> {} ({size} bytes, DOS MZ .EXE)", input.display(), out.display(),)
                }
                OutputFormat::Elks => {
                    let kind = if asm.contains("OS/2 NE") {
                        "ELKS Linux-8086 NE multi-segment"
                    } else if asm.contains("Medium a.out") {
                        "ELKS Linux-8086 medium a.out"
                    } else {
                        "ELKS Linux-8086 a.out"
                    };
                    eprintln!("wasm86: {} -> {} ({size} bytes, {kind})", input.display(), out.display())
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let result =
        parse_args(std::env::args().skip(1)).map_err(BoxError::from).and_then(|parsed| match parsed {
            Parsed::Run(args) => run(args),
            Parsed::Exit => Ok(()),
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("wasm86: error: {msg}");
            ExitCode::FAILURE
        }
    }
}
