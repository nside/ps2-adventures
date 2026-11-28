//! `wasm86` command-line driver.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use wasm86::{BuildOptions, Options, OutputFormat, Toolchain};

type BoxError = Box<dyn std::error::Error>;

const USAGE: &str = "\
Compile #![no_std] Rust to Intel 8086 DOS .COM/.EXE or ELKS Linux-8086 a.out executables.

Usage:
  wasm86 [OPTIONS] <INPUT>
  wasm86 run [OPTIONS] <INPUT> [-- <ARGS...>]

INPUT is a Cargo.toml, a crate directory, a single .rs file, or a .wasm module.

Subcommands:
  run                     Build <INPUT> into a temporary binary and execute it on an
                          emulated 16-bit 8086 (Unicorn: dosemu.py or elks-emu.py)

Options:
  -o, --out <FILE>        Write the executable (.COM, .EXE, or ELKS a.out) to FILE
  -S, --emit-asm <FILE>   Write the generated NASM source to FILE
      --format <FMT>      Output format: com, exe, or elks (default: exe if --out ends
                          with .exe, elks if .elks, else com)
      --bin <NAME>        Binary to build when the package has several
      --stack-size <N>    Rust stack size in bytes (default 16384, or the package's
                          [package.metadata.wasm86] stack-size)
      --sdk-rlib <FILE>   libwasm86_sdk.rlib to link when INPUT is a .rs file
      --no-mem-bounds     Omit per-access linear-memory bounds traps (smaller/faster;
                          8086 ES still confines accesses to the 64 KB linear page)
      --no-peephole       Disable the peephole optimizer
      --emu               Explicit emulator flag for `wasm86 run` (default on)
      --max <N>           Maximum 8086 instructions for `wasm86 run`
  -q, --quiet             Print nothing on success
  -h, --help              Print help
  -V, --version           Print version

At least one of --out and --emit-asm is required unless using `wasm86 run`.

Environment:
  NASM, CARGO, RUSTC      Override the build tools wasm86 runs
  WASM86_PYTHON           Python interpreter with unicorn for `wasm86 run`
  WASM86_TOOLS_DIR        Directory containing dosemu.py and elks-emu.py
";

#[derive(Default)]
struct Args {
    run_emu: bool,
    input: Option<PathBuf>,
    out: Option<PathBuf>,
    emit_asm: Option<PathBuf>,
    format: Option<OutputFormat>,
    bin: Option<String>,
    stack_size: Option<u32>,
    sdk_rlib: Option<PathBuf>,
    no_mem_bounds: bool,
    no_peephole: bool,
    quiet: bool,
    max_insns: Option<u64>,
    prog_args: Vec<String>,
}

enum Parsed {
    Run(Args),
    Exit,
}

fn parse_args(raw: impl IntoIterator<Item = String>) -> Result<Parsed, String> {
    let mut args = Args::default();
    let mut it = raw.into_iter().peekable();
    if it.peek().is_some_and(|s| s == "run") {
        it.next();
        args.run_emu = true;
    }
    while let Some(arg) = it.next() {
        if arg == "--" {
            args.prog_args.extend(it);
            break;
        }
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
            "--no-mem-bounds" => args.no_mem_bounds = true,
            "--no-peephole" => args.no_peephole = true,
            "--emu" => args.run_emu = true,
            "--max" => {
                let v = value(&flag)?;
                args.max_insns = Some(v.parse().map_err(|_| format!("bad --max `{v}`"))?);
            }
            "-q" | "--quiet" => args.quiet = true,
            f if f.starts_with('-') && f.len() > 1 => {
                return Err(format!("unknown option `{f}` (see --help)"))
            }
            _ if args.input.is_some() => {
                if args.run_emu {
                    args.prog_args.push(arg);
                } else {
                    return Err(format!("unexpected argument `{arg}`"));
                }
            }
            _ => args.input = Some(arg.into()),
        }
    }
    if args.input.is_none() {
        return Err("missing INPUT (see --help)".into());
    }
    if !args.run_emu && args.out.is_none() && args.emit_asm.is_none() {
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

fn find_emu_script(format: OutputFormat) -> Result<PathBuf, BoxError> {
    let script = match format {
        OutputFormat::Elks => "elks-emu.py",
        OutputFormat::Com | OutputFormat::Exe => "dosemu.py",
    };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::var("WASM86_TOOLS_DIR") {
        candidates.push(PathBuf::from(dir).join(script));
    }
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors() {
            candidates.push(anc.join("tools").join(script));
            candidates.push(anc.join("wasm86").join("tools").join(script));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("tools").join(script));
        candidates.push(cwd.join("wasm86").join("tools").join(script));
    }
    candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../tools").join(script));
    for p in candidates {
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(format!("cannot find `{script}`; set WASM86_TOOLS_DIR to wasm86/tools").into())
}

fn run(args: Args) -> Result<ExitCode, BoxError> {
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
    options.mem_bounds = !args.no_mem_bounds;
    let mut asm = wasm86::translate(&wasm, &options)?;
    if args.out.is_some() || args.run_emu {
        asm = wasm86::shorten_branches(&asm, &tools)?;
    }

    if let Some(path) = &args.emit_asm {
        wasm86::write_file(path, asm.as_bytes())?;
    }

    let tmp_out = if args.run_emu && args.out.is_none() {
        let ext = match format {
            OutputFormat::Com => "com",
            OutputFormat::Exe => "exe",
            OutputFormat::Elks => "elks",
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Some(std::env::temp_dir().join(format!("wasm86-run-{}-{nanos}.{ext}", std::process::id())))
    } else {
        None
    };

    let target_out = args.out.as_deref().or(tmp_out.as_deref());
    if let Some(out) = target_out {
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
                    let kind =
                        if asm.contains("code segs)") { "DOS MZ .EXE multi-segment" } else { "DOS MZ .EXE" };
                    eprintln!("wasm86: {} -> {} ({size} bytes, {kind})", input.display(), out.display());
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
        if args.run_emu {
            let emu = find_emu_script(format)?;
            let python = std::env::var("WASM86_PYTHON").unwrap_or_else(|_| "python3".into());
            let mut cmd = std::process::Command::new(&python);
            cmd.arg(&emu);
            if let Some(max) = args.max_insns {
                cmd.args(["--max", &max.to_string()]);
            }
            cmd.arg(out);
            if !args.prog_args.is_empty() {
                if format == OutputFormat::Elks {
                    cmd.arg("--");
                }
                cmd.args(&args.prog_args);
            }
            let status = cmd.status().map_err(|e| format!("cannot run `{python}`: {e}"))?;
            if let Some(p) = &tmp_out {
                let _ = std::fs::remove_file(p);
            }
            let code = status.code().unwrap_or(1).clamp(0, 255) as u8;
            return Ok(ExitCode::from(code));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let result =
        parse_args(std::env::args().skip(1)).map_err(BoxError::from).and_then(|parsed| match parsed {
            Parsed::Run(args) => run(args),
            Parsed::Exit => Ok(ExitCode::SUCCESS),
        });
    match result {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("wasm86: error: {msg}");
            ExitCode::FAILURE
        }
    }
}
