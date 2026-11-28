//! Compile `#![no_std]` Rust to Intel 8086 DOS (`.COM`, MZ `.EXE`) and ELKS Linux-8086 (`a.out`) executables.
//!
//! The pipeline has three stages:
//!
//! 1. `rustc` builds the program for `wasm32v1-none` with a single 64 KB page
//!    of linear memory ([`build_rs_file`], [`build_cargo_bin`]).
//! 2. [`translate`] turns the WebAssembly module into 8086 NASM source.
//! 3. [`assemble`] runs `nasm -f bin` to produce a flat `.COM`, DOS MZ `.EXE`,
//!    or ELKS Linux-8086 separate I&D Minix `a.out` image, after
//!    [`shorten_branches`] has used a first assembly to shorten branches.
//!
//! The generated program runs on any 8086-compatible PC under DOS 2.0+ or ELKS Linux-8086.
//! It may import only the host functions in the [`IMPORT_MODULE`] module, which
//! the `wasm86-sdk` crate wraps.
//!
//! ```no_run
//! use std::path::Path;
//!
//! let tools = wasm86::Toolchain::detect();
//! let (_, wasm) = wasm86::build_cargo_bin(Path::new("hello/Cargo.toml"), &Default::default(), &tools)?;
//! let asm = wasm86::translate(&wasm, &wasm86::Options::default())?;
//! let size = wasm86::assemble(&asm, Path::new("HELLO.COM"), &tools)?;
//! println!("{size} bytes");
//! # Ok::<(), wasm86::Error>(())
//! ```

mod codegen;
mod peephole;
mod relax;
mod runtime;
mod wasm;

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

/// The WebAssembly import module whose functions the runtime implements.
pub const IMPORT_MODULE: &str = "wasm86";

/// The `rustc` target programs must be built for.
pub const TARGET: &str = "wasm32v1-none";

/// Largest `.COM` image DOS will load (64 KB minus the PSP and a small stack).
pub const MAX_COM_SIZE: usize = 0xFE00;

/// Largest `.EXE` code segment supported by the 16-bit near-code model (`0xFFF0` bytes).
pub const MAX_EXE_CODE_SIZE: usize = 0xFFF0;

/// Default size of the Rust stack at the bottom of linear memory.
pub const DEFAULT_STACK_SIZE: u32 = 16 * 1024;

/// `rustc -C` flags every program must be built with: bulk-memory for
/// `memcpy`/`memset`, the Rust stack size, and exactly one 64 KB memory page.
pub fn rustc_codegen_flags(stack_size: u32) -> [String; 4] {
    [
        "target-feature=+bulk-memory".into(),
        format!("link-arg=-zstack-size={stack_size}"),
        "link-arg=--initial-memory=65536".into(),
        "link-arg=--max-memory=65536".into(),
    ]
}

/// Options for [`build_rs_file`] and [`build_cargo_bin`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct BuildOptions {
    /// Binary to build when a package has several.
    pub bin: Option<String>,
    /// Rust stack size in bytes, a multiple of 16 below 60 KB. When unset, a
    /// Cargo package's `[package.metadata.wasm86] stack-size` is used, else
    /// [`DEFAULT_STACK_SIZE`].
    pub stack_size: Option<u32>,
}

fn check_stack_size(size: u32) -> Result<u32, Error> {
    if size == 0 || size % 16 != 0 || size >= 60 * 1024 {
        return Err(Error::InvalidOption(format!(
            "stack size {size} must be a non-zero multiple of 16 below 61440"
        )));
    }
    Ok(size)
}

/// Reads `stack-size` from the `[package.metadata.wasm86]` table of a Cargo manifest.
pub fn manifest_stack_size(manifest: &Path) -> Result<Option<u32>, Error> {
    let text = std::fs::read_to_string(manifest).map_err(|e| io_err(manifest, e))?;
    let mut in_table = false;
    for line in text.lines().map(|l| l.split('#').next().unwrap_or("").trim()) {
        if line.starts_with('[') {
            in_table = line == "[package.metadata.wasm86]";
        } else if let Some((key, value)) = line.split_once('=').filter(|_| in_table) {
            if key.trim() == "stack-size" {
                let value = value.trim().replace('_', "");
                let size = value.parse().map_err(|_| {
                    Error::InvalidOption(format!("{}: bad stack-size `{value}`", manifest.display()))
                })?;
                return check_stack_size(size).map(Some);
            }
        }
    }
    Ok(None)
}

/// Errors produced while building, translating, or assembling a program.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Reading or writing a file failed.
    Io {
        /// The file or directory involved.
        path: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// An external tool could not be started.
    ToolNotFound {
        /// The command that was run.
        tool: PathBuf,
        /// The underlying error.
        source: std::io::Error,
    },
    /// An external tool ran and failed.
    ToolFailed {
        /// Short tool name (`rustc`, `cargo`, `nasm`).
        tool: &'static str,
        /// The tool's diagnostics.
        stderr: String,
    },
    /// The Rust toolchain has no standard library for [`TARGET`].
    MissingTarget,
    /// Cargo built successfully but no matching `.wasm` binary was produced.
    ArtifactNotFound(String),
    /// The WebAssembly module uses something the 8086 backend cannot express.
    Translate(String),
    /// A build option is out of range.
    InvalidOption(String),
    /// The assembled `.COM` image exceeds [`MAX_COM_SIZE`].
    TooLarge {
        /// Size of the assembled image in bytes.
        size: usize,
    },
    /// The assembled `.EXE` code segment exceeds [`MAX_EXE_CODE_SIZE`].
    CodeTooLarge {
        /// Size of the assembled `.EXE` code segment in bytes.
        size: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Error::ToolNotFound { tool, source } => {
                write!(f, "cannot run `{}`: {source}", tool.display())
            }
            Error::ToolFailed { tool, stderr } => write!(f, "{tool} failed:\n{stderr}"),
            Error::MissingTarget => write!(
                f,
                "the Rust toolchain lacks the {TARGET} target; install it with `rustup target add {TARGET}`"
            ),
            Error::ArtifactNotFound(msg) | Error::InvalidOption(msg) => f.write_str(msg),
            Error::Translate(msg) => f.write_str(msg),
            Error::TooLarge { size } => {
                write!(f, ".COM image is {size} bytes; DOS loads at most {MAX_COM_SIZE} bytes")
            }
            Error::CodeTooLarge { size } => {
                write!(f, ".EXE code segment is {size} bytes; 8086 near code segment holds at most {MAX_EXE_CODE_SIZE} bytes")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } | Error::ToolNotFound { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Output executable format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OutputFormat {
    /// Flat single-segment DOS `.COM` image (default).
    #[default]
    Com,
    /// Multi-segment DOS MZ `.EXE` image with separate code, init-data, and stack segments.
    Exe,
    /// ELKS Linux-8086 Minix `a.out` separate I&D executable (`CS` code, `DS=SS` data/stack, `ES` linear RAM).
    Elks,
}

/// Code generation options.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Options {
    /// Run the peephole optimizer over each function (default `true`).
    /// Turning it off helps bisect a suspected miscompile.
    pub peephole: bool,
    /// Output executable format (default [`OutputFormat::Com`]).
    pub format: OutputFormat,
    /// Emit per-access WebAssembly linear-memory bounds traps (default `true`).
    /// Disabling this shrinks generated code by ~30-45% and speeds up 8086 execution;
    /// real-mode `ES` still confines every load/store inside the 64 KB linear segment.
    pub mem_bounds: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { peephole: true, format: OutputFormat::Com, mem_bounds: true }
    }
}

/// Paths to the external tools the pipeline runs.
#[derive(Clone, Debug)]
pub struct Toolchain {
    /// The `nasm` assembler.
    pub nasm: PathBuf,
    /// The `cargo` build tool.
    pub cargo: PathBuf,
    /// The `rustc` compiler.
    pub rustc: PathBuf,
}

impl Toolchain {
    /// Finds the tools from the `NASM`, `CARGO` and `RUSTC` environment
    /// variables, then common install locations, then `PATH`.
    pub fn detect() -> Self {
        let home_cargo_bin = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo/bin"));
        let pick = |var: &str, name: &str, extra: &[PathBuf]| -> PathBuf {
            if let Some(p) = std::env::var_os(var) {
                return PathBuf::from(p);
            }
            extra.iter().find(|p| p.is_file()).cloned().unwrap_or_else(|| PathBuf::from(name))
        };
        let in_home = |name: &str| home_cargo_bin.iter().map(|d| d.join(name)).collect::<Vec<_>>();
        Toolchain {
            nasm: pick(
                "NASM",
                "nasm",
                &["/opt/homebrew/bin/nasm", "/usr/local/bin/nasm", "/usr/bin/nasm"].map(PathBuf::from),
            ),
            cargo: pick("CARGO", "cargo", &in_home("cargo")),
            rustc: pick("RUSTC", "rustc", &in_home("rustc")),
        }
    }
}

/// Translates a `wasm32v1-none` module into 8086 NASM source for a `.COM` or `.EXE` file.
pub fn translate(wasm_bytes: &[u8], options: &Options) -> Result<String, Error> {
    let module = wasm::parse(wasm_bytes).map_err(Error::Translate)?;
    codegen::translate(&module, options.peephole, options.format, options.mem_bounds)
        .map_err(Error::Translate)
}

/// Rewrites conditional branches in [`translate`] output whose targets turn out
/// to be within short-jump range, using the addresses from assembling it.
/// [`assemble`] does this itself; call it to see the code that gets assembled.
pub fn shorten_branches(asm_source: &str, tools: &Toolchain) -> Result<String, Error> {
    let tmp = TempDir::new("relax")?;
    let asm_path = tmp.path().join("in.asm");
    let bin_path = tmp.path().join("in.bin");
    let list_path = tmp.path().join("in.lst");
    let mut asm = asm_source.to_string();
    for _ in 0..4 {
        write_file(&asm_path, asm.as_bytes())?;
        let out = run(
            Command::new(&tools.nasm)
                .args(["-f", "bin", "-o"])
                .arg(&bin_path)
                .arg("-l")
                .arg(&list_path)
                .arg(&asm_path),
            &tools.nasm,
        )?;
        if !out.status.success() {
            return Err(tool_failed("nasm", &out));
        }
        let listing = std::fs::read_to_string(&list_path).map_err(|e| io_err(&list_path, e))?;
        let shorter = relax::relax(&asm, &listing, codegen::FUNC_MARKER);
        if shorter == asm {
            break;
        }
        asm = shorter;
    }
    Ok(asm)
}

/// Assembles NASM source into a DOS `.COM` or MZ `.EXE` file at `out_path`, returning its size.
pub fn assemble(asm_source: &str, out_path: &Path, tools: &Toolchain) -> Result<usize, Error> {
    let asm_source = shorten_branches(asm_source, tools)?;
    let tmp = TempDir::new("asm")?;
    let asm_path = tmp.path().join("out.asm");
    let list_path = tmp.path().join("out.lst");
    write_file(&asm_path, asm_source.as_bytes())?;
    create_parent(out_path)?;

    let out = run(
        Command::new(&tools.nasm)
            .args(["-f", "bin", "-o"])
            .arg(out_path)
            .arg("-l")
            .arg(&list_path)
            .arg(&asm_path),
        &tools.nasm,
    )?;
    if !out.status.success() {
        return Err(tool_failed("nasm", &out));
    }

    let size = std::fs::metadata(out_path).map_err(|e| io_err(out_path, e))?.len() as usize;
    let magic4 = std::fs::File::open(out_path)
        .ok()
        .and_then(|mut f| {
            let mut m = [0u8; 4];
            (f.read(&mut m).ok()? == 4).then_some(m)
        })
        .unwrap_or([0; 4]);
    let is_exe = magic4[0..2] == *b"MZ";
    let is_elks = magic4 == [0x01, 0x03, 0x30, 0x04] || magic4 == [0x01, 0x03, 0x20, 0x04];

    if is_exe || is_elks {
        let listing = std::fs::read_to_string(&list_path).map_err(|e| io_err(&list_path, e))?;
        let code_size = exe_code_size_from_listing(&listing).unwrap_or_else(|| size.saturating_sub(32));
        if code_size > MAX_EXE_CODE_SIZE {
            let _ = std::fs::remove_file(out_path);
            return Err(Error::CodeTooLarge { size: code_size });
        }
    } else if size > MAX_COM_SIZE {
        let _ = std::fs::remove_file(out_path);
        return Err(Error::TooLarge { size });
    }
    Ok(size)
}

/// Parses the maximum byte length across all code sections (`.text`, `.text0`..`.text3`,
/// `text0`..`text3`) from a NASM `-l` listing.
fn exe_code_size_from_listing(listing: &str) -> Option<usize> {
    let mut in_text = false;
    let mut cur_max: Option<usize> = None;
    let mut overall_max: Option<usize> = None;
    for line in listing.lines() {
        let mut it = line.split_whitespace();
        let Some(first) = it.next() else { continue };
        if first.parse::<usize>().is_err() {
            continue;
        }
        let Some(second) = it.next() else { continue };
        if second == "section" {
            if let Some(m) = cur_max.take() {
                overall_max = Some(overall_max.map_or(m, |o| o.max(m)));
            }
            let name = it.next().unwrap_or("");
            in_text = name == ".text" || name.starts_with(".text") || name.starts_with("text");
            continue;
        }
        if !in_text || second.len() != 8 {
            continue;
        }
        let Ok(addr) = usize::from_str_radix(second, 16) else { continue };
        let Some(bytes_tok) = it.next() else { continue };
        let len = if let Some(unit) = bytes_tok.strip_suffix("<rep") {
            let count = it
                .next()
                .and_then(|t| t.strip_suffix("h>"))
                .and_then(|h| usize::from_str_radix(h, 16).ok())
                .unwrap_or(0);
            (unit.len() / 2) * count
        } else {
            let hex = bytes_tok.trim_end_matches('-');
            if hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                hex.len() / 2
            } else {
                0
            }
        };
        let end = addr + len;
        cur_max = Some(cur_max.map_or(end, |m| m.max(end)));
    }
    if let Some(m) = cur_max {
        overall_max = Some(overall_max.map_or(m, |o| o.max(m)));
    }
    overall_max
}

/// Builds a single `#![no_std]` source file with `rustc` and returns the module.
///
/// `sdk_rlib` is passed as `--extern wasm86_sdk=...` so the file can
/// `use wasm86_sdk`.
pub fn build_rs_file(
    rs_path: &Path,
    sdk_rlib: Option<&Path>,
    options: &BuildOptions,
    tools: &Toolchain,
) -> Result<Vec<u8>, Error> {
    let stack_size = check_stack_size(options.stack_size.unwrap_or(DEFAULT_STACK_SIZE))?;
    let tmp = TempDir::new("rs")?;
    let out_wasm = tmp.path().join("out.wasm");

    let mut cmd = Command::new(&tools.rustc);
    cmd.args(["--edition=2021", "--crate-type=bin", "--target", TARGET]);
    for flag in ["opt-level=z", "lto=fat", "panic=abort", "codegen-units=1", "strip=symbols"]
        .map(String::from)
        .iter()
        .chain(&rustc_codegen_flags(stack_size))
    {
        cmd.arg("-C").arg(flag);
    }
    if let Some(rlib) = sdk_rlib {
        cmd.arg("--extern").arg(format!("wasm86_sdk={}", rlib.display()));
    }
    cmd.arg(rs_path).arg("-o").arg(&out_wasm);

    let out = run(&mut cmd, &tools.rustc)?;
    if !out.status.success() {
        return Err(tool_failed("rustc", &out));
    }
    std::fs::read(&out_wasm).map_err(|e| io_err(&out_wasm, e))
}

/// Builds a Cargo binary in release mode for [`TARGET`] and returns the path
/// and contents of the `.wasm` file.
///
/// The required codegen flags are appended to any `RUSTFLAGS` already set.
pub fn build_cargo_bin(
    manifest: &Path,
    options: &BuildOptions,
    tools: &Toolchain,
) -> Result<(PathBuf, Vec<u8>), Error> {
    let stack_size = match options.stack_size {
        Some(size) => check_stack_size(size)?,
        None => manifest_stack_size(manifest)?.unwrap_or(DEFAULT_STACK_SIZE),
    };
    let mut cmd = Command::new(&tools.cargo);
    cmd.args(["build", "--release", "--message-format=json-render-diagnostics", "--target", TARGET])
        .arg("--manifest-path")
        .arg(manifest);
    if let Some(bin) = &options.bin {
        cmd.args(["--bin", bin]);
    }
    let flags = rustc_codegen_flags(stack_size).map(|f| format!("-C {f}")).join(" ");
    let rustflags = match std::env::var("RUSTFLAGS") {
        Ok(prev) if !prev.trim().is_empty() => format!("{prev} {flags}"),
        _ => flags,
    };
    cmd.env("RUSTFLAGS", rustflags).env_remove("CARGO_ENCODED_RUSTFLAGS");

    let out = run(&mut cmd, &tools.cargo)?;
    if !out.status.success() {
        return Err(tool_failed("cargo", &out));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let wasm_files: Vec<PathBuf> = stdout
        .lines()
        .filter(|l| l.contains(r#""reason":"compiler-artifact""#))
        .filter_map(|l| json_string_field(l, "executable"))
        .filter(|p| p.ends_with(".wasm"))
        .map(PathBuf::from)
        .collect();
    let path = match wasm_files.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(Error::ArtifactNotFound(format!(
                "cargo produced no .wasm binary for {}",
                manifest.display()
            )))
        }
        _ => {
            return Err(Error::ArtifactNotFound(format!(
                "{} builds several binaries; choose one with --bin",
                manifest.display()
            )))
        }
    };
    let bytes = std::fs::read(&path).map_err(|e| io_err(&path, e))?;
    Ok((path, bytes))
}

/// Extracts a top-level string field from one line of Cargo's JSON output.
fn json_string_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let mut value = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                'n' => value.push('\n'),
                't' => value.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    value.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                other => value.push(other),
            },
            c => value.push(c),
        }
    }
    None
}

fn run(cmd: &mut Command, tool: &Path) -> Result<Output, Error> {
    cmd.output().map_err(|source| Error::ToolNotFound { tool: tool.to_path_buf(), source })
}

fn tool_failed(tool: &'static str, out: &Output) -> Error {
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if tool != "nasm" && stderr.contains("can't find crate for `core`") && stderr.contains(TARGET) {
        return Error::MissingTarget;
    }
    Error::ToolFailed { tool, stderr }
}

fn io_err(path: &Path, source: std::io::Error) -> Error {
    Error::Io { path: path.to_path_buf(), source }
}

fn create_parent(path: &Path) -> Result<(), Error> {
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => std::fs::create_dir_all(dir).map_err(|e| io_err(dir, e)),
        None => Ok(()),
    }
}

/// Writes `bytes` to `path`, creating parent directories.
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    create_parent(path)?;
    std::fs::write(path, bytes).map_err(|e| io_err(path, e))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<Self, Error> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wasm86-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| io_err(&dir, e))?;
        Ok(TempDir(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_field_extraction() {
        let line = r#"{"reason":"compiler-artifact","executable":"C:\\t\\a \"b\".wasm","x":1}"#;
        assert_eq!(json_string_field(line, "executable").as_deref(), Some(r#"C:\t\a "b".wasm"#));
        assert_eq!(json_string_field(r#"{"executable":null}"#, "executable"), None);
    }

    #[test]
    fn rejects_garbage_input() {
        assert!(matches!(translate(b"not wasm", &Options::default()), Err(Error::Translate(_))));
    }

    #[test]
    fn parses_exe_code_size_from_listing() {
        let lst = concat!(
            "     1                                  section .hdr start=0 vstart=0\n",
            "     2 00000000 4D5A                        db \"MZ\"\n",
            "     3                                  section .text follows=.hdr align=16 vstart=0\n",
            "     4 00000000 90<rep 101D0h>              times 66000 nop\n",
            "     5 000101D0 C3                          ret\n",
            "     6 000101D1 00<rep Fh>                  align 16, db 0\n",
            "     7                                  section .data follows=.text align=16 vstart=0\n",
            "     8 00000000 01020304                    db 1, 2, 3, 4\n",
        );
        assert_eq!(exe_code_size_from_listing(lst), Some(0x101E0));
    }

    #[test]
    fn rejects_oversized_exe_code_segment() {
        let asm = concat!(
            "BITS 16\nCPU 8086\n",
            "section .hdr start=0 vstart=0\n",
            "    db \"MZ\"\n",
            "    times 32-($-$$) db 0\n",
            "section .text follows=.hdr align=16 vstart=0\n",
            "    times 0x10000 nop\n",
            "    align 16, db 0\n",
            "section .data follows=.text align=16 vstart=0\n",
            "    db 1\n",
            "    align 16, db 0\n",
        );
        let tmp = TempDir::new("bigexe").unwrap();
        let out = tmp.path().join("big.exe");
        let err = assemble(asm, &out, &Toolchain::detect()).unwrap_err();
        assert!(matches!(err, Error::CodeTooLarge { size } if size == 0x10000), "{err}");
        assert!(!out.exists());
    }
}
