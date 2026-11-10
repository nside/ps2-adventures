//! Assembles the 8086 helper routines in `helpers/` with NASM so the library
//! can embed them. Set $NASM to override the assembler path.
use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let nasm = env::var("NASM").unwrap_or_else(|_| {
        ["/opt/homebrew/bin/nasm", "/usr/local/bin/nasm", "/usr/bin/nasm"]
            .iter()
            .find(|p| fs::metadata(p).is_ok())
            .map(|p| p.to_string())
            .unwrap_or_else(|| "nasm".to_string())
    });
    println!("cargo:rerun-if-env-changed=NASM");
    println!("cargo:rerun-if-changed=helpers");
    for entry in fs::read_dir("helpers").expect("helpers directory") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("asm") {
            continue;
        }
        println!("cargo:rerun-if-changed={}", path.display());
        let stem = path.file_stem().unwrap().to_str().unwrap();
        let bin = out.join(format!("{stem}.bin"));
        let status = Command::new(&nasm)
            .args(["-f", "bin", "-o"])
            .arg(&bin)
            .arg(&path)
            .status()
            .unwrap_or_else(|e| panic!("could not run {nasm}: {e}"));
        assert!(status.success(), "nasm failed on {}", path.display());
    }
}
