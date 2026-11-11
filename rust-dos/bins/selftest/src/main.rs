#![no_std]
#![no_main]

//! Compiler self-test: prints one hash per group of integer operations.
//! `tools/selftest-host.rs` prints the reference values from the same checks.

use wasm86_sdk::{entry, println};

mod checks;

entry!(main);

fn main() {
    checks::run(|name, hash| println!("{name}: {hash:016x}"));
}
