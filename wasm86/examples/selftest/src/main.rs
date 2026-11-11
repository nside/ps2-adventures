#![no_std]
#![no_main]

//! Compiler self-test: prints one hash per group of integer operations.
//! The `emulated_selftest` integration test compares them with the same
//! checks run natively.

use wasm86_sdk::{entry, println};

mod checks;

entry!(main);

fn main() {
    checks::run(|name, hash| println!("{name}: {hash:016x}"));
}
