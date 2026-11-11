#![no_std]
#![no_main]

//! The smallest useful program: print a line and wait for a key.

use wasm86_sdk::{dos, entry, keyboard, println};

entry!(main);

fn main() {
    let (major, minor) = dos::version();
    println!("Hello from Rust on DOS {major}.{minor:02}!");
    println!("Press any key...");
    keyboard::wait();
}
