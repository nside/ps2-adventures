//! Runtime for `#![no_std]` Rust programs compiled to 8086 DOS `.COM` files by
//! [`wasm86`](https://crates.io/crates/wasm86).
//!
//! Programs are ordinary `#![no_std]`, `#![no_main]` binaries built for
//! `wasm32v1-none`. The SDK supplies the entry point and panic handler
//! ([`entry!`]), console output ([`println!`]), and thin wrappers over DOS, BIOS
//! and PC hardware services. Each wrapper calls a host function in the
//! `wasm86` import module that the compiler implements in 8086 assembly; see
//! [`raw`] for the ABI.
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//!
//! use wasm86_sdk::{entry, println, dos};
//!
//! entry!(main);
//!
//! fn main() {
//!     let (major, minor) = dos::version();
//!     println!("Hello from Rust on DOS {major}.{minor:02}");
//! }
//! ```
//!
//! Floating point does not exist on the 8086 and is rejected by the compiler;
//! use [`fixed::Fix16`] instead.

#![no_std]

pub mod bios;
pub mod console;
pub mod crypto;
pub mod dos;
pub mod elks;
pub mod far;
pub mod fixed;
pub mod gfx;
pub mod heap;
pub mod io;
pub mod keyboard;
pub mod port;
pub mod process;
pub mod raw;
pub mod speaker;
pub mod video;

#[doc(hidden)]
pub use console::_print;

/// Declares the program entry point and a panic handler.
///
/// The panic handler switches back to 80x25 text mode, prints the panic
/// message, and exits with code 255.
///
/// ```ignore
/// # #![no_std]
/// # #![no_main]
/// wasm86_sdk::entry!(main);
///
/// fn main() {
///     wasm86_sdk::println!("hello");
/// }
/// ```
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[no_mangle]
        pub extern "C" fn _start() {
            let f: fn() = $main;
            f();
        }

        #[panic_handler]
        fn __wasm86_panic(info: &core::panic::PanicInfo) -> ! {
            $crate::video::enter_text_mode();
            $crate::println!("\n[PANIC] {}", info);
            $crate::process::exit(0xFF)
        }
    };
}

/// Prints to DOS standard output, like `std::print!`.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::_print(core::format_args!($($arg)*))
    };
}

/// Prints to DOS standard output with a trailing newline, like `std::println!`.
///
/// `\n` is written as CR LF, so output redirected to a file is a normal DOS
/// text file.
#[macro_export]
macro_rules! println {
    () => {
        $crate::print!("\n")
    };
    ($($arg:tt)*) => {
        $crate::_print(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}
