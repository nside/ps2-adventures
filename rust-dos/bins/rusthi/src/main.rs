#![no_std]
#![no_main]

use wasm86_sdk::fixed::Fix16;
use wasm86_sdk::{entry, println, sys};

entry!(main);

fn count_primes_up_to_250() -> u32 {
    let mut composite = [false; 251];
    let mut p = 2usize;
    while p * p <= 250 {
        if !composite[p] {
            let mut m = p * p;
            while m <= 250 {
                composite[m] = true;
                m += p;
            }
        }
        p += 1;
    }
    let mut count = 0u32;
    let mut n = 2usize;
    while n <= 250 {
        if !composite[n] {
            count += 1;
        }
        n += 1;
    }
    count
}

fn fib64(n: u32) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        let next = a + b;
        a = b;
        b = next;
    }
    a
}

fn bios_date_str(buf: &mut [u8; 8]) -> &str {
    for (i, slot) in buf.iter_mut().enumerate() {
        let b = sys::peek_far8(0xF000, 0xFFF5 + i as u16);
        *slot = if (0x20..=0x7E).contains(&b) { b } else { b'?' };
    }
    core::str::from_utf8(buf).unwrap_or("????????")
}

fn main() {
    let (dos_maj, dos_min) = sys::dos_version();
    let ram_kb = sys::mem_kb();
    let model = sys::peek_far8(0xF000, 0xFFFE);
    let mut date_buf = [0u8; 8];
    let rom_date = bios_date_str(&mut date_buf);

    let primes = count_primes_up_to_250();
    let f50 = fib64(50);

    // Verify sin^2 + cos^2 == 1.0000 in Q16.16 fixed-point!
    let s = Fix16::sin_turn(24);
    let c = Fix16::cos_turn(24);
    let unit_norm = s * s + c * c;

    println!("=== #![no_std] Rust on IBM PS/2 Model 25 (8086) ===");
    println!("OS & RAM : PC-DOS {}.{:02}, {} KB conventional", dos_maj, dos_min, ram_kb);
    println!("ROM BIOS : {} (Model ID {:02X}h)", rom_date, model);
    println!("Primes   : {} primes <= 250", primes);
    println!("Fib(50)  : {} (64-bit integer math)", f50);
    println!("Fix16    : sin^2 + cos^2 = {} (ticks={})", unit_norm, sys::ticks());
}
