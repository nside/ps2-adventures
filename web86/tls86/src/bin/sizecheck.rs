//! Minimal `#![no_std]` entry point for measuring linked `wasm32v1-none` code size of `tls86`.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

use tls86::{ByteStream, GzipDecoder, RingWindow, Tls13Client};

struct DummyStream(u8);

impl ByteStream for DummyStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        for b in buf.iter_mut() {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), i32> {
        for &b in buf {
            self.0 ^= b;
        }
        Ok(())
    }
}

struct DummyWindow(u8);

impl RingWindow for DummyWindow {
    fn get(&self, idx: usize) -> u8 {
        self.0.wrapping_add(idx as u8)
    }

    fn set(&mut self, _idx: usize, v: u8) {
        self.0 ^= v;
    }
}

fn run_all(seed_byte: u8) -> u32 {
    let mut seed = [0u8; 32];
    seed[0] = seed_byte;
    let mut acc = 0u32;

    let mut tls = Tls13Client::new_unconnected(DummyStream(seed_byte));
    if tls.handshake_in_place("example.com", seed).is_ok() {
        let _ = tls.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n");
        let mut gzip = GzipDecoder::new(DummyWindow(0));
        let mut out = [0u8; 64];
        if let Ok(n) = gzip.read(&mut tls, &mut out) {
            acc ^= n as u32 ^ out[0] as u32;
        }
        acc ^= tls.cert_sha256[0] as u32 ^ tls.cert_cn_len as u32;
        let _ = tls.close();
    }
    acc
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn _start() {
    let r = run_all(42);
    core::hint::black_box(r);
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let _ = run_all(42);
}
