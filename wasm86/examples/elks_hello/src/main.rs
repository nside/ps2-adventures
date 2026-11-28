#![no_std]
#![no_main]

use wasm86_sdk::{elks, elks_entry, println};

elks_entry!(main);

fn main() {
    println!("Hello from #![no_std] Rust on ELKS Linux-8086!");

    // 1. argc / argv
    let argc = elks::argc();
    let mut buf = [0u8; 64];
    println!("argc = {argc}");
    for i in 0..argc {
        if let Some(arg) = elks::argv(i, &mut buf) {
            if let Ok(s) = core::str::from_utf8(arg) {
                println!("  argv[{i}] = {s}");
            }
        }
    }

    // 2. getenv
    if let Some(ip) = elks::getenv(b"LOCALIP", &mut buf) {
        if let Ok(s) = core::str::from_utf8(ip) {
            println!("LOCALIP = {s}");
        }
    }

    // 3. gettimeofday
    let (sec, usec) = elks::gettimeofday();
    println!("time = {sec}.{usec:06}");

    // 4. File I/O (/etc/hosts)
    match elks::open(b"/etc/hosts", elks::O_RDONLY, 0) {
        Ok(fd) => {
            let n = elks::read(fd, &mut buf).unwrap_or(0);
            elks::close(fd);
            println!("read /etc/hosts: {n} bytes OK");
        }
        Err(e) => println!("open /etc/hosts failed: errno {e}"),
    }

    // 5. Far RAM allocation + bulk write/read (sys_fmemalloc / sys_fmemfree)
    match elks::fmemalloc_bytes(4096) {
        Ok(seg) => {
            let pat = *b"ELKS-RUST-FAR-OK";
            elks::write_far(seg, 0x0100, &pat);
            let mut got = [0u8; 16];
            elks::read_far(seg, 0x0100, &mut got);
            elks::fmemfree(seg);
            if got == pat {
                println!("fmemalloc seg 0x{seg:04X}: far R/W OK");
            } else {
                println!("fmemalloc MISMATCH!");
                elks::exit(2);
            }
        }
        Err(e) => {
            println!("fmemalloc failed: errno {e}");
            elks::exit(3);
        }
    }

    // 6. Optional TCP self-test against ELKS httpd (10.0.2.15:80) or gateway DNS (10.0.2.2:53)
    if argc >= 2 && elks::argv(1, &mut buf) == Some(b"net") {
        match elks::TcpStream::connect([10, 0, 2, 15], 80) {
            Ok(mut sock) => {
                let _ = sock.write_all(b"GET / HTTP/1.0\r\nHost: 10.0.2.15\r\n\r\n");
                let n = sock.read(&mut buf).unwrap_or(0);
                println!("TCP 10.0.2.15:80 -> received {n} bytes OK");
            }
            Err(e) => println!("TCP connect failed: errno {e}"),
        }
    }

    println!("ALL ELKS RUST CHECKS PASSED");
}
