// Host reference for rust-dos/bins/selftest: `rustc -O tools/selftest-host.rs`.
#[path = "../rust-dos/bins/selftest/src/checks.rs"]
mod checks;

fn main() {
    checks::run(|name, hash| println!("{name}: {hash:016x}"));
}
