#![no_std]

#[cfg(test)]
extern crate std;

pub mod chacha;
pub mod ed25519;
pub mod gzip;
pub mod sha256;
pub mod tls13;
pub mod x25519;

pub use gzip::{ArrayWindow, FeedResult, GzipDecoder, GzipError, RingWindow};
pub use tls13::{ByteStream, Tls13Client, TlsError};

#[cfg(test)]
mod tests_crypto_gzip;
#[cfg(test)]
mod tests_live_tls13;
