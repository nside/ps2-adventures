//! Pure `#![no_std]` library core for `chat86` — OpenAI-compatible JSON request builder,
//! HTTP/1.1 streaming chunked & SSE parser, DNS-over-TCP, and rolling conversation history.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod api;
