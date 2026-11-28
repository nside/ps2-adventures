# tls86

Zero-dependency, zero-`alloc` `#![no_std]` Rust **TLS 1.3 client**, **RFC 8032 Ed25519 + SHA-512**, and **streaming gzip/DEFLATE** library engineered to run natively on a 16-bit Intel 8086 (640 KB RAM) as well as constrained microcontrollers.

## What's Included

- **TLS 1.3 (`tls86::tls13`):** RFC 8446 client handshake (`TLS_CHACHA20_POLY1305_SHA256`, `X25519`, SNI, RFC 8449 `record_size_limit`) over any `ByteStream`, with streaming record encryption/decryption and leaf X.509 CN + SHA-256 fingerprint extraction.
- **Crypto Primitives:**
  - `tls86::x25519` — RFC 7748 X25519 Diffie-Hellman.
  - `tls86::chacha` — RFC 8439 ChaCha20-Poly1305 AEAD (one-shot and streaming) + raw `chacha20_block`.
  - `tls86::sha256` — FIPS 180-4 SHA-256, HMAC-SHA256, and RFC 5869 HKDF.
  - `tls86::ed25519` — RFC 8032 Ed25519 key derivation, signing, and signature verification + RFC 6234 SHA-512.
- **Streaming Gzip/DEFLATE (`tls86::gzip`):** RFC 1952/1951 streaming decompressor with a pluggable `RingWindow` trait (allowing the 32 KB sliding window to live in stack, static RAM, or segmented far memory such as ELKS `SYS_fmemalloc`).
- **8086 Assembly Acceleration (`features = ["asm-crypto"]`):** On `wasm32` targets compiled by `wasm86`, delegates `sha256_compress`, `chacha20_block`, and `x25519_gf_mul` to hand-tuned pure-8086 assembly intrinsics (**8.56× faster** on 8086).

## Security Model & Limitations

> **Read before using in production:**
> - **Certificate validation:** `Tls13Client` extracts the peer's leaf X.509 Subject CN and SHA-256 DER fingerprint for **Trust-On-First-Use (TOFU) or explicit certificate pinning** (for example, `/root/.web86.pins` in `web86`). It does **not** perform full WebPKI X.509 chain validation, RSA/ECDSA certificate signature verification, or CRL/OCSP checking.
> - **Cipher suite & key exchange:** Supports `TLS_CHACHA20_POLY1305_SHA256` with `X25519` only; HelloRetryRequest is rejected cleanly.
> - **Entropy:** Callers must supply a fresh 32-byte seed to `Tls13Client::handshake`.

## License

Dual-licensed under [Apache-2.0](https://github.com/nside/ps2-adventures/blob/main/wasm86/LICENSE-APACHE) or [MIT](https://github.com/nside/ps2-adventures/blob/main/wasm86/LICENSE-MIT), at your option.
