//! `ssh86` — 100% on-device `#![no_std]` SSH-2 client for Intel 8086 / ELKS Linux-8086.
//!
//! Implements RFC 4253 (Transport), RFC 8731 (`curve25519-sha256`), RFC 8709 (`ssh-ed25519`),
//! OpenSSH `chacha20-poly1305@openssh.com`, RFC 4252 (Userauth: password & `ssh-ed25519` publickey),
//! RFC 4254 (Connection channels: `exec` and interactive `pty-req` + `shell`), persistent TOFU host
//! key pinning (`/root/.ssh86.hosts`), and RFC 1035 DNS-over-TCP resolution.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod cli;
pub mod dns;
pub mod hosts;
pub mod proto;
