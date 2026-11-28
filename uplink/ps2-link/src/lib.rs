//! Host side of MON25, the serial monitor for the IBM PS/2 Model 25.
//!
//! Layers, bottom up: [`transport`] moves bytes, [`proto`] defines frames,
//! [`client`] offers the eight monitor primitives, and [`screen`] and [`dos`]
//! compose them into screen reads, key injection, file transfer, DOS
//! commands and raw disk access.

pub mod bootstrap;
pub mod client;
pub mod cp437;
pub mod dos;
pub mod elks;
pub mod keys;
pub mod mock;
pub mod proto;
pub mod screen;
pub mod transport;
pub mod util;

pub use client::{Client, Error, Options, Result};
pub use elks::{ElksExecResult, ElksSession, ElksStatus, ReadWrite, TelnetFilter};
pub use proto::{Info, Regs};
pub use transport::{SerialFd, Transport};
