//! Zero-allocation `#![no_std]` CLI argument parser for `ssh86`.
//!
//! Usage:
//! `ssh86 [-p PORT] [-i SEED_HEX] [--key-seed SEED_HEX] [--password PASS] [--hosts FILE] [-l USER] user@host [command...]`

use crate::dns::parse_u16;
use crate::hosts::{decode_hex32, DEFAULT_HOSTS_PATH};

/// Maximum lengths for fixed CLI buffers (kept compact for 64 KB 8086 RAM).
pub const MAX_USER_LEN: usize = 64;
pub const MAX_HOST_LEN: usize = 128;
pub const MAX_PASS_LEN: usize = 128;
pub const MAX_PATH_LEN: usize = 128;
pub const MAX_CMD_LEN: usize = 512;

/// Parsed CLI options for an `ssh86` invocation.
pub struct CliConfig {
    pub port: u16,
    pub user: [u8; MAX_USER_LEN],
    pub user_len: usize,
    pub host: [u8; MAX_HOST_LEN],
    pub host_len: usize,
    pub password: [u8; MAX_PASS_LEN],
    pub password_len: usize,
    pub has_password: bool,
    pub key_seed: [u8; 32],
    pub has_key_seed: bool,
    pub key_file: [u8; MAX_PATH_LEN],
    pub key_file_len: usize,
    pub hosts_path: [u8; MAX_PATH_LEN],
    pub hosts_path_len: usize,
    pub cmd: [u8; MAX_CMD_LEN],
    pub cmd_len: usize,
    pub kex_seed: [u8; 32],
    pub has_kex_seed: bool,
    pub show_help: bool,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl CliConfig {
    /// Creates default CLI options (port 22, `/root/.ssh86.hosts`).
    pub const fn new() -> Self {
        let mut hosts_path = [0u8; MAX_PATH_LEN];
        let mut i = 0;
        while i < DEFAULT_HOSTS_PATH.len() {
            hosts_path[i] = DEFAULT_HOSTS_PATH[i];
            i += 1;
        }
        Self {
            port: 22,
            user: [0; MAX_USER_LEN],
            user_len: 0,
            host: [0; MAX_HOST_LEN],
            host_len: 0,
            password: [0; MAX_PASS_LEN],
            password_len: 0,
            has_password: false,
            key_seed: [0; 32],
            has_key_seed: false,
            key_file: [0; MAX_PATH_LEN],
            key_file_len: 0,
            hosts_path,
            hosts_path_len: DEFAULT_HOSTS_PATH.len(),
            cmd: [0; MAX_CMD_LEN],
            cmd_len: 0,
            kex_seed: [0; 32],
            has_kex_seed: false,
            show_help: false,
        }
    }

    pub fn user(&self) -> &[u8] {
        &self.user[..self.user_len]
    }

    pub fn host(&self) -> &[u8] {
        &self.host[..self.host_len]
    }

    pub fn password(&self) -> Option<&[u8]> {
        self.has_password
            .then_some(&self.password[..self.password_len])
    }

    pub fn key_file(&self) -> Option<&[u8]> {
        (self.key_file_len > 0).then_some(&self.key_file[..self.key_file_len])
    }

    pub fn hosts_path(&self) -> &[u8] {
        &self.hosts_path[..self.hosts_path_len]
    }

    pub fn command(&self) -> Option<&[u8]> {
        (self.cmd_len > 0).then_some(&self.cmd[..self.cmd_len])
    }

    pub fn set_user(&mut self, u: &[u8]) {
        let n = u.len().min(MAX_USER_LEN);
        self.user[..n].copy_from_slice(&u[..n]);
        self.user_len = n;
    }

    pub fn set_password(&mut self, p: &[u8]) {
        let n = p.len().min(MAX_PASS_LEN);
        self.password[..n].copy_from_slice(&p[..n]);
        self.password_len = n;
        self.has_password = true;
    }
}

/// CLI parsing error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliError {
    MissingValue,
    InvalidPort,
    InvalidHexSeed,
    UnknownOption,
    MissingHost,
    InvalidTarget,
}

impl CliError {
    pub fn message(self) -> &'static [u8] {
        match self {
            Self::MissingValue => b"ssh86: option requires an argument\n",
            Self::InvalidPort => b"ssh86: invalid port number\n",
            Self::InvalidHexSeed => b"ssh86: invalid 64-char hex seed\n",
            Self::UnknownOption => b"ssh86: unknown option (use -h for help)\n",
            Self::MissingHost => b"ssh86: missing user@host destination\n",
            Self::InvalidTarget => b"ssh86: invalid user@host destination\n",
        }
    }
}

/// Stateful incremental argument parser (avoids collecting argv into an array).
pub struct CliParser {
    expect: ExpectArg,
    got_target: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpectArg {
    None,
    Port,
    Identity,
    KeySeedHex,
    Password,
    Hosts,
    User,
    KexSeed,
}

impl Default for CliParser {
    fn default() -> Self {
        Self::new()
    }
}

impl CliParser {
    pub const fn new() -> Self {
        Self {
            expect: ExpectArg::None,
            got_target: false,
        }
    }

    /// Feeds one argv token (starting at `argv[1]`) into `cfg`.
    #[inline(never)]
    pub fn feed(&mut self, arg: &[u8], cfg: &mut CliConfig) -> Result<(), CliError> {
        if self.got_target {
            if cfg.cmd_len > 0 && cfg.cmd_len < MAX_CMD_LEN {
                cfg.cmd[cfg.cmd_len] = b' ';
                cfg.cmd_len += 1;
            }
            let avail = MAX_CMD_LEN.saturating_sub(cfg.cmd_len);
            let n = arg.len().min(avail);
            cfg.cmd[cfg.cmd_len..cfg.cmd_len + n].copy_from_slice(&arg[..n]);
            cfg.cmd_len += n;
            return Ok(());
        }

        match self.expect {
            ExpectArg::Port => {
                self.expect = ExpectArg::None;
                let p = parse_u16(arg).ok_or(CliError::InvalidPort)?;
                if p == 0 {
                    return Err(CliError::InvalidPort);
                }
                cfg.port = p;
                return Ok(());
            }
            ExpectArg::Identity => {
                self.expect = ExpectArg::None;
                if let Some(seed) = decode_hex32(arg) {
                    cfg.key_seed = seed;
                    cfg.has_key_seed = true;
                } else {
                    let n = arg.len().min(MAX_PATH_LEN);
                    cfg.key_file[..n].copy_from_slice(&arg[..n]);
                    cfg.key_file_len = n;
                }
                return Ok(());
            }
            ExpectArg::KeySeedHex => {
                self.expect = ExpectArg::None;
                cfg.key_seed = decode_hex32(arg).ok_or(CliError::InvalidHexSeed)?;
                cfg.has_key_seed = true;
                return Ok(());
            }
            ExpectArg::Password => {
                self.expect = ExpectArg::None;
                cfg.set_password(arg);
                return Ok(());
            }
            ExpectArg::Hosts => {
                self.expect = ExpectArg::None;
                let n = arg.len().min(MAX_PATH_LEN);
                cfg.hosts_path[..n].copy_from_slice(&arg[..n]);
                cfg.hosts_path_len = n;
                return Ok(());
            }
            ExpectArg::User => {
                self.expect = ExpectArg::None;
                cfg.set_user(arg);
                return Ok(());
            }
            ExpectArg::KexSeed => {
                self.expect = ExpectArg::None;
                cfg.kex_seed = decode_hex32(arg).ok_or(CliError::InvalidHexSeed)?;
                cfg.has_kex_seed = true;
                return Ok(());
            }
            ExpectArg::None => {}
        }

        if arg == b"-h" || arg == b"--help" {
            cfg.show_help = true;
            return Ok(());
        }
        if arg == b"-p" || arg == b"--port" {
            self.expect = ExpectArg::Port;
            return Ok(());
        }
        if arg == b"-i" {
            self.expect = ExpectArg::Identity;
            return Ok(());
        }
        if arg == b"--key-seed" {
            self.expect = ExpectArg::KeySeedHex;
            return Ok(());
        }
        if arg == b"--password" {
            self.expect = ExpectArg::Password;
            return Ok(());
        }
        if arg == b"--hosts" {
            self.expect = ExpectArg::Hosts;
            return Ok(());
        }
        if arg == b"-l" {
            self.expect = ExpectArg::User;
            return Ok(());
        }
        if arg == b"--seed" {
            self.expect = ExpectArg::KexSeed;
            return Ok(());
        }
        if arg.starts_with(b"-") {
            return Err(CliError::UnknownOption);
        }

        // Parse `user@host` or bare `host` (if `-l` or fallback user is used).
        let mut at_pos = None;
        for (idx, &b) in arg.iter().enumerate() {
            if b == b'@' {
                at_pos = Some(idx);
            }
        }
        let host_slice = if let Some(at) = at_pos {
            if at == 0 || at + 1 >= arg.len() {
                return Err(CliError::InvalidTarget);
            }
            cfg.set_user(&arg[..at]);
            &arg[at + 1..]
        } else {
            if arg.is_empty() {
                return Err(CliError::InvalidTarget);
            }
            arg
        };

        let hlen = host_slice.len().min(MAX_HOST_LEN);
        cfg.host[..hlen].copy_from_slice(&host_slice[..hlen]);
        cfg.host_len = hlen;
        self.got_target = true;
        Ok(())
    }

    /// Finalizes parsing after all arguments have been fed.
    pub fn finish(&self, cfg: &CliConfig) -> Result<(), CliError> {
        if cfg.show_help {
            return Ok(());
        }
        if self.expect != ExpectArg::None {
            return Err(CliError::MissingValue);
        }
        if !self.got_target || cfg.host_len == 0 {
            return Err(CliError::MissingHost);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parse_exec_and_flags_after_target() {
        let mut cfg = CliConfig::new();
        let mut p = CliParser::new();
        let args: &[&[u8]] = &[
            b"-p",
            b"2222",
            b"--password",
            b"secret",
            b"--hosts",
            b"/tmp/hosts",
            b"alice@10.0.2.2",
            b"ls",
            b"-la",
            b"/etc",
        ];
        for a in args {
            p.feed(a, &mut cfg).unwrap();
        }
        p.finish(&cfg).unwrap();
        assert_eq!(cfg.port, 2222);
        assert_eq!(cfg.user(), b"alice");
        assert_eq!(cfg.host(), b"10.0.2.2");
        assert_eq!(cfg.password(), Some(&b"secret"[..]));
        assert_eq!(cfg.hosts_path(), b"/tmp/hosts");
        assert_eq!(cfg.command(), Some(&b"ls -la /etc"[..]));
    }

    #[test]
    fn test_cli_parse_key_seed_hex() {
        let mut cfg = CliConfig::new();
        let mut p = CliParser::new();
        let seed_hex = b"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        for a in [b"-i".as_slice(), seed_hex.as_slice(), b"root@host.test"] {
            p.feed(a, &mut cfg).unwrap();
        }
        p.finish(&cfg).unwrap();
        assert!(cfg.has_key_seed);
        assert_eq!(cfg.key_seed[0], 0x9d);
        assert_eq!(cfg.key_seed[31], 0x60);
        assert_eq!(cfg.command(), None);
    }
}
