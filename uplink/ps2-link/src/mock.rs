//! An in-memory stand-in for the monitor, for protocol tests. It models the
//! framing, checksums, retry de-duplication, memory, ports and the BIOS
//! keyboard buffer. INT and CALL do not execute anything: they echo the
//! registers back so tests can check the plumbing.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::proto::*;
use crate::transport::Transport;

/// Faults a test can arm. Each fires once per unit and counts down.
#[derive(Default)]
pub struct Faults {
    /// Ignore this many attention bytes (no ready reply).
    pub ignore_attention: u32,
    /// Flip a bit in this many incoming frames before checking them.
    pub corrupt_requests: u32,
    /// Flip a bit in this many outgoing replies.
    pub corrupt_replies: u32,
    /// Execute this many commands but send no reply at all.
    pub drop_replies: u32,
    /// Answer BUSY to this many INT/CALL frames that carry the DOS flag.
    pub busy: u32,
}

pub struct Machine {
    pub memory: Vec<u8>,
    pub ports: HashMap<u16, VecDeque<u8>>,
    pub port_writes: Vec<(u16, u8)>,
    pub info: Info,
    pub faults: Faults,
    /// How many times each command code actually executed.
    pub executed: HashMap<u8, u32>,
    last: Option<(u8, u8, u8, Vec<u8>)>,
}

impl Machine {
    pub fn linear(seg: u16, off: u16) -> usize {
        (((seg as usize) << 4) + off as usize) & 0xF_FFFF
    }

    pub fn load(&mut self, seg: u16, off: u16, data: &[u8]) {
        for (i, &b) in data.iter().enumerate() {
            let a = Self::linear(seg, off.wrapping_add(i as u16));
            self.memory[a] = b;
        }
    }

    pub fn word(&self, seg: u16, off: u16) -> u16 {
        let a = Self::linear(seg, off);
        u16::from_le_bytes([self.memory[a], self.memory[a + 1]])
    }

    /// Keys waiting in the BIOS buffer, oldest first.
    pub fn typed(&self) -> Vec<(u8, u8)> {
        let mut head = self.word(0x40, 0x1A);
        let tail = self.word(0x40, 0x1C);
        let mut out = Vec::new();
        while head != tail {
            let a = Self::linear(0x40, head);
            out.push((self.memory[a], self.memory[a + 1]));
            head = if head + 2 >= 0x3E { 0x1E } else { head + 2 };
        }
        out
    }

    /// Simulates a program reading `n` keys.
    pub fn consume_keys(&mut self, n: usize) {
        for _ in 0..n {
            let head = self.word(0x40, 0x1A);
            if head == self.word(0x40, 0x1C) {
                break;
            }
            let next = if head + 2 >= 0x3E { 0x1E } else { head + 2 };
            self.load(0x40, 0x1A, &next.to_le_bytes());
        }
    }

    fn execute(&mut self, cmd: u8, p: &[u8]) -> (u8, Vec<u8>) {
        let word = |i: usize| u16::from_le_bytes([p[i], p[i + 1]]);
        *self.executed.entry(cmd).or_insert(0) += 1;
        match cmd {
            CMD_INFO => {
                self.info.idle_count = self.info.idle_count.wrapping_add(17);
                (ST_OK, self.info.to_bytes())
            }
            CMD_PEEK if p.len() == 6 && word(4) as usize <= MAX_TX => {
                let (off, seg, len) = (word(0), word(2), word(4));
                let data = (0..len)
                    .map(|i| self.memory[Self::linear(seg, off.wrapping_add(i))])
                    .collect();
                (ST_OK, data)
            }
            CMD_POKE if p.len() >= 4 => {
                self.load(word(2), word(0), &p[4..]);
                (ST_OK, vec![])
            }
            CMD_IN if p.len() == 3 && p[2] as usize <= MAX_IN => {
                let queue = self.ports.entry(word(0)).or_default();
                let data = (0..p[2]).map(|_| queue.pop_front().unwrap_or(0xFF)).collect();
                (ST_OK, data)
            }
            CMD_OUT if p.len() >= 2 => {
                let port = word(0);
                self.port_writes.extend(p[2..].iter().map(|&b| (port, b)));
                (ST_OK, vec![])
            }
            CMD_INT if p.len() >= 20 => (ST_OK, echo_regs(&p[2..20])),
            CMD_CALL if p.len() >= 24 => (ST_OK, echo_regs(&p[2..20])),
            CMD_KEYS => {
                let mut accepted = 0u8;
                for pair in p.as_chunks::<2>().0 {
                    let tail = self.word(0x40, 0x1C);
                    let next = if tail + 2 >= 0x3E { 0x1E } else { tail + 2 };
                    if next == self.word(0x40, 0x1A) {
                        break;
                    }
                    self.load(0x40, tail, pair);
                    self.load(0x40, 0x1C, &next.to_le_bytes());
                    accepted += 1;
                }
                (ST_OK, vec![accepted])
            }
            CMD_ABORT if p.is_empty() => (ST_OK, vec![]),
            _ => (ST_BAD_CMD, vec![]),
        }
    }

    /// One complete frame in, zero or one reply out.
    fn handle_frame(&mut self, frame: &mut [u8]) -> Option<Vec<u8>> {
        if self.faults.corrupt_requests > 0 {
            self.faults.corrupt_requests -= 1;
            let mid = frame.len() / 2;
            frame[mid] ^= 0x10;
        }
        let n = frame.len();
        let crc = u16::from_le_bytes([frame[n - 2], frame[n - 1]]);
        if crc16(&frame[..n - 2]) != crc {
            return Some(encode_reply(ST_BAD_FRAME, frame[1], &[]));
        }
        let (cmd, seq, payload) = (frame[0], frame[1], &frame[4..n - 2]);

        if matches!(cmd, CMD_INT | CMD_CALL)
            && payload.len() >= 2
            && payload[1] & FLAG_DOS != 0
            && self.faults.busy > 0
        {
            self.faults.busy -= 1;
            return Some(encode_reply(ST_BUSY, seq, &[]));
        }

        let replay = match &self.last {
            Some((c, s, st, data)) if *c == cmd && *s == seq && cmd >= CMD_POKE => {
                Some((*st, data.clone()))
            }
            _ => None,
        };
        let (status, data) = match replay {
            Some(cached) => cached,
            None => {
                let (status, data) = self.execute(cmd, payload);
                if status == ST_OK {
                    self.last = Some((cmd, seq, status, data.clone()));
                }
                (status, data)
            }
        };

        if self.faults.drop_replies > 0 {
            self.faults.drop_replies -= 1;
            return None;
        }
        let mut reply = encode_reply(status, seq, &data);
        if self.faults.corrupt_replies > 0 {
            self.faults.corrupt_replies -= 1;
            let mid = reply.len() / 2;
            reply[mid] ^= 0x04;
        }
        Some(reply)
    }
}

/// Request registers plus a FLAGS word with carry clear.
fn echo_regs(req: &[u8]) -> Vec<u8> {
    let mut out = req.to_vec();
    out.extend_from_slice(&[0x02, 0x02]);
    out
}

/// The transport end of the mock. Clone the handle to inspect the machine.
pub struct MockTransport {
    pub machine: Arc<Mutex<Machine>>,
    /// Bytes of a frame collected since the last attention byte, if any.
    frame: Option<Vec<u8>>,
    outbox: VecDeque<u8>,
}

impl MockTransport {
    pub fn new() -> MockTransport {
        let mut memory = vec![0u8; 0x10_0000];
        // An empty BIOS keyboard buffer.
        memory[0x41A..0x41E].copy_from_slice(&[0x1E, 0x00, 0x1E, 0x00]);
        let info = Info {
            version: (1, 0),
            resident: true,
            mon_seg: 0x0D93,
            scratch_off: 0x0AFE,
            scratch_len: 4608,
            dos_version: (3, 30),
            indos_off: 0x02CF,
            indos_seg: 0x022B,
            video_mode: 3,
            in_dos: 1,
            max_rx: MAX_RX as u16,
            max_tx: MAX_TX as u16,
            mon_end: 0x1CFE,
            idle_count: 0,
            divisor: 1,
        };
        MockTransport {
            machine: Arc::new(Mutex::new(Machine {
                memory,
                ports: HashMap::new(),
                port_writes: Vec::new(),
                info,
                faults: Faults::default(),
                executed: HashMap::new(),
                last: None,
            })),
            frame: None,
            outbox: VecDeque::new(),
        }
    }
}

impl Default for MockTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for MockTransport {
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        let mut machine = self.machine.lock().unwrap();
        for &b in data {
            match &mut self.frame {
                None => {
                    if b == ATTN {
                        if machine.faults.ignore_attention > 0 {
                            machine.faults.ignore_attention -= 1;
                        } else {
                            self.outbox.push_back(RDY);
                            self.frame = Some(Vec::new());
                        }
                    }
                }
                Some(buf) => {
                    buf.push(b);
                    if buf.len() >= 4 {
                        let len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
                        if len > MAX_RX {
                            self.frame = None;
                            self.outbox.extend(encode_reply(ST_BAD_FRAME, 0, &[]));
                        } else if buf.len() == len + 6 {
                            let mut frame = self.frame.take().unwrap();
                            if let Some(reply) = machine.handle_frame(&mut frame) {
                                self.outbox.extend(reply);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8], _timeout: Duration) -> io::Result<usize> {
        let n = buf.len().min(self.outbox.len());
        for slot in buf.iter_mut().take(n) {
            *slot = self.outbox.pop_front().unwrap();
        }
        Ok(n)
    }

    fn discard_input(&mut self) -> io::Result<()> {
        self.outbox.clear();
        // A receiver left mid-frame by a lost byte would have timed out by now.
        self.frame = None;
        Ok(())
    }
}
