//! Wire format shared with `src/mon25.asm`. Keep the two in step.

pub const ATTN: u8 = 0xA5;
pub const RDY: u8 = 0x5A;
pub const SYNC: u8 = 0x55;

/// Largest host-to-PS/2 payload. The PS/2 receives with interrupts off, and
/// 512 bytes at 115,200 baud is just under one 55 ms timer tick.
pub const MAX_RX: usize = 512;
/// Largest PS/2-to-host payload.
pub const MAX_TX: usize = 4096;
/// Largest reply to an IN command.
pub const MAX_IN: usize = 64;

pub const CMD_INFO: u8 = 1;
pub const CMD_PEEK: u8 = 2;
pub const CMD_POKE: u8 = 3;
pub const CMD_IN: u8 = 4;
pub const CMD_OUT: u8 = 5;
pub const CMD_INT: u8 = 6;
pub const CMD_CALL: u8 = 7;
pub const CMD_KEYS: u8 = 8;
pub const CMD_ABORT: u8 = 9;

pub const ST_OK: u8 = 0;
pub const ST_BAD_FRAME: u8 = 1;
pub const ST_BAD_CMD: u8 = 2;
pub const ST_BUSY: u8 = 3;

/// INT/CALL flag: the call enters DOS, so run it only when DOS allows.
pub const FLAG_DOS: u8 = 0x01;

/// CRC-16/XMODEM: polynomial 0x1021, initial value 0, no reflection.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 { (crc << 1) ^ 0x1021 } else { crc << 1 };
        }
    }
    crc
}

/// `cmd | seq | len | payload | crc`, without the attention byte.
pub fn encode_request(cmd: u8, seq: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= MAX_RX, "request payload too large");
    let mut f = Vec::with_capacity(payload.len() + 6);
    f.push(cmd);
    f.push(seq);
    f.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    f.extend_from_slice(payload);
    let crc = crc16(&f);
    f.extend_from_slice(&crc.to_le_bytes());
    f
}

/// `0x55 | status | seq | len | payload | crc`.
pub fn encode_reply(status: u8, seq: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![status, seq];
    f.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    f.extend_from_slice(payload);
    let crc = crc16(&f);
    f.extend_from_slice(&crc.to_le_bytes());
    f.insert(0, SYNC);
    f
}

/// 8086 register set passed to and returned from INT and CALL.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Regs {
    pub ax: u16,
    pub bx: u16,
    pub cx: u16,
    pub dx: u16,
    pub si: u16,
    pub di: u16,
    pub bp: u16,
    pub ds: u16,
    pub es: u16,
    /// Only meaningful in replies.
    pub flags: u16,
}

impl Regs {
    pub fn carry(&self) -> bool {
        self.flags & 0x0001 != 0
    }
    pub fn zero(&self) -> bool {
        self.flags & 0x0040 != 0
    }
    pub fn al(&self) -> u8 {
        self.ax as u8
    }
    pub fn ah(&self) -> u8 {
        (self.ax >> 8) as u8
    }

    /// The nine request registers, 18 bytes.
    pub fn to_request(&self) -> [u8; 18] {
        let mut out = [0u8; 18];
        let words = [
            self.ax, self.bx, self.cx, self.dx, self.si, self.di, self.bp, self.ds, self.es,
        ];
        for (i, w) in words.iter().enumerate() {
            out[i * 2..i * 2 + 2].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Ten reply words: the nine registers then FLAGS.
    pub fn from_reply(b: &[u8]) -> Option<Regs> {
        if b.len() < 20 {
            return None;
        }
        let w = |i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
        Some(Regs {
            ax: w(0),
            bx: w(1),
            cx: w(2),
            dx: w(3),
            si: w(4),
            di: w(5),
            bp: w(6),
            ds: w(7),
            es: w(8),
            flags: w(9),
        })
    }
}

/// What the monitor reports about itself and the machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub version: (u8, u8),
    /// `false` = foreground program, `true` = resident (answers under DOS).
    pub resident: bool,
    pub mon_seg: u16,
    pub scratch_off: u16,
    pub scratch_len: u16,
    pub dos_version: (u8, u8),
    pub indos_off: u16,
    pub indos_seg: u16,
    pub video_mode: u8,
    pub in_dos: u8,
    pub max_rx: u16,
    pub max_tx: u16,
    /// Offset just past the monitor image in `mon_seg`.
    pub mon_end: u16,
    /// Bumped on every DOS idle call; advancing means DOS waits for console input.
    pub idle_count: u16,
    pub divisor: u16,
}

pub const INFO_LEN: usize = 28;

impl Info {
    pub fn parse(b: &[u8]) -> Option<Info> {
        if b.len() < INFO_LEN {
            return None;
        }
        let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Some(Info {
            version: (b[0], b[1]),
            resident: b[2] != 0,
            mon_seg: w(4),
            scratch_off: w(6),
            scratch_len: w(8),
            dos_version: (b[10], b[11]),
            indos_off: w(12),
            indos_seg: w(14),
            video_mode: b[16],
            in_dos: b[17],
            max_rx: w(18),
            max_tx: w(20),
            mon_end: w(22),
            idle_count: w(24),
            divisor: w(26),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![self.version.0, self.version.1, self.resident as u8, 0];
        for w in [self.mon_seg, self.scratch_off, self.scratch_len] {
            b.extend_from_slice(&w.to_le_bytes());
        }
        b.push(self.dos_version.0);
        b.push(self.dos_version.1);
        b.extend_from_slice(&self.indos_off.to_le_bytes());
        b.extend_from_slice(&self.indos_seg.to_le_bytes());
        b.push(self.video_mode);
        b.push(self.in_dos);
        for w in [self.max_rx, self.max_tx, self.mon_end, self.idle_count, self.divisor] {
            b.extend_from_slice(&w.to_le_bytes());
        }
        b
    }

    pub fn baud(&self) -> u32 {
        115_200 / self.divisor.max(1) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_xmodem_check_value() {
        assert_eq!(crc16(b"123456789"), 0x31C3);
    }

    #[test]
    fn info_round_trips() {
        let info = Info {
            version: (1, 0),
            resident: true,
            mon_seg: 0x0C12,
            scratch_off: 0x0900,
            scratch_len: 4608,
            dos_version: (3, 30),
            indos_off: 0x02CF,
            indos_seg: 0x00B5,
            video_mode: 3,
            in_dos: 1,
            max_rx: 512,
            max_tx: 4096,
            mon_end: 0x1B00,
            idle_count: 77,
            divisor: 1,
        };
        assert_eq!(Info::parse(&info.to_bytes()).unwrap(), info);
        assert_eq!(info.to_bytes().len(), INFO_LEN);
    }

    #[test]
    fn regs_layout() {
        let r = Regs { ax: 0x1234, es: 0xB800, ..Default::default() };
        let b = r.to_request();
        assert_eq!(&b[0..2], &[0x34, 0x12]);
        assert_eq!(&b[16..18], &[0x00, 0xB8]);
    }
}
