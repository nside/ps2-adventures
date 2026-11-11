//! Wire protocol shared with `src/vfd25.asm`.
//!
//! Request (PS/2 `VFD25` -> Host `ps2-vfd`):
//!   `0xA6 | 0x6A | cmd u8 | seq u8 | cyl u8 | head u8 | sec u8 | aux u8 | len u16 LE | payload[len] | crc16 LE`
//!
//! Reply (Host `ps2-vfd` -> PS/2 `VFD25`):
//!   `0x6A | status u8 | flags u8 | media_seq u8 | cyls u8 | heads u8 | spt u8 | drive_type u8 | len u16 LE | payload[len] | crc16 LE`
//!
//! Checksum is CRC-16/XMODEM (`poly = 0x1021, init = 0`) over all bytes after the
//! sync prefix (`0xA6 0x6A` for requests, `0x6A` for replies) up to the CRC field.

pub use ps2_link::proto::crc16;

pub const REQ_SYNC0: u8 = 0xA6;
pub const REQ_SYNC1: u8 = 0x6A;
pub const RSP_SYNC: u8 = 0x6A;

pub const VFD_INFO: u8 = 0x01;
pub const VFD_READ: u8 = 0x02;
pub const VFD_WRITE: u8 = 0x03;
pub const VFD_VERIFY: u8 = 0x04;
pub const VFD_FORMAT: u8 = 0x05;

pub const FL_MOUNTED: u8 = 0x01;
pub const FL_WP: u8 = 0x02;

/// Standard INT 13h floppy status codes.
pub const BIOS_OK: u8 = 0x00;
pub const BIOS_BAD_CMD: u8 = 0x01;
pub const BIOS_WRITE_PROTECT: u8 = 0x03;
pub const BIOS_SECTOR_NOT_FOUND: u8 = 0x04;
#[allow(dead_code)]
pub const BIOS_MEDIA_CHANGED: u8 = 0x06;
pub const BIOS_CRC_ERROR: u8 = 0x10;
pub const BIOS_NOT_READY: u8 = 0x80;

pub const SEC_SIZE: usize = 512;
pub const REQ_HDR_LEN: usize = 8;
pub const RSP_HDR_LEN: usize = 9;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfdRequest {
    pub cmd: u8,
    pub seq: u8,
    pub cyl: u8,
    pub head: u8,
    pub sec: u8,
    pub aux: u8,
    pub payload: Vec<u8>,
}

impl VfdRequest {
    #[allow(dead_code)]
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(REQ_HDR_LEN + self.payload.len());
        body.push(self.cmd);
        body.push(self.seq);
        body.push(self.cyl);
        body.push(self.head);
        body.push(self.sec);
        body.push(self.aux);
        body.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        body.extend_from_slice(&self.payload);
        let crc = crc16(&body);

        let mut frame = Vec::with_capacity(2 + body.len() + 2);
        frame.push(REQ_SYNC0);
        frame.push(REQ_SYNC1);
        frame.extend_from_slice(&body);
        frame.extend_from_slice(&crc.to_le_bytes());
        frame
    }

    /// Parses a request body after `REQ_SYNC0, REQ_SYNC1`:
    /// `hdr[8]` + `payload[len]` + `crc[2]`.
    pub fn decode_body(hdr: &[u8; REQ_HDR_LEN], payload_and_crc: &[u8]) -> Result<Self, &'static str> {
        let len = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
        if payload_and_crc.len() != len + 2 {
            return Err("short payload/crc");
        }
        let payload = &payload_and_crc[..len];
        let rx_crc = u16::from_le_bytes([payload_and_crc[len], payload_and_crc[len + 1]]);

        let mut check = Vec::with_capacity(REQ_HDR_LEN + len);
        check.extend_from_slice(hdr);
        check.extend_from_slice(payload);
        if crc16(&check) != rx_crc {
            return Err("request CRC mismatch");
        }

        Ok(VfdRequest {
            cmd: hdr[0],
            seq: hdr[1],
            cyl: hdr[2],
            head: hdr[3],
            sec: hdr[4],
            aux: hdr[5],
            payload: payload.to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfdReply {
    pub status: u8,
    pub flags: u8,
    pub media_seq: u8,
    pub cyls: u8,
    pub heads: u8,
    pub spt: u8,
    pub drive_type: u8,
    pub payload: Vec<u8>,
}

impl VfdReply {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(RSP_HDR_LEN + self.payload.len());
        body.push(self.status);
        body.push(self.flags);
        body.push(self.media_seq);
        body.push(self.cyls);
        body.push(self.heads);
        body.push(self.spt);
        body.push(self.drive_type);
        body.extend_from_slice(&(self.payload.len() as u16).to_le_bytes());
        body.extend_from_slice(&self.payload);
        let crc = crc16(&body);

        let mut out = Vec::with_capacity(1 + body.len() + 2);
        out.push(RSP_SYNC);
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    #[allow(dead_code)]
    pub fn decode(frame: &[u8]) -> Result<Self, &'static str> {
        if frame.len() < 1 + RSP_HDR_LEN + 2 {
            return Err("reply frame too short");
        }
        if frame[0] != RSP_SYNC {
            return Err("bad reply sync byte");
        }
        let hdr = &frame[1..1 + RSP_HDR_LEN];
        let len = u16::from_le_bytes([hdr[7], hdr[8]]) as usize;
        if frame.len() != 1 + RSP_HDR_LEN + len + 2 {
            return Err("reply length mismatch");
        }
        let body = &frame[1..1 + RSP_HDR_LEN + len];
        let crc_pos = 1 + RSP_HDR_LEN + len;
        let rx_crc = u16::from_le_bytes([frame[crc_pos], frame[crc_pos + 1]]);
        if crc16(body) != rx_crc {
            return Err("reply CRC mismatch");
        }
        Ok(VfdReply {
            status: hdr[0],
            flags: hdr[1],
            media_seq: hdr[2],
            cyls: hdr[3],
            heads: hdr[4],
            spt: hdr[5],
            drive_type: hdr[6],
            payload: frame[1 + RSP_HDR_LEN..crc_pos].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip_and_crc_check() {
        let req = VfdRequest {
            cmd: VFD_WRITE,
            seq: 0x42,
            cyl: 12,
            head: 1,
            sec: 9,
            aux: 0,
            payload: vec![0xE5; 512],
        };
        let mut wire = req.encode();
        assert_eq!(wire[0], REQ_SYNC0);
        assert_eq!(wire[1], REQ_SYNC1);
        let mut hdr = [0u8; REQ_HDR_LEN];
        hdr.copy_from_slice(&wire[2..2 + REQ_HDR_LEN]);
        let parsed = VfdRequest::decode_body(&hdr, &wire[2 + REQ_HDR_LEN..]).unwrap();
        assert_eq!(parsed, req);

        // Flip a payload bit -> CRC must reject
        wire[100] ^= 0x01;
        assert!(VfdRequest::decode_body(&hdr, &wire[2 + REQ_HDR_LEN..]).is_err());
    }

    #[test]
    fn reply_round_trip_and_crc_check() {
        let rsp = VfdReply {
            status: BIOS_OK,
            flags: FL_MOUNTED | FL_WP,
            media_seq: 7,
            cyls: 80,
            heads: 2,
            spt: 9,
            drive_type: 0x03,
            payload: (0..512).map(|i| (i & 0xFF) as u8).collect(),
        };
        let mut wire = rsp.encode();
        assert_eq!(VfdReply::decode(&wire).unwrap(), rsp);

        wire[15] ^= 0x80;
        assert!(VfdReply::decode(&wire).is_err());
    }
}
