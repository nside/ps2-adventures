//! RFC 1055 Serial Line IP (SLIP) framing encoder and streaming decoder.

/// Frame end marker (`0xC0`).
pub const END: u8 = 0xC0;
/// Escape marker (`0xDB`).
pub const ESC: u8 = 0xDB;
/// Escaped `END` byte (`0xDC`).
pub const ESC_END: u8 = 0xDC;
/// Escaped `ESC` byte (`0xDD`).
pub const ESC_ESC: u8 = 0xDD;

/// Default maximum decoded SLIP frame size in bytes.
pub const DEFAULT_MAX_FRAME_LEN: usize = 2048;

/// Encodes `packet` into RFC 1055 SLIP framing, appending to `out`.
///
/// Emits a leading `END` byte (per RFC 1055 recommendation to flush any line
/// noise prior to the packet), the escaped payload, and a trailing `END` byte.
pub fn encode_into(packet: &[u8], out: &mut Vec<u8>) {
    out.reserve(packet.len() + 16);
    out.push(END);
    for &b in packet {
        match b {
            END => {
                out.push(ESC);
                out.push(ESC_END);
            }
            ESC => {
                out.push(ESC);
                out.push(ESC_ESC);
            }
            other => out.push(other),
        }
    }
    out.push(END);
}

/// Encodes `packet` into a newly allocated RFC 1055 SLIP frame.
pub fn encode(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 16);
    encode_into(packet, &mut out);
    out
}

/// Streaming RFC 1055 SLIP decoder.
///
/// Tolerates leading/repeated `END` bytes (empty frames are silently ignored),
/// drops oversized frames (`> max_frame_len`) cleanly without losing framing
/// synchronization, and handles truncated or non-standard escape sequences
/// gracefully.
#[derive(Debug, Clone)]
pub struct SlipDecoder {
    buf: Vec<u8>,
    max_frame_len: usize,
    escaped: bool,
    oversized: bool,
    pub frames_ok: u64,
    pub oversized_drops: u64,
    pub bad_escapes: u64,
}

impl Default for SlipDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAME_LEN)
    }
}

impl SlipDecoder {
    pub fn new(max_frame_len: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_frame_len.min(2048)),
            max_frame_len,
            escaped: false,
            oversized: false,
            frames_ok: 0,
            oversized_drops: 0,
            bad_escapes: 0,
        }
    }

    /// Feeds a single byte into the decoder, returning a complete packet when
    /// a non-empty valid frame ends.
    pub fn push_byte(&mut self, byte: u8) -> Option<Vec<u8>> {
        if byte == END {
            if self.oversized {
                self.oversized = false;
                self.escaped = false;
                self.buf.clear();
                self.oversized_drops += 1;
                return None;
            }
            if self.escaped {
                // Truncated escape sequence terminated by END: drop corrupt frame.
                self.escaped = false;
                self.buf.clear();
                self.bad_escapes += 1;
                return None;
            }
            if self.buf.is_empty() {
                return None;
            }
            self.frames_ok += 1;
            let frame = std::mem::replace(
                &mut self.buf,
                Vec::with_capacity(self.max_frame_len.min(2048)),
            );
            return Some(frame);
        }

        if self.oversized {
            return None;
        }

        if self.escaped {
            self.escaped = false;
            let decoded = match byte {
                ESC_END => END,
                ESC_ESC => ESC,
                other => {
                    // RFC 1055 section 4: on protocol violation, pass byte through
                    // and let higher-layer checksums validate the packet.
                    self.bad_escapes += 1;
                    other
                }
            };
            self.push_decoded(decoded);
            return None;
        }

        if byte == ESC {
            self.escaped = true;
            return None;
        }

        self.push_decoded(byte);
        None
    }

    /// Feeds a slice of bytes into the decoder, returning all completed frames.
    pub fn push_bytes(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        for &b in data {
            if let Some(frame) = self.push_byte(b) {
                frames.push(frame);
            }
        }
        frames
    }

    fn push_decoded(&mut self, byte: u8) {
        if self.buf.len() >= self.max_frame_len {
            self.oversized = true;
            self.escaped = false;
            self.buf.clear();
            return;
        }
        self.buf.push(byte);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_with_special_bytes() {
        let payload = vec![
            0x00, END, 0x01, ESC, 0x02, ESC_END, 0x03, ESC_ESC, END, ESC, ESC, END, 0xFF,
        ];
        let encoded = encode(&payload);
        assert_eq!(*encoded.first().unwrap(), END);
        assert_eq!(*encoded.last().unwrap(), END);
        // No raw END or ESC inside the body except ESC followed by ESC_END/ESC_ESC.
        let body = &encoded[1..encoded.len() - 1];
        assert!(!body.contains(&END));

        let mut dec = SlipDecoder::default();
        let frames = dec.push_bytes(&encoded);
        assert_eq!(frames, vec![payload]);
        assert_eq!(dec.frames_ok, 1);
        assert_eq!(dec.oversized_drops, 0);
        assert_eq!(dec.bad_escapes, 0);
    }

    #[test]
    fn ignores_empty_frames_and_recovers_from_line_noise() {
        let p1 = b"hello-slip".to_vec();
        let p2 = vec![0x45, 0x00, END, ESC, 0x42];

        let mut wire = Vec::new();
        // Leading empty END markers
        wire.extend_from_slice(&[END, END, END]);
        // Truncated escape noise terminated by END
        wire.extend_from_slice(&[0xAA, 0xBB, ESC, END]);
        // Valid packet 1
        encode_into(&p1, &mut wire);
        // Extra END bytes between frames
        wire.extend_from_slice(&[END, END]);
        // Valid packet 2
        encode_into(&p2, &mut wire);

        let mut dec = SlipDecoder::default();
        let frames = dec.push_bytes(&wire);
        assert_eq!(frames, vec![p1, p2]);
        assert_eq!(dec.frames_ok, 2);
        assert_eq!(dec.bad_escapes, 1);
    }

    #[test]
    fn drops_oversized_frames_without_desyncing() {
        let mut dec = SlipDecoder::new(DEFAULT_MAX_FRAME_LEN);
        let exact = vec![0x55u8; DEFAULT_MAX_FRAME_LEN];
        let too_big = vec![0x77u8; DEFAULT_MAX_FRAME_LEN + 1];
        let after = vec![0x45, 0x00, 0x00, 0x14];

        let mut wire = Vec::new();
        encode_into(&exact, &mut wire);
        encode_into(&too_big, &mut wire);
        encode_into(&after, &mut wire);

        let frames = dec.push_bytes(&wire);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], exact);
        assert_eq!(frames[1], after);
        assert_eq!(dec.frames_ok, 2);
        assert_eq!(dec.oversized_drops, 1);
    }

    #[test]
    fn handles_nonstandard_escape_per_rfc1055() {
        let mut dec = SlipDecoder::default();
        let wire = [END, 0x11, ESC, 0x22, 0x33, END];
        let frames = dec.push_bytes(&wire);
        assert_eq!(frames, vec![vec![0x11, 0x22, 0x33]]);
        assert_eq!(dec.bad_escapes, 1);
    }
}
