//! First contact: getting a .COM file onto a PS/2 that has nothing but DOS.
//!
//! The PS/2 runs `MODE COM1:24,N,8,1` and `DEBUG < COM1`, and the host types a
//! DEBUG script that enters the file byte by byte and writes it to disk. DOS
//! reads COM1 through the BIOS with no buffering, so the script is sent
//! slowly, with pauses where DEBUG has work to do.

use std::io;
use std::time::Duration;

use crate::transport::Transport;

/// The baud rate the PS/2 side is set to for the bootstrap.
pub const BOOTSTRAP_BAUD: u32 = 2400;

/// DEBUG commands that create `dos_name` holding `payload`.
pub fn debug_script(dos_name: &str, payload: &[u8]) -> Result<Vec<String>, String> {
    if payload.is_empty() || payload.len() > 0xFE00 {
        return Err(format!("a .COM file must be 1 to 65024 bytes, not {}", payload.len()));
    }
    let name_ok = !dos_name.is_empty()
        && dos_name.len() <= 12
        && dos_name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !name_ok {
        return Err(format!("not a plain 8.3 DOS file name: {dos_name:?}"));
    }
    let mut lines = vec![format!("N {}", dos_name.to_ascii_uppercase())];
    for (i, chunk) in payload.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02X}")).collect();
        lines.push(format!("E {:04X} {}", 0x100 + i * 16, hex.join(" ")));
    }
    lines.push("RCX".into());
    lines.push(format!("{:04X}", payload.len()));
    lines.push("W".into());
    lines.push("Q".into());
    Ok(lines)
}

/// Types the script. `progress` is called with (lines sent, total) after
/// each line.
pub fn send_script(
    t: &mut dyn Transport,
    lines: &[String],
    mut progress: impl FnMut(usize, usize),
) -> io::Result<()> {
    for (i, line) in lines.iter().enumerate() {
        for b in line.bytes() {
            t.write_all(&[b])?;
            std::thread::sleep(Duration::from_millis(12));
        }
        t.write_all(b"\r")?;
        // DEBUG parses the line before it reads again; W also hits the disk.
        std::thread::sleep(Duration::from_millis(if line == "W" { 1500 } else { 100 }));
        progress(i + 1, lines.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_enters_every_byte_and_sets_the_length() {
        let payload: Vec<u8> = (0..40u8).collect();
        let s = debug_script("mon25.com", &payload).unwrap();
        assert_eq!(s[0], "N MON25.COM");
        assert_eq!(s[1], "E 0100 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F");
        assert_eq!(s[3], "E 0120 20 21 22 23 24 25 26 27");
        assert_eq!(&s[4..], ["RCX", "0028", "W", "Q"]);
    }

    #[test]
    fn bad_inputs_are_rejected() {
        assert!(debug_script("MON25.COM", &[]).is_err());
        assert!(debug_script("has space.com", &[1]).is_err());
        assert!(debug_script("waytoolongname.com", &[1]).is_err());
        assert!(debug_script("X.COM", &vec![0; 0xFE01]).is_err());
    }
}
