//! Operations composed from the monitor primitives: typing, DOS commands,
//! file transfer, directory listings and raw disk sectors.
//!
//! File work is done by small 8086 routines (see `helpers/`) that the host
//! loads into the monitor's scratch area and far-calls. Each call opens and
//! closes the file itself, so no handle is left in whatever program happens
//! to be in the foreground.

use std::time::{Duration, Instant};

use crate::client::{Client, Error, Result};
use crate::cp437;
use crate::keys;
use crate::proto::{crc16, Regs};

const FILE_READ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/file_read.bin"));
const FILE_WRITE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/file_write.bin"));
const FILE_CRC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/file_crc.bin"));
const DIR_LIST: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/dir_list.bin"));
const DISK_READ_SCAN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/disk_read_scan.bin"));
/// Where `disk_read_scan` keeps the repeated byte of each uniform sector.
const SCAN_FILLS_OFFSET: u16 = 2;

/// The first part of the scratch area holds helper code and a path; the rest
/// is the data buffer.
pub const HELPER_AREA: u16 = 512;

/// Where redirected command output goes before it is fetched.
pub const CAPTURE_FILE: &str = "C:\\MON25.OUT";

const DIR_ENTRY_LEN: usize = 22;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub size: u32,
    pub attr: u8,
    /// DOS packed date and time.
    pub date: u16,
    pub time: u16,
}

impl DirEntry {
    pub fn is_dir(&self) -> bool {
        self.attr & 0x10 != 0
    }

    /// `YYYY-MM-DD HH:MM`
    pub fn timestamp(&self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            1980 + (self.date >> 9),
            (self.date >> 5) & 0x0F,
            self.date & 0x1F,
            self.time >> 11,
            (self.time >> 5) & 0x3F
        )
    }
}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    /// Redirected output, or the screen text when nothing was redirected.
    pub output: String,
    /// False if the command was still running when the timeout expired.
    pub finished: bool,
    pub elapsed: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub cylinders: u16,
    pub heads: u8,
    pub sectors_per_track: u8,
}

impl Geometry {
    pub fn total_sectors(&self) -> u32 {
        self.cylinders as u32 * self.heads as u32 * self.sectors_per_track as u32
    }

    /// Cylinder, head and (1-based) sector of a sector counted from the
    /// start of the disk.
    pub fn chs(&self, lba: u32) -> (u16, u8, u8) {
        let spt = self.sectors_per_track as u32;
        let per_cylinder = spt * self.heads as u32;
        (
            (lba / per_cylinder) as u16,
            (lba % per_cylinder / spt) as u8,
            (lba % spt) as u8 + 1,
        )
    }
}

/// Where a disk image stands.
#[derive(Clone, Debug, Default)]
pub struct ImageProgress {
    pub sectors_done: u32,
    pub sectors_total: u32,
    /// Sectors that were one repeated byte and so never crossed the link.
    pub sectors_skipped: u32,
    /// Sectors the BIOS could not read; they are zero-filled in the image.
    pub bad: Vec<u32>,
}

/// DOS path as bytes: backslashes, code page 437, short enough for DOS.
pub fn dos_path(path: &str) -> Result<Vec<u8>> {
    let fixed = path.replace('/', "\\");
    let bytes = cp437::encode(&fixed)
        .ok_or_else(|| Error::Invalid(format!("path has characters DOS cannot represent: {path}")))?;
    if bytes.is_empty() || bytes.len() > 79 || bytes.contains(&0) {
        return Err(Error::Invalid(format!("not a usable DOS path: {path:?}")));
    }
    Ok(bytes)
}

impl Client {
    fn scratch_code(&self) -> u16 {
        self.info.scratch_off
    }

    /// Offset and capacity of the data part of the scratch area.
    pub fn scratch_data(&self) -> (u16, usize) {
        (
            self.info.scratch_off + HELPER_AREA,
            (self.info.scratch_len.saturating_sub(HELPER_AREA) as usize).min(4096),
        )
    }

    /// Puts a helper routine and an ASCIIZ path into the scratch area and
    /// returns the path's offset.
    fn load_helper(&mut self, code: &[u8], path: &[u8]) -> Result<u16> {
        let mut blob = code.to_vec();
        blob.extend_from_slice(path);
        blob.push(0);
        if blob.len() > HELPER_AREA as usize {
            return Err(Error::Invalid("helper and path do not fit the scratch area".into()));
        }
        let (seg, off) = (self.info.mon_seg, self.scratch_code());
        self.poke(seg, off, &blob)?;
        Ok(off + code.len() as u16)
    }

    /// Far-calls the loaded helper. DS, ES and SI are filled in.
    fn call_helper(&mut self, mut regs: Regs, run: Duration) -> Result<Regs> {
        let (seg, off) = (self.info.mon_seg, self.scratch_code());
        regs.ds = seg;
        regs.es = seg;
        regs.si = off;
        self.call(seg, off, &regs, true, run)
    }

    // ---- keyboard ---------------------------------------------------------

    /// True if the BIOS keyboard buffer has been drained.
    pub fn keyboard_empty(&mut self) -> Result<bool> {
        let b = self.peek(0x0040, 0x001A, 4)?;
        Ok(b[0..2] == b[2..4])
    }

    /// Feeds key presses to whatever is reading the keyboard through the
    /// BIOS, waiting for room when the 15-key buffer fills up.
    pub fn type_keys(&mut self, pairs: &[(u8, u8)], timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut rest = pairs;
        while !rest.is_empty() {
            let batch = &rest[..rest.len().min(15)];
            let accepted = self.keys(batch)?;
            rest = &rest[accepted.min(batch.len())..];
            if rest.is_empty() {
                break;
            }
            if Instant::now() > deadline {
                return Err(Error::Invalid(format!(
                    "the keyboard buffer stayed full; {} of {} keys were not delivered \
                     (nothing is reading the keyboard through the BIOS)",
                    rest.len(),
                    pairs.len()
                )));
            }
            if accepted == 0 {
                std::thread::sleep(Duration::from_millis(30));
            }
        }
        Ok(())
    }

    /// Types literal text; newline presses Enter.
    pub fn type_text(&mut self, text: &str, timeout: Duration) -> Result<()> {
        let pairs = text
            .chars()
            .map(|c| {
                keys::key_for_char(c)
                    .ok_or_else(|| Error::Invalid(format!("no key types the character {c:?}")))
            })
            .collect::<Result<Vec<_>>>()?;
        self.type_keys(&pairs, timeout)
    }

    // ---- DOS state --------------------------------------------------------

    /// True when DOS is sitting in a console-input call (the prompt, or a
    /// program waiting for a line): its idle hook is firing.
    ///
    /// The idle counter must advance across two consecutive windows. One
    /// window is not enough: replacing the resident monitor resets the
    /// counter, which looks like a change.
    pub fn dos_idle(&mut self) -> Result<bool> {
        let advanced = |from: u16, to: u16| (1..0x8000).contains(&to.wrapping_sub(from));
        let a = self.refresh_info()?.idle_count;
        std::thread::sleep(Duration::from_millis(25));
        let b = self.refresh_info()?.idle_count;
        std::thread::sleep(Duration::from_millis(25));
        let c = self.refresh_info()?.idle_count;
        Ok(advanced(a, b) && advanced(b, c))
    }

    /// Segment of the running program's PSP (INT 21h AH=62h).
    pub fn current_psp(&mut self) -> Result<u16> {
        Ok(self.int(0x21, &Regs { ax: 0x6200, ..Default::default() }, true)?.bx)
    }

    /// Types a command line at the DOS prompt and waits for DOS to come back
    /// to console input. With `capture`, output is redirected to a file and
    /// returned from there; otherwise the screen text is returned.
    pub fn run_command(&mut self, command: &str, timeout: Duration, capture: bool) -> Result<CommandOutput> {
        if !self.info.resident {
            return Err(Error::Invalid(
                "the monitor is running in the foreground; start it with MON25 /R to drive DOS".into(),
            ));
        }
        if command.contains(['\n', '\r']) {
            return Err(Error::Invalid("a command is a single line".into()));
        }
        let line = if capture {
            format!("{command} >{CAPTURE_FILE}")
        } else {
            command.to_string()
        };
        if line.len() > 126 {
            return Err(Error::Invalid(format!(
                "command line is {} characters; DOS allows 126",
                line.len()
            )));
        }
        if !self.dos_idle()? {
            return Err(Error::Invalid(
                "DOS is not waiting for input (a program is running); nothing was typed".into(),
            ));
        }

        let shell_psp = self.current_psp()?;
        let start = Instant::now();
        let deadline = start + timeout;
        self.type_text(&format!("{line}\n"), Duration::from_secs(10))?;

        // Wait for DOS to consume the line, then for it to return to input.
        // DOS also fires its idle hook inside a running program's console
        // output calls, so idle alone does not mean the shell is back.
        let mut finished = false;
        while Instant::now() < deadline {
            if self.keyboard_empty()? {
                std::thread::sleep(Duration::from_millis(60));
                if self.dos_idle()? && self.keyboard_empty()? && self.current_psp()? == shell_psp {
                    finished = true;
                    break;
                }
            } else {
                std::thread::sleep(Duration::from_millis(30));
            }
        }

        // DOS does not create the redirect file for a command it cannot find,
        // and anything a program writes straight to the display bypasses it,
        // so fall back to the screen when there is nothing in the file.
        let mut output = String::new();
        if capture && finished {
            match self.read_file(CAPTURE_FILE) {
                Ok(bytes) => {
                    let _ = self.delete_file(CAPTURE_FILE);
                    output = cp437::decode_text(&bytes);
                }
                Err(Error::Dos { code: 2, .. }) => {}
                Err(e) => return Err(e),
            }
        }
        if output.trim().is_empty() {
            output = match self.read_text_screen() {
                Ok(screen) => screen.text(),
                Err(Error::Invalid(why)) => format!("[{why}]"),
                Err(e) => return Err(e),
            };
        }
        Ok(CommandOutput { output, finished, elapsed: start.elapsed() })
    }

    /// Sets the DOS date and time. The Model 25 has no battery-backed clock,
    /// so DOS starts every boot on 1 January 1980.
    #[allow(clippy::too_many_arguments)]
    pub fn set_clock(&mut self, year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Result<()> {
        let date = Regs {
            ax: 0x2B00,
            cx: year,
            dx: ((month as u16) << 8) | day as u16,
            ..Default::default()
        };
        if self.int(0x21, &date, true)?.al() != 0 {
            return Err(Error::Invalid(format!("DOS rejected the date {year}-{month:02}-{day:02}")));
        }
        let time = Regs {
            ax: 0x2D00,
            cx: ((hour as u16) << 8) | minute as u16,
            dx: (second as u16) << 8,
            ..Default::default()
        };
        if self.int(0x21, &time, true)?.al() != 0 {
            return Err(Error::Invalid(format!("DOS rejected the time {hour:02}:{minute:02}:{second:02}")));
        }
        Ok(())
    }

    /// Sets the DOS clock from this computer's local time and returns it as
    /// `YYYY-MM-DD HH:MM:SS`.
    pub fn set_clock_from_host(&mut self) -> Result<String> {
        // SAFETY: time() and localtime_r() write only to the locals passed in.
        let tm = unsafe {
            let now = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            libc::localtime_r(&now, &mut tm);
            tm
        };
        let (year, month, day) = ((tm.tm_year + 1900) as u16, (tm.tm_mon + 1) as u8, tm.tm_mday as u8);
        let (hour, minute, second) = (tm.tm_hour as u8, tm.tm_min as u8, (tm.tm_sec as u8).min(59));
        self.set_clock(year, month, day, hour, minute, second)?;
        Ok(format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"))
    }

    // ---- files ------------------------------------------------------------

    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>> {
        let path = dos_path(path)?;
        let path_off = self.load_helper(FILE_READ, &path)?;
        let (buf, cap) = self.scratch_data();
        let seg = self.info.mon_seg;
        let mut out = Vec::new();
        loop {
            let pos = out.len() as u32;
            let regs = Regs {
                dx: path_off,
                di: buf,
                cx: cap as u16,
                bx: pos as u16,
                bp: (pos >> 16) as u16,
                ..Default::default()
            };
            let r = self.call_helper(regs, Duration::from_secs(5))?;
            if r.carry() {
                return Err(Error::Dos { op: "reading the file", code: r.ax });
            }
            let n = r.ax as usize;
            if n > 0 {
                out.extend(self.peek(seg, buf, n)?);
            }
            if n < cap {
                return Ok(out);
            }
        }
    }

    /// Creates or replaces a file, then checks its length and checksum on
    /// the PS/2 against what was sent.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let path_bytes = dos_path(path)?;
        let path_off = self.load_helper(FILE_WRITE, &path_bytes)?;
        let (buf, cap) = self.scratch_data();
        let seg = self.info.mon_seg;
        let mut pos = 0usize;
        loop {
            let chunk = &data[pos..(pos + cap).min(data.len())];
            if !chunk.is_empty() {
                self.poke(seg, buf, chunk)?;
            }
            let regs = Regs {
                ax: if pos == 0 { 0 } else { 1 },
                dx: path_off,
                di: buf,
                cx: chunk.len() as u16,
                bx: pos as u16,
                bp: (pos >> 16) as u16,
                ..Default::default()
            };
            let r = self.call_helper(regs, Duration::from_secs(8))?;
            if r.carry() {
                return Err(Error::Dos { op: "writing the file", code: r.ax });
            }
            if (r.ax as usize) < chunk.len() {
                return Err(Error::Invalid(format!(
                    "disk full: only {} of {} bytes were written",
                    pos + r.ax as usize,
                    data.len()
                )));
            }
            pos += chunk.len();
            if pos >= data.len() {
                break;
            }
        }
        let (len, crc) = self.file_checksum(path)?;
        if len as usize != data.len() || crc != crc16(data) {
            return Err(Error::Invalid(format!(
                "verification failed: the PS/2 holds {len} bytes with checksum {crc:04X}, \
                 expected {} bytes with checksum {:04X}",
                data.len(),
                crc16(data)
            )));
        }
        Ok(())
    }

    /// Length and CRC-16/XMODEM of a file, computed on the PS/2.
    pub fn file_checksum(&mut self, path: &str) -> Result<(u32, u16)> {
        let path = dos_path(path)?;
        let path_off = self.load_helper(FILE_CRC, &path)?;
        let (buf, cap) = self.scratch_data();
        let regs = Regs { dx: path_off, di: buf, cx: cap as u16, ..Default::default() };
        // About 30 KB/s of checksumming on an 8 MHz 8086, plus disk time.
        let r = self.call_helper(regs, Duration::from_secs(120))?;
        if r.carry() {
            return Err(Error::Dos { op: "checksumming the file", code: r.ax });
        }
        Ok(((r.dx as u32) << 16 | r.bx as u32, r.ax))
    }

    /// Entries matching a pattern such as `C:\DOS\*.*`.
    pub fn list_dir(&mut self, pattern: &str) -> Result<Vec<DirEntry>> {
        let pattern = dos_path(pattern)?;
        let path_off = self.load_helper(DIR_LIST, &pattern)?;
        let (buf, cap) = self.scratch_data();
        let seg = self.info.mon_seg;
        let per_call = cap / DIR_ENTRY_LEN;
        let mut out = Vec::new();
        loop {
            let regs = Regs {
                dx: path_off,
                di: buf,
                cx: per_call as u16,
                bx: out.len() as u16,
                ..Default::default()
            };
            let r = self.call_helper(regs, Duration::from_secs(10))?;
            if r.carry() {
                return Err(Error::Dos { op: "listing the directory", code: r.ax });
            }
            let n = r.ax as usize;
            if n > 0 {
                let raw = self.peek(seg, buf, n * DIR_ENTRY_LEN)?;
                for e in raw.chunks(DIR_ENTRY_LEN) {
                    let name_len = e[9..].iter().position(|&b| b == 0).unwrap_or(13);
                    out.push(DirEntry {
                        attr: e[0],
                        time: u16::from_le_bytes([e[1], e[2]]),
                        date: u16::from_le_bytes([e[3], e[4]]),
                        size: u32::from_le_bytes([e[5], e[6], e[7], e[8]]),
                        name: e[9..9 + name_len].iter().map(|&b| cp437::glyph(b)).collect(),
                    });
                }
            }
            if r.bx == 0 || n == 0 {
                return Ok(out);
            }
        }
    }

    /// One DOS call that takes an ASCIIZ path in DS:DX.
    fn path_call(&mut self, op: &'static str, ah: u8, path: &str) -> Result<Regs> {
        let path = dos_path(path)?;
        let off = self.load_helper(&[], &path)?;
        let seg = self.info.mon_seg;
        let regs = Regs { ax: (ah as u16) << 8, dx: off, ds: seg, es: seg, ..Default::default() };
        let r = self.int(0x21, &regs, true)?;
        if r.carry() {
            return Err(Error::Dos { op, code: r.ax });
        }
        Ok(r)
    }

    pub fn delete_file(&mut self, path: &str) -> Result<()> {
        self.path_call("deleting the file", 0x41, path).map(|_| ())
    }

    pub fn make_dir(&mut self, path: &str) -> Result<()> {
        self.path_call("creating the directory", 0x39, path).map(|_| ())
    }

    // ---- raw disk ---------------------------------------------------------

    /// Geometry of a BIOS drive (0x80 is the first hard disk).
    pub fn disk_geometry(&mut self, drive: u8) -> Result<Geometry> {
        let regs = Regs { ax: 0x0800, dx: drive as u16, ..Default::default() };
        let r = self.int(0x13, &regs, true)?;
        if r.carry() {
            return Err(Error::Bios { op: "reading drive parameters", code: r.ah() });
        }
        let cl = r.cx as u8;
        let ch = (r.cx >> 8) as u8;
        Ok(Geometry {
            cylinders: (((cl as u16 & 0xC0) << 2) | ch as u16) + 1,
            heads: (r.dx >> 8) as u8 + 1,
            sectors_per_track: cl & 0x3F,
        })
    }

    fn disk_io(&mut self, write: bool, drive: u8, chs: (u16, u8, u8), count: u8) -> Result<()> {
        let (buf, _) = self.scratch_data();
        let seg = self.info.mon_seg;
        let (cyl, head, sector) = chs;
        let op = if write { "writing sectors" } else { "reading sectors" };
        let mut status = 0;
        for _ in 0..3 {
            let regs = Regs {
                ax: (if write { 0x0300 } else { 0x0200 }) | count as u16,
                bx: buf,
                cx: ((cyl & 0xFF) << 8) | ((cyl >> 2) & 0xC0) | sector as u16,
                dx: ((head as u16) << 8) | drive as u16,
                es: seg,
                ds: seg,
                ..Default::default()
            };
            let r = self.int_timeout(0x13, &regs, true, Duration::from_secs(10))?;
            if !r.carry() {
                return Ok(());
            }
            status = r.ah();
            let reset = Regs { ax: 0, dx: drive as u16, ..Default::default() };
            self.int(0x13, &reset, true)?;
        }
        Err(Error::Bios { op, code: status })
    }

    /// Reads `count` 512-byte sectors starting at a cylinder/head/sector
    /// address, following the drive's geometry across tracks.
    pub fn read_sectors(&mut self, drive: u8, chs: (u16, u8, u8), count: usize) -> Result<Vec<u8>> {
        let geo = self.disk_geometry(drive)?;
        let (buf, cap) = self.scratch_data();
        let seg = self.info.mon_seg;
        let mut out = Vec::with_capacity(count * 512);
        let mut at = chs;
        let mut left = count;
        while left > 0 {
            let n = run_length(&geo, at, left, cap)?;
            self.disk_io(false, drive, at, n as u8)?;
            out.extend(self.peek(seg, buf, n * 512)?);
            left -= n;
            at = advance(&geo, at, n);
        }
        Ok(out)
    }

    /// Reads up to 8 sectors with the scan helper (which must be loaded) and
    /// returns them with the number that were uniform and so not transferred.
    fn read_run_scanned(&mut self, drive: u8, chs: (u16, u8, u8), n: usize) -> Result<(Vec<u8>, u32)> {
        let (buf, _) = self.scratch_data();
        let (seg, code) = (self.info.mon_seg, self.scratch_code());
        let (cyl, head, sector) = chs;
        let regs = Regs {
            ax: 0x0200 | n as u16,
            cx: ((cyl & 0xFF) << 8) | ((cyl >> 2) & 0xC0) | sector as u16,
            dx: ((head as u16) << 8) | drive as u16,
            di: buf,
            ..Default::default()
        };
        let r = self.call_helper(regs, Duration::from_secs(20))?;
        if r.carry() {
            return Err(Error::Bios { op: "reading sectors", code: r.ah() });
        }
        let uniform = |i: usize| r.bx & (1 << i) != 0;
        let mut out = vec![0u8; n * 512];
        let mut skipped = 0;
        if r.bx != 0 {
            let fills = self.peek(seg, code + SCAN_FILLS_OFFSET, 8)?;
            for i in (0..n).filter(|&i| uniform(i)) {
                out[i * 512..(i + 1) * 512].fill(fills[i]);
                skipped += 1;
            }
        }
        // Fetch one span covering every sector that has real content.
        let mixed: Vec<usize> = (0..n).filter(|&i| !uniform(i)).collect();
        if let (Some(&first), Some(&last)) = (mixed.first(), mixed.last()) {
            let span = self.peek(seg, buf + (first * 512) as u16, (last - first + 1) * 512)?;
            out[first * 512..(last + 1) * 512].copy_from_slice(&span);
        }
        Ok((out, skipped))
    }

    /// Images a whole BIOS drive, appending to `out` from sector `start`
    /// (pass the number of sectors already in the file to resume). Sectors
    /// are written in order as they arrive, so an interrupted run leaves a
    /// valid prefix. Unreadable sectors are zero-filled and reported.
    pub fn image_disk(
        &mut self,
        drive: u8,
        start: u32,
        out: &mut dyn std::io::Write,
        progress: &mut dyn FnMut(&ImageProgress),
    ) -> Result<ImageProgress> {
        let geo = self.disk_geometry(drive)?;
        let (_, cap) = self.scratch_data();
        let mut state = ImageProgress {
            sectors_done: start,
            sectors_total: geo.total_sectors(),
            ..Default::default()
        };
        if start > state.sectors_total {
            return Err(Error::Invalid(format!(
                "the image already holds {start} sectors but the drive has {}",
                state.sectors_total
            )));
        }
        self.load_helper(DISK_READ_SCAN, b"")?;
        while state.sectors_done < state.sectors_total {
            let lba = state.sectors_done;
            let n = run_length(&geo, geo.chs(lba), (state.sectors_total - lba) as usize, cap)?;
            match self.read_run_scanned(drive, geo.chs(lba), n) {
                Ok((data, skipped)) => {
                    out.write_all(&data)?;
                    state.sectors_skipped += skipped;
                }
                Err(Error::Bios { .. }) => {
                    // Something in this run is unreadable: find out which sector.
                    for i in 0..n as u32 {
                        match self.read_run_scanned(drive, geo.chs(lba + i), 1) {
                            Ok((data, skipped)) => {
                                out.write_all(&data)?;
                                state.sectors_skipped += skipped;
                            }
                            Err(Error::Bios { .. }) => {
                                out.write_all(&[0u8; 512])?;
                                state.bad.push(lba + i);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(e) => return Err(e),
            }
            state.sectors_done += n as u32;
            progress(&state);
        }
        Ok(state)
    }

    /// Writes whole sectors. There is no undo.
    pub fn write_sectors(&mut self, drive: u8, chs: (u16, u8, u8), data: &[u8]) -> Result<()> {
        if data.is_empty() || !data.len().is_multiple_of(512) {
            return Err(Error::Invalid("sector data must be a multiple of 512 bytes".into()));
        }
        let geo = self.disk_geometry(drive)?;
        let (buf, cap) = self.scratch_data();
        let seg = self.info.mon_seg;
        let mut at = chs;
        let mut rest = data;
        while !rest.is_empty() {
            let n = run_length(&geo, at, rest.len() / 512, cap)?;
            self.poke(seg, buf, &rest[..n * 512])?;
            self.disk_io(true, drive, at, n as u8)?;
            rest = &rest[n * 512..];
            at = advance(&geo, at, n);
        }
        Ok(())
    }
}

/// How many sectors can be transferred from `at` without leaving the track
/// or overflowing the buffer.
fn run_length(geo: &Geometry, at: (u16, u8, u8), wanted: usize, cap: usize) -> Result<usize> {
    let (cyl, head, sector) = at;
    if cyl >= geo.cylinders || head >= geo.heads || sector == 0 || sector > geo.sectors_per_track {
        return Err(Error::Invalid(format!(
            "cylinder {cyl}, head {head}, sector {sector} is outside the drive \
             ({} cylinders, {} heads, {} sectors per track)",
            geo.cylinders, geo.heads, geo.sectors_per_track
        )));
    }
    let to_track_end = (geo.sectors_per_track - sector) as usize + 1;
    Ok(wanted.min(to_track_end).min(cap / 512))
}

fn advance(geo: &Geometry, at: (u16, u8, u8), n: usize) -> (u16, u8, u8) {
    let (mut cyl, mut head, mut sector) = at;
    sector += n as u8;
    if sector > geo.sectors_per_track {
        sector = 1;
        head += 1;
        if head >= geo.heads {
            head = 0;
            cyl += 1;
        }
    }
    (cyl, head, sector)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GEO: Geometry = Geometry { cylinders: 615, heads: 4, sectors_per_track: 17 };

    #[test]
    fn paths_are_normalised() {
        assert_eq!(dos_path("C:/DOS/FORMAT.COM").unwrap(), b"C:\\DOS\\FORMAT.COM");
        assert!(dos_path("").is_err());
        assert!(dos_path(&"X".repeat(80)).is_err());
        assert!(dos_path("C:\\日本.TXT").is_err());
    }

    #[test]
    fn runs_stop_at_the_end_of_a_track() {
        assert_eq!(run_length(&GEO, (0, 0, 1), 100, 4096).unwrap(), 8);
        assert_eq!(run_length(&GEO, (0, 0, 15), 100, 4096).unwrap(), 3);
        assert_eq!(run_length(&GEO, (0, 0, 17), 100, 4096).unwrap(), 1);
        assert!(run_length(&GEO, (615, 0, 1), 1, 4096).is_err());
        assert!(run_length(&GEO, (0, 4, 1), 1, 4096).is_err());
        assert!(run_length(&GEO, (0, 0, 18), 1, 4096).is_err());
    }

    #[test]
    fn sector_numbers_map_to_cylinder_head_sector() {
        assert_eq!(GEO.total_sectors(), 615 * 4 * 17);
        assert_eq!(GEO.chs(0), (0, 0, 1));
        assert_eq!(GEO.chs(16), (0, 0, 17));
        assert_eq!(GEO.chs(17), (0, 1, 1));
        assert_eq!(GEO.chs(68), (1, 0, 1));
        assert_eq!(GEO.chs(GEO.total_sectors() - 1), (614, 3, 17));
        // Walking with advance() visits the same addresses.
        let mut at = (0, 0, 1);
        for lba in 0..500 {
            assert_eq!(GEO.chs(lba), at);
            at = advance(&GEO, at, 1);
        }
    }

    #[test]
    fn addresses_advance_across_heads_and_cylinders() {
        assert_eq!(advance(&GEO, (0, 0, 1), 8), (0, 0, 9));
        assert_eq!(advance(&GEO, (0, 0, 15), 3), (0, 1, 1));
        assert_eq!(advance(&GEO, (0, 3, 17), 1), (1, 0, 1));
    }

    #[test]
    fn directory_timestamps_decode() {
        let e = DirEntry {
            name: "X".into(),
            size: 0,
            attr: 0x10,
            date: (7 << 9) | (3 << 5) | 17,
            time: (12 << 11) | (34 << 5),
        };
        assert!(e.is_dir());
        assert_eq!(e.timestamp(), "1987-03-17 12:34");
    }
}
