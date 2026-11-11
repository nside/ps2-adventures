//! Floppy image geometry detection, FAT12 image creation (`mkdisk`),
//! read/write backing file persistence, and stateful `VFD25` request handling.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::proto::*;

/// Standard PC/PS2 floppy geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloppyGeometry {
    pub cyls: u8,
    pub heads: u8,
    pub spt: u8,
    /// BIOS INT 13h AH=08h BL CMOS drive type:
    /// 0x01 = 360K, 0x02 = 1.2M, 0x03 = 720K, 0x04 = 1.44M
    pub drive_type: u8,
    pub media_descriptor: u8,
}

impl FloppyGeometry {
    pub const FDD_160K: Self = Self { cyls: 40, heads: 1, spt: 8, drive_type: 0x01, media_descriptor: 0xFE };
    pub const FDD_180K: Self = Self { cyls: 40, heads: 1, spt: 9, drive_type: 0x01, media_descriptor: 0xFC };
    pub const FDD_320K: Self = Self { cyls: 40, heads: 2, spt: 8, drive_type: 0x01, media_descriptor: 0xFF };
    pub const FDD_360K: Self = Self { cyls: 40, heads: 2, spt: 9, drive_type: 0x01, media_descriptor: 0xFD };
    pub const FDD_720K: Self = Self { cyls: 80, heads: 2, spt: 9, drive_type: 0x03, media_descriptor: 0xF9 };
    pub const FDD_1200K: Self = Self { cyls: 80, heads: 2, spt: 15, drive_type: 0x02, media_descriptor: 0xF9 };
    pub const FDD_1440K: Self = Self { cyls: 80, heads: 2, spt: 18, drive_type: 0x04, media_descriptor: 0xF0 };

    pub fn total_sectors(&self) -> usize {
        self.cyls as usize * self.heads as usize * self.spt as usize
    }

    pub fn total_bytes(&self) -> usize {
        self.total_sectors() * SEC_SIZE
    }

    pub fn name(&self) -> &'static str {
        match (self.cyls, self.heads, self.spt) {
            (40, 1, 8) => "160 KB (5.25\" SS/DD)",
            (40, 1, 9) => "180 KB (5.25\" SS/DD)",
            (40, 2, 8) => "320 KB (5.25\" DS/DD)",
            (40, 2, 9) => "360 KB (5.25\" DS/DD)",
            (80, 2, 9) => "720 KB (3.5\" DS/DD)",
            (80, 2, 15) => "1.2 MB (5.25\" DS/HD)",
            (80, 2, 18) => "1.44 MB (3.5\" DS/HD)",
            _ => "custom floppy",
        }
    }

    pub fn from_size_spec(spec: &str) -> Result<Self, String> {
        match spec.trim().to_ascii_lowercase().as_str() {
            "160" | "160k" | "160kb" => Ok(Self::FDD_160K),
            "180" | "180k" | "180kb" => Ok(Self::FDD_180K),
            "320" | "320k" | "320kb" => Ok(Self::FDD_320K),
            "360" | "360k" | "360kb" => Ok(Self::FDD_360K),
            "720" | "720k" | "720kb" => Ok(Self::FDD_720K),
            "1200" | "1200k" | "1.2m" | "1.2mb" => Ok(Self::FDD_1200K),
            "1440" | "1440k" | "1.44m" | "1.44mb" => Ok(Self::FDD_1440K),
            other => Err(format!(
                "unsupported floppy size {other:?} (use 360k, 720k, 1200k, or 1440k)"
            )),
        }
    }

    /// Detects geometry from exact image byte length or FAT12 BPB in sector 0.
    pub fn detect(data: &[u8]) -> Result<Self, String> {
        match data.len() {
            163_840 => return Ok(Self::FDD_160K),
            184_320 => return Ok(Self::FDD_180K),
            327_680 => return Ok(Self::FDD_320K),
            368_640 => return Ok(Self::FDD_360K),
            737_280 => return Ok(Self::FDD_720K),
            1_228_800 => return Ok(Self::FDD_1200K),
            1_474_560 => return Ok(Self::FDD_1440K),
            _ => {}
        }

        // Fall back to parsing a DOS 2.0+ BPB if present
        if data.len() >= SEC_SIZE && data.len().is_multiple_of(SEC_SIZE) {
            let bps = u16::from_le_bytes([data[11], data[12]]);
            let total16 = u16::from_le_bytes([data[19], data[20]]) as usize;
            let media = data[21];
            let spt = u16::from_le_bytes([data[24], data[25]]);
            let heads = u16::from_le_bytes([data[26], data[27]]);
            if bps == 512 && (1..=2).contains(&heads) && (8..=36).contains(&spt) && total16 > 0 {
                let per_cyl = heads as usize * spt as usize;
                if total16.is_multiple_of(per_cyl) {
                    let cyls = total16 / per_cyl;
                    if (35..=85).contains(&cyls) && total16 * SEC_SIZE <= data.len() {
                        let drive_type = match (cyls, heads, spt) {
                            (40, _, _) => 0x01,
                            (80, 2, 15) => 0x02,
                            (80, 2, 18) => 0x04,
                            _ => 0x03,
                        };
                        return Ok(FloppyGeometry {
                            cyls: cyls as u8,
                            heads: heads as u8,
                            spt: spt as u8,
                            drive_type,
                            media_descriptor: media,
                        });
                    }
                }
            }
        }

        Err(format!(
            "unrecognized floppy image size ({} bytes); expected 160K/180K/320K/360K/720K/1.2M/1.44M",
            data.len()
        ))
    }

    /// Maps `(cyl, head, sec)` (1-based sector) to byte offset in the image.
    pub fn chs_offset(&self, cyl: u8, head: u8, sec: u8) -> Option<usize> {
        if cyl >= self.cyls || head >= self.heads || sec == 0 || sec > self.spt {
            return None;
        }
        let lba = (cyl as usize * self.heads as usize + head as usize) * self.spt as usize
            + (sec as usize - 1);
        Some(lba * SEC_SIZE)
    }
}

/// Builds a fresh, valid PC-DOS 3.30 compatible FAT12 floppy image in memory.
pub fn build_fat12_image(geo: FloppyGeometry, label: Option<&str>) -> Vec<u8> {
    let total_sectors = geo.total_sectors() as u16;
    let (spc, root_entries, spf): (u8, u16, u16) = match (geo.cyls, geo.heads, geo.spt) {
        (40, 1, 8) => (1, 64, 1),
        (40, 1, 9) => (1, 64, 2),
        (40, 2, 8) => (2, 112, 1),
        (40, 2, 9) => (2, 112, 2),
        (80, 2, 9) => (2, 112, 3),
        (80, 2, 15) => (1, 224, 7),
        (80, 2, 18) => (1, 224, 9),
        _ => (2, 112, 3),
    };

    let mut img = vec![0u8; geo.total_bytes()];

    // ---- Sector 0: Boot Sector + BPB + DOS 4.0 EBPB ----
    let boot = &mut img[0..SEC_SIZE];
    // Short jump over BPB: EB 3C 90
    boot[0] = 0xEB;
    boot[1] = 0x3C;
    boot[2] = 0x90;
    boot[3..11].copy_from_slice(b"IBM  3.3");
    boot[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes per sector
    boot[13] = spc; // sectors per cluster
    boot[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors
    boot[16] = 2; // number of FATs
    boot[17..19].copy_from_slice(&root_entries.to_le_bytes());
    boot[19..21].copy_from_slice(&total_sectors.to_le_bytes());
    boot[21] = geo.media_descriptor;
    boot[22..24].copy_from_slice(&spf.to_le_bytes()); // sectors per FAT
    boot[24..26].copy_from_slice(&(geo.spt as u16).to_le_bytes());
    boot[26..28].copy_from_slice(&(geo.heads as u16).to_le_bytes());
    boot[28..30].copy_from_slice(&0u16.to_le_bytes()); // hidden sectors

    let clean_label = format_volume_label(label.unwrap_or("NO NAME"));
    boot[38] = 0x29; // extended boot signature
    boot[39..43].copy_from_slice(&0x2525_1987u32.to_le_bytes());
    boot[43..54].copy_from_slice(&clean_label);
    boot[54..62].copy_from_slice(b"FAT12   ");

    // Minimal non-system disk boot stub at 0x3E so accidental boot prints a clean message
    let stub: &[u8] = &[
        0xFA, // cli
        0x31, 0xC0, // xor ax, ax
        0x8E, 0xD8, // mov ds, ax
        0xBE, 0x5B, 0x7C, // mov si, 0x7C5B
        0xAC, // .loop: lodsb
        0x08, 0xC0, // or al, al
        0x74, 0x09, // jz .wait
        0xB4, 0x0E, // mov ah, 0x0E
        0xBB, 0x07, 0x00, // mov bx, 0x0007
        0xCD, 0x10, // int 0x10
        0xEB, 0xF2, // jmp .loop
        0x31, 0xC0, // .wait: xor ax, ax
        0xCD, 0x16, // int 0x16
        0xCD, 0x19, // int 0x19
    ];
    boot[0x3E..0x3E + stub.len()].copy_from_slice(stub);
    let msg = b"\r\nNon-System virtual floppy disk. Press any key...\r\n\0";
    boot[0x5B..0x5B + msg.len()].copy_from_slice(msg);
    boot[510] = 0x55;
    boot[511] = 0xAA;

    // ---- Two FAT12 tables starting at sector 1 ----
    for fat_idx in 0..2usize {
        let fat_off = (1 + fat_idx * spf as usize) * SEC_SIZE;
        img[fat_off] = geo.media_descriptor;
        img[fat_off + 1] = 0xFF;
        img[fat_off + 2] = 0xFF;
    }

    // ---- Optional volume label entry in Root Directory ----
    if let Some(lbl) = label {
        if !lbl.trim().is_empty() {
            let root_off = (1 + 2 * spf as usize) * SEC_SIZE;
            img[root_off..root_off + 11].copy_from_slice(&clean_label);
            img[root_off + 11] = 0x08; // ATTR_VOLUME_ID
            // Timestamp: 1987-04-02 12:00:00 (PS/2 launch date!)
            let time: u16 = 12 << 11;
            let date: u16 = (7 << 9) | (4 << 5) | 2;
            img[root_off + 22..root_off + 24].copy_from_slice(&time.to_le_bytes());
            img[root_off + 24..root_off + 26].copy_from_slice(&date.to_le_bytes());
        }
    }

    img
}

fn format_volume_label(label: &str) -> [u8; 11] {
    let mut out = [b' '; 11];
    for (i, ch) in label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))
        .take(11)
        .enumerate()
    {
        out[i] = ch.to_ascii_uppercase() as u8;
    }
    out
}

pub struct MountedDisk {
    pub path: PathBuf,
    pub geo: FloppyGeometry,
    pub read_only: bool,
    pub data: Vec<u8>,
    file: Option<File>,
}

impl MountedDisk {
    pub fn open(path: &Path, read_only: bool) -> io::Result<Self> {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut file = if read_only {
            OpenOptions::new().read(true).open(&canon)?
        } else {
            OpenOptions::new().read(true).write(true).open(&canon)?
        };
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let geo = FloppyGeometry::detect(&data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(MountedDisk {
            path: canon,
            geo,
            read_only,
            data,
            file: if read_only { None } else { Some(file) },
        })
    }

    #[cfg(test)]
    pub fn from_memory(name: &str, data: Vec<u8>, read_only: bool) -> Result<Self, String> {
        let geo = FloppyGeometry::detect(&data)?;
        Ok(MountedDisk {
            path: PathBuf::from(name),
            geo,
            read_only,
            data,
            file: None,
        })
    }

    fn write_slice(&mut self, offset: usize, bytes: &[u8]) -> io::Result<()> {
        self.data[offset..offset + bytes.len()].copy_from_slice(bytes);
        if let Some(f) = &mut self.file {
            f.seek(SeekFrom::Start(offset as u64))?;
            f.write_all(bytes)?;
            f.sync_data()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct VfdStats {
    pub requests: u64,
    pub reads: u64,
    pub writes: u64,
    pub formats: u64,
    pub verifies: u64,
    pub infos: u64,
    pub dedup_hits: u64,
    pub crc_errors: u64,
    pub mounts: u64,
}

/// Stateful Virtual Floppy Drive engine.
pub struct VirtualFloppy {
    pub disk: Option<MountedDisk>,
    pub media_seq: u8,
    pub stats: VfdStats,
    /// Cached reply for `(cmd, seq)` on mutating operations (`WRITE`, `FORMAT`).
    last_mutation: Option<(u8, u8, VfdReply)>,
}

impl Default for VirtualFloppy {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualFloppy {
    pub fn new() -> Self {
        VirtualFloppy {
            disk: None,
            media_seq: 0,
            stats: VfdStats::default(),
            last_mutation: None,
        }
    }

    pub fn mount(&mut self, disk: MountedDisk) {
        self.media_seq = self.media_seq.wrapping_add(1);
        if self.media_seq == 0 {
            self.media_seq = 1;
        }
        self.disk = Some(disk);
        self.last_mutation = None;
        self.stats.mounts += 1;
    }

    pub fn eject(&mut self) -> Option<PathBuf> {
        self.last_mutation = None;
        self.disk.take().map(|d| d.path)
    }

    fn base_reply(&self, status: u8, payload: Vec<u8>) -> VfdReply {
        match &self.disk {
            Some(d) => {
                let mut flags = FL_MOUNTED;
                if d.read_only {
                    flags |= FL_WP;
                }
                VfdReply {
                    status,
                    flags,
                    media_seq: self.media_seq,
                    cyls: d.geo.cyls,
                    heads: d.geo.heads,
                    spt: d.geo.spt,
                    drive_type: d.geo.drive_type,
                    payload,
                }
            }
            None => VfdReply {
                status,
                flags: 0,
                media_seq: self.media_seq,
                cyls: 80,
                heads: 2,
                spt: 9,
                drive_type: 0x03,
                payload,
            },
        }
    }

    pub fn handle(&mut self, req: &VfdRequest) -> VfdReply {
        self.stats.requests += 1;

        // Deduplicate retried mutating commands (VFD_WRITE, VFD_FORMAT)
        if matches!(req.cmd, VFD_WRITE | VFD_FORMAT) {
            if let Some((last_cmd, last_seq, cached)) = &self.last_mutation {
                if *last_cmd == req.cmd && *last_seq == req.seq {
                    self.stats.dedup_hits += 1;
                    return cached.clone();
                }
            }
        }

        let rsp = match req.cmd {
            VFD_INFO => {
                self.stats.infos += 1;
                if self.disk.is_some() {
                    self.base_reply(BIOS_OK, Vec::new())
                } else {
                    self.base_reply(BIOS_NOT_READY, Vec::new())
                }
            }
            VFD_READ => {
                self.stats.reads += 1;
                match &self.disk {
                    None => self.base_reply(BIOS_NOT_READY, Vec::new()),
                    Some(d) => match d.geo.chs_offset(req.cyl, req.head, req.sec) {
                        None => self.base_reply(BIOS_SECTOR_NOT_FOUND, Vec::new()),
                        Some(off) => {
                            let sec = d.data[off..off + SEC_SIZE].to_vec();
                            self.base_reply(BIOS_OK, sec)
                        }
                    },
                }
            }
            VFD_VERIFY => {
                self.stats.verifies += 1;
                match &self.disk {
                    None => self.base_reply(BIOS_NOT_READY, Vec::new()),
                    Some(d) => match d.geo.chs_offset(req.cyl, req.head, req.sec) {
                        None => self.base_reply(BIOS_SECTOR_NOT_FOUND, Vec::new()),
                        Some(_) => self.base_reply(BIOS_OK, Vec::new()),
                    },
                }
            }
            VFD_WRITE => {
                self.stats.writes += 1;
                if req.payload.len() != SEC_SIZE {
                    self.base_reply(BIOS_CRC_ERROR, Vec::new())
                } else {
                    match &mut self.disk {
                        None => self.base_reply(BIOS_NOT_READY, Vec::new()),
                        Some(d) if d.read_only => self.base_reply(BIOS_WRITE_PROTECT, Vec::new()),
                        Some(d) => match d.geo.chs_offset(req.cyl, req.head, req.sec) {
                            None => self.base_reply(BIOS_SECTOR_NOT_FOUND, Vec::new()),
                            Some(off) => match d.write_slice(off, &req.payload) {
                                Ok(()) => self.base_reply(BIOS_OK, Vec::new()),
                                Err(_) => self.base_reply(BIOS_CRC_ERROR, Vec::new()),
                            },
                        },
                    }
                }
            }
            VFD_FORMAT => {
                self.stats.formats += 1;
                match &mut self.disk {
                    None => self.base_reply(BIOS_NOT_READY, Vec::new()),
                    Some(d) if d.read_only => self.base_reply(BIOS_WRITE_PROTECT, Vec::new()),
                    Some(d) => match d.geo.chs_offset(req.cyl, req.head, 1) {
                        None => self.base_reply(BIOS_SECTOR_NOT_FOUND, Vec::new()),
                        Some(off) => {
                            let track_bytes = vec![0xF6u8; d.geo.spt as usize * SEC_SIZE];
                            match d.write_slice(off, &track_bytes) {
                                Ok(()) => self.base_reply(BIOS_OK, Vec::new()),
                                Err(_) => self.base_reply(BIOS_CRC_ERROR, Vec::new()),
                            }
                        }
                    },
                }
            }
            _ => self.base_reply(BIOS_BAD_CMD, Vec::new()),
        };

        if matches!(req.cmd, VFD_WRITE | VFD_FORMAT) && rsp.status == BIOS_OK {
            self.last_mutation = Some((req.cmd, req.seq, rsp.clone()));
        }
        rsp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_autodetects_standard_sizes() {
        assert_eq!(FloppyGeometry::detect(&vec![0; 368_640]).unwrap(), FloppyGeometry::FDD_360K);
        assert_eq!(FloppyGeometry::detect(&vec![0; 737_280]).unwrap(), FloppyGeometry::FDD_720K);
        assert_eq!(FloppyGeometry::detect(&vec![0; 1_228_800]).unwrap(), FloppyGeometry::FDD_1200K);
        assert_eq!(FloppyGeometry::detect(&vec![0; 1_474_560]).unwrap(), FloppyGeometry::FDD_1440K);
        assert!(FloppyGeometry::detect(&vec![0; 12345]).is_err());
    }

    #[test]
    fn chs_mapping_and_bounds_validation() {
        let g = FloppyGeometry::FDD_720K;
        assert_eq!(g.chs_offset(0, 0, 1), Some(0));
        assert_eq!(g.chs_offset(0, 0, 9), Some(8 * 512));
        assert_eq!(g.chs_offset(0, 1, 1), Some(9 * 512));
        assert_eq!(g.chs_offset(79, 1, 9), Some(1439 * 512));
        assert_eq!(g.chs_offset(0, 0, 0), None);
        assert_eq!(g.chs_offset(0, 0, 10), None);
        assert_eq!(g.chs_offset(0, 2, 1), None);
        assert_eq!(g.chs_offset(80, 0, 1), None);
    }

    #[test]
    fn fat12_mkdisk_creates_valid_bpb_and_fats() {
        let img = build_fat12_image(FloppyGeometry::FDD_720K, Some("PS2VFD"));
        assert_eq!(img.len(), 737_280);
        assert_eq!(&img[510..512], &[0x55, 0xAA]);
        assert_eq!(u16::from_le_bytes([img[11], img[12]]), 512);
        assert_eq!(img[13], 2); // 2 sectors/cluster
        assert_eq!(img[16], 2); // 2 FATs
        assert_eq!(u16::from_le_bytes([img[19], img[20]]), 1440);
        assert_eq!(img[21], 0xF9);
        // Both FAT copies start with F9 FF FF
        assert_eq!(&img[512..515], &[0xF9, 0xFF, 0xFF]);
        assert_eq!(&img[512 * 4..512 * 4 + 3], &[0xF9, 0xFF, 0xFF]);
        // Root dir starts at sector 1 + 2*3 = 7 and contains volume label
        assert_eq!(&img[512 * 7..512 * 7 + 11], b"PS2VFD     ");
        assert_eq!(img[512 * 7 + 11], 0x08);
    }

    #[test]
    fn write_protect_dedup_and_media_seq_transitions() {
        let mut vfd = VirtualFloppy::new();

        // Unmounted -> NOT_READY
        let r0 = vfd.handle(&VfdRequest {
            cmd: VFD_READ, seq: 1, cyl: 0, head: 0, sec: 1, aux: 0, payload: vec![],
        });
        assert_eq!(r0.status, BIOS_NOT_READY);
        assert_eq!(r0.flags & FL_MOUNTED, 0);

        // Mount read-only 360K disk -> media_seq = 1
        let d1 = MountedDisk::from_memory(
            "disk1.img",
            build_fat12_image(FloppyGeometry::FDD_360K, Some("DISK1")),
            true,
        ).unwrap();
        vfd.mount(d1);
        assert_eq!(vfd.media_seq, 1);

        // Write fails with BIOS_WRITE_PROTECT
        let w_ro = vfd.handle(&VfdRequest {
            cmd: VFD_WRITE, seq: 2, cyl: 0, head: 0, sec: 2, aux: 0, payload: vec![0xAA; 512],
        });
        assert_eq!(w_ro.status, BIOS_WRITE_PROTECT);
        assert_eq!(w_ro.flags, FL_MOUNTED | FL_WP);

        // Hot-swap to RW 720K disk -> media_seq bumps to 2!
        let d2 = MountedDisk::from_memory(
            "disk2.img",
            build_fat12_image(FloppyGeometry::FDD_720K, Some("DISK2")),
            false,
        ).unwrap();
        vfd.mount(d2);
        assert_eq!(vfd.media_seq, 2);

        // Write succeeds and deduplicates on repeated seq
        let req_w = VfdRequest {
            cmd: VFD_WRITE, seq: 9, cyl: 1, head: 0, sec: 1, aux: 0, payload: vec![0x5A; 512],
        };
        let w1 = vfd.handle(&req_w);
        assert_eq!(w1.status, BIOS_OK);
        assert_eq!(w1.media_seq, 2);
        assert_eq!(w1.cyls, 80);

        // Mutate underlying memory to prove duplicate seq returns cached reply without re-writing
        let off = FloppyGeometry::FDD_720K.chs_offset(1, 0, 1).unwrap();
        vfd.disk.as_mut().unwrap().data[off] = 0x99;
        let w2 = vfd.handle(&req_w);
        assert_eq!(w2.status, BIOS_OK);
        assert_eq!(vfd.stats.dedup_hits, 1);
        assert_eq!(vfd.disk.as_ref().unwrap().data[off], 0x99);

        // Eject -> NOT_READY
        vfd.eject();
        let r_ej = vfd.handle(&VfdRequest {
            cmd: VFD_INFO, seq: 10, cyl: 0, head: 0, sec: 1, aux: 0, payload: vec![],
        });
        assert_eq!(r_ej.status, BIOS_NOT_READY);
        assert_eq!(r_ej.flags & FL_MOUNTED, 0);
    }

    #[test]
    fn fat12_mkdisk_all_standard_geometries_round_trip_bpb() {
        for (spec, expected_len) in [
            ("360k", 368_640),
            ("720k", 737_280),
            ("1200k", 1_228_800),
            ("1440k", 1_474_560),
        ] {
            let geo = FloppyGeometry::from_size_spec(spec).unwrap();
            let img = build_fat12_image(geo, Some("TESTDISK"));
            assert_eq!(img.len(), expected_len);
            assert_eq!(FloppyGeometry::detect(&img).unwrap(), geo);
        }
    }

    #[test]
    fn format_track_fills_track_with_0xf6() {
        let mut vfd = VirtualFloppy::new();
        let disk = MountedDisk::from_memory(
            "fmt.img",
            vec![0x00; FloppyGeometry::FDD_720K.total_bytes()],
            false,
        )
        .unwrap();
        vfd.mount(disk);
        let rsp = vfd.handle(&VfdRequest {
            cmd: VFD_FORMAT,
            seq: 3,
            cyl: 5,
            head: 1,
            sec: 1,
            aux: 9,
            payload: vec![],
        });
        assert_eq!(rsp.status, BIOS_OK);
        let start = FloppyGeometry::FDD_720K.chs_offset(5, 1, 1).unwrap();
        let end = start + 9 * 512;
        assert!(vfd.disk.as_ref().unwrap().data[start..end]
            .iter()
            .all(|&b| b == 0xF6));
        assert_eq!(vfd.disk.as_ref().unwrap().data[start - 1], 0x00);
        assert_eq!(vfd.disk.as_ref().unwrap().data[end], 0x00);
    }
}
