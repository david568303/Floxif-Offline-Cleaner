//! Legacy BIOS storage scanner over `INT 13h` LBA Extended Reads.
//!
//! Scans BIOS hard drives `0x80..0x8F` (including USB flash drives and internal IDE/SATA/SCSI/NVMe
//! drives), parses BOTH Legacy MBR/EBR and GPT partition tables, detects offline Windows NTFS
//! installations (including exact OS version/edition/build/arch), and catalogs all `*.iso` files
//! stored on NTFS partitions (such as Partition 2 `WINISOS` on the recovery USB).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use recovery_core::iso::IsoImage;
use recovery_core::mbr::parse_mbr_partitions;
use recovery_core::ntfs::NtfsVolume;
use recovery_core::wim::{WimArchive, WimImageInfo};
use recovery_core::winver::{detect_installed_windows, InstalledWindowsInfo};
use recovery_core::{ExtentReader, ReadAt, RecoveryError, WriteAt};

use crate::bios;

/// `ReadAt` adapter backed by BIOS `INT 13h AH=42h` LBA reads.
#[derive(Debug, Clone, Copy)]
pub struct BiosDiskReader {
    pub drive: u8,
    pub sector_size: usize,
    pub total_sectors: u64,
}

impl BiosDiskReader {
    pub fn probe(drive: u8) -> Option<Self> {
        let (total_sectors, bps) = bios::query_drive_params(drive)?;
        Some(Self {
            drive,
            sector_size: bps as usize,
            total_sectors,
        })
    }
}

impl ReadAt for BiosDiskReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        let total_size = self.size();
        if offset >= total_size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = (total_size - offset).min(buf.len() as u64) as usize;
        let bs = self.sector_size as u64;
        let start_lba = offset / bs;
        let lead_skip = (offset % bs) as usize;
        let end_byte = offset + to_read as u64;
        let end_lba = (end_byte + bs - 1) / bs;
        let sec_count = (end_lba - start_lba) as usize;

        let mut raw = vec![0u8; sec_count * self.sector_size];
        // Read in chunks of <= 64 sectors
        let mut lba = start_lba;
        let mut rem = sec_count;
        let mut pos = 0usize;
        while rem > 0 {
            let chunk = rem.min(64) as u16;
            let bytes = (chunk as usize) * self.sector_size;
            bios::read_sectors_lba(
                self.drive,
                lba,
                chunk,
                self.sector_size,
                &mut raw[pos..pos + bytes],
            )?;
            lba += chunk as u64;
            rem -= chunk as usize;
            pos += bytes;
        }

        buf[..to_read].copy_from_slice(&raw[lead_skip..lead_skip + to_read]);
        Ok(to_read)
    }

    fn size(&self) -> u64 {
        self.total_sectors.saturating_mul(self.sector_size as u64)
    }
}

/// Partition slice descriptor on a BIOS drive.
#[derive(Debug, Clone, Copy)]
pub struct BiosPartitionSlice {
    pub disk: BiosDiskReader,
    pub byte_offset: u64,
    pub byte_length: u64,
    #[allow(dead_code)]
    pub is_gpt: bool,
}

impl BiosPartitionSlice {
    pub fn open_reader(&self) -> ExtentReader<'_, BiosDiskReader> {
        ExtentReader::single(&self.disk, self.byte_offset, self.byte_length)
    }

    pub fn open_writer(&self) -> BiosPartitionIo {
        BiosPartitionIo { slice: *self }
    }
}

/// Read-write partition handle over BIOS `INT 13h` (`AH=42h` read / `AH=43h` write)
/// with automatic read-modify-write for sub-sector writes.
pub struct BiosPartitionIo {
    slice: BiosPartitionSlice,
}

impl ReadAt for BiosPartitionIo {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if offset >= self.slice.byte_length || buf.is_empty() {
            return Ok(0);
        }
        let max_read = (self.slice.byte_length - offset).min(buf.len() as u64) as usize;
        self.slice
            .disk
            .read_at(self.slice.byte_offset + offset, &mut buf[..max_read])
    }

    fn size(&self) -> u64 {
        self.slice.byte_length
    }
}

impl WriteAt for BiosPartitionIo {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, RecoveryError> {
        if offset >= self.slice.byte_length || data.is_empty() {
            return Ok(0);
        }
        let to_write = (self.slice.byte_length - offset).min(data.len() as u64) as usize;
        let abs_off = self.slice.byte_offset + offset;
        let bs = self.slice.disk.sector_size as u64;
        let start_lba = abs_off / bs;
        let lead_skip = (abs_off % bs) as usize;
        let end_byte = abs_off + to_write as u64;
        let end_lba = (end_byte + bs - 1) / bs;
        let sec_count = (end_lba - start_lba) as usize;

        let mut raw = vec![0u8; sec_count * self.slice.disk.sector_size];
        // Read-modify-write boundary sectors if unaligned
        if lead_skip != 0 || (end_byte % bs) != 0 {
            self.slice.disk.read_exact_at(start_lba * bs, &mut raw)?;
        }
        raw[lead_skip..lead_skip + to_write].copy_from_slice(&data[..to_write]);

        let mut lba = start_lba;
        let mut rem = sec_count;
        let mut pos = 0usize;
        while rem > 0 {
            let chunk = rem.min(64) as u16;
            let bytes = (chunk as usize) * self.slice.disk.sector_size;
            bios::write_sectors_lba(
                self.slice.disk.drive,
                lba,
                chunk,
                self.slice.disk.sector_size,
                &raw[pos..pos + bytes],
            )?;
            lba += chunk as u64;
            rem -= chunk as usize;
            pos += bytes;
        }
        Ok(to_write)
    }

    fn flush(&mut self) -> Result<(), RecoveryError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct DiscoveredWindowsTarget {
    pub slice: BiosPartitionSlice,
    #[allow(dead_code)]
    pub volume_serial: u64,
    pub volume_dirty: bool,
    pub has_active_hiberfil: bool,
    pub installed_os: Option<InstalledWindowsInfo>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredIsoSource {
    pub slice: BiosPartitionSlice,
    #[allow(dead_code)]
    pub volume_serial: u64,
    pub filename: String,
    #[allow(dead_code)]
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct InspectedIsoEntry {
    pub source: DiscoveredIsoSource,
    #[allow(dead_code)]
    pub volume_label: String,
    #[allow(dead_code)]
    pub wim_path: String,
    #[allow(dead_code)]
    pub wim_compression: String,
    pub editions: Vec<WimImageInfo>,
    pub inspect_error: Option<String>,
}

pub struct BiosScanResult {
    #[allow(dead_code)]
    pub drives_found: usize,
    pub windows_targets: Vec<DiscoveredWindowsTarget>,
    pub iso_sources: Vec<DiscoveredIsoSource>,
}

/// Scans BIOS drives `0x80..0x8F` for offline Windows NTFS partitions and NTFS-hosted `*.iso` files.
pub fn scan_all_bios_storage() -> BiosScanResult {
    let mut drives_found = 0usize;
    let mut windows_targets = Vec::new();
    let mut iso_sources = Vec::new();
    let mut seen_volumes: Vec<(u64, u64)> = Vec::new();

    for drive in 0x80u8..=0x8Fu8 {
        let Some(disk) = BiosDiskReader::probe(drive) else {
            continue;
        };
        drives_found += 1;

        let slices = discover_disk_partitions(disk);
        for slice in slices {
            let reader = slice.open_reader();
            let Ok(ntfs) = NtfsVolume::open(&reader) else {
                continue;
            };
            let key = (ntfs.bpb.volume_serial, ntfs.bpb.total_sectors);
            if seen_volumes.contains(&key) {
                continue;
            }
            seen_volumes.push(key);

            if let Ok(report) = ntfs.check_safety_and_windows() {
                if report.has_windows_kernel {
                    let installed_os = detect_installed_windows(&ntfs).ok();
                    windows_targets.push(DiscoveredWindowsTarget {
                        slice,
                        volume_serial: ntfs.bpb.volume_serial,
                        volume_dirty: report.volume_dirty,
                        has_active_hiberfil: report.has_active_hiberfil,
                        installed_os,
                    });
                }
            }

            if let Ok(names) = ntfs.list_root_names() {
                for name in names {
                    if name.to_ascii_lowercase().ends_with(".iso") {
                        if let Ok(file_r) = ntfs.open_file_reader(&name) {
                            iso_sources.push(DiscoveredIsoSource {
                                slice,
                                volume_serial: ntfs.bpb.volume_serial,
                                filename: name,
                                size_bytes: file_r.size(),
                            });
                        }
                    }
                }
            }
        }
    }

    BiosScanResult {
        drives_found,
        windows_targets,
        iso_sources,
    }
}

/// Parses MBR (primary + EBR logical) or GPT partition entries on a BIOS drive.
fn discover_disk_partitions(disk: BiosDiskReader) -> Vec<BiosPartitionSlice> {
    let mut out = Vec::new();

    // 1. Try MBR first (handles Legacy-BIOS Windows disks and our dual-boot USB drive)
    if let Ok(Some(parts)) = parse_mbr_partitions(&disk) {
        for p in parts {
            if p.is_ntfs_candidate() {
                out.push(BiosPartitionSlice {
                    disk,
                    byte_offset: p.byte_offset(),
                    byte_length: p.byte_length(),
                    is_gpt: false,
                });
            }
        }
        return out;
    }

    // 2. Fallback: Minimal GPT Header (LBA 1, "EFI PART") parser
    let mut lba1 = [0u8; 512];
    if disk.read_exact_at(512, &mut lba1).is_err() || &lba1[0..8] != b"EFI PART" {
        return out;
    }
    let entries_lba = u64::from_le_bytes(lba1[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(lba1[80..84].try_into().unwrap()).min(128) as usize;
    let entry_size = u32::from_le_bytes(lba1[84..88].try_into().unwrap()) as usize;
    if entry_size < 128 || entry_size > 512 {
        return out;
    }

    let table_bytes = num_entries * entry_size;
    let mut table = vec![0u8; table_bytes];
    if disk.read_exact_at(entries_lba * 512, &mut table).is_err() {
        return out;
    }

    for i in 0..num_entries {
        let e = &table[i * entry_size..(i + 1) * entry_size];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
        if last_lba >= first_lba {
            let sectors = (last_lba - first_lba).saturating_add(1);
            out.push(BiosPartitionSlice {
                disk,
                byte_offset: first_lba.saturating_mul(512),
                byte_length: sectors.saturating_mul(512),
                is_gpt: true,
            });
        }
    }
    out
}

pub fn inspect_iso_catalog(src: DiscoveredIsoSource) -> InspectedIsoEntry {
    let slice_reader = src.slice.open_reader();
    let ntfs = match NtfsVolume::open(&slice_reader) {
        Ok(n) => n,
        Err(e) => return err_entry(src, format!("{}", e)),
    };
    let iso_reader = match ntfs.open_file_reader(&src.filename) {
        Ok(r) => r,
        Err(e) => return err_entry(src, format!("{}", e)),
    };
    let iso = match IsoImage::open(&iso_reader) {
        Ok(i) => i,
        Err(e) => return err_entry(src, format!("{}", e)),
    };
    let volume_label = iso.volume_label().to_string();
    let wim_loc = match iso.find_windows_install_image() {
        Ok(l) => l,
        Err(e) => return err_entry(src, format!("{}", e)),
    };
    let wim_reader = wim_loc.open_reader(&iso_reader);
    let wim = match WimArchive::open(&wim_reader) {
        Ok(w) => w,
        Err(e) => return err_entry(src, format!("{}", e)),
    };
    let editions = wim.list_images().unwrap_or_default();
    let wim_compression = format!("{:?}", wim.header.compression);

    InspectedIsoEntry {
        source: src,
        volume_label,
        wim_path: wim_loc.path,
        wim_compression,
        editions,
        inspect_error: None,
    }
}

fn err_entry(src: DiscoveredIsoSource, err: String) -> InspectedIsoEntry {
    InspectedIsoEntry {
        source: src,
        volume_label: String::new(),
        wim_path: String::new(),
        wim_compression: String::new(),
        editions: Vec::new(),
        inspect_error: Some(err),
    }
}
