//! ISO-9660 (ECMA-119) and UDF 1.02 (ECMA-167) read-only parser for Windows `.iso` images.
//!
//! Official Windows 10/11 ISOs use UDF 1.02 because `\sources\install.wim` exceeds 4 GiB.
//! This module supports UDF 1.02 first and falls back to ISO-9660 so both modern and custom
//! Windows ISOs can be opened directly from UEFI storage without unpacking them to RAM.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::{ByteExtent, ExtentReader, ReadAt, RecoveryError};

pub const SECTOR_SIZE: u64 = 2048;

/// Which filesystem format was detected inside the Windows `.iso`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsoFilesystemKind {
    Udf,
    Iso9660,
}

/// Resolved file inside an ISO image.
#[derive(Debug, Clone)]
pub struct IsoFileLocation {
    pub path: String,
    pub size: u64,
    pub extents: Vec<ByteExtent>,
    pub kind: IsoFilesystemKind,
}

impl IsoFileLocation {
    pub fn open_reader<'a, R: ReadAt + ?Sized>(&self, iso: &'a R) -> ExtentReader<'a, R> {
        ExtentReader::new(iso, self.extents.clone(), self.size)
    }
}

/// High-level handle to a Windows `.iso` backed by any `ReadAt` source.
pub struct IsoImage<'a, R: ReadAt + ?Sized> {
    reader: &'a R,
    kind: IsoFilesystemKind,
    udf: Option<UdfState>,
    iso9660_root: Option<Iso9660DirExtent>,
    volume_label: String,
}

#[derive(Debug, Clone)]
struct UdfState {
    block_size: u64,
    partition_start_sector: u64,
    root_icb_block: u32,
}

#[derive(Debug, Clone, Copy)]
struct Iso9660DirExtent {
    lba: u32,
    size: u32,
}

impl<'a, R: ReadAt + ?Sized> IsoImage<'a, R> {
    /// Opens an `.iso` image, preferring UDF 1.02 (required for >4 GiB Windows `install.wim`)
    /// and falling back to ISO-9660.
    pub fn open(reader: &'a R) -> Result<Self, RecoveryError> {
        if let Ok((udf, label)) = try_parse_udf(reader) {
            return Ok(Self {
                reader,
                kind: IsoFilesystemKind::Udf,
                udf: Some(udf),
                iso9660_root: None,
                volume_label: label,
            });
        }

        if let Ok((root, label)) = try_parse_iso9660(reader) {
            return Ok(Self {
                reader,
                kind: IsoFilesystemKind::Iso9660,
                udf: None,
                iso9660_root: Some(root),
                volume_label: label,
            });
        }

        Err(RecoveryError::InvalidIso(
            "Neither UDF 1.02 nor ISO-9660 volume descriptors found",
        ))
    }

    pub fn kind(&self) -> IsoFilesystemKind {
        self.kind
    }

    pub fn volume_label(&self) -> &str {
        &self.volume_label
    }

    /// Resolves a case-insensitive path like `sources/install.wim` inside the ISO.
    pub fn find_file(&self, path: &str) -> Result<IsoFileLocation, RecoveryError> {
        let segments: Vec<&str> = path
            .split(|c| c == '/' || c == '\\')
            .filter(|s| !s.is_empty())
            .collect();
        if segments.is_empty() {
            return Err(RecoveryError::PathNotFound(String::from(path)));
        }

        match self.kind {
            IsoFilesystemKind::Udf => {
                let udf = self
                    .udf
                    .as_ref()
                    .ok_or(RecoveryError::InvalidUdf("Missing UDF state"))?;
                let (size, extents) = udf_resolve_path(self.reader, udf, &segments)?;
                Ok(IsoFileLocation {
                    path: String::from(path),
                    size,
                    extents,
                    kind: IsoFilesystemKind::Udf,
                })
            }
            IsoFilesystemKind::Iso9660 => {
                let root = self
                    .iso9660_root
                    .ok_or(RecoveryError::InvalidIso("Missing ISO-9660 root"))?;
                let (size, extents) = iso9660_resolve_path(self.reader, root, &segments)?;
                Ok(IsoFileLocation {
                    path: String::from(path),
                    size,
                    extents,
                    kind: IsoFilesystemKind::Iso9660,
                })
            }
        }
    }

    /// Lists regular files in the root directory whose names match `*.iso` (case-insensitive).
    /// Enables booting a single all-in-one VMware UEFI recovery `.iso` that embeds one or more
    /// Windows `.iso` images directly inside its UDF 1.02 root directory.
    pub fn list_root_iso_files(&self) -> Result<Vec<IsoFileLocation>, RecoveryError> {
        match self.kind {
            IsoFilesystemKind::Udf => {
                let udf = self
                    .udf
                    .as_ref()
                    .ok_or(RecoveryError::InvalidUdf("Missing UDF state"))?;
                udf_list_root_isos(self.reader, udf)
            }
            IsoFilesystemKind::Iso9660 => {
                let root = self
                    .iso9660_root
                    .ok_or(RecoveryError::InvalidIso("Missing ISO-9660 root"))?;
                iso9660_list_root_isos(self.reader, root)
            }
        }
    }

    /// Locates the standard Windows installation image inside the ISO
    /// (`sources/install.wim`, `sources/install.esd`, or `sources/install.swm`).
    pub fn find_windows_install_image(&self) -> Result<IsoFileLocation, RecoveryError> {
        const CANDIDATES: &[&str] = &[
            "sources/install.wim",
            "sources/install.esd",
            "sources/install.swm",
            "x64/sources/install.wim",
            "x64/sources/install.esd",
        ];
        for &candidate in CANDIDATES {
            if let Ok(loc) = self.find_file(candidate) {
                return Ok(loc);
            }
        }
        Err(RecoveryError::PathNotFound(String::from(
            "sources/install.wim (or install.esd)",
        )))
    }
}

// ============================================================================
// UDF 1.02 (ECMA-167) Parser
// ============================================================================

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// Validates a 16-byte ECMA-167 Descriptor Tag checksum and returns its Tag Identifier.
fn udf_tag_id(sector: &[u8]) -> Option<u16> {
    if sector.len() < 16 {
        return None;
    }
    let mut sum: u8 = 0;
    for (i, &byte) in sector[..16].iter().enumerate() {
        if i != 4 {
            sum = sum.wrapping_add(byte);
        }
    }
    if sum != sector[4] {
        return None;
    }
    Some(le16(sector, 0))
}

fn decode_osta_compressed_unicode(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    match raw[0] {
        8 => raw[1..].iter().map(|&c| c as char).collect(),
        16 => {
            let mut units = Vec::with_capacity((raw.len() - 1) / 2);
            let mut i = 1;
            while i + 1 < raw.len() {
                units.push(u16::from_be_bytes([raw[i], raw[i + 1]]));
                i += 2;
            }
            String::from_utf16_lossy(&units)
        }
        _ => String::new(),
    }
}

fn decode_udf_dstring(field: &[u8]) -> String {
    if field.is_empty() {
        return String::new();
    }
    let len = *field.last().unwrap_or(&0) as usize;
    let clamped = len.min(field.len().saturating_sub(1));
    decode_osta_compressed_unicode(&field[..clamped])
}

fn try_parse_udf<R: ReadAt + ?Sized>(reader: &R) -> Result<(UdfState, String), RecoveryError> {
    // Anchor Volume Descriptor Pointer (AVDP) at sector 256
    let mut sector = [0u8; SECTOR_SIZE as usize];
    reader.read_exact_at(256 * SECTOR_SIZE, &mut sector)?;
    if udf_tag_id(&sector) != Some(2) {
        return Err(RecoveryError::InvalidUdf("Missing AVDP at sector 256"));
    }

    let mvds_len = le32(&sector, 16) as u64;
    let mvds_loc = le32(&sector, 20) as u64;
    let mvds_sectors = (mvds_len / SECTOR_SIZE).min(64);

    let mut partition_start: Option<u64> = None;
    let mut block_size: u64 = SECTOR_SIZE;
    let mut fsd_block: Option<u32> = None;
    let mut label = String::new();

    for i in 0..mvds_sectors {
        reader.read_exact_at((mvds_loc + i) * SECTOR_SIZE, &mut sector)?;
        let Some(tag) = udf_tag_id(&sector) else {
            break;
        };
        match tag {
            5 => {
                // Partition Descriptor
                partition_start = Some(le32(&sector, 188) as u64);
            }
            6 => {
                // Logical Volume Descriptor
                label = decode_udf_dstring(&sector[84..212]);
                let bs = le32(&sector, 212) as u64;
                if bs >= 512 && bs.is_power_of_two() {
                    block_size = bs;
                }
                // LogicalVolumeContentsUse (16-byte long_ad) at offset 248
                fsd_block = Some(le32(&sector, 252));
            }
            8 => break, // Terminating Descriptor
            _ => {}
        }
    }

    let partition_start_sector = partition_start
        .ok_or(RecoveryError::InvalidUdf("Partition Descriptor not found"))?;
    let fsd_blk = fsd_block
        .ok_or(RecoveryError::InvalidUdf("Logical Volume Descriptor not found"))?;

    // Read File Set Descriptor (Tag 256)
    let fsd_offset = partition_start_sector * SECTOR_SIZE + (fsd_blk as u64) * block_size;
    reader.read_exact_at(fsd_offset, &mut sector)?;
    if udf_tag_id(&sector) != Some(256) {
        return Err(RecoveryError::InvalidUdf("Invalid File Set Descriptor"));
    }
    // Root Directory ICB (long_ad) at offset 400 -> block at +404
    let root_icb_block = le32(&sector, 404);

    Ok((
        UdfState {
            block_size,
            partition_start_sector,
            root_icb_block,
        },
        label,
    ))
}

struct UdfFileEntry {
    is_dir: bool,
    size: u64,
    extents: Vec<ByteExtent>,
    inline_data: Option<Vec<u8>>,
}

fn udf_read_file_entry<R: ReadAt + ?Sized>(
    reader: &R,
    udf: &UdfState,
    icb_block: u32,
) -> Result<UdfFileEntry, RecoveryError> {
    let mut buf = vec![0u8; udf.block_size as usize];
    let fe_off = udf.partition_start_sector * SECTOR_SIZE + (icb_block as u64) * udf.block_size;
    reader.read_exact_at(fe_off, &mut buf)?;

    let tag = udf_tag_id(&buf).ok_or(RecoveryError::InvalidUdf("Bad File Entry tag"))?;
    let (l_ea, l_ad, ad_base) = match tag {
        261 => (le32(&buf, 168) as usize, le32(&buf, 172) as usize, 176usize),
        266 => (le32(&buf, 208) as usize, le32(&buf, 212) as usize, 216usize),
        _ => return Err(RecoveryError::InvalidUdf("Unexpected ICB tag (not FE/EFE)")),
    };

    let file_type = buf[27];
    let is_dir = file_type == 4;
    let icb_flags = le16(&buf, 34);
    let ad_type = icb_flags & 0x0007;
    let info_length = le64(&buf, 56);

    let ad_start = ad_base
        .checked_add(l_ea)
        .ok_or(RecoveryError::InvalidUdf("EA overflow"))?;
    let ad_end = ad_start
        .checked_add(l_ad)
        .ok_or(RecoveryError::InvalidUdf("AD overflow"))?;
    if ad_end > buf.len() {
        return Err(RecoveryError::InvalidUdf("Allocation descriptors out of bounds"));
    }

    let ad_slice = &buf[ad_start..ad_end];
    let part_byte_base = udf.partition_start_sector * SECTOR_SIZE;

    match ad_type {
        0 => {
            // Short Allocation Descriptors (8 bytes each)
            let mut extents = Vec::new();
            let mut pos = 0;
            while pos + 8 <= ad_slice.len() {
                let raw_len = le32(ad_slice, pos);
                let ext_type = raw_len >> 30;
                let len = (raw_len & 0x3FFF_FFFF) as u64;
                let blk = le32(ad_slice, pos + 4) as u64;
                if len > 0 && ext_type == 0 {
                    extents.push(ByteExtent {
                        offset: part_byte_base + blk * udf.block_size,
                        length: len,
                    });
                }
                pos += 8;
            }
            Ok(UdfFileEntry {
                is_dir,
                size: info_length,
                extents,
                inline_data: None,
            })
        }
        1 => {
            // Long Allocation Descriptors (16 bytes each)
            let mut extents = Vec::new();
            let mut pos = 0;
            while pos + 16 <= ad_slice.len() {
                let raw_len = le32(ad_slice, pos);
                let ext_type = raw_len >> 30;
                let len = (raw_len & 0x3FFF_FFFF) as u64;
                let blk = le32(ad_slice, pos + 4) as u64;
                if len > 0 && ext_type == 0 {
                    extents.push(ByteExtent {
                        offset: part_byte_base + blk * udf.block_size,
                        length: len,
                    });
                }
                pos += 16;
            }
            Ok(UdfFileEntry {
                is_dir,
                size: info_length,
                extents,
                inline_data: None,
            })
        }
        3 => {
            // Data embedded inline inside Allocation Descriptors area
            Ok(UdfFileEntry {
                is_dir,
                size: info_length,
                extents: Vec::new(),
                inline_data: Some(ad_slice.to_vec()),
            })
        }
        _ => Err(RecoveryError::InvalidUdf("Unsupported UDF AD type")),
    }
}

fn udf_resolve_path<R: ReadAt + ?Sized>(
    reader: &R,
    udf: &UdfState,
    segments: &[&str],
) -> Result<(u64, Vec<ByteExtent>), RecoveryError> {
    let mut current_icb = udf.root_icb_block;

    for (idx, &target_seg) in segments.iter().enumerate() {
        let fe = udf_read_file_entry(reader, udf, current_icb)?;
        if !fe.is_dir {
            return Err(RecoveryError::PathNotFound(String::from(target_seg)));
        }

        // Read entire directory stream (typically a few KiB)
        let dir_bytes = if let Some(inline) = fe.inline_data {
            inline
        } else {
            let dir_len = usize::try_from(fe.size.min(4 * 1024 * 1024))
                .map_err(|_| RecoveryError::InvalidUdf("Directory too large"))?;
            let mut out = vec![0u8; dir_len];
            let ext_reader = ExtentReader::new(reader, fe.extents, fe.size);
            ext_reader.read_exact_at(0, &mut out)?;
            out
        };

        let mut pos = 0usize;
        let mut matched_icb: Option<u32> = None;

        while pos + 38 <= dir_bytes.len() {
            if udf_tag_id(&dir_bytes[pos..]) != Some(257) {
                break;
            }
            let characteristics = dir_bytes[pos + 18];
            let l_fi = dir_bytes[pos + 19] as usize;
            let child_icb_block = le32(&dir_bytes, pos + 24);
            let l_iu = le16(&dir_bytes, pos + 36) as usize;

            let name_start = pos + 38 + l_iu;
            let name_end = name_start + l_fi;
            if name_end > dir_bytes.len() {
                break;
            }

            let is_deleted = (characteristics & 0x04) != 0;
            let is_parent = (characteristics & 0x08) != 0;
            if !is_deleted && !is_parent && l_fi > 0 {
                let name = decode_osta_compressed_unicode(&dir_bytes[name_start..name_end]);
                if name.eq_ignore_ascii_case(target_seg) {
                    matched_icb = Some(child_icb_block);
                    break;
                }
            }

            let record_len = ((38 + l_iu + l_fi) + 3) & !3;
            if record_len == 0 {
                break;
            }
            pos += record_len;
        }

        let next_icb = matched_icb
            .ok_or_else(|| RecoveryError::PathNotFound(String::from(target_seg)))?;
        if idx + 1 == segments.len() {
            let target_fe = udf_read_file_entry(reader, udf, next_icb)?;
            if target_fe.is_dir {
                return Err(RecoveryError::PathNotFound(String::from(target_seg)));
            }
            return Ok((target_fe.size, target_fe.extents));
        }
        current_icb = next_icb;
    }

    Err(RecoveryError::PathNotFound(String::from("empty path")))
}

fn udf_list_root_isos<R: ReadAt + ?Sized>(
    reader: &R,
    udf: &UdfState,
) -> Result<Vec<IsoFileLocation>, RecoveryError> {
    let fe = udf_read_file_entry(reader, udf, udf.root_icb_block)?;
    if !fe.is_dir {
        return Ok(Vec::new());
    }
    let dir_bytes = if let Some(inline) = fe.inline_data {
        inline
    } else {
        let dir_len = usize::try_from(fe.size.min(4 * 1024 * 1024))
            .map_err(|_| RecoveryError::InvalidUdf("Directory too large"))?;
        let mut out = vec![0u8; dir_len];
        let ext_reader = ExtentReader::new(reader, fe.extents, fe.size);
        ext_reader.read_exact_at(0, &mut out)?;
        out
    };

    let mut found = Vec::new();
    let mut pos = 0usize;
    while pos + 38 <= dir_bytes.len() {
        if udf_tag_id(&dir_bytes[pos..]) != Some(257) {
            break;
        }
        let characteristics = dir_bytes[pos + 18];
        let l_fi = dir_bytes[pos + 19] as usize;
        let child_icb_block = le32(&dir_bytes, pos + 24);
        let l_iu = le16(&dir_bytes, pos + 36) as usize;
        let name_start = pos + 38 + l_iu;
        let name_end = name_start + l_fi;
        if name_end > dir_bytes.len() {
            break;
        }

        let is_dir = (characteristics & 0x02) != 0;
        let is_deleted = (characteristics & 0x04) != 0;
        let is_parent = (characteristics & 0x08) != 0;
        if !is_dir && !is_deleted && !is_parent && l_fi > 0 {
            let name = decode_osta_compressed_unicode(&dir_bytes[name_start..name_end]);
            if name.to_ascii_lowercase().ends_with(".iso") {
                if let Ok(child_fe) = udf_read_file_entry(reader, udf, child_icb_block) {
                    if !child_fe.is_dir {
                        found.push(IsoFileLocation {
                            path: name,
                            size: child_fe.size,
                            extents: child_fe.extents,
                            kind: IsoFilesystemKind::Udf,
                        });
                    }
                }
            }
        }

        let record_len = ((38 + l_iu + l_fi) + 3) & !3;
        if record_len == 0 {
            break;
        }
        pos += record_len;
    }

    Ok(found)
}

// ============================================================================
// ISO-9660 (ECMA-119) Fallback Parser
// ============================================================================

fn try_parse_iso9660<R: ReadAt + ?Sized>(
    reader: &R,
) -> Result<(Iso9660DirExtent, String), RecoveryError> {
    let mut sector = [0u8; SECTOR_SIZE as usize];
    for vd_sec in 16u64..32u64 {
        reader.read_exact_at(vd_sec * SECTOR_SIZE, &mut sector)?;
        if &sector[1..6] != b"CD001" {
            continue;
        }
        let vd_type = sector[0];
        if vd_type == 1 {
            // Primary Volume Descriptor
            let label_raw = &sector[40..72];
            let label = core::str::from_utf8(label_raw)
                .unwrap_or("")
                .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
                .into();
            let root_rec = &sector[156..190];
            let lba = le32(root_rec, 2);
            let size = le32(root_rec, 10);
            return Ok((Iso9660DirExtent { lba, size }, label));
        }
        if vd_type == 255 {
            break;
        }
    }
    Err(RecoveryError::InvalidIso("Primary Volume Descriptor not found"))
}

fn iso9660_resolve_path<R: ReadAt + ?Sized>(
    reader: &R,
    root: Iso9660DirExtent,
    segments: &[&str],
) -> Result<(u64, Vec<ByteExtent>), RecoveryError> {
    let mut cur = root;

    for (idx, &target_seg) in segments.iter().enumerate() {
        let dir_size = (cur.size as usize).min(4 * 1024 * 1024);
        let mut dir_buf = vec![0u8; dir_size];
        reader.read_exact_at((cur.lba as u64) * SECTOR_SIZE, &mut dir_buf)?;

        let mut pos = 0usize;
        let mut found: Option<(u32, u32, bool)> = None;

        while pos < dir_buf.len() {
            let rec_len = dir_buf[pos] as usize;
            if rec_len == 0 {
                // Advance to next 2048-byte sector boundary
                pos = ((pos / SECTOR_SIZE as usize) + 1) * SECTOR_SIZE as usize;
                continue;
            }
            if pos + rec_len > dir_buf.len() || rec_len < 34 {
                break;
            }

            let lba = le32(&dir_buf, pos + 2);
            let data_len = le32(&dir_buf, pos + 10);
            let flags = dir_buf[pos + 25];
            let name_len = dir_buf[pos + 32] as usize;
            if pos + 33 + name_len <= dir_buf.len() {
                let raw_name = &dir_buf[pos + 33..pos + 33 + name_len];
                if let Ok(name_str) = core::str::from_utf8(raw_name) {
                    // Strip ";1" version suffix
                    let clean = name_str.split(';').next().unwrap_or(name_str);
                    let clean = clean.trim_end_matches('.');
                    if clean.eq_ignore_ascii_case(target_seg) {
                        found = Some((lba, data_len, (flags & 0x02) != 0));
                        break;
                    }
                }
            }
            pos += rec_len;
        }

        let (lba, data_len, is_dir) = found
            .ok_or_else(|| RecoveryError::PathNotFound(String::from(target_seg)))?;

        if idx + 1 == segments.len() {
            if is_dir {
                return Err(RecoveryError::PathNotFound(String::from(target_seg)));
            }
            return Ok((
                data_len as u64,
                vec![ByteExtent {
                    offset: (lba as u64) * SECTOR_SIZE,
                    length: data_len as u64,
                }],
            ));
        }

        if !is_dir {
            return Err(RecoveryError::PathNotFound(String::from(target_seg)));
        }
        cur = Iso9660DirExtent {
            lba,
            size: data_len,
        };
    }

    Err(RecoveryError::PathNotFound(String::from("empty path")))
}

fn iso9660_list_root_isos<R: ReadAt + ?Sized>(
    reader: &R,
    root: Iso9660DirExtent,
) -> Result<Vec<IsoFileLocation>, RecoveryError> {
    let dir_size = (root.size as usize).min(4 * 1024 * 1024);
    let mut dir_buf = vec![0u8; dir_size];
    reader.read_exact_at((root.lba as u64) * SECTOR_SIZE, &mut dir_buf)?;

    let mut found = Vec::new();
    let mut pos = 0usize;
    while pos < dir_buf.len() {
        let rec_len = dir_buf[pos] as usize;
        if rec_len == 0 {
            pos = ((pos / SECTOR_SIZE as usize) + 1) * SECTOR_SIZE as usize;
            continue;
        }
        if pos + rec_len > dir_buf.len() || rec_len < 34 {
            break;
        }
        let lba = le32(&dir_buf, pos + 2);
        let data_len = le32(&dir_buf, pos + 10);
        let flags = dir_buf[pos + 25];
        let name_len = dir_buf[pos + 32] as usize;
        let is_dir = (flags & 0x02) != 0;
        if !is_dir && pos + 33 + name_len <= dir_buf.len() {
            if let Ok(raw_name) = core::str::from_utf8(&dir_buf[pos + 33..pos + 33 + name_len]) {
                let clean = raw_name.split(';').next().unwrap_or(raw_name).trim_end_matches('.');
                if clean.to_ascii_lowercase().ends_with(".iso") {
                    found.push(IsoFileLocation {
                        path: String::from(clean),
                        size: data_len as u64,
                        extents: vec![ByteExtent {
                            offset: (lba as u64) * SECTOR_SIZE,
                            length: data_len as u64,
                        }],
                        kind: IsoFilesystemKind::Iso9660,
                    });
                }
            }
        }
        pos += rec_len;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;

    #[test]
    fn parses_synthetic_iso9660_with_install_wim() {
        // Build a minimal 20-sector ISO-9660 image containing /SOURCES/INSTALL.WIM
        let mut img = vec![0u8; 22 * SECTOR_SIZE as usize];

        // Sector 16: Primary Volume Descriptor
        let pvd = &mut img[16 * 2048..17 * 2048];
        pvd[0] = 1;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        pvd[40..51].copy_from_slice(b"WIN11_TEST ");
        // Root directory record at offset 156 -> LBA 18, size 2048
        pvd[156] = 34;
        pvd[158..162].copy_from_slice(&18u32.to_le_bytes());
        pvd[166..170].copy_from_slice(&2048u32.to_le_bytes());
        pvd[181] = 0x02;

        // Sector 18: Root directory -> entry "SOURCES" at LBA 19
        let root_dir = &mut img[18 * 2048..19 * 2048];
        let name = b"SOURCES";
        let rec_len = (33 + name.len() + 1) & !1;
        root_dir[0] = rec_len as u8;
        root_dir[2..6].copy_from_slice(&19u32.to_le_bytes());
        root_dir[10..14].copy_from_slice(&2048u32.to_le_bytes());
        root_dir[25] = 0x02; // directory
        root_dir[32] = name.len() as u8;
        root_dir[33..33 + name.len()].copy_from_slice(name);

        // Sector 19: SOURCES directory -> entry "INSTALL.WIM;1" at LBA 20, 8 bytes
        let src_dir = &mut img[19 * 2048..20 * 2048];
        let fname = b"INSTALL.WIM;1";
        let frec_len = (33 + fname.len() + 1) & !1;
        src_dir[0] = frec_len as u8;
        src_dir[2..6].copy_from_slice(&20u32.to_le_bytes());
        src_dir[10..14].copy_from_slice(&8u32.to_le_bytes());
        src_dir[25] = 0x00; // regular file
        src_dir[32] = fname.len() as u8;
        src_dir[33..33 + fname.len()].copy_from_slice(fname);

        // Sector 20: WIM magic bytes
        img[20 * 2048..20 * 2048 + 8].copy_from_slice(b"MSWIM\0\0\0");

        let reader = SliceReader(&img);
        let iso = IsoImage::open(&reader).expect("open iso9660");
        assert_eq!(iso.kind(), IsoFilesystemKind::Iso9660);
        assert_eq!(iso.volume_label(), "WIN11_TEST");

        let loc = iso.find_windows_install_image().expect("find install.wim");
        assert_eq!(loc.size, 8);
        let wim_reader = loc.open_reader(&reader);
        let mut magic = [0u8; 8];
        wim_reader.read_exact_at(0, &mut magic).unwrap();
        assert_eq!(&magic, b"MSWIM\0\0\0");
    }
}
