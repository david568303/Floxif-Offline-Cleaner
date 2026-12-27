//! `#![no_std]` NTFS partition reader, integrity checker, and write-safety guard.
//!
//! Operates directly over raw UEFI `BlockIO` partitions (`ReadAt`) without requiring an
//! external UEFI NTFS filesystem driver. Supports:
//! - NTFS Boot Sector (BPB) validation
//! - MFT record reading with Update Sequence Array (USA) fixup verification
//! - Resident and non-resident `$DATA` attribute decoding (mapping-pair data runs)
//! - Directory B-tree traversal (`$INDEX_ROOT` and `$INDEX_ALLOCATION`)
//! - `$Volume` dirty flag detection and `hiberfil.sys` detection (refuses unsafe writes
//!   if Windows Fast Startup / hibernation left dirty state on the volume)
//! - Direct SHA-1 hashing of existing Windows system files on disk

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use crate::sha1::Sha1;
use crate::{ByteExtent, ReadAt, RecoveryError};

const ATTR_END: u32 = 0xFFFF_FFFF;
const ATTR_DATA: u32 = 0x80;
const ATTR_VOLUME_INFORMATION: u32 = 0x70;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_REPARSE_POINT: u32 = 0xC0;

/// MFT record number for `$Volume` (holds dirty bit in `$VOLUME_INFORMATION`).
const MFT_RECORD_VOLUME: u64 = 3;
/// MFT record number for root directory `\`.
pub const MFT_RECORD_ROOT: u64 = 5;

/// A child entry discovered inside an NTFS directory (`$I30`).
#[derive(Debug, Clone)]
pub struct NtfsDirEntry {
    pub name: String,
    pub mft_id: u64,
    pub is_dir: bool,
    pub is_reparse: bool,
}

/// Parsed NTFS BIOS Parameter Block (BPB).
#[derive(Debug, Clone, Copy)]
pub struct NtfsBpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub cluster_size: u64,
    pub total_sectors: u64,
    pub mft_cluster: u64,
    pub mft_record_size: u32,
    pub index_block_size: u32,
    pub volume_serial: u64,
}

/// Decoded NTFS `$DATA` stream storage layout.
#[derive(Debug, Clone)]
pub enum NtfsDataStream {
    Resident(Vec<u8>),
    NonResident {
        logical_size: u64,
        allocated_size: u64,
        /// Disk byte extents (sparse runs represented by `offset == u64::MAX`).
        extents: Vec<ByteExtent>,
    },
}

/// Volume health / write-safety status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsSafetyReport {
    pub volume_dirty: bool,
    pub has_active_hiberfil: bool,
    pub has_windows_kernel: bool,
}

impl NtfsSafetyReport {
    pub fn is_safe_for_offline_write(&self) -> bool {
        !self.volume_dirty && !self.has_active_hiberfil
    }
}

/// Read-only `ReadAt` view of a single file stored on an NTFS volume (e.g. a `>4 GiB`
/// `windows.iso` placed on a second NTFS partition of the recovery USB drive).
pub struct NtfsFileReader<'a, R: ReadAt + ?Sized> {
    volume_reader: &'a R,
    stream: NtfsDataStream,
}

impl<'a, R: ReadAt + ?Sized> ReadAt for NtfsFileReader<'a, R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &self.stream {
            NtfsDataStream::Resident(data) => {
                let off = usize::try_from(offset).map_err(|_| RecoveryError::UnexpectedEof)?;
                if off >= data.len() {
                    return Ok(0);
                }
                let n = (data.len() - off).min(buf.len());
                buf[..n].copy_from_slice(&data[off..off + n]);
                Ok(n)
            }
            NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => {
                if offset >= *logical_size {
                    return Ok(0);
                }
                let max_read = (*logical_size - offset).min(buf.len() as u64) as usize;
                let mut remaining = max_read;
                let mut out_pos = 0usize;
                let mut cursor = offset;
                let mut ext_start = 0u64;

                for ext in extents {
                    let ext_end = ext_start.saturating_add(ext.length);
                    if cursor >= ext_start && cursor < ext_end {
                        let in_ext = cursor - ext_start;
                        let avail = (ext.length - in_ext).min(remaining as u64) as usize;
                        if ext.offset == u64::MAX {
                            buf[out_pos..out_pos + avail].fill(0);
                            out_pos += avail;
                            remaining -= avail;
                            cursor += avail as u64;
                        } else {
                            let n = self.volume_reader.read_at(
                                ext.offset + in_ext,
                                &mut buf[out_pos..out_pos + avail],
                            )?;
                            out_pos += n;
                            remaining -= n;
                            cursor += n as u64;
                            if n < avail {
                                break;
                            }
                        }
                        if remaining == 0 {
                            break;
                        }
                    }
                    ext_start = ext_end;
                }
                Ok(out_pos)
            }
        }
    }

    fn size(&self) -> u64 {
        match &self.stream {
            NtfsDataStream::Resident(data) => data.len() as u64,
            NtfsDataStream::NonResident { logical_size, .. } => *logical_size,
        }
    }
}

/// Read-only NTFS volume handle backed by a raw partition `ReadAt` (e.g. UEFI `BlockIO`).
///
/// Includes an internal per-directory `$I30` index cache so auditing 25,000+ Windows system
/// files reads each directory (`System32`, `SysWOW64`, `WinSxS`, etc.) from disk ONCE instead
/// of re-scanning hundreds of `INDX` blocks per file.
pub struct NtfsVolume<'a, R: ReadAt + ?Sized> {
    reader: &'a R,
    pub bpb: NtfsBpb,
    mft_runs: Vec<DataRun>,
    dir_cache: RefCell<BTreeMap<u64, BTreeMap<String, u64>>>,
}

#[derive(Debug, Clone, Copy)]
struct DataRun {
    /// Starting Logical Cluster Number (`None` for sparse runs).
    lcn: Option<u64>,
    cluster_count: u64,
}

impl<'a, R: ReadAt + ?Sized> NtfsVolume<'a, R> {
    /// Probes and opens an NTFS partition from byte offset 0 of `reader`.
    pub fn open(reader: &'a R) -> Result<Self, RecoveryError> {
        let mut boot = [0u8; 512];
        reader.read_exact_at(0, &mut boot)?;

        if &boot[3..11] != b"NTFS    " {
            return Err(RecoveryError::InvalidNtfs("Missing 'NTFS    ' OEM signature"));
        }

        let bytes_per_sector = u16::from_le_bytes([boot[11], boot[12]]);
        let sectors_per_cluster = boot[13];
        if bytes_per_sector == 0
            || !bytes_per_sector.is_power_of_two()
            || sectors_per_cluster == 0
        {
            return Err(RecoveryError::InvalidNtfs("Invalid BPB geometry"));
        }

        let cluster_size = (bytes_per_sector as u64) * (sectors_per_cluster as u64);
        let total_sectors = u64::from_le_bytes(boot[40..48].try_into().unwrap());
        let mft_cluster = u64::from_le_bytes(boot[48..56].try_into().unwrap());
        let raw_mft_rec = boot[64] as i8;
        let raw_idx_blk = boot[68] as i8;
        let volume_serial = u64::from_le_bytes(boot[72..80].try_into().unwrap());

        let mft_record_size = decode_ntfs_record_size(raw_mft_rec, cluster_size)?;
        let index_block_size = decode_ntfs_record_size(raw_idx_blk, cluster_size)?;

        let bpb = NtfsBpb {
            bytes_per_sector,
            sectors_per_cluster,
            cluster_size,
            total_sectors,
            mft_cluster,
            mft_record_size,
            index_block_size,
            volume_serial,
        };

        // Read MFT record 0 ($MFT itself) to discover fragmented $MFT data runs.
        let mut mft0 = vec![0u8; mft_record_size as usize];
        reader.read_exact_at(mft_cluster * cluster_size, &mut mft0)?;
        apply_usa_fixup(&mut mft0, bytes_per_sector as usize)?;

        let mft_runs = match find_attribute(&mft0, ATTR_DATA, None) {
            Some(attr) if attr[8] != 0 => {
                let run_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                decode_data_runs(&attr[run_off..])?
            }
            _ => vec![DataRun {
                lcn: Some(mft_cluster),
                cluster_count: 1024,
            }],
        };

        Ok(Self {
            reader,
            bpb,
            mft_runs,
            dir_cache: RefCell::new(BTreeMap::new()),
        })
    }

    /// Translates an MFT record index to its byte offset on the NTFS partition.
    pub fn mft_record_disk_offset(&self, record_index: u64) -> Result<u64, RecoveryError> {
        let byte_offset_in_mft = record_index
            .checked_mul(self.bpb.mft_record_size as u64)
            .ok_or(RecoveryError::InvalidNtfs("MFT record offset overflow"))?;
        self.translate_mft_offset(byte_offset_in_mft)
    }

    /// Reads and USA-fixes MFT record `record_index`.
    pub fn read_mft_record(&self, record_index: u64) -> Result<Vec<u8>, RecoveryError> {
        let byte_offset_in_mft = record_index
            .checked_mul(self.bpb.mft_record_size as u64)
            .ok_or(RecoveryError::InvalidNtfs("MFT record offset overflow"))?;

        let disk_offset = self.translate_mft_offset(byte_offset_in_mft)?;
        let mut rec = vec![0u8; self.bpb.mft_record_size as usize];
        self.reader.read_exact_at(disk_offset, &mut rec)?;
        apply_usa_fixup(&mut rec, self.bpb.bytes_per_sector as usize)?;
        Ok(rec)
    }

    fn translate_mft_offset(&self, mft_byte_off: u64) -> Result<u64, RecoveryError> {
        let mut cursor = 0u64;
        for run in &self.mft_runs {
            let run_bytes = run.cluster_count * self.bpb.cluster_size;
            if mft_byte_off >= cursor && mft_byte_off < cursor + run_bytes {
                let lcn = run
                    .lcn
                    .ok_or(RecoveryError::InvalidNtfs("Sparse run inside $MFT"))?;
                return Ok(lcn * self.bpb.cluster_size + (mft_byte_off - cursor));
            }
            cursor += run_bytes;
        }
        Err(RecoveryError::InvalidNtfs("MFT record outside $MFT runs"))
    }

    /// Resolves a Windows path (e.g., `\Windows\System32\ntoskrnl.exe`) to its MFT record number.
    pub fn resolve_path(&self, path: &str) -> Result<u64, RecoveryError> {
        let segments: Vec<&str> = path
            .split(|c| c == '\\' || c == '/')
            .filter(|s| !s.is_empty())
            .collect();
        let mut current = MFT_RECORD_ROOT;
        for seg in segments {
            current = self.lookup_dir_entry(current, seg)?;
        }
        Ok(current)
    }

    /// Returns `true` if `path` exists on this NTFS volume.
    pub fn path_exists(&self, path: &str) -> bool {
        self.resolve_path(path).is_ok()
    }

    /// Resolves `path` into `(parent_dir_mft_id, child_mft_id, leaf_name)`.
    pub fn resolve_parent_and_child(&self, path: &str) -> Result<(u64, u64, String), RecoveryError> {
        let segments: Vec<&str> = path
            .split(|c| c == '\\' || c == '/')
            .filter(|s| !s.is_empty())
            .collect();
        if segments.is_empty() {
            return Err(RecoveryError::PathNotFound(String::from(path)));
        }
        let mut parent = MFT_RECORD_ROOT;
        for &seg in &segments[..segments.len() - 1] {
            parent = self.lookup_dir_entry(parent, seg)?;
        }
        let leaf = segments[segments.len() - 1];
        let child = self.lookup_dir_entry(parent, leaf)?;
        Ok((parent, child, String::from(leaf)))
    }

    /// Returns `true` if `mft_id` is a directory (`MFT_RECORD_IS_DIRECTORY = 0x0002`).
    pub fn is_directory(&self, mft_id: u64) -> Result<bool, RecoveryError> {
        let rec = self.read_mft_record(mft_id)?;
        if rec.len() < 24 || &rec[0..4] != b"FILE" {
            return Err(RecoveryError::InvalidNtfs("Invalid MFT record signature"));
        }
        let flags = u16::from_le_bytes([rec[22], rec[23]]);
        Ok((flags & 0x0002) != 0)
    }

    /// Returns `true` if `mft_id` has a `$REPARSE_POINT` attribute (`0xC0`) — e.g., junction/symlink.
    pub fn is_reparse_point(&self, mft_id: u64) -> Result<bool, RecoveryError> {
        let rec = self.read_mft_record(mft_id)?;
        Ok(find_attribute(&rec, ATTR_REPARSE_POINT, None).is_some())
    }

    /// Reads up to `max_bytes` from an existing file at `path`.
    pub fn read_file_bytes(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, RecoveryError> {
        let reader = self.open_file_reader(path)?;
        let to_read = (reader.size() as usize).min(max_bytes);
        let mut buf = vec![0u8; to_read];
        let mut pos = 0usize;
        while pos < to_read {
            let n = reader.read_at(pos as u64, &mut buf[pos..])?;
            if n == 0 {
                break;
            }
            pos += n;
        }
        buf.truncate(pos);
        Ok(buf)
    }

    /// Lists non-metadata child entries inside a directory by its MFT record number.
    /// Deduplicates Win32 / DOS 8.3 short-name aliases and detects directory & reparse-point flags.
    pub fn list_dir_entries(&self, dir_mft_id: u64) -> Result<Vec<NtfsDirEntry>, RecoveryError> {
        let rec = self.read_mft_record(dir_mft_id)?;
        let mut raw_entries: Vec<(String, u64, bool, bool)> = Vec::new();

        if let Some(idx_root) = find_attribute(&rec, ATTR_INDEX_ROOT, Some("$I30")) {
            if idx_root[8] == 0 {
                let val_off = u16::from_le_bytes([idx_root[20], idx_root[21]]) as usize;
                let val_len = u32::from_le_bytes(idx_root[16..20].try_into().unwrap()) as usize;
                if val_off + val_len <= idx_root.len() && val_len >= 32 {
                    collect_index_node_rich(
                        &idx_root[val_off + 16..val_off + val_len],
                        &mut raw_entries,
                    );
                }
            }
        }

        if let Some(idx_alloc) = find_attribute(&rec, ATTR_INDEX_ALLOCATION, Some("$I30")) {
            if idx_alloc[8] != 0 && idx_alloc.len() >= 64 {
                let run_off = u16::from_le_bytes([idx_alloc[32], idx_alloc[33]]) as usize;
                if let Ok(runs) = decode_data_runs(&idx_alloc[run_off..]) {
                    let blk_sz = self.bpb.index_block_size as usize;
                    let mut indx = vec![0u8; blk_sz];
                    for run in runs {
                        let Some(lcn) = run.lcn else { continue };
                        let num_blocks =
                            (run.cluster_count * self.bpb.cluster_size) / (blk_sz as u64);
                        for b in 0..num_blocks {
                            let disk_off = lcn * self.bpb.cluster_size + b * (blk_sz as u64);
                            if self.reader.read_exact_at(disk_off, &mut indx).is_err() {
                                continue;
                            }
                            if &indx[0..4] != b"INDX" {
                                continue;
                            }
                            if apply_usa_fixup(&mut indx, self.bpb.bytes_per_sector as usize)
                                .is_ok()
                            {
                                collect_index_node_rich(&indx[24..], &mut raw_entries);
                            }
                        }
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(raw_entries.len());
        for (name, mft_id, fn_is_dir, fn_is_reparse) in raw_entries {
            if mft_id == dir_mft_id || name == "." || name == ".." {
                continue;
            }
            if out.iter().any(|e: &NtfsDirEntry| e.mft_id == mft_id) {
                continue;
            }
            // Confirm directory/reparse status from MFT record if readable
            let (is_dir, is_reparse) = match self.read_mft_record(mft_id) {
                Ok(child_rec) => {
                    let flags = u16::from_le_bytes([child_rec[22], child_rec[23]]);
                    let d = (flags & 0x0002) != 0;
                    let r = fn_is_reparse
                        || find_attribute(&child_rec, ATTR_REPARSE_POINT, None).is_some();
                    (d, r)
                }
                Err(_) => (fn_is_dir, fn_is_reparse),
            };
            out.push(NtfsDirEntry {
                name,
                mft_id,
                is_dir,
                is_reparse,
            });
        }
        Ok(out)
    }

    /// Lists child entries of the directory at `path`.
    pub fn list_dir_by_path(&self, path: &str) -> Result<Vec<NtfsDirEntry>, RecoveryError> {
        let dir_id = if path.trim_matches(|c| c == '\\' || c == '/').is_empty() {
            MFT_RECORD_ROOT
        } else {
            self.resolve_path(path)?
        };
        if !self.is_directory(dir_id)? {
            return Err(RecoveryError::InvalidNtfs("Path is not a directory"));
        }
        self.list_dir_entries(dir_id)
    }

    /// Inspects volume health: checks `$Volume` dirty flag, `hiberfil.sys`, and `\Windows\System32\ntoskrnl.exe`.
    pub fn check_safety_and_windows(&self) -> Result<NtfsSafetyReport, RecoveryError> {
        let volume_dirty = self.is_volume_dirty().unwrap_or(true);
        let has_active_hiberfil = self.has_active_hiberfil();
        let has_windows_kernel = self.path_exists(r"Windows\System32\ntoskrnl.exe");

        Ok(NtfsSafetyReport {
            volume_dirty,
            has_active_hiberfil,
            has_windows_kernel,
        })
    }

    fn is_volume_dirty(&self) -> Result<bool, RecoveryError> {
        let rec = self.read_mft_record(MFT_RECORD_VOLUME)?;
        let Some(attr) = find_attribute(&rec, ATTR_VOLUME_INFORMATION, None) else {
            return Ok(false);
        };
        if attr[8] != 0 {
            return Ok(false);
        }
        let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
        if val_off + 12 > attr.len() {
            return Ok(false);
        }
        let flags = u16::from_le_bytes([attr[val_off + 10], attr[val_off + 11]]);
        Ok((flags & 0x0001) != 0)
    }

    /// Detects an active Windows hibernation / Fast Startup image (`hiberfil.sys` beginning with `hibr`/`HIBR`).
    fn has_active_hiberfil(&self) -> bool {
        let Ok(mft_id) = self.resolve_path("hiberfil.sys") else {
            return false;
        };
        let Ok(stream) = self.open_data_stream(mft_id) else {
            return false;
        };
        let mut hdr = [0u8; 4];
        match stream {
            NtfsDataStream::Resident(data) => {
                if data.len() >= 4 {
                    hdr.copy_from_slice(&data[..4]);
                }
            }
            NtfsDataStream::NonResident { extents, .. } => {
                if let Some(first) = extents.first() {
                    if first.offset != u64::MAX && first.length >= 4 {
                        let _ = self.reader.read_exact_at(first.offset, &mut hdr);
                    }
                }
            }
        }
        &hdr == b"hibr" || &hdr == b"HIBR" || &hdr == b"wake" || &hdr == b"WAKE"
    }

    /// Extracts a named (or unnamed if `stream_name == ""`) `$DATA` stream layout for an MFT record.
    pub fn open_named_data_stream(
        &self,
        mft_record_id: u64,
        stream_name: &str,
    ) -> Result<NtfsDataStream, RecoveryError> {
        let rec = self.read_mft_record(mft_record_id)?;
        let attr = find_attribute(&rec, ATTR_DATA, Some(stream_name))
            .ok_or(RecoveryError::InvalidNtfs("File has no matching $DATA attribute"))?;

        let non_resident = attr[8] != 0;
        if !non_resident {
            let val_len = u32::from_le_bytes(attr[16..20].try_into().unwrap()) as usize;
            let val_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
            if val_off + val_len > attr.len() {
                return Err(RecoveryError::InvalidNtfs("Resident $DATA out of bounds"));
            }
            Ok(NtfsDataStream::Resident(attr[val_off..val_off + val_len].to_vec()))
        } else {
            if attr.len() < 64 {
                return Err(RecoveryError::InvalidNtfs("Truncated non-resident $DATA"));
            }
            let run_off = u16::from_le_bytes([attr[32], attr[33]]) as usize;
            let allocated_size = u64::from_le_bytes(attr[40..48].try_into().unwrap());
            let logical_size = u64::from_le_bytes(attr[48..56].try_into().unwrap());
            let runs = decode_data_runs(&attr[run_off..])?;
            let mut extents = Vec::with_capacity(runs.len());
            for run in runs {
                let len = run.cluster_count * self.bpb.cluster_size;
                let off = match run.lcn {
                    Some(lcn) => lcn * self.bpb.cluster_size,
                    None => u64::MAX,
                };
                extents.push(ByteExtent {
                    offset: off,
                    length: len,
                });
            }
            Ok(NtfsDataStream::NonResident {
                logical_size,
                allocated_size,
                extents,
            })
        }
    }

    /// Opens a named `$DATA` stream on `mft_record_id` as a `ReadAt` reader (e.g., `$Secure::$SDS`).
    pub fn open_named_stream_reader(
        &self,
        mft_record_id: u64,
        stream_name: &str,
    ) -> Result<NtfsFileReader<'a, R>, RecoveryError> {
        let stream = self.open_named_data_stream(mft_record_id, stream_name)?;
        Ok(NtfsFileReader {
            volume_reader: self.reader,
            stream,
        })
    }

    /// Extracts the unnamed `$DATA` stream layout for an MFT record.
    pub fn open_data_stream(&self, mft_record_id: u64) -> Result<NtfsDataStream, RecoveryError> {
        self.open_named_data_stream(mft_record_id, "")
    }

    /// Opens a file on this NTFS volume as a random-access `ReadAt` reader.
    /// Ideal for reading `>4 GiB` Windows `.iso` files directly from an NTFS recovery USB partition.
    pub fn open_file_reader(&self, path: &str) -> Result<NtfsFileReader<'a, R>, RecoveryError> {
        let mft_id = self.resolve_path(path)?;
        let stream = self.open_data_stream(mft_id)?;
        Ok(NtfsFileReader {
            volume_reader: self.reader,
            stream,
        })
    }

    /// Lists top-level entry names in the root directory `\` (e.g., to locate `*.iso` files
    /// stored on an NTFS recovery USB partition).
    pub fn list_root_names(&self) -> Result<Vec<String>, RecoveryError> {
        let rec = self.read_mft_record(MFT_RECORD_ROOT)?;
        let mut names = Vec::new();

        if let Some(idx_root) = find_attribute(&rec, ATTR_INDEX_ROOT, Some("$I30")) {
            if idx_root[8] == 0 {
                let val_off = u16::from_le_bytes([idx_root[20], idx_root[21]]) as usize;
                let val_len = u32::from_le_bytes(idx_root[16..20].try_into().unwrap()) as usize;
                if val_off + val_len <= idx_root.len() && val_len >= 32 {
                    collect_index_node_names(&idx_root[val_off + 16..val_off + val_len], &mut names);
                }
            }
        }

        if let Some(idx_alloc) = find_attribute(&rec, ATTR_INDEX_ALLOCATION, Some("$I30")) {
            if idx_alloc[8] != 0 && idx_alloc.len() >= 64 {
                let run_off = u16::from_le_bytes([idx_alloc[32], idx_alloc[33]]) as usize;
                if let Ok(runs) = decode_data_runs(&idx_alloc[run_off..]) {
                    let blk_sz = self.bpb.index_block_size as usize;
                    let mut indx = vec![0u8; blk_sz];
                    for run in runs {
                        let Some(lcn) = run.lcn else { continue };
                        let num_blocks =
                            (run.cluster_count * self.bpb.cluster_size) / (blk_sz as u64);
                        for b in 0..num_blocks {
                            let disk_off = lcn * self.bpb.cluster_size + b * (blk_sz as u64);
                            if self.reader.read_exact_at(disk_off, &mut indx).is_err() {
                                continue;
                            }
                            if &indx[0..4] != b"INDX" {
                                continue;
                            }
                            if apply_usa_fixup(&mut indx, self.bpb.bytes_per_sector as usize)
                                .is_ok()
                            {
                                collect_index_node_names(&indx[24..], &mut names);
                            }
                        }
                    }
                }
            }
        }

        Ok(names)
    }

    /// Computes the SHA-1 digest of an existing file on the NTFS volume by its already-resolved
    /// MFT record number (avoids resolving the path a second time).
    pub fn compute_file_sha1_by_mft(&self, mft_id: u64) -> Result<([u8; 20], u64), RecoveryError> {
        let stream = self.open_data_stream(mft_id)?;
        match stream {
            NtfsDataStream::Resident(data) => Ok((Sha1::digest(&data), data.len() as u64)),
            NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => {
                let mut hasher = Sha1::new();
                let mut remaining = logical_size;
                let mut chunk = vec![0u8; 65536];

                for ext in extents {
                    if remaining == 0 {
                        break;
                    }
                    let mut ext_rem = ext.length.min(remaining);
                    let mut off = ext.offset;
                    while ext_rem > 0 {
                        let to_read = (ext_rem as usize).min(chunk.len());
                        if off == u64::MAX {
                            chunk[..to_read].fill(0);
                        } else {
                            self.reader.read_exact_at(off, &mut chunk[..to_read])?;
                            off += to_read as u64;
                        }
                        hasher.update(&chunk[..to_read]);
                        ext_rem -= to_read as u64;
                        remaining -= to_read as u64;
                    }
                }
                Ok((hasher.finalize(), logical_size))
            }
        }
    }

    /// Computes the SHA-1 digest of an existing file on the NTFS volume by streaming
    /// directly from storage in 64 KiB chunks.
    pub fn compute_file_sha1(&self, path: &str) -> Result<([u8; 20], u64), RecoveryError> {
        let mft_id = self.resolve_path(path)?;
        self.compute_file_sha1_by_mft(mft_id)
    }

    /// Looks up a child entry by case-insensitive name inside a directory MFT record,
    /// caching the directory's entire `$I30` name -> MFT table on first visit.
    fn lookup_dir_entry(&self, dir_mft_id: u64, target_name: &str) -> Result<u64, RecoveryError> {
        let key = target_name.to_ascii_lowercase();

        // Fast path: check in-memory directory cache
        if let Some(entries) = self.dir_cache.borrow().get(&dir_mft_id) {
            return entries
                .get(&key)
                .copied()
                .ok_or_else(|| RecoveryError::PathNotFound(String::from(target_name)));
        }

        // Cache miss: load entire directory index ONCE from disk
        let entries = self.load_dir_entries(dir_mft_id)?;
        let result = entries
            .get(&key)
            .copied()
            .ok_or_else(|| RecoveryError::PathNotFound(String::from(target_name)));

        // Cap cache at 512 directories to keep RAM bounded on huge WinSxS trees
        let mut cache = self.dir_cache.borrow_mut();
        if cache.len() < 512 {
            cache.insert(dir_mft_id, entries);
        }
        result
    }

    /// Loads all `(lowercase_name -> child_mft_id)` entries from a directory's `$INDEX_ROOT`
    /// and `$INDEX_ALLOCATION` attributes in a single pass.
    fn load_dir_entries(&self, dir_mft_id: u64) -> Result<BTreeMap<String, u64>, RecoveryError> {
        let rec = self.read_mft_record(dir_mft_id)?;
        let mut map = BTreeMap::new();

        // 1. $INDEX_ROOT (resident entries)
        if let Some(idx_root) = find_attribute(&rec, ATTR_INDEX_ROOT, Some("$I30")) {
            if idx_root[8] == 0 {
                let val_off = u16::from_le_bytes([idx_root[20], idx_root[21]]) as usize;
                let val_len = u32::from_le_bytes(idx_root[16..20].try_into().unwrap()) as usize;
                if val_off + val_len <= idx_root.len() && val_len >= 32 {
                    collect_index_node_entries(
                        &idx_root[val_off + 16..val_off + val_len],
                        &mut map,
                    );
                }
            }
        }

        // 2. $INDEX_ALLOCATION (non-resident INDX blocks)
        if let Some(idx_alloc) = find_attribute(&rec, ATTR_INDEX_ALLOCATION, Some("$I30")) {
            if idx_alloc[8] != 0 && idx_alloc.len() >= 64 {
                let run_off = u16::from_le_bytes([idx_alloc[32], idx_alloc[33]]) as usize;
                let runs = decode_data_runs(&idx_alloc[run_off..])?;
                let blk_sz = self.bpb.index_block_size as usize;
                let mut indx = vec![0u8; blk_sz];

                for run in runs {
                    let Some(lcn) = run.lcn else { continue };
                    let total_bytes = run.cluster_count * self.bpb.cluster_size;
                    let num_blocks = total_bytes / (blk_sz as u64);
                    for b in 0..num_blocks {
                        let disk_off = lcn * self.bpb.cluster_size + b * (blk_sz as u64);
                        if self.reader.read_exact_at(disk_off, &mut indx).is_err() {
                            continue;
                        }
                        if &indx[0..4] != b"INDX" {
                            continue;
                        }
                        if apply_usa_fixup(&mut indx, self.bpb.bytes_per_sector as usize).is_err() {
                            continue;
                        }
                        collect_index_node_entries(&indx[24..], &mut map);
                    }
                }
            }
        }

        Ok(map)
    }
}

fn decode_ntfs_record_size(raw: i8, cluster_size: u64) -> Result<u32, RecoveryError> {
    if raw < 0 {
        let shift = (-raw) as u32;
        if shift > 20 {
            return Err(RecoveryError::InvalidNtfs("Record size shift too large"));
        }
        Ok(1u32 << shift)
    } else if raw > 0 {
        u32::try_from((raw as u64) * cluster_size)
            .map_err(|_| RecoveryError::InvalidNtfs("Record size overflow"))
    } else {
        Err(RecoveryError::InvalidNtfs("Zero record size in BPB"))
    }
}

fn apply_usa_fixup(record: &mut [u8], sector_size: usize) -> Result<(), RecoveryError> {
    if record.len() < 8 {
        return Err(RecoveryError::InvalidNtfs("Record too small for USA header"));
    }
    let usa_off = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([record[6], record[7]]) as usize;
    if usa_cnt < 1 || usa_off + usa_cnt * 2 > record.len() {
        return Err(RecoveryError::InvalidNtfs("Invalid USA bounds"));
    }

    let usn = [record[usa_off], record[usa_off + 1]];
    for i in 1..usa_cnt {
        let sec_end = i * sector_size;
        if sec_end > record.len() || sec_end < 2 {
            break;
        }
        if record[sec_end - 2] != usn[0] || record[sec_end - 1] != usn[1] {
            return Err(RecoveryError::InvalidNtfs("USA fixup mismatch (corrupt record)"));
        }
        record[sec_end - 2] = record[usa_off + i * 2];
        record[sec_end - 1] = record[usa_off + i * 2 + 1];
    }
    Ok(())
}

fn find_attribute<'a>(
    mft_record: &'a [u8],
    attr_type: u32,
    expected_name: Option<&str>,
) -> Option<&'a [u8]> {
    if mft_record.len() < 24 || &mft_record[0..4] != b"FILE" {
        return None;
    }
    let mut off = u16::from_le_bytes([mft_record[20], mft_record[21]]) as usize;
    while off + 8 <= mft_record.len() {
        let ty = u32::from_le_bytes(mft_record[off..off + 4].try_into().ok()?);
        if ty == ATTR_END {
            break;
        }
        let len = u32::from_le_bytes(mft_record[off + 4..off + 8].try_into().ok()?) as usize;
        if len < 16 || off + len > mft_record.len() {
            break;
        }
        if ty == attr_type {
            if let Some(want_name) = expected_name {
                let name_len = mft_record[off + 9] as usize;
                let name_off =
                    u16::from_le_bytes([mft_record[off + 10], mft_record[off + 11]]) as usize;
                let actual = if name_len == 0 {
                    String::new()
                } else if off + name_off + name_len * 2 <= off + len {
                    decode_utf16le(&mft_record[off + name_off..off + name_off + name_len * 2])
                } else {
                    String::new()
                };
                if actual == want_name {
                    return Some(&mft_record[off..off + len]);
                }
            } else {
                return Some(&mft_record[off..off + len]);
            }
        }
        off += len;
    }
    None
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        units.push(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    String::from_utf16_lossy(&units)
}

fn decode_data_runs(mut data: &[u8]) -> Result<Vec<DataRun>, RecoveryError> {
    let mut runs = Vec::new();
    let mut current_lcn: i64 = 0;

    while !data.is_empty() {
        let header = data[0];
        if header == 0 {
            break;
        }
        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = ((header >> 4) & 0x0F) as usize;
        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 || 1 + len_bytes + off_bytes > data.len()
        {
            return Err(RecoveryError::InvalidNtfs("Malformed NTFS mapping-pair run"));
        }

        let mut cluster_count = 0u64;
        for i in 0..len_bytes {
            cluster_count |= (data[1 + i] as u64) << (i * 8);
        }

        let lcn = if off_bytes == 0 {
            None // Sparse run
        } else {
            let mut rel = 0i64;
            for i in 0..off_bytes {
                rel |= (data[1 + len_bytes + i] as i64) << (i * 8);
            }
            // Sign-extend relative LCN delta
            let sign_bit = 1i64 << (off_bytes * 8 - 1);
            if (rel & sign_bit) != 0 && off_bytes < 8 {
                rel |= !((1i64 << (off_bytes * 8)) - 1);
            }
            current_lcn = current_lcn
                .checked_add(rel)
                .ok_or(RecoveryError::InvalidNtfs("LCN overflow in data run"))?;
            if current_lcn < 0 {
                return Err(RecoveryError::InvalidNtfs("Negative LCN in data run"));
            }
            Some(current_lcn as u64)
        };

        runs.push(DataRun { lcn, cluster_count });
        data = &data[1 + len_bytes + off_bytes..];
    }

    Ok(runs)
}

fn collect_index_node_entries(node: &[u8], out: &mut BTreeMap<String, u64>) {
    if node.len() < 16 {
        return;
    }
    let entries_off = u32::from_le_bytes(node[0..4].try_into().unwrap_or([0; 4])) as usize;
    let total_size = u32::from_le_bytes(node[4..8].try_into().unwrap_or([0; 4])) as usize;
    let limit = total_size.min(node.len());

    let mut pos = entries_off;
    while pos + 16 <= limit {
        let mft_ref = u64::from_le_bytes(node[pos..pos + 8].try_into().unwrap_or([0; 8]))
            & 0x0000_FFFF_FFFF_FFFF;
        let entry_len = u16::from_le_bytes([node[pos + 8], node[pos + 9]]) as usize;
        let key_len = u16::from_le_bytes([node[pos + 10], node[pos + 11]]) as usize;
        let flags = u32::from_le_bytes(node[pos + 12..pos + 16].try_into().unwrap_or([0; 4]));

        if entry_len < 16 || pos + entry_len > limit || (flags & 0x02) != 0 {
            break;
        }
        if key_len >= 66 && pos + 16 + key_len <= limit {
            let fn_attr = &node[pos + 16..pos + 16 + key_len];
            let name_chars = fn_attr[64] as usize;
            if 66 + name_chars * 2 <= fn_attr.len() {
                let name = decode_utf16le(&fn_attr[66..66 + name_chars * 2]).to_ascii_lowercase();
                out.insert(name, mft_ref);
            }
        }
        pos += entry_len;
    }
}

fn collect_index_node_names(node: &[u8], out: &mut Vec<String>) {
    if node.len() < 16 {
        return;
    }
    let entries_off = u32::from_le_bytes(node[0..4].try_into().unwrap_or([0; 4])) as usize;
    let total_size = u32::from_le_bytes(node[4..8].try_into().unwrap_or([0; 4])) as usize;
    let limit = total_size.min(node.len());

    let mut pos = entries_off;
    while pos + 16 <= limit {
        let entry_len = u16::from_le_bytes([node[pos + 8], node[pos + 9]]) as usize;
        let key_len = u16::from_le_bytes([node[pos + 10], node[pos + 11]]) as usize;
        let flags = u32::from_le_bytes(node[pos + 12..pos + 16].try_into().unwrap_or([0; 4]));

        if entry_len < 16 || pos + entry_len > limit || (flags & 0x02) != 0 {
            break;
        }
        if key_len >= 66 && pos + 16 + key_len <= limit {
            let fn_attr = &node[pos + 16..pos + 16 + key_len];
            let name_namespace = fn_attr[65];
            let name_chars = fn_attr[64] as usize;
            // Skip DOS 8.3 short-name duplicates (namespace == 2)
            if name_namespace != 2 && 66 + name_chars * 2 <= fn_attr.len() {
                let name = decode_utf16le(&fn_attr[66..66 + name_chars * 2]);
                if !name.starts_with('$') && !out.iter().any(|e| e.eq_ignore_ascii_case(&name)) {
                    out.push(name);
                }
            }
        }
        pos += entry_len;
    }
}

fn collect_index_node_rich(node: &[u8], out: &mut Vec<(String, u64, bool, bool)>) {
    if node.len() < 16 {
        return;
    }
    let entries_off = u32::from_le_bytes(node[0..4].try_into().unwrap_or([0; 4])) as usize;
    let total_size = u32::from_le_bytes(node[4..8].try_into().unwrap_or([0; 4])) as usize;
    let limit = total_size.min(node.len());

    let mut pos = entries_off;
    while pos + 16 <= limit {
        let mft_ref = u64::from_le_bytes(node[pos..pos + 8].try_into().unwrap_or([0; 8]))
            & 0x0000_FFFF_FFFF_FFFF;
        let entry_len = u16::from_le_bytes([node[pos + 8], node[pos + 9]]) as usize;
        let key_len = u16::from_le_bytes([node[pos + 10], node[pos + 11]]) as usize;
        let flags = u32::from_le_bytes(node[pos + 12..pos + 16].try_into().unwrap_or([0; 4]));

        if entry_len < 16 || pos + entry_len > limit || (flags & 0x02) != 0 {
            break;
        }
        if key_len >= 66 && pos + 16 + key_len <= limit {
            let fn_attr = &node[pos + 16..pos + 16 + key_len];
            let file_flags = u32::from_le_bytes(fn_attr[56..60].try_into().unwrap_or([0; 4]));
            let name_chars = fn_attr[64] as usize;
            let name_namespace = fn_attr[65];
            // Skip DOS-only 8.3 short-name aliases (namespace == 2) when Win32 name exists
            if name_namespace != 2 && 66 + name_chars * 2 <= fn_attr.len() {
                let name = decode_utf16le(&fn_attr[66..66 + name_chars * 2]);
                if !name.starts_with('$') {
                    let is_dir = (file_flags & 0x1000_0000) != 0;
                    let is_reparse = (file_flags & 0x0000_0400) != 0;
                    out.push((name, mft_ref, is_dir, is_reparse));
                }
            }
        }
        pos += entry_len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ntfs_data_runs_signed_and_sparse() {
        // Run 1: len=0x10 (16 clusters), lcn=+0x20 (32) -> header 0x11, 0x10, 0x20
        // Run 2: len=0x04 (4 clusters), delta=-0x08 -> lcn=24 -> header 0x11, 0x04, 0xF8
        // Run 3: sparse 2 clusters -> header 0x01, 0x02
        // End: 0x00
        let raw = [0x11, 0x10, 0x20, 0x11, 0x04, 0xF8, 0x01, 0x02, 0x00];
        let runs = decode_data_runs(&raw).expect("decode runs");
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0].lcn, Some(32));
        assert_eq!(runs[0].cluster_count, 16);
        assert_eq!(runs[1].lcn, Some(24));
        assert_eq!(runs[1].cluster_count, 4);
        assert_eq!(runs[2].lcn, None);
        assert_eq!(runs[2].cluster_count, 2);
    }
}
