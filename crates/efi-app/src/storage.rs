//! UEFI storage adapters bridging UEFI `BlockIO` (both logical partitions and whole-disk
//! Legacy-BIOS MBR slices) and `SimpleFileSystem` protocols to `recovery-core`'s `ReadAt`.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use recovery_core::iso::{IsoFileLocation, IsoImage};
use recovery_core::mbr::{parse_mbr_partitions, MbrPartition};
use recovery_core::ntfs::NtfsVolume;
use recovery_core::wim::{WimArchive, WimImageInfo};
use recovery_core::winver::{detect_installed_windows, InstalledWindowsInfo};
use recovery_core::{ExtentReader, ReadAt, RecoveryError, WriteAt};
use uefi::boot::{self, ScopedProtocol};
use uefi::proto::media::block::BlockIO;
use uefi::proto::media::file::{Directory, File, FileAttribute, FileInfo, FileMode, RegularFile};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::{CStr16, Handle};

/// Adapter exposing a UEFI `BlockIO` device or partition as a random-access `ReadAt` reader.
pub struct UefiBlockReader {
    proto: RefCell<ScopedProtocol<BlockIO>>,
    media_id: u32,
    block_size: usize,
    total_size: u64,
    logical_partition: bool,
}

impl UefiBlockReader {
    pub fn open(handle: Handle) -> Result<Self, RecoveryError> {
        let proto = boot::open_protocol_exclusive::<BlockIO>(handle)
            .map_err(|_| RecoveryError::IoError("Failed to open UEFI BlockIO protocol"))?;
        let media = proto.media();
        if !media.is_media_present() {
            return Err(RecoveryError::IoError("BlockIO media not present"));
        }
        let media_id = media.media_id();
        let block_size = media.block_size() as usize;
        if block_size == 0 {
            return Err(RecoveryError::IoError("BlockIO reported 0 block size"));
        }
        let total_size = (media.last_block().saturating_add(1)).saturating_mul(block_size as u64);
        let logical_partition = media.is_logical_partition();
        Ok(Self {
            proto: RefCell::new(proto),
            media_id,
            block_size,
            total_size,
            logical_partition,
        })
    }

    pub fn is_logical_partition(&self) -> bool {
        self.logical_partition
    }
}

impl ReadAt for UefiBlockReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if offset >= self.total_size || buf.is_empty() {
            return Ok(0);
        }
        let to_read = (self.total_size - offset).min(buf.len() as u64) as usize;
        let bs = self.block_size as u64;
        let start_lba = offset / bs;
        let lead_skip = (offset % bs) as usize;
        let end_byte = offset + to_read as u64;
        let end_lba = (end_byte + bs - 1) / bs;
        let block_count = (end_lba - start_lba) as usize;

        let mut raw = vec![0u8; block_count * self.block_size];
        self.proto
            .borrow_mut()
            .read_blocks(self.media_id, start_lba, &mut raw)
            .map_err(|_| RecoveryError::IoError("UEFI BlockIO read_blocks failed"))?;

        buf[..to_read].copy_from_slice(&raw[lead_skip..lead_skip + to_read]);
        Ok(to_read)
    }

    fn size(&self) -> u64 {
        self.total_size
    }
}

impl WriteAt for UefiBlockReader {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, RecoveryError> {
        if offset >= self.total_size || data.is_empty() {
            return Ok(0);
        }
        let to_write = (self.total_size - offset).min(data.len() as u64) as usize;
        let bs = self.block_size as u64;
        let start_lba = offset / bs;
        let lead_skip = (offset % bs) as usize;
        let end_byte = offset + to_write as u64;
        let end_lba = (end_byte + bs - 1) / bs;
        let block_count = (end_lba - start_lba) as usize;

        let mut raw = vec![0u8; block_count * self.block_size];
        if lead_skip != 0 || (end_byte % bs) != 0 {
            self.proto
                .borrow_mut()
                .read_blocks(self.media_id, start_lba, &mut raw)
                .map_err(|_| RecoveryError::IoError("UEFI BlockIO RMW read failed"))?;
        }
        raw[lead_skip..lead_skip + to_write].copy_from_slice(&data[..to_write]);

        self.proto
            .borrow_mut()
            .write_blocks(self.media_id, start_lba, &raw)
            .map_err(|_| RecoveryError::IoError("UEFI BlockIO write_blocks failed"))?;
        Ok(to_write)
    }

    fn flush(&mut self) -> Result<(), RecoveryError> {
        let _ = self.proto.borrow_mut().flush_blocks();
        Ok(())
    }
}

/// How an NTFS partition is addressed over UEFI `BlockIO`.
#[derive(Debug, Clone, Copy)]
pub enum PartitionLocation {
    /// Exposed directly by UEFI firmware as a logical partition `BlockIO` handle (GPT or MBR).
    LogicalHandle(Handle),
    /// Resolved directly via Legacy-BIOS MBR partition table on a whole-disk `BlockIO` handle.
    MbrSlice {
        disk_handle: Handle,
        partition: MbrPartition,
    },
}

/// Owned `ReadAt` wrapper that transparently handles both direct logical handles and MBR slices.
pub struct PartitionReader {
    block: UefiBlockReader,
    base_offset: u64,
    length: u64,
}

impl PartitionReader {
    pub fn open(loc: PartitionLocation) -> Result<Self, RecoveryError> {
        match loc {
            PartitionLocation::LogicalHandle(h) => {
                let block = UefiBlockReader::open(h)?;
                let length = block.size();
                Ok(Self {
                    block,
                    base_offset: 0,
                    length,
                })
            }
            PartitionLocation::MbrSlice {
                disk_handle,
                partition,
            } => {
                let block = UefiBlockReader::open(disk_handle)?;
                Ok(Self {
                    block,
                    base_offset: partition.byte_offset(),
                    length: partition.byte_length(),
                })
            }
        }
    }
}

impl ReadAt for PartitionReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if offset >= self.length || buf.is_empty() {
            return Ok(0);
        }
        let max_read = (self.length - offset).min(buf.len() as u64) as usize;
        self.block
            .read_at(self.base_offset.saturating_add(offset), &mut buf[..max_read])
    }

    fn size(&self) -> u64 {
        self.length
    }
}

impl WriteAt for PartitionReader {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, RecoveryError> {
        if offset >= self.length || data.is_empty() {
            return Ok(0);
        }
        let max_write = (self.length - offset).min(data.len() as u64) as usize;
        self.block
            .write_at(self.base_offset.saturating_add(offset), &data[..max_write])
    }

    fn flush(&mut self) -> Result<(), RecoveryError> {
        self.block.flush()
    }
}

/// Adapter exposing a UEFI `RegularFile` (e.g., on a FAT32 USB drive) as `ReadAt`.
pub struct UefiFileReader {
    file: RefCell<RegularFile>,
    file_size: u64,
}

impl UefiFileReader {
    pub fn open_on_sfs(handle: Handle, path_utf16: &CStr16) -> Result<Self, RecoveryError> {
        let mut sfs = boot::open_protocol_exclusive::<SimpleFileSystem>(handle)
            .map_err(|_| RecoveryError::IoError("Failed to open SimpleFileSystem"))?;
        let mut root = sfs
            .open_volume()
            .map_err(|_| RecoveryError::IoError("Failed to open SFS root volume"))?;
        let file_handle = root
            .open(path_utf16, FileMode::Read, FileAttribute::empty())
            .map_err(|_| RecoveryError::IoError("Failed to open ISO file on SFS"))?;
        let mut regular = file_handle
            .into_regular_file()
            .ok_or(RecoveryError::IoError("Target ISO path is not a regular file"))?;

        let mut info_buf = vec![0u8; 512];
        let info = regular
            .get_info::<FileInfo>(&mut info_buf)
            .map_err(|_| RecoveryError::IoError("Failed to query ISO FileInfo"))?;
        let file_size = info.file_size();

        Ok(Self {
            file: RefCell::new(regular),
            file_size,
        })
    }
}

impl ReadAt for UefiFileReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if offset >= self.file_size || buf.is_empty() {
            return Ok(0);
        }
        let mut f = self.file.borrow_mut();
        f.set_position(offset)
            .map_err(|_| RecoveryError::IoError("UEFI File::set_position failed"))?;
        f.read(buf)
            .map_err(|_| RecoveryError::IoError("UEFI File::read failed"))
    }

    fn size(&self) -> u64 {
        self.file_size
    }
}

/// Describes a discovered offline Windows NTFS partition (GPT or Legacy-BIOS MBR).
#[derive(Debug, Clone)]
pub struct DiscoveredWindowsTarget {
    pub location: PartitionLocation,
    #[allow(dead_code)]
    pub via_mbr_fallback: bool,
    pub size_bytes: u64,
    pub volume_serial: u64,
    pub volume_dirty: bool,
    pub has_active_hiberfil: bool,
    pub installed_os: Option<InstalledWindowsInfo>,
}

/// Summary of a discovered `.iso` image along with the Windows editions found inside it.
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

/// Describes a discovered Windows `.iso` source across FAT32, NTFS (`>4 GiB`), or raw UDF media.
#[derive(Debug, Clone)]
pub enum DiscoveredIsoSource {
    /// `.iso` file on a UEFI FAT32 / SimpleFileSystem volume (`<4 GiB`).
    FatFile {
        fs_handle: Handle,
        path: String,
        size_bytes: u64,
    },
    /// `.iso` file on an NTFS partition (supports full `5-7 GiB` Windows 10/11 ISOs on USB!).
    NtfsFile {
        partition: PartitionLocation,
        volume_serial: u64,
        filename: String,
        size_bytes: u64,
    },
    /// Raw UDF / ISO-9660 media directly on a BlockIO device (DVD / raw-flashed USB partition).
    RawBlock {
        handle: Handle,
        label: String,
        size_bytes: u64,
    },
    /// A Windows `.iso` embedded inside a single all-in-one UEFI recovery `.iso` (VMware CD/DVD).
    NestedInUdfMedia {
        block_handle: Handle,
        outer_label: String,
        inner: IsoFileLocation,
    },
}

/// Result of scanning all attached disks, MBR tables, NTFS partitions, and UEFI filesystems.
pub struct StorageScanResult {
    pub windows_targets: Vec<DiscoveredWindowsTarget>,
    pub iso_sources: Vec<DiscoveredIsoSource>,
    #[allow(dead_code)]
    pub mbr_disks_detected: usize,
}

/// Performs a full pre-boot storage scan across:
/// 1. UEFI logical partition `BlockIO` handles (GPT and MBR)
/// 2. Whole-disk Legacy-BIOS MBR partition tables (fallback for hybrid BIOS/UEFI firmwares)
/// 3. NTFS volumes for both offline Windows installations AND `>4 GiB` `*.iso` files
/// 4. UEFI `SimpleFileSystem` (FAT32) volumes for `*.iso` files
/// 5. Raw UDF/ISO-9660 `BlockIO` media
pub fn scan_all_storage() -> StorageScanResult {
    let mut windows_targets: Vec<DiscoveredWindowsTarget> = Vec::new();
    let mut iso_sources: Vec<DiscoveredIsoSource> = Vec::new();
    let mut seen_ntfs_volumes: Vec<(u64, u64)> = Vec::new(); // (volume_serial, total_sectors)
    let mut mbr_disks_detected = 0usize;

    // 1. Scan UEFI SimpleFileSystem (FAT32) volumes for *.iso files
    if let Ok(fs_handles) = boot::find_handles::<SimpleFileSystem>() {
        for handle in fs_handles {
            if let Ok(mut sfs) = boot::open_protocol_exclusive::<SimpleFileSystem>(handle) {
                if let Ok(mut root) = sfs.open_volume() {
                    scan_sfs_dir_for_isos(handle, &mut root, "", &mut iso_sources);
                }
            }
        }
    }

    // 2. Scan BlockIO handles (both logical partitions and raw disks)
    let Ok(block_handles) = boot::find_handles::<BlockIO>() else {
        return StorageScanResult {
            windows_targets,
            iso_sources,
            mbr_disks_detected,
        };
    };

    // Pass A: Direct UEFI logical partitions (fast path for both GPT and standard MBR firmware)
    for &handle in &block_handles {
        let Ok(block) = UefiBlockReader::open(handle) else {
            continue;
        };
        if block.is_logical_partition() {
            inspect_ntfs_candidate(
                PartitionLocation::LogicalHandle(handle),
                false,
                &block,
                &mut seen_ntfs_volumes,
                &mut windows_targets,
                &mut iso_sources,
            );
        } else {
            // Check raw BlockIO media for direct UDF/ISO-9660 optical/USB image.
            if let Ok(iso) = IsoImage::open(&block) {
                let outer_label = iso.volume_label().to_string();
                let mut found_nested = false;
                // First check if this is an all-in-one WinRestore recovery ISO containing nested *.iso files.
                if let Ok(nested) = iso.list_root_iso_files() {
                    for loc in nested {
                        found_nested = true;
                        iso_sources.push(DiscoveredIsoSource::NestedInUdfMedia {
                            block_handle: handle,
                            outer_label: outer_label.clone(),
                            inner: loc,
                        });
                    }
                }
                // Otherwise, if it directly contains sources/install.wim, expose it as a Windows ISO.
                if !found_nested && iso.find_windows_install_image().is_ok() {
                    iso_sources.push(DiscoveredIsoSource::RawBlock {
                        handle,
                        label: outer_label,
                        size_bytes: block.size(),
                    });
                }
            }
        }
    }

    // Pass B: Legacy-BIOS MBR fallback over whole-disk BlockIO handles
    for &handle in &block_handles {
        let Ok(disk) = UefiBlockReader::open(handle) else {
            continue;
        };
        if disk.is_logical_partition() {
            continue;
        }
        let Ok(Some(parts)) = parse_mbr_partitions(&disk) else {
            continue;
        };
        mbr_disks_detected += 1;

        for part in parts {
            if !part.is_ntfs_candidate() {
                continue;
            }
            let slice = part.open_reader(&disk);
            inspect_ntfs_candidate(
                PartitionLocation::MbrSlice {
                    disk_handle: handle,
                    partition: part,
                },
                true,
                &slice,
                &mut seen_ntfs_volumes,
                &mut windows_targets,
                &mut iso_sources,
            );
        }
    }

    StorageScanResult {
        windows_targets,
        iso_sources,
        mbr_disks_detected,
    }
}

fn inspect_ntfs_candidate<R: ReadAt + ?Sized>(
    location: PartitionLocation,
    via_mbr_fallback: bool,
    reader: &R,
    seen_ntfs_volumes: &mut Vec<(u64, u64)>,
    windows_targets: &mut Vec<DiscoveredWindowsTarget>,
    iso_sources: &mut Vec<DiscoveredIsoSource>,
) {
    let Ok(ntfs) = NtfsVolume::open(reader) else {
        return;
    };
    let key = (ntfs.bpb.volume_serial, ntfs.bpb.total_sectors);
    if seen_ntfs_volumes.contains(&key) {
        return;
    }
    seen_ntfs_volumes.push(key);

    if let Ok(report) = ntfs.check_safety_and_windows() {
        if report.has_windows_kernel {
            let installed_os = detect_installed_windows(&ntfs).ok();
            windows_targets.push(DiscoveredWindowsTarget {
                location,
                via_mbr_fallback,
                size_bytes: reader.size(),
                volume_serial: ntfs.bpb.volume_serial,
                volume_dirty: report.volume_dirty,
                has_active_hiberfil: report.has_active_hiberfil,
                installed_os,
            });
        }
    }

    // Also scan NTFS root directory for *.iso files so >4 GiB Windows ISOs on an NTFS
    // USB partition work seamlessly without FAT32's 4 GiB file-size limit.
    if let Ok(names) = ntfs.list_root_names() {
        for name in names {
            if name.to_ascii_lowercase().ends_with(".iso") {
                if let Ok(file_reader) = ntfs.open_file_reader(&name) {
                    iso_sources.push(DiscoveredIsoSource::NtfsFile {
                        partition: location,
                        volume_serial: ntfs.bpb.volume_serial,
                        filename: name,
                        size_bytes: file_reader.size(),
                    });
                }
            }
        }
    }
}

/// Opens a discovered ISO source and reads its WIM XML edition list up front so the boot
/// menu can display all available Windows editions and highlight exact matches.
pub fn inspect_iso_catalog(src: DiscoveredIsoSource) -> InspectedIsoEntry {
    match &src {
        DiscoveredIsoSource::FatFile {
            fs_handle, path, ..
        } => {
            if let Ok(path16) = uefi::CString16::try_from(path.as_str()) {
                match UefiFileReader::open_on_sfs(*fs_handle, &path16) {
                    Ok(r) => build_iso_entry(src, &r),
                    Err(e) => error_iso_entry(src, alloc::format!("{}", e)),
                }
            } else {
                error_iso_entry(src, String::from("Invalid UTF-16 ISO path"))
            }
        }
        DiscoveredIsoSource::NtfsFile {
            partition,
            filename,
            ..
        } => {
            let Ok(part_reader) = PartitionReader::open(*partition) else {
                return error_iso_entry(src, String::from("Failed to open NTFS ISO partition"));
            };
            let Ok(ntfs) = NtfsVolume::open(&part_reader) else {
                return error_iso_entry(src, String::from("Failed to mount NTFS ISO partition"));
            };
            match ntfs.open_file_reader(filename) {
                Ok(iso_reader) => build_iso_entry(src, &iso_reader),
                Err(e) => error_iso_entry(src, alloc::format!("{}", e)),
            }
        }
        DiscoveredIsoSource::RawBlock { handle, .. } => match UefiBlockReader::open(*handle) {
            Ok(r) => build_iso_entry(src, &r),
            Err(e) => error_iso_entry(src, alloc::format!("{}", e)),
        },
        DiscoveredIsoSource::NestedInUdfMedia {
            block_handle,
            inner,
            ..
        } => match UefiBlockReader::open(*block_handle) {
            Ok(outer_block) => {
                let inner_reader = ExtentReader::new(&outer_block, inner.extents.clone(), inner.size);
                build_iso_entry(src, &inner_reader)
            }
            Err(e) => error_iso_entry(src, alloc::format!("{}", e)),
        },
    }
}

fn build_iso_entry<R: ReadAt>(src: DiscoveredIsoSource, reader: &R) -> InspectedIsoEntry {
    let iso = match IsoImage::open(reader) {
        Ok(i) => i,
        Err(e) => return error_iso_entry(src, alloc::format!("{}", e)),
    };
    let volume_label = iso.volume_label().to_string();
    let wim_loc = match iso.find_windows_install_image() {
        Ok(l) => l,
        Err(e) => return error_iso_entry(src, alloc::format!("{}", e)),
    };
    let wim_reader = wim_loc.open_reader(reader);
    let wim = match WimArchive::open(&wim_reader) {
        Ok(w) => w,
        Err(e) => return error_iso_entry(src, alloc::format!("{}", e)),
    };
    let editions = wim.list_images().unwrap_or_default();
    InspectedIsoEntry {
        source: src,
        volume_label,
        wim_path: wim_loc.path,
        wim_compression: alloc::format!("{:?}", wim.header.compression),
        editions,
        inspect_error: None,
    }
}

fn error_iso_entry(src: DiscoveredIsoSource, err: String) -> InspectedIsoEntry {
    InspectedIsoEntry {
        source: src,
        volume_label: String::new(),
        wim_path: String::new(),
        wim_compression: String::new(),
        editions: Vec::new(),
        inspect_error: Some(err),
    }
}

fn scan_sfs_dir_for_isos(
    handle: Handle,
    dir: &mut Directory,
    prefix: &str,
    out: &mut Vec<DiscoveredIsoSource>,
) {
    let mut buf = vec![0u8; 1024];
    let _ = dir.reset_entry_readout();

    loop {
        match dir.read_entry(&mut buf) {
            Ok(Some(info)) => {
                let name = info.file_name().to_string();
                if name == "." || name == ".." {
                    continue;
                }
                if info.is_regular_file() && name.to_ascii_lowercase().ends_with(".iso") {
                    let full_path = if prefix.is_empty() {
                        name
                    } else {
                        alloc::format!("{}\\{}", prefix, name)
                    };
                    out.push(DiscoveredIsoSource::FatFile {
                        fs_handle: handle,
                        path: full_path,
                        size_bytes: info.file_size(),
                    });
                }
            }
            _ => break,
        }
    }
}
