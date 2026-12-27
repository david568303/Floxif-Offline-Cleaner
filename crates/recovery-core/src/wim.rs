//! Microsoft WIM (Windows Imaging Format) parser for `#![no_std]` UEFI environments.
//!
//! Parses the 208-byte `WIMHEADER_V1_PACKED`, UTF-16LE XML edition metadata (`<IMAGE INDEX=...>`),
//! the 50-byte resource lookup table (`RESHDR_DISK_BLOB`), decompresses XPRESS/LZX resources,
//! walks the `DIRENTRY` metadata tree, and extracts SHA-1-verified factory Windows system files.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::policy::{PolicyDecision, RestorePolicy};
use crate::sha1::Sha1;
use crate::wim_decompress::decompress_wim_resource;
use crate::winver::WindowsArch;
use crate::{ReadAt, RecoveryError};

pub const WIM_MAGIC: &[u8; 8] = b"MSWIM\0\0\0";

pub const FLAG_HEADER_COMPRESSION: u32 = 0x0000_0002;
pub const FLAG_HEADER_COMPRESS_XPRESS: u32 = 0x0002_0000;
pub const FLAG_HEADER_COMPRESS_LZX: u32 = 0x0004_0000;
pub const FLAG_HEADER_COMPRESS_LZMS: u32 = 0x0008_0000;

pub const RESHDR_FLAG_METADATA: u8 = 0x02;
pub const RESHDR_FLAG_COMPRESSED: u8 = 0x04;
pub const RESHDR_FLAG_SPANNED: u8 = 0x08;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const WIM_DENTRY_FIXED_SIZE: usize = 102; // 0x66 bytes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WimCompression {
    None,
    Xpress,
    Lzx,
    Lzms,
    Unknown(u32),
}

/// 24-byte `RESHDR_DISK_SHORT` describing a resource inside a WIM file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceHeader {
    pub size_in_wim: u64,
    pub flags: u8,
    pub offset: u64,
    pub original_size: u64,
}

impl ResourceHeader {
    pub fn parse(buf: &[u8]) -> Result<Self, RecoveryError> {
        if buf.len() < 24 {
            return Err(RecoveryError::InvalidWim("Truncated RESHDR_DISK_SHORT"));
        }
        let size_and_flags = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let size_in_wim = size_and_flags & 0x00FF_FFFF_FFFF_FFFF;
        let flags = (size_and_flags >> 56) as u8;
        let offset = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let original_size = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        Ok(Self {
            size_in_wim,
            flags,
            offset,
            original_size,
        })
    }

    pub fn is_compressed(&self) -> bool {
        (self.flags & RESHDR_FLAG_COMPRESSED) != 0
    }

    pub fn is_metadata(&self) -> bool {
        (self.flags & RESHDR_FLAG_METADATA) != 0
    }
}

/// Parsed 208-byte WIM header.
#[derive(Debug, Clone)]
pub struct WimHeader {
    pub header_size: u32,
    pub version: u32,
    pub flags: u32,
    pub compression: WimCompression,
    pub chunk_size: u32,
    pub part_number: u16,
    pub total_parts: u16,
    pub image_count: u32,
    pub boot_index: u32,
    pub lookup_table: ResourceHeader,
    pub xml_data: ResourceHeader,
    pub boot_metadata: ResourceHeader,
    pub integrity: ResourceHeader,
}

/// Edition metadata parsed from the WIM's UTF-16LE XML section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimImageInfo {
    pub index: u32,
    pub name: String,
    pub description: String,
    pub edition_id: String,
    pub arch: WindowsArch,
    pub build: Option<u32>,
    pub total_bytes: Option<u64>,
    pub version_string: Option<String>,
}

/// 50-byte entry from the WIM Lookup/Offset Table (`RESHDR_DISK_BLOB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WimLookupEntry {
    pub resource: ResourceHeader,
    pub part_number: u16,
    pub ref_count: u32,
    pub sha1: [u8; 20],
}

/// A single factory file entry extracted from a WIM image's metadata tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimFileEntry {
    /// Normalized Windows-style path inside the image (e.g. `Windows/System32/ntoskrnl.exe`).
    pub path: String,
    pub sha1: [u8; 20],
    pub attributes: u32,
}

/// Policy-filtered inventory extracted from a WIM image's `DIRENTRY` tree, avoiding
/// storing tens of thousands of out-of-scope / config paths in pre-boot RAM.
#[derive(Debug, Clone)]
pub struct FilteredWimInventory {
    pub eligible_files: Vec<WimFileEntry>,
    pub total_files_in_wim: usize,
    pub skipped_config_count: usize,
    pub skipped_scope_count: usize,
}

/// Open WIM archive reader over any `ReadAt` source (e.g. `ExtentReader` over an ISO).
pub struct WimArchive<'a, R: ReadAt + ?Sized> {
    reader: &'a R,
    pub header: WimHeader,
}

impl<'a, R: ReadAt + ?Sized> WimArchive<'a, R> {
    pub fn open(reader: &'a R) -> Result<Self, RecoveryError> {
        let mut raw = [0u8; 208];
        reader.read_exact_at(0, &mut raw)?;

        if &raw[0..8] != WIM_MAGIC {
            return Err(RecoveryError::InvalidWim("Bad WIM magic (expected MSWIM)"));
        }

        let header_size = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if header_size < 208 {
            return Err(RecoveryError::InvalidWim("WIM header smaller than 208 bytes"));
        }

        let version = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let flags = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let chunk_size = u32::from_le_bytes(raw[20..24].try_into().unwrap());
        let part_number = u16::from_le_bytes(raw[40..42].try_into().unwrap());
        let total_parts = u16::from_le_bytes(raw[42..44].try_into().unwrap());
        let image_count = u32::from_le_bytes(raw[44..48].try_into().unwrap());

        let lookup_table = ResourceHeader::parse(&raw[48..72])?;
        let xml_data = ResourceHeader::parse(&raw[72..96])?;
        let boot_metadata = ResourceHeader::parse(&raw[96..120])?;
        let boot_index = u32::from_le_bytes(raw[120..124].try_into().unwrap());
        let integrity = ResourceHeader::parse(&raw[124..148])?;

        let compression = if (flags & FLAG_HEADER_COMPRESSION) == 0 {
            WimCompression::None
        } else if (flags & FLAG_HEADER_COMPRESS_XPRESS) != 0 {
            WimCompression::Xpress
        } else if (flags & FLAG_HEADER_COMPRESS_LZX) != 0 {
            WimCompression::Lzx
        } else if (flags & FLAG_HEADER_COMPRESS_LZMS) != 0 {
            WimCompression::Lzms
        } else {
            WimCompression::Unknown(flags)
        };

        Ok(Self {
            reader,
            header: WimHeader {
                header_size,
                version,
                flags,
                compression,
                chunk_size,
                part_number,
                total_parts,
                image_count,
                boot_index,
                lookup_table,
                xml_data,
                boot_metadata,
                integrity,
            },
        })
    }

    /// Reads and decodes the WIM's UTF-16LE XML descriptor (lists Windows editions inside the ISO).
    pub fn read_xml(&self) -> Result<String, RecoveryError> {
        let len = usize::try_from(self.header.xml_data.size_in_wim.min(2 * 1024 * 1024))
            .map_err(|_| RecoveryError::InvalidWim("XML section too large"))?;
        if len < 2 {
            return Ok(String::new());
        }
        let mut raw = vec![0u8; len];
        self.reader
            .read_exact_at(self.header.xml_data.offset, &mut raw)?;

        let start = if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
            2
        } else {
            0
        };
        Ok(decode_utf16le(&raw[start..]))
    }

    /// Parses `<IMAGE INDEX="...">` blocks from the WIM XML metadata.
    pub fn list_images(&self) -> Result<Vec<WimImageInfo>, RecoveryError> {
        let xml = self.read_xml()?;
        Ok(parse_wim_xml_images(&xml))
    }

    /// Reads (and decompresses if needed) the WIM resource lookup table (`RESHDR_DISK_BLOB`).
    pub fn read_lookup_table(&self) -> Result<Vec<WimLookupEntry>, RecoveryError> {
        let raw = self.read_resource(&self.header.lookup_table)?;
        let count = raw.len() / 50;
        let mut entries = Vec::with_capacity(count);
        for chunk in raw.chunks_exact(50) {
            let resource = ResourceHeader::parse(&chunk[0..24])?;
            let part_number = u16::from_le_bytes(chunk[24..26].try_into().unwrap());
            let ref_count = u32::from_le_bytes(chunk[26..30].try_into().unwrap());
            let mut sha1 = [0u8; 20];
            sha1.copy_from_slice(&chunk[30..50]);
            entries.push(WimLookupEntry {
                resource,
                part_number,
                ref_count,
                sha1,
            });
        }
        Ok(entries)
    }

    /// Reads and decompresses a WIM resource (supports Uncompressed, XPRESS, and LZX).
    pub fn read_resource(&self, res: &ResourceHeader) -> Result<Vec<u8>, RecoveryError> {
        if !res.is_compressed() || self.header.compression == WimCompression::None {
            let len = usize::try_from(res.original_size)
                .map_err(|_| RecoveryError::InvalidWim("Resource size overflow"))?;
            let mut out = vec![0u8; len];
            self.reader.read_exact_at(res.offset, &mut out)?;
            return Ok(out);
        }

        decompress_wim_resource(
            self.reader,
            res.offset,
            res.size_in_wim,
            res.original_size,
            self.header.chunk_size,
            self.header.compression,
        )
    }

    /// Finds the metadata resource (`RESHDR_FLAG_METADATA`) for 1-based `image_index`.
    pub fn get_image_metadata_resource<'b>(
        &self,
        lookup: &'b [WimLookupEntry],
        image_index: u32,
    ) -> Result<&'b WimLookupEntry, RecoveryError> {
        if image_index == 0 {
            return Err(RecoveryError::InvalidWim("WIM image index is 1-based"));
        }
        lookup
            .iter()
            .filter(|e| e.resource.is_metadata())
            .nth((image_index - 1) as usize)
            .ok_or(RecoveryError::InvalidWim(
                "Metadata resource not found for selected image index",
            ))
    }

    /// Decompresses the selected image's metadata resource and walks its `DIRENTRY` tree,
    /// filtering entries against `policy` on the fly to minimize pre-boot RAM usage.
    pub fn list_image_files_filtered(
        &self,
        lookup: &[WimLookupEntry],
        image_index: u32,
        policy: &RestorePolicy,
    ) -> Result<FilteredWimInventory, RecoveryError> {
        let meta_entry = self.get_image_metadata_resource(lookup, image_index)?;
        let meta_bytes = self.read_resource(&meta_entry.resource)?;
        parse_wim_metadata_tree_filtered(&meta_bytes, policy)
    }

    /// Decompresses the selected image's metadata resource and walks its `DIRENTRY` tree,
    /// returning every regular factory file (path, SHA-1, attributes).
    pub fn list_image_files(
        &self,
        lookup: &[WimLookupEntry],
        image_index: u32,
    ) -> Result<Vec<WimFileEntry>, RecoveryError> {
        let meta_entry = self.get_image_metadata_resource(lookup, image_index)?;
        let meta_bytes = self.read_resource(&meta_entry.resource)?;
        parse_wim_metadata_tree(&meta_bytes)
    }

    /// Extracts and SHA-1-verifies a single factory file from the WIM by its 20-byte SHA-1 hash.
    pub fn extract_file_by_sha1(
        &self,
        lookup: &[WimLookupEntry],
        expected_sha1: &[u8; 20],
    ) -> Result<Vec<u8>, RecoveryError> {
        // Zero SHA-1 represents a 0-byte empty file in WIM archives.
        if expected_sha1.iter().all(|&b| b == 0) {
            return Ok(Vec::new());
        }

        let entry = lookup
            .iter()
            .find(|e| !e.resource.is_metadata() && &e.sha1 == expected_sha1)
            .ok_or(RecoveryError::InvalidWim(
                "File SHA-1 not found in WIM lookup table",
            ))?;

        let data = self.read_resource(&entry.resource)?;
        let actual_sha1 = Sha1::digest(&data);
        if &actual_sha1 != expected_sha1 {
            return Err(RecoveryError::InvalidWim(
                "Decompressed WIM file failed SHA-1 integrity verification",
            ));
        }
        Ok(data)
    }
}

/// Parses a decompressed WIM metadata resource while filtering entries through `policy`
/// on the fly (drastically reducing RAM usage on large Windows 10/11 images).
pub fn parse_wim_metadata_tree_filtered(
    meta: &[u8],
    policy: &RestorePolicy,
) -> Result<FilteredWimInventory, RecoveryError> {
    if meta.len() < 8 {
        return Err(RecoveryError::InvalidWim("Truncated WIM metadata resource"));
    }

    let sec_total_len = u32::from_le_bytes(meta[0..4].try_into().unwrap()) as usize;
    let root_offset = if sec_total_len == 0 {
        8usize
    } else {
        (sec_total_len + 7) & !7
    };
    if root_offset >= meta.len() {
        return Err(RecoveryError::InvalidWim(
            "Security block length exceeds metadata resource",
        ));
    }

    let root_subdir = read_dentry_subdir_offset(meta, root_offset)?;
    let mut inv = FilteredWimInventory {
        eligible_files: Vec::new(),
        total_files_in_wim: 0,
        skipped_config_count: 0,
        skipped_scope_count: 0,
    };
    if root_subdir == 0 {
        return Ok(inv);
    }

    let mut stack: Vec<(usize, String)> = Vec::new();
    stack.push((root_subdir, String::new()));

    while let Some((mut pos, prefix)) = stack.pop() {
        while pos + 8 <= meta.len() {
            let entry_len = u64::from_le_bytes(meta[pos..pos + 8].try_into().unwrap()) as usize;
            if entry_len == 0 {
                break;
            }
            if entry_len < WIM_DENTRY_FIXED_SIZE || pos + entry_len > meta.len() {
                break;
            }

            let d = &meta[pos..pos + entry_len];
            let attributes = u32::from_le_bytes(d[8..12].try_into().unwrap());
            let subdir_offset = u64::from_le_bytes(d[16..24].try_into().unwrap()) as usize;
            let file_name_len = u16::from_le_bytes([d[100], d[101]]) as usize;
            let name_end = WIM_DENTRY_FIXED_SIZE.saturating_add(file_name_len);

            if name_end <= d.len() && file_name_len > 0 {
                let name = decode_utf16le(&d[WIM_DENTRY_FIXED_SIZE..name_end]);
                let full_path = if prefix.is_empty() {
                    name
                } else {
                    format!("{}/{}", prefix, name)
                };

                let is_dir = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let is_reparse = (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                if is_dir && !is_reparse {
                    if subdir_offset > 0 && subdir_offset < meta.len() {
                        stack.push((subdir_offset, full_path));
                    }
                } else if !is_dir && !is_reparse {
                    inv.total_files_in_wim += 1;
                    match policy.evaluate(&full_path, true) {
                        PolicyDecision::AllowRestore => {
                            let mut sha1 = [0u8; 20];
                            sha1.copy_from_slice(&d[64..84]);
                            inv.eligible_files.push(WimFileEntry {
                                path: full_path,
                                sha1,
                                attributes,
                            });
                        }
                        PolicyDecision::SkipProtectedConfig(_) => {
                            inv.skipped_config_count += 1;
                        }
                        PolicyDecision::SkipOutsideSystemScope | PolicyDecision::SkipNotPresent => {
                            inv.skipped_scope_count += 1;
                        }
                    }
                }
            }

            pos += entry_len;
        }
    }

    Ok(inv)
}

/// Parses a decompressed WIM metadata resource (`SECURITYBLOCK_DISK` + root `DIRENTRY` tree)
/// iteratively into a flat list of regular factory files.
pub fn parse_wim_metadata_tree(meta: &[u8]) -> Result<Vec<WimFileEntry>, RecoveryError> {
    if meta.len() < 8 {
        return Err(RecoveryError::InvalidWim("Truncated WIM metadata resource"));
    }

    // SECURITYBLOCK_DISK: [0..4] dwTotalLength (aligned up to 8 bytes, min 8 bytes)
    let sec_total_len = u32::from_le_bytes(meta[0..4].try_into().unwrap()) as usize;
    let root_offset = if sec_total_len == 0 {
        8usize
    } else {
        (sec_total_len + 7) & !7
    };
    if root_offset >= meta.len() {
        return Err(RecoveryError::InvalidWim(
            "Security block length exceeds metadata resource",
        ));
    }

    // Root entry itself represents the volume root (`\`) whose `subdir_offset` points to top-level entries.
    let root_subdir = read_dentry_subdir_offset(meta, root_offset)?;
    let mut files = Vec::new();
    if root_subdir == 0 {
        return Ok(files);
    }

    // Iterative DFS stack: (directory_table_offset, path_prefix)
    let mut stack: Vec<(usize, String)> = Vec::new();
    stack.push((root_subdir, String::new()));

    while let Some((mut pos, prefix)) = stack.pop() {
        while pos + 8 <= meta.len() {
            let entry_len = u64::from_le_bytes(meta[pos..pos + 8].try_into().unwrap()) as usize;
            if entry_len == 0 {
                break; // End-of-directory marker
            }
            if entry_len < WIM_DENTRY_FIXED_SIZE || pos + entry_len > meta.len() {
                break;
            }

            let d = &meta[pos..pos + entry_len];
            let attributes = u32::from_le_bytes(d[8..12].try_into().unwrap());
            let subdir_offset = u64::from_le_bytes(d[16..24].try_into().unwrap()) as usize;
            let mut sha1 = [0u8; 20];
            sha1.copy_from_slice(&d[64..84]);

            // 0x60: wStreams (2B), 0x62: wShortNameLength (2B), 0x64: wFileNameLength (2B)
            let file_name_len = u16::from_le_bytes([d[100], d[101]]) as usize;
            let name_end = WIM_DENTRY_FIXED_SIZE.saturating_add(file_name_len);
            if name_end <= d.len() && file_name_len > 0 {
                let name = decode_utf16le(&d[WIM_DENTRY_FIXED_SIZE..name_end]);
                let full_path = if prefix.is_empty() {
                    name
                } else {
                    format!("{}/{}", prefix, name)
                };

                let is_dir = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let is_reparse = (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                if is_dir && !is_reparse {
                    if subdir_offset > 0 && subdir_offset < meta.len() {
                        stack.push((subdir_offset, full_path));
                    }
                } else if !is_dir && !is_reparse {
                    files.push(WimFileEntry {
                        path: full_path,
                        sha1,
                        attributes,
                    });
                }
            }

            pos += entry_len;
        }
    }

    Ok(files)
}

fn read_dentry_subdir_offset(meta: &[u8], pos: usize) -> Result<usize, RecoveryError> {
    if pos + WIM_DENTRY_FIXED_SIZE > meta.len() {
        return Err(RecoveryError::InvalidWim("Truncated root DIRENTRY"));
    }
    let entry_len = u64::from_le_bytes(meta[pos..pos + 8].try_into().unwrap()) as usize;
    if entry_len < WIM_DENTRY_FIXED_SIZE || pos + entry_len > meta.len() {
        return Err(RecoveryError::InvalidWim("Invalid root DIRENTRY length"));
    }
    Ok(u64::from_le_bytes(meta[pos + 16..pos + 24].try_into().unwrap()) as usize)
}

fn decode_utf16le(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    let mut i = 0;
    while i + 1 < raw.len() {
        let u = u16::from_le_bytes([raw[i], raw[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    String::from_utf16_lossy(&units)
}

/// Lightweight `#![no_std]` XML tag extractor for WIM `<IMAGE>` metadata.
pub fn parse_wim_xml_images(xml: &str) -> Vec<WimImageInfo> {
    let mut images = Vec::new();
    let mut rest = xml;

    while let Some(start_idx) = rest.find("<IMAGE ") {
        let after_start = &rest[start_idx..];
        let Some(end_idx) = after_start.find("</IMAGE>") else {
            break;
        };
        let block = &after_start[..end_idx];

        let index = extract_attr(block, "INDEX")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or((images.len() + 1) as u32);
        let name = extract_tag(block, "DISPLAYNAME")
            .or_else(|| extract_tag(block, "NAME"))
            .unwrap_or_else(|| String::from("Windows Image"));
        let description = extract_tag(block, "DISPLAYDESCRIPTION")
            .or_else(|| extract_tag(block, "DESCRIPTION"))
            .unwrap_or_default();
        let edition_id = extract_tag(block, "EDITIONID").unwrap_or_default();
        let arch = extract_tag(block, "ARCH")
            .and_then(|s| s.parse::<u32>().ok())
            .map(WindowsArch::from_wim_arch_code)
            .unwrap_or(WindowsArch::Unknown);
        let build = extract_tag(block, "BUILD").and_then(|s| s.parse::<u32>().ok());
        let total_bytes = extract_tag(block, "TOTALBYTES").and_then(|s| s.parse::<u64>().ok());

        let version_string = match (
            extract_tag(block, "MAJOR"),
            extract_tag(block, "MINOR"),
            extract_tag(block, "BUILD"),
        ) {
            (Some(maj), Some(min), Some(bld)) => {
                let sp = extract_tag(block, "SPBUILD").unwrap_or_else(|| String::from("0"));
                Some(format!("{}.{}.{}.{}", maj, min, bld, sp))
            }
            _ => None,
        };

        images.push(WimImageInfo {
            index,
            name,
            description,
            edition_id,
            arch,
            build,
            total_bytes,
            version_string,
        });

        rest = &after_start[end_idx + "</IMAGE>".len()..];
    }

    images
}

fn extract_attr<'a>(block: &'a str, attr: &str) -> Option<&'a str> {
    let tag_end = block.find('>')?;
    let header = &block[..tag_end];
    let pat = format!("{}=\"", attr);
    let pos = header.find(&pat)?;
    let val_start = pos + pat.len();
    let val_end = header[val_start..].find('"')?;
    Some(&header[val_start..val_start + val_end])
}

fn extract_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    Some(String::from(block[start..start + end].trim()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;

    #[test]
    fn parses_wim_header_xml_and_lookup_table() {
        let xml = r#"<WIM><IMAGE INDEX="1"><NAME>Windows 11 Home</NAME><TOTALBYTES>18000000000</TOTALBYTES><WINDOWS><ARCH>9</ARCH><EDITIONID>Core</EDITIONID><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26100</BUILD><SPBUILD>1742</SPBUILD></VERSION></WINDOWS></IMAGE><IMAGE INDEX="6"><NAME>Windows 11 Pro</NAME><WINDOWS><ARCH>9</ARCH><EDITIONID>Professional</EDITIONID><VERSION><MAJOR>10</MAJOR><MINOR>0</MINOR><BUILD>26100</BUILD><SPBUILD>1742</SPBUILD></VERSION></WINDOWS></IMAGE></WIM>"#;
        let mut xml_utf16 = vec![0xFFu8, 0xFEu8];
        for u in xml.encode_utf16() {
            xml_utf16.extend_from_slice(&u.to_le_bytes());
        }

        let lookup_offset = 208u64;
        let xml_offset = lookup_offset + 50;
        let mut buf = vec![0u8; xml_offset as usize + xml_utf16.len()];

        buf[0..8].copy_from_slice(WIM_MAGIC);
        buf[8..12].copy_from_slice(&208u32.to_le_bytes());
        buf[12..16].copy_from_slice(&0x0001_0D00u32.to_le_bytes());
        buf[16..20]
            .copy_from_slice(&(FLAG_HEADER_COMPRESSION | FLAG_HEADER_COMPRESS_LZX).to_le_bytes());
        buf[20..24].copy_from_slice(&32768u32.to_le_bytes());
        buf[40..42].copy_from_slice(&1u16.to_le_bytes());
        buf[42..44].copy_from_slice(&1u16.to_le_bytes());
        buf[44..48].copy_from_slice(&2u32.to_le_bytes());

        buf[48..56].copy_from_slice(&50u64.to_le_bytes());
        buf[56..64].copy_from_slice(&lookup_offset.to_le_bytes());
        buf[64..72].copy_from_slice(&50u64.to_le_bytes());

        let xml_len = xml_utf16.len() as u64;
        buf[72..80].copy_from_slice(&xml_len.to_le_bytes());
        buf[80..88].copy_from_slice(&xml_offset.to_le_bytes());
        buf[88..96].copy_from_slice(&xml_len.to_le_bytes());

        buf[208..216].copy_from_slice(&1234u64.to_le_bytes());
        buf[216..224].copy_from_slice(&4096u64.to_le_bytes());
        buf[224..232].copy_from_slice(&1234u64.to_le_bytes());
        buf[232..234].copy_from_slice(&1u16.to_le_bytes());
        buf[234..238].copy_from_slice(&1u32.to_le_bytes());
        buf[238..258].copy_from_slice(&[0xABu8; 20]);

        buf[xml_offset as usize..].copy_from_slice(&xml_utf16);

        let reader = SliceReader(&buf);
        let wim = WimArchive::open(&reader).expect("open wim");
        assert_eq!(wim.header.compression, WimCompression::Lzx);

        let images = wim.list_images().expect("list images");
        assert_eq!(images.len(), 2);
        assert_eq!(images[0].edition_id, "Core");
        assert_eq!(images[0].arch, WindowsArch::X64);
        assert_eq!(images[0].build, Some(26100));
        assert_eq!(images[1].edition_id, "Professional");

        let lookup = wim.read_lookup_table().expect("lookup table");
        assert_eq!(lookup.len(), 1);
        assert_eq!(lookup[0].sha1, [0xABu8; 20]);
    }

    #[test]
    fn parses_wim_metadata_direntry_tree() {
        let make_dentry = |name: &str, attrs: u32, subdir_off: u64, sha1: [u8; 20]| -> Vec<u8> {
            let mut name_utf16 = Vec::new();
            for u in name.encode_utf16() {
                name_utf16.extend_from_slice(&u.to_le_bytes());
            }
            let raw_len = WIM_DENTRY_FIXED_SIZE + name_utf16.len() + 2;
            let aligned = (raw_len + 7) & !7;
            let mut d = vec![0u8; aligned];
            d[0..8].copy_from_slice(&(aligned as u64).to_le_bytes());
            d[8..12].copy_from_slice(&attrs.to_le_bytes());
            d[16..24].copy_from_slice(&subdir_off.to_le_bytes());
            d[64..84].copy_from_slice(&sha1);
            d[100..102].copy_from_slice(&(name_utf16.len() as u16).to_le_bytes());
            d[WIM_DENTRY_FIXED_SIZE..WIM_DENTRY_FIXED_SIZE + name_utf16.len()]
                .copy_from_slice(&name_utf16);
            d
        };

        // Security block (8 bytes, total_len = 8)
        let mut meta = vec![0u8; 8];
        meta[0..4].copy_from_slice(&8u32.to_le_bytes());

        // Root dentry at offset 8 -> subdir starts at offset 8 + 112 + 8 = 128
        let root_dentry = make_dentry("", FILE_ATTRIBUTE_DIRECTORY, 128, [0; 20]);
        assert_eq!(root_dentry.len(), 104);
        meta.extend_from_slice(&root_dentry);
        meta.extend_from_slice(&0u64.to_le_bytes()); // root sibling terminator
        while meta.len() < 128 {
            meta.push(0);
        }

        // Top-level directory "Windows" at offset 128 -> subdir at offset 264
        let win_dentry = make_dentry("Windows", FILE_ATTRIBUTE_DIRECTORY, 264, [0; 20]);
        meta.extend_from_slice(&win_dentry);
        meta.extend_from_slice(&0u64.to_le_bytes()); // terminator
        while meta.len() < 264 {
            meta.push(0);
        }

        // Inside "Windows": file "explorer.exe" with sha1 [0x42; 20]
        let exp_dentry = make_dentry("explorer.exe", 0x20, 0, [0x42; 20]);
        meta.extend_from_slice(&exp_dentry);
        meta.extend_from_slice(&0u64.to_le_bytes());

        let files = parse_wim_metadata_tree(&meta).expect("parse tree");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "Windows/explorer.exe");
        assert_eq!(files[0].sha1, [0x42; 20]);
    }
}
