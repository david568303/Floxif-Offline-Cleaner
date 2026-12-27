#![cfg_attr(not(any(test, feature = "std")), no_std)]

extern crate alloc;

pub mod authenticode;
pub mod floxif_pe;
pub mod ioc_cleaner;
pub mod iso;
pub mod mbr;
pub mod ntfs;
pub mod ntfs_acl;
pub mod ntfs_write;
pub mod planner;
pub mod policy;
pub mod sha1;
pub mod sha256;
pub mod wim;
pub mod wim_decompress;
pub mod winver;

use alloc::string::String;
use core::fmt;

/// Unified error type for offline pre-boot Windows recovery operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryError {
    IoError(&'static str),
    UnexpectedEof,
    InvalidIso(&'static str),
    InvalidUdf(&'static str),
    InvalidWim(&'static str),
    UnsupportedCompression(&'static str),
    InvalidNtfs(&'static str),
    VolumeDirtyOrHibernated(&'static str),
    PathNotFound(String),
    PolicyViolation(&'static str),
    WriteNotSupportedYet(&'static str),
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IoError(msg) => write!(f, "I/O error: {}", msg),
            Self::UnexpectedEof => write!(f, "Unexpected end of stream or block device"),
            Self::InvalidIso(msg) => write!(f, "Invalid ISO-9660 image: {}", msg),
            Self::InvalidUdf(msg) => write!(f, "Invalid UDF image: {}", msg),
            Self::InvalidWim(msg) => write!(f, "Invalid WIM archive: {}", msg),
            Self::UnsupportedCompression(msg) => write!(f, "Unsupported compression: {}", msg),
            Self::InvalidNtfs(msg) => write!(f, "Invalid NTFS filesystem: {}", msg),
            Self::VolumeDirtyOrHibernated(msg) => {
                write!(f, "Refusing write on dirty/hibernated NTFS volume: {}", msg)
            }
            Self::PathNotFound(p) => write!(f, "Path not found: {}", p),
            Self::PolicyViolation(msg) => write!(f, "Blocked by restore policy: {}", msg),
            Self::WriteNotSupportedYet(msg) => write!(f, "Write operation not yet enabled: {}", msg),
        }
    }
}

/// Random-access byte reader abstraction backed by UEFI BlockIO, UEFI SimpleFileSystem,
/// ISO file extents, or in-memory buffers during host unit tests.
pub trait ReadAt {
    /// Reads up to `buf.len()` bytes starting at byte `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError>;

    /// Total byte size of the underlying device, partition, or file.
    fn size(&self) -> u64;

    /// Reads exactly `buf.len()` bytes starting at `offset`, returning an error on short reads.
    fn read_exact_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<(), RecoveryError> {
        let mut cursor = offset;
        while !buf.is_empty() {
            let n = self.read_at(cursor, buf)?;
            if n == 0 {
                return Err(RecoveryError::UnexpectedEof);
            }
            cursor = cursor.saturating_add(n as u64);
            buf = &mut buf[n..];
        }
        Ok(())
    }
}

/// Random-access block/byte writer abstraction for target volumes.
pub trait WriteAt: ReadAt {
    /// Writes bytes starting at `offset`.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, RecoveryError>;

    /// Flushes any cached writes to persistent storage.
    fn flush(&mut self) -> Result<(), RecoveryError>;
}

/// In-memory byte slice reader useful for unit tests and metadata parsing.
pub struct SliceReader<'a>(pub &'a [u8]);

impl<'a> ReadAt for SliceReader<'a> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        let off = usize::try_from(offset).map_err(|_| RecoveryError::UnexpectedEof)?;
        if off >= self.0.len() {
            return Ok(0);
        }
        let avail = self.0.len() - off;
        let to_copy = avail.min(buf.len());
        buf[..to_copy].copy_from_slice(&self.0[off..off + to_copy]);
        Ok(to_copy)
    }

    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

/// A contiguous byte range within a backing `ReadAt` source (e.g., an ISO file extent or NTFS run).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteExtent {
    pub offset: u64,
    pub length: u64,
}

/// A `ReadAt` view composed of one or more contiguous extents over a backing reader.
pub struct ExtentReader<'a, R: ReadAt + ?Sized> {
    inner: &'a R,
    extents: alloc::vec::Vec<ByteExtent>,
    total_size: u64,
}

impl<'a, R: ReadAt + ?Sized> ExtentReader<'a, R> {
    pub fn new(inner: &'a R, extents: alloc::vec::Vec<ByteExtent>, logical_size: u64) -> Self {
        Self {
            inner,
            extents,
            total_size: logical_size,
        }
    }

    pub fn single(inner: &'a R, offset: u64, length: u64) -> Self {
        let mut extents = alloc::vec::Vec::with_capacity(1);
        extents.push(ByteExtent { offset, length });
        Self {
            inner,
            extents,
            total_size: length,
        }
    }
}

impl<'a, R: ReadAt + ?Sized> ReadAt for ExtentReader<'a, R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if offset >= self.total_size || buf.is_empty() {
            return Ok(0);
        }

        let max_readable = (self.total_size - offset).min(buf.len() as u64) as usize;
        let mut remaining = max_readable;
        let mut out_pos = 0usize;
        let mut logical_cursor = offset;

        let mut ext_start = 0u64;
        for ext in &self.extents {
            let ext_end = ext_start.saturating_add(ext.length);
            if logical_cursor >= ext_start && logical_cursor < ext_end {
                let in_ext = logical_cursor - ext_start;
                let avail_in_ext = (ext.length - in_ext).min(remaining as u64) as usize;
                let n = self
                    .inner
                    .read_at(ext.offset + in_ext, &mut buf[out_pos..out_pos + avail_in_ext])?;
                out_pos += n;
                remaining -= n;
                logical_cursor += n as u64;
                if n < avail_in_ext || remaining == 0 {
                    break;
                }
            }
            ext_start = ext_end;
        }

        Ok(out_pos)
    }

    fn size(&self) -> u64 {
        self.total_size
    }
}
