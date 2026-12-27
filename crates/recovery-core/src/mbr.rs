//! Legacy BIOS Master Boot Record (MBR) & Extended Boot Record (EBR) parser.
//!
//! When a target machine boots Windows via Legacy BIOS (CSM) on an MBR disk while our
//! recovery tool boots via UEFI from USB, some hybrid UEFI firmwares do not expose every
//! MBR partition as a separate logical `BlockIO` handle. Parsing LBA 0 directly lets us
//! locate all primary and logical NTFS/FAT partitions reliably over whole-disk `BlockIO`.

use alloc::vec::Vec;

use crate::{ExtentReader, ReadAt, RecoveryError};

pub const MBR_SECTOR_SIZE: u64 = 512;

/// Partition types commonly found on Legacy-BIOS Windows disks and recovery USB drives.
pub const PART_TYPE_NTFS_EXFAT: u8 = 0x07;
pub const PART_TYPE_FAT32_CHS: u8 = 0x0B;
pub const PART_TYPE_FAT32_LBA: u8 = 0x0C;
pub const PART_TYPE_EXTENDED_CHS: u8 = 0x05;
pub const PART_TYPE_EXTENDED_LBA: u8 = 0x0F;
pub const PART_TYPE_HIDDEN_NTFS: u8 = 0x17;
pub const PART_TYPE_WINDOWS_RE: u8 = 0x27;
pub const PART_TYPE_GPT_PROTECTIVE: u8 = 0xEE;

/// A single discovered MBR primary or logical partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbrPartition {
    pub index: u8,
    pub bootable: bool,
    pub part_type: u8,
    pub start_lba: u64,
    pub sector_count: u64,
}

impl MbrPartition {
    pub fn byte_offset(&self) -> u64 {
        self.start_lba.saturating_mul(MBR_SECTOR_SIZE)
    }

    pub fn byte_length(&self) -> u64 {
        self.sector_count.saturating_mul(MBR_SECTOR_SIZE)
    }

    /// Returns `true` if this partition type can hold an NTFS Windows or recovery volume.
    pub fn is_ntfs_candidate(&self) -> bool {
        matches!(
            self.part_type,
            PART_TYPE_NTFS_EXFAT | PART_TYPE_HIDDEN_NTFS | PART_TYPE_WINDOWS_RE
        )
    }

    /// Opens a `ReadAt` slice scoped strictly to this MBR partition.
    pub fn open_reader<'a, R: ReadAt + ?Sized>(&self, disk: &'a R) -> ExtentReader<'a, R> {
        ExtentReader::single(disk, self.byte_offset(), self.byte_length())
    }
}

/// Parses an MBR (and any EBR logical-partition chain) from LBA 0 of a raw disk `ReadAt`.
///
/// Returns `Ok(None)` if the disk has a GPT protective MBR (`0xEE`) or no valid `0x55AA` signature.
pub fn parse_mbr_partitions<R: ReadAt + ?Sized>(
    disk: &R,
) -> Result<Option<Vec<MbrPartition>>, RecoveryError> {
    if disk.size() < MBR_SECTOR_SIZE {
        return Ok(None);
    }

    let mut sector = [0u8; 512];
    disk.read_exact_at(0, &mut sector)?;

    if sector[510] != 0x55 || sector[511] != 0xAA {
        return Ok(None);
    }

    let mut primary = Vec::new();
    let mut extended_base: Option<u64> = None;

    for i in 0..4usize {
        let off = 446 + i * 16;
        let boot_flag = sector[off];
        let part_type = sector[off + 4];
        let start_lba = u32::from_le_bytes(sector[off + 8..off + 12].try_into().unwrap()) as u64;
        let sector_count =
            u32::from_le_bytes(sector[off + 12..off + 16].try_into().unwrap()) as u64;

        if part_type == 0 || sector_count == 0 {
            continue;
        }
        if part_type == PART_TYPE_GPT_PROTECTIVE {
            // Disk is GPT, not Legacy MBR.
            return Ok(None);
        }
        if part_type == PART_TYPE_EXTENDED_CHS || part_type == PART_TYPE_EXTENDED_LBA {
            extended_base = Some(start_lba);
            continue;
        }

        primary.push(MbrPartition {
            index: (i + 1) as u8,
            bootable: boot_flag == 0x80,
            part_type,
            start_lba,
            sector_count,
        });
    }

    // Walk Extended Boot Record (EBR) chain if an extended partition exists (capped at 16).
    if let Some(ext_base) = extended_base {
        let mut ebr_lba = ext_base;
        let mut next_idx = 5u8;
        for _ in 0..16 {
            let ebr_off = ebr_lba.saturating_mul(MBR_SECTOR_SIZE);
            if ebr_off + MBR_SECTOR_SIZE > disk.size() {
                break;
            }
            if disk.read_exact_at(ebr_off, &mut sector).is_err() {
                break;
            }
            if sector[510] != 0x55 || sector[511] != 0xAA {
                break;
            }

            // Entry 0: logical partition relative to current EBR
            let p_type = sector[446 + 4];
            let p_rel = u32::from_le_bytes(sector[446 + 8..446 + 12].try_into().unwrap()) as u64;
            let p_len = u32::from_le_bytes(sector[446 + 12..446 + 16].try_into().unwrap()) as u64;
            if p_type != 0 && p_len > 0 {
                primary.push(MbrPartition {
                    index: next_idx,
                    bootable: sector[446] == 0x80,
                    part_type: p_type,
                    start_lba: ebr_lba.saturating_add(p_rel),
                    sector_count: p_len,
                });
                next_idx = next_idx.saturating_add(1);
            }

            // Entry 1: link to next EBR relative to extended partition base
            let next_type = sector[462 + 4];
            let next_rel =
                u32::from_le_bytes(sector[462 + 8..462 + 12].try_into().unwrap()) as u64;
            if next_type == 0 || next_rel == 0 {
                break;
            }
            ebr_lba = ext_base.saturating_add(next_rel);
        }
    }

    if primary.is_empty() {
        Ok(None)
    } else {
        Ok(Some(primary))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;

    #[test]
    fn parses_legacy_bios_windows_mbr() {
        let mut disk = alloc::vec![0u8; 4096];
        // Partition 1: System Reserved (active, NTFS 0x07, LBA 2048, 102400 sectors)
        disk[446] = 0x80;
        disk[446 + 4] = PART_TYPE_NTFS_EXFAT;
        disk[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&102400u32.to_le_bytes());

        // Partition 2: Main Windows C: (NTFS 0x07, LBA 104448, 200000000 sectors)
        disk[462] = 0x00;
        disk[462 + 4] = PART_TYPE_NTFS_EXFAT;
        disk[462 + 8..462 + 12].copy_from_slice(&104448u32.to_le_bytes());
        disk[462 + 12..462 + 16].copy_from_slice(&200_000_000u32.to_le_bytes());

        disk[510] = 0x55;
        disk[511] = 0xAA;

        let reader = SliceReader(&disk);
        let parts = parse_mbr_partitions(&reader)
            .expect("parse mbr")
            .expect("should detect mbr");
        assert_eq!(parts.len(), 2);
        assert!(parts[0].bootable);
        assert!(parts[0].is_ntfs_candidate());
        assert_eq!(parts[0].start_lba, 2048);
        assert!(!parts[1].bootable);
        assert_eq!(parts[1].start_lba, 104448);
    }

    #[test]
    fn skips_gpt_protective_mbr() {
        let mut disk = alloc::vec![0u8; 1024];
        disk[446 + 4] = PART_TYPE_GPT_PROTECTIVE;
        disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;

        let reader = SliceReader(&disk);
        assert!(parse_mbr_partitions(&reader).unwrap().is_none());
    }
}
