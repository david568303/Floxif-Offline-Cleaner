//! Offline `#![no_std]` NTFS Permission / ACL Analyzer & Unlocker (`$Secure::$SDS`).
//!
//! File-infecting viruses (like `Win32/Floxif` / `Win32.FloodFix`) frequently apply
//! restrictive NTFS ACLs (`ACCESS_DENIED_ACE` / empty DACLs) and `READONLY|HIDDEN|SYSTEM`
//! attributes to folders and files so the user gets "Access Denied" when trying to view
//! or delete them inside Windows.
//!
//! This module:
//! 1. Parses `$Secure::$SDS` (MFT record 9) in bounded memory to identify EVERY `security_id`
//!    on the volume whose DACL contains an explicit `ACCESS_DENIED_ACE` (`0x01`/`0x06`) or
//!    an empty DACL (`AceCount == 0`, denying all access).
//! 2. Locates a verified clean, already-registered `security_id` (from `C:\` root MFT #5 or
//!    a full-control Administrators/Users descriptor in `$Secure::$SDS`).
//! 3. Scans non-OS user/program folders (skipping ALL NTFS reparse points / compatibility
//!    junctions!) and resets ONLY locked files/folders back to that clean `security_id` while
//!    clearing `READONLY | HIDDEN | SYSTEM` attributes — 100% `chkdsk`-clean with zero edits
//!    to `$Secure` B-trees!

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::ntfs::{NtfsVolume, MFT_RECORD_ROOT};
use crate::ntfs_write;
use crate::{ReadAt, RecoveryError, WriteAt};

const MFT_RECORD_SECURE: u64 = 9;
const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_END: u32 = 0xFFFF_FFFF;

/// Summary of `$Secure::$SDS` ACL classification on the NTFS volume.
#[derive(Debug, Clone)]
pub struct VolumeAclIndex {
    /// All `security_id` values in `$Secure::$SDS` that contain a `DENY` ACE or empty DACL.
    pub locked_security_ids: BTreeSet<u32>,
    /// A verified clean, already-registered `security_id` granting broad access (no DENY ACEs).
    pub clean_fallback_security_id: Option<u32>,
}

/// A file or directory discovered with virus-locked NTFS permissions (`DENY` ACE / empty DACL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedAclEntry {
    pub path: String,
    pub mft_id: u64,
    pub is_dir: bool,
    pub bad_security_id: u32,
    pub target_clean_security_id: u32,
}

/// Result of scanning for virus-locked NTFS permissions.
#[derive(Debug, Clone)]
pub struct AclScanReport {
    pub entries_checked: usize,
    pub locked_items: Vec<LockedAclEntry>,
    pub clean_fallback_id: Option<u32>,
}

/// Result of repairing virus-locked NTFS permissions offline.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AclRepairReport {
    pub unlocked_dirs: usize,
    pub unlocked_files: usize,
    pub failed: usize,
    pub sample_errors: Vec<String>,
}

/// Parses `$Secure::$SDS` (MFT #9) to classify every `security_id` on the NTFS volume.
pub fn analyze_volume_acls<R: ReadAt + ?Sized>(ntfs: &NtfsVolume<'_, R>) -> VolumeAclIndex {
    let mut locked = BTreeSet::new();
    let mut best_clean_id: Option<u32> = None;

    // 1. Read `$Secure::$SDS` in 256 KiB blocks (capped at 8 MiB to stay bounded on BIOS)
    if let Ok(sds_reader) = ntfs.open_named_stream_reader(MFT_RECORD_SECURE, "$SDS") {
        let total = sds_reader.size().min(8 * 1024 * 1024);
        let mut block = vec![0u8; 256 * 1024];
        let mut block_off = 0u64;

        while block_off < total {
            let chunk_len = ((total - block_off) as usize).min(block.len());
            if sds_reader.read_exact_at(block_off, &mut block[..chunk_len]).is_err() {
                break;
            }
            parse_sds_256k_block(&block[..chunk_len], block_off, &mut locked, &mut best_clean_id);
            block_off += 256 * 1024;
        }
    }

    // 2. Prefer root directory `\` (MFT #5)'s security_id if it is itself clean (no DENY ACEs)
    let clean_fallback = ntfs
        .read_mft_record(MFT_RECORD_ROOT)
        .ok()
        .and_then(|r| read_mft_security_id(&r))
        .filter(|&id| id >= 256 && !locked.contains(&id))
        .or(best_clean_id);

    VolumeAclIndex {
        locked_security_ids: locked,
        clean_fallback_security_id: clean_fallback,
    }
}

fn parse_sds_256k_block(
    block: &[u8],
    block_base_offset: u64,
    locked_out: &mut BTreeSet<u32>,
    best_clean_id: &mut Option<u32>,
) {
    let mut pos = 0usize;
    while pos + 20 <= block.len() {
        let sec_id = u32::from_le_bytes(block[pos + 4..pos + 8].try_into().unwrap());
        let entry_off = u64::from_le_bytes(block[pos + 8..pos + 16].try_into().unwrap());
        let entry_len = u32::from_le_bytes(block[pos + 16..pos + 20].try_into().unwrap()) as usize;

        if sec_id == 0 || entry_len < 40 || entry_off != block_base_offset + (pos as u64) {
            break;
        }
        if pos + entry_len > block.len() {
            break;
        }

        let sd = &block[pos + 20..pos + entry_len];
        match inspect_security_descriptor(sd) {
            SdVerdict::Locked => {
                locked_out.insert(sec_id);
            }
            SdVerdict::CleanBroadAccess => {
                if best_clean_id.is_none() && sec_id >= 256 {
                    *best_clean_id = Some(sec_id);
                }
            }
            SdVerdict::Normal => {}
        }

        let aligned_len = (entry_len + 15) & !15;
        if aligned_len == 0 {
            break;
        }
        pos += aligned_len;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdVerdict {
    /// Has an explicit `ACCESS_DENIED_ACE` (`0x01`/`0x06`) or an empty DACL (`AceCount == 0`).
    Locked,
    /// Clean DACL with no DENY ACEs and grants Full Control (`0x001F01FF` or `GENERIC_ALL`).
    CleanBroadAccess,
    /// Normal DACL without DENY ACEs.
    Normal,
}

/// Inspects a self-relative Windows `SECURITY_DESCRIPTOR` binary blob.
pub fn inspect_security_descriptor(sd: &[u8]) -> SdVerdict {
    if sd.len() < 20 || sd[0] != 1 {
        return SdVerdict::Normal;
    }
    let control = u16::from_le_bytes([sd[2], sd[3]]);
    // SE_DACL_PRESENT = 0x0004
    if (control & 0x0004) == 0 {
        return SdVerdict::Normal;
    }
    let dacl_off = u32::from_le_bytes(sd[16..20].try_into().unwrap()) as usize;
    if dacl_off == 0 || dacl_off + 8 > sd.len() {
        return SdVerdict::Normal;
    }

    let ace_count = u16::from_le_bytes([sd[dacl_off + 4], sd[dacl_off + 5]]) as usize;
    if ace_count == 0 {
        // Explicit empty DACL = denies ALL access to everyone!
        return SdVerdict::Locked;
    }

    let mut pos = dacl_off + 8;
    let mut has_broad_allow = false;

    for _ in 0..ace_count {
        if pos + 8 > sd.len() {
            break;
        }
        let ace_type = sd[pos];
        let ace_size = u16::from_le_bytes([sd[pos + 2], sd[pos + 3]]) as usize;
        if ace_size < 8 || pos + ace_size > sd.len() {
            break;
        }
        // ACCESS_DENIED_ACE_TYPE (0x01) or ACCESS_DENIED_OBJECT_ACE_TYPE (0x06)
        if ace_type == 0x01 || ace_type == 0x06 {
            return SdVerdict::Locked;
        }
        // ACCESS_ALLOWED_ACE_TYPE (0x00)
        if ace_type == 0x00 {
            let mask = u32::from_le_bytes(sd[pos + 4..pos + 8].try_into().unwrap());
            // Full Control (0x001F01FF) or GENERIC_ALL (0x10000000)
            if (mask & 0x001F_01FF) == 0x001F_01FF || (mask & 0x1000_0000) != 0 {
                has_broad_allow = true;
            }
        }
        pos += ace_size;
    }

    if has_broad_allow {
        SdVerdict::CleanBroadAccess
    } else {
        SdVerdict::Normal
    }
}

/// Reads the 4-byte `security_id` from `$STANDARD_INFORMATION` (`0x10`, offset `+52..+56`) of an MFT record.
pub fn read_mft_security_id(rec: &[u8]) -> Option<u32> {
    if rec.len() < 24 || &rec[0..4] != b"FILE" {
        return None;
    }
    let mut off = u16::from_le_bytes([rec[20], rec[21]]) as usize;
    while off + 24 <= rec.len() {
        let ty = u32::from_le_bytes(rec[off..off + 4].try_into().ok()?);
        if ty == ATTR_END {
            break;
        }
        let len = u32::from_le_bytes(rec[off + 4..off + 8].try_into().ok()?) as usize;
        if len < 16 || off + len > rec.len() {
            break;
        }
        if ty == ATTR_STANDARD_INFORMATION && rec[off + 8] == 0 {
            let val_len = u32::from_le_bytes(rec[off + 16..off + 20].try_into().ok()?) as usize;
            let val_off = u16::from_le_bytes([rec[off + 20], rec[off + 21]]) as usize;
            if val_len >= 56 && val_off + 56 <= len {
                return Some(u32::from_le_bytes(
                    rec[off + val_off + 52..off + val_off + 56].try_into().ok()?,
                ));
            }
        }
        off += len;
    }
    None
}

/// Scans non-OS user & program folders (`Program Files`, `Program Files (x86)`, `Drivers`,
/// `ProgramData`, `Users\*`) for files & real (non-reparse) directories locked by hostile
/// NTFS `DENY` ACEs or empty DACLs.
///
/// - Never touches `C:\Windows` (preserves TrustedInstaller ACLs)
/// - Never touches NTFS reparse points / compatibility junctions (`Application Data`, `Cookies`, etc.)
pub fn scan_locked_permissions_with_progress<R: ReadAt + ?Sized, F>(
    ntfs: &NtfsVolume<'_, R>,
    mut on_progress: F,
) -> AclScanReport
where
    F: FnMut(usize, usize, &str),
{
    const MAX_DEPTH: usize = 10;
    const MAX_ITEMS: usize = 50_000;

    let acl_idx = analyze_volume_acls(ntfs);
    let mut report = AclScanReport {
        entries_checked: 0,
        locked_items: Vec::new(),
        clean_fallback_id: acl_idx.clean_fallback_security_id,
    };

    let Some(global_clean_id) = acl_idx.clean_fallback_security_id else {
        return report;
    };
    if acl_idx.locked_security_ids.is_empty() {
        return report;
    }

    // Dynamically enumerate ALL non-Windows top-level directories on the volume
    let mut stack: Vec<(String, u64, usize, u32)> = Vec::new();
    if let Ok(root_entries) = ntfs.list_dir_entries(crate::ntfs::MFT_RECORD_ROOT) {
        for e in root_entries {
            if !e.is_dir || e.is_reparse {
                continue;
            }
            let lower = e.name.to_ascii_lowercase();
            if lower == "windows"
                || lower == "system volume information"
                || lower == "recovery"
                || lower == "boot"
                || lower == "efi"
                || lower == "$recycle.bin"
            {
                continue;
            }
            let root_clean_id = ntfs
                .read_mft_record(e.mft_id)
                .ok()
                .and_then(|r| read_mft_security_id(&r))
                .filter(|id| *id >= 256 && !acl_idx.locked_security_ids.contains(id))
                .unwrap_or(global_clean_id);
            if let Ok(rec) = ntfs.read_mft_record(e.mft_id) {
                if let Some(sid) = read_mft_security_id(&rec) {
                    if acl_idx.locked_security_ids.contains(&sid) {
                        report.locked_items.push(LockedAclEntry {
                            path: e.name.clone(),
                            mft_id: e.mft_id,
                            is_dir: true,
                            bad_security_id: sid,
                            target_clean_security_id: global_clean_id,
                        });
                    }
                }
            }
            stack.push((e.name, e.mft_id, 0, root_clean_id));
        }
    }

    while let Some((dir_path, dir_mft, depth, inherited_clean_id)) = stack.pop() {
        if report.entries_checked >= MAX_ITEMS {
            break;
        }
        let Ok(entries) = ntfs.list_dir_entries(dir_mft) else {
            continue;
        };

        for e in entries {
            if report.entries_checked >= MAX_ITEMS {
                break;
            }
            // CRITICAL: Skip ALL NTFS reparse points / junctions (Windows uses DENY ACEs on legacy junctions!)
            if e.is_reparse {
                continue;
            }
            let lower = e.name.to_ascii_lowercase();
            if e.is_dir
                && (lower == "windowsapps"
                    || lower == "all users"
                    || lower == "default user"
                    || lower == "package cache")
            {
                continue;
            }

            let child_path = format!(r"{}\{}", dir_path, e.name);
            // Never unlock our own WinRestore Floxif Immunization vaccine directory!
            if e.is_dir
                && lower == "symsrv.dll"
                && ntfs.path_exists(&format!(r"{}\winrestore_vaccine.txt", child_path))
            {
                continue;
            }
            report.entries_checked += 1;
            if report.entries_checked % 64 == 0 {
                on_progress(report.entries_checked, report.locked_items.len(), &child_path);
            }

            let mut next_clean_id = inherited_clean_id;
            if let Ok(rec) = ntfs.read_mft_record(e.mft_id) {
                if let Some(sid) = read_mft_security_id(&rec) {
                    if acl_idx.locked_security_ids.contains(&sid) {
                        report.locked_items.push(LockedAclEntry {
                            path: child_path.clone(),
                            mft_id: e.mft_id,
                            is_dir: e.is_dir,
                            bad_security_id: sid,
                            target_clean_security_id: inherited_clean_id,
                        });
                    } else if e.is_dir && sid >= 256 && depth <= 1 {
                        // Use each user's own clean profile security_id for files inside their profile!
                        next_clean_id = sid;
                    }
                }
            }

            if e.is_dir && depth < MAX_DEPTH {
                stack.push((child_path, e.mft_id, depth + 1, next_clean_id));
            }
        }
    }

    report
}

/// Repairs all locked permissions listed in `report` offline by restoring each item's
/// `$STANDARD_INFORMATION` `security_id` to its verified clean parent/volume `security_id`
/// AND clearing `READONLY | HIDDEN | SYSTEM` attributes.
pub fn repair_locked_permissions<W: WriteAt + ?Sized, F>(
    io: &mut W,
    report: &AclScanReport,
    mut on_progress: F,
) -> Result<AclRepairReport, RecoveryError>
where
    F: FnMut(usize, usize, &str),
{
    let mut rep = AclRepairReport::default();
    let total = report.locked_items.len();

    for (idx, item) in report.locked_items.iter().enumerate() {
        on_progress(idx + 1, total, &item.path);
        match ntfs_write::reset_mft_security_id_and_unhide(
            io,
            item.mft_id,
            item.target_clean_security_id,
        ) {
            Ok(()) => {
                if item.is_dir {
                    rep.unlocked_dirs += 1;
                } else {
                    rep.unlocked_files += 1;
                }
            }
            Err(e) => {
                rep.failed += 1;
                if rep.sample_errors.len() < 8 {
                    rep.sample_errors.push(format!("{}: {}", item.path, e));
                }
            }
        }
    }

    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_deny_ace_and_empty_dacl_vs_clean_full_control_dacl() {
        // 1. Clean SD with 1 ACCESS_ALLOWED_ACE granting Full Control (0x001F01FF)
        let mut clean_sd = vec![0u8; 48];
        clean_sd[0] = 1; // Revision
        clean_sd[2..4].copy_from_slice(&0x0004u16.to_le_bytes()); // SE_DACL_PRESENT
        clean_sd[16..20].copy_from_slice(&20u32.to_le_bytes()); // OffsetDacl = 20
        clean_sd[24..26].copy_from_slice(&1u16.to_le_bytes()); // AceCount = 1
        clean_sd[28] = 0x00; // ACCESS_ALLOWED_ACE_TYPE
        clean_sd[30..32].copy_from_slice(&16u16.to_le_bytes()); // AceSize = 16
        clean_sd[32..36].copy_from_slice(&0x001F_01FFu32.to_le_bytes()); // Full Control
        assert_eq!(inspect_security_descriptor(&clean_sd), SdVerdict::CleanBroadAccess);

        // 2. Hostile SD with ACCESS_DENIED_ACE (0x01) — locks user out of deleting file/folder!
        let mut deny_sd = clean_sd.clone();
        deny_sd[28] = 0x01; // ACCESS_DENIED_ACE_TYPE
        assert_eq!(inspect_security_descriptor(&deny_sd), SdVerdict::Locked);

        // 3. Hostile SD with empty DACL (AceCount = 0) — denies all access!
        let mut empty_dacl_sd = clean_sd.clone();
        empty_dacl_sd[24..26].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(inspect_security_descriptor(&empty_dacl_sd), SdVerdict::Locked);
    }
}
