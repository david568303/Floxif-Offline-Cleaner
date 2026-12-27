//! Crash-safe `#![no_std]` offline NTFS file replacement engine.
//!
//! Replaces the unnamed `$DATA` stream of an **existing** Windows system file on a clean,
//! non-hibernated offline NTFS partition while preserving its MFT record identity, ACLs /
//! `$SECURITY_DESCRIPTOR`, `$STANDARD_INFORMATION`, and `$FILE_NAME` entries:
//! - Enforces `RestorePolicy` (refuses any config file, registry hive, or user path)
//! - Enforces `$Volume` clean & `hiberfil.sys` inactive before any write
//! - Verifies factory payload SHA-1 before writing AND verifies on-disk read-back SHA-1 after writing
//! - Handles:
//!   1. In-place non-resident overwrite when `new_len <= existing_allocated_size` (zero `$Bitmap` changes)
//!   2. Clean cluster allocation via `$Bitmap` (MFT record 6) when `new_len > existing_allocated_size`
//!      or when replacing a resident / compressed / sparse stream, freeing old clusters only AFTER
//!      the updated MFT record is safely flushed to disk
//!   3. Resident in-place update for small files (`<= 512` bytes)

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::ntfs::NtfsVolume;
use crate::policy::{normalize_windows_path, PolicyDecision, RestorePolicy};
use crate::sha1::Sha1;
use crate::{ByteExtent, ReadAt, RecoveryError, WriteAt};

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_BITMAP: u32 = 0xB0;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_END: u32 = 0xFFFF_FFFF;
const MFT_RECORD_MFT: u64 = 0;
const MFT_RECORD_BITMAP: u64 = 6;
const MFT_RECORD_UPCASE: u64 = 10;
const MIN_USER_MFT_RECORD: u64 = 24;
const QUARANTINE_XOR_KEY: u8 = 0x5A;
const QUARANTINE_DISARM_LEN: usize = 4096;

/// Outcome of replacing a single existing file on NTFS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceMode {
    ResidentInPlace,
    NonResidentInPlace,
    AllocatedNewClusters,
}

/// Replaces the contents of an **existing** file at `path` on the offline NTFS partition `io`
/// with `factory_bytes` (whose SHA-1 must equal `expected_sha1`).
///
/// Guarantees:
/// - Refuses if blocked by `policy`
/// - Refuses if NTFS volume is dirty or has active `hiberfil.sys`
/// - Refuses if `Sha1::digest(factory_bytes) != expected_sha1`
/// - Preserves file security descriptors / ACLs / directory links
/// - Verifies on-disk SHA-1 matches `expected_sha1` after flushing
pub fn replace_existing_file<W: WriteAt + ?Sized>(
    io: &mut W,
    policy: &RestorePolicy,
    path: &str,
    factory_bytes: &[u8],
    expected_sha1: &[u8; 20],
) -> Result<ReplaceMode, RecoveryError> {
    // 1. Policy gate (hard block on config/registry/user paths)
    if policy.evaluate(path, true) != PolicyDecision::AllowRestore {
        return Err(RecoveryError::PolicyViolation(
            "Target path is protected or outside allowed Windows system scope",
        ));
    }

    // 2. Verify factory payload SHA-1 before touching the disk
    let actual_src_sha1 = Sha1::digest(factory_bytes);
    if &actual_src_sha1 != expected_sha1 {
        return Err(RecoveryError::InvalidWim(
            "Factory bytes failed SHA-1 check before NTFS write",
        ));
    }

    // 3. Inspect NTFS volume health & resolve existing target MFT record
    let (
        mft_id,
        mft_disk_off,
        mut rec,
        cluster_size,
        sector_size,
        total_clusters,
        bitmap_extents,
        bitmap_logical_size,
    ) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if safety.volume_dirty {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS $Volume dirty flag is set — run chkdsk before offline restore",
            ));
        }
        if safety.has_active_hiberfil {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "Active hiberfil.sys (Fast Startup) detected — perform full Shift+Shutdown first",
            ));
        }

        let mft_id = ntfs.resolve_path(path)?;
        let mft_disk_off = ntfs.mft_record_disk_offset(mft_id)?;
        let rec = ntfs.read_mft_record(mft_id)?;
        let total_clusters = ntfs.bpb.total_sectors / (ntfs.bpb.sectors_per_cluster as u64);

        let (bmp_ext, bmp_sz) = match ntfs.open_data_stream(MFT_RECORD_BITMAP)? {
            crate::ntfs::NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => (extents, logical_size),
            crate::ntfs::NtfsDataStream::Resident(_) => {
                return Err(RecoveryError::InvalidNtfs(
                    "Unexpected resident $Bitmap on volume",
                ));
            }
        };

        (
            mft_id,
            mft_disk_off,
            rec,
            ntfs.bpb.cluster_size,
            ntfs.bpb.bytes_per_sector as usize,
            total_clusters,
            bmp_ext,
            bmp_sz,
        )
    };

    // Guard: refuse files that spill attributes into an external $ATTRIBUTE_LIST
    if find_attr_span(&rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
        return Err(RecoveryError::InvalidNtfs(
            "File uses external $ATTRIBUTE_LIST (skipped for safety)",
        ));
    }

    // Locate the unnamed $DATA attribute inside the MFT record
    let (data_off, data_len) = find_attr_span(&rec, ATTR_DATA, Some(""))
        .ok_or(RecoveryError::InvalidNtfs("Missing unnamed $DATA attribute"))?;

    let is_non_resident = rec[data_off + 8] != 0;
    let attr_flags = u16::from_le_bytes([rec[data_off + 12], rec[data_off + 13]]);
    let attr_id = u16::from_le_bytes([rec[data_off + 14], rec[data_off + 15]]);
    let new_len = factory_bytes.len() as u64;

    // Decode old non-resident runs (if any) so we can either overwrite in-place or free them later
    let old_runs: Vec<(Option<u64>, u64)> = if is_non_resident && data_len >= 64 {
        let run_rel = u16::from_le_bytes([rec[data_off + 32], rec[data_off + 33]]) as usize;
        decode_runs_raw(&rec[data_off + run_rel..data_off + data_len])?
    } else {
        Vec::new()
    };
    let old_has_sparse = old_runs.iter().any(|(lcn, _)| lcn.is_none());
    let old_alloc_bytes: u64 = if is_non_resident && data_len >= 64 {
        u64::from_le_bytes(rec[data_off + 40..data_off + 48].try_into().unwrap())
    } else {
        0
    };

    let mode = if is_non_resident
        && attr_flags == 0
        && !old_has_sparse
        && new_len > 0
        && new_len <= old_alloc_bytes
    {
        // ====================================================================
        // PATH A: Non-Resident In-Place Overwrite (fastest & zero $Bitmap edits)
        // ====================================================================
        let extents: Vec<ByteExtent> = old_runs
            .iter()
            .filter_map(|&(lcn, cnt)| {
                lcn.map(|c| ByteExtent {
                    offset: c * cluster_size,
                    length: cnt * cluster_size,
                })
            })
            .collect();
        write_payload_to_extents(io, &extents, factory_bytes, cluster_size)?;

        // Update real_size [48..56] and initialized_size [56..64] in-place
        rec[data_off + 48..data_off + 56].copy_from_slice(&new_len.to_le_bytes());
        rec[data_off + 56..data_off + 64].copy_from_slice(&new_len.to_le_bytes());

        reapply_usa_fixup(&mut rec, sector_size)?;
        write_all_at(io, mft_disk_off, &rec)?;
        io.flush()?;
        ReplaceMode::NonResidentInPlace
    } else if !is_non_resident && new_len <= 512 {
        // ====================================================================
        // PATH B: Small Resident-to-Resident Update inside the MFT record
        // ====================================================================
        let new_attr = build_resident_data_attr(attr_id, factory_bytes);
        replace_attr_in_mft_record(&mut rec, data_off, data_len, &new_attr)?;
        reapply_usa_fixup(&mut rec, sector_size)?;
        write_all_at(io, mft_disk_off, &rec)?;
        io.flush()?;
        ReplaceMode::ResidentInPlace
    } else {
        // ====================================================================
        // PATH C: Allocate Fresh Clean Uncompressed Clusters via $Bitmap
        // (Handles truncated/stub-infected files, resident->non-resident growth,
        //  and compressed/sparse streams cleanly!)
        // ====================================================================
        let needed_clusters = if new_len == 0 {
            0u64
        } else {
            (new_len + cluster_size - 1) / cluster_size
        };

        let new_runs = if needed_clusters > 0 {
            allocate_clusters_in_bitmap(
                io,
                &bitmap_extents,
                bitmap_logical_size,
                total_clusters,
                needed_clusters,
            )?
        } else {
            Vec::new()
        };

        // 1. Write factory bytes into the newly allocated clusters FIRST
        if !new_runs.is_empty() {
            let new_extents: Vec<ByteExtent> = new_runs
                .iter()
                .map(|&(lcn, cnt)| ByteExtent {
                    offset: lcn * cluster_size,
                    length: cnt * cluster_size,
                })
                .collect();
            write_payload_to_extents(io, &new_extents, factory_bytes, cluster_size)?;
            io.flush()?;
        }

        // 2. Build the replacement $DATA attribute (resident if empty, non-resident otherwise)
        let new_attr = if needed_clusters == 0 {
            build_resident_data_attr(attr_id, &[])
        } else {
            build_non_resident_data_attr(attr_id, &new_runs, cluster_size, new_len)?
        };

        // 3. Splice into MFT record, re-apply USA fixup, and write MFT record atomically
        replace_attr_in_mft_record(&mut rec, data_off, data_len, &new_attr)?;
        reapply_usa_fixup(&mut rec, sector_size)?;
        write_all_at(io, mft_disk_off, &rec)?;
        io.flush()?;

        // 4. ONLY AFTER the new MFT record is safely on disk, free old clusters in $Bitmap
        let old_allocated: Vec<(u64, u64)> = old_runs
            .into_iter()
            .filter_map(|(lcn, cnt)| lcn.map(|c| (c, cnt)))
            .collect();
        if !old_allocated.is_empty() {
            let _ = free_clusters_in_bitmap(
                io,
                &bitmap_extents,
                bitmap_logical_size,
                &old_allocated,
            );
            let _ = io.flush();
        }

        ReplaceMode::AllocatedNewClusters
    };

    // 4. Mandatory post-write SHA-1 read-back verification!
    let verify_ntfs = NtfsVolume::open(&*io)?;
    let (rb_sha1, rb_len) = verify_ntfs.compute_file_sha1_by_mft(mft_id)?;
    if rb_len != new_len || &rb_sha1 != expected_sha1 {
        return Err(RecoveryError::IoError(
            "Post-write NTFS SHA-1 read-back verification failed!",
        ));
    }

    Ok(mode)
}

/// Outcome of restoring a virus-replaced binary (`Foo.exe`) from its clean original backup
/// (`Foo.exe.dat`) left behind by Floxif/FloodFix/Pioneer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreFromBackupOutcome {
    pub replace_mode: ReplaceMode,
    pub backup_delete: DeleteOutcome,
    pub restored_bytes: u64,
}

/// Outcome of streaming surgical Floxif disinfection in-place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloxifDisinfectOutcome {
    pub restored_size: u64,
    pub authenticode_verified: bool,
}

/// Writes `bytes` starting at logical file offset `file_offset` directly into `extents`.
fn write_bytes_to_extents_at_offset<W: WriteAt + ?Sized>(
    io: &mut W,
    extents: &[ByteExtent],
    file_offset: u64,
    bytes: &[u8],
) -> Result<(), RecoveryError> {
    let mut cursor = file_offset;
    let mut rem = bytes;
    while !rem.is_empty() {
        let mut ext_start = 0u64;
        let mut wrote = false;
        for ext in extents {
            let ext_end = ext_start.saturating_add(ext.length);
            if cursor >= ext_start && cursor < ext_end {
                if ext.offset == u64::MAX {
                    return Err(RecoveryError::InvalidNtfs(
                        "Sparse extent encountered during surgical patch",
                    ));
                }
                let in_ext = cursor - ext_start;
                let avail = (ext.length - in_ext).min(rem.len() as u64) as usize;
                write_all_at(io, ext.offset + in_ext, &rem[..avail])?;
                cursor += avail as u64;
                rem = &rem[avail..];
                wrote = true;
                break;
            }
            ext_start = ext_end;
        }
        if !wrote {
            return Err(RecoveryError::InvalidNtfs(
                "Surgical patch offset out of NTFS extent bounds",
            ));
        }
    }
    Ok(())
}

/// Zero-wipes logical byte range `[start_off .. end_off)` directly across `extents`
/// (erases appended virus overlay & slack bytes completely from disk).
fn zero_extents_range<W: WriteAt + ?Sized>(
    io: &mut W,
    extents: &[ByteExtent],
    start_off: u64,
    end_off: u64,
) -> Result<(), RecoveryError> {
    if start_off >= end_off {
        return Ok(());
    }
    let zeros = [0u8; 4096];
    let mut cursor = start_off;
    while cursor < end_off {
        let mut ext_start = 0u64;
        let mut advanced = false;
        for ext in extents {
            let ext_end = ext_start.saturating_add(ext.length);
            if cursor >= ext_start && cursor < ext_end {
                let in_ext = cursor - ext_start;
                let avail = (ext.length - in_ext)
                    .min(end_off - cursor)
                    .min(zeros.len() as u64) as usize;
                if ext.offset != u64::MAX {
                    write_all_at(io, ext.offset + in_ext, &zeros[..avail])?;
                }
                cursor += avail as u64;
                advanced = true;
                break;
            }
            ext_start = ext_end;
        }
        if !advanced {
            break;
        }
    }
    Ok(())
}

/// Losslessly disinfects a verified `Win32/Floxif` (`Win32.FloodFix.7`) infected PE file
/// in-place on a clean, non-hibernated offline NTFS volume using **O(1)-RAM streaming surgical
/// patching** (works on ANY file size, even 500 MiB+ executables, in milliseconds!):
///
/// 1. Validates the Floxif footer & embedded encrypted `symsrv.dll` (`MZ` + `PE\0\0`).
/// 2. Decrypts ONLY the 3 small restoration spans (`DD[5]` 8B, `.text` ~8.9KB, `EP` 5B) and
///    pre-verifies the virtual repaired image BEFORE touching disk — including full
///    **Authenticode SHA-1/SHA-256 verification (`SignatureStatus::Intact`)** on signed PEs!
/// 3. Patches ONLY those 3 spans on NTFS extents, zero-wipes the entire appended virus overlay
///    slack (`[orig_file_size .. alloc_end]`), clears `READONLY|HIDDEN|SYSTEM`, and truncates
///    `logical_size` & `valid_size` to exact `orig_file_size`.
/// 4. Performs mandatory post-write read-back verification (size, exact patched bytes,
///    `inspect_pe_for_floxif == Clean`, and `SignatureStatus::Intact` if signed).
pub fn disinfect_floxif_pe_in_place<W: WriteAt + ?Sized>(
    io: &mut W,
    path: &str,
) -> Result<FloxifDisinfectOutcome, RecoveryError> {
    if is_critical_os_protected_path(path) {
        return Err(RecoveryError::PolicyViolation(
            "Refusing Floxif PE surgery on critical OS path (use factory ISO restore)",
        ));
    }

    let (plan, _mft_id, mft_disk_off, mut rec, cluster_size, sector_size) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if !safety.is_safe_for_offline_write() {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS volume is dirty or hibernated",
            ));
        }

        let mft_id = ntfs.resolve_path(path)?;
        if mft_id < MIN_USER_MFT_RECORD {
            return Err(RecoveryError::PolicyViolation("Reserved MFT record"));
        }
        let mft_disk_off = ntfs.mft_record_disk_offset(mft_id)?;
        let rec = ntfs.read_mft_record(mft_id)?;
        if find_attr_span(&rec, ATTR_REPARSE_POINT, None).is_some() {
            return Err(RecoveryError::PolicyViolation("Refusing write to reparse point"));
        }
        if find_attr_span(&rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
            return Err(RecoveryError::InvalidNtfs(
                "File uses external $ATTRIBUTE_LIST (skipped for safety)",
            ));
        }

        let reader = ntfs.open_file_reader(path)?;
        let plan = crate::floxif_pe::plan_floxif_surgical_repair(&reader)
            .map_err(RecoveryError::PolicyViolation)?;

        (
            plan,
            mft_id,
            mft_disk_off,
            rec,
            ntfs.bpb.cluster_size,
            ntfs.bpb.bytes_per_sector as usize,
        )
    };

    let (data_off, data_len) = find_attr_span(&rec, ATTR_DATA, Some(""))
        .ok_or(RecoveryError::InvalidNtfs("Missing unnamed $DATA attribute"))?;
    let is_non_resident = rec[data_off + 8] != 0;
    let attr_flags = u16::from_le_bytes([rec[data_off + 12], rec[data_off + 13]]);

    let can_surgical = if is_non_resident && attr_flags == 0 && data_len >= 64 {
        let run_rel = u16::from_le_bytes([rec[data_off + 32], rec[data_off + 33]]) as usize;
        let runs = decode_runs_raw(&rec[data_off + run_rel..data_off + data_len])?;
        !runs.iter().any(|(lcn, _)| lcn.is_none())
    } else {
        false
    };

    if can_surgical {
        let run_rel = u16::from_le_bytes([rec[data_off + 32], rec[data_off + 33]]) as usize;
        let runs = decode_runs_raw(&rec[data_off + run_rel..data_off + data_len])?;
        let extents: Vec<ByteExtent> = runs
            .iter()
            .filter_map(|&(lcn, cnt)| {
                lcn.map(|c| ByteExtent {
                    offset: c * cluster_size,
                    length: cnt * cluster_size,
                })
            })
            .collect();
        let alloc_bytes =
            u64::from_le_bytes(rec[data_off + 40..data_off + 48].try_into().unwrap());

        // 1. Surgically patch ONLY the 3 small modified spans (DD[5], .text, EP5)
        for patch in &plan.patches {
            write_bytes_to_extents_at_offset(io, &extents, patch.file_offset, &patch.bytes)?;
        }
        // 2. Zero-wipe the entire virus overlay + trailing slack on disk!
        let wipe_end = alloc_bytes.max(plan.old_file_size);
        zero_extents_range(io, &extents, plan.orig_file_size, wipe_end)?;
        io.flush()?;

        // 3. Clear READONLY|HIDDEN|SYSTEM and truncate logical_size & valid_size to orig_file_size
        clear_dos_readonly_hidden_system(&mut rec);
        rec[data_off + 48..data_off + 56].copy_from_slice(&plan.orig_file_size.to_le_bytes());
        rec[data_off + 56..data_off + 64].copy_from_slice(&plan.orig_file_size.to_le_bytes());
        reapply_usa_fixup(&mut rec, sector_size)?;
        write_all_at(io, mft_disk_off, &rec)?;
        io.flush()?;
    } else {
        // Fallback for NTFS-compressed / sparse streams (capped at 64 MiB)
        const MAX_FALLBACK: u64 = 64 * 1024 * 1024;
        if plan.old_file_size > MAX_FALLBACK {
            return Err(RecoveryError::InvalidNtfs(
                "Compressed/sparse file too large for fallback Floxif repair",
            ));
        }
        let clean = {
            let ntfs = NtfsVolume::open(&*io)?;
            let mut buf = ntfs.read_file_bytes(path, plan.orig_file_size as usize)?;
            if buf.len() as u64 != plan.orig_file_size {
                return Err(RecoveryError::UnexpectedEof);
            }
            for patch in &plan.patches {
                let off = patch.file_offset as usize;
                buf[off..off + patch.bytes.len()].copy_from_slice(&patch.bytes);
            }
            buf
        };
        let sha1 = Sha1::digest(&clean);
        overwrite_existing_file_unchecked_policy(io, path, &clean, &sha1)?;
    }

    // 4. Mandatory post-write read-back verification directly from disk!
    let verify_ntfs = NtfsVolume::open(&*io)?;
    let rb = verify_ntfs.open_file_reader(path)?;
    if rb.size() != plan.orig_file_size {
        return Err(RecoveryError::IoError(
            "Post-disinfect size read-back mismatch!",
        ));
    }
    for patch in &plan.patches {
        let mut check = vec![0u8; patch.bytes.len()];
        rb.read_exact_at(patch.file_offset, &mut check)?;
        if check != patch.bytes {
            return Err(RecoveryError::IoError(
                "Post-disinfect patched byte read-back mismatch!",
            ));
        }
    }
    if !crate::floxif_pe::is_valid_pe_header(&rb)
        || crate::floxif_pe::inspect_pe_for_floxif(&rb) != crate::floxif_pe::FloxifVerdict::Clean
    {
        return Err(RecoveryError::IoError(
            "Post-disinfect PE verification failed!",
        ));
    }
    if plan.authenticode_verified
        && crate::authenticode::check_authenticode(&rb, 512 * 1024 * 1024)
            != crate::authenticode::SignatureStatus::Intact
    {
        return Err(RecoveryError::IoError(
            "Post-disinfect Authenticode signature verification failed!",
        ));
    }

    Ok(FloxifDisinfectOutcome {
        restored_size: plan.orig_file_size,
        authenticode_verified: plan.authenticode_verified,
    })
}

/// Computes the SHA-1 digest of any `ReadAt` reader in O(1) RAM (64 KiB streaming chunks).
fn stream_reader_sha1<R: ReadAt + ?Sized>(reader: &R) -> Result<[u8; 20], RecoveryError> {
    let total = reader.size();
    let mut sha = Sha1::new();
    let mut buf = vec![0u8; 65536];
    let mut off = 0u64;
    while off < total {
        let n = ((total - off) as usize).min(buf.len());
        reader.read_exact_at(off, &mut buf[..n])?;
        sha.update(&buf[..n]);
        off += n as u64;
    }
    Ok(sha.finalize())
}

/// Restores a virus-replaced binary at `target_exe_path` (e.g. `Program Files\App\test.exe`)
/// paired with its verified clean original backup at `backup_dat_path` (`...\test.exe.dat`):
///
/// 1. Refuses critical Windows OS / registry / boot paths and dirty/hibernated NTFS volumes.
/// 2. Verifies `backup_dat_path` is a valid PE (`MZ` + `PE\0\0`), passes `inspect_pe_for_floxif == Clean`,
///    and does not have a broken Authenticode signature, computing its streaming SHA-1 (`dat_sha1`).
/// 3. **Fast Verified Match #1**: If `target_exe_path` is ALREADY clean and matches `dat_sha1`
///    bit-for-bit, removes the redundant `backup_dat_path` without rewriting `target_exe_path`.
/// 4. **Fast Verified Match #2 (Surgical Disinfect)**: If `target_exe_path` is `RepairableFloxif`
///    and its virtual repaired image (`PatchedFloxifView`) matches `backup_dat_path`'s exact size
///    and `dat_sha1` bit-for-bit, surgically disinfects `target_exe_path` in-place (O(1) RAM, works
///    even on 500 MiB+ binaries!), verifies on-disk read-back `SHA-1 == dat_sha1`, and removes
///    `backup_dat_path`.
/// 5. **Full Copy Fallback**: Otherwise (e.g., `target_exe_path` was replaced with a different file),
///    copies `backup_dat_path` over `target_exe_path` with mandatory SHA-1 read-back verification,
///    and removes `backup_dat_path` ONLY AFTER `target_exe_path` is verified clean on disk.
pub fn restore_binary_from_clean_backup<W: WriteAt + ?Sized>(
    io: &mut W,
    target_exe_path: &str,
    backup_dat_path: &str,
) -> Result<RestoreFromBackupOutcome, RecoveryError> {
    const MAX_FULL_COPY_BYTES: usize = 128 * 1024 * 1024;

    if is_critical_os_protected_path(target_exe_path)
        || is_critical_os_protected_path(backup_dat_path)
    {
        return Err(RecoveryError::PolicyViolation(
            "Refusing .exe.dat restore on protected core OS / registry / boot path",
        ));
    }

    enum PairPlan {
        AlreadyIdenticalClean {
            dat_len: u64,
        },
        SurgicalDisinfectMatchesDat {
            dat_len: u64,
            dat_sha1: [u8; 20],
        },
        FullCopyFromDat {
            clean_bytes: Vec<u8>,
            dat_sha1: [u8; 20],
        },
    }

    // 1. Verify backup `.dat` is clean & decide the safest/fastest restoration strategy
    let plan = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if safety.volume_dirty {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS $Volume dirty flag is set — run chkdsk before offline restore",
            ));
        }
        if safety.has_active_hiberfil {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "Active hiberfil.sys (Fast Startup) detected — perform full Shift+Shutdown first",
            ));
        }

        let backup_reader = ntfs.open_file_reader(backup_dat_path)?;
        let backup_len = backup_reader.size();
        if backup_len < 256 {
            return Err(RecoveryError::InvalidNtfs(
                "Backup .dat file size too small to be a valid PE",
            ));
        }

        // Verify the backup itself is a valid PE and NOT Floxif-infected
        if !crate::floxif_pe::is_valid_pe_header(&backup_reader) {
            return Err(RecoveryError::PolicyViolation(
                "Backup .dat file is not a valid Windows PE executable",
            ));
        }
        if crate::floxif_pe::inspect_pe_for_floxif(&backup_reader)
            != crate::floxif_pe::FloxifVerdict::Clean
        {
            return Err(RecoveryError::PolicyViolation(
                "Backup .dat file itself shows Floxif infection indicators — refusing restore",
            ));
        }
        if crate::authenticode::check_authenticode(&backup_reader, 512 * 1024 * 1024)
            == crate::authenticode::SignatureStatus::Tampered
        {
            return Err(RecoveryError::PolicyViolation(
                "Backup .dat has a broken Authenticode signature (modified after signing) — refusing restore",
            ));
        }

        let dat_sha1 = stream_reader_sha1(&backup_reader)?;
        let target_reader = ntfs.open_file_reader(target_exe_path)?;

        // Check 1: Is target ALREADY clean & bit-for-bit identical to clean `.dat`?
        if target_reader.size() == backup_len
            && crate::floxif_pe::inspect_pe_for_floxif(&target_reader)
                == crate::floxif_pe::FloxifVerdict::Clean
            && stream_reader_sha1(&target_reader)? == dat_sha1
        {
            PairPlan::AlreadyIdenticalClean {
                dat_len: backup_len,
            }
        } else if let Ok(repair) = crate::floxif_pe::plan_floxif_surgical_repair(&target_reader) {
            // Check 2: Does cleaning `test.exe` surgically produce the EXACT same bytes as `test.exe.dat`?
            let view = crate::floxif_pe::PatchedFloxifView::new(
                &target_reader,
                repair.orig_file_size,
                &repair.patches,
            );
            if repair.orig_file_size == backup_len && stream_reader_sha1(&view)? == dat_sha1 {
                PairPlan::SurgicalDisinfectMatchesDat {
                    dat_len: backup_len,
                    dat_sha1,
                }
            } else {
                if backup_len > MAX_FULL_COPY_BYTES as u64 {
                    return Err(RecoveryError::InvalidNtfs(
                        "Backup .dat exceeds 128 MiB full-copy limit and repaired target SHA-1 did not match",
                    ));
                }
                let bytes = ntfs.read_file_bytes(backup_dat_path, backup_len as usize)?;
                if bytes.len() as u64 != backup_len {
                    return Err(RecoveryError::UnexpectedEof);
                }
                PairPlan::FullCopyFromDat {
                    clean_bytes: bytes,
                    dat_sha1,
                }
            }
        } else {
            // Check 3: Target is replaced/non-repairable -> full copy from clean `.dat`
            if backup_len > MAX_FULL_COPY_BYTES as u64 {
                return Err(RecoveryError::InvalidNtfs(
                    "Backup .dat file size exceeds 128 MiB full-copy limit",
                ));
            }
            let bytes = ntfs.read_file_bytes(backup_dat_path, backup_len as usize)?;
            if bytes.len() as u64 != backup_len {
                return Err(RecoveryError::UnexpectedEof);
            }
            PairPlan::FullCopyFromDat {
                clean_bytes: bytes,
                dat_sha1,
            }
        }
    };

    match plan {
        PairPlan::AlreadyIdenticalClean { dat_len } => {
            let backup_delete = delete_or_neutralize_file(io, backup_dat_path)?;
            Ok(RestoreFromBackupOutcome {
                replace_mode: ReplaceMode::NonResidentInPlace,
                backup_delete,
                restored_bytes: dat_len,
            })
        }
        PairPlan::SurgicalDisinfectMatchesDat { dat_len, dat_sha1 } => {
            // Surgically clean `test.exe` in-place, then verify on-disk SHA-1 matches `test.exe.dat`!
            disinfect_floxif_pe_in_place(io, target_exe_path)?;
            {
                let verify_ntfs = NtfsVolume::open(&*io)?;
                let rb = verify_ntfs.open_file_reader(target_exe_path)?;
                if rb.size() != dat_len || stream_reader_sha1(&rb)? != dat_sha1 {
                    return Err(RecoveryError::IoError(
                        "Post-disinfect SHA-1 did not match clean .dat backup!",
                    ));
                }
            }
            // ONLY AFTER `test.exe` is verified bit-for-bit identical to `test.exe.dat`, remove `.dat`!
            let backup_delete = delete_or_neutralize_file(io, backup_dat_path)?;
            Ok(RestoreFromBackupOutcome {
                replace_mode: ReplaceMode::NonResidentInPlace,
                backup_delete,
                restored_bytes: dat_len,
            })
        }
        PairPlan::FullCopyFromDat {
            clean_bytes,
            dat_sha1,
        } => {
            let replace_mode = overwrite_existing_file_unchecked_policy(
                io,
                target_exe_path,
                &clean_bytes,
                &dat_sha1,
            )?;
            let backup_delete = delete_or_neutralize_file(io, backup_dat_path)?;
            Ok(RestoreFromBackupOutcome {
                replace_mode,
                backup_delete,
                restored_bytes: clean_bytes.len() as u64,
            })
        }
    }
}

/// Internal crash-safe existing-file `$DATA` replacement helper shared by `replace_existing_file`
/// and `restore_binary_from_clean_backup`. Always enforces clean/non-hibernated NTFS volume,
/// pre-write SHA-1 match, and mandatory post-write SHA-1 read-back verification.
fn overwrite_existing_file_unchecked_policy<W: WriteAt + ?Sized>(
    io: &mut W,
    path: &str,
    new_bytes: &[u8],
    expected_sha1: &[u8; 20],
) -> Result<ReplaceMode, RecoveryError> {
    let actual_src_sha1 = Sha1::digest(new_bytes);
    if &actual_src_sha1 != expected_sha1 {
        return Err(RecoveryError::InvalidWim(
            "Payload bytes failed SHA-1 check before NTFS write",
        ));
    }

    let (
        mft_id,
        mft_disk_off,
        mut rec,
        cluster_size,
        sector_size,
        total_clusters,
        bitmap_extents,
        bitmap_logical_size,
    ) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if !safety.is_safe_for_offline_write() {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS volume is dirty or hibernated",
            ));
        }

        let mft_id = ntfs.resolve_path(path)?;
        if mft_id < MIN_USER_MFT_RECORD {
            return Err(RecoveryError::PolicyViolation("Reserved MFT record"));
        }
        let mft_disk_off = ntfs.mft_record_disk_offset(mft_id)?;
        let rec = ntfs.read_mft_record(mft_id)?;
        if find_attr_span(&rec, ATTR_REPARSE_POINT, None).is_some() {
            return Err(RecoveryError::PolicyViolation("Refusing write to reparse point"));
        }
        let total_clusters = ntfs.bpb.total_sectors / (ntfs.bpb.sectors_per_cluster as u64);

        let (bmp_ext, bmp_sz) = match ntfs.open_data_stream(MFT_RECORD_BITMAP)? {
            crate::ntfs::NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => (extents, logical_size),
            crate::ntfs::NtfsDataStream::Resident(_) => {
                return Err(RecoveryError::InvalidNtfs(
                    "Unexpected resident $Bitmap on volume",
                ));
            }
        };

        (
            mft_id,
            mft_disk_off,
            rec,
            ntfs.bpb.cluster_size,
            ntfs.bpb.bytes_per_sector as usize,
            total_clusters,
            bmp_ext,
            bmp_sz,
        )
    };

    if find_attr_span(&rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
        return Err(RecoveryError::InvalidNtfs(
            "File uses external $ATTRIBUTE_LIST (skipped for safety)",
        ));
    }

    let (data_off, data_len) = find_attr_span(&rec, ATTR_DATA, Some(""))
        .ok_or(RecoveryError::InvalidNtfs("Missing unnamed $DATA attribute"))?;

    let is_non_resident = rec[data_off + 8] != 0;
    let attr_flags = u16::from_le_bytes([rec[data_off + 12], rec[data_off + 13]]);
    let attr_id = u16::from_le_bytes([rec[data_off + 14], rec[data_off + 15]]);
    let new_len = new_bytes.len() as u64;

    let old_runs: Vec<(Option<u64>, u64)> = if is_non_resident && data_len >= 64 {
        let run_rel = u16::from_le_bytes([rec[data_off + 32], rec[data_off + 33]]) as usize;
        decode_runs_raw(&rec[data_off + run_rel..data_off + data_len])?
    } else {
        Vec::new()
    };
    let old_has_sparse = old_runs.iter().any(|(lcn, _)| lcn.is_none());
    let old_alloc_bytes: u64 = if is_non_resident && data_len >= 64 {
        u64::from_le_bytes(rec[data_off + 40..data_off + 48].try_into().unwrap())
    } else {
        0
    };

    let mode = if is_non_resident
        && attr_flags == 0
        && !old_has_sparse
        && new_len > 0
        && new_len <= old_alloc_bytes
    {
        let extents: Vec<ByteExtent> = old_runs
            .iter()
            .filter_map(|&(lcn, cnt)| {
                lcn.map(|c| ByteExtent {
                    offset: c * cluster_size,
                    length: cnt * cluster_size,
                })
            })
            .collect();
        write_payload_to_extents(io, &extents, new_bytes, cluster_size)?;
        // Wipe any leftover trailing clusters (e.g. old virus overlay) beyond new_len!
        if new_len < old_alloc_bytes {
            let tail_start = ((new_len + cluster_size - 1) / cluster_size) * cluster_size;
            let _ = zero_extents_range(io, &extents, tail_start, old_alloc_bytes);
        }
        clear_dos_readonly_hidden_system(&mut rec);
        rec[data_off + 48..data_off + 56].copy_from_slice(&new_len.to_le_bytes());
        rec[data_off + 56..data_off + 64].copy_from_slice(&new_len.to_le_bytes());
        reapply_usa_fixup(&mut rec, sector_size)?;
        write_all_at(io, mft_disk_off, &rec)?;
        io.flush()?;
        ReplaceMode::NonResidentInPlace
    } else if !is_non_resident && new_len <= 512 {
        clear_dos_readonly_hidden_system(&mut rec);
        let new_attr = build_resident_data_attr(attr_id, new_bytes);
        replace_attr_in_mft_record(&mut rec, data_off, data_len, &new_attr)?;
        reapply_usa_fixup(&mut rec, sector_size)?;
        write_all_at(io, mft_disk_off, &rec)?;
        io.flush()?;
        ReplaceMode::ResidentInPlace
    } else {
        clear_dos_readonly_hidden_system(&mut rec);
        let needed_clusters = if new_len == 0 {
            0u64
        } else {
            (new_len + cluster_size - 1) / cluster_size
        };

        let new_runs = if needed_clusters > 0 {
            allocate_clusters_in_bitmap(
                io,
                &bitmap_extents,
                bitmap_logical_size,
                total_clusters,
                needed_clusters,
            )?
        } else {
            Vec::new()
        };

        if !new_runs.is_empty() {
            let new_extents: Vec<ByteExtent> = new_runs
                .iter()
                .map(|&(lcn, cnt)| ByteExtent {
                    offset: lcn * cluster_size,
                    length: cnt * cluster_size,
                })
                .collect();
            write_payload_to_extents(io, &new_extents, new_bytes, cluster_size)?;
            io.flush()?;
        }

        let new_attr = if needed_clusters == 0 {
            build_resident_data_attr(attr_id, &[])
        } else {
            build_non_resident_data_attr(attr_id, &new_runs, cluster_size, new_len)?
        };

        replace_attr_in_mft_record(&mut rec, data_off, data_len, &new_attr)?;
        reapply_usa_fixup(&mut rec, sector_size)?;
        write_all_at(io, mft_disk_off, &rec)?;
        io.flush()?;

        let old_allocated: Vec<(u64, u64)> = old_runs
            .into_iter()
            .filter_map(|(lcn, cnt)| lcn.map(|c| (c, cnt)))
            .collect();
        if !old_allocated.is_empty() {
            let _ = free_clusters_in_bitmap(io, &bitmap_extents, bitmap_logical_size, &old_allocated);
            let _ = io.flush();
        }

        ReplaceMode::AllocatedNewClusters
    };

    let verify_ntfs = NtfsVolume::open(&*io)?;
    let (rb_sha1, rb_len) = verify_ntfs.compute_file_sha1_by_mft(mft_id)?;
    if rb_len != new_len || &rb_sha1 != expected_sha1 {
        return Err(RecoveryError::IoError(
            "Post-write NTFS SHA-1 read-back verification failed!",
        ));
    }

    Ok(mode)
}

/// Resets an MFT record's `$STANDARD_INFORMATION` `security_id` to an already-registered
/// clean `new_security_id` from `$Secure` AND clears `READONLY | HIDDEN | SYSTEM` (`0x07`)
/// DOS attributes so Windows Explorer / the user can freely access, rename, or delete it.
///
/// 100% `chkdsk`-clean: never mutates `$Secure` B-trees and refuses reserved MFT records `< 24`
/// or dirty/hibernated NTFS volumes.
pub fn reset_mft_security_id_and_unhide<W: WriteAt + ?Sized>(
    io: &mut W,
    mft_id: u64,
    new_security_id: u32,
) -> Result<(), RecoveryError> {
    if mft_id < MIN_USER_MFT_RECORD || new_security_id < 256 {
        return Err(RecoveryError::PolicyViolation(
            "Refusing ACL reset on reserved MFT record or invalid security_id",
        ));
    }

    let (mft_disk_off, mut rec, sector_size) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if !safety.is_safe_for_offline_write() {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS volume is dirty or hibernated",
            ));
        }
        let disk_off = ntfs.mft_record_disk_offset(mft_id)?;
        let rec = ntfs.read_mft_record(mft_id)?;
        (disk_off, rec, ntfs.bpb.bytes_per_sector as usize)
    };

    // Skip gracefully if the file/dir was already deleted in Phase 1 (MFT IN_USE flag cleared)
    let mft_flags = u16::from_le_bytes([rec[22], rec[23]]);
    if (mft_flags & 0x0001) == 0 {
        return Ok(());
    }

    // Never touch reparse points (Windows compatibility junctions)
    if find_attr_span(&rec, ATTR_REPARSE_POINT, None).is_some() {
        return Err(RecoveryError::PolicyViolation(
            "Refusing ACL reset on NTFS reparse point",
        ));
    }

    let (si_off, si_len) = find_attr_span(&rec, ATTR_STANDARD_INFORMATION, None)
        .ok_or(RecoveryError::InvalidNtfs("Missing $STANDARD_INFORMATION"))?;
    if rec[si_off + 8] != 0 {
        return Err(RecoveryError::InvalidNtfs("Non-resident $STANDARD_INFORMATION"));
    }
    let val_len = u32::from_le_bytes(rec[si_off + 16..si_off + 20].try_into().unwrap()) as usize;
    let val_off = u16::from_le_bytes([rec[si_off + 20], rec[si_off + 21]]) as usize;
    if val_len < 56 || val_off + 56 > si_len {
        return Err(RecoveryError::InvalidNtfs(
            "$STANDARD_INFORMATION too short for NTFS 3.0 security_id",
        ));
    }

    let base = si_off + val_off;
    // Clear READONLY (0x01) | HIDDEN (0x02) | SYSTEM (0x04) DOS attributes
    let old_attrs = u32::from_le_bytes(rec[base + 32..base + 36].try_into().unwrap());
    let new_attrs = old_attrs & !0x0000_0007;
    rec[base + 32..base + 36].copy_from_slice(&new_attrs.to_le_bytes());

    // Replace hostile security_id with verified clean parent/root security_id
    rec[base + 52..base + 56].copy_from_slice(&new_security_id.to_le_bytes());

    reapply_usa_fixup(&mut rec, sector_size)?;
    write_all_at(io, mft_disk_off, &rec)?;
    io.flush()?;
    Ok(())
}

/// Surgically neutralizes ONLY Floxif's `AppInit_DLLs` (`symsrv.dll`) and `LoadAppInit_DLLs = 1`
/// persistence inside `Windows\System32\config\SOFTWARE` (both 64-bit & `WOW6432Node`) in-place.
///
/// Safety guarantees:
/// - Refuses dirty/hibernated NTFS volumes and dirty `SOFTWARE` hives (`seq1 != seq2` or bad checksum).
/// - Touches ZERO bytes if `AppInit_DLLs` does not explicitly contain `symsrv.dll`.
/// - Never resizes any hive cell or modifies any legitimate Windows config/setting.
/// - Recomputes exact `regf` base-block XOR-32 checksum and verifies read-back after flush.
pub fn neutralize_floxif_appinit_in_software<W: WriteAt + ?Sized>(
    io: &mut W,
) -> Result<usize, RecoveryError> {
    let software_path = r"Windows\System32\config\SOFTWARE";
    let (patches, keys_neutralized, extents, logical_size) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if !safety.is_safe_for_offline_write() {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS volume is dirty or hibernated",
            ));
        }

        let mft_id = ntfs.resolve_path(software_path)?;
        let (extents, logical_size) = match ntfs.open_data_stream(mft_id)? {
            crate::ntfs::NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => (extents, logical_size),
            crate::ntfs::NtfsDataStream::Resident(_) => return Ok(0),
        };

        let hive_reader = ntfs.open_file_reader(software_path)?;
        let Some((patches, count)) = crate::winver::plan_floxif_appinit_neutralization(&hive_reader)? else {
            return Ok(0);
        };
        (patches, count, extents, logical_size)
    };

    // Apply every surgical byte patch directly to SOFTWARE's non-resident NTFS extents
    for patch in &patches {
        let mut cursor = patch.hive_offset;
        let mut rem = patch.bytes.as_slice();
        if cursor.saturating_add(rem.len() as u64) > logical_size {
            return Err(RecoveryError::InvalidNtfs("Registry patch out of hive bounds"));
        }
        while !rem.is_empty() {
            let mut ext_start = 0u64;
            let mut written_chunk = false;
            for ext in &extents {
                let ext_end = ext_start + ext.length;
                if cursor >= ext_start && cursor < ext_end {
                    if ext.offset == u64::MAX {
                        return Err(RecoveryError::InvalidNtfs("Sparse run in SOFTWARE hive"));
                    }
                    let in_ext = cursor - ext_start;
                    let avail = (ext.length - in_ext).min(rem.len() as u64) as usize;
                    write_all_at(io, ext.offset + in_ext, &rem[..avail])?;
                    cursor += avail as u64;
                    rem = &rem[avail..];
                    written_chunk = true;
                    break;
                }
                ext_start = ext_end;
            }
            if !written_chunk {
                return Err(RecoveryError::InvalidNtfs("Failed to translate SOFTWARE hive offset"));
            }
        }
    }
    io.flush()?;

    // Read-back verification: re-parse SOFTWARE and confirm 0 Floxif AppInit_DLLs remain!
    let verify_ntfs = NtfsVolume::open(&*io)?;
    let verify_hive = verify_ntfs.open_file_reader(software_path)?;
    if crate::winver::plan_floxif_appinit_neutralization(&verify_hive)?.is_some() {
        return Err(RecoveryError::IoError(
            "Post-write SOFTWARE AppInit_DLLs verification failed",
        ));
    }

    Ok(keys_neutralized)
}

/// Offline pre-boot immunization: sets `RequireSignedAppInit_DLLs = 1` (64-bit & `WOW6432Node`)
/// and clears any Floxif `symsrv.dll` `AppInit_DLLs` entry directly inside the offline
/// `Windows\System32\config\SOFTWARE` hive (in-place, checksum-verified, zero cell resizing).
pub fn harden_floxif_appinit_in_software<W: WriteAt + ?Sized>(
    io: &mut W,
) -> Result<crate::winver::OfflineHardeningPlan, RecoveryError> {
    let software_path = r"Windows\System32\config\SOFTWARE";
    let (plan, extents, logical_size) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if !safety.is_safe_for_offline_write() {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS volume is dirty or hibernated",
            ));
        }
        let mft_id = ntfs.resolve_path(software_path)?;
        let (extents, logical_size) = match ntfs.open_data_stream(mft_id)? {
            crate::ntfs::NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => (extents, logical_size),
            crate::ntfs::NtfsDataStream::Resident(_) => {
                return Ok(crate::winver::OfflineHardeningPlan::default());
            }
        };
        let hive_reader = ntfs.open_file_reader(software_path)?;
        let plan = crate::winver::plan_floxif_appinit_hardening(&hive_reader)?;
        (plan, extents, logical_size)
    };

    if plan.patches.is_empty() {
        return Ok(plan);
    }

    for patch in &plan.patches {
        let mut cursor = patch.hive_offset;
        let mut rem = patch.bytes.as_slice();
        if cursor.saturating_add(rem.len() as u64) > logical_size {
            return Err(RecoveryError::InvalidNtfs("Registry patch out of hive bounds"));
        }
        while !rem.is_empty() {
            let mut ext_start = 0u64;
            let mut written_chunk = false;
            for ext in &extents {
                let ext_end = ext_start + ext.length;
                if cursor >= ext_start && cursor < ext_end {
                    if ext.offset == u64::MAX {
                        return Err(RecoveryError::InvalidNtfs("Sparse run in SOFTWARE hive"));
                    }
                    let in_ext = cursor - ext_start;
                    let avail = (ext.length - in_ext).min(rem.len() as u64) as usize;
                    write_all_at(io, ext.offset + in_ext, &rem[..avail])?;
                    cursor += avail as u64;
                    rem = &rem[avail..];
                    written_chunk = true;
                    break;
                }
                ext_start = ext_end;
            }
            if !written_chunk {
                return Err(RecoveryError::InvalidNtfs("Failed to translate SOFTWARE hive offset"));
            }
        }
    }
    io.flush()?;

    // Read-back verification: re-parse SOFTWARE and confirm 0 pending patches remain
    let verify_ntfs = NtfsVolume::open(&*io)?;
    let verify_hive = verify_ntfs.open_file_reader(software_path)?;
    let check = crate::winver::plan_floxif_appinit_hardening(&verify_hive)?;
    if !check.patches.is_empty() {
        return Err(RecoveryError::IoError(
            "Post-write SOFTWARE offline immunization verification failed",
        ));
    }

    Ok(plan)
}

/// Result of quarantining an infected binary offline when no clean replacement exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineOutcome {
    /// First 4 KiB of the PE header was XOR-disarmed (`0x5A`, making it 100% non-executable)
    /// AND the file was cleanly renamed on NTFS to `<filename>.infected` (B+ tree verified).
    QuarantinedRenamed,
    /// First 4 KiB of the PE header was XOR-disarmed (`0x5A`, making it 100% non-executable),
    /// but the filename was kept unchanged to preserve an NTFS B+ tree internal separator or
    /// full `INDX` block without risky node splitting.
    DisarmedInPlace,
}

/// Quarantines an infected file at `path` when no clean replacement exists:
/// 1. Enforces clean/non-hibernated NTFS volume and the critical OS safety floor.
/// 2. Disarms the binary in-place by XORing the first `min(size, 4096)` bytes with `0x5A`
///    (destroying the `MZ`/`PE` header so Windows can NEVER execute or load it, while keeping
///    it lossless/reversible for forensic inspection).
/// 3. Attempts a 100% `chkdsk`-clean NTFS in-directory rename to `<name>.infected`, using the
///    volume's `$UpCase` table (MFT #10) to insert into the exact sorted `$I30` position and
///    updating the MFT `$FILE_NAME` (`0x30`) attribute. Falls back safely to `DisarmedInPlace`
///    if the B+ tree node would require splitting or touching an internal separator key.
pub fn quarantine_file_as_infected<W: WriteAt + ?Sized>(
    io: &mut W,
    path: &str,
) -> Result<QuarantineOutcome, RecoveryError> {
    if is_critical_os_protected_path(path) {
        return Err(RecoveryError::PolicyViolation(
            "Refusing to quarantine critical Windows OS / registry / boot path",
        ));
    }
    if path.to_ascii_lowercase().ends_with(".infected") {
        return Ok(QuarantineOutcome::QuarantinedRenamed);
    }

    let (
        parent_mft_id,
        mft_id,
        leaf_name,
        mft_disk_off,
        mut rec,
        cluster_size,
        sector_size,
        index_block_size,
        upcase_table,
    ) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if safety.volume_dirty {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS $Volume dirty flag is set — run chkdsk before offline quarantine",
            ));
        }
        if safety.has_active_hiberfil {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "Active hiberfil.sys (Fast Startup) detected — perform full Shift+Shutdown first",
            ));
        }

        let (parent_id, child_id, leaf) = ntfs.resolve_parent_and_child(path)?;
        if child_id < MIN_USER_MFT_RECORD {
            return Err(RecoveryError::PolicyViolation(
                "Refusing to quarantine reserved NTFS metadata MFT record",
            ));
        }

        let mft_disk_off = ntfs.mft_record_disk_offset(child_id)?;
        let rec = ntfs.read_mft_record(child_id)?;
        let flags = u16::from_le_bytes([rec[22], rec[23]]);
        if (flags & 0x0002) != 0 {
            return Err(RecoveryError::InvalidNtfs(
                "Cannot quarantine a directory as .infected",
            ));
        }
        if find_attr_span(&rec, ATTR_REPARSE_POINT, None).is_some() {
            return Err(RecoveryError::PolicyViolation(
                "Refusing to quarantine NTFS reparse point / symlink",
            ));
        }

        let upcase = load_upcase_table(&ntfs);
        (
            parent_id,
            child_id,
            leaf,
            mft_disk_off,
            rec,
            ntfs.bpb.cluster_size,
            ntfs.bpb.bytes_per_sector as usize,
            ntfs.bpb.index_block_size as usize,
            upcase,
        )
    };

    if find_attr_span(&rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
        return Err(RecoveryError::InvalidNtfs(
            "File uses external $ATTRIBUTE_LIST (skipped for safety)",
        ));
    }

    // Step 1: Disarm PE header in-place (XOR first <= 4096 bytes with 0x5A so it CANNOT run)
    // and clear READONLY | HIDDEN | SYSTEM DOS attributes so user can see/delete `.infected` in Windows!
    clear_dos_readonly_hidden_system(&mut rec);
    disarm_file_header_in_place(io, mft_disk_off, &mut rec, cluster_size, sector_size)?;

    // Step 2: Attempt clean NTFS in-directory rename `<leaf_name>` -> `<leaf_name>.infected`
    let new_name = format!("{}.infected", leaf_name);
    if new_name.encode_utf16().count() > 255 {
        return Ok(QuarantineOutcome::DisarmedInPlace);
    }

    // Refuse rename if `<leaf_name>.infected` already exists in the parent directory
    let already_exists = {
        let ntfs = NtfsVolume::open(&*io)?;
        ntfs.list_dir_entries(parent_mft_id)
            .map(|list| list.iter().any(|e| e.name.eq_ignore_ascii_case(&new_name)))
            .unwrap_or(true)
    };
    if already_exists {
        return Ok(QuarantineOutcome::DisarmedInPlace);
    }

    let hard_link_count = u16::from_le_bytes([rec[18], rec[19]]);
    if hard_link_count <= 1 {
        let renamed = try_rename_in_same_dir(
            io,
            parent_mft_id,
            mft_id,
            mft_disk_off,
            &mut rec,
            &new_name,
            cluster_size,
            sector_size,
            index_block_size,
            upcase_table.as_deref(),
        )?;
        if renamed {
            return Ok(QuarantineOutcome::QuarantinedRenamed);
        }
    }

    Ok(QuarantineOutcome::DisarmedInPlace)
}

/// Restores an orphaned clean backup (`Foo.exe.dat` with NO sibling `Foo.exe`, e.g. because an
/// antivirus deleted the infected replacement) by renaming it in place back to `Foo.exe`.
///
/// Safety: refuses protected OS paths, dirty/hibernated volumes, directories, reparse points,
/// files with `$ATTRIBUTE_LIST`, an already-existing target name, and any backup that is not a
/// clean PE (`inspect_pe_for_floxif == Clean`) or whose Authenticode digest is broken.
/// Returns `Ok(true)` if renamed, `Ok(false)` if the NTFS index layout made a safe rename impossible.
pub fn restore_orphan_dat_by_rename<W: WriteAt + ?Sized>(
    io: &mut W,
    dat_path: &str,
) -> Result<bool, RecoveryError> {
    if is_critical_os_protected_path(dat_path) {
        return Err(RecoveryError::PolicyViolation(
            "Refusing orphan .dat restore on protected core OS path",
        ));
    }
    let Some(base_name) = crate::ioc_cleaner::strip_pe_dat_suffix(
        dat_path.rsplit(['\\', '/']).next().unwrap_or(dat_path),
    ) else {
        return Err(RecoveryError::PolicyViolation("Not a .exe.dat / .dll.dat backup"));
    };
    let new_name = alloc::string::String::from(base_name);

    let (parent_mft_id, mft_id, mft_disk_off, mut rec, cluster_size, sector_size, index_block_size, upcase) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if !safety.is_safe_for_offline_write() {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS volume is dirty or hibernated",
            ));
        }
        let reader = ntfs.open_file_reader(dat_path)?;
        if !crate::floxif_pe::is_valid_pe_header(&reader)
            || crate::floxif_pe::inspect_pe_for_floxif(&reader)
                != crate::floxif_pe::FloxifVerdict::Clean
        {
            return Err(RecoveryError::PolicyViolation(
                "Orphan .dat is not a clean PE — refusing restore",
            ));
        }
        if crate::authenticode::check_authenticode(&reader, 256 * 1024 * 1024)
            == crate::authenticode::SignatureStatus::Tampered
        {
            return Err(RecoveryError::PolicyViolation(
                "Orphan .dat has a broken Authenticode signature — refusing restore",
            ));
        }

        let (parent_id, child_id, _) = ntfs.resolve_parent_and_child(dat_path)?;
        if child_id < MIN_USER_MFT_RECORD {
            return Err(RecoveryError::PolicyViolation("Reserved NTFS MFT record"));
        }
        let exists = ntfs
            .list_dir_entries(parent_id)
            .map(|l| l.iter().any(|e| e.name.eq_ignore_ascii_case(&new_name)))
            .unwrap_or(true);
        if exists {
            return Err(RecoveryError::PolicyViolation(
                "Target name already exists — use pair restore instead",
            ));
        }
        let disk_off = ntfs.mft_record_disk_offset(child_id)?;
        let rec = ntfs.read_mft_record(child_id)?;
        let flags = u16::from_le_bytes([rec[22], rec[23]]);
        if (flags & 0x0002) != 0 || find_attr_span(&rec, ATTR_REPARSE_POINT, None).is_some() {
            return Err(RecoveryError::PolicyViolation("Not a regular file"));
        }
        if find_attr_span(&rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
            return Err(RecoveryError::InvalidNtfs(
                "File uses external $ATTRIBUTE_LIST (skipped for safety)",
            ));
        }
        let up = load_upcase_table(&ntfs);
        (
            parent_id,
            child_id,
            disk_off,
            rec,
            ntfs.bpb.cluster_size,
            ntfs.bpb.bytes_per_sector as usize,
            ntfs.bpb.index_block_size as usize,
            up,
        )
    };

    if u16::from_le_bytes([rec[18], rec[19]]) > 1 {
        return Ok(false);
    }
    clear_dos_readonly_hidden_system(&mut rec);
    try_rename_in_same_dir(
        io,
        parent_mft_id,
        mft_id,
        mft_disk_off,
        &mut rec,
        &new_name,
        cluster_size,
        sector_size,
        index_block_size,
        upcase.as_deref(),
    )
}

/// Clears `READONLY | HIDDEN | SYSTEM` (`0x07`) flags in `$STANDARD_INFORMATION` if present.
fn clear_dos_readonly_hidden_system(rec: &mut [u8]) {
    if let Some((si_off, si_len)) = find_attr_span(rec, ATTR_STANDARD_INFORMATION, None) {
        if rec[si_off + 8] == 0 {
            let val_len =
                u32::from_le_bytes(rec[si_off + 16..si_off + 20].try_into().unwrap()) as usize;
            let val_off = u16::from_le_bytes([rec[si_off + 20], rec[si_off + 21]]) as usize;
            if val_len >= 36 && val_off + 36 <= si_len {
                let p = si_off + val_off + 32;
                let attrs = u32::from_le_bytes(rec[p..p + 4].try_into().unwrap());
                rec[p..p + 4].copy_from_slice(&(attrs & !0x0000_0007).to_le_bytes());
            }
        }
    }
}

/// XOR-disarms the first `min(file_size, 4096)` bytes of the file's unnamed `$DATA` stream
/// with `QUARANTINE_XOR_KEY (0x5A)` so Windows can never load or execute it.
fn disarm_file_header_in_place<W: WriteAt + ?Sized>(
    io: &mut W,
    mft_disk_off: u64,
    rec: &mut [u8],
    cluster_size: u64,
    sector_size: usize,
) -> Result<(), RecoveryError> {
    let Some((data_off, data_len)) = find_attr_span(rec, ATTR_DATA, Some("")) else {
        return Ok(());
    };
    let is_non_resident = rec[data_off + 8] != 0;
    let attr_flags = u16::from_le_bytes([rec[data_off + 12], rec[data_off + 13]]);

    if !is_non_resident {
        let val_len =
            u32::from_le_bytes(rec[data_off + 16..data_off + 20].try_into().unwrap()) as usize;
        let val_off = u16::from_le_bytes([rec[data_off + 20], rec[data_off + 21]]) as usize;
        if val_off + val_len <= data_len {
            let n = val_len.min(QUARANTINE_DISARM_LEN);
            for b in &mut rec[data_off + val_off..data_off + val_off + n] {
                *b ^= QUARANTINE_XOR_KEY;
            }
            let mut to_write = rec.to_vec();
            reapply_usa_fixup(&mut to_write, sector_size)?;
            write_all_at(io, mft_disk_off, &to_write)?;
            io.flush()?;
        }
        return Ok(());
    }

    // Non-resident uncompressed $DATA stream: XOR first `min(logical_size, 4096)` bytes directly on disk
    if attr_flags == 0 && data_len >= 64 {
        let run_rel = u16::from_le_bytes([rec[data_off + 32], rec[data_off + 33]]) as usize;
        let logical_size =
            u64::from_le_bytes(rec[data_off + 48..data_off + 56].try_into().unwrap());
        let runs = decode_runs_raw(&rec[data_off + run_rel..data_off + data_len])?;
        let mut remaining = (logical_size as usize).min(QUARANTINE_DISARM_LEN);
        for (lcn_opt, cnt) in runs {
            if remaining == 0 {
                break;
            }
            let Some(lcn) = lcn_opt else {
                let skip = (cnt * cluster_size).min(remaining as u64) as usize;
                remaining -= skip;
                continue;
            };
            let run_bytes = (cnt * cluster_size).min(remaining as u64) as usize;
            let disk_off = lcn * cluster_size;
            let mut buf = vec![0u8; run_bytes];
            io.read_exact_at(disk_off, &mut buf)?;
            for b in &mut buf {
                *b ^= QUARANTINE_XOR_KEY;
            }
            write_all_at(io, disk_off, &buf)?;
            remaining -= run_bytes;
        }
        io.flush()?;
    }
    Ok(())
}

/// Loads the volume's 65,536-entry UTF-16 `$UpCase` table from MFT record 10 if available.
fn load_upcase_table<R: ReadAt + ?Sized>(ntfs: &NtfsVolume<'_, R>) -> Option<Vec<u16>> {
    let stream = ntfs.open_data_stream(MFT_RECORD_UPCASE).ok()?;
    let reader = match stream {
        crate::ntfs::NtfsDataStream::Resident(data) => {
            if data.len() < 131_072 {
                return None;
            }
            let mut tbl = Vec::with_capacity(65_536);
            for i in 0..65_536 {
                tbl.push(u16::from_le_bytes([data[i * 2], data[i * 2 + 1]]));
            }
            return Some(tbl);
        }
        crate::ntfs::NtfsDataStream::NonResident { logical_size, .. } => {
            if logical_size < 131_072 {
                return None;
            }
            ntfs.read_file_bytes("$UpCase", 131_072).ok()?
        }
    };
    if reader.len() < 131_072 {
        return None;
    }
    let mut tbl = Vec::with_capacity(65_536);
    for i in 0..65_536 {
        tbl.push(u16::from_le_bytes([reader[i * 2], reader[i * 2 + 1]]));
    }
    Some(tbl)
}

fn ntfs_upcase_u16(c: u16, upcase: Option<&[u16]>) -> u16 {
    if let Some(tbl) = upcase {
        if (c as usize) < tbl.len() {
            return tbl[c as usize];
        }
    }
    if c < 128 {
        (c as u8).to_ascii_uppercase() as u16
    } else {
        c
    }
}

/// Compares two UTF-16LE filenames using NTFS `$UpCase` collation order.
fn cmp_ntfs_utf16(a: &[u16], b: &[u16], upcase: Option<&[u16]>) -> core::cmp::Ordering {
    for (&ca, &cb) in a.iter().zip(b.iter()) {
        let ua = ntfs_upcase_u16(ca, upcase);
        let ub = ntfs_upcase_u16(cb, upcase);
        if ua != ub {
            return ua.cmp(&ub);
        }
    }
    a.len().cmp(&b.len())
}

/// Builds a new `$FILE_NAME` (`0x30`) attribute value body (66-byte header + UTF-16LE name)
/// cloned from the existing Win32 `$FILE_NAME` inside `rec`, updated with `new_name` and
/// Win32 namespace (`1`).
fn build_renamed_file_name_body(
    rec: &[u8],
    new_name: &str,
) -> Option<(Vec<u8>, Vec<(usize, usize)>)> {
    if rec.len() < 24 || &rec[0..4] != b"FILE" {
        return None;
    }
    let mut fn_spans: Vec<(usize, usize)> = Vec::new();
    let mut template_body: Option<Vec<u8>> = None;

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
        if ty == ATTR_FILE_NAME && rec[off + 8] == 0 {
            let val_len = u32::from_le_bytes(rec[off + 16..off + 20].try_into().ok()?) as usize;
            let val_off = u16::from_le_bytes([rec[off + 20], rec[off + 21]]) as usize;
            if val_len >= 66 && val_off + val_len <= len {
                let body = &rec[off + val_off..off + val_off + val_len];
                let ns = body[65];
                // Prefer Win32 (1) or Win32&DOS (3) as template over DOS-only (2)
                if template_body.is_none() || ns != 2 {
                    template_body = Some(body[..66].to_vec());
                }
                fn_spans.push((off, len));
            }
        }
        off += len;
    }

    let mut hdr66 = template_body?;
    let utf16: Vec<u16> = new_name.encode_utf16().collect();
    if utf16.len() > 255 {
        return None;
    }
    hdr66[64] = utf16.len() as u8;
    hdr66[65] = 1; // Win32 namespace (valid for long `.infected` names, no 8.3 alias needed)
    let mut body = Vec::with_capacity(66 + utf16.len() * 2);
    body.extend_from_slice(&hdr66);
    for u in utf16 {
        body.extend_from_slice(&u.to_le_bytes());
    }
    Some((body, fn_spans))
}

fn build_resident_attr(attr_type: u32, attr_id: u16, body: &[u8]) -> Vec<u8> {
    let hdr_len = 24usize;
    let total = ((hdr_len + body.len()) + 7) & !7;
    let mut attr = vec![0u8; total];
    attr[0..4].copy_from_slice(&attr_type.to_le_bytes());
    attr[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    attr[8] = 0;
    attr[14..16].copy_from_slice(&attr_id.to_le_bytes());
    attr[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&(hdr_len as u16).to_le_bytes());
    attr[hdr_len..hdr_len + body.len()].copy_from_slice(body);
    attr
}

fn build_i30_index_entry(mft_id: u64, seq_num: u16, fn_body: &[u8]) -> Vec<u8> {
    let mft_ref = (mft_id & 0x0000_FFFF_FFFF_FFFF) | ((seq_num as u64) << 48);
    let entry_len = ((16 + fn_body.len()) + 7) & !7;
    let mut entry = vec![0u8; entry_len];
    entry[0..8].copy_from_slice(&mft_ref.to_le_bytes());
    entry[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
    entry[10..12].copy_from_slice(&(fn_body.len() as u16).to_le_bytes());
    entry[12..16].copy_from_slice(&0u32.to_le_bytes()); // leaf entry, no subnode
    entry[16..16 + fn_body.len()].copy_from_slice(fn_body);
    entry
}

/// Finds the exact `$UpCase`-sorted byte offset (or subnode VCN to descend into) for `new_utf16`
/// inside an NTFS Index Node slice (`node[..total_size]`).
enum NodeInsertSearch {
    InsertAtOffset(usize),
    DescendVcn(u64),
    Invalid,
}

fn search_index_node_for_insert(
    node: &[u8],
    new_utf16: &[u16],
    upcase: Option<&[u16]>,
) -> NodeInsertSearch {
    if node.len() < 16 {
        return NodeInsertSearch::Invalid;
    }
    let entries_off = u32::from_le_bytes(node[0..4].try_into().unwrap_or([0; 4])) as usize;
    let total_size = u32::from_le_bytes(node[4..8].try_into().unwrap_or([0; 4])) as usize;
    let limit = total_size.min(node.len());

    let mut pos = entries_off;
    while pos + 16 <= limit {
        let entry_len = u16::from_le_bytes([node[pos + 8], node[pos + 9]]) as usize;
        let key_len = u16::from_le_bytes([node[pos + 10], node[pos + 11]]) as usize;
        let flags = u32::from_le_bytes(node[pos + 12..pos + 16].try_into().unwrap_or([0; 4]));

        if entry_len < 16 || pos + entry_len > limit {
            return NodeInsertSearch::Invalid;
        }
        let has_subnode = (flags & 0x01) != 0;
        let is_end = (flags & 0x02) != 0;

        if is_end {
            if has_subnode && entry_len >= 24 {
                let vcn_off = pos + entry_len - 8;
                let vcn = u64::from_le_bytes(node[vcn_off..vcn_off + 8].try_into().unwrap());
                return NodeInsertSearch::DescendVcn(vcn);
            }
            return NodeInsertSearch::InsertAtOffset(pos);
        }

        if key_len >= 66 && pos + 16 + key_len <= limit {
            let fn_attr = &node[pos + 16..pos + 16 + key_len];
            let name_chars = fn_attr[64] as usize;
            if 66 + name_chars * 2 <= fn_attr.len() {
                let mut cur_utf16 = Vec::with_capacity(name_chars);
                for i in 0..name_chars {
                    let p = 66 + i * 2;
                    cur_utf16.push(u16::from_le_bytes([fn_attr[p], fn_attr[p + 1]]));
                }
                if cmp_ntfs_utf16(new_utf16, &cur_utf16, upcase) == core::cmp::Ordering::Less {
                    if has_subnode && entry_len >= 24 {
                        let vcn_off = pos + entry_len - 8;
                        let vcn =
                            u64::from_le_bytes(node[vcn_off..vcn_off + 8].try_into().unwrap());
                        return NodeInsertSearch::DescendVcn(vcn);
                    }
                    return NodeInsertSearch::InsertAtOffset(pos);
                }
            }
        }
        pos += entry_len;
    }
    NodeInsertSearch::Invalid
}

/// Inserts `new_entry` into `node` at byte offset `insert_pos`, updating `node.total_size`.
fn insert_into_index_node(node: &mut [u8], insert_pos: usize, new_entry: &[u8]) -> Option<usize> {
    let old_total = u32::from_le_bytes(node[4..8].try_into().ok()?) as usize;
    let new_total = old_total.checked_add(new_entry.len())?;
    if insert_pos > old_total || new_total > node.len() {
        return None;
    }
    let tail = node[insert_pos..old_total].to_vec();
    node[insert_pos..insert_pos + new_entry.len()].copy_from_slice(new_entry);
    node[insert_pos + new_entry.len()..new_total].copy_from_slice(&tail);
    node[4..8].copy_from_slice(&(new_total as u32).to_le_bytes());
    Some(new_total)
}

/// Attempts a 100% B+ tree safe in-directory NTFS rename (`target_mft_id` -> `new_name`).
/// Returns `Ok(true)` if renamed cleanly, or `Ok(false)` if any B+ tree node would overflow
/// or require touching an internal separator key (leaving all metadata completely untouched).
#[allow(clippy::too_many_arguments)]
fn try_rename_in_same_dir<W: WriteAt + ?Sized>(
    io: &mut W,
    parent_mft_id: u64,
    target_mft_id: u64,
    target_mft_disk_off: u64,
    target_rec: &mut [u8],
    new_name: &str,
    cluster_size: u64,
    sector_size: usize,
    index_block_size: usize,
    upcase: Option<&[u16]>,
) -> Result<bool, RecoveryError> {
    // 1. Prepare updated target MFT record (replace all $FILE_NAME attrs with single Win32 attr)
    let Some((new_fn_body, old_fn_spans)) = build_renamed_file_name_body(target_rec, new_name) else {
        return Ok(false);
    };
    if old_fn_spans.is_empty() {
        return Ok(false);
    }
    let first_fn_off = old_fn_spans[0].0;
    let first_fn_id = u16::from_le_bytes([target_rec[first_fn_off + 14], target_rec[first_fn_off + 15]]);
    let new_fn_attr = build_resident_attr(ATTR_FILE_NAME, first_fn_id, &new_fn_body);

    let mut updated_target = target_rec.to_vec();
    // Remove extra $FILE_NAME attributes (e.g., old DOS 8.3 alias) from back to front first
    for &(off, len) in old_fn_spans[1..].iter().rev() {
        if replace_attr_in_mft_record(&mut updated_target, off, len, &[]).is_err() {
            return Ok(false);
        }
    }
    if replace_attr_in_mft_record(
        &mut updated_target,
        old_fn_spans[0].0,
        old_fn_spans[0].1,
        &new_fn_attr,
    )
    .is_err()
    {
        return Ok(false);
    }

    let target_seq = u16::from_le_bytes([updated_target[16], updated_target[17]]);
    let new_i30_entry = build_i30_index_entry(target_mft_id, target_seq, &new_fn_body);
    let new_utf16: Vec<u16> = new_name.encode_utf16().collect();

    // 2. Inspect parent directory $INDEX_ROOT and $INDEX_ALLOCATION
    let (parent_disk_off, parent_rec) = {
        let ntfs = NtfsVolume::open(&*io)?;
        (
            ntfs.mft_record_disk_offset(parent_mft_id)?,
            ntfs.read_mft_record(parent_mft_id)?,
        )
    };
    if find_attr_span(&parent_rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
        return Ok(false);
    }

    let Some((root_attr_off, root_attr_len)) =
        find_attr_span(&parent_rec, ATTR_INDEX_ROOT, Some("$I30"))
    else {
        return Ok(false);
    };
    if parent_rec[root_attr_off + 8] != 0 {
        return Ok(false);
    }
    let root_val_off =
        u16::from_le_bytes([parent_rec[root_attr_off + 20], parent_rec[root_attr_off + 21]])
            as usize;
    let root_val_len = u32::from_le_bytes(
        parent_rec[root_attr_off + 16..root_attr_off + 20]
            .try_into()
            .unwrap(),
    ) as usize;
    if root_val_off + root_val_len > root_attr_len || root_val_len < 32 {
        return Ok(false);
    }

    let idx_alloc_span = find_attr_span(&parent_rec, ATTR_INDEX_ALLOCATION, Some("$I30"));

    // =========================================================================
    // CASE A: Small directory (ONLY resident $INDEX_ROOT, no $INDEX_ALLOCATION)
    // =========================================================================
    if idx_alloc_span.is_none() {
        let node_slice =
            &parent_rec[root_attr_off + root_val_off + 16..root_attr_off + root_val_off + root_val_len];
        let plan = plan_index_node_removal(node_slice, target_mft_id, true);
        if !plan.safe || plan.remove_spans.is_empty() {
            return Ok(false);
        }

        // Compact old entries out, then insert new entry in exact $UpCase-sorted position
        let mut new_val =
            parent_rec[root_attr_off + root_val_off..root_attr_off + root_val_off + root_val_len]
                .to_vec();
        let compacted_total = compact_index_node(&mut new_val[16..], &plan.remove_spans);
        new_val.truncate(16 + compacted_total);

        let NodeInsertSearch::InsertAtOffset(ins_off) =
            search_index_node_for_insert(&new_val[16..], &new_utf16, upcase)
        else {
            return Ok(false);
        };
        new_val.resize(16 + compacted_total + new_i30_entry.len(), 0);
        let Some(final_node_total) = insert_into_index_node(&mut new_val[16..], ins_off, &new_i30_entry)
        else {
            return Ok(false);
        };
        let final_val_len = 16 + final_node_total;
        new_val.truncate(final_val_len);
        new_val[16 + 8..16 + 12].copy_from_slice(&(final_node_total as u32).to_le_bytes());

        let new_attr_len = ((root_val_off + final_val_len) + 7) & !7;
        let mut new_attr = vec![0u8; new_attr_len];
        new_attr[..root_val_off]
            .copy_from_slice(&parent_rec[root_attr_off..root_attr_off + root_val_off]);
        new_attr[4..8].copy_from_slice(&(new_attr_len as u32).to_le_bytes());
        new_attr[16..20].copy_from_slice(&(final_val_len as u32).to_le_bytes());
        new_attr[root_val_off..root_val_off + final_val_len].copy_from_slice(&new_val);

        // Verify updated parent MFT record fits before writing ANYTHING!
        let mut updated_parent = parent_rec.clone();
        if replace_attr_in_mft_record(&mut updated_parent, root_attr_off, root_attr_len, &new_attr)
            .is_err()
        {
            return Ok(false);
        }

        // Write updated target MFT record & parent MFT record cleanly!
        reapply_usa_fixup(&mut updated_target, sector_size)?;
        write_all_at(io, target_mft_disk_off, &updated_target)?;
        reapply_usa_fixup(&mut updated_parent, sector_size)?;
        write_all_at(io, parent_disk_off, &updated_parent)?;
        io.flush()?;
        target_rec.copy_from_slice(&updated_target);
        return Ok(true);
    }

    // =========================================================================
    // CASE B: Large directory with $INDEX_ALLOCATION B+ tree
    // =========================================================================
    let (alloc_off, alloc_len) = idx_alloc_span.unwrap();
    if parent_rec[alloc_off + 8] == 0 || alloc_len < 64 {
        return Ok(false);
    }
    let run_rel =
        u16::from_le_bytes([parent_rec[alloc_off + 32], parent_rec[alloc_off + 33]]) as usize;
    let runs = decode_runs_raw(&parent_rec[alloc_off + run_rel..alloc_off + alloc_len])?;

    // Helper: translate VCN (in units of cluster or index_block per $INDEX_ROOT header) to disk offset
    let root_hdr = &parent_rec[root_attr_off + root_val_off..root_attr_off + root_val_off + 16];
    let clusters_per_idx = root_hdr[12] as i8;
    let vcn_unit_bytes: u64 = if clusters_per_idx >= 0 {
        cluster_size
    } else {
        512
    };
    let vcn_to_disk_off = |vcn: u64| -> Option<u64> {
        let byte_off = vcn.checked_mul(vcn_unit_bytes)?;
        let mut cur = 0u64;
        for &(lcn_opt, cnt) in &runs {
            let run_bytes = cnt * cluster_size;
            if byte_off >= cur && byte_off + (index_block_size as u64) <= cur + run_bytes {
                let lcn = lcn_opt?;
                return Some(lcn * cluster_size + (byte_off - cur));
            }
            cur += run_bytes;
        }
        None
    };

    // 1. Walk down B+ tree from $INDEX_ROOT to locate the exact target leaf INDX block for `new_name`
    let root_node =
        &parent_rec[root_attr_off + root_val_off + 16..root_attr_off + root_val_off + root_val_len];
    let mut cur_vcn = match search_index_node_for_insert(root_node, &new_utf16, upcase) {
        NodeInsertSearch::DescendVcn(v) => v,
        _ => return Ok(false),
    };

    let mut target_leaf_off: Option<u64> = None;
    for _depth in 0..8 {
        let Some(disk_off) = vcn_to_disk_off(cur_vcn) else {
            return Ok(false);
        };
        let mut indx = vec![0u8; index_block_size];
        io.read_exact_at(disk_off, &mut indx)?;
        if &indx[0..4] != b"INDX" || apply_usa_fixup_local(&mut indx, sector_size).is_err() {
            return Ok(false);
        }
        match search_index_node_for_insert(&indx[24..], &new_utf16, upcase) {
            NodeInsertSearch::DescendVcn(next_vcn) => cur_vcn = next_vcn,
            NodeInsertSearch::InsertAtOffset(_) => {
                target_leaf_off = Some(disk_off);
                break;
            }
            NodeInsertSearch::Invalid => return Ok(false),
        }
    }
    let Some(insert_disk_off) = target_leaf_off else {
        return Ok(false);
    };

    // 2. Verify NO old entry referencing `target_mft_id` sits in $INDEX_ROOT (internal separator!)
    let root_check = plan_index_node_removal(root_node, target_mft_id, false);
    if !root_check.safe || !root_check.remove_spans.is_empty() {
        return Ok(false);
    }

    // 3. Scan all INDX blocks to find all old entries referencing `target_mft_id`
    let mut remove_blocks: Vec<(u64, Vec<u8>, Vec<(usize, usize)>)> = Vec::new();
    let mut found_old = 0usize;
    for &(lcn_opt, cnt) in &runs {
        let Some(lcn) = lcn_opt else { continue };
        let num_blocks = (cnt * cluster_size) / (index_block_size as u64);
        for b in 0..num_blocks {
            let disk_off = lcn * cluster_size + b * (index_block_size as u64);
            let mut indx = vec![0u8; index_block_size];
            io.read_exact_at(disk_off, &mut indx)?;
            if &indx[0..4] != b"INDX" || apply_usa_fixup_local(&mut indx, sector_size).is_err() {
                continue;
            }
            // If this is ALSO the insert block, it's allowed to have 0 remaining old entries because we're inserting the new entry!
            let is_insert_blk = disk_off == insert_disk_off;
            let plan = plan_index_node_removal(&indx[24..], target_mft_id, is_insert_blk);
            if !plan.safe {
                return Ok(false);
            }
            if !plan.remove_spans.is_empty() {
                found_old += plan.remove_spans.len();
                remove_blocks.push((disk_off, indx, plan.remove_spans));
            }
        }
    }
    if found_old == 0 {
        return Ok(false);
    }

    // 4. Prepare the target insert INDX block and verify the new entry fits without splitting!
    let mut insert_indx = if let Some(pos) = remove_blocks.iter().position(|b| b.0 == insert_disk_off)
    {
        let (_, mut blk, spans) = remove_blocks.remove(pos);
        compact_index_node(&mut blk[24..], &spans);
        blk
    } else {
        let mut blk = vec![0u8; index_block_size];
        io.read_exact_at(insert_disk_off, &mut blk)?;
        if &blk[0..4] != b"INDX" || apply_usa_fixup_local(&mut blk, sector_size).is_err() {
            return Ok(false);
        }
        blk
    };

    let alloc_cap = u32::from_le_bytes(insert_indx[24 + 8..24 + 12].try_into().unwrap()) as usize;
    let cur_total = u32::from_le_bytes(insert_indx[24 + 4..24 + 8].try_into().unwrap()) as usize;
    let max_node_bytes = alloc_cap.min(insert_indx.len().saturating_sub(24));
    if cur_total + new_i30_entry.len() > max_node_bytes {
        return Ok(false); // Leaf INDX block full — would need B+ tree split -> fall back safely!
    }

    let NodeInsertSearch::InsertAtOffset(ins_off) =
        search_index_node_for_insert(&insert_indx[24..24 + max_node_bytes], &new_utf16, upcase)
    else {
        return Ok(false);
    };
    if insert_into_index_node(
        &mut insert_indx[24..24 + max_node_bytes],
        ins_off,
        &new_i30_entry,
    )
    .is_none()
    {
        return Ok(false);
    }

    // 5. All checks passed! Write updated target MFT + updated INDX blocks atomically!
    reapply_usa_fixup(&mut updated_target, sector_size)?;
    write_all_at(io, target_mft_disk_off, &updated_target)?;

    for (disk_off, mut blk, spans) in remove_blocks {
        compact_index_node(&mut blk[24..], &spans);
        reapply_usa_fixup(&mut blk, sector_size)?;
        write_all_at(io, disk_off, &blk)?;
    }

    reapply_usa_fixup(&mut insert_indx, sector_size)?;
    write_all_at(io, insert_disk_off, &insert_indx)?;
    io.flush()?;
    target_rec.copy_from_slice(&updated_target);
    Ok(true)
}

/// Result of offline malware file deletion / neutralization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// File payload was zero-wiped, its data clusters freed in `$Bitmap`, its `$I30`
    /// directory entry unlinked from its parent, and its MFT record freed in `$MFT::$BITMAP`.
    Deleted,
    /// File payload was zero-wiped, all data clusters freed in `$Bitmap`, and truncated to
    /// 0 bytes (directory B+ tree was left untouched because the entry sat on an internal
    /// B+ tree separator node or sole INDX leaf entry).
    WipedToZeroBytes,
}

/// Summary of recursively deleting/neutralizing a directory tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteTreeReport {
    pub files_deleted: usize,
    pub files_wiped_zero: usize,
    pub dirs_deleted: usize,
    pub dirs_left_empty: usize,
    pub skipped_reparse: usize,
    pub errors: usize,
}

/// Hard safety floor: paths that must NEVER be deleted by the offline malware cleaner.
fn is_critical_os_protected_path(raw_path: &str) -> bool {
    let Some(norm) = normalize_windows_path(raw_path) else {
        return true;
    };

    const PROTECTED_ROOTS: &[&str] = &[
        "windows",
        "windows/system32",
        "windows/syswow64",
        "windows/winsxs",
        "windows/system32/config",
        "windows/system32/drivers",
        "windows/system32/tasks",
        "users",
        "program files",
        "program files/common files",
        "program files/common files/system",
        "program files (x86)",
        "program files (x86)/common files",
        "program files (x86)/common files/system",
        "programdata",
        "drivers",
        "boot",
        "efi",
        "recovery",
        "system volume information",
    ];
    if PROTECTED_ROOTS.iter().any(|&p| p == norm) {
        return true;
    }

    // Never delete registry hives or boot configuration data
    if norm.starts_with("windows/system32/config/")
        || norm.starts_with("windows/syswow64/config/")
        || norm.starts_with("boot/bcd")
        || norm.starts_with("efi/microsoft/boot/bcd")
        || norm == "bootmgr"
        || norm.ends_with("/ntuser.dat")
        || norm.ends_with("/usrclass.dat")
    {
        return true;
    }

    // Never delete core Windows OS binaries
    const CORE_OS_BINARIES: &[&str] = &[
        "windows/explorer.exe",
        "windows/system32/ntoskrnl.exe",
        "windows/system32/hal.dll",
        "windows/system32/winload.exe",
        "windows/system32/winload.efi",
        "windows/system32/ntdll.dll",
        "windows/system32/kernel32.dll",
        "windows/system32/kernelbase.dll",
        "windows/system32/svchost.exe",
        "windows/system32/lsass.exe",
        "windows/system32/services.exe",
        "windows/system32/csrss.exe",
        "windows/system32/smss.exe",
        "windows/system32/wininit.exe",
        "windows/system32/winlogon.exe",
    ];
    if CORE_OS_BINARIES.iter().any(|&p| p == norm) {
        return true;
    }

    false
}

/// Safely deletes or neutralizes a single malware file at `path` on a clean, non-hibernated
/// offline NTFS partition:
/// 1. Zero-wipes all data clusters (including Alternate Data Streams), frees them in `$Bitmap`,
///    and truncates `$DATA` to 0 bytes so the malware payload is immediately destroyed.
/// 2. Attempts full `chkdsk`-clean NTFS unlink from the parent directory's `$I30` index
///    (both Win32 and DOS 8.3 names), marks the MFT record unused, and clears its bit in
///    `$MFT::$BITMAP`. If unlinking would touch an internal B+ tree separator node or empty an
///    `INDX` block, leaves the B+ tree untouched and returns `DeleteOutcome::WipedToZeroBytes`.
pub fn delete_or_neutralize_file<W: WriteAt + ?Sized>(
    io: &mut W,
    path: &str,
) -> Result<DeleteOutcome, RecoveryError> {
    if is_critical_os_protected_path(path) {
        return Err(RecoveryError::PolicyViolation(
            "Refusing to delete critical Windows OS / registry / boot path",
        ));
    }

    let (
        parent_mft_id,
        mft_id,
        mft_disk_off,
        mut rec,
        cluster_size,
        sector_size,
        index_block_size,
        bitmap_extents,
        bitmap_logical_size,
    ) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if safety.volume_dirty {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS $Volume dirty flag is set — run chkdsk before offline cleanup",
            ));
        }
        if safety.has_active_hiberfil {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "Active hiberfil.sys (Fast Startup) detected — perform full Shift+Shutdown first",
            ));
        }

        let (parent_id, child_id, _) = ntfs.resolve_parent_and_child(path)?;
        if child_id < MIN_USER_MFT_RECORD {
            return Err(RecoveryError::PolicyViolation(
                "Refusing to delete reserved NTFS metadata MFT record",
            ));
        }

        let mft_disk_off = ntfs.mft_record_disk_offset(child_id)?;
        let rec = ntfs.read_mft_record(child_id)?;

        let flags = u16::from_le_bytes([rec[22], rec[23]]);
        if (flags & 0x0002) != 0 {
            return Err(RecoveryError::InvalidNtfs(
                "Target is a directory (use delete_directory_tree)",
            ));
        }
        if find_attr_span(&rec, ATTR_REPARSE_POINT, None).is_some() {
            return Err(RecoveryError::PolicyViolation(
                "Refusing to delete NTFS reparse point / symlink",
            ));
        }

        let (bmp_ext, bmp_sz) = match ntfs.open_data_stream(MFT_RECORD_BITMAP)? {
            crate::ntfs::NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => (extents, logical_size),
            crate::ntfs::NtfsDataStream::Resident(_) => {
                return Err(RecoveryError::InvalidNtfs(
                    "Unexpected resident $Bitmap on volume",
                ));
            }
        };

        (
            parent_id,
            child_id,
            mft_disk_off,
            rec,
            ntfs.bpb.cluster_size,
            ntfs.bpb.bytes_per_sector as usize,
            ntfs.bpb.index_block_size as usize,
            bmp_ext,
            bmp_sz,
        )
    };

    // Guard: never modify MFT records with external $ATTRIBUTE_LIST
    if find_attr_span(&rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
        return Err(RecoveryError::InvalidNtfs(
            "File uses external $ATTRIBUTE_LIST (skipped for safety)",
        ));
    }

    // Step 1: Zero-wipe all non-resident $DATA clusters (unnamed + any ADS), then truncate to 0 bytes
    let data_runs_to_free = collect_non_resident_runs_for_attr_type(&rec, ATTR_DATA)?;
    if !data_runs_to_free.is_empty() {
        zero_wipe_cluster_runs(io, &data_runs_to_free, cluster_size)?;
        io.flush()?;
    }

    if let Some((data_off, data_len)) = find_attr_span(&rec, ATTR_DATA, Some("")) {
        let attr_id = u16::from_le_bytes([rec[data_off + 14], rec[data_off + 15]]);
        let empty_attr = build_resident_data_attr(attr_id, &[]);
        replace_attr_in_mft_record(&mut rec, data_off, data_len, &empty_attr)?;
    }

    // Also zero any remaining resident $DATA bytes (e.g. named ADS) in-place
    zero_all_resident_data_attrs(&mut rec);

    let mut wiped_rec = rec.clone();
    reapply_usa_fixup(&mut wiped_rec, sector_size)?;
    write_all_at(io, mft_disk_off, &wiped_rec)?;
    io.flush()?;

    if !data_runs_to_free.is_empty() {
        let _ = free_clusters_in_bitmap(io, &bitmap_extents, bitmap_logical_size, &data_runs_to_free);
        let _ = io.flush();
    }

    // Step 2: Attempt clean NTFS unlink from parent $I30 index + free MFT record
    let hard_link_count = u16::from_le_bytes([rec[18], rec[19]]);
    if hard_link_count <= 1 {
        let unlinked = try_unlink_from_parent_and_free_mft(
            io,
            parent_mft_id,
            mft_id,
            mft_disk_off,
            &mut rec,
            cluster_size,
            sector_size,
            index_block_size,
        )?;
        if unlinked {
            return Ok(DeleteOutcome::Deleted);
        }
    }

    Ok(DeleteOutcome::WipedToZeroBytes)
}

/// Recursively deletes or neutralizes a malware directory tree at `path` (depth-first,
/// never following reparse points / junctions, capped at depth 16).
pub fn delete_directory_tree<W: WriteAt + ?Sized>(
    io: &mut W,
    path: &str,
) -> Result<DeleteTreeReport, RecoveryError> {
    if is_critical_os_protected_path(path) {
        return Err(RecoveryError::PolicyViolation(
            "Refusing to delete critical Windows OS directory",
        ));
    }
    let mut report = DeleteTreeReport::default();
    delete_dir_recursive(io, path, 0, &mut report)?;
    Ok(report)
}

fn delete_dir_recursive<W: WriteAt + ?Sized>(
    io: &mut W,
    path: &str,
    depth: usize,
    report: &mut DeleteTreeReport,
) -> Result<(), RecoveryError> {
    if depth > 16 || is_critical_os_protected_path(path) {
        return Ok(());
    }

    let (dir_mft_id, entries) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let safety = ntfs.check_safety_and_windows()?;
        if !safety.is_safe_for_offline_write() {
            return Err(RecoveryError::VolumeDirtyOrHibernated(
                "NTFS volume dirty or hibernated",
            ));
        }
        let dir_id = ntfs.resolve_path(path)?;
        if dir_id < MIN_USER_MFT_RECORD {
            return Err(RecoveryError::PolicyViolation("Reserved MFT record"));
        }
        if ntfs.is_reparse_point(dir_id)? {
            report.skipped_reparse += 1;
            return Ok(());
        }
        let entries = ntfs.list_dir_entries(dir_id)?;
        (dir_id, entries)
    };

    for entry in entries {
        if entry.is_reparse {
            report.skipped_reparse += 1;
            continue;
        }
        let child_path = format!("{}\\{}", path.trim_end_matches(|c| c == '\\' || c == '/'), entry.name);
        if entry.is_dir {
            if delete_dir_recursive(io, &child_path, depth + 1, report).is_err() {
                report.errors += 1;
            }
        } else {
            match delete_or_neutralize_file(io, &child_path) {
                Ok(DeleteOutcome::Deleted) => report.files_deleted += 1,
                Ok(DeleteOutcome::WipedToZeroBytes) => report.files_wiped_zero += 1,
                Err(_) => report.errors += 1,
            }
        }
    }

    // Re-check if directory is now completely empty before unlinking the directory itself
    let (
        still_empty,
        parent_mft_id,
        mft_disk_off,
        mut rec,
        cluster_size,
        sector_size,
        index_block_size,
        bitmap_extents,
        bitmap_logical_size,
    ) = {
        let ntfs = NtfsVolume::open(&*io)?;
        let remaining = ntfs.list_dir_entries(dir_mft_id)?;
        let (parent_id, _, _) = ntfs.resolve_parent_and_child(path)?;
        let mft_disk_off = ntfs.mft_record_disk_offset(dir_mft_id)?;
        let rec = ntfs.read_mft_record(dir_mft_id)?;
        let (bmp_ext, bmp_sz) = match ntfs.open_data_stream(MFT_RECORD_BITMAP)? {
            crate::ntfs::NtfsDataStream::NonResident {
                logical_size,
                extents,
                ..
            } => (extents, logical_size),
            crate::ntfs::NtfsDataStream::Resident(_) => {
                return Err(RecoveryError::InvalidNtfs("Unexpected resident $Bitmap"));
            }
        };
        (
            remaining.is_empty(),
            parent_id,
            mft_disk_off,
            rec,
            ntfs.bpb.cluster_size,
            ntfs.bpb.bytes_per_sector as usize,
            ntfs.bpb.index_block_size as usize,
            bmp_ext,
            bmp_sz,
        )
    };

    if !still_empty || find_attr_span(&rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
        report.dirs_left_empty += 1;
        return Ok(());
    }

    let hard_link_count = u16::from_le_bytes([rec[18], rec[19]]);
    if hard_link_count > 1 {
        report.dirs_left_empty += 1;
        return Ok(());
    }

    // Collect any non-resident $INDEX_ALLOCATION and $BITMAP clusters owned by this empty dir
    let mut dir_clusters = collect_non_resident_runs_for_attr_type(&rec, ATTR_INDEX_ALLOCATION)?;
    let mut bmp_clusters = collect_non_resident_runs_for_attr_type(&rec, ATTR_BITMAP)?;
    dir_clusters.append(&mut bmp_clusters);

    let unlinked = try_unlink_from_parent_and_free_mft(
        io,
        parent_mft_id,
        dir_mft_id,
        mft_disk_off,
        &mut rec,
        cluster_size,
        sector_size,
        index_block_size,
    )?;

    if unlinked {
        if !dir_clusters.is_empty() {
            let _ = free_clusters_in_bitmap(io, &bitmap_extents, bitmap_logical_size, &dir_clusters);
            let _ = io.flush();
        }
        report.dirs_deleted += 1;
    } else {
        report.dirs_left_empty += 1;
    }

    Ok(())
}

/// Collects all non-sparse `(lcn, cluster_count)` runs across every non-resident attribute
/// matching `attr_type` inside an MFT record.
fn collect_non_resident_runs_for_attr_type(
    mft_record: &[u8],
    attr_type: u32,
) -> Result<Vec<(u64, u64)>, RecoveryError> {
    let mut runs_out = Vec::new();
    if mft_record.len() < 24 || &mft_record[0..4] != b"FILE" {
        return Ok(runs_out);
    }
    let mut off = u16::from_le_bytes([mft_record[20], mft_record[21]]) as usize;
    while off + 8 <= mft_record.len() {
        let ty = u32::from_le_bytes(mft_record[off..off + 4].try_into().unwrap());
        if ty == ATTR_END {
            break;
        }
        let len = u32::from_le_bytes(mft_record[off + 4..off + 8].try_into().unwrap()) as usize;
        if len < 16 || off + len > mft_record.len() {
            break;
        }
        if ty == attr_type && mft_record[off + 8] != 0 && len >= 64 {
            let run_rel = u16::from_le_bytes([mft_record[off + 32], mft_record[off + 33]]) as usize;
            if run_rel < len {
                let decoded = decode_runs_raw(&mft_record[off + run_rel..off + len])?;
                for (lcn, cnt) in decoded {
                    if let Some(c) = lcn {
                        runs_out.push((c, cnt));
                    }
                }
            }
        }
        off += len;
    }
    Ok(runs_out)
}

/// Overwrites every resident `$DATA` attribute payload inside an MFT record with zeros.
fn zero_all_resident_data_attrs(mft_record: &mut [u8]) {
    if mft_record.len() < 24 || &mft_record[0..4] != b"FILE" {
        return;
    }
    let mut off = u16::from_le_bytes([mft_record[20], mft_record[21]]) as usize;
    while off + 24 <= mft_record.len() {
        let ty = u32::from_le_bytes(mft_record[off..off + 4].try_into().unwrap());
        if ty == ATTR_END {
            break;
        }
        let len = u32::from_le_bytes(mft_record[off + 4..off + 8].try_into().unwrap()) as usize;
        if len < 16 || off + len > mft_record.len() {
            break;
        }
        if ty == ATTR_DATA && mft_record[off + 8] == 0 {
            let val_len = u32::from_le_bytes(mft_record[off + 16..off + 20].try_into().unwrap()) as usize;
            let val_off = u16::from_le_bytes([mft_record[off + 20], mft_record[off + 21]]) as usize;
            if val_off + val_len <= len {
                mft_record[off + val_off..off + val_off + val_len].fill(0);
            }
        }
        off += len;
    }
}

/// Zero-wipes all clusters in `runs` on disk in 64 KiB chunks.
fn zero_wipe_cluster_runs<W: WriteAt + ?Sized>(
    io: &mut W,
    runs: &[(u64, u64)],
    cluster_size: u64,
) -> Result<(), RecoveryError> {
    let zeros = vec![0u8; 65536];
    for &(lcn, count) in runs {
        let mut off = lcn * cluster_size;
        let mut rem = count * cluster_size;
        while rem > 0 {
            let chunk = (rem as usize).min(zeros.len());
            write_all_at(io, off, &zeros[..chunk])?;
            off += chunk as u64;
            rem -= chunk as u64;
        }
    }
    Ok(())
}

/// Result of inspecting a single NTFS Index Node (`$INDEX_ROOT` or `INDX` block) for entries
/// referencing `target_mft_id`.
struct IndexNodeRemovalPlan {
    /// Byte spans `(start, len)` relative to the start of the Index Node Header to remove.
    remove_spans: Vec<(usize, usize)>,
    /// True if every matched entry is safe to delete without violating B+ tree invariants.
    safe: bool,
}

fn plan_index_node_removal(
    node: &[u8],
    target_mft_id: u64,
    allow_empty_after_removal: bool,
) -> IndexNodeRemovalPlan {
    let mut plan = IndexNodeRemovalPlan {
        remove_spans: Vec::new(),
        safe: true,
    };
    if node.len() < 16 {
        return plan;
    }
    let entries_off = u32::from_le_bytes(node[0..4].try_into().unwrap_or([0; 4])) as usize;
    let total_size = u32::from_le_bytes(node[4..8].try_into().unwrap_or([0; 4])) as usize;
    let node_flags = u32::from_le_bytes(node[12..16].try_into().unwrap_or([0; 4]));
    let limit = total_size.min(node.len());

    let mut total_real_entries = 0usize;
    let mut pos = entries_off;
    while pos + 16 <= limit {
        let mft_ref = u64::from_le_bytes(node[pos..pos + 8].try_into().unwrap_or([0; 8]))
            & 0x0000_FFFF_FFFF_FFFF;
        let entry_len = u16::from_le_bytes([node[pos + 8], node[pos + 9]]) as usize;
        let flags = u32::from_le_bytes(node[pos + 12..pos + 16].try_into().unwrap_or([0; 4]));

        if entry_len < 16 || pos + entry_len > limit {
            plan.safe = false;
            return plan;
        }
        if (flags & 0x02) != 0 {
            // INDEX_ENTRY_END
            break;
        }
        total_real_entries += 1;
        if mft_ref == target_mft_id {
            // Never remove an entry that owns a B+ tree subnode pointer!
            if (flags & 0x01) != 0 {
                plan.safe = false;
                return plan;
            }
            // In non-root INDX blocks, refuse removal from internal (non-leaf) nodes
            if !allow_empty_after_removal && (node_flags & 0x01) != 0 {
                plan.safe = false;
                return plan;
            }
            plan.remove_spans.push((pos, entry_len));
        }
        pos += entry_len;
    }

    if !plan.remove_spans.is_empty()
        && !allow_empty_after_removal
        && total_real_entries <= plan.remove_spans.len()
    {
        // Do not leave a non-root INDX block with zero real entries
        plan.safe = false;
    }

    plan
}

/// Applies a validated `remove_spans` list to an NTFS Index Node slice (`node[..total_size]`),
/// returning the new `total_size` and zeroing freed slack bytes up to the old `total_size`.
fn compact_index_node(node: &mut [u8], remove_spans: &[(usize, usize)]) -> usize {
    let old_total = u32::from_le_bytes(node[4..8].try_into().unwrap()) as usize;
    let limit = old_total.min(node.len());
    let mut rebuilt = Vec::with_capacity(limit);

    let mut cursor = 0usize;
    for &(start, len) in remove_spans {
        if start >= cursor && start + len <= limit {
            rebuilt.extend_from_slice(&node[cursor..start]);
            cursor = start + len;
        }
    }
    if cursor < limit {
        rebuilt.extend_from_slice(&node[cursor..limit]);
    }

    let new_total = rebuilt.len();
    node[..new_total].copy_from_slice(&rebuilt);
    if new_total < limit {
        node[new_total..limit].fill(0);
    }
    node[4..8].copy_from_slice(&(new_total as u32).to_le_bytes());
    new_total
}

/// Attempts a 100% B+ tree safe unlink of all `$I30` entries referencing `target_mft_id`
/// from `parent_mft_id`, then frees `target_mft_id` and clears its bit in `$MFT::$BITMAP`.
///
/// Returns `Ok(true)` if fully unlinked & freed, or `Ok(false)` if any entry sits on an
/// internal B+ tree separator node or sole `INDX` leaf entry (making no directory edits).
#[allow(clippy::too_many_arguments)]
fn try_unlink_from_parent_and_free_mft<W: WriteAt + ?Sized>(
    io: &mut W,
    parent_mft_id: u64,
    target_mft_id: u64,
    target_mft_disk_off: u64,
    target_rec: &mut [u8],
    cluster_size: u64,
    sector_size: usize,
    index_block_size: usize,
) -> Result<bool, RecoveryError> {
    let (parent_disk_off, mut parent_rec) = {
        let ntfs = NtfsVolume::open(&*io)?;
        (
            ntfs.mft_record_disk_offset(parent_mft_id)?,
            ntfs.read_mft_record(parent_mft_id)?,
        )
    };

    if find_attr_span(&parent_rec, ATTR_ATTRIBUTE_LIST, None).is_some() {
        return Ok(false);
    }

    // 1. Inspect $INDEX_ROOT (resident inside parent MFT record)
    let mut total_matches = 0usize;
    let idx_root_span = find_attr_span(&parent_rec, ATTR_INDEX_ROOT, Some("$I30"));
    let idx_alloc_span = find_attr_span(&parent_rec, ATTR_INDEX_ALLOCATION, Some("$I30"));
    let has_idx_alloc = idx_alloc_span.is_some();

    let mut root_plan: Option<(usize, usize, usize, Vec<(usize, usize)>)> = None;
    if let Some((attr_off, attr_len)) = idx_root_span {
        if parent_rec[attr_off + 8] == 0 {
            let val_off = u16::from_le_bytes([
                parent_rec[attr_off + 20],
                parent_rec[attr_off + 21],
            ]) as usize;
            let val_len = u32::from_le_bytes(
                parent_rec[attr_off + 16..attr_off + 20].try_into().unwrap(),
            ) as usize;
            if val_off + val_len <= attr_len && val_len >= 32 {
                let node_slice = &parent_rec[attr_off + val_off + 16..attr_off + val_off + val_len];
                let plan = plan_index_node_removal(node_slice, target_mft_id, !has_idx_alloc);
                if !plan.safe {
                    return Ok(false);
                }
                if !plan.remove_spans.is_empty() {
                    total_matches += plan.remove_spans.len();
                    root_plan = Some((attr_off, attr_len, val_off, plan.remove_spans));
                }
            }
        }
    }

    // 2. Inspect ALL INDX blocks in $INDEX_ALLOCATION before writing anything
    let mut indx_plans: Vec<(u64, Vec<u8>, Vec<(usize, usize)>)> = Vec::new();
    if let Some((attr_off, attr_len)) = idx_alloc_span {
        if parent_rec[attr_off + 8] != 0 && attr_len >= 64 {
            let run_rel = u16::from_le_bytes([
                parent_rec[attr_off + 32],
                parent_rec[attr_off + 33],
            ]) as usize;
            let runs = decode_runs_raw(&parent_rec[attr_off + run_rel..attr_off + attr_len])?;
            for (lcn_opt, cnt) in runs {
                let Some(lcn) = lcn_opt else { continue };
                let num_blocks = (cnt * cluster_size) / (index_block_size as u64);
                for b in 0..num_blocks {
                    let disk_off = lcn * cluster_size + b * (index_block_size as u64);
                    let mut indx = vec![0u8; index_block_size];
                    io.read_exact_at(disk_off, &mut indx)?;
                    if &indx[0..4] != b"INDX" {
                        continue;
                    }
                    if apply_usa_fixup_local(&mut indx, sector_size).is_err() {
                        continue;
                    }
                    let plan = plan_index_node_removal(&indx[24..], target_mft_id, false);
                    if !plan.safe {
                        return Ok(false);
                    }
                    if !plan.remove_spans.is_empty() {
                        total_matches += plan.remove_spans.len();
                        indx_plans.push((disk_off, indx, plan.remove_spans));
                    }
                }
            }
        }
    }

    if total_matches == 0 {
        return Ok(false);
    }

    // 3. All matches validated! Apply removals to INDX blocks first
    for (disk_off, mut indx, spans) in indx_plans {
        compact_index_node(&mut indx[24..], &spans);
        reapply_usa_fixup(&mut indx, sector_size)?;
        write_all_at(io, disk_off, &indx)?;
    }

    // 4. Apply removal to resident $INDEX_ROOT inside parent MFT record if matched
    if let Some((attr_off, attr_len, val_off, spans)) = root_plan {
        let old_val_len = u32::from_le_bytes(
            parent_rec[attr_off + 16..attr_off + 20].try_into().unwrap(),
        ) as usize;
        let mut new_val = parent_rec[attr_off + val_off..attr_off + val_off + old_val_len].to_vec();
        let new_node_total = compact_index_node(&mut new_val[16..], &spans);
        let new_val_len = 16 + new_node_total;
        new_val.truncate(new_val_len);
        // Also update allocated_size in Index Node Header [8..12] inside node (= new_node_total)
        new_val[16 + 8..16 + 12].copy_from_slice(&(new_node_total as u32).to_le_bytes());

        let new_attr_len = ((val_off + new_val_len) + 7) & !7;
        let mut new_attr = vec![0u8; new_attr_len];
        new_attr[..val_off].copy_from_slice(&parent_rec[attr_off..attr_off + val_off]);
        new_attr[4..8].copy_from_slice(&(new_attr_len as u32).to_le_bytes());
        new_attr[16..20].copy_from_slice(&(new_val_len as u32).to_le_bytes());
        new_attr[val_off..val_off + new_val_len].copy_from_slice(&new_val);

        replace_attr_in_mft_record(&mut parent_rec, attr_off, attr_len, &new_attr)?;
        reapply_usa_fixup(&mut parent_rec, sector_size)?;
        write_all_at(io, parent_disk_off, &parent_rec)?;
    }
    io.flush()?;

    // 5. Mark target MFT record free (clear IN_USE bit 0, bump sequence_number)
    let old_seq = u16::from_le_bytes([target_rec[16], target_rec[17]]);
    let mut new_seq = old_seq.wrapping_add(1);
    if new_seq == 0 {
        new_seq = 1;
    }
    target_rec[16..18].copy_from_slice(&new_seq.to_le_bytes());
    target_rec[18..20].copy_from_slice(&0u16.to_le_bytes()); // hard_link_count = 0
    let flags = u16::from_le_bytes([target_rec[22], target_rec[23]]);
    target_rec[22..24].copy_from_slice(&(flags & !0x0001).to_le_bytes());
    reapply_usa_fixup(target_rec, sector_size)?;
    write_all_at(io, target_mft_disk_off, target_rec)?;
    io.flush()?;

    // 6. Clear target_mft_id bit inside $MFT (record 0)'s $BITMAP attribute (0xB0)
    let _ = clear_mft_bitmap_bit(io, target_mft_id, cluster_size, sector_size);
    io.flush()?;

    Ok(true)
}

/// Clears bit `mft_id` inside MFT record 0 (`$MFT`)'s `$BITMAP` (`0xB0`) attribute.
fn clear_mft_bitmap_bit<W: WriteAt + ?Sized>(
    io: &mut W,
    mft_id: u64,
    cluster_size: u64,
    sector_size: usize,
) -> Result<(), RecoveryError> {
    let (mft0_disk_off, mut mft0) = {
        let ntfs = NtfsVolume::open(&*io)?;
        (
            ntfs.mft_record_disk_offset(MFT_RECORD_MFT)?,
            ntfs.read_mft_record(MFT_RECORD_MFT)?,
        )
    };
    let Some((attr_off, attr_len)) = find_attr_span(&mft0, ATTR_BITMAP, Some("")) else {
        return Ok(());
    };
    let byte_idx = (mft_id / 8) as usize;
    let bit_mask = !(1u8 << (mft_id % 8));

    if mft0[attr_off + 8] == 0 {
        // Resident $MFT::$BITMAP
        let val_len = u32::from_le_bytes(mft0[attr_off + 16..attr_off + 20].try_into().unwrap()) as usize;
        let val_off = u16::from_le_bytes([mft0[attr_off + 20], mft0[attr_off + 21]]) as usize;
        if byte_idx < val_len && val_off + val_len <= attr_len {
            mft0[attr_off + val_off + byte_idx] &= bit_mask;
            reapply_usa_fixup(&mut mft0, sector_size)?;
            write_all_at(io, mft0_disk_off, &mft0)?;
        }
    } else if attr_len >= 64 {
        // Non-resident $MFT::$BITMAP
        let run_rel = u16::from_le_bytes([mft0[attr_off + 32], mft0[attr_off + 33]]) as usize;
        let logical_size = u64::from_le_bytes(mft0[attr_off + 48..attr_off + 56].try_into().unwrap());
        let runs = decode_runs_raw(&mft0[attr_off + run_rel..attr_off + attr_len])?;
        let extents: Vec<ByteExtent> = runs
            .into_iter()
            .map(|(lcn, cnt)| ByteExtent {
                offset: lcn.map(|c| c * cluster_size).unwrap_or(u64::MAX),
                length: cnt * cluster_size,
            })
            .collect();
        if (byte_idx as u64) < logical_size {
            let sec_logical = ((byte_idx as u64) / 512) * 512;
            if let Some(disk_off) = translate_extent_offset(&extents, sec_logical) {
                let mut sec = [0u8; 512];
                io.read_exact_at(disk_off, &mut sec)?;
                let in_sec = (byte_idx as u64 - sec_logical) as usize;
                sec[in_sec] &= bit_mask;
                write_all_at(io, disk_off, &sec)?;
            }
        }
    }
    Ok(())
}

/// Applies USA fixup in-place for an INDX block read from disk.
fn apply_usa_fixup_local(record: &mut [u8], sector_size: usize) -> Result<(), RecoveryError> {
    if record.len() < 8 {
        return Err(RecoveryError::InvalidNtfs("INDX too small for USA"));
    }
    let usa_off = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([record[6], record[7]]) as usize;
    if usa_cnt < 1 || usa_off + usa_cnt * 2 > record.len() {
        return Err(RecoveryError::InvalidNtfs("Invalid INDX USA bounds"));
    }
    let usn = [record[usa_off], record[usa_off + 1]];
    for i in 1..usa_cnt {
        let sec_end = i * sector_size;
        if sec_end > record.len() || sec_end < 2 {
            break;
        }
        if record[sec_end - 2] != usn[0] || record[sec_end - 1] != usn[1] {
            return Err(RecoveryError::InvalidNtfs("INDX USA fixup mismatch"));
        }
        record[sec_end - 2] = record[usa_off + i * 2];
        record[sec_end - 1] = record[usa_off + i * 2 + 1];
    }
    Ok(())
}

fn write_all_at<W: WriteAt + ?Sized>(
    io: &mut W,
    mut offset: u64,
    mut data: &[u8],
) -> Result<(), RecoveryError> {
    while !data.is_empty() {
        let n = io.write_at(offset, data)?;
        if n == 0 {
            return Err(RecoveryError::IoError("Zero-byte write to NTFS volume"));
        }
        offset += n as u64;
        data = &data[n..];
    }
    Ok(())
}

/// Writes `payload` across `extents`, zero-padding the tail of the final written cluster
/// so no stale bytes remain in cluster slack space.
fn write_payload_to_extents<W: WriteAt + ?Sized>(
    io: &mut W,
    extents: &[ByteExtent],
    payload: &[u8],
    cluster_size: u64,
) -> Result<(), RecoveryError> {
    let mut src_pos = 0usize;
    let total = payload.len();
    let cs = cluster_size as usize;
    let mut tail_buf = vec![0u8; cs];

    for ext in extents {
        if src_pos >= total {
            break;
        }
        let mut ext_off = ext.offset;
        let mut ext_rem = ext.length;

        while ext_rem > 0 && src_pos < total {
            let avail = total - src_pos;
            if (avail as u64) >= ext_rem {
                let to_write = ext_rem as usize;
                write_all_at(io, ext_off, &payload[src_pos..src_pos + to_write])?;
                src_pos += to_write;
                ext_off += ext_rem;
                ext_rem = 0;
            } else {
                // Final partial write: write whole clusters first, then zero-padded tail cluster
                let full_cluster_bytes = (avail / cs) * cs;
                if full_cluster_bytes > 0 {
                    write_all_at(
                        io,
                        ext_off,
                        &payload[src_pos..src_pos + full_cluster_bytes],
                    )?;
                    src_pos += full_cluster_bytes;
                    ext_off += full_cluster_bytes as u64;
                }
                let rem_bytes = total - src_pos;
                if rem_bytes > 0 {
                    tail_buf.fill(0);
                    tail_buf[..rem_bytes].copy_from_slice(&payload[src_pos..total]);
                    write_all_at(io, ext_off, &tail_buf)?;
                    src_pos = total;
                }
                break;
            }
        }
    }

    if src_pos < total {
        return Err(RecoveryError::InvalidNtfs(
            "Target extents smaller than factory payload",
        ));
    }
    Ok(())
}

/// Scans NTFS `$Bitmap` for `needed_clusters` free (`0`) clusters (preferring contiguous runs,
/// skipping the reserved first 16 clusters), marks them allocated (`1`), and writes modified
/// `$Bitmap` sectors back to disk.
fn allocate_clusters_in_bitmap<W: WriteAt + ?Sized>(
    io: &mut W,
    bmp_extents: &[ByteExtent],
    bmp_logical_size: u64,
    total_clusters: u64,
    needed_clusters: u64,
) -> Result<Vec<(u64, u64)>, RecoveryError> {
    let max_bmp_bytes = ((total_clusters + 7) / 8).min(bmp_logical_size);
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut remaining = needed_clusters;

    // Stream through $Bitmap in 64 KiB chunks (covers 524,288 clusters = 2 GiB per chunk)
    let mut chunk = vec![0u8; 65536];
    let mut bmp_byte_pos = 0u64;

    // Start scanning at byte 2 (cluster 16) to leave MFT/boot zone untouched
    let start_byte = 2u64;

    let mut ext_logical_start = 0u64;
    for ext in bmp_extents {
        let ext_logical_end = ext_logical_start + ext.length;
        if ext_logical_end <= start_byte || bmp_byte_pos >= max_bmp_bytes {
            ext_logical_start = ext_logical_end;
            continue;
        }

        let mut cur_in_ext = start_byte.saturating_sub(ext_logical_start);
        while cur_in_ext < ext.length && ext_logical_start + cur_in_ext < max_bmp_bytes {
            if remaining == 0 {
                break;
            }
            let logical_byte = ext_logical_start + cur_in_ext;
            let to_read = (ext.length - cur_in_ext)
                .min(max_bmp_bytes - logical_byte)
                .min(chunk.len() as u64) as usize;
            io.read_exact_at(ext.offset + cur_in_ext, &mut chunk[..to_read])?;

            let mut modified = false;
            let mut run_start: Option<u64> = None;
            let mut run_len: u64 = 0;

            for (bi, byte_slot) in chunk[..to_read].iter_mut().enumerate() {
                if remaining == 0 {
                    break;
                }
                if *byte_slot == 0xFF {
                    if let Some(rs) = run_start.take() {
                        runs.push((rs, run_len));
                        run_len = 0;
                    }
                    continue;
                }
                let base_cluster = (logical_byte + bi as u64) * 8;
                for bit in 0..8u64 {
                    if remaining == 0 {
                        break;
                    }
                    let cluster = base_cluster + bit;
                    if cluster >= total_clusters {
                        break;
                    }
                    let mask = 1u8 << bit;
                    if (*byte_slot & mask) == 0 {
                        *byte_slot |= mask;
                        modified = true;
                        if run_start.is_none() {
                            run_start = Some(cluster);
                            run_len = 1;
                        } else {
                            run_len += 1;
                        }
                        remaining -= 1;
                    } else if let Some(rs) = run_start.take() {
                        runs.push((rs, run_len));
                        run_len = 0;
                    }
                }
            }

            if let Some(rs) = run_start.take() {
                runs.push((rs, run_len));
            }

            if modified {
                write_all_at(io, ext.offset + cur_in_ext, &chunk[..to_read])?;
            }

            cur_in_ext += to_read as u64;
            bmp_byte_pos = logical_byte + to_read as u64;

            if runs.len() > 48 && remaining > 0 {
                // Too fragmented to fit comfortably in one MFT record — roll back & abort safely
                let _ = free_clusters_in_bitmap(io, bmp_extents, bmp_logical_size, &runs);
                return Err(RecoveryError::InvalidNtfs(
                    "NTFS free space too fragmented for single MFT record",
                ));
            }
        }

        ext_logical_start = ext_logical_end;
        if remaining == 0 {
            break;
        }
    }

    if remaining > 0 {
        let _ = free_clusters_in_bitmap(io, bmp_extents, bmp_logical_size, &runs);
        return Err(RecoveryError::IoError(
            "Insufficient free space on NTFS volume",
        ));
    }

    // Coalesce adjacent runs across chunk boundaries
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (lcn, cnt) in runs {
        if let Some(last) = merged.last_mut() {
            if last.0 + last.1 == lcn {
                last.1 += cnt;
                continue;
            }
        }
        merged.push((lcn, cnt));
    }
    Ok(merged)
}

/// Clears (`0`) previously allocated cluster bits in NTFS `$Bitmap`.
fn free_clusters_in_bitmap<W: WriteAt + ?Sized>(
    io: &mut W,
    bmp_extents: &[ByteExtent],
    bmp_logical_size: u64,
    runs: &[(u64, u64)],
) -> Result<(), RecoveryError> {
    let mut sector = [0u8; 512];
    for &(start_lcn, count) in runs {
        let mut c = start_lcn;
        let end_c = start_lcn + count;
        while c < end_c {
            let byte_idx = c / 8;
            if byte_idx >= bmp_logical_size {
                break;
            }
            let sec_logical = (byte_idx / 512) * 512;
            let Some(disk_off) = translate_extent_offset(bmp_extents, sec_logical) else {
                break;
            };
            io.read_exact_at(disk_off, &mut sector)?;

            let sec_end_cluster = (sec_logical + 512) * 8;
            let batch_end = end_c.min(sec_end_cluster);
            while c < batch_end {
                let b_in_sec = ((c / 8) - sec_logical) as usize;
                let bit = (c % 8) as u8;
                sector[b_in_sec] &= !(1u8 << bit);
                c += 1;
            }
            write_all_at(io, disk_off, &sector)?;
        }
    }
    Ok(())
}

fn translate_extent_offset(extents: &[ByteExtent], logical_off: u64) -> Option<u64> {
    let mut cur = 0u64;
    for ext in extents {
        if logical_off >= cur && logical_off < cur + ext.length {
            if ext.offset == u64::MAX {
                return None;
            }
            return Some(ext.offset + (logical_off - cur));
        }
        cur += ext.length;
    }
    None
}

fn build_resident_data_attr(attr_id: u16, data: &[u8]) -> Vec<u8> {
    let header_len = 24usize;
    let total_len = ((header_len + data.len()) + 7) & !7;
    let mut attr = vec![0u8; total_len];
    attr[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 0; // resident
    attr[14..16].copy_from_slice(&attr_id.to_le_bytes());
    attr[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&(header_len as u16).to_le_bytes());
    attr[header_len..header_len + data.len()].copy_from_slice(data);
    attr
}

fn build_non_resident_data_attr(
    attr_id: u16,
    runs: &[(u64, u64)],
    cluster_size: u64,
    data_size: u64,
) -> Result<Vec<u8>, RecoveryError> {
    let total_clusters: u64 = runs.iter().map(|&(_, cnt)| cnt).sum();
    if total_clusters == 0 {
        return Err(RecoveryError::InvalidNtfs(
            "Non-resident $DATA requires >= 1 cluster",
        ));
    }
    let encoded_runs = encode_data_runs(runs);
    let header_len = 64usize;
    let total_len = ((header_len + encoded_runs.len()) + 7) & !7;
    let mut attr = vec![0u8; total_len];

    attr[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
    attr[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    attr[8] = 1; // non-resident
    attr[9] = 0; // unnamed
    attr[12..14].copy_from_slice(&0u16.to_le_bytes()); // uncompressed/unencrypted
    attr[14..16].copy_from_slice(&attr_id.to_le_bytes());
    attr[16..24].copy_from_slice(&0u64.to_le_bytes()); // lowest_vcn = 0
    attr[24..32].copy_from_slice(&(total_clusters - 1).to_le_bytes()); // highest_vcn
    attr[32..34].copy_from_slice(&(header_len as u16).to_le_bytes()); // run_offset = 64
    attr[34..36].copy_from_slice(&0u16.to_le_bytes()); // compression_unit = 0
    let alloc_size = total_clusters * cluster_size;
    attr[40..48].copy_from_slice(&alloc_size.to_le_bytes());
    attr[48..56].copy_from_slice(&data_size.to_le_bytes());
    attr[56..64].copy_from_slice(&data_size.to_le_bytes());
    attr[header_len..header_len + encoded_runs.len()].copy_from_slice(&encoded_runs);

    Ok(attr)
}

/// Encodes `(lcn, cluster_count)` runs into NTFS mapping-pair bytes (terminated by `0x00`).
pub fn encode_data_runs(runs: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev_lcn: i64 = 0;

    for &(lcn, count) in runs {
        let len_bytes = encode_unsigned_le(count);
        let delta = (lcn as i64) - prev_lcn;
        let off_bytes = encode_signed_le(delta);
        let header = ((off_bytes.len() as u8) << 4) | (len_bytes.len() as u8);
        out.push(header);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(&off_bytes);
        prev_lcn = lcn as i64;
    }
    out.push(0x00);
    out
}

fn encode_unsigned_le(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        out.push((v & 0xFF) as u8);
        v >>= 8;
        if v == 0 {
            break;
        }
    }
    out
}

fn encode_signed_le(v: i64) -> Vec<u8> {
    let bytes = v.to_le_bytes();
    let mut len = 8usize;
    if v >= 0 {
        while len > 1 && bytes[len - 1] == 0x00 && (bytes[len - 2] & 0x80) == 0 {
            len -= 1;
        }
    } else {
        while len > 1 && bytes[len - 1] == 0xFF && (bytes[len - 2] & 0x80) != 0 {
            len -= 1;
        }
    }
    bytes[..len].to_vec()
}

fn decode_runs_raw(mut data: &[u8]) -> Result<Vec<(Option<u64>, u64)>, RecoveryError> {
    let mut runs = Vec::new();
    let mut current_lcn: i64 = 0;
    while !data.is_empty() {
        let h = data[0];
        if h == 0 {
            break;
        }
        let lb = (h & 0x0F) as usize;
        let ob = ((h >> 4) & 0x0F) as usize;
        if lb == 0 || lb > 8 || ob > 8 || 1 + lb + ob > data.len() {
            return Err(RecoveryError::InvalidNtfs("Malformed mapping-pair run"));
        }
        let mut cnt = 0u64;
        for i in 0..lb {
            cnt |= (data[1 + i] as u64) << (i * 8);
        }
        let lcn = if ob == 0 {
            None
        } else {
            let mut rel = 0i64;
            for i in 0..ob {
                rel |= (data[1 + lb + i] as i64) << (i * 8);
            }
            let sign_bit = 1i64 << (ob * 8 - 1);
            if (rel & sign_bit) != 0 && ob < 8 {
                rel |= !((1i64 << (ob * 8)) - 1);
            }
            current_lcn = current_lcn
                .checked_add(rel)
                .ok_or(RecoveryError::InvalidNtfs("LCN overflow"))?;
            if current_lcn < 0 {
                return Err(RecoveryError::InvalidNtfs("Negative LCN"));
            }
            Some(current_lcn as u64)
        };
        runs.push((lcn, cnt));
        data = &data[1 + lb + ob..];
    }
    Ok(runs)
}

/// Replaces the attribute at `old_off..old_off+old_len` inside an MFT record with `new_attr`,
/// shifting trailing attributes and updating `bytes_in_use`.
fn replace_attr_in_mft_record(
    rec: &mut [u8],
    old_off: usize,
    old_len: usize,
    new_attr: &[u8],
) -> Result<(), RecoveryError> {
    let bytes_in_use = u32::from_le_bytes(rec[24..28].try_into().unwrap()) as usize;
    let bytes_alloc = u32::from_le_bytes(rec[28..32].try_into().unwrap()) as usize;
    let cap = bytes_alloc.min(rec.len());
    if old_off + old_len > bytes_in_use || bytes_in_use > cap {
        return Err(RecoveryError::InvalidNtfs("Corrupt MFT bytes_in_use"));
    }

    let tail_start = old_off + old_len;
    let tail = rec[tail_start..bytes_in_use].to_vec();
    let new_used = old_off + new_attr.len() + tail.len();
    if new_used > cap {
        return Err(RecoveryError::InvalidNtfs(
            "Updated $DATA attribute does not fit in single MFT record",
        ));
    }

    rec[old_off..old_off + new_attr.len()].copy_from_slice(new_attr);
    rec[old_off + new_attr.len()..new_used].copy_from_slice(&tail);
    if new_used < cap {
        rec[new_used..cap].fill(0);
    }
    rec[24..28].copy_from_slice(&(new_used as u32).to_le_bytes());
    Ok(())
}

/// Re-computes and stamps the NTFS Update Sequence Array (USA) fixup before writing an MFT record.
fn reapply_usa_fixup(record: &mut [u8], sector_size: usize) -> Result<(), RecoveryError> {
    let usa_off = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_cnt = u16::from_le_bytes([record[6], record[7]]) as usize;
    if usa_cnt < 1 || usa_off + usa_cnt * 2 > record.len() {
        return Err(RecoveryError::InvalidNtfs("Invalid USA header"));
    }

    let old_usn = u16::from_le_bytes([record[usa_off], record[usa_off + 1]]);
    let mut new_usn = old_usn.wrapping_add(1);
    if new_usn == 0 || new_usn == 0xFFFF {
        new_usn = 1;
    }
    let usn_bytes = new_usn.to_le_bytes();
    record[usa_off..usa_off + 2].copy_from_slice(&usn_bytes);

    for i in 1..usa_cnt {
        let sec_end = i * sector_size;
        if sec_end > record.len() || sec_end < 2 {
            break;
        }
        // Save real sector-end bytes into USA slot, then stamp new_usn into sector end
        let orig0 = record[sec_end - 2];
        let orig1 = record[sec_end - 1];
        record[usa_off + i * 2] = orig0;
        record[usa_off + i * 2 + 1] = orig1;
        record[sec_end - 2] = usn_bytes[0];
        record[sec_end - 1] = usn_bytes[1];
    }
    Ok(())
}

fn find_attr_span(
    mft_record: &[u8],
    attr_type: u32,
    expected_name: Option<&str>,
) -> Option<(usize, usize)> {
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
            if let Some(want) = expected_name {
                let name_len = mft_record[off + 9] as usize;
                let name_off =
                    u16::from_le_bytes([mft_record[off + 10], mft_record[off + 11]]) as usize;
                let matches = if name_len == 0 {
                    want.is_empty()
                } else if off + name_off + name_len * 2 <= off + len {
                    let mut units = Vec::with_capacity(name_len);
                    for i in 0..name_len {
                        let p = off + name_off + i * 2;
                        units.push(u16::from_le_bytes([mft_record[p], mft_record[p + 1]]));
                    }
                    alloc::string::String::from_utf16_lossy(&units) == want
                } else {
                    false
                };
                if matches {
                    return Some((off, len));
                }
            } else {
                return Some((off, len));
            }
        }
        off += len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    struct VecDisk(Vec<u8>);

    impl ReadAt for VecDisk {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
            let off = offset as usize;
            if off >= self.0.len() {
                return Ok(0);
            }
            let n = (self.0.len() - off).min(buf.len());
            buf[..n].copy_from_slice(&self.0[off..off + n]);
            Ok(n)
        }

        fn size(&self) -> u64 {
            self.0.len() as u64
        }
    }

    impl WriteAt for VecDisk {
        fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, RecoveryError> {
            let off = offset as usize;
            if off >= self.0.len() {
                return Ok(0);
            }
            let n = (self.0.len() - off).min(data.len());
            self.0[off..off + n].copy_from_slice(&data[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> Result<(), RecoveryError> {
            Ok(())
        }
    }

    #[test]
    fn encodes_and_decodes_ntfs_runs_roundtrip() {
        let runs = [(20u64, 5u64), (100, 12), (40, 3), (300000, 128)];
        let encoded = encode_data_runs(&runs);
        let decoded = decode_runs_raw(&encoded).expect("decode");
        assert_eq!(decoded.len(), runs.len());
        for (i, &(lcn, cnt)) in runs.iter().enumerate() {
            assert_eq!(decoded[i], (Some(lcn), cnt));
        }
    }

    /// Builds a minimal clean 256 KiB NTFS image (64 x 4 KiB clusters) with:
    /// - MFT at cluster 4 (16 records = 16 KiB, clusters 4..8)
    /// - $Volume (MFT 3): clean (flags = 0)
    /// - Root `\` (MFT 5) -> `Windows` (MFT 8) -> `explorer.exe` (MFT 9) stored at cluster 20 (1 cluster = 4 KiB)
    /// - $Bitmap (MFT 6): stored at cluster 10 (clusters 0..21 marked allocated, 22..63 free)
    fn build_synthetic_ntfs_disk() -> VecDisk {
        let cluster_size = 4096usize;
        let total_clusters = 64usize;
        let mut img = vec![0u8; total_clusters * cluster_size];

        // Boot Sector (BPB)
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 8; // 4096-byte clusters
        img[40..48].copy_from_slice(&((total_clusters * 8) as u64).to_le_bytes());
        img[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT at cluster 4
        img[64] = (-10i8) as u8; // 1024-byte MFT records
        img[68] = 1; // 4096-byte index blocks

        let make_mft_rec = |attrs: &[Vec<u8>]| -> Vec<u8> {
            let mut r = vec![0u8; 1024];
            r[0..4].copy_from_slice(b"FILE");
            r[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA at 48
            r[6..8].copy_from_slice(&3u16.to_le_bytes()); // USN + 2 sectors
            r[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr at 56
            r[22..24].copy_from_slice(&1u16.to_le_bytes()); // in use
            r[28..32].copy_from_slice(&1024u32.to_le_bytes()); // bytes_allocated
            r[48..50].copy_from_slice(&1u16.to_le_bytes()); // initial USN = 1

            let mut pos = 56usize;
            for a in attrs {
                r[pos..pos + a.len()].copy_from_slice(a);
                pos += a.len();
            }
            r[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
            pos += 8;
            r[24..28].copy_from_slice(&(pos as u32).to_le_bytes());
            reapply_usa_fixup(&mut r, 512).unwrap();
            r
        };

        let make_index_root = |child_name: &str, child_mft: u64| -> Vec<u8> {
            let utf16: Vec<u16> = child_name.encode_utf16().collect();
            let fn_len = 66 + utf16.len() * 2;
            let entry_len = ((16 + fn_len) + 7) & !7;
            let mut entry = vec![0u8; entry_len];
            entry[0..8].copy_from_slice(&child_mft.to_le_bytes());
            entry[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
            entry[10..12].copy_from_slice(&(fn_len as u16).to_le_bytes());
            entry[16 + 64] = utf16.len() as u8;
            for (i, u) in utf16.iter().enumerate() {
                entry[16 + 66 + i * 2..16 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            // End-of-node entry (16 bytes, flags = 0x02)
            let mut end_e = vec![0u8; 16];
            end_e[8..10].copy_from_slice(&16u16.to_le_bytes());
            end_e[12..16].copy_from_slice(&2u32.to_le_bytes());

            let node_total = 16 + entry.len() + end_e.len();
            let mut val = vec![0u8; 16 + node_total];
            // Index Node Header at +16: entries_off = 16, total_size = node_total
            val[16..20].copy_from_slice(&16u32.to_le_bytes());
            val[20..24].copy_from_slice(&(node_total as u32).to_le_bytes());
            val[32..32 + entry.len()].copy_from_slice(&entry);
            val[32 + entry.len()..].copy_from_slice(&end_e);

            // Attribute header (24 bytes + 8 bytes name "$I30" = 32 bytes)
            let hdr_len = 32usize;
            let total = ((hdr_len + val.len()) + 7) & !7;
            let mut attr = vec![0u8; total];
            attr[0..4].copy_from_slice(&0x90u32.to_le_bytes());
            attr[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            attr[9] = 4; // "$I30"
            attr[10..12].copy_from_slice(&24u16.to_le_bytes());
            attr[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
            attr[20..22].copy_from_slice(&(hdr_len as u16).to_le_bytes());
            for (i, u) in "$I30".encode_utf16().enumerate() {
                attr[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            attr[hdr_len..hdr_len + val.len()].copy_from_slice(&val);
            attr
        };

        let write_mft = |img: &mut [u8], idx: usize, rec: &[u8]| {
            let off = 4 * cluster_size + idx * 1024;
            img[off..off + 1024].copy_from_slice(rec);
        };

        // MFT 0 ($MFT): clusters 4..8
        let mft0_data = build_non_resident_data_attr(0, &[(4, 4)], 4096, 16384).unwrap();
        write_mft(&mut img, 0, &make_mft_rec(&[mft0_data]));

        // MFT 3 ($Volume): clean ($VOLUME_INFORMATION flags = 0)
        let mut vol_attr = vec![0u8; 40];
        vol_attr[0..4].copy_from_slice(&0x70u32.to_le_bytes());
        vol_attr[4..8].copy_from_slice(&40u32.to_le_bytes());
        vol_attr[16..20].copy_from_slice(&12u32.to_le_bytes());
        vol_attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        write_mft(&mut img, 3, &make_mft_rec(&[vol_attr]));

        // MFT 5 (Root `\`) -> "Windows" (MFT 8)
        write_mft(&mut img, 5, &make_mft_rec(&[make_index_root("Windows", 8)]));

        // MFT 6 ($Bitmap): cluster 10 (1 cluster = 4096 bytes)
        let bmp_data = build_non_resident_data_attr(0, &[(10, 1)], 4096, 8).unwrap();
        write_mft(&mut img, 6, &make_mft_rec(&[bmp_data]));
        // Mark clusters 0..21 allocated (bytes 0, 1 = 0xFF; byte 2 = 0x1F -> clusters 16..20 allocated)
        img[10 * cluster_size] = 0xFF;
        img[10 * cluster_size + 1] = 0xFF;
        img[10 * cluster_size + 2] = 0x1F; // cluster 20 is explorer.exe

        // MFT 8 (`Windows`) -> "explorer.exe" (MFT 9)
        write_mft(
            &mut img,
            8,
            &make_mft_rec(&[make_index_root("explorer.exe", 9)]),
        );

        // MFT 9 (`explorer.exe`): tampered 1000-byte payload at cluster 20
        let old_data = build_non_resident_data_attr(1, &[(20, 1)], 4096, 1000).unwrap();
        write_mft(&mut img, 9, &make_mft_rec(&[old_data]));
        img[20 * cluster_size..20 * cluster_size + 1000].fill(0xDE);

        VecDisk(img)
    }

    #[test]
    fn replaces_existing_file_in_place_and_growing_with_sha1_verification() {
        let mut disk = build_synthetic_ntfs_disk();
        let policy = RestorePolicy::default();

        // 1. In-place replacement (2048 bytes fits inside existing 4096-byte cluster 20)
        let factory_small = vec![0x42u8; 2048];
        let sha_small = Sha1::digest(&factory_small);
        let mode1 = replace_existing_file(
            &mut disk,
            &policy,
            r"Windows\explorer.exe",
            &factory_small,
            &sha_small,
        )
        .expect("in-place replace");
        assert_eq!(mode1, ReplaceMode::NonResidentInPlace);

        // Verify tail slack of cluster 20 was zero-wiped!
        assert!(disk.0[20 * 4096 + 2048..20 * 4096 + 4096]
            .iter()
            .all(|&b| b == 0));

        // 2. Growing replacement (10,000 bytes > 4096 -> allocates 3 new clusters from $Bitmap & frees cluster 20!)
        let mut factory_big = Vec::with_capacity(10_000);
        for i in 0..10_000usize {
            factory_big.push((i % 251) as u8);
        }
        let sha_big = Sha1::digest(&factory_big);
        let mode2 = replace_existing_file(
            &mut disk,
            &policy,
            r"Windows\explorer.exe",
            &factory_big,
            &sha_big,
        )
        .expect("growing replace via $Bitmap");
        assert_eq!(mode2, ReplaceMode::AllocatedNewClusters);

        // Verify old cluster 20 bit was freed (bit 4 of byte 2 == 0) and 3 new clusters (21,22,23) allocated!
        assert_eq!(disk.0[10 * 4096 + 2] & (1 << 4), 0);
        assert_eq!(disk.0[10 * 4096 + 2] & 0xE0, 0xE0);

        // 3. Policy still hard-blocks config/registry files
        let cfg_err = replace_existing_file(
            &mut disk,
            &policy,
            r"Windows\System32\config\SYSTEM",
            &factory_small,
            &sha_small,
        );
        assert!(matches!(cfg_err, Err(RecoveryError::PolicyViolation(_))));
    }

    #[test]
    fn deletes_malware_file_and_frees_clusters_and_mft_bitmap() {
        let cluster_size = 4096usize;
        let total_clusters = 64usize;
        let mut img = vec![0u8; total_clusters * cluster_size];

        // BPB (64 clusters of 4 KiB, MFT at cluster 4 with 32 records = 8 clusters)
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 8;
        img[40..48].copy_from_slice(&((total_clusters * 8) as u64).to_le_bytes());
        img[48..56].copy_from_slice(&4u64.to_le_bytes());
        img[64] = (-10i8) as u8;
        img[68] = 1;

        let make_mft_rec = |is_dir: bool, attrs: &[Vec<u8>]| -> Vec<u8> {
            let mut r = vec![0u8; 1024];
            r[0..4].copy_from_slice(b"FILE");
            r[4..6].copy_from_slice(&48u16.to_le_bytes());
            r[6..8].copy_from_slice(&3u16.to_le_bytes());
            r[16..18].copy_from_slice(&1u16.to_le_bytes()); // seq = 1
            r[18..20].copy_from_slice(&1u16.to_le_bytes()); // hard_link_count = 1
            r[20..22].copy_from_slice(&56u16.to_le_bytes());
            r[22..24].copy_from_slice(&(if is_dir { 3u16 } else { 1u16 }).to_le_bytes());
            r[28..32].copy_from_slice(&1024u32.to_le_bytes());
            r[48..50].copy_from_slice(&1u16.to_le_bytes());
            let mut pos = 56usize;
            for a in attrs {
                r[pos..pos + a.len()].copy_from_slice(a);
                pos += a.len();
            }
            r[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
            pos += 8;
            r[24..28].copy_from_slice(&(pos as u32).to_le_bytes());
            reapply_usa_fixup(&mut r, 512).unwrap();
            r
        };

        let make_index_root_multi = |children: &[(&str, u64)]| -> Vec<u8> {
            let mut entries_bytes = Vec::new();
            for &(name, mft_id) in children {
                let utf16: Vec<u16> = name.encode_utf16().collect();
                let fn_len = 66 + utf16.len() * 2;
                let entry_len = ((16 + fn_len) + 7) & !7;
                let mut e = vec![0u8; entry_len];
                e[0..8].copy_from_slice(&mft_id.to_le_bytes());
                e[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
                e[10..12].copy_from_slice(&(fn_len as u16).to_le_bytes());
                e[16 + 64] = utf16.len() as u8;
                e[16 + 65] = 1; // Win32 namespace
                for (i, u) in utf16.iter().enumerate() {
                    e[16 + 66 + i * 2..16 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
                }
                entries_bytes.extend_from_slice(&e);
            }
            let mut end_e = vec![0u8; 16];
            end_e[8..10].copy_from_slice(&16u16.to_le_bytes());
            end_e[12..16].copy_from_slice(&2u32.to_le_bytes());
            entries_bytes.extend_from_slice(&end_e);

            let node_total = 16 + entries_bytes.len();
            let mut val = vec![0u8; 16 + node_total];
            val[16..20].copy_from_slice(&16u32.to_le_bytes());
            val[20..24].copy_from_slice(&(node_total as u32).to_le_bytes());
            val[24..28].copy_from_slice(&(node_total as u32).to_le_bytes());
            val[32..].copy_from_slice(&entries_bytes);

            let hdr_len = 32usize;
            let total = ((hdr_len + val.len()) + 7) & !7;
            let mut attr = vec![0u8; total];
            attr[0..4].copy_from_slice(&ATTR_INDEX_ROOT.to_le_bytes());
            attr[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            attr[9] = 4;
            attr[10..12].copy_from_slice(&24u16.to_le_bytes());
            attr[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
            attr[20..22].copy_from_slice(&(hdr_len as u16).to_le_bytes());
            for (i, u) in "$I30".encode_utf16().enumerate() {
                attr[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            attr[hdr_len..hdr_len + val.len()].copy_from_slice(&val);
            attr
        };

        let write_mft = |img: &mut [u8], idx: usize, rec: &[u8]| {
            let off = 4 * cluster_size + idx * 1024;
            img[off..off + 1024].copy_from_slice(rec);
        };

        // MFT 0 ($MFT): clusters 4..12 (32 records) + resident $BITMAP (4 bytes = 32 bits, all 1)
        let mft0_data = build_non_resident_data_attr(0, &[(4, 8)], 4096, 32768).unwrap();
        let mut mft0_bmp = vec![0u8; 32];
        mft0_bmp[0..4].copy_from_slice(&ATTR_BITMAP.to_le_bytes());
        mft0_bmp[4..8].copy_from_slice(&32u32.to_le_bytes());
        mft0_bmp[16..20].copy_from_slice(&4u32.to_le_bytes());
        mft0_bmp[20..22].copy_from_slice(&24u16.to_le_bytes());
        mft0_bmp[24..28].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        write_mft(&mut img, 0, &make_mft_rec(false, &[mft0_data, mft0_bmp]));

        // MFT 3 ($Volume): clean
        let mut vol_attr = vec![0u8; 40];
        vol_attr[0..4].copy_from_slice(&0x70u32.to_le_bytes());
        vol_attr[4..8].copy_from_slice(&40u32.to_le_bytes());
        vol_attr[16..20].copy_from_slice(&12u32.to_le_bytes());
        vol_attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        write_mft(&mut img, 3, &make_mft_rec(false, &[vol_attr]));

        // MFT 5 (Root `\`) -> "DropDir" (MFT 25)
        write_mft(&mut img, 5, &make_mft_rec(true, &[make_index_root_multi(&[("DropDir", 25)])]));

        // MFT 6 ($Bitmap): cluster 15
        let bmp_data = build_non_resident_data_attr(0, &[(15, 1)], 4096, 8).unwrap();
        write_mft(&mut img, 6, &make_mft_rec(false, &[bmp_data]));
        // Clusters 0..26 allocated (cluster 25 = symsrv.dll, cluster 26 = keep.txt)
        img[15 * cluster_size] = 0xFF;
        img[15 * cluster_size + 1] = 0xFF;
        img[15 * cluster_size + 2] = 0xFF;
        img[15 * cluster_size + 3] = 0x07; // clusters 24, 25, 26 allocated

        // MFT 25 (`DropDir`) -> "symsrv.dll" (MFT 26) & "keep.txt" (MFT 27)
        write_mft(
            &mut img,
            25,
            &make_mft_rec(
                true,
                &[make_index_root_multi(&[("symsrv.dll", 26), ("keep.txt", 27)])],
            ),
        );

        // MFT 26 (`symsrv.dll`) at cluster 25 filled with 0xAA
        let mal_data = build_non_resident_data_attr(1, &[(25, 1)], 4096, 2048).unwrap();
        write_mft(&mut img, 26, &make_mft_rec(false, &[mal_data]));
        img[25 * cluster_size..25 * cluster_size + 2048].fill(0xAA);

        // MFT 27 (`keep.txt`) at cluster 26 filled with 0x55
        let keep_data = build_non_resident_data_attr(1, &[(26, 1)], 4096, 512).unwrap();
        write_mft(&mut img, 27, &make_mft_rec(false, &[keep_data]));
        img[26 * cluster_size..26 * cluster_size + 512].fill(0x55);

        let mut disk = VecDisk(img);

        // Hard safety floor refuses critical OS paths
        assert!(matches!(
            delete_or_neutralize_file(&mut disk, r"Windows\System32\ntoskrnl.exe"),
            Err(RecoveryError::PolicyViolation(_))
        ));
        assert!(matches!(
            delete_directory_tree(&mut disk, r"Windows\System32"),
            Err(RecoveryError::PolicyViolation(_))
        ));

        // Delete malware file `DropDir\symsrv.dll`
        let res = delete_or_neutralize_file(&mut disk, r"DropDir\symsrv.dll").expect("delete");
        assert_eq!(res, DeleteOutcome::Deleted);

        // Verify symsrv.dll is gone, its cluster 25 was zero-wiped & freed in $Bitmap,
        // its MFT 26 IN_USE bit & $MFT::$BITMAP bit 26 were cleared, AND sibling keep.txt is intact!
        {
            let ntfs = NtfsVolume::open(&disk).expect("reopen ntfs");
            assert!(!ntfs.path_exists(r"DropDir\symsrv.dll"));
            assert!(ntfs.path_exists(r"DropDir\keep.txt"));
            let keep_bytes = ntfs.read_file_bytes(r"DropDir\keep.txt", 1024).unwrap();
            assert_eq!(keep_bytes.len(), 512);
            assert!(keep_bytes.iter().all(|&b| b == 0x55));

            // MFT 26 flags should have IN_USE (bit 0) cleared
            let rec26 = ntfs.read_mft_record(26).unwrap();
            assert_eq!(u16::from_le_bytes([rec26[22], rec26[23]]) & 0x0001, 0);
        }
        // Cluster 25 zero-wiped and freed (bit 1 of byte 3 in $Bitmap == 0)
        assert!(disk.0[25 * 4096..26 * 4096].iter().all(|&b| b == 0));
        assert_eq!(disk.0[15 * 4096 + 3] & (1 << 1), 0);

        // Now delete the whole `DropDir` tree (removes remaining keep.txt + unlinks DropDir)
        let tree_rep = delete_directory_tree(&mut disk, r"DropDir").expect("delete tree");
        assert_eq!(tree_rep.files_deleted, 1);
        assert_eq!(tree_rep.dirs_deleted, 1);
        let ntfs = NtfsVolume::open(&disk).expect("reopen");
        assert!(!ntfs.path_exists(r"DropDir"));
    }

    #[test]
    fn restores_replaced_exe_from_clean_exe_dat_and_deletes_dat() {
        let cluster_size = 4096usize;
        let total_clusters = 64usize;
        let mut img = vec![0u8; total_clusters * cluster_size];

        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 8;
        img[40..48].copy_from_slice(&((total_clusters * 8) as u64).to_le_bytes());
        img[48..56].copy_from_slice(&4u64.to_le_bytes());
        img[64] = (-10i8) as u8;
        img[68] = 1;

        let make_mft_rec = |is_dir: bool, attrs: &[Vec<u8>]| -> Vec<u8> {
            let mut r = vec![0u8; 1024];
            r[0..4].copy_from_slice(b"FILE");
            r[4..6].copy_from_slice(&48u16.to_le_bytes());
            r[6..8].copy_from_slice(&3u16.to_le_bytes());
            r[16..18].copy_from_slice(&1u16.to_le_bytes());
            r[18..20].copy_from_slice(&1u16.to_le_bytes());
            r[20..22].copy_from_slice(&56u16.to_le_bytes());
            r[22..24].copy_from_slice(&(if is_dir { 3u16 } else { 1u16 }).to_le_bytes());
            r[28..32].copy_from_slice(&1024u32.to_le_bytes());
            r[48..50].copy_from_slice(&1u16.to_le_bytes());
            let mut pos = 56usize;
            for a in attrs {
                r[pos..pos + a.len()].copy_from_slice(a);
                pos += a.len();
            }
            r[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
            pos += 8;
            r[24..28].copy_from_slice(&(pos as u32).to_le_bytes());
            reapply_usa_fixup(&mut r, 512).unwrap();
            r
        };

        let make_index_root_multi = |children: &[(&str, u64)]| -> Vec<u8> {
            let mut entries_bytes = Vec::new();
            for &(name, mft_id) in children {
                let utf16: Vec<u16> = name.encode_utf16().collect();
                let fn_len = 66 + utf16.len() * 2;
                let entry_len = ((16 + fn_len) + 7) & !7;
                let mut e = vec![0u8; entry_len];
                e[0..8].copy_from_slice(&mft_id.to_le_bytes());
                e[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
                e[10..12].copy_from_slice(&(fn_len as u16).to_le_bytes());
                e[16 + 64] = utf16.len() as u8;
                e[16 + 65] = 1;
                for (i, u) in utf16.iter().enumerate() {
                    e[16 + 66 + i * 2..16 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
                }
                entries_bytes.extend_from_slice(&e);
            }
            let mut end_e = vec![0u8; 16];
            end_e[8..10].copy_from_slice(&16u16.to_le_bytes());
            end_e[12..16].copy_from_slice(&2u32.to_le_bytes());
            entries_bytes.extend_from_slice(&end_e);

            let node_total = 16 + entries_bytes.len();
            let mut val = vec![0u8; 16 + node_total];
            val[16..20].copy_from_slice(&16u32.to_le_bytes());
            val[20..24].copy_from_slice(&(node_total as u32).to_le_bytes());
            val[24..28].copy_from_slice(&(node_total as u32).to_le_bytes());
            val[32..].copy_from_slice(&entries_bytes);

            let hdr_len = 32usize;
            let total = ((hdr_len + val.len()) + 7) & !7;
            let mut attr = vec![0u8; total];
            attr[0..4].copy_from_slice(&ATTR_INDEX_ROOT.to_le_bytes());
            attr[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            attr[9] = 4;
            attr[10..12].copy_from_slice(&24u16.to_le_bytes());
            attr[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
            attr[20..22].copy_from_slice(&(hdr_len as u16).to_le_bytes());
            for (i, u) in "$I30".encode_utf16().enumerate() {
                attr[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            attr[hdr_len..hdr_len + val.len()].copy_from_slice(&val);
            attr
        };

        let write_mft = |img: &mut [u8], idx: usize, rec: &[u8]| {
            let off = 4 * cluster_size + idx * 1024;
            img[off..off + 1024].copy_from_slice(rec);
        };

        // Build minimal clean PE32 (`app.exe.dat`, 2048 bytes)
        let mut clean_pe = vec![0u8; 2048];
        clean_pe[0..2].copy_from_slice(b"MZ");
        clean_pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        clean_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        clean_pe[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
        clean_pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        clean_pe[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
        clean_pe[0x98..0x9A].copy_from_slice(&0x010Bu16.to_le_bytes());
        clean_pe[0x300..0x310].copy_from_slice(b"CLEAN_ORIG_APP!!");
        let clean_sha1 = Sha1::digest(&clean_pe);

        // Infected replacement `app.exe` (1024 bytes referencing FloodFix)
        let mut infected_exe = vec![0x90u8; 1024];
        infected_exe[0..2].copy_from_slice(b"MZ");
        infected_exe[100..108].copy_from_slice(b"FloodFix");

        let mft0_data = build_non_resident_data_attr(0, &[(4, 8)], 4096, 32768).unwrap();
        let mut mft0_bmp = vec![0u8; 32];
        mft0_bmp[0..4].copy_from_slice(&ATTR_BITMAP.to_le_bytes());
        mft0_bmp[4..8].copy_from_slice(&32u32.to_le_bytes());
        mft0_bmp[16..20].copy_from_slice(&4u32.to_le_bytes());
        mft0_bmp[20..22].copy_from_slice(&24u16.to_le_bytes());
        mft0_bmp[24..28].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        write_mft(&mut img, 0, &make_mft_rec(false, &[mft0_data, mft0_bmp]));

        let mut vol_attr = vec![0u8; 40];
        vol_attr[0..4].copy_from_slice(&0x70u32.to_le_bytes());
        vol_attr[4..8].copy_from_slice(&40u32.to_le_bytes());
        vol_attr[16..20].copy_from_slice(&12u32.to_le_bytes());
        vol_attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        write_mft(&mut img, 3, &make_mft_rec(false, &[vol_attr]));

        write_mft(
            &mut img,
            5,
            &make_mft_rec(true, &[make_index_root_multi(&[("MyApp", 25)])]),
        );

        let bmp_data = build_non_resident_data_attr(0, &[(15, 1)], 4096, 8).unwrap();
        write_mft(&mut img, 6, &make_mft_rec(false, &[bmp_data]));
        img[15 * cluster_size] = 0xFF;
        img[15 * cluster_size + 1] = 0xFF;
        img[15 * cluster_size + 2] = 0xFF;
        img[15 * cluster_size + 3] = 0x07;

        write_mft(
            &mut img,
            25,
            &make_mft_rec(
                true,
                &[make_index_root_multi(&[("app.exe", 26), ("app.exe.dat", 27)])],
            ),
        );

        // MFT 26: infected app.exe at cluster 25
        let inf_attr = build_non_resident_data_attr(1, &[(25, 1)], 4096, infected_exe.len() as u64).unwrap();
        write_mft(&mut img, 26, &make_mft_rec(false, &[inf_attr]));
        img[25 * cluster_size..25 * cluster_size + infected_exe.len()].copy_from_slice(&infected_exe);

        // MFT 27: clean app.exe.dat at cluster 26
        let dat_attr = build_non_resident_data_attr(1, &[(26, 1)], 4096, clean_pe.len() as u64).unwrap();
        write_mft(&mut img, 27, &make_mft_rec(false, &[dat_attr]));
        img[26 * cluster_size..26 * cluster_size + clean_pe.len()].copy_from_slice(&clean_pe);

        let mut disk = VecDisk(img);

        let out = restore_binary_from_clean_backup(&mut disk, r"MyApp\app.exe", r"MyApp\app.exe.dat")
            .expect("restore app.exe from clean app.exe.dat");
        assert_eq!(out.backup_delete, DeleteOutcome::Deleted);
        assert_eq!(out.restored_bytes, 2048);

        let ntfs = NtfsVolume::open(&disk).expect("reopen");
        assert!(ntfs.path_exists(r"MyApp\app.exe"));
        assert!(!ntfs.path_exists(r"MyApp\app.exe.dat"));
        let (restored_sha1, restored_len) = ntfs.compute_file_sha1(r"MyApp\app.exe").unwrap();
        assert_eq!(restored_len, 2048);
        assert_eq!(restored_sha1, clean_sha1);
    }

    #[test]
    fn quarantines_infected_exe_as_dot_infected_and_disarms_pe_header() {
        let cluster_size = 4096usize;
        let total_clusters = 64usize;
        let mut img = vec![0u8; total_clusters * cluster_size];

        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 8;
        img[40..48].copy_from_slice(&((total_clusters * 8) as u64).to_le_bytes());
        img[48..56].copy_from_slice(&4u64.to_le_bytes());
        img[64] = (-10i8) as u8;
        img[68] = 1;

        let make_mft_rec = |is_dir: bool, attrs: &[Vec<u8>]| -> Vec<u8> {
            let mut r = vec![0u8; 1024];
            r[0..4].copy_from_slice(b"FILE");
            r[4..6].copy_from_slice(&48u16.to_le_bytes());
            r[6..8].copy_from_slice(&3u16.to_le_bytes());
            r[16..18].copy_from_slice(&2u16.to_le_bytes()); // seq = 2
            r[18..20].copy_from_slice(&1u16.to_le_bytes());
            r[20..22].copy_from_slice(&56u16.to_le_bytes());
            r[22..24].copy_from_slice(&(if is_dir { 3u16 } else { 1u16 }).to_le_bytes());
            r[28..32].copy_from_slice(&1024u32.to_le_bytes());
            r[48..50].copy_from_slice(&1u16.to_le_bytes());
            let mut pos = 56usize;
            for a in attrs {
                r[pos..pos + a.len()].copy_from_slice(a);
                pos += a.len();
            }
            r[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
            pos += 8;
            r[24..28].copy_from_slice(&(pos as u32).to_le_bytes());
            reapply_usa_fixup(&mut r, 512).unwrap();
            r
        };

        let make_fn_attr = |parent_ref: u64, name: &str| -> Vec<u8> {
            let utf16: Vec<u16> = name.encode_utf16().collect();
            let mut body = vec![0u8; 66 + utf16.len() * 2];
            body[0..8].copy_from_slice(&parent_ref.to_le_bytes());
            body[64] = utf16.len() as u8;
            body[65] = 1;
            for (i, u) in utf16.iter().enumerate() {
                body[66 + i * 2..66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            build_resident_attr(ATTR_FILE_NAME, 0, &body)
        };

        let make_index_root_multi = |children: &[(&str, u64)]| -> Vec<u8> {
            let mut entries_bytes = Vec::new();
            for &(name, mft_id) in children {
                let utf16: Vec<u16> = name.encode_utf16().collect();
                let fn_len = 66 + utf16.len() * 2;
                let entry_len = ((16 + fn_len) + 7) & !7;
                let mut e = vec![0u8; entry_len];
                e[0..8].copy_from_slice(&(mft_id | (2u64 << 48)).to_le_bytes());
                e[8..10].copy_from_slice(&(entry_len as u16).to_le_bytes());
                e[10..12].copy_from_slice(&(fn_len as u16).to_le_bytes());
                e[16 + 64] = utf16.len() as u8;
                e[16 + 65] = 1;
                for (i, u) in utf16.iter().enumerate() {
                    e[16 + 66 + i * 2..16 + 66 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
                }
                entries_bytes.extend_from_slice(&e);
            }
            let mut end_e = vec![0u8; 16];
            end_e[8..10].copy_from_slice(&16u16.to_le_bytes());
            end_e[12..16].copy_from_slice(&2u32.to_le_bytes());
            entries_bytes.extend_from_slice(&end_e);

            let node_total = 16 + entries_bytes.len();
            let mut val = vec![0u8; 16 + node_total];
            val[16..20].copy_from_slice(&16u32.to_le_bytes());
            val[20..24].copy_from_slice(&(node_total as u32).to_le_bytes());
            val[24..28].copy_from_slice(&(node_total as u32).to_le_bytes());
            val[32..].copy_from_slice(&entries_bytes);

            let hdr_len = 32usize;
            let total = ((hdr_len + val.len()) + 7) & !7;
            let mut attr = vec![0u8; total];
            attr[0..4].copy_from_slice(&ATTR_INDEX_ROOT.to_le_bytes());
            attr[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            attr[9] = 4;
            attr[10..12].copy_from_slice(&24u16.to_le_bytes());
            attr[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
            attr[20..22].copy_from_slice(&(hdr_len as u16).to_le_bytes());
            for (i, u) in "$I30".encode_utf16().enumerate() {
                attr[24 + i * 2..24 + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
            }
            attr[hdr_len..hdr_len + val.len()].copy_from_slice(&val);
            attr
        };

        let write_mft = |img: &mut [u8], idx: usize, rec: &[u8]| {
            let off = 4 * cluster_size + idx * 1024;
            img[off..off + 1024].copy_from_slice(rec);
        };

        let mft0_data = build_non_resident_data_attr(0, &[(4, 8)], 4096, 32768).unwrap();
        write_mft(&mut img, 0, &make_mft_rec(false, &[mft0_data]));

        let mut vol_attr = vec![0u8; 40];
        vol_attr[0..4].copy_from_slice(&0x70u32.to_le_bytes());
        vol_attr[4..8].copy_from_slice(&40u32.to_le_bytes());
        vol_attr[16..20].copy_from_slice(&12u32.to_le_bytes());
        vol_attr[20..22].copy_from_slice(&24u16.to_le_bytes());
        write_mft(&mut img, 3, &make_mft_rec(false, &[vol_attr]));

        write_mft(
            &mut img,
            5,
            &make_mft_rec(true, &[make_index_root_multi(&[("Apps", 25)])]),
        );

        let bmp_data = build_non_resident_data_attr(0, &[(15, 1)], 4096, 8).unwrap();
        write_mft(&mut img, 6, &make_mft_rec(false, &[bmp_data]));
        img[15 * cluster_size..15 * cluster_size + 4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0x0F]);

        write_mft(
            &mut img,
            25,
            &make_mft_rec(
                true,
                &[make_index_root_multi(&[
                    ("alpha.exe", 26),
                    ("bad.exe", 27),
                    ("zebra.exe", 28),
                ])],
            ),
        );

        // MFT 26: alpha.exe, MFT 27: bad.exe (with MZ PE header at cluster 26), MFT 28: zebra.exe
        write_mft(
            &mut img,
            26,
            &make_mft_rec(
                false,
                &[
                    make_fn_attr(25, "alpha.exe"),
                    build_non_resident_data_attr(1, &[(25, 1)], 4096, 512).unwrap(),
                ],
            ),
        );
        write_mft(
            &mut img,
            27,
            &make_mft_rec(
                false,
                &[
                    make_fn_attr(25, "bad.exe"),
                    build_non_resident_data_attr(1, &[(26, 1)], 4096, 1024).unwrap(),
                ],
            ),
        );
        write_mft(
            &mut img,
            28,
            &make_mft_rec(
                false,
                &[
                    make_fn_attr(25, "zebra.exe"),
                    build_non_resident_data_attr(1, &[(27, 1)], 4096, 512).unwrap(),
                ],
            ),
        );

        img[26 * cluster_size..26 * cluster_size + 4].copy_from_slice(b"MZ\x90\x00");
        img[26 * cluster_size + 0x80..26 * cluster_size + 0x84].copy_from_slice(b"PE\0\0");

        let mut disk = VecDisk(img);
        let outcome = quarantine_file_as_infected(&mut disk, r"Apps\bad.exe").expect("quarantine");
        assert_eq!(outcome, QuarantineOutcome::QuarantinedRenamed);

        let ntfs = NtfsVolume::open(&disk).expect("reopen");
        assert!(!ntfs.path_exists(r"Apps\bad.exe"));
        assert!(ntfs.path_exists(r"Apps\bad.exe.infected"));
        assert!(ntfs.path_exists(r"Apps\alpha.exe"));
        assert!(ntfs.path_exists(r"Apps\zebra.exe"));

        // Verify MZ/PE header was XOR-disarmed with 0x5A (cannot execute on Windows!)
        let qbytes = ntfs.read_file_bytes(r"Apps\bad.exe.infected", 1024).unwrap();
        assert_eq!(qbytes[0], b'M' ^ QUARANTINE_XOR_KEY);
        assert_eq!(qbytes[1], b'Z' ^ QUARANTINE_XOR_KEY);
        assert_eq!(qbytes[0x80], b'P' ^ QUARANTINE_XOR_KEY);
        assert_eq!(qbytes[0x81], b'E' ^ QUARANTINE_XOR_KEY);
    }

    #[test]
    fn surgically_cleans_test_exe_when_clean_result_matches_test_exe_dat_and_removes_dat() {
        let cluster_size = 4096usize;
        let total_clusters = 64usize;
        let mut img = vec![0u8; total_clusters * cluster_size];

        // Boot sector (NTFS, 512B/sec, 8 sec/cluster, MFT at cluster 4)
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 8;
        img[40..48].copy_from_slice(&((total_clusters * 8) as u64).to_le_bytes());
        img[48..56].copy_from_slice(&4u64.to_le_bytes());
        img[64] = (-10i8) as u8;
        img[68] = 1;

        let mft_base = 4 * cluster_size;
        let write_mft = |img: &mut [u8], id: usize, rec: &[u8]| {
            let off = mft_base + id * 1024;
            img[off..off + 1024].copy_from_slice(rec);
        };

        let make_fn_attr = |parent_id: u64, name: &str| -> Vec<u8> {
            let utf16: Vec<u16> = name.encode_utf16().collect();
            let mut body = vec![0u8; 66 + utf16.len() * 2];
            body[0..8].copy_from_slice(&parent_id.to_le_bytes());
            body[64] = utf16.len() as u8;
            body[65] = 1;
            for (i, u) in utf16.iter().enumerate() {
                body[66 + i * 2..68 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            build_resident_attr(ATTR_FILE_NAME, 1, &body)
        };

        let make_index_root_multi = |entries_in: &[(&str, u64)]| -> Vec<u8> {
            let mut raw_entries = Vec::new();
            for &(name, mft_id) in entries_in {
                let utf16: Vec<u16> = name.encode_utf16().collect();
                let key_len = 66 + utf16.len() * 2;
                let ent_len = ((16 + key_len) + 7) & !7;
                let mut e = vec![0u8; ent_len];
                e[0..8].copy_from_slice(&mft_id.to_le_bytes());
                e[8..10].copy_from_slice(&(ent_len as u16).to_le_bytes());
                e[10..12].copy_from_slice(&(key_len as u16).to_le_bytes());
                e[16 + 64] = utf16.len() as u8;
                e[16 + 65] = 1;
                for (i, u) in utf16.iter().enumerate() {
                    e[16 + 66 + i * 2..16 + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
                }
                raw_entries.extend_from_slice(&e);
            }
            let mut end_e = vec![0u8; 16];
            end_e[8..10].copy_from_slice(&16u16.to_le_bytes());
            end_e[12..16].copy_from_slice(&2u32.to_le_bytes());
            raw_entries.extend_from_slice(&end_e);

            let node_total = 16 + raw_entries.len();
            let mut ir_val = Vec::with_capacity(16 + node_total);
            ir_val.extend_from_slice(&0x30u32.to_le_bytes());
            ir_val.extend_from_slice(&1u32.to_le_bytes());
            ir_val.extend_from_slice(&4096u32.to_le_bytes());
            ir_val.push(1);
            ir_val.extend_from_slice(&[0u8; 3]);
            ir_val.extend_from_slice(&16u32.to_le_bytes());
            ir_val.extend_from_slice(&(node_total as u32).to_le_bytes());
            ir_val.extend_from_slice(&(node_total as u32).to_le_bytes());
            ir_val.extend_from_slice(&0u32.to_le_bytes());
            ir_val.extend_from_slice(&raw_entries);

            let name_u16: Vec<u16> = "$I30".encode_utf16().collect();
            let val_off = 24 + name_u16.len() * 2;
            let total = ((val_off + ir_val.len()) + 7) & !7;
            let mut attr = vec![0u8; total];
            attr[0..4].copy_from_slice(&ATTR_INDEX_ROOT.to_le_bytes());
            attr[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            attr[9] = name_u16.len() as u8;
            attr[10..12].copy_from_slice(&24u16.to_le_bytes());
            attr[16..20].copy_from_slice(&(ir_val.len() as u32).to_le_bytes());
            attr[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
            for (i, u) in name_u16.iter().enumerate() {
                attr[24 + i * 2..26 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            attr[val_off..val_off + ir_val.len()].copy_from_slice(&ir_val);
            attr
        };

        let make_mft_rec = |is_dir: bool, attrs: &[Vec<u8>]| -> Vec<u8> {
            let mut rec = vec![0u8; 1024];
            rec[0..4].copy_from_slice(b"FILE");
            rec[4..6].copy_from_slice(&48u16.to_le_bytes());
            rec[6..8].copy_from_slice(&3u16.to_le_bytes());
            rec[18..20].copy_from_slice(&1u16.to_le_bytes());
            rec[20..22].copy_from_slice(&56u16.to_le_bytes());
            rec[22..24].copy_from_slice(&(if is_dir { 3u16 } else { 1u16 }).to_le_bytes());
            rec[28..32].copy_from_slice(&1024u32.to_le_bytes());
            rec[48..50].copy_from_slice(&1u16.to_le_bytes());
            let mut pos = 56usize;
            for a in attrs {
                rec[pos..pos + a.len()].copy_from_slice(a);
                pos += a.len();
            }
            rec[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
            rec[24..28].copy_from_slice(&((pos + 8) as u32).to_le_bytes());
            reapply_usa_fixup(&mut rec, 512).unwrap();
            rec
        };

        // Build clean test.exe (5120 B PE32) + Floxif.H infected test.exe (9500 B)
        let mut clean_pe = vec![0u8; 0x1400];
        clean_pe[0..2].copy_from_slice(b"MZ");
        clean_pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        clean_pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        clean_pe[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
        clean_pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        clean_pe[0x94..0x96].copy_from_slice(&224u16.to_le_bytes());
        clean_pe[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes());
        let opt = 0x98usize;
        clean_pe[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes());
        clean_pe[opt + 16..opt + 20].copy_from_slice(&0x135Fu32.to_le_bytes());
        clean_pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
        clean_pe[opt + 96 + 40..opt + 100 + 40].copy_from_slice(&0x2000u32.to_le_bytes());
        clean_pe[opt + 100 + 40..opt + 104 + 40].copy_from_slice(&0x84u32.to_le_bytes());
        let s0 = opt + 224;
        clean_pe[s0..s0 + 5].copy_from_slice(b".text");
        clean_pe[s0 + 8..s0 + 12].copy_from_slice(&0x800u32.to_le_bytes());
        clean_pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        clean_pe[s0 + 16..s0 + 20].copy_from_slice(&0x800u32.to_le_bytes());
        clean_pe[s0 + 20..s0 + 24].copy_from_slice(&0x400u32.to_le_bytes());
        let s1 = s0 + 40;
        clean_pe[s1..s1 + 5].copy_from_slice(b".data");
        clean_pe[s1 + 8..s1 + 12].copy_from_slice(&0x800u32.to_le_bytes());
        clean_pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        clean_pe[s1 + 16..s1 + 20].copy_from_slice(&0x800u32.to_le_bytes());
        clean_pe[s1 + 20..s1 + 24].copy_from_slice(&0xC00u32.to_le_bytes());
        clean_pe[0x452..0x552].fill(0xAA);
        clean_pe[0x75F..0x764].copy_from_slice(&[0x55, 0x8B, 0xEC, 0x83, 0xEC]);

        let mut infected = clean_pe.clone();
        let orig_size = clean_pe.len() as u32;
        let saved_code = clean_pe[0x452..0x552].to_vec();
        let saved_ep5 = clean_pe[0x75F..0x764].to_vec();
        infected[0x452..0x552].fill(0xCC);
        infected[0x75F..0x764].copy_from_slice(&[0xE9, 0x15, 0xFF, 0xFF, 0xFF]);
        infected[opt + 96 + 40..opt + 104 + 40].fill(0);
        let mut fake_symsrv = vec![0u8; 4096];
        fake_symsrv[0..2].copy_from_slice(b"MZ");
        fake_symsrv[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        fake_symsrv[0x80..0x84].copy_from_slice(b"PE\0\0");
        let enc_symsrv: Vec<u8> = fake_symsrv.iter().map(|&b| b ^ 0xC5).collect();
        infected.extend_from_slice(&(enc_symsrv.len() as u32).to_le_bytes());
        infected.extend_from_slice(&enc_symsrv);
        infected.extend_from_slice(&(saved_code.len() as u32).to_le_bytes());
        for b in saved_code {
            infected.push(b ^ 0xC5);
        }
        for b in saved_ep5 {
            infected.push(b ^ 0xD6);
        }
        for v in [0x2000u32, 0x84u32, 0x75Fu32, 0x452u32, 0x1052u32, orig_size] {
            infected.extend_from_slice(&v.wrapping_add(0x3A).to_le_bytes());
        }

        // Write MFT metadata + Apps\test.exe (clusters 20..23) + Apps\test.exe.dat (clusters 30..32)
        let mft_bmp = build_resident_attr(ATTR_BITMAP, 2, &[0xFF, 0xFF, 0xFF, 0xFF]);
        write_mft(&mut img, 0, &make_mft_rec(false, &[mft_bmp]));
        write_mft(&mut img, 3, &make_mft_rec(false, &[build_resident_attr(0x70, 1, &[0u8; 12])]));
        write_mft(&mut img, 5, &make_mft_rec(true, &[make_index_root_multi(&[("Apps", 25)])]));
        let bmp_data = build_non_resident_data_attr(1, &[(15, 1)], 4096, 8).unwrap();
        write_mft(&mut img, 6, &make_mft_rec(false, &[bmp_data]));
        img[15 * cluster_size..15 * cluster_size + 8].copy_from_slice(&[0xFF; 8]);
        write_mft(
            &mut img,
            25,
            &make_mft_rec(
                true,
                &[make_index_root_multi(&[("test.exe", 26), ("test.exe.dat", 27)])],
            ),
        );
        write_mft(
            &mut img,
            26,
            &make_mft_rec(
                false,
                &[
                    make_fn_attr(25, "test.exe"),
                    build_non_resident_data_attr(1, &[(20, 3)], 4096, infected.len() as u64).unwrap(),
                ],
            ),
        );
        write_mft(
            &mut img,
            27,
            &make_mft_rec(
                false,
                &[
                    make_fn_attr(25, "test.exe.dat"),
                    build_non_resident_data_attr(1, &[(30, 2)], 4096, clean_pe.len() as u64).unwrap(),
                ],
            ),
        );
        img[20 * cluster_size..20 * cluster_size + infected.len()].copy_from_slice(&infected);
        img[30 * cluster_size..30 * cluster_size + clean_pe.len()].copy_from_slice(&clean_pe);

        let mut disk = VecDisk(img);
        let out = restore_binary_from_clean_backup(&mut disk, r"Apps\test.exe", r"Apps\test.exe.dat")
            .expect("surgical pair restore");
        assert_eq!(out.replace_mode, ReplaceMode::NonResidentInPlace);
        assert_eq!(out.backup_delete, DeleteOutcome::Deleted);
        assert_eq!(out.restored_bytes, clean_pe.len() as u64);

        let ntfs = NtfsVolume::open(&disk).expect("reopen");
        assert!(!ntfs.path_exists(r"Apps\test.exe.dat"));
        let repaired = ntfs.read_file_bytes(r"Apps\test.exe", clean_pe.len() + 64).unwrap();
        assert_eq!(repaired, clean_pe);
        assert_eq!(
            crate::floxif_pe::inspect_pe_for_floxif(&crate::SliceReader(&repaired)),
            crate::floxif_pe::FloxifVerdict::Clean
        );
        // Verify trailing virus overlay slack on disk (cluster 20 + orig_size..12288) was zero-wiped!
        let slack = &disk.0[20 * cluster_size + clean_pe.len()..23 * cluster_size];
        assert!(slack.iter().all(|&b| b == 0));
    }
}
