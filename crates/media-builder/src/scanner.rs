//! Streaming O(1)-RAM Windows 7 SP1 – Windows 11 `Win32/Floxif.H` (`FloodFix` / `Pioneer`)
//! Drive, Folder, and File Scanner & Atomic Surgical Disinfector.
//!
//! Directly reuses `recovery-core`'s battle-tested PE inspection, Authenticode digest verification,
//! and streaming `PatchedFloxifView` surgical repair engine over native Win32 file handles.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, Ordering};

use recovery_core::authenticode::{check_authenticode, SignatureStatus};
use recovery_core::floxif_pe::{
    inspect_pe_for_floxif, is_valid_pe_header, plan_floxif_surgical_repair, FloxifVerdict,
    PatchedFloxifView,
};
use recovery_core::sha1::Sha1;
use recovery_core::{ReadAt, RecoveryError};

use crate::immunize::take_ownership_and_unlock;
use crate::win32_rt::*;

/// Streaming Win32 `ReadAt` wrapper over an open read-only file handle (O(1) RAM even on 500 MB+ EXEs).
pub struct WinFileReader {
    handle: HANDLE,
    file_size: u64,
}

impl WinFileReader {
    pub fn open(path: &str) -> Result<Self, String> {
        let w = to_wide_long_path(path);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("Cannot open '{}' (err {})", path, unsafe {
                GetLastError()
            }));
        }
        let mut sz = 0i64;
        if unsafe { GetFileSizeEx(h, &mut sz) } == 0 || sz < 0 {
            unsafe { CloseHandle(h) };
            return Err(format!("GetFileSizeEx failed for '{}'", path));
        }
        Ok(Self {
            handle: h,
            file_size: sz as u64,
        })
    }
}

impl Drop for WinFileReader {
    fn drop(&mut self) {
        if self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

impl ReadAt for WinFileReader {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, RecoveryError> {
        if offset >= self.file_size || buf.is_empty() {
            return Ok(0);
        }
        let mut new_pos = 0i64;
        if unsafe { SetFilePointerEx(self.handle, offset as i64, &mut new_pos, FILE_BEGIN) } == 0 {
            return Err(RecoveryError::IoError("SetFilePointerEx failed"));
        }
        let to_read = (self.file_size - offset).min(buf.len() as u64).min(0x7FFF_FFFF) as u32;
        let mut got = 0u32;
        if unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr() as *mut c_void,
                to_read,
                &mut got,
                null_mut(),
            )
        } == 0
        {
            return Err(RecoveryError::IoError("ReadFile failed"));
        }
        Ok(got as usize)
    }

    fn size(&self) -> u64 {
        self.file_size
    }
}

/// Converts a path to a null-terminated UTF-16 string, adding `\\?\` for paths >= 240 chars.
pub fn to_wide_long_path(path: &str) -> Vec<u16> {
    if path.len() >= 240 && !path.starts_with(r"\\?\") && !path.starts_with(r"\\.\") {
        if let Some(rest) = path.strip_prefix(r"\\") {
            to_wide(&format!(r"\\?\UNC\{}", rest))
        } else {
            to_wide(&format!(r"\\?\{}", path))
        }
    } else {
        to_wide(path)
    }
}

#[derive(Debug, Clone)]
pub struct DriveEntry {
    pub root: String,
    pub label: String,
    pub kind: String,
}

impl DriveEntry {
    pub fn display_text(&self) -> String {
        if self.label.is_empty() {
            format!("{}  [{}]", self.root, self.kind)
        } else {
            format!("{}  {}  [{}]", self.root, self.label, self.kind)
        }
    }
}

/// Enumerates all mounted Windows drives (Fixed, Removable USB, Network, etc.).
pub fn enumerate_drives() -> Vec<DriveEntry> {
    let mut out = Vec::new();
    let mut buf = [0u16; 512];
    let n = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n >= buf.len() {
        return out;
    }
    let mut i = 0;
    while i < n {
        let mut end = i;
        while end < n && buf[end] != 0 {
            end += 1;
        }
        if end == i {
            break;
        }
        let root = String::from_utf16_lossy(&buf[i..end]);
        let root_w = to_wide(&root);
        let dt = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if matches!(dt, DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_REMOTE | DRIVE_RAMDISK) {
            let kind = match dt {
                DRIVE_REMOVABLE => "Removable / USB",
                DRIVE_FIXED => "Local Disk",
                DRIVE_REMOTE => "Network Drive",
                DRIVE_RAMDISK => "RAM Disk",
                _ => "Drive",
            };
            let mut vol_name = [0u16; 128];
            let mut fs_name = [0u16; 64];
            let mut serial = 0u32;
            let mut max_comp = 0u32;
            let mut flags = 0u32;
            let ok = unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    vol_name.as_mut_ptr(),
                    vol_name.len() as u32,
                    &mut serial,
                    &mut max_comp,
                    &mut flags,
                    fs_name.as_mut_ptr(),
                    fs_name.len() as u32,
                )
            };
            let label = if ok != 0 {
                let v = from_wide(&vol_name);
                let f = from_wide(&fs_name);
                if !v.is_empty() && !f.is_empty() {
                    format!("{} ({})", v, f)
                } else if !f.is_empty() {
                    f
                } else {
                    v
                }
            } else {
                String::new()
            };
            out.push(DriveEntry {
                root,
                label,
                kind: String::from(kind),
            });
        }
        i = end + 1;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatKind {
    /// Lossless surgical repair available (`0x3A/0xC5/0xD6` or verified rotated footer).
    RepairableSurgical,
    /// Infected PE with a verified clean sibling `.exe.dat`/`.dll.dat` backup.
    RestoreFromDatBackup,
    /// Orphan clean `.exe.dat`/`.dll.dat` whose original `.exe` is missing.
    OrphanCleanBackup,
    /// Redundant `.exe.dat` whose clean `.exe` already matches it bit-for-bit.
    RedundantCleanDat,
    /// Floxif companion DLL (`FloodFix` / `FloodFix2` export, e.g. `symsrv.dll`).
    CompanionMalwareDll,
    /// Confirmed Floxif-infected PE (Rule A3 PEB shellcode / Rule B markers / Rule C broken Authenticode) without lossless recovery.
    ConfirmedInfected,
    /// Structural DLL heuristic (Rule D — only reported when opted in).
    HeuristicDll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingStatus {
    Detected,
    Repaired,
    Restored,
    Quarantined,
    CleanedDat,
    Skipped,
    Failed,
}

impl FindingStatus {
    pub fn label(&self) -> &'static str {
        match self {
            FindingStatus::Detected => "THREAT",
            FindingStatus::Repaired => "REPAIRED",
            FindingStatus::Restored => "RESTORED",
            FindingStatus::Quarantined => "QUARANTINED",
            FindingStatus::CleanedDat => "CLEANED",
            FindingStatus::Skipped => "SKIPPED",
            FindingStatus::Failed => "ERROR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanFinding {
    pub path: String,
    pub kind: ThreatKind,
    pub status: FindingStatus,
    pub detection: String,
    pub planned_action: String,
    pub paired_dat_path: Option<String>,
    pub authenticode_verified: bool,
    pub detail_note: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanOptions {
    pub recursive: bool,
    pub include_heuristics: bool,
    pub quarantine_unrepairable: bool,
}

pub enum ScanEvent {
    Progress {
        scanned_files: u64,
        current_path: String,
    },
    Finding(ScanFinding),
    Log(String),
}

fn is_pe_extension(lower: &str) -> bool {
    lower.ends_with(".exe")
        || lower.ends_with(".dll")
        || lower.ends_with(".scr")
        || lower.ends_with(".ocx")
        || lower.ends_with(".cpl")
}

fn strip_pe_dat_suffix(path: &str) -> Option<&str> {
    let lower = path.to_ascii_lowercase();
    for ext in [".exe.dat", ".dll.dat", ".scr.dat", ".ocx.dat", ".cpl.dat"] {
        if lower.ends_with(ext) {
            return Some(&path[..path.len() - 4]);
        }
    }
    None
}

fn sha1_of_reader<R: ReadAt + ?Sized>(reader: &R) -> Result<[u8; 20], String> {
    let mut hasher = Sha1::new();
    let total = reader.size();
    let mut off = 0u64;
    let mut buf = vec![0u8; 65536];
    while off < total {
        let want = (total - off).min(buf.len() as u64) as usize;
        let got = reader
            .read_at(off, &mut buf[..want])
            .map_err(|_| String::from("Read error during SHA-1"))?;
        if got == 0 {
            break;
        }
        hasher.update(&buf[..got]);
        off += got as u64;
    }
    Ok(hasher.finalize())
}

fn sha1_hex(d: &[u8; 20]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(40);
    for &b in d {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn check_clean_dat_file(dat_path: &str) -> Option<[u8; 20]> {
    let attrs = unsafe { GetFileAttributesW(to_wide_long_path(dat_path).as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return None;
    }
    let reader = WinFileReader::open(dat_path).ok()?;
    if !is_valid_pe_header(&reader) {
        return None;
    }
    if inspect_pe_for_floxif(&reader) != FloxifVerdict::Clean {
        return None;
    }
    let auth = check_authenticode(&reader, 64 * 1024 * 1024);
    if auth == SignatureStatus::Tampered {
        return None;
    }
    sha1_of_reader(&reader).ok()
}

fn is_vaccine_dir(dir_path: &str) -> bool {
    let lower = dir_path.to_ascii_lowercase();
    if !lower.ends_with(r"\symsrv.dll") {
        return false;
    }
    let marker = format!(r"{}\winrestore_vaccine.txt", dir_path);
    let attrs = unsafe { GetFileAttributesW(to_wide_long_path(&marker).as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES
}

fn inspect_single_file<F: FnMut(ScanEvent)>(
    path: &str,
    self_exe_lower: &str,
    opts: ScanOptions,
    emit: &mut F,
) {
    let lower = path.to_ascii_lowercase();
    if lower == self_exe_lower {
        return;
    }

    if is_pe_extension(&lower) {
        let Ok(reader) = WinFileReader::open(path) else {
            return;
        };
        if reader.size() < 256 || !is_valid_pe_header(&reader) {
            return;
        }
        let verdict = inspect_pe_for_floxif(&reader);
        match verdict {
            FloxifVerdict::Clean => {}
            FloxifVerdict::RepairableFloxif(info) => {
                let dat_candidate = format!("{}.dat", path);
                let clean_dat_sha1 = check_clean_dat_file(&dat_candidate);

                if let Ok(plan) = plan_floxif_surgical_repair(&reader) {
                    let view = PatchedFloxifView::new(&reader, plan.orig_file_size, &plan.patches);
                    let paired_matches = if let Some(dat_h) = clean_dat_sha1 {
                        sha1_of_reader(&view).ok() == Some(dat_h)
                    } else {
                        false
                    };
                    let (action, paired_path) = if paired_matches {
                        (
                            String::from("Surgical Repair + Remove .dat"),
                            Some(dat_candidate),
                        )
                    } else if plan.authenticode_verified {
                        (String::from("Lossless Surgical Repair (Signed OK)"), None)
                    } else {
                        (String::from("Lossless Surgical Repair"), None)
                    };
                    emit(ScanEvent::Finding(ScanFinding {
                        path: String::from(path),
                        kind: ThreatKind::RepairableSurgical,
                        status: FindingStatus::Detected,
                        detection: format!(
                            "Floxif.H Infected PE (key 0x{:02X}, -{} B)",
                            info.k_add,
                            plan.old_file_size.saturating_sub(plan.orig_file_size)
                        ),
                        planned_action: action,
                        paired_dat_path: paired_path,
                        authenticode_verified: plan.authenticode_verified,
                        detail_note: String::new(),
                    }));
                } else if clean_dat_sha1.is_some() {
                    emit(ScanEvent::Finding(ScanFinding {
                        path: String::from(path),
                        kind: ThreatKind::RestoreFromDatBackup,
                        status: FindingStatus::Detected,
                        detection: String::from("Floxif.H Infected PE (Clean .dat Available)"),
                        planned_action: String::from("Restore From Clean .dat Backup"),
                        paired_dat_path: Some(dat_candidate),
                        authenticode_verified: false,
                        detail_note: String::new(),
                    }));
                } else {
                    emit(ScanEvent::Finding(ScanFinding {
                        path: String::from(path),
                        kind: ThreatKind::ConfirmedInfected,
                        status: FindingStatus::Detected,
                        detection: String::from("Floxif.H Infected PE (Damaged Footer)"),
                        planned_action: String::from("Quarantine (.infected + Disarm MZ)"),
                        paired_dat_path: None,
                        authenticode_verified: false,
                        detail_note: String::new(),
                    }));
                }
            }
            FloxifVerdict::Confirmed(reason) => {
                let dat_candidate = format!("{}.dat", path);
                let is_companion = reason.contains("FloodFix");
                if !is_companion && check_clean_dat_file(&dat_candidate).is_some() {
                    emit(ScanEvent::Finding(ScanFinding {
                        path: String::from(path),
                        kind: ThreatKind::RestoreFromDatBackup,
                        status: FindingStatus::Detected,
                        detection: reason,
                        planned_action: String::from("Restore From Clean .dat Backup"),
                        paired_dat_path: Some(dat_candidate),
                        authenticode_verified: false,
                        detail_note: String::new(),
                    }));
                } else {
                    emit(ScanEvent::Finding(ScanFinding {
                        path: String::from(path),
                        kind: if is_companion {
                            ThreatKind::CompanionMalwareDll
                        } else {
                            ThreatKind::ConfirmedInfected
                        },
                        status: FindingStatus::Detected,
                        detection: reason,
                        planned_action: String::from("Quarantine (.infected + Disarm MZ)"),
                        paired_dat_path: None,
                        authenticode_verified: false,
                        detail_note: String::new(),
                    }));
                }
            }
            FloxifVerdict::Heuristic(reason) => {
                if opts.include_heuristics {
                    emit(ScanEvent::Finding(ScanFinding {
                        path: String::from(path),
                        kind: ThreatKind::HeuristicDll,
                        status: FindingStatus::Detected,
                        detection: reason,
                        planned_action: String::from("Quarantine (.infected) [Rule D]"),
                        paired_dat_path: None,
                        authenticode_verified: false,
                        detail_note: String::new(),
                    }));
                }
            }
        }
    } else if let Some(base_path) = strip_pe_dat_suffix(path) {
        let Some(dat_sha1) = check_clean_dat_file(path) else {
            return;
        };
        let base_attrs = unsafe { GetFileAttributesW(to_wide_long_path(base_path).as_ptr()) };
        if base_attrs == INVALID_FILE_ATTRIBUTES {
            emit(ScanEvent::Finding(ScanFinding {
                path: String::from(path),
                kind: ThreatKind::OrphanCleanBackup,
                status: FindingStatus::Detected,
                detection: String::from("Orphan Clean Floxif .dat Backup"),
                planned_action: String::from("Restore Original PE (Rename)"),
                paired_dat_path: Some(String::from(base_path)),
                authenticode_verified: false,
                detail_note: String::new(),
            }));
        } else if (base_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            if let Ok(base_reader) = WinFileReader::open(base_path) {
                if inspect_pe_for_floxif(&base_reader) == FloxifVerdict::Clean
                    && sha1_of_reader(&base_reader).ok() == Some(dat_sha1)
                {
                    emit(ScanEvent::Finding(ScanFinding {
                        path: String::from(path),
                        kind: ThreatKind::RedundantCleanDat,
                        status: FindingStatus::Detected,
                        detection: String::from("Redundant .dat (Matches Clean Host)"),
                        planned_action: String::from("Delete Redundant .dat"),
                        paired_dat_path: Some(String::from(base_path)),
                        authenticode_verified: false,
                        detail_note: String::new(),
                    }));
                }
            }
        }
    }
}

/// Scans a single file, folder, or entire drive cleanly, emitting progress & findings.
pub fn scan_target<F: FnMut(ScanEvent)>(
    target: &str,
    opts: ScanOptions,
    cancel: &AtomicBool,
    mut emit: F,
) -> Result<u64, String> {
    let trimmed = target.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(String::from("Select a Drive, Folder, or File first."));
    }
    let attrs = unsafe { GetFileAttributesW(to_wide_long_path(trimmed).as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(format!("Path does not exist: '{}'", trimmed));
    }

    let self_exe_lower = get_current_exe_path()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut scanned_files = 0u64;

    if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
        scanned_files = 1;
        emit(ScanEvent::Progress {
            scanned_files: 1,
            current_path: String::from(trimmed),
        });
        inspect_single_file(trimmed, &self_exe_lower, opts, &mut emit);
        return Ok(scanned_files);
    }

    // Iterative DFS directory stack (zero stack overflow risk on deep trees!)
    let root = if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!(r"{}\", trimmed)
    } else if trimmed.len() > 3 && trimmed.ends_with('\\') {
        String::from(trimmed.trim_end_matches('\\'))
    } else {
        String::from(trimmed)
    };

    let mut stack: Vec<(String, usize)> = vec![(root, 0)];
    const MAX_DEPTH: usize = 32;

    while let Some((dir, depth)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            emit(ScanEvent::Log(String::from("[STOPPED] Scan cancelled by user.")));
            break;
        }
        if is_vaccine_dir(&dir) {
            continue;
        }

        let pattern = if dir.ends_with('\\') {
            format!("{}*", dir)
        } else {
            format!(r"{}\*", dir)
        };
        let pat_w = to_wide_long_path(&pattern);
        let mut fd: WIN32_FIND_DATAW = unsafe { core::mem::zeroed() };
        let h = unsafe { FindFirstFileW(pat_w.as_ptr(), &mut fd) };
        if h == INVALID_HANDLE_VALUE {
            continue;
        }

        loop {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let name = from_wide(&fd.cFileName);
            if name != "." && name != ".." {
                let full = if dir.ends_with('\\') {
                    format!("{}{}", dir, name)
                } else {
                    format!(r"{}\{}", dir, name)
                };
                let is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let is_reparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

                if is_dir {
                    if opts.recursive && !is_reparse && depth < MAX_DEPTH && !is_vaccine_dir(&full) {
                        stack.push((full, depth + 1));
                    }
                } else if !is_reparse {
                    let lower = name.to_ascii_lowercase();
                    if is_pe_extension(&lower) || strip_pe_dat_suffix(&full).is_some() {
                        scanned_files += 1;
                        if scanned_files == 1 || (scanned_files & 0x1F) == 0 {
                            emit(ScanEvent::Progress {
                                scanned_files,
                                current_path: full.clone(),
                            });
                        }
                        inspect_single_file(&full, &self_exe_lower, opts, &mut emit);
                    }
                }
            }
            if unsafe { FindNextFileW(h, &mut fd) } == 0 {
                break;
            }
        }
        unsafe { FindClose(h) };
    }

    Ok(scanned_files)
}

fn write_reader_to_file<R: ReadAt + ?Sized>(reader: &R, dst_path: &str) -> Result<[u8; 20], String> {
    let w = to_wide_long_path(dst_path);
    let h = unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_WRITE,
            0,
            null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(format!("Cannot create temp file '{}' (err {})", dst_path, unsafe {
            GetLastError()
        }));
    }

    let total = reader.size();
    let mut off = 0u64;
    let mut buf = vec![0u8; 65536];
    let mut hasher = Sha1::new();
    let mut res = Ok(());

    while off < total {
        let want = (total - off).min(buf.len() as u64) as usize;
        match reader.read_at(off, &mut buf[..want]) {
            Ok(0) => {
                res = Err(String::from("Unexpected EOF while streaming clean file"));
                break;
            }
            Ok(got) => {
                hasher.update(&buf[..got]);
                let mut written = 0u32;
                if unsafe {
                    WriteFile(
                        h,
                        buf.as_ptr() as *const c_void,
                        got as u32,
                        &mut written,
                        null_mut(),
                    )
                } == 0
                    || written as usize != got
                {
                    res = Err(format!("WriteFile failed (err {})", unsafe { GetLastError() }));
                    break;
                }
                off += got as u64;
            }
            Err(_) => {
                res = Err(String::from("Read error while streaming clean file"));
                break;
            }
        }
    }

    unsafe {
        FlushFileBuffers(h);
        CloseHandle(h);
    }

    if let Err(e) = res {
        delete_file_win32(dst_path);
        return Err(e);
    }
    Ok(hasher.finalize())
}

/// Safely disinfects, restores, or quarantines a single finding with cryptographic read-back verification.
pub fn disinfect_finding(finding: &mut ScanFinding, opts: ScanOptions) -> Result<String, String> {
    match finding.kind {
        ThreatKind::RepairableSurgical => {
            let reader = WinFileReader::open(&finding.path)?;
            let FloxifVerdict::RepairableFloxif(_) = inspect_pe_for_floxif(&reader) else {
                finding.status = FindingStatus::Skipped;
                return Ok(format!("[SKIP] Already clean or changed: {}", finding.path));
            };
            let Ok(plan) = plan_floxif_surgical_repair(&reader) else {
                return Err(format!("Surgical repair plan no longer valid for {}", finding.path));
            };

            let tmp_path = format!("{}.wrst_clean.tmp", finding.path);
            let view = PatchedFloxifView::new(&reader, plan.orig_file_size, &plan.patches);
            let clean_sha1 = write_reader_to_file(&view, &tmp_path)?;
            drop(reader);

            // Verify temp clean binary BEFORE touching the original!
            {
                let verify_r = WinFileReader::open(&tmp_path)?;
                if inspect_pe_for_floxif(&verify_r) != FloxifVerdict::Clean {
                    drop(verify_r);
                    delete_file_win32(&tmp_path);
                    return Err(format!("Post-repair verification failed for {}", finding.path));
                }
                if plan.authenticode_verified
                    && check_authenticode(&verify_r, 64 * 1024 * 1024) != SignatureStatus::Intact
                {
                    drop(verify_r);
                    delete_file_win32(&tmp_path);
                    return Err(format!(
                        "Post-repair Authenticode check failed for {}",
                        finding.path
                    ));
                }
            }

            // Unlock original & replace atomically
            take_ownership_and_unlock(&finding.path);
            let tmp_w = to_wide_long_path(&tmp_path);
            let dst_w = to_wide_long_path(&finding.path);
            if unsafe { MoveFileExW(tmp_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) }
                == 0
            {
                let err = unsafe { GetLastError() };
                delete_file_win32(&tmp_path);
                return Err(format!(
                    "File is locked/in-use (err {}). Close the app or use offline WinRestore USB: {}",
                    err, finding.path
                ));
            }
            unsafe { SetFileAttributesW(dst_w.as_ptr(), FILE_ATTRIBUTE_NORMAL) };

            // Read-back SHA-1 verification
            let rb_reader = WinFileReader::open(&finding.path)?;
            let rb_sha1 = sha1_of_reader(&rb_reader)?;
            if rb_sha1 != clean_sha1 {
                return Err(format!("On-disk SHA-1 mismatch after repair: {}", finding.path));
            }

            // Remove redundant matching .dat if verified identical
            let mut dat_note = String::new();
            if let Some(ref dat_p) = finding.paired_dat_path {
                if let Some(dat_sha1) = check_clean_dat_file(dat_p) {
                    if dat_sha1 == clean_sha1 {
                        take_ownership_and_unlock(dat_p);
                        delete_file_win32(dat_p);
                        dat_note = String::from(" + removed matching .dat");
                    }
                }
            }

            finding.status = FindingStatus::Repaired;
            finding.detail_note = format!("SHA-1 {}", &sha1_hex(&clean_sha1)[..16]);
            Ok(format!(
                "[REPAIRED] {} ({} bytes, SHA-1 {}...{})",
                finding.path,
                plan.orig_file_size,
                &sha1_hex(&clean_sha1)[..16],
                dat_note
            ))
        }
        ThreatKind::RestoreFromDatBackup => {
            let Some(ref dat_path) = finding.paired_dat_path else {
                return Err(String::from("Missing paired .dat backup path"));
            };
            let Some(expected_sha1) = check_clean_dat_file(dat_path) else {
                return Err(format!("Backup '{}' is no longer clean/valid", dat_path));
            };
            take_ownership_and_unlock(&finding.path);
            take_ownership_and_unlock(dat_path);
            let src_w = to_wide_long_path(dat_path);
            let dst_w = to_wide_long_path(&finding.path);
            if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) }
                == 0
            {
                return Err(format!(
                    "Cannot replace locked '{}' (err {})",
                    finding.path,
                    unsafe { GetLastError() }
                ));
            }
            unsafe { SetFileAttributesW(dst_w.as_ptr(), FILE_ATTRIBUTE_NORMAL) };
            let rb_reader = WinFileReader::open(&finding.path)?;
            if sha1_of_reader(&rb_reader)? != expected_sha1 {
                return Err(format!("SHA-1 mismatch after .dat restore: {}", finding.path));
            }
            finding.status = FindingStatus::Restored;
            finding.detail_note = format!("SHA-1 {}", &sha1_hex(&expected_sha1)[..16]);
            Ok(format!(
                "[RESTORED] {} from clean .dat (SHA-1 {}...)",
                finding.path,
                &sha1_hex(&expected_sha1)[..16]
            ))
        }
        ThreatKind::OrphanCleanBackup => {
            let Some(ref base_path) = finding.paired_dat_path else {
                return Err(String::from("Missing target restore path"));
            };
            if check_clean_dat_file(&finding.path).is_none() {
                return Err(format!("Orphan backup '{}' is not clean", finding.path));
            }
            take_ownership_and_unlock(&finding.path);
            let src_w = to_wide_long_path(&finding.path);
            let dst_w = to_wide_long_path(base_path);
            if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) } == 0 {
                return Err(format!(
                    "Cannot rename '{}' -> '{}' (err {})",
                    finding.path,
                    base_path,
                    unsafe { GetLastError() }
                ));
            }
            unsafe { SetFileAttributesW(dst_w.as_ptr(), FILE_ATTRIBUTE_NORMAL) };
            finding.status = FindingStatus::Restored;
            Ok(format!("[RESTORED] Renamed clean backup '{}' -> '{}'", finding.path, base_path))
        }
        ThreatKind::RedundantCleanDat => {
            let Some(ref base_path) = finding.paired_dat_path else {
                return Err(String::from("Missing paired host path"));
            };
            let Some(dat_h) = check_clean_dat_file(&finding.path) else {
                finding.status = FindingStatus::Skipped;
                return Ok(format!("[SKIP] Not clean: {}", finding.path));
            };
            let base_r = WinFileReader::open(base_path)?;
            if inspect_pe_for_floxif(&base_r) != FloxifVerdict::Clean
                || sha1_of_reader(&base_r)? != dat_h
            {
                finding.status = FindingStatus::Skipped;
                return Ok(format!("[SKIP] Host no longer matches .dat: {}", finding.path));
            }
            drop(base_r);
            take_ownership_and_unlock(&finding.path);
            delete_file_win32(&finding.path);
            finding.status = FindingStatus::CleanedDat;
            Ok(format!("[CLEANED] Removed redundant matching .dat: {}", finding.path))
        }
        ThreatKind::CompanionMalwareDll | ThreatKind::ConfirmedInfected | ThreatKind::HeuristicDll => {
            if !opts.quarantine_unrepairable {
                finding.status = FindingStatus::Skipped;
                return Ok(format!(
                    "[SKIP] Quarantine unchecked for: {}",
                    finding.path
                ));
            }
            take_ownership_and_unlock(&finding.path);
            let quar = format!("{}.infected", finding.path);
            take_ownership_and_unlock(&quar);
            delete_file_win32(&quar);

            let src_w = to_wide_long_path(&finding.path);
            let dst_w = to_wide_long_path(&quar);
            if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) }
                == 0
            {
                return Err(format!(
                    "Cannot quarantine '{}' (err {}). Use offline WinRestore USB.",
                    finding.path,
                    unsafe { GetLastError() }
                ));
            }

            // Disarm MZ header -> 'XX' so the quarantined file can never execute
            let h = unsafe {
                CreateFileW(
                    dst_w.as_ptr(),
                    GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                )
            };
            let note = if h != INVALID_HANDLE_VALUE {
                let xx = [b'X', b'X'];
                let mut wr = 0u32;
                unsafe {
                    WriteFile(h, xx.as_ptr() as *const c_void, 2, &mut wr, null_mut());
                    FlushFileBuffers(h);
                    CloseHandle(h);
                }
                "MZ disarmed"
            } else {
                // Currently mapped in memory — schedule kernel deletion on next reboot
                unsafe {
                    MoveFileExW(dst_w.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT);
                }
                "locked in RAM; delete scheduled on reboot"
            };

            finding.status = FindingStatus::Quarantined;
            finding.detail_note = String::from(note);
            Ok(format!("[QUARANTINED] {} -> {} ({})", finding.path, quar, note))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn build_synthetic_pe32(text_len: usize) -> Vec<u8> {
        let mut pe = vec![0u8; 0x400 + text_len];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes()); // i386
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes()); // opt hdr size
        let opt = 0x98;
        pe[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32
        pe[opt + 16..opt + 20].copy_from_slice(&0x1020u32.to_le_bytes()); // EP RVA
        pe[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // BaseReloc DD[5] at opt + 96 + 5*8 = opt + 136
        pe[opt + 136..opt + 140].copy_from_slice(&0x5000u32.to_le_bytes());
        pe[opt + 140..opt + 144].copy_from_slice(&0x0120u32.to_le_bytes());
        // Section header .text at 0x178
        let sh = opt + 0xE0;
        pe[sh..sh + 5].copy_from_slice(b".text");
        pe[sh + 8..sh + 12].copy_from_slice(&(text_len as u32).to_le_bytes());
        pe[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sh + 16..sh + 20].copy_from_slice(&(text_len as u32).to_le_bytes());
        pe[sh + 20..sh + 24].copy_from_slice(&0x400u32.to_le_bytes());
        for i in 0..text_len {
            pe[0x400 + i] = ((i * 37 + 13) & 0xFF) as u8;
        }
        pe
    }

    fn infect_pe32_floxif_h(orig: &[u8]) -> Vec<u8> {
        let mut inf = orig.to_vec();
        let orig_size = orig.len() as u32;
        let code_raw = 0x500usize;
        let code_len = 0x400usize;
        let ep_off = 0x420usize;

        let saved_code = orig[code_raw..code_raw + code_len].to_vec();
        let saved_ep5 = orig[ep_off..ep_off + 5].to_vec();

        // Zero BaseReloc DD[5], patch EP with E9 JMP, overwrite code_raw with stub
        inf[0x98 + 136..0x98 + 144].fill(0);
        inf[ep_off] = 0xE9;
        let rel = (code_raw as i32) - ((ep_off + 5) as i32);
        inf[ep_off + 1..ep_off + 5].copy_from_slice(&rel.to_le_bytes());
        inf[code_raw..code_raw + code_len].fill(0x90);

        // Synthetic embedded symsrv.dll (valid MZ+PE header, realistic >= 4 KiB DLL size)
        let mut fake_dll = vec![0u8; 4096];
        fake_dll[0..2].copy_from_slice(b"MZ");
        fake_dll[60..64].copy_from_slice(&0x80u32.to_le_bytes());
        fake_dll[0x80..0x84].copy_from_slice(b"PE\0\0");

        inf.extend_from_slice(&(fake_dll.len() as u32).to_le_bytes());
        for b in &fake_dll {
            inf.push(b ^ 0xC5);
        }
        inf.extend_from_slice(&(code_len as u32).to_le_bytes());
        for b in &saved_code {
            inf.push(b ^ 0xC5);
        }
        for b in &saved_ep5 {
            inf.push(b ^ 0xD6);
        }
        let footer = [
            0x5000u32.wrapping_add(0x3A),
            0x0120u32.wrapping_add(0x3A),
            (ep_off as u32).wrapping_add(0x3A),
            (code_raw as u32).wrapping_add(0x3A),
            (0x1000u32 + (code_raw - 0x400) as u32).wrapping_add(0x3A),
            orig_size.wrapping_add(0x3A),
        ];
        for v in footer {
            inf.extend_from_slice(&v.to_le_bytes());
        }
        inf
    }

    fn build_companion_floodfix_dll() -> Vec<u8> {
        let mut dll = build_synthetic_pe32(0x1000);
        // Point Export Directory DD[0] to RVA 0x1100 (file off 0x500)
        dll[0x98 + 96..0x98 + 100].copy_from_slice(&0x1100u32.to_le_bytes());
        dll[0x98 + 100..0x98 + 104].copy_from_slice(&0x100u32.to_le_bytes());
        let exp = 0x500;
        dll[exp + 24..exp + 28].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames = 1
        dll[exp + 32..exp + 36].copy_from_slice(&0x1140u32.to_le_bytes()); // AddressOfNames RVA
        dll[0x540..0x544].copy_from_slice(&0x1150u32.to_le_bytes()); // Name RVA
        dll[0x550..0x559].copy_from_slice(b"FloodFix\0");
        dll
    }

    #[test]
    fn scans_and_surgically_disinfects_folder_end_to_end() {
        let dir = std::env::temp_dir().join("winrestore_scanner_e2e_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let clean_pe = build_synthetic_pe32(0x1200);
        let infected_pe = infect_pe32_floxif_h(&clean_pe);
        let companion_dll = build_companion_floodfix_dll();

        let app_exe = dir.join("app.exe");
        let app_dat = dir.join("app.exe.dat");
        let bad_dll = dir.join("drop.dll");

        fs::write(&app_exe, &infected_pe).unwrap();
        fs::write(&app_dat, &clean_pe).unwrap();
        fs::write(&bad_dll, &companion_dll).unwrap();

        let opts = ScanOptions {
            recursive: true,
            include_heuristics: false,
            quarantine_unrepairable: true,
        };
        let cancel = AtomicBool::new(false);
        let mut findings = Vec::new();
        let scanned = scan_target(dir.to_str().unwrap(), opts, &cancel, |ev| {
            if let ScanEvent::Finding(f) = ev {
                findings.push(f);
            }
        })
        .unwrap();
        assert!(scanned >= 2);
        assert_eq!(findings.len(), 2, "expected app.exe + drop.dll findings");

        for f in &mut findings {
            disinfect_finding(f, opts).unwrap();
        }

        // app.exe must match clean_pe bit-for-bit, and redundant app.exe.dat must be removed!
        assert_eq!(fs::read(&app_exe).unwrap(), clean_pe);
        assert!(!app_dat.exists(), "matching .exe.dat should be removed after verified repair");

        // drop.dll must be moved to drop.dll.infected with MZ disarmed to 'XX'!
        assert!(!bad_dll.exists());
        let quar_bytes = fs::read(dir.join("drop.dll.infected")).unwrap();
        assert_eq!(&quar_bytes[0..2], b"XX");

        let _ = fs::remove_dir_all(&dir);
    }
}
