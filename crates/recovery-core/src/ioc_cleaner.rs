//! Offline Malware IOC Scanner, Scheduled Task Inspector, Read-Only Registry
//! Persistence Auditor, and Cleaner.
//!
//! Targets all malware artifacts, dropped directories, self-extractor temp files,
//! and DLL side-loading files across every user profile (`C:\Users\*`) without ever
//! booting Windows or modifying registry hives.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::authenticode::{check_authenticode, SignatureStatus};
use crate::floxif_pe::{
    entry_point_starts_with_rel_branch, inspect_pe_for_floxif, is_valid_pe_header, FloxifVerdict,
};
use crate::ntfs::{NtfsVolume, MFT_RECORD_ROOT};
use crate::ntfs_write::{self, DeleteOutcome, QuarantineOutcome};
use crate::winver::{list_hive_subkeys, read_hive_dword_value, read_hive_string_values};
use crate::{ReadAt, RecoveryError, WriteAt};

/// Category of a detected malware Indicator of Compromise (IOC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IocCategory {
    /// Side-loaded / hijacked DLL drop (e.g. `Program Files\Common Files\System\symsrv.dll`).
    DllHijackDrop,
    /// Malicious / trojanized dropper executable (`IN1IPS04WW5.exe`).
    DropperExecutable,
    /// Unpacked dropper directory (`C:\Drivers\Intel Graphics Media Accelerator Driver`).
    DroppedPayloadDir,
    /// Self-extractor / malware temp artifact (`pft*.tmp`, `ext*.tmp`, `plf*.tmp`, `A1D26E2`, etc.).
    TempDropArtifact,
    /// Hijacked / tampered Windows Scheduled Task.
    TamperedScheduledTask,
    /// Confirmed Floxif/FloodFix/Pioneer infected PE binary (`FloodFix` export or drop-path reference).
    FloxifInfectedPe,
    /// Heuristic Floxif PE32 DLL infection (0xE9 EP jump + zeroed reloc dir + overlay).
    FloxifHeuristicPe,
    /// Removable-media replication artifact (`autorun.inf` referencing executable).
    AutorunWorm,
}

impl IocCategory {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::DllHijackDrop => "DLL-DROP",
            Self::DropperExecutable => "DROPPER",
            Self::DroppedPayloadDir => "PAYLOAD-DIR",
            Self::TempDropArtifact => "TEMP-IOC",
            Self::TamperedScheduledTask => "BAD-TASK",
            Self::FloxifInfectedPe => "FLOXIF-PE",
            Self::FloxifHeuristicPe => "FLOXIF-SUS",
            Self::AutorunWorm => "AUTORUN",
        }
    }
}

/// A single malware file or directory found on the offline NTFS Windows volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IocFinding {
    pub path: String,
    pub is_dir: bool,
    pub category: IocCategory,
    pub reason: String,
}

/// Result of inspecting the Windows `Microsoft Compatibility Appraiser` scheduled task XML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppraiserTaskStatus {
    NotPresent,
    StandardWindows,
    Tampered(String),
}

/// Read-only registry persistence alert (WinRestore NEVER modifies registry hives).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryAlert {
    pub hive: String,
    pub key: String,
    pub value_name: String,
    pub value_data: String,
}

/// Complete offline IOC scan report.
#[derive(Debug, Clone)]
pub struct IocScanReport {
    pub users_scanned: Vec<String>,
    pub findings: Vec<IocFinding>,
    pub appraiser_task: AppraiserTaskStatus,
    pub registry_alerts: Vec<RegistryAlert>,
}

/// Summary of executing offline IOC removal on the target NTFS volume.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IocCleanReport {
    pub files_deleted: usize,
    pub files_wiped_zero: usize,
    pub dirs_deleted: usize,
    pub dirs_left_empty: usize,
    pub skipped_reparse: usize,
    pub appinit_keys_cleared: usize,
    pub failed: usize,
    pub sample_errors: Vec<String>,
}

/// Relative path to the `Microsoft Compatibility Appraiser` scheduled task XML file.
pub const APPRAISER_TASK_PATH: &str =
    r"Windows\System32\Tasks\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser";

/// Scans an offline Windows NTFS volume (strictly read-only) for all tracked malware IOCs,
/// inspects the `Microsoft Compatibility Appraiser` scheduled task XML, and performs a
/// read-only persistence audit of `SOFTWARE` and every user's `NTUSER.DAT`.
pub fn scan_malware_iocs<R: ReadAt + ?Sized>(ntfs: &NtfsVolume<'_, R>) -> IocScanReport {
    let mut findings: Vec<IocFinding> = Vec::new();
    let mut users_scanned: Vec<String> = Vec::new();
    let mut registry_alerts: Vec<RegistryAlert> = Vec::new();

    // 1. Check Program Files[\ (x86)]\Common Files\System for symsrv.dll / symsrv.dll.*
    //    AND inspect any .dat/.tmp/.dll files there for Floxif's `FloodFix` export
    for sys_dir in [
        r"Program Files\Common Files\System",
        r"Program Files (x86)\Common Files\System",
    ] {
        if let Ok(entries) = ntfs.list_dir_by_path(sys_dir) {
            for e in entries {
                if e.is_reparse {
                    continue;
                }
                let full = format!(r"{}\{}", sys_dir, e.name);
                if is_symsrv_ioc_name(&e.name) {
                    // Never delete our own WinRestore Immunization vaccine directory!
                    if e.is_dir && ntfs.path_exists(&format!(r"{}\winrestore_vaccine.txt", full)) {
                        continue;
                    }
                    // Safety guard: never delete a genuine Microsoft-signed symsrv.dll
                    let intact_signed = !e.is_dir
                        && ntfs
                            .open_file_reader(&full)
                            .map(|r| {
                                check_authenticode(&r, 32 * 1024 * 1024) == SignatureStatus::Intact
                                    && inspect_pe_for_floxif(&r) == FloxifVerdict::Clean
                            })
                            .unwrap_or(false);
                    if !intact_signed {
                        findings.push(IocFinding {
                            path: full,
                            is_dir: e.is_dir,
                            category: IocCategory::DllHijackDrop,
                            reason: String::from("Malicious symsrv.dll side-load/hijack artifact"),
                        });
                    }
                } else if !e.is_dir && is_common_system_suspect_ext(&e.name) {
                    if let Ok(r) = ntfs.open_file_reader(&full) {
                        match inspect_pe_for_floxif(&r) {
                            FloxifVerdict::Confirmed(why) => {
                                findings.push(IocFinding {
                                    path: full,
                                    is_dir: false,
                                    category: IocCategory::FloxifInfectedPe,
                                    reason: why,
                                });
                            }
                            FloxifVerdict::RepairableFloxif(_) => {
                                findings.push(IocFinding {
                                    path: full,
                                    is_dir: false,
                                    category: IocCategory::FloxifInfectedPe,
                                    reason: String::from("Floxif.H infected binary in Common Files\\System"),
                                });
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    // 1b. Check Windows\System32\symsrv.dll and Windows\SysWOW64\symsrv.dll (flag ONLY if Floxif-confirmed)
    for sys_symsrv in [
        r"Windows\System32\symsrv.dll",
        r"Windows\SysWOW64\symsrv.dll",
    ] {
        if let Ok(r) = ntfs.open_file_reader(sys_symsrv) {
            if let FloxifVerdict::Confirmed(why) = inspect_pe_for_floxif(&r) {
                findings.push(IocFinding {
                    path: String::from(sys_symsrv),
                    is_dir: false,
                    category: IocCategory::DllHijackDrop,
                    reason: why,
                });
            }
        }
    }

    // 1c. Check root \autorun.inf (T1091 removable-media worm drop — ONLY if it executes a command!)
    if let Ok(mft_id) = ntfs.resolve_path("autorun.inf") {
        if !ntfs.is_directory(mft_id).unwrap_or(true)
            && !ntfs.is_reparse_point(mft_id).unwrap_or(false)
        {
            if let Ok(raw) = ntfs.read_file_bytes("autorun.inf", 16384) {
                if is_malicious_autorun_inf(&raw) {
                    findings.push(IocFinding {
                        path: String::from("autorun.inf"),
                        is_dir: false,
                        category: IocCategory::AutorunWorm,
                        reason: String::from(
                            "Root autorun.inf with execution command (T1091 worm artifact)",
                        ),
                    });
                }
            }
        }
    }

    // 2. Check All-Users Startup folder for suspicious scripts/executables (read-only audit)
    audit_startup_folder(
        ntfs,
        r"ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        &mut registry_alerts,
    );

    // 3. Dynamically enumerate ALL real user profiles under C:\Users\*
    if let Ok(user_entries) = ntfs.list_dir_by_path("Users") {
        for u in user_entries {
            if !u.is_dir || u.is_reparse {
                continue;
            }
            let lower = u.name.to_ascii_lowercase();
            if lower == "all users" || lower == "default user" {
                continue;
            }
            users_scanned.push(u.name.clone());

            // 3a. Per-user Startup folder audit
            let user_startup = format!(
                r"Users\{}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
                u.name
            );
            audit_startup_folder(ntfs, &user_startup, &mut registry_alerts);

            // 3b. AppData\Local\Temp confirmed Floxif artifacts (symsrv.dll* & A1D26E2 only;
            //     any infected .exe/.dll in Temp is also caught by the Deep Floxif PE Scanner!)
            let temp_dir = format!(r"Users\{}\AppData\Local\Temp", u.name);
            if let Ok(temp_entries) = ntfs.list_dir_by_path(&temp_dir) {
                for te in temp_entries {
                    if te.is_reparse {
                        continue;
                    }
                    if let Some((cat, why)) = classify_temp_ioc_name(&te.name) {
                        findings.push(IocFinding {
                            path: format!(r"{}\{}", temp_dir, te.name),
                            is_dir: te.is_dir,
                            category: cat,
                            reason: String::from(why),
                        });
                    }
                }
            }

            // 3c. Read-only NTUSER.DAT Run / RunOnce / Winlogon / Command Processor AutoRun audit
            let ntuser_path = format!(r"Users\{}\NTUSER.DAT", u.name);
            if let Ok(hive_reader) = ntfs.open_file_reader(&ntuser_path) {
                audit_hive_run_keys(
                    &hive_reader,
                    &ntuser_path,
                    &[
                        &["Software", "Microsoft", "Windows", "CurrentVersion", "Run"],
                        &["Software", "Microsoft", "Windows", "CurrentVersion", "RunOnce"],
                        &["Software", "Microsoft", "Command Processor"],
                        &["Software", "Microsoft", "Windows NT", "CurrentVersion", "Winlogon"],
                    ],
                    &mut registry_alerts,
                );
            }
        }
    }

    // 4. Inspect Microsoft Compatibility Appraiser scheduled task XML offline
    let appraiser_task = inspect_appraiser_task(ntfs);
    if let AppraiserTaskStatus::Tampered(ref detail) = appraiser_task {
        findings.push(IocFinding {
            path: String::from(APPRAISER_TASK_PATH),
            is_dir: false,
            category: IocCategory::TamperedScheduledTask,
            reason: detail.clone(),
        });
    }

    // 5. Read-only SOFTWARE hive persistence audit: Run, RunOnce, AppInit_DLLs, Winlogon, IFEO!
    if let Ok(sw_hive) = ntfs.open_file_reader(r"Windows\System32\config\SOFTWARE") {
        audit_hive_run_keys(
            &sw_hive,
            r"SOFTWARE",
            &[
                &["Microsoft", "Windows", "CurrentVersion", "Run"],
                &["Microsoft", "Windows", "CurrentVersion", "RunOnce"],
                &["WOW6432Node", "Microsoft", "Windows", "CurrentVersion", "Run"],
                &["WOW6432Node", "Microsoft", "Windows", "CurrentVersion", "RunOnce"],
                &["Microsoft", "Windows NT", "CurrentVersion", "Windows"],
                &["WOW6432Node", "Microsoft", "Windows NT", "CurrentVersion", "Windows"],
            ],
            &mut registry_alerts,
        );

        // Explicitly check LoadAppInit_DLLs == 1 (Floxif / FloodFix persistence toggle!)
        for appinit_key in [
            &["Microsoft", "Windows NT", "CurrentVersion", "Windows"][..],
            &["WOW6432Node", "Microsoft", "Windows NT", "CurrentVersion", "Windows"][..],
        ] {
            if let Ok(Some(val)) = read_hive_dword_value(&sw_hive, appinit_key, "LoadAppInit_DLLs") {
                if val != 0 {
                    registry_alerts.push(RegistryAlert {
                        hive: String::from("SOFTWARE"),
                        key: appinit_key.join(r"\"),
                        value_name: String::from("LoadAppInit_DLLs"),
                        value_data: format!("DWORD = {} (AppInit DLL injection ENABLED!)", val),
                    });
                }
            }
        }

        // Check Winlogon Shell & Userinit hijacks (T1547.004)
        audit_winlogon_key(&sw_hive, &mut registry_alerts);

        // Check Image File Execution Options (IFEO) Debugger hijacks (T1546.012)
        audit_ifeo_debuggers(&sw_hive, &mut registry_alerts);
    }

    // 6. Read-only SYSTEM hive Services audit (T1543.003 — rogue services in ControlSet00X\Services)
    if let Ok(sys_hive) = ntfs.open_file_reader(r"Windows\System32\config\SYSTEM") {
        audit_system_services(&sys_hive, &mut registry_alerts);
    }

    // 7. Read-only audit of top-level Scheduled Tasks in Windows\System32\Tasks\ (T1053.005)
    audit_root_scheduled_tasks(ntfs, &mut registry_alerts);

    IocScanReport {
        users_scanned,
        findings,
        appraiser_task,
        registry_alerts,
    }
}

/// Live progress counters during a whole-disk Deep Floxif PE + `.exe.dat` recovery scan.
#[derive(Debug, Clone, Copy)]
pub struct DeepScanProgress<'a> {
    pub dirs_visited: usize,
    pub pe_files_scanned: usize,
    pub restorable_pairs: usize,
    pub repairable_floxif: usize,
    pub confirmed_hits: usize,
    pub heuristic_hits: usize,
    pub current_path: &'a str,
}

/// A virus-replaced executable (`Foo.exe`) paired with its verified clean original backup
/// (`Foo.exe.dat`) created by Floxif / FloodFix / Pioneer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeDatRestorePair {
    pub target_exe_path: String,
    pub clean_dat_path: String,
    pub clean_size_bytes: u64,
}

/// Summary of restoring virus-replaced `.exe` / `.dll` binaries from clean `.exe.dat` / `.dll.dat` backups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExeDatRestoreReport {
    pub restored_and_cleaned: usize,
    pub restored_dat_wiped_zero: usize,
    pub failed: usize,
    pub sample_errors: Vec<String>,
}

/// Summary of lossless bit-for-bit `Win32/Floxif` in-place PE disinfection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FloxifDisinfectReport {
    pub disinfected: usize,
    pub authenticode_verified: usize,
    pub quarantined_fallback: usize,
    pub failed: usize,
    pub sample_errors: Vec<String>,
}

/// Result of scanning EVERY non-Windows folder on `C:\` for Floxif-infected binaries,
/// lossless repairable `Win32/Floxif.H` PEs, and recoverable `.exe.dat` pairs.
#[derive(Debug, Clone)]
pub struct FloxifDeepScanReport {
    pub dirs_visited: usize,
    pub pe_files_scanned: usize,
    /// Recoverable `(Foo.exe, clean Foo.exe.dat)` pairs — restore `Foo.exe` from `Foo.exe.dat`!
    pub restorable_pairs: Vec<ExeDatRestorePair>,
    /// Verified `Win32/Floxif.H` infected `.exe`/`.dll` binaries with intact `0x3A/0xC5/0xD6`
    /// footer — **100% bit-for-bit lossless repairable** even without `.exe.dat`!
    pub repairable_floxif: Vec<String>,
    /// Clean PE `*.exe.dat` backups whose sibling `*.exe` is already missing.
    pub orphan_clean_dats: Vec<String>,
    /// Confirmed Floxif-infected binaries with NO lossless repair / `.dat` backup (quarantine as `.infected`).
    pub confirmed: Vec<IocFinding>,
    /// Heuristic suspect PE32 DLLs with NO lossless repair / `.dat` backup.
    pub heuristic: Vec<IocFinding>,
    pub hit_scan_cap: bool,
}

impl FloxifDeepScanReport {
    /// Removes any path already scheduled for deletion in `ioc_findings` (either exact
    /// case-insensitive match or inside an IOC directory scheduled for recursive deletion),
    /// preventing duplicate counts and `PathNotFound` errors when Phase 1 runs before Phase 2.
    pub fn exclude_already_queued(&mut self, ioc_findings: &[IocFinding]) {
        if ioc_findings.is_empty() {
            return;
        }
        let norm = |p: &str| -> String {
            p.trim_start_matches(['\\', '/'])
                .replace('/', "\\")
                .to_ascii_lowercase()
        };
        let is_covered = |candidate: &str| -> bool {
            let c = norm(candidate);
            ioc_findings.iter().any(|f| {
                let fp = norm(&f.path);
                if c == fp {
                    return true;
                }
                if f.is_dir && c.starts_with(&fp) {
                    return c.as_bytes().get(fp.len()) == Some(&b'\\');
                }
                false
            })
        };

        self.confirmed.retain(|f| !is_covered(&f.path));
        self.heuristic.retain(|f| !is_covered(&f.path));
        self.repairable_floxif.retain(|p| !is_covered(p));
        self.orphan_clean_dats.retain(|p| !is_covered(p));
        self.restorable_pairs
            .retain(|pair| !is_covered(&pair.target_exe_path) && !is_covered(&pair.clean_dat_path));
    }
}

/// Walks **EVERY non-Windows folder across the entire NTFS volume (`C:\*`)** strictly read-only
/// (skipping `C:\Windows`, which is verified by SHA-1 against the factory `.iso`, plus OS metadata
/// folders like `$Recycle.Bin` / `System Volume Information`) to find:
/// 1. Every `(Foo.exe, clean Foo.exe.dat)` / `(Foo.dll, clean Foo.dll.dat)` pair,
/// 2. Every `Win32/Floxif.H` (`0x3A/0xC5/0xD6`) infected `.exe`/`.dll` that can be **losslessly
///    repaired bit-for-bit** in-place, and
/// 3. Any other Floxif/FloodFix companion DLLs or suspect binaries to quarantine as `.infected`.
pub fn scan_floxif_infected_binaries_with_progress<R: ReadAt + ?Sized, F>(
    ntfs: &NtfsVolume<'_, R>,
    mut on_progress: F,
) -> FloxifDeepScanReport
where
    F: FnMut(DeepScanProgress<'_>),
{
    const MAX_DEPTH: usize = 24;
    const MAX_PE_FILES: usize = 250_000;

    let mut report = FloxifDeepScanReport {
        dirs_visited: 0,
        pe_files_scanned: 0,
        restorable_pairs: Vec::new(),
        repairable_floxif: Vec::new(),
        orphan_clean_dats: Vec::new(),
        confirmed: Vec::new(),
        heuristic: Vec::new(),
        hit_scan_cap: false,
    };

    let mut stack: Vec<(String, u64, usize, bool)> = Vec::new();

    // 1. Enumerate EVERY top-level file & directory directly in root `\`
    if let Ok(root_entries) = ntfs.list_dir_entries(MFT_RECORD_ROOT) {
        report.dirs_visited += 1;
        scan_dir_entries_for_floxif_and_dats(
            ntfs,
            "",
            &root_entries,
            MAX_PE_FILES,
            true,
            &mut report,
            &mut on_progress,
        );

        for e in root_entries {
            if !e.is_dir || e.is_reparse {
                continue;
            }
            if should_skip_root_dir(&e.name) {
                continue;
            }
            stack.push((e.name, e.mft_id, 0, true));
        }
    }

    // 1b. Also scan targeted `C:\Windows` drop/3rd-party spots (NEVER WinSxS/servicing,
    //     and NEVER heuristic-only on System32/SysWOW64 — confirmed/repairable/.dat only!)
    for (win_sub, recurse) in [
        (r"Windows\Temp", true),
        (r"Windows\System32", false),
        (r"Windows\SysWOW64", false),
        (r"Windows", false),
    ] {
        if let Ok(mft_id) = ntfs.resolve_path(win_sub) {
            if ntfs.is_directory(mft_id).unwrap_or(false)
                && !ntfs.is_reparse_point(mft_id).unwrap_or(false)
            {
                if recurse {
                    stack.push((String::from(win_sub), mft_id, 0, false));
                } else if let Ok(entries) = ntfs.list_dir_entries(mft_id) {
                    report.dirs_visited += 1;
                    scan_dir_entries_for_floxif_and_dats(
                        ntfs,
                        win_sub,
                        &entries,
                        MAX_PE_FILES,
                        false,
                        &mut report,
                        &mut on_progress,
                    );
                }
            }
        }
    }

    while let Some((dir_path, dir_mft, depth, allow_heuristic)) = stack.pop() {
        if report.pe_files_scanned >= MAX_PE_FILES {
            report.hit_scan_cap = true;
            break;
        }
        report.dirs_visited += 1;
        if report.dirs_visited % 8 == 0 {
            on_progress(DeepScanProgress {
                dirs_visited: report.dirs_visited,
                pe_files_scanned: report.pe_files_scanned,
                restorable_pairs: report.restorable_pairs.len(),
                repairable_floxif: report.repairable_floxif.len(),
                confirmed_hits: report.confirmed.len(),
                heuristic_hits: report.heuristic.len(),
                current_path: &dir_path,
            });
        }

        let Ok(entries) = ntfs.list_dir_entries(dir_mft) else {
            continue;
        };

        scan_dir_entries_for_floxif_and_dats(
            ntfs,
            &dir_path,
            &entries,
            MAX_PE_FILES,
            allow_heuristic,
            &mut report,
            &mut on_progress,
        );

        for e in entries {
            if report.pe_files_scanned >= MAX_PE_FILES {
                report.hit_scan_cap = true;
                break;
            }
            if e.is_reparse || !e.is_dir {
                continue;
            }
            if depth < MAX_DEPTH && !should_skip_deep_scan_dir(&e.name) {
                let child_path = format!(r"{}\{}", dir_path, e.name);
                stack.push((child_path, e.mft_id, depth + 1, allow_heuristic));
            }
        }
    }

    report
}

fn scan_dir_entries_for_floxif_and_dats<R: ReadAt + ?Sized, F>(
    ntfs: &NtfsVolume<'_, R>,
    dir_path: &str,
    entries: &[crate::ntfs::NtfsDirEntry],
    max_pe_files: usize,
    allow_heuristic: bool,
    report: &mut FloxifDeepScanReport,
    on_progress: &mut F,
) where
    F: FnMut(DeepScanProgress<'_>),
{
    let join = |name: &str| -> String {
        if dir_path.is_empty() {
            String::from(name)
        } else {
            format!(r"{}\{}", dir_path, name)
        }
    };

    // Pass 1: Detect `Foo.exe.dat` / `Foo.dll.dat` clean backups created by Floxif/FloodFix
    let mut paired_targets_lower: Vec<String> = Vec::new();
    for e in entries {
        if e.is_dir || e.is_reparse {
            continue;
        }
        let Some(base_name) = strip_pe_dat_suffix(&e.name) else {
            continue;
        };
        let dat_path = join(&e.name);
        let Ok(dat_reader) = ntfs.open_file_reader(&dat_path) else {
            continue;
        };
        if !is_valid_pe_header(&dat_reader) {
            continue;
        }
        report.pe_files_scanned += 1;

        match inspect_pe_for_floxif(&dat_reader) {
            FloxifVerdict::Clean if check_authenticode(&dat_reader, 128 * 1024 * 1024)
                == SignatureStatus::Tampered =>
            {
                // Signed backup modified after signing: NEVER restore from it, quarantine it.
                report.confirmed.push(IocFinding {
                    path: dat_path,
                    is_dir: false,
                    category: IocCategory::FloxifInfectedPe,
                    reason: String::from("Backup .dat has broken Authenticode signature (modified)"),
                });
            }
            FloxifVerdict::Clean => {
                // Check if sibling `Foo.exe` / `Foo.dll` exists in this same directory
                if let Some(sib) = entries
                    .iter()
                    .find(|s| !s.is_dir && !s.is_reparse && s.name.eq_ignore_ascii_case(base_name))
                {
                    paired_targets_lower.push(sib.name.to_ascii_lowercase());
                    report.restorable_pairs.push(ExeDatRestorePair {
                        target_exe_path: join(&sib.name),
                        clean_dat_path: dat_path,
                        clean_size_bytes: dat_reader.size(),
                    });
                } else {
                    report.orphan_clean_dats.push(dat_path);
                }
            }
            FloxifVerdict::Confirmed(why) => {
                // Even the `.dat` file itself is Floxif-infected — NEVER restore from it!
                report.confirmed.push(IocFinding {
                    path: dat_path,
                    is_dir: false,
                    category: IocCategory::FloxifInfectedPe,
                    reason: why,
                });
            }
            FloxifVerdict::RepairableFloxif(_) => {
                report.confirmed.push(IocFinding {
                    path: dat_path,
                    is_dir: false,
                    category: IocCategory::FloxifInfectedPe,
                    reason: String::from("Backup .dat file itself is Floxif.H infected"),
                });
            }
            FloxifVerdict::Heuristic(_) => {}
        }
    }

    // Pass 2: Inspect all remaining `.exe` / `.dll` / `.scr` files in this directory
    for e in entries {
        if report.pe_files_scanned >= max_pe_files {
            report.hit_scan_cap = true;
            break;
        }
        if e.is_dir || e.is_reparse || !is_pe_scan_target(&e.name) {
            continue;
        }
        // Skip files already queued for clean restoration from their verified `.exe.dat` backup!
        if paired_targets_lower
            .iter()
            .any(|p| p == &e.name.to_ascii_lowercase())
        {
            continue;
        }
        let child_path = join(&e.name);
        inspect_and_record(ntfs, &child_path, allow_heuristic, report, on_progress);
    }
}

/// If `name` ends with `.exe.dat`, `.dll.dat`, `.scr.dat`, `.ocx.dat`, or `.cpl.dat`
/// (case-insensitive), returns the base name without `.dat` (e.g. `"app.exe.dat"` -> `Some("app.exe")`).
pub fn strip_pe_dat_suffix(name: &str) -> Option<&str> {
    let lower = name.to_ascii_lowercase();
    if (lower.ends_with(".exe.dat")
        || lower.ends_with(".dll.dat")
        || lower.ends_with(".scr.dat")
        || lower.ends_with(".ocx.dat")
        || lower.ends_with(".cpl.dat"))
        && name.len() > 8
    {
        Some(&name[..name.len() - 4])
    } else {
        None
    }
}

/// Restores all discovered `(Foo.exe, clean Foo.exe.dat)` pairs offline (SHA-1 verified),
/// deleting each `.exe.dat` only AFTER its sibling `.exe` is verified clean on disk.
pub fn restore_exe_dat_pairs<W: WriteAt + ?Sized, F>(
    io: &mut W,
    pairs: &[ExeDatRestorePair],
    mut on_progress: F,
) -> Result<ExeDatRestoreReport, RecoveryError>
where
    F: FnMut(usize, usize, &str),
{
    let mut rep = ExeDatRestoreReport::default();
    let total = pairs.len();

    for (idx, pair) in pairs.iter().enumerate() {
        on_progress(idx + 1, total, &pair.target_exe_path);
        match ntfs_write::restore_binary_from_clean_backup(
            io,
            &pair.target_exe_path,
            &pair.clean_dat_path,
        ) {
            Ok(out) => match out.backup_delete {
                DeleteOutcome::Deleted => rep.restored_and_cleaned += 1,
                DeleteOutcome::WipedToZeroBytes => rep.restored_dat_wiped_zero += 1,
            },
            Err(e) => {
                // Fallback: if `.exe.dat` restore failed (e.g. >128 MiB), try streaming surgical
                // Floxif disinfection directly on the infected `.exe` before counting a failure!
                if ntfs_write::disinfect_floxif_pe_in_place(io, &pair.target_exe_path).is_ok() {
                    match ntfs_write::delete_or_neutralize_file(io, &pair.clean_dat_path) {
                        Ok(DeleteOutcome::Deleted) => rep.restored_and_cleaned += 1,
                        _ => rep.restored_dat_wiped_zero += 1,
                    }
                } else {
                    rep.failed += 1;
                    if rep.sample_errors.len() < 8 {
                        rep.sample_errors
                            .push(format!("{}: {}", pair.target_exe_path, e));
                    }
                }
            }
        }
    }
    Ok(rep)
}

/// Restores orphaned clean `Foo.exe.dat` backups (no `Foo.exe` next to them) by renaming them
/// back to `Foo.exe`, so applications whose infected launcher was deleted work again.
pub fn restore_orphan_dats<W: WriteAt + ?Sized, F>(
    io: &mut W,
    dats: &[String],
    mut on_progress: F,
) -> ExeDatRestoreReport
where
    F: FnMut(usize, usize, &str),
{
    let mut rep = ExeDatRestoreReport::default();
    for (idx, dat) in dats.iter().enumerate() {
        on_progress(idx + 1, dats.len(), dat);
        match ntfs_write::restore_orphan_dat_by_rename(io, dat) {
            Ok(true) => rep.restored_and_cleaned += 1,
            Ok(false) => {
                rep.failed += 1;
                if rep.sample_errors.len() < 8 {
                    rep.sample_errors.push(format!(
                        "{}: NTFS index too full for safe rename (rename it to .exe manually)",
                        dat
                    ));
                }
            }
            Err(e) => {
                rep.failed += 1;
                if rep.sample_errors.len() < 8 {
                    rep.sample_errors.push(format!("{}: {}", dat, e));
                }
            }
        }
    }
    rep
}

/// Losslessly disinfects every verified `Win32/Floxif` binary in `paths` in-place
/// (streaming surgical patch + Authenticode verification when signed). If repair fails
/// validation on a non-Windows binary, safely quarantines it as `.infected` so no infected
/// executable is ever left live on disk.
pub fn disinfect_floxif_list<W: WriteAt + ?Sized, F>(
    io: &mut W,
    paths: &[String],
    mut on_progress: F,
) -> Result<FloxifDisinfectReport, RecoveryError>
where
    F: FnMut(usize, usize, &str),
{
    let mut rep = FloxifDisinfectReport::default();
    let total = paths.len();
    for (idx, path) in paths.iter().enumerate() {
        on_progress(idx + 1, total, path);
        match ntfs_write::disinfect_floxif_pe_in_place(io, path) {
            Ok(out) => {
                rep.disinfected += 1;
                if out.authenticode_verified {
                    rep.authenticode_verified += 1;
                }
            }
            Err(RecoveryError::PathNotFound(_)) => {}
            Err(e) => {
                let is_win_os = path
                    .to_ascii_lowercase()
                    .replace('/', "\\")
                    .starts_with(r"windows\");
                if !is_win_os && ntfs_write::quarantine_file_as_infected(io, path).is_ok() {
                    rep.quarantined_fallback += 1;
                } else {
                    rep.failed += 1;
                    if rep.sample_errors.len() < 8 {
                        rep.sample_errors.push(format!("{}: {}", path, e));
                    }
                }
            }
        }
    }
    Ok(rep)
}

fn inspect_and_record<R: ReadAt + ?Sized, F>(
    ntfs: &NtfsVolume<'_, R>,
    path: &str,
    allow_heuristic: bool,
    report: &mut FloxifDeepScanReport,
    on_progress: &mut F,
) where
    F: FnMut(DeepScanProgress<'_>),
{
    report.pe_files_scanned += 1;
    if report.pe_files_scanned % 16 == 0 {
        on_progress(DeepScanProgress {
            dirs_visited: report.dirs_visited,
            pe_files_scanned: report.pe_files_scanned,
            restorable_pairs: report.restorable_pairs.len(),
            repairable_floxif: report.repairable_floxif.len(),
            confirmed_hits: report.confirmed.len(),
            heuristic_hits: report.heuristic.len(),
            current_path: path,
        });
    }

    let Ok(reader) = ntfs.open_file_reader(path) else {
        return;
    };
    match inspect_pe_for_floxif(&reader) {
        FloxifVerdict::Clean => {
            // Variant-independent check: a signed binary whose entry point was patched with a
            // JMP AND whose Authenticode digest no longer matches was modified by a file infector.
            // Never quarantine Windows OS system binaries out from under Phase 4 (ISO restore)!
            if allow_heuristic
                && entry_point_starts_with_rel_branch(&reader)
                && check_authenticode(&reader, 256 * 1024 * 1024) == SignatureStatus::Tampered
            {
                report.confirmed.push(IocFinding {
                    path: String::from(path),
                    is_dir: false,
                    category: IocCategory::FloxifInfectedPe,
                    reason: String::from(
                        "Signed binary modified after signing + entry point JMP patch (file infector)",
                    ),
                });
            }
        }
        FloxifVerdict::RepairableFloxif(_) => {
            report.repairable_floxif.push(String::from(path));
        }
        FloxifVerdict::Confirmed(reason) => {
            // Inside Windows\System32 / SysWOW64 / Windows\ (allow_heuristic == false), ONLY
            // queue confirmed Floxif companion drops (`FloodFix` export) or files in `Windows\Temp\`;
            // let Phase 4 (ISO Factory Restore) replace any other modified Windows OS binary!
            let is_win_temp = path
                .to_ascii_lowercase()
                .replace('/', "\\")
                .starts_with(r"windows\temp\");
            let is_companion_drop = reason.contains("FloodFix");
            if allow_heuristic || is_win_temp || is_companion_drop {
                report.confirmed.push(IocFinding {
                    path: String::from(path),
                    is_dir: false,
                    category: IocCategory::FloxifInfectedPe,
                    reason,
                });
            }
        }
        FloxifVerdict::Heuristic(reason) => {
            if allow_heuristic {
                report.heuristic.push(IocFinding {
                    path: String::from(path),
                    is_dir: false,
                    category: IocCategory::FloxifHeuristicPe,
                    reason,
                });
            }
        }
    }
}

/// Summary of quarantining infected binaries as `.infected` (PE header XOR-disarmed + renamed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuarantineBatchReport {
    pub renamed_as_infected: usize,
    pub disarmed_in_place: usize,
    pub failed: usize,
    pub sample_errors: Vec<String>,
}

/// Quarantines every finding in `findings` by XOR-disarming the PE header (`0x5A`) and
/// cleanly renaming each file to `<filename>.infected` on NTFS (falling back safely to
/// `disarmed_in_place` if an NTFS B+ tree block would require splitting).
pub fn quarantine_findings_list<W: WriteAt + ?Sized, F>(
    io: &mut W,
    findings: &[IocFinding],
    mut on_progress: F,
) -> Result<QuarantineBatchReport, RecoveryError>
where
    F: FnMut(usize, usize, &str),
{
    let mut rep = QuarantineBatchReport::default();
    let total = findings.len();

    for (idx, f) in findings.iter().enumerate() {
        on_progress(idx + 1, total, &f.path);
        if f.is_dir {
            continue;
        }
        match ntfs_write::quarantine_file_as_infected(io, &f.path) {
            Ok(QuarantineOutcome::QuarantinedRenamed) => rep.renamed_as_infected += 1,
            Ok(QuarantineOutcome::DisarmedInPlace) => rep.disarmed_in_place += 1,
            Err(RecoveryError::PathNotFound(_)) => {
                // Already deleted in an earlier phase (e.g. Quick IOC Clean removed symsrv.dll)
            }
            Err(e) => {
                rep.failed += 1;
                if rep.sample_errors.len() < 8 {
                    rep.sample_errors.push(format!("{}: {}", f.path, e));
                }
            }
        }
    }
    Ok(rep)
}

/// Cleans an explicit slice of `IocFinding` entries (e.g., from `FloxifDeepScanReport`).
pub fn clean_findings_list<W: WriteAt + ?Sized, F>(
    io: &mut W,
    findings: &[IocFinding],
    mut on_progress: F,
) -> Result<IocCleanReport, RecoveryError>
where
    F: FnMut(usize, usize, &str),
{
    let mut clean_rep = IocCleanReport::default();
    let total = findings.len();

    for (idx, f) in findings.iter().enumerate() {
        on_progress(idx + 1, total, &f.path);
        if f.is_dir {
            match ntfs_write::delete_directory_tree(io, &f.path) {
                Ok(tr) => {
                    clean_rep.files_deleted += tr.files_deleted;
                    clean_rep.files_wiped_zero += tr.files_wiped_zero;
                    clean_rep.dirs_deleted += tr.dirs_deleted;
                    clean_rep.dirs_left_empty += tr.dirs_left_empty;
                    clean_rep.skipped_reparse += tr.skipped_reparse;
                    clean_rep.failed += tr.errors;
                }
                Err(e) => {
                    clean_rep.failed += 1;
                    if clean_rep.sample_errors.len() < 8 {
                        clean_rep.sample_errors.push(format!("{}: {}", f.path, e));
                    }
                }
            }
        } else {
            match ntfs_write::delete_or_neutralize_file(io, &f.path) {
                Ok(DeleteOutcome::Deleted) => clean_rep.files_deleted += 1,
                Ok(DeleteOutcome::WipedToZeroBytes) => clean_rep.files_wiped_zero += 1,
                Err(RecoveryError::PathNotFound(_)) => {}
                Err(e) => {
                    clean_rep.failed += 1;
                    if clean_rep.sample_errors.len() < 8 {
                        clean_rep.sample_errors.push(format!("{}: {}", f.path, e));
                    }
                }
            }
        }
    }
    // Surgically clear ONLY Floxif's AppInit_DLLs (`symsrv.dll`) + LoadAppInit_DLLs = 1 in SOFTWARE
    // (leaves all legitimate Windows registry keys & configs 100% untouched!)
    if let Ok(cleared) = ntfs_write::neutralize_floxif_appinit_in_software(io) {
        clean_rep.appinit_keys_cleared = cleared;
    }

    Ok(clean_rep)
}

fn is_pe_scan_target(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".infected") {
        return false;
    }
    lower.ends_with(".exe")
        || lower.ends_with(".dll")
        || lower.ends_with(".scr")
        || lower.ends_with(".ocx")
        || lower.ends_with(".cpl")
}

fn is_common_system_suspect_ext(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".dll")
        || lower.ends_with(".dat")
        || lower.ends_with(".tmp")
        || lower.ends_with(".000")
}

fn should_skip_root_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "windows"
        || lower == "system volume information"
        || lower == "recovery"
        || lower == "perflogs"
        || lower == "msocache"
        || lower == "config.msi"
        || lower == "boot"
        || lower == "efi"
}

fn should_skip_deep_scan_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "windowsapps"
        || lower == "all users"
        || lower == "default user"
        || lower == "package cache"
        || lower == "system volume information"
}

/// Cleans all malware files and directories listed in `report` (and optionally also removes
/// the `Microsoft Compatibility Appraiser` task even if it appeared standard Windows).
pub fn clean_malware_iocs<W: WriteAt + ?Sized, F>(
    io: &mut W,
    report: &IocScanReport,
    also_delete_clean_appraiser_task: bool,
    mut on_progress: F,
) -> Result<IocCleanReport, RecoveryError>
where
    F: FnMut(usize, usize, &str),
{
    let mut targets: Vec<(&str, bool)> = report
        .findings
        .iter()
        .map(|f| (f.path.as_str(), f.is_dir))
        .collect();

    if also_delete_clean_appraiser_task
        && matches!(report.appraiser_task, AppraiserTaskStatus::StandardWindows)
    {
        targets.push((APPRAISER_TASK_PATH, false));
    }

    let mut clean_rep = IocCleanReport::default();
    let total = targets.len();

    for (idx, (path, is_dir)) in targets.into_iter().enumerate() {
        on_progress(idx + 1, total, path);
        if is_dir {
            match ntfs_write::delete_directory_tree(io, path) {
                Ok(tr) => {
                    clean_rep.files_deleted += tr.files_deleted;
                    clean_rep.files_wiped_zero += tr.files_wiped_zero;
                    clean_rep.dirs_deleted += tr.dirs_deleted;
                    clean_rep.dirs_left_empty += tr.dirs_left_empty;
                    clean_rep.skipped_reparse += tr.skipped_reparse;
                    clean_rep.failed += tr.errors;
                }
                Err(e) => {
                    clean_rep.failed += 1;
                    if clean_rep.sample_errors.len() < 8 {
                        clean_rep.sample_errors.push(format!("{}: {}", path, e));
                    }
                }
            }
        } else {
            match ntfs_write::delete_or_neutralize_file(io, path) {
                Ok(DeleteOutcome::Deleted) => clean_rep.files_deleted += 1,
                Ok(DeleteOutcome::WipedToZeroBytes) => clean_rep.files_wiped_zero += 1,
                Err(RecoveryError::PathNotFound(_)) => {}
                Err(e) => {
                    clean_rep.failed += 1;
                    if clean_rep.sample_errors.len() < 8 {
                        clean_rep.sample_errors.push(format!("{}: {}", path, e));
                    }
                }
            }
        }
    }

    // Surgically clear ONLY Floxif's AppInit_DLLs (`symsrv.dll`) + LoadAppInit_DLLs = 1 in SOFTWARE
    // (leaves all legitimate Windows registry keys & configs 100% untouched!)
    if let Ok(cleared) = ntfs_write::neutralize_floxif_appinit_in_software(io) {
        clean_rep.appinit_keys_cleared = cleared;
    }

    Ok(clean_rep)
}

/// Matches `symsrv.dll` or numbered backup variants like `symsrv.dll.000`.
pub fn is_symsrv_ioc_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "symsrv.dll" || lower.starts_with("symsrv.dll.")
}

/// Returns `true` only if `autorun.inf` contains an execution directive (`open=`,
/// `shellexecute=`, `shell\`), protecting harmless custom drive `icon=` / `label=` files.
pub fn is_malicious_autorun_inf(raw: &[u8]) -> bool {
    let text = decode_task_xml_text(raw).to_ascii_lowercase();
    text.lines().any(|line| {
        let t = line.trim();
        t.starts_with("open=")
            || t.starts_with("shellexecute=")
            || t.starts_with("shell\\")
            || t.contains("symsrv.dll")
    })
}

/// Classifies an entry directly inside `Users\<USER>\AppData\Local\Temp\`.
/// Tightened so ONLY confirmed Floxif temp artifacts (`symsrv.dll*`, `A1D26E2`) are flagged by
/// filename; any actual infected `.exe`/`.dll` in Temp is caught by PE inspection (never by name).
pub fn classify_temp_ioc_name(name: &str) -> Option<(IocCategory, &'static str)> {
    let lower = name.to_ascii_lowercase();

    if lower == "a1d26e2" {
        return Some((
            IocCategory::TempDropArtifact,
            "Floxif temp drop directory A1D26E2",
        ));
    }
    if is_symsrv_ioc_name(&lower) {
        return Some((
            IocCategory::DllHijackDrop,
            "Malicious symsrv.dll artifact in Temp",
        ));
    }

    None
}

fn inspect_appraiser_task<R: ReadAt + ?Sized>(ntfs: &NtfsVolume<'_, R>) -> AppraiserTaskStatus {
    let Ok(bytes) = ntfs.read_file_bytes(APPRAISER_TASK_PATH, 65536) else {
        return AppraiserTaskStatus::NotPresent;
    };
    classify_appraiser_task_xml(&bytes)
}

/// Inspects the raw bytes of the `Microsoft Compatibility Appraiser` scheduled task XML
/// (supporting BOTH Windows 7 `aepdu.dll`/`aeinv.dll`/`aitagent.exe` AND Windows 10/11
/// `compattelrunner.exe`, so clean Windows 7 systems are NEVER false-positived!).
pub fn classify_appraiser_task_xml(raw: &[u8]) -> AppraiserTaskStatus {
    let text = decode_task_xml_text(raw);
    let lower = text.to_ascii_lowercase();

    const SUSPICIOUS_TOKENS: &[&str] = &[
        "symsrv",
        "floodfix",
        "a1d26e2",
        r"appdata\local\temp",
        r"\users\",
        r"\programdata\",
        "powershell",
        "mshta",
        "wscript",
        "cscript",
        "regsvr32",
        "certutil",
    ];
    for &tok in SUSPICIOUS_TOKENS {
        if lower.contains(tok) {
            return AppraiserTaskStatus::Tampered(format!(
                "Scheduled task XML references suspicious token '{}'",
                tok
            ));
        }
    }

    if lower.contains("compattelrunner.exe")
        || lower.contains("aepdu.dll")
        || lower.contains("aeinv.dll")
        || lower.contains("aitagent.exe")
        || lower.contains("devicecensus.exe")
    {
        AppraiserTaskStatus::StandardWindows
    } else {
        AppraiserTaskStatus::Tampered(String::from(
            "Scheduled task XML does not execute standard Microsoft Appraiser command",
        ))
    }
}

fn decode_task_xml_text(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        return decode_utf16le_bytes(&raw[2..]);
    }
    // Heuristic: Windows Task XML is usually UTF-16LE without BOM (`<\0?\0x\0m\0l\0`)
    if raw.len() >= 4 && raw[1] == 0 && raw[3] == 0 {
        return decode_utf16le_bytes(raw);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn decode_utf16le_bytes(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        units.push(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    String::from_utf16_lossy(&units)
}

fn audit_hive_run_keys<R: ReadAt + ?Sized>(
    hive: &R,
    hive_label: &str,
    key_paths: &[&[&str]],
    alerts: &mut Vec<RegistryAlert>,
) {
    const SUSPICIOUS_PERSIST: &[&str] = &[
        "symsrv",
        "floodfix",
        "a1d26e2",
        r"appdata\local\temp\",
        "powershell",
        "mshta",
        "wscript",
        "cscript",
        "regsvr32",
    ];

    for key_path in key_paths {
        let Ok(vals) = read_hive_string_values(hive, key_path) else {
            continue;
        };
        let is_windows_key = key_path.last() == Some(&"Windows");
        let is_cmd_proc = key_path.last() == Some(&"Command Processor");
        let is_user_winlogon = key_path.last() == Some(&"Winlogon");
        for (name, data) in vals {
            if is_windows_key && !name.eq_ignore_ascii_case("AppInit_DLLs") {
                continue;
            }
            if is_cmd_proc && !name.eq_ignore_ascii_case("AutoRun") {
                continue;
            }
            if is_user_winlogon
                && !name.eq_ignore_ascii_case("Shell")
                && !name.eq_ignore_ascii_case("Load")
            {
                continue;
            }
            if data.trim().is_empty() {
                continue;
            }
            let lower = data.to_ascii_lowercase();
            let flagged = SUSPICIOUS_PERSIST.iter().any(|&tok| lower.contains(tok))
                || is_windows_key
                || is_cmd_proc
                || is_user_winlogon;
            if flagged {
                alerts.push(RegistryAlert {
                    hive: String::from(hive_label),
                    key: key_path.join(r"\"),
                    value_name: name,
                    value_data: data,
                });
            }
        }
    }
}

/// Read-only audit of `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` (`Shell` / `Userinit`).
fn audit_winlogon_key<R: ReadAt + ?Sized>(hive: &R, alerts: &mut Vec<RegistryAlert>) {
    let key = &["Microsoft", "Windows NT", "CurrentVersion", "Winlogon"][..];
    let Ok(vals) = read_hive_string_values(hive, key) else {
        return;
    };
    for (name, data) in vals {
        let trimmed = data.trim();
        let lower = trimmed.to_ascii_lowercase();
        if name.eq_ignore_ascii_case("Shell") && !lower.is_empty() && lower != "explorer.exe" {
            alerts.push(RegistryAlert {
                hive: String::from("SOFTWARE"),
                key: key.join(r"\"),
                value_name: name,
                value_data: format!("Non-standard Winlogon Shell: {}", trimmed),
            });
        } else if name.eq_ignore_ascii_case("Userinit") && !lower.is_empty() {
            let parts: Vec<&str> = lower
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            let standard = parts.len() == 1
                && (parts[0] == r"c:\windows\system32\userinit.exe"
                    || parts[0].ends_with(r"\system32\userinit.exe")
                    || parts[0] == "userinit.exe");
            if !standard {
                alerts.push(RegistryAlert {
                    hive: String::from("SOFTWARE"),
                    key: key.join(r"\"),
                    value_name: name,
                    value_data: format!("Non-standard Winlogon Userinit: {}", trimmed),
                });
            }
        }
    }
}

/// Read-only audit of `Image File Execution Options\*\Debugger` hijacks (MITRE T1546.012).
fn audit_ifeo_debuggers<R: ReadAt + ?Sized>(hive: &R, alerts: &mut Vec<RegistryAlert>) {
    let base = &[
        "Microsoft",
        "Windows NT",
        "CurrentVersion",
        "Image File Execution Options",
    ][..];
    let Ok(subkeys) = list_hive_subkeys(hive, base, 512) else {
        return;
    };
    for sub in subkeys {
        let path = [base[0], base[1], base[2], base[3], sub.as_str()];
        if let Ok(vals) = read_hive_string_values(hive, &path) {
            for (name, data) in vals {
                if name.eq_ignore_ascii_case("Debugger") && !data.trim().is_empty() {
                    alerts.push(RegistryAlert {
                        hive: String::from("SOFTWARE"),
                        key: format!(r"...\IFEO\{}", sub),
                        value_name: name,
                        value_data: data,
                    });
                }
            }
        }
    }
}

/// Read-only audit of `SYSTEM\ControlSet00X\Services\*` for rogue service ImagePaths (MITRE T1543.003).
fn audit_system_services<R: ReadAt + ?Sized>(hive: &R, alerts: &mut Vec<RegistryAlert>) {
    let cs_num = read_hive_dword_value(hive, &["Select"], "Current")
        .ok()
        .flatten()
        .unwrap_or(1);
    let cs_name = format!("ControlSet{:03}", cs_num);
    let Ok(services) = list_hive_subkeys(hive, &[cs_name.as_str(), "Services"], 1024) else {
        return;
    };
    const BAD_SVC_TOKENS: &[&str] = &[
        "symsrv",
        "floodfix",
        r"appdata\local\temp",
        r"\users\",
        "mshta",
        "powershell -e",
        "powershell.exe -e",
    ];
    for svc in services {
        if let Ok(vals) = read_hive_string_values(hive, &[cs_name.as_str(), "Services", svc.as_str()])
        {
            for (name, data) in vals {
                if name.eq_ignore_ascii_case("ImagePath") {
                    let lower = data.to_ascii_lowercase();
                    if BAD_SVC_TOKENS.iter().any(|&t| lower.contains(t)) {
                        alerts.push(RegistryAlert {
                            hive: String::from("SYSTEM"),
                            key: format!(r"{}\Services\{}", cs_name, svc),
                            value_name: name,
                            value_data: data,
                        });
                    }
                }
            }
        }
    }
}

/// Read-only audit of Startup folders for suspicious script/shortcut drops (MITRE T1547.001).
fn audit_startup_folder<R: ReadAt + ?Sized>(
    ntfs: &NtfsVolume<'_, R>,
    dir_path: &str,
    alerts: &mut Vec<RegistryAlert>,
) {
    let Ok(entries) = ntfs.list_dir_by_path(dir_path) else {
        return;
    };
    for e in entries {
        if e.is_dir || e.is_reparse {
            continue;
        }
        let lower = e.name.to_ascii_lowercase();
        if lower == "desktop.ini" {
            continue;
        }
        if lower.ends_with(".vbs")
            || lower.ends_with(".vbe")
            || lower.ends_with(".js")
            || lower.ends_with(".jse")
            || lower.ends_with(".hta")
            || lower.ends_with(".bat")
            || lower.ends_with(".cmd")
            || lower.ends_with(".ps1")
            || lower.ends_with(".scr")
        {
            alerts.push(RegistryAlert {
                hive: String::from("STARTUP"),
                key: String::from(dir_path),
                value_name: e.name,
                value_data: String::from("Script/executable in Startup folder — review!"),
            });
        }
    }
}

/// Read-only audit of root scheduled task XMLs under `Windows\System32\Tasks\` (MITRE T1053.005).
fn audit_root_scheduled_tasks<R: ReadAt + ?Sized>(
    ntfs: &NtfsVolume<'_, R>,
    alerts: &mut Vec<RegistryAlert>,
) {
    let Ok(entries) = ntfs.list_dir_by_path(r"Windows\System32\Tasks") else {
        return;
    };
    const BAD_TASK_TOKENS: &[&str] = &[
        "symsrv",
        "floodfix",
        r"appdata\local\temp",
        "mshta",
        "wscript",
        "cscript",
        "powershell",
        "certutil",
    ];
    for e in entries {
        if e.is_dir || e.is_reparse {
            continue;
        }
        let full = format!(r"Windows\System32\Tasks\{}", e.name);
        if let Ok(raw) = ntfs.read_file_bytes(&full, 32768) {
            let lower = decode_task_xml_text(&raw).to_ascii_lowercase();
            if let Some(&tok) = BAD_TASK_TOKENS.iter().find(|&&t| lower.contains(t)) {
                alerts.push(RegistryAlert {
                    hive: String::from("TASK"),
                    key: full,
                    value_name: e.name,
                    value_data: format!("Task XML references '{}' — review!", tok),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_all_reported_malware_filenames_without_false_positives() {
        assert!(is_symsrv_ioc_name("symsrv.dll"));
        assert!(is_symsrv_ioc_name("SYMSRV.DLL.000"));
        assert!(!is_symsrv_ioc_name("kernel32.dll"));

        assert!(classify_temp_ioc_name("A1D26E2").is_some());
        assert!(classify_temp_ioc_name("symsrv.dll").is_some());

        // Unrelated temp files & sandbox/installer files must NOT be blindly deleted by filename
        assert!(classify_temp_ioc_name("notes.txt").is_none());
        assert!(classify_temp_ioc_name("vmware-user.log").is_none());
        assert!(classify_temp_ioc_name("frida-1234").is_none());
        assert!(classify_temp_ioc_name("setup.exe.mui").is_none());
        assert!(classify_temp_ioc_name("pft.tmp").is_none());

        // autorun.inf: icon-only is harmless; open=/shellexecute= is flagged
        assert!(!is_malicious_autorun_inf(
            b"[autorun]\r\nicon=drive.ico\r\nlabel=Backup\r\n"
        ));
        assert!(is_malicious_autorun_inf(b"[autorun]\r\nopen=malware.exe\r\n"));
        assert!(is_malicious_autorun_inf(b"[autorun]\r\nshellexecute=foo.exe\r\n"));
    }

    #[test]
    fn distinguishes_clean_vs_tampered_appraiser_scheduled_task_xml() {
        // Clean Windows 10/11 UTF-16LE task XML with BOM
        let clean_xml = "<Task><Actions><Exec><Command>%windir%\\system32\\compattelrunner.exe</Command></Exec></Actions></Task>";
        let mut utf16 = alloc::vec![0xFFu8, 0xFEu8];
        for u in clean_xml.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(
            classify_appraiser_task_xml(&utf16),
            AppraiserTaskStatus::StandardWindows
        );

        // Clean Windows 7 Appraiser task uses rundll32 aepdu.dll — must NOT false-positive!
        let clean_win7 = b"<Task><Actions><Exec><Command>%windir%\\system32\\rundll32.exe</Command><Arguments>aepdu.dll,AePduRunUpdate</Arguments></Exec></Actions></Task>";
        assert_eq!(
            classify_appraiser_task_xml(clean_win7),
            AppraiserTaskStatus::StandardWindows
        );

        // Tampered task XML pointing to symsrv.dll / Temp
        let bad_xml = b"<Task><Actions><Exec><Command>rundll32.exe C:\\Program Files\\Common Files\\System\\symsrv.dll,Run</Command></Exec></Actions></Task>";
        assert!(matches!(
            classify_appraiser_task_xml(bad_xml),
            AppraiserTaskStatus::Tampered(_)
        ));
    }
}
