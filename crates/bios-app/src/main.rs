//! WinRestore Legacy BIOS 64-bit Kernel (`bios-kernel`, loaded at `0x0010_0000`).
//!
//! Runs completely offline in Legacy BIOS mode (Windows NEVER loads), navigated strictly with
//! **WASD / 4-Arrow keys + Enter**. Shares the exact same `recovery-core` engine as UEFI mode.

#![no_std]
#![no_main]

extern crate alloc;

mod allocator;
mod bios;
mod storage;
mod vga;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use recovery_core::ioc_cleaner::{self, AppraiserTaskStatus};
use recovery_core::iso::IsoImage;
use recovery_core::ntfs::NtfsVolume;
use recovery_core::ntfs_acl;
use recovery_core::ntfs_write;
use recovery_core::planner::{PlannedAction, RestorePlan};
use recovery_core::policy::RestorePolicy;
use recovery_core::wim::WimArchive;
use recovery_core::winver::{match_iso_edition, EditionMatch};
use storage::{
    inspect_iso_catalog, scan_all_bios_storage, DiscoveredIsoSource, DiscoveredWindowsTarget,
    InspectedIsoEntry,
};

extern "C" {
    static mut __bss_start: u8;
    static mut __bss_end: u8;
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(boot_drive: u64) -> ! {
    // Zero .bss before running any Rust code
    unsafe {
        let mut p = &raw mut __bss_start;
        let end = &raw mut __bss_end;
        while p < end {
            core::ptr::write_volatile(p, 0);
            p = p.add(1);
        }
    }
    bios_main(boot_drive as u8)
}

fn bios_main(boot_drive: u8) -> ! {
    loop {
        vga::print_banner();
        vga::print_section(&format!(
            "Scanning BIOS Storage (Boot Drive {:#04X}) & ISO Catalog...",
            boot_drive
        ));
        let scan = scan_all_bios_storage();
        let catalog: Vec<InspectedIsoEntry> = scan
            .iso_sources
            .into_iter()
            .map(inspect_iso_catalog)
            .collect();

        let mut header: Vec<String> = Vec::new();
        if scan.windows_targets.is_empty() {
            header.push(String::from("OS: None detected"));
        } else {
            for (i, t) in scan.windows_targets.iter().enumerate() {
                let gb = t.slice.byte_length / (1024 * 1024 * 1024);
                let health = if t.volume_dirty || t.has_active_hiberfil {
                    "DIRTY/HIBER"
                } else {
                    "CLEAN"
                };
                let os_desc = t
                    .installed_os
                    .as_ref()
                    .map(|o| o.summary())
                    .unwrap_or_else(|| String::from("Windows"));
                header.push(format!("OS #{}: {} | {}G {}", i + 1, os_desc, gb, health));
            }
        }

        let selected_target: Option<&DiscoveredWindowsTarget> = if scan.windows_targets.len() > 1 {
            let mut items: Vec<String> = scan
                .windows_targets
                .iter()
                .map(|t| {
                    let os_desc = t
                        .installed_os
                        .as_ref()
                        .map(|o| o.summary())
                        .unwrap_or_else(|| String::from("Windows"));
                    format!(
                        "{} (Drive {:#04X}, {} GiB)",
                        os_desc,
                        t.slice.disk.drive,
                        t.slice.byte_length / (1024 * 1024 * 1024)
                    )
                })
                .collect();
            items.push(String::from("Power / Exit Menu"));
            let pick = vga::select_menu(&header, "Select Target Windows Installation", &items);
            if pick == items.len() - 1 {
                handle_power_menu(&header);
                continue;
            }
            scan.windows_targets.get(pick)
        } else {
            scan.windows_targets.first()
        };

        // Main Menu
        let mut iso_items: Vec<String> = Vec::new();
        let auto_idx = iso_items.len();
        iso_items.push(String::from("Full Clean & Restore (Auto)"));
        let ioc_idx = iso_items.len();
        iso_items.push(String::from("Quick Virus Clean (IOCs)"));
        let floxif_idx = iso_items.len();
        iso_items.push(String::from("Deep Floxif Scan (.exe.dat + Quarantine)"));
        let acl_idx = iso_items.len();
        iso_items.push(String::from("Fix Locked Permissions (ACLs)"));
        let imm_idx = iso_items.len();
        iso_items.push(String::from("Immunize Windows (Offline)"));
        let iso_start_idx = iso_items.len();
        for entry in &catalog {
            if let Some(ref err) = entry.inspect_error {
                iso_items.push(format!("{} [Err: {}]", entry.source.filename, err));
            } else {
                let badge = best_match_badge(selected_target, entry);
                iso_items.push(format!(
                    "{} ({} eds){}",
                    entry.source.filename,
                    entry.editions.len(),
                    badge
                ));
            }
        }
        let rescan_idx = iso_items.len();
        iso_items.push(String::from("Rescan"));
        let power_idx = iso_items.len();
        iso_items.push(String::from("Power / Exit"));

        let choice = vga::select_menu(&header, "Main Menu", &iso_items);

        if choice == auto_idx {
            run_full_clean_and_restore(selected_target, &catalog);
            continue;
        }
        if choice == ioc_idx {
            run_malware_ioc_cleaner(selected_target);
            continue;
        }
        if choice == floxif_idx {
            run_deep_floxif_scan(selected_target);
            continue;
        }
        if choice == acl_idx {
            run_acl_permission_repair(selected_target);
            continue;
        }
        if choice == imm_idx {
            run_offline_immunize(selected_target);
            continue;
        }
        if choice == rescan_idx {
            continue;
        }
        if choice == power_idx {
            handle_power_menu(&header);
            continue;
        }

        let entry = &catalog[choice - iso_start_idx];
        if entry.editions.is_empty() {
            vga::print_banner();
            vga::print_err(
                entry
                    .inspect_error
                    .as_deref()
                    .unwrap_or("Selected ISO contains no readable WIM editions."),
            );
            vga::wait_for_enter("Return to Main Menu");
            continue;
        }

        let mut ed_items: Vec<String> = Vec::new();
        for ed in &entry.editions {
            let ver = ed.version_string.as_deref().unwrap_or("?");
            let badge = selected_target
                .and_then(|t| t.installed_os.as_ref())
                .map(|inst| match match_iso_edition(inst, ed) {
                    EditionMatch::ExactMatch => " <-- EXACT",
                    EditionMatch::EditionMatchDifferentBuild => " <-- MATCH",
                    EditionMatch::ArchMismatch => " [ARCH!]",
                    EditionMatch::DifferentEdition => "",
                })
                .unwrap_or("");
            ed_items.push(format!(
                "Idx {}: {} [{}] v{}{}",
                ed.index,
                ed.name,
                ed.arch.as_str(),
                ver,
                badge
            ));
        }
        let back_idx = ed_items.len();
        ed_items.push(String::from("Back to ISO Menu"));

        let ed_choice = vga::select_menu(
            &header,
            &format!("Select Edition in \\{}", entry.source.filename),
            &ed_items,
        );
        if ed_choice == back_idx {
            continue;
        }

        run_dry_run_audit(&entry.source, entry.editions[ed_choice].index, selected_target);
    }
}

fn handle_power_menu(header: &[String]) {
    let items = [
        String::from("Reboot"),
        String::from("Shutdown"),
        String::from("Back"),
    ];
    match vga::select_menu(header, "Power", &items) {
        0 => bios::cold_reboot(),
        1 => bios::shutdown(),
        _ => {}
    }
}

fn best_match_badge(
    target: Option<&DiscoveredWindowsTarget>,
    entry: &InspectedIsoEntry,
) -> &'static str {
    let Some(inst) = target.and_then(|t| t.installed_os.as_ref()) else {
        return "";
    };
    let mut saw_ed = false;
    for ed in &entry.editions {
        match match_iso_edition(inst, ed) {
            EditionMatch::ExactMatch => return " [EXACT]",
            EditionMatch::EditionMatchDifferentBuild => saw_ed = true,
            _ => {}
        }
    }
    if saw_ed { " [MATCH]" } else { "" }
}

fn run_dry_run_audit(
    src: &DiscoveredIsoSource,
    image_index: u32,
    target: Option<&DiscoveredWindowsTarget>,
) {
    vga::print_banner();
    vga::print_section("Decompressing WIM Metadata & Auditing Existing System Files");

    let iso_part = src.slice.open_reader();
    let iso_ntfs = match NtfsVolume::open(&iso_part) {
        Ok(n) => n,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };
    let iso_file = match iso_ntfs.open_file_reader(&src.filename) {
        Ok(f) => f,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };
    let iso = match IsoImage::open(&iso_file) {
        Ok(i) => i,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };
    let wim_loc = match iso.find_windows_install_image() {
        Ok(l) => l,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };
    let wim_reader = wim_loc.open_reader(&iso_file);
    let wim = match WimArchive::open(&wim_reader) {
        Ok(w) => w,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };

    vga::print_line("Reading WIM SHA-1 lookup table...");
    let lookup = match wim.read_lookup_table() {
        Ok(l) => l,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };
    vga::print_ok(&format!("Loaded {} WIM resource entries.", lookup.len()));

    let meta_size_mb = wim
        .get_image_metadata_resource(&lookup, image_index)
        .map(|m| m.resource.original_size / (1024 * 1024))
        .unwrap_or(0);
    vga::print_line(&format!(
        "Decompressing metadata for idx {} ({} MiB)...",
        image_index, meta_size_mb
    ));
    let policy = RestorePolicy::default();
    let inv = match wim.list_image_files_filtered(&lookup, image_index, &policy) {
        Ok(f) => f,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };
    vga::print_ok(&format!(
        "Scanned {} WIM files ({} eligible system binaries).",
        inv.total_files_in_wim,
        inv.eligible_files.len()
    ));

    let Some(t) = target else {
        vga::print_warn("No target Windows NTFS volume found; skipping hash diff.");
        return;
    };

    let target_part = t.slice.open_reader();
    let target_ntfs = match NtfsVolume::open(&target_part) {
        Ok(n) => n,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            return;
        }
    };

    vga::print_line("Comparing existing target system binaries against factory SHA-1...");
    let plan = match RestorePlan::build_with_progress(
        &target_ntfs,
        &policy,
        &inv.eligible_files,
        |p| {
            let pct = if p.total > 0 {
                (p.processed * 100) / p.total
            } else {
                100
            };
            let s1 = format!(
                " Audit {:3}% ({}/{}) | Clean:{} Diff:{} Miss:{} Skip:{}",
                pct, p.processed, p.total, p.clean, p.restore, p.missing, p.errors
            );
            let tail = if p.current_path.len() > 74 {
                &p.current_path[p.current_path.len() - 74..]
            } else {
                p.current_path
            };
            let s2 = format!(" File: {}", tail);
            vga::update_status_bar(&s1, &s2);
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            vga::print_err(&format!("Audit error: {}", e));
            return;
        }
    };
    vga::update_status_bar("", "");

    vga::print_section("Audit Results");
    vga::print_ok(&format!(
        "Clean: {} | Modified: {} | Protected: {} | Missing: {}",
        plan.clean_count,
        plan.restore_count,
        inv.skipped_config_count + plan.skipped_config_count,
        plan.skipped_missing_count
    ));

    let mut shown = 0usize;
    for item in &plan.items {
        if matches!(item.action, PlannedAction::RestoreFromIso { .. }) {
            if shown < 6 {
                vga::print_warn(&item.path);
            }
            shown += 1;
        }
    }
    if shown > 6 {
        vga::print_line(&format!("... +{} more", shown - 6));
    }

    if plan.restore_count == 0 {
        vga::wait_for_enter("Back");
        return;
    }

    if t.volume_dirty || t.has_active_hiberfil {
        vga::print_err("Volume DIRTY or HIBERNATED — cannot write.");
        vga::wait_for_enter("Back");
        return;
    }

    vga::wait_for_enter("Continue");

    let confirm_header = [format!("Modified system files: {}", plan.restore_count)];
    let confirm_items = [
        format!("Restore {} file(s) from ISO", plan.restore_count),
        String::from("Cancel"),
    ];
    if vga::select_menu(&confirm_header, "Restore System Files", &confirm_items) != 0 {
        return;
    }

    // Execute factory restoration over BIOS INT 13h
    vga::print_banner();
    vga::print_section("Restoring Modified System Files from Factory ISO");
    let mut writer = t.slice.open_writer();
    let mut restored = 0usize;
    let mut failed = 0usize;
    let total_to_restore = plan.items.len();

    for (idx, item) in plan.items.iter().enumerate() {
        let PlannedAction::RestoreFromIso { factory_sha1, .. } = item.action else {
            continue;
        };
        let pct = ((idx + 1) * 100) / total_to_restore.max(1);
        let s1 = format!(
            " Restoring {:3}% ({}/{}) | OK:{} Fail:{}",
            pct,
            idx + 1,
            total_to_restore,
            restored,
            failed
        );
        let tail = if item.path.len() > 74 {
            &item.path[item.path.len() - 74..]
        } else {
            &item.path
        };
        vga::update_status_bar(&s1, &format!(" File: {}", tail));

        match wim.extract_file_by_sha1(&lookup, &factory_sha1) {
            Ok(factory_bytes) => {
                match ntfs_write::replace_existing_file(
                    &mut writer,
                    &policy,
                    &item.path,
                    &factory_bytes,
                    &factory_sha1,
                ) {
                    Ok(_) => restored += 1,
                    Err(e) => {
                        failed += 1;
                        if failed <= 5 {
                            vga::print_err(&format!("Write failed ({}): {}", item.path, e));
                        }
                    }
                }
            }
            Err(e) => {
                failed += 1;
                if failed <= 5 {
                    vga::print_err(&format!("WIM extract failed ({}): {}", item.path, e));
                }
            }
        }
    }
    vga::update_status_bar("", "");

    vga::print_section("Restoration Complete");
    vga::print_ok(&format!("Restored & SHA-1 verified : {}", restored));
    if failed > 0 {
        vga::print_warn(&format!("Failed / skipped          : {}", failed));
    } else {
        vga::print_ok("Failed                    : 0");
    }
    vga::print_line(&format!(
        "Protected config/hives    : {} (UNTOUCHED)",
        inv.skipped_config_count + plan.skipped_config_count
    ));
    vga::wait_for_enter("Return to Main Menu");
}

fn run_malware_ioc_cleaner(target: Option<&DiscoveredWindowsTarget>) {
    vga::print_banner();
    vga::print_section("Offline Malware IOC Scanner (Read-Only Scan)");

    let Some(t) = target else {
        vga::print_err("No target Windows NTFS partition found.");
        vga::wait_for_enter("Return to Main Menu");
        return;
    };

    let target_part = t.slice.open_reader();
    let target_ntfs = match NtfsVolume::open(&target_part) {
        Ok(n) => n,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            vga::wait_for_enter("Return to Main Menu");
            return;
        }
    };

    vga::print_line("Scanning Program Files, Drivers, all Users\\* profiles, Tasks & hives...");
    let report = ioc_cleaner::scan_malware_iocs(&target_ntfs);

    vga::print_line(&format!(
        "User profiles scanned: {} ({})",
        report.users_scanned.len(),
        if report.users_scanned.is_empty() {
            String::from("none")
        } else {
            report.users_scanned.join(", ")
        }
    ));

    match &report.appraiser_task {
        AppraiserTaskStatus::NotPresent => {
            vga::print_ok("Task 'Microsoft Compatibility Appraiser': Not present");
        }
        AppraiserTaskStatus::StandardWindows => {
            vga::print_ok("Task 'Microsoft Compatibility Appraiser': Standard Windows (clean)");
        }
        AppraiserTaskStatus::Tampered(why) => {
            vga::print_err(&format!("Task 'Microsoft Compatibility Appraiser': {}", why));
        }
    }

    if report.registry_alerts.is_empty() {
        vga::print_ok("Registry Run/RunOnce/AppInit_DLLs audit (read-only): 0 alerts");
    } else {
        vga::print_warn(&format!(
            "Registry persistence alerts (read-only): {}",
            report.registry_alerts.len()
        ));
        for alert in report.registry_alerts.iter().take(3) {
            vga::print_warn(&format!(
                "[{}] {} = {}",
                alert.hive, alert.value_name, alert.value_data
            ));
        }
    }

    let has_appinit_alert = report
        .registry_alerts
        .iter()
        .any(|a| a.value_name.eq_ignore_ascii_case("AppInit_DLLs") && a.value_data.to_ascii_lowercase().contains("symsrv.dll"));

    if report.findings.is_empty() && !has_appinit_alert {
        vga::print_ok("Malware IOC files/dirs found: 0 (Target looks clean!)");
        if matches!(report.appraiser_task, AppraiserTaskStatus::StandardWindows) {
            vga::wait_for_enter("Continue");
            let hdr = [
                String::from("0 malware IOC files/dirs detected."),
                String::from("Task 'Microsoft Compatibility Appraiser' is standard Windows."),
            ];
            let items = [
                String::from("Back to Main Menu (Keep Clean Windows Task)"),
                String::from("Delete 'Microsoft Compatibility Appraiser' Task Anyway"),
            ];
            if vga::select_menu(&hdr, "Optional Scheduled Task Removal", &items) != 1 {
                return;
            }
            execute_bios_ioc_clean(t, &report, true);
        } else {
            vga::wait_for_enter("Return to Main Menu");
        }
        return;
    }

    vga::print_warn(&format!(
        "Malware IOC files/dirs detected: {}",
        report.findings.len()
    ));
    for f in report.findings.iter().take(7) {
        let kind = if f.is_dir { "DIR " } else { "FILE" };
        let path_disp = if f.path.len() > 54 {
            &f.path[f.path.len() - 54..]
        } else {
            &f.path
        };
        vga::print_warn(&format!("[{} {}] {}", f.category.tag(), kind, path_disp));
    }
    if report.findings.len() > 7 {
        vga::print_line(&format!(
            "... and {} more IOC item(s).",
            report.findings.len() - 7
        ));
    }

    if t.volume_dirty || t.has_active_hiberfil {
        vga::print_err(
            "Target NTFS volume is DIRTY or HIBERNATED (Fast Startup). Refusing unsafe writes!",
        );
        vga::wait_for_enter("Return to Main Menu");
        return;
    }

    vga::wait_for_enter("Continue");

    let confirm_header = [format!("IOC targets found: {}", report.findings.len())];
    let mut confirm_items = Vec::new();
    confirm_items.push(format!("Clean {} IOC(s)", report.findings.len()));
    let has_clean_task = matches!(report.appraiser_task, AppraiserTaskStatus::StandardWindows);
    if has_clean_task {
        confirm_items.push(format!(
            "Clean {} IOC(s) + Appraiser Task",
            report.findings.len()
        ));
    }
    let cancel_idx = confirm_items.len();
    confirm_items.push(String::from("Cancel"));

    let pick = vga::select_menu(&confirm_header, "Clean Malware IOCs", &confirm_items);
    if pick == cancel_idx {
        return;
    }
    execute_bios_ioc_clean(t, &report, has_clean_task && pick == 1);
}

fn execute_bios_ioc_clean(
    t: &DiscoveredWindowsTarget,
    report: &ioc_cleaner::IocScanReport,
    also_delete_clean_task: bool,
) {
    if t.volume_dirty || t.has_active_hiberfil {
        vga::print_banner();
        vga::print_err("Target NTFS volume is DIRTY or HIBERNATED. Refusing unsafe writes!");
        vga::wait_for_enter("Return to Main Menu");
        return;
    }

    vga::print_banner();
    vga::print_section("Cleaning Detected Malware IOCs Offline");
    let mut writer = t.slice.open_writer();

    let res = ioc_cleaner::clean_malware_iocs(
        &mut writer,
        report,
        also_delete_clean_task,
        |cur, tot, path| {
            let s1 = format!(" Cleaning IOC {}/{}", cur, tot);
            let tail = if path.len() > 72 {
                &path[path.len() - 72..]
            } else {
                path
            };
            vga::update_status_bar(&s1, &format!(" Target: {}", tail));
        },
    );
    vga::update_status_bar("", "");

    match res {
        Ok(c) => {
            vga::print_section("Malware IOC Cleanup Complete");
            vga::print_ok(&format!("Files deleted (unlinked)   : {}", c.files_deleted));
            vga::print_ok(&format!("Dirs deleted (unlinked)    : {}", c.dirs_deleted));
            if c.appinit_keys_cleared > 0 {
                vga::print_ok(&format!(
                    "Floxif AppInit_DLLs cleared: {}",
                    c.appinit_keys_cleared
                ));
            }
            if c.files_wiped_zero > 0 {
                vga::print_warn(&format!(
                    "Files zero-wiped (0 bytes) : {} (B+ tree preserved)",
                    c.files_wiped_zero
                ));
            }
            if c.dirs_left_empty > 0 {
                vga::print_line(&format!(
                    "Empty dirs kept (B+ tree)  : {}",
                    c.dirs_left_empty
                ));
            }
            if c.failed > 0 {
                vga::print_err(&format!("Errors                     : {}", c.failed));
                for err in c.sample_errors.iter().take(4) {
                    vga::print_err(err);
                }
            } else {
                vga::print_ok("Errors                     : 0");
            }
        }
        Err(e) => {
            vga::print_err(&format!("Cleanup aborted: {}", e));
        }
    }
    vga::wait_for_enter("Return to Main Menu");
}

fn run_deep_floxif_scan(target: Option<&DiscoveredWindowsTarget>) {
    vga::print_banner();
    vga::print_section("Deep Floxif / Pioneer PE + .exe.dat Recovery Scanner");

    let Some(t) = target else {
        vga::print_err("No target Windows NTFS partition found.");
        vga::wait_for_enter("Return to Main Menu");
        return;
    };

    let target_part = t.slice.open_reader();
    let target_ntfs = match NtfsVolume::open(&target_part) {
        Ok(n) => n,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            vga::wait_for_enter("Return to Main Menu");
            return;
        }
    };

    vga::print_line("Scanning ALL non-Windows folders on C:\\ (depth 14, up to 60k PEs)...");
    vga::print_line("Detects .exe.dat pairs + exact Floxif.H (0x3A/0xC5/0xD6) lossless repair");

    let deep = ioc_cleaner::scan_floxif_infected_binaries_with_progress(&target_ntfs, |p| {
        let s1 = format!(
            " PEs:{} | .dat:{} | Repair:{} | Quar:{} | Sus:{}",
            p.pe_files_scanned,
            p.restorable_pairs,
            p.repairable_floxif,
            p.confirmed_hits,
            p.heuristic_hits
        );
        let tail = if p.current_path.len() > 72 {
            &p.current_path[p.current_path.len() - 72..]
        } else {
            p.current_path
        };
        vga::update_status_bar(&s1, &format!(" Scan: {}", tail));
    });
    vga::update_status_bar("", "");

    vga::print_section("Deep Floxif & .exe.dat Scan Results");
    vga::print_line(&format!(
        "Scanned {} PE files across {} dirs{}",
        deep.pe_files_scanned,
        deep.dirs_visited,
        if deep.hit_scan_cap { " (cap reached)" } else { "" }
    ));

    if deep.restorable_pairs.is_empty() {
        vga::print_ok("Recoverable .exe.dat -> .exe  : 0");
    } else {
        vga::print_warn(&format!(
            "Recoverable .exe.dat -> .exe  : {}",
            deep.restorable_pairs.len()
        ));
    }
    if deep.repairable_floxif.is_empty() {
        vga::print_ok("Lossless Floxif.H repairable  : 0");
    } else {
        vga::print_warn(&format!(
            "Lossless Floxif.H repairable  : {} (exact bit-for-bit repair!)",
            deep.repairable_floxif.len()
        ));
    }
    if deep.confirmed.is_empty() {
        vga::print_ok("Unrepairable Floxif (quarant.): 0");
    } else {
        vga::print_err(&format!(
            "Unrepairable Floxif (quarant.): {}",
            deep.confirmed.len()
        ));
    }
    if !deep.heuristic.is_empty() {
        vga::print_warn(&format!(
            "Heuristic suspect PE32 DLLs   : {}",
            deep.heuristic.len()
        ));
    }
    if deep.hit_scan_cap {
        vga::print_warn("Scan cap reached (250,000 PEs) - deep folders may be unscanned!");
    }

    let mut shown = 0usize;
    for p in &deep.repairable_floxif {
        if shown < 6 {
            let pdisp = if p.len() > 58 { &p[p.len() - 58..] } else { p };
            vga::print_warn(&format!("[REPAIR ] {}", pdisp));
        }
        shown += 1;
    }
    for pair in &deep.restorable_pairs {
        if shown < 6 {
            let pdisp = if pair.target_exe_path.len() > 58 {
                &pair.target_exe_path[pair.target_exe_path.len() - 58..]
            } else {
                &pair.target_exe_path
            };
            vga::print_warn(&format!("[RESTORE] {}", pdisp));
        }
        shown += 1;
    }
    for f in deep.confirmed.iter().chain(deep.heuristic.iter()) {
        if shown < 6 {
            let pdisp = if f.path.len() > 58 {
                &f.path[f.path.len() - 58..]
            } else {
                &f.path
            };
            vga::print_warn(&format!("[{}] {}", f.category.tag(), pdisp));
        }
        shown += 1;
    }
    if shown > 6 {
        vga::print_line(&format!("... and {} more item(s).", shown - 6));
    }

    if deep.restorable_pairs.is_empty()
        && deep.orphan_clean_dats.is_empty()
        && deep.repairable_floxif.is_empty()
        && deep.confirmed.is_empty()
        && deep.heuristic.is_empty()
    {
        vga::wait_for_enter("Back");
        return;
    }

    if t.volume_dirty || t.has_active_hiberfil {
        vga::print_err("Target NTFS volume is DIRTY or HIBERNATED. Refusing unsafe writes!");
        vga::wait_for_enter("Back");
        return;
    }

    vga::wait_for_enter("Continue");

    let hdr = [format!(
        ".dat:{} | Repair:{} | Quarantine:{} | Sus:{}",
        deep.restorable_pairs.len(),
        deep.repairable_floxif.len(),
        deep.confirmed.len(),
        deep.heuristic.len()
    )];
    let mut items = Vec::new();
    let mut actions: Vec<(bool, bool)> = Vec::new();

    let primary_count =
        deep.restorable_pairs.len()
        + deep.orphan_clean_dats.len()
        + deep.repairable_floxif.len()
        + deep.confirmed.len();
    if primary_count > 0 {
        items.push(format!(
            "Repair {} + .dat {} + Quarantine {}",
            deep.repairable_floxif.len(),
            deep.restorable_pairs.len(),
            deep.confirmed.len()
        ));
        actions.push((true, false));
    }
    if !deep.heuristic.is_empty() {
        items.push(format!(
            "All Above + Quarantine {} Suspect DLL(s)",
            deep.heuristic.len()
        ));
        actions.push((true, true));
    }
    if primary_count > 0 {
        items.push(format!(
            "Repair {} + .dat {} + Delete {} Confirmed",
            deep.repairable_floxif.len(),
            deep.restorable_pairs.len(),
            deep.confirmed.len()
        ));
        actions.push((false, false));
    }
    let cancel_idx = items.len();
    items.push(String::from("Cancel"));

    let pick = vga::select_menu(&hdr, "Floxif Action", &items);
    if pick == cancel_idx {
        return;
    }
    let (quarantine_mode, include_heuristic) = actions[pick];

    vga::print_banner();
    vga::print_section("Repairing & Quarantining Floxif Files...");
    let mut writer = t.slice.open_writer();

    let mut rest_ok = 0usize;
    let mut repair_ok = 0usize;
    let mut rest_fail = 0usize;
    let mut deep_errs: Vec<String> = Vec::new();

    if !deep.repairable_floxif.is_empty() {
        match ioc_cleaner::disinfect_floxif_list(
            &mut writer,
            &deep.repairable_floxif,
            |cur, tot, path| {
                let s1 = format!(" Disinfecting Floxif {}/{}", cur, tot);
                let tail = if path.len() > 72 { &path[path.len() - 72..] } else { path };
                vga::update_status_bar(&s1, &format!(" PE: {}", tail));
            },
        ) {
            Ok(r) => {
                repair_ok = r.disinfected;
                rest_fail += r.failed;
                if r.quarantined_fallback > 0 {
                    deep_errs.push(format!(
                        "[REPAIR] {} file(s) failed verify -> quarantined .infected",
                        r.quarantined_fallback
                    ));
                }
                for msg in r.sample_errors {
                    if deep_errs.len() < 6 {
                        deep_errs.push(format!("[REPAIR] {}", msg));
                    }
                }
            }
            Err(e) => {
                rest_fail += 1;
                deep_errs.push(format!("[REPAIR] {}", e));
            }
        }
    }

    if !deep.restorable_pairs.is_empty() {
        match ioc_cleaner::restore_exe_dat_pairs(
            &mut writer,
            &deep.restorable_pairs,
            |cur, tot, path| {
                let s1 = format!(" Restoring .exe.dat {}/{}", cur, tot);
                let tail = if path.len() > 72 {
                    &path[path.len() - 72..]
                } else {
                    path
                };
                vga::update_status_bar(&s1, &format!(" App: {}", tail));
            },
        ) {
            Ok(r) => {
                rest_ok = r.restored_and_cleaned + r.restored_dat_wiped_zero;
                rest_fail += r.failed;
                for msg in r.sample_errors {
                    if deep_errs.len() < 6 {
                        deep_errs.push(format!("[.dat] {}", msg));
                    }
                }
            }
            Err(e) => {
                rest_fail += 1;
                deep_errs.push(format!("[.dat] {}", e));
            }
        }
    }

    if !deep.orphan_clean_dats.is_empty() {
        let r = ioc_cleaner::restore_orphan_dats(&mut writer, &deep.orphan_clean_dats, |c, tot, p| {
            vga::update_status_bar(&format!(" Restoring orphan .dat {}/{}", c, tot), p);
        });
        rest_ok += r.restored_and_cleaned;
        rest_fail += r.failed;
        for m in r.sample_errors {
            deep_errs.push(format!("[.dat] {}", m));
        }
    }

    let mut to_handle = deep.confirmed.clone();
    if include_heuristic {
        to_handle.extend(deep.heuristic.iter().cloned());
    }

    let mut renamed_q = 0usize;
    let mut disarmed_q = 0usize;
    let mut del_ok = 0usize;
    let mut wiped_ok = 0usize;
    let mut handle_fail = 0usize;

    if !to_handle.is_empty() {
        if quarantine_mode {
            match ioc_cleaner::quarantine_findings_list(&mut writer, &to_handle, |cur, tot, path| {
                let s1 = format!(" Quarantining (.infected) {}/{}", cur, tot);
                let tail = if path.len() > 72 {
                    &path[path.len() - 72..]
                } else {
                    path
                };
                vga::update_status_bar(&s1, &format!(" File: {}", tail));
            }) {
                Ok(q) => {
                    renamed_q = q.renamed_as_infected;
                    disarmed_q = q.disarmed_in_place;
                    handle_fail = q.failed;
                    for msg in q.sample_errors {
                        if deep_errs.len() < 6 {
                            deep_errs.push(format!("[Q] {}", msg));
                        }
                    }
                }
                Err(e) => {
                    handle_fail += 1;
                    deep_errs.push(format!("[Q] {}", e));
                }
            }
        } else {
            match ioc_cleaner::clean_findings_list(&mut writer, &to_handle, |cur, tot, path| {
                let s1 = format!(" Deleting Floxif PE {}/{}", cur, tot);
                let tail = if path.len() > 72 {
                    &path[path.len() - 72..]
                } else {
                    path
                };
                vga::update_status_bar(&s1, &format!(" File: {}", tail));
            }) {
                Ok(c) => {
                    del_ok = c.files_deleted;
                    wiped_ok = c.files_wiped_zero;
                    handle_fail = c.failed;
                    for msg in c.sample_errors {
                        if deep_errs.len() < 6 {
                            deep_errs.push(format!("[DEL] {}", msg));
                        }
                    }
                }
                Err(e) => {
                    handle_fail += 1;
                    deep_errs.push(format!("[DEL] {}", e));
                }
            }
        }
    }
    vga::update_status_bar("", "");

    vga::print_section("Floxif Repair & Quarantine Complete");
    vga::print_ok(&format!("Floxif PEs repaired (exact): {}", repair_ok));
    vga::print_ok(&format!("Apps restored from .exe.dat: {}", rest_ok));
    if quarantine_mode {
        vga::print_ok(&format!(
            "Quarantined as .infected   : {} (PE disarmed)",
            renamed_q
        ));
        if disarmed_q > 0 {
            vga::print_warn(&format!(
                "Disarmed in-place (non-exe): {} (B+ tree preserved)",
                disarmed_q
            ));
        }
    } else {
        vga::print_ok(&format!("Infected PEs deleted       : {}", del_ok));
        if wiped_ok > 0 {
            vga::print_warn(&format!(
                "Infected PEs zero-wiped 0B : {} (B+ tree preserved)",
                wiped_ok
            ));
        }
    }
    if rest_fail + handle_fail > 0 {
        vga::print_err(&format!(
            "Errors                     : {}",
            rest_fail + handle_fail
        ));
        for msg in deep_errs.iter().take(5) {
            vga::print_err(msg);
        }
    } else {
        vga::print_ok("Errors                     : 0");
    }
    vga::wait_for_enter("Return to Main Menu");
}

/// Finds the best matching `(catalog_index, wim_image_index, edition_name)` for `target`.
fn find_best_iso_edition<'a>(
    target: &DiscoveredWindowsTarget,
    catalog: &'a [InspectedIsoEntry],
) -> Option<(&'a InspectedIsoEntry, u32, &'a str)> {
    let inst = target.installed_os.as_ref();
    let mut fallback_ed: Option<(&InspectedIsoEntry, u32, &str)> = None;
    for entry in catalog {
        if entry.editions.is_empty() {
            continue;
        }
        for ed in &entry.editions {
            if let Some(os) = inst {
                match match_iso_edition(os, ed) {
                    EditionMatch::ExactMatch => return Some((entry, ed.index, &ed.name)),
                    EditionMatch::EditionMatchDifferentBuild => {
                        if fallback_ed.is_none() {
                            fallback_ed = Some((entry, ed.index, &ed.name));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    fallback_ed
}

/// Straight-through 1-Click Full Clean & Restore:
/// 1. Quick Virus Clean (symsrv.dll, dropper, temp, autorun.inf, Floxif AppInit_DLLs)
/// 2. Deep Floxif Scan (.exe.dat clean app restores + .infected quarantine)
/// 3. Factory ISO Windows System File Restore (auto-matched edition, configs protected)
fn run_full_clean_and_restore(
    target: Option<&DiscoveredWindowsTarget>,
    catalog: &[InspectedIsoEntry],
) {
    vga::print_banner();
    vga::print_section("Full Clean & Restore (Scanning...)");

    let Some(t) = target else {
        vga::print_err("No target Windows NTFS partition found.");
        vga::wait_for_enter("Back");
        return;
    };

    if t.volume_dirty || t.has_active_hiberfil {
        vga::print_err("Volume DIRTY or HIBERNATED — run full shutdown/chkdsk first.");
        vga::wait_for_enter("Back");
        return;
    }

    let target_part = t.slice.open_reader();
    let target_ntfs = match NtfsVolume::open(&target_part) {
        Ok(n) => n,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            vga::wait_for_enter("Back");
            return;
        }
    };

    // Phase 1: Quick IOC scan
    vga::print_line("[1/3] Scanning malware IOCs & AppInit_DLLs...");
    let ioc_rep = ioc_cleaner::scan_malware_iocs(&target_ntfs);
    let has_appinit = ioc_rep.registry_alerts.iter().any(|a| {
        a.value_name.eq_ignore_ascii_case("AppInit_DLLs")
            && a.value_data.to_ascii_lowercase().contains("symsrv.dll")
    });
    vga::print_ok(&format!(
        "IOCs: {} | Floxif AppInit: {}",
        ioc_rep.findings.len(),
        if has_appinit { "YES" } else { "No" }
    ));

    // Phase 2: Deep Floxif + .exe.dat scan (ALL non-Windows folders on C:\)
    vga::print_line("[2/4] Whole-disk Floxif PE + .exe.dat scan...");
    let mut deep = ioc_cleaner::scan_floxif_infected_binaries_with_progress(&target_ntfs, |p| {
        let s1 = format!(
            " [2/4] PEs:{} | .dat:{} | Repair:{} | Quar:{}",
            p.pe_files_scanned, p.restorable_pairs, p.repairable_floxif, p.confirmed_hits
        );
        let tail = if p.current_path.len() > 72 {
            &p.current_path[p.current_path.len() - 72..]
        } else {
            p.current_path
        };
        vga::update_status_bar(&s1, &format!(" {}", tail));
    });
    deep.exclude_already_queued(&ioc_rep.findings);
    vga::update_status_bar("", "");
    vga::print_ok(&format!(
        "Repair: {} | .dat: {} | Quar: {} | Sus: {}",
        deep.repairable_floxif.len(),
        deep.restorable_pairs.len(),
        deep.confirmed.len(),
        deep.heuristic.len()
    ));
    if deep.hit_scan_cap {
        vga::print_warn("Scan cap reached (250,000 PEs) - run secondary AV after boot!");
    }

    // Phase 2b: Scan for virus-locked NTFS permissions (DENY ACEs / empty DACLs)
    vga::print_line("[3/4] Scanning for virus-locked folder/file permissions...");
    let acl_rep = ntfs_acl::scan_locked_permissions_with_progress(&target_ntfs, |chk, lck, p| {
        let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
        vga::update_status_bar(&format!(" [3/4] ACLs checked:{} | Locked:{}", chk, lck), tail);
    });
    vga::update_status_bar("", "");
    vga::print_ok(&format!("Virus-locked ACLs found: {}", acl_rep.locked_items.len()));

    // Phase 3: Auto-matched Factory ISO audit (if an ISO is present on WINISOS)
    let matched_iso = find_best_iso_edition(t, catalog);
    let mut iso_restore_count = 0usize;
    let mut iso_label = String::from("None (no matching .iso on WINISOS)");

    let policy = RestorePolicy::default();
    let iso_plan_data = if let Some((entry, idx, ed_name)) = matched_iso {
        iso_label = format!("{} (Idx {}: {})", entry.source.filename, idx, ed_name);
        vga::print_line(&format!("[3/3] Auditing Windows files vs {} ...", entry.source.filename));
        let iso_part = entry.source.slice.open_reader();
        if let Ok(iso_ntfs) = NtfsVolume::open(&iso_part) {
            if let Ok(iso_file) = iso_ntfs.open_file_reader(&entry.source.filename) {
                if let Ok(iso) = IsoImage::open(&iso_file) {
                    if let Ok(wim_loc) = iso.find_windows_install_image() {
                        let wim_reader = wim_loc.open_reader(&iso_file);
                        if let Ok(wim) = WimArchive::open(&wim_reader) {
                            if let Ok(lookup) = wim.read_lookup_table() {
                                if let Ok(inv) = wim.list_image_files_filtered(&lookup, idx, &policy) {
                                    if let Ok(plan) = RestorePlan::build_with_progress(
                                        &target_ntfs,
                                        &policy,
                                        &inv.eligible_files,
                                        |p| {
                                            let pct = if p.total > 0 {
                                                (p.processed * 100) / p.total
                                            } else {
                                                100
                                            };
                                            let s1 = format!(
                                                " [3/3] Audit {:3}% ({}/{}) | Diff:{}",
                                                pct, p.processed, p.total, p.restore
                                            );
                                            let tail = if p.current_path.len() > 74 {
                                                &p.current_path[p.current_path.len() - 74..]
                                            } else {
                                                p.current_path
                                            };
                                            vga::update_status_bar(&s1, &format!(" {}", tail));
                                        },
                                    ) {
                                        vga::update_status_bar("", "");
                                        iso_restore_count = plan.restore_count;
                                        vga::print_ok(&format!(
                                            "Windows OS binaries: {} clean | {} modified",
                                            plan.clean_count, plan.restore_count
                                        ));
                                        Some((entry, idx, plan))
                                    } else {
                                        vga::update_status_bar("", "");
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        vga::print_warn("[3/3] No matching Windows .iso found — will run virus cleanup only.");
        None
    };

    let total_actions = ioc_rep.findings.len()
        + usize::from(has_appinit)
        + deep.restorable_pairs.len()
        + deep.orphan_clean_dats.len()
        + deep.repairable_floxif.len()
        + deep.confirmed.len()
        + acl_rep.locked_items.len()
        + iso_restore_count;

    if total_actions == 0 && deep.heuristic.is_empty() {
        vga::print_ok("System is already CLEAN! Nothing to change.");
        vga::wait_for_enter("Back");
        return;
    }

    vga::wait_for_enter("Continue");

    let hdr = [
        format!(
            "IOC:{} | Rep:{} | .dat:{} | Q:{} | ACL:{} | ISO:{}",
            ioc_rep.findings.len() + usize::from(has_appinit),
            deep.repairable_floxif.len(),
            deep.restorable_pairs.len(),
            deep.confirmed.len(),
            acl_rep.locked_items.len(),
            iso_restore_count
        ),
        format!("ISO: {}", iso_label),
    ];
    let mut menu = Vec::new();
    menu.push(String::from("Clean & Restore All Now"));
    if !deep.heuristic.is_empty() {
        menu.push(format!(
            "Clean & Restore All + Quarantine {} Suspect DLL(s)",
            deep.heuristic.len()
        ));
    }
    let cancel_idx = menu.len();
    menu.push(String::from("Cancel"));

    let pick = vga::select_menu(&hdr, "Full Clean & Restore", &menu);
    if pick == cancel_idx {
        return;
    }
    let include_heuristic = !deep.heuristic.is_empty() && pick == 1;

    // Execute all 3 phases!
    vga::print_banner();
    vga::print_section("Running Full Clean & Restore...");
    let mut writer = t.slice.open_writer();

    // Execute 1: Quick IOC + AppInit_DLLs
    let mut ioc_del = 0usize;
    let mut appinit_clr = 0usize;
    let mut errs = 0usize;
    let mut err_details: Vec<String> = Vec::new();
    let mut push_err = |tag: &str, msg: String| {
        if err_details.len() < 6 {
            err_details.push(format!("[{}] {}", tag, msg));
        }
    };

    if !ioc_rep.findings.is_empty() || has_appinit {
        match ioc_cleaner::clean_malware_iocs(&mut writer, &ioc_rep, false, |c, tot, p| {
            let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
            vga::update_status_bar(&format!(" [1/4] Cleaning IOC {}/{}", c, tot), tail);
        }) {
            Ok(r) => {
                ioc_del = r.files_deleted + r.files_wiped_zero + r.dirs_deleted;
                appinit_clr = r.appinit_keys_cleared;
                errs += r.failed;
                for m in r.sample_errors {
                    push_err("IOC", m);
                }
            }
            Err(e) => {
                errs += 1;
                push_err("IOC", format!("{}", e));
            }
        }
    }

    // Execute 2: Lossless Floxif PE repair + .exe.dat clean restores + quarantine (.infected)
    let mut rep_ok = 0usize;
    let mut rep_q_fallback = 0usize;
    if !deep.repairable_floxif.is_empty() {
        match ioc_cleaner::disinfect_floxif_list(&mut writer, &deep.repairable_floxif, |c, tot, p| {
            let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
            vga::update_status_bar(&format!(" [2/4] Disinfecting {}/{}", c, tot), tail);
        }) {
            Ok(r) => {
                rep_ok = r.disinfected;
                rep_q_fallback = r.quarantined_fallback;
                errs += r.failed;
                for m in r.sample_errors {
                    push_err("REPAIR", m);
                }
            }
            Err(e) => {
                errs += 1;
                push_err("REPAIR", format!("{}", e));
            }
        }
    }

    let mut dat_ok = 0usize;
    if !deep.restorable_pairs.is_empty() {
        match ioc_cleaner::restore_exe_dat_pairs(
            &mut writer,
            &deep.restorable_pairs,
            |c, tot, p| {
                let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
                vga::update_status_bar(&format!(" [2/4] Restoring .dat {}/{}", c, tot), tail);
            },
        ) {
            Ok(r) => {
                dat_ok = r.restored_and_cleaned + r.restored_dat_wiped_zero;
                errs += r.failed;
                for m in r.sample_errors {
                    push_err(".dat", m);
                }
            }
            Err(e) => {
                errs += 1;
                push_err(".dat", format!("{}", e));
            }
        }
    }

    if !deep.orphan_clean_dats.is_empty() {
        let r = ioc_cleaner::restore_orphan_dats(&mut writer, &deep.orphan_clean_dats, |c, tot, p| {
            vga::update_status_bar(&format!(" Restoring orphan .dat {}/{}", c, tot), p);
        });
        dat_ok += r.restored_and_cleaned;
        errs += r.failed;
        for m in r.sample_errors {
            push_err(".dat", m);
        }
    }

    let mut to_q = deep.confirmed.clone();
    if include_heuristic {
        to_q.extend(deep.heuristic.iter().cloned());
    }
    let mut q_ok = rep_q_fallback;
    if !to_q.is_empty() {
        match ioc_cleaner::quarantine_findings_list(&mut writer, &to_q, |c, tot, p| {
            let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
            vga::update_status_bar(&format!(" [2/4] Quarantining {}/{}", c, tot), tail);
        }) {
            Ok(q) => {
                q_ok = q.renamed_as_infected + q.disarmed_in_place;
                errs += q.failed;
                for m in q.sample_errors {
                    push_err("QUAR", m);
                }
            }
            Err(e) => {
                errs += 1;
                push_err("QUAR", format!("{}", e));
            }
        }
    }

    // Execute 2b: Unlock virus-locked folder/file permissions (ACLs)
    let mut acl_ok = 0usize;
    if !acl_rep.locked_items.is_empty() {
        match ntfs_acl::repair_locked_permissions(&mut writer, &acl_rep, |c, tot, p| {
            let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
            vga::update_status_bar(&format!(" [3/4] Unlocking ACL {}/{}", c, tot), tail);
        }) {
            Ok(r) => {
                acl_ok = r.unlocked_dirs + r.unlocked_files;
                errs += r.failed;
                for m in r.sample_errors {
                    push_err("ACL", m);
                }
            }
            Err(e) => {
                errs += 1;
                push_err("ACL", format!("{}", e));
            }
        }
    }

    // Execute 3: Windows ISO factory restore
    let mut os_restored = 0usize;
    if let Some((entry, _idx, plan)) = iso_plan_data {
        if plan.restore_count > 0 {
            let iso_part = entry.source.slice.open_reader();
            if let Ok(iso_ntfs) = NtfsVolume::open(&iso_part) {
                if let Ok(iso_file) = iso_ntfs.open_file_reader(&entry.source.filename) {
                    if let Ok(iso) = IsoImage::open(&iso_file) {
                        if let Ok(wim_loc) = iso.find_windows_install_image() {
                            let wim_reader = wim_loc.open_reader(&iso_file);
                            if let Ok(wim) = WimArchive::open(&wim_reader) {
                                if let Ok(lookup) = wim.read_lookup_table() {
                                    let tot = plan.items.len().max(1);
                                    for (i, item) in plan.items.iter().enumerate() {
                                        let PlannedAction::RestoreFromIso { factory_sha1, .. } =
                                            item.action
                                        else {
                                            continue;
                                        };
                                        let tail = if item.path.len() > 74 {
                                            &item.path[item.path.len() - 74..]
                                        } else {
                                            &item.path
                                        };
                                        vga::update_status_bar(
                                            &format!(" [4/4] OS Restore {}/{}", i + 1, tot),
                                            tail,
                                        );
                                        match wim.extract_file_by_sha1(&lookup, &factory_sha1) {
                                            Ok(bytes) => {
                                                match ntfs_write::replace_existing_file(
                                                    &mut writer,
                                                    &policy,
                                                    &item.path,
                                                    &bytes,
                                                    &factory_sha1,
                                                ) {
                                                    Ok(_) => os_restored += 1,
                                                    Err(e) => {
                                                        errs += 1;
                                                        push_err(
                                                            "ISO",
                                                            format!("{}: {}", item.path, e),
                                                        );
                                                    }
                                                }
                                            }
                                            Err(e) => {
                                                errs += 1;
                                                push_err(
                                                    "WIM",
                                                    format!("{}: {}", item.path, e),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    vga::update_status_bar("", "");

    vga::print_section("Full Clean & Restore Complete");
    vga::print_ok(&format!("IOCs cleaned           : {}", ioc_del));
    if appinit_clr > 0 {
        vga::print_ok(&format!("AppInit_DLLs cleared   : {}", appinit_clr));
    }
    vga::print_ok(&format!("Floxif PEs repaired    : {}", rep_ok));
    vga::print_ok(&format!(".exe.dat apps restored : {}", dat_ok));
    vga::print_ok(&format!("Quarantined (.infected): {}", q_ok));
    if acl_ok > 0 {
        vga::print_ok(&format!("Permissions unlocked   : {}", acl_ok));
    }
    vga::print_ok(&format!("Windows OS restored    : {}", os_restored));
    if errs > 0 {
        vga::print_err(&format!("Errors                 : {}", errs));
        for detail in &err_details {
            vga::print_err(detail);
        }
    } else {
        vga::print_ok("Errors                 : 0");
    }
    vga::wait_for_enter("Done");
}

/// Standalone menu action: scans & repairs virus-locked NTFS folder/file permissions (DENY ACEs).
fn run_acl_permission_repair(target: Option<&DiscoveredWindowsTarget>) {
    vga::print_banner();
    vga::print_section("Locked Folder / File Permission Scanner (ACLs)");

    let Some(t) = target else {
        vga::print_err("No target Windows NTFS partition found.");
        vga::wait_for_enter("Back");
        return;
    };

    let target_part = t.slice.open_reader();
    let target_ntfs = match NtfsVolume::open(&target_part) {
        Ok(n) => n,
        Err(e) => {
            vga::print_err(&format!("{}", e));
            vga::wait_for_enter("Back");
            return;
        }
    };

    vga::print_line("Analyzing $Secure::$SDS & scanning Program Files, Drivers, Users...");
    let rep = ntfs_acl::scan_locked_permissions_with_progress(&target_ntfs, |chk, lck, p| {
        let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
        vga::update_status_bar(&format!(" Checked:{} | Locked:{}", chk, lck), tail);
    });
    vga::update_status_bar("", "");

    vga::print_line(&format!("Items checked : {}", rep.entries_checked));
    if rep.locked_items.is_empty() {
        vga::print_ok("Locked items  : 0 (No DENY/empty ACL locks found)");
        vga::wait_for_enter("Back");
        return;
    }

    vga::print_warn(&format!("Locked items  : {}", rep.locked_items.len()));
    for item in rep.locked_items.iter().take(7) {
        let kind = if item.is_dir { "DIR " } else { "FILE" };
        let tail = if item.path.len() > 62 {
            &item.path[item.path.len() - 62..]
        } else {
            &item.path
        };
        vga::print_warn(&format!("[{}] {}", kind, tail));
    }
    if rep.locked_items.len() > 7 {
        vga::print_line(&format!("... +{} more", rep.locked_items.len() - 7));
    }

    if t.volume_dirty || t.has_active_hiberfil {
        vga::print_err("Volume DIRTY or HIBERNATED — cannot write.");
        vga::wait_for_enter("Back");
        return;
    }

    vga::wait_for_enter("Continue");

    let hdr = [format!("Locked folders/files: {}", rep.locked_items.len())];
    let items = [
        format!("Unlock {} Item(s) (Reset ACL + Unhide)", rep.locked_items.len()),
        String::from("Cancel"),
    ];
    if vga::select_menu(&hdr, "Fix Locked Permissions", &items) != 0 {
        return;
    }

    vga::print_banner();
    vga::print_section("Unlocking Permissions...");
    let mut writer = t.slice.open_writer();
    match ntfs_acl::repair_locked_permissions(&mut writer, &rep, |c, tot, p| {
        let tail = if p.len() > 74 { &p[p.len() - 74..] } else { p };
        vga::update_status_bar(&format!(" Unlocking {}/{}", c, tot), tail);
    }) {
        Ok(r) => {
            vga::update_status_bar("", "");
            vga::print_ok(&format!(
                "Unlocked {} folder(s) & {} file(s)",
                r.unlocked_dirs, r.unlocked_files
            ));
            if r.failed > 0 {
                vga::print_err(&format!("Errors: {}", r.failed));
                for msg in r.sample_errors.iter().take(4) {
                    vga::print_err(msg);
                }
            }
        }
        Err(e) => {
            vga::update_status_bar("", "");
            vga::print_err(&format!("Failed: {}", e));
        }
    }
    vga::wait_for_enter("Done");
}

fn run_offline_immunize(target: Option<&DiscoveredWindowsTarget>) {
    vga::print_banner();
    vga::print_section("Offline Floxif Immunization (SOFTWARE Hive Hardening)");

    let Some(t) = target else {
        vga::print_err("No target Windows NTFS partition detected.");
        vga::wait_for_enter("Back");
        return;
    };
    if t.volume_dirty || t.has_active_hiberfil {
        vga::print_err("Target NTFS volume is DIRTY or HIBERNATED — shut down cleanly first.");
        vga::wait_for_enter("Back");
        return;
    }

    let hdr = [
        String::from("Sets RequireSignedAppInit_DLLs = 1 offline in SOFTWARE hive"),
        String::from("(64-bit & WOW6432Node) & clears any Floxif symsrv.dll AppInit entry."),
        String::from("Preserves legitimately signed drivers (e.g. NVIDIA Optimus)."),
    ];
    let items = [
        String::from("Apply Offline Immunization Now"),
        String::from("Cancel"),
    ];
    if vga::select_menu(&hdr, "Immunize Windows (Offline)", &items) != 0 {
        return;
    }

    vga::print_banner();
    vga::print_section("Applying Offline Immunization...");
    let mut writer = t.slice.open_writer();
    match ntfs_write::harden_floxif_appinit_in_software(&mut writer) {
        Ok(rep) => {
            if rep.keys_hardened > 0 || rep.appinit_cleared > 0 {
                vga::print_ok(&format!(
                    "Hardened {} AppInit key(s) to RequireSignedAppInit_DLLs = 1 (verified).",
                    rep.keys_hardened
                ));
                if rep.appinit_cleared > 0 {
                    vga::print_ok(&format!("Cleared {} malicious symsrv.dll entry(s).", rep.appinit_cleared));
                }
            } else if rep.already_hardened > 0 {
                vga::print_ok(&format!(
                    "Already hardened ({} key(s) already RequireSignedAppInit_DLLs = 1).",
                    rep.already_hardened
                ));
            } else {
                vga::print_warn("RequireSignedAppInit_DLLs value not present in offline hive.");
            }
            vga::print_line("Tip: After booting Windows, run Floxif-Vaccine.exe once to also lock");
            vga::print_line("     Common Files\\System\\symsrv.dll\\ with an NTFS kernel DACL.");
        }
        Err(e) => vga::print_err(&format!("Offline immunization failed: {}", e)),
    }
    vga::wait_for_enter("Done");
}

/// Zero-allocation fixed-size stack writer for `#[panic_handler]`.
struct StackBuf {
    buf: [u8; 384],
    len: usize,
}

impl core::fmt::Write for StackBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len < self.buf.len() {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    use core::fmt::Write;
    let mut sb = StackBuf {
        buf: [0u8; 384],
        len: 0,
    };
    let _ = write!(sb, "{}", info);
    let msg = core::str::from_utf8(&sb.buf[..sb.len]).unwrap_or("Fatal panic");
    vga::print_raw_panic(msg);
    vga::wait_for_enter("Press ENTER to Cold Reboot");
    bios::cold_reboot()
}
