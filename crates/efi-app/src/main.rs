//! WinRestore EFI (`BOOTX64.EFI`)
//!
//! Standalone UEFI pre-boot application navigated strictly with **WASD / 4-Arrow keys + Enter**.
//! Detects offline installed Windows versions/editions (GPT & Legacy-BIOS MBR), lists all
//! Windows editions inside every attached `.iso` (FAT32, NTFS >4 GiB, raw UDF, or nested
//! inside a single VMware recovery `.iso`), decompresses WIM metadata (XPRESS/LZX), and
//! audits existing system binaries while strictly protecting all config files and registry hives.

#![no_std]
#![no_main]

extern crate alloc;

mod storage;
mod ui;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use recovery_core::ioc_cleaner::{self, AppraiserTaskStatus};
use recovery_core::iso::IsoImage;
use recovery_core::ntfs::NtfsVolume;
use recovery_core::ntfs_acl;
use recovery_core::ntfs_write;
use recovery_core::planner::{PlannedAction, RestorePlan};
use recovery_core::policy::RestorePolicy;
use recovery_core::wim::WimArchive;
use recovery_core::winver::{match_iso_edition, EditionMatch};
use recovery_core::{ExtentReader, ReadAt};
use storage::{
    inspect_iso_catalog, scan_all_storage, DiscoveredIsoSource, DiscoveredWindowsTarget,
    InspectedIsoEntry, PartitionReader, UefiBlockReader, UefiFileReader,
};
use uefi::prelude::*;
use uefi::runtime::{reset, ResetType};
use uefi::CString16;

/// Mandatory SBAT 1.0 metadata section required by UEFI Secure Boot Shim 15.4 / 16.1+.
/// Without a valid `.sbat` PE section, Shim refuses to chain-load `grubx64.efi` under Secure Boot.
const SBAT_CSV: &[u8] =
    b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n\
winrestore,1,WinRestore,winrestore,0.1.0,https://github.com/winrestore\n";

#[used]
#[link_section = ".sbat"]
static SBAT_SECTION: [u8; SBAT_CSV.len()] = {
    let mut arr = [0u8; SBAT_CSV.len()];
    let mut i = 0;
    while i < SBAT_CSV.len() {
        arr[i] = SBAT_CSV[i];
        i += 1;
    }
    arr
};

#[entry]
fn main() -> Status {
    loop {
        ui::print_banner();
        ui::print_section("Scanning Storage & Inspecting Windows ISO Catalog...");
        let scan = scan_all_storage();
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
                let gb = t.size_bytes / (1024 * 1024 * 1024);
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

        // Select target Windows partition if multiple exist.
        let selected_target: Option<&DiscoveredWindowsTarget> = if scan.windows_targets.len() > 1 {
            let mut target_items: Vec<String> = scan
                .windows_targets
                .iter()
                .map(|t| {
                    let os_desc = t
                        .installed_os
                        .as_ref()
                        .map(|o| o.summary())
                        .unwrap_or_else(|| String::from("Windows"));
                    format!(
                        "{} (Serial {:016X}, {} GiB)",
                        os_desc,
                        t.volume_serial,
                        t.size_bytes / (1024 * 1024 * 1024)
                    )
                })
                .collect();
            target_items.push(String::from("Power / Exit Menu"));
            let pick = ui::select_menu(&header, "Select Target Windows Installation", &target_items);
            if pick == target_items.len() - 1 {
                if handle_power_menu(&header) {
                    return Status::SUCCESS;
                }
                continue;
            }
            scan.windows_targets.get(pick)
        } else {
            scan.windows_targets.first()
        };

        // Main Menu
        let mut iso_menu_items: Vec<String> = Vec::new();
        let auto_idx = iso_menu_items.len();
        iso_menu_items.push(String::from("Full Clean & Restore (Auto)"));
        let ioc_idx = iso_menu_items.len();
        iso_menu_items.push(String::from("Quick Virus Clean (IOCs)"));
        let floxif_idx = iso_menu_items.len();
        iso_menu_items.push(String::from("Deep Floxif Scan (.exe.dat + Quarantine)"));
        let acl_idx = iso_menu_items.len();
        iso_menu_items.push(String::from("Fix Locked Permissions (ACLs)"));
        let imm_idx = iso_menu_items.len();
        iso_menu_items.push(String::from("Immunize Windows (Offline)"));
        let iso_start_idx = iso_menu_items.len();
        for entry in &catalog {
            let src_label = format_iso_source_label(&entry.source);
            if let Some(ref err) = entry.inspect_error {
                iso_menu_items.push(format!("{} [Err: {}]", src_label, err));
            } else {
                let best_badge = best_match_badge(selected_target, entry);
                iso_menu_items.push(format!(
                    "{} ({} eds){}",
                    src_label,
                    entry.editions.len(),
                    best_badge
                ));
            }
        }
        let rescan_idx = iso_menu_items.len();
        iso_menu_items.push(String::from("Rescan"));
        let power_idx = iso_menu_items.len();
        iso_menu_items.push(String::from("Power / Exit"));

        let choice = ui::select_menu(&header, "Main Menu", &iso_menu_items);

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
            if handle_power_menu(&header) {
                return Status::SUCCESS;
            }
            continue;
        }

        let entry = &catalog[choice - iso_start_idx];
        if entry.editions.is_empty() {
            ui::print_banner();
            ui::print_err(
                entry
                    .inspect_error
                    .as_deref()
                    .unwrap_or("Selected ISO contains no readable Windows WIM editions."),
            );
            ui::wait_for_enter("Return to ISO Menu");
            continue;
        }

        // Edition Selection Sub-Menu (WASD / Arrow Keys + Enter)
        let mut ed_items: Vec<String> = Vec::new();
        for ed in &entry.editions {
            let ver = ed.version_string.as_deref().unwrap_or("?");
            let ed_id = if ed.edition_id.is_empty() {
                "?"
            } else {
                &ed.edition_id
            };
            let badge = selected_target
                .and_then(|t| t.installed_os.as_ref())
                .map(|inst| match match_iso_edition(inst, ed) {
                    EditionMatch::ExactMatch => "  <-- EXACT MATCH",
                    EditionMatch::EditionMatchDifferentBuild => "  <-- EDITION MATCH (diff build)",
                    EditionMatch::ArchMismatch => "  [ARCH MISMATCH]",
                    EditionMatch::DifferentEdition => "",
                })
                .unwrap_or("");
            ed_items.push(format!(
                "Index {}: {} [{} / {}] v{}{}",
                ed.index,
                ed.name,
                ed.arch.as_str(),
                ed_id,
                ver,
                badge
            ));
        }
        let back_idx = ed_items.len();
        ed_items.push(String::from("Back to ISO Menu"));

        let ed_choice = ui::select_menu(
            &header,
            &format!("Select Edition Inside {}", format_iso_source_label(&entry.source)),
            &ed_items,
        );
        if ed_choice == back_idx {
            continue;
        }

        let wim_index = entry.editions[ed_choice].index;
        run_dry_run_audit(&entry.source, wim_index, selected_target);
    }
}

/// Power / Exit menu navigated strictly with WASD / Arrow Keys + Enter.
/// Returns `true` only if the user chooses to return to UEFI firmware.
fn handle_power_menu(header: &[String]) -> bool {
    let items = [
        String::from("Reboot"),
        String::from("Shutdown"),
        String::from("Exit to UEFI"),
        String::from("Back"),
    ];
    match ui::select_menu(header, "Power", &items) {
        0 => {
            reset(ResetType::COLD, Status::SUCCESS, None);
            false
        }
        1 => {
            reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
            false
        }
        2 => true,
        _ => false,
    }
}

fn format_iso_source_label(src: &DiscoveredIsoSource) -> String {
    match src {
        DiscoveredIsoSource::FatFile {
            path, size_bytes, ..
        } => format!("[FAT32] {} ({} MiB)", path, size_bytes / (1024 * 1024)),
        DiscoveredIsoSource::NtfsFile {
            volume_serial,
            filename,
            size_bytes,
            ..
        } => format!(
            "[NTFS {:016X}] \\{} ({} MiB)",
            volume_serial,
            filename,
            size_bytes / (1024 * 1024)
        ),
        DiscoveredIsoSource::RawBlock {
            label, size_bytes, ..
        } => format!("[RAW UDF] '{}' ({} MiB)", label, size_bytes / (1024 * 1024)),
        DiscoveredIsoSource::NestedInUdfMedia {
            outer_label, inner, ..
        } => format!(
            "[RECOVERY ISO '{}'] \\{} ({} MiB)",
            outer_label,
            inner.path,
            inner.size / (1024 * 1024)
        ),
    }
}

fn best_match_badge(
    target: Option<&DiscoveredWindowsTarget>,
    entry: &InspectedIsoEntry,
) -> &'static str {
    let Some(inst) = target.and_then(|t| t.installed_os.as_ref()) else {
        return "";
    };
    let mut saw_edition_match = false;
    for ed in &entry.editions {
        match match_iso_edition(inst, ed) {
            EditionMatch::ExactMatch => return "  <-- HAS EXACT MATCH",
            EditionMatch::EditionMatchDifferentBuild => saw_edition_match = true,
            _ => {}
        }
    }
    if saw_edition_match {
        "  <-- HAS EDITION MATCH"
    } else {
        ""
    }
}

fn run_dry_run_audit(
    src: &DiscoveredIsoSource,
    image_index: u32,
    target: Option<&DiscoveredWindowsTarget>,
) {
    ui::print_banner();
    ui::print_section("Decompressing WIM Metadata & Auditing Existing System Files");
    match src {
        DiscoveredIsoSource::FatFile {
            fs_handle, path, ..
        } => {
            if let Ok(path16) = CString16::try_from(path.as_str()) {
                match UefiFileReader::open_on_sfs(*fs_handle, &path16) {
                    Ok(r) => audit_with_iso_reader(&r, image_index, target),
                    Err(e) => ui::print_err(&format!("{}", e)),
                }
            }
        }
        DiscoveredIsoSource::NtfsFile {
            partition,
            filename,
            ..
        } => {
            let Ok(part_reader) = PartitionReader::open(*partition) else {
                ui::print_err("Failed to open NTFS ISO partition");
                return;
            };
            let Ok(ntfs) = NtfsVolume::open(&part_reader) else {
                ui::print_err("Failed to open NTFS ISO volume");
                return;
            };
            match ntfs.open_file_reader(filename) {
                Ok(iso_reader) => audit_with_iso_reader(&iso_reader, image_index, target),
                Err(e) => ui::print_err(&format!("{}", e)),
            }
        }
        DiscoveredIsoSource::RawBlock { handle, .. } => match UefiBlockReader::open(*handle) {
            Ok(r) => audit_with_iso_reader(&r, image_index, target),
            Err(e) => ui::print_err(&format!("{}", e)),
        },
        DiscoveredIsoSource::NestedInUdfMedia {
            block_handle,
            inner,
            ..
        } => match UefiBlockReader::open(*block_handle) {
            Ok(outer) => {
                let inner_reader = ExtentReader::new(&outer, inner.extents.clone(), inner.size);
                audit_with_iso_reader(&inner_reader, image_index, target);
            }
            Err(e) => ui::print_err(&format!("{}", e)),
        },
    }
}

fn audit_with_iso_reader<R: ReadAt>(
    reader: &R,
    image_index: u32,
    target: Option<&DiscoveredWindowsTarget>,
) {
    let iso = match IsoImage::open(reader) {
        Ok(i) => i,
        Err(e) => {
            ui::print_err(&format!("{}", e));
            return;
        }
    };
    let wim_loc = match iso.find_windows_install_image() {
        Ok(l) => l,
        Err(e) => {
            ui::print_err(&format!("{}", e));
            return;
        }
    };
    let wim_reader = wim_loc.open_reader(reader);
    let wim = match WimArchive::open(&wim_reader) {
        Ok(w) => w,
        Err(e) => {
            ui::print_err(&format!("{}", e));
            return;
        }
    };

    ui::print_line("Reading WIM SHA-1 lookup table...");
    let lookup = match wim.read_lookup_table() {
        Ok(l) => l,
        Err(e) => {
            ui::print_err(&format!("{}", e));
            return;
        }
    };
    ui::print_ok(&format!("Loaded {} WIM resource entries.", lookup.len()));

    let meta_size_mb = wim
        .get_image_metadata_resource(&lookup, image_index)
        .map(|m| m.resource.original_size / (1024 * 1024))
        .unwrap_or(0);
    ui::print_line(&format!(
        "Decompressing metadata for image index {} ({} MiB)...",
        image_index, meta_size_mb
    ));
    let policy = RestorePolicy::default();
    let inv = match wim.list_image_files_filtered(&lookup, image_index, &policy) {
        Ok(f) => f,
        Err(e) => {
            ui::print_err(&format!("{}", e));
            return;
        }
    };
    ui::print_ok(&format!(
        "Scanned {} WIM files ({} eligible system binaries).",
        inv.total_files_in_wim,
        inv.eligible_files.len()
    ));

    let Some(t) = target else {
        ui::print_warn("No target Windows NTFS partition selected; skipping NTFS hash diff.");
        return;
    };

    let Ok(part_reader) = PartitionReader::open(t.location) else {
        ui::print_err("Could not reopen target Windows partition");
        return;
    };
    let Ok(ntfs) = NtfsVolume::open(&part_reader) else {
        ui::print_err("Could not mount target Windows NTFS volume");
        return;
    };

    ui::print_line("Comparing existing target system binaries against factory SHA-1 hashes...");
    let plan = match RestorePlan::build_with_progress(
        &ntfs,
        &policy,
        &inv.eligible_files,
        |p| {
            if p.processed % 500 == 0 || p.processed == p.total {
                let pct = if p.total > 0 {
                    (p.processed * 100) / p.total
                } else {
                    100
                };
                ui::print_line(&format!(
                    "  [{:3}%] {}/{} | Clean: {} | Diff: {} | Missing: {}",
                    pct, p.processed, p.total, p.clean, p.restore, p.missing
                ));
            }
        },
    ) {
        Ok(p) => p,
        Err(e) => {
            ui::print_err(&format!("Audit error: {}", e));
            return;
        }
    };

    ui::print_section("Audit Results");
    ui::print_ok(&format!(
        "Clean: {} | Modified: {} | Protected: {} | Missing: {}",
        plan.clean_count,
        plan.restore_count,
        inv.skipped_config_count + plan.skipped_config_count,
        plan.skipped_missing_count
    ));

    let mut shown = 0usize;
    for item in &plan.items {
        if matches!(item.action, PlannedAction::RestoreFromIso { .. }) {
            if shown < 10 {
                ui::print_warn(&item.path);
            }
            shown += 1;
        }
    }
    if shown > 10 {
        ui::print_line(&format!("... +{} more", shown - 10));
    }

    if plan.restore_count == 0 {
        ui::wait_for_enter("Back");
        return;
    }

    if t.volume_dirty || t.has_active_hiberfil {
        ui::print_err("Volume DIRTY or HIBERNATED â€” cannot write.");
        ui::wait_for_enter("Back");
        return;
    }

    ui::wait_for_enter("Continue");

    let confirm_header = [format!("Modified system files: {}", plan.restore_count)];
    let confirm_items = [
        format!("Restore {} file(s) from ISO", plan.restore_count),
        String::from("Cancel"),
    ];
    if ui::select_menu(&confirm_header, "Restore System Files", &confirm_items) != 0 {
        return;
    }

    // Release read-only PartitionReader before opening read-write PartitionReader on same BlockIO handle
    drop(ntfs);
    drop(part_reader);

    ui::print_banner();
    ui::print_section("Restoring Modified System Files from Factory ISO");
    let Ok(mut writer) = PartitionReader::open(t.location) else {
        ui::print_err("Failed to open target NTFS partition for writing");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };

    let mut restored = 0usize;
    let mut failed = 0usize;
    let total_to_restore = plan.items.len();

    for (idx, item) in plan.items.iter().enumerate() {
        let PlannedAction::RestoreFromIso { factory_sha1, .. } = item.action else {
            continue;
        };
        if idx % 10 == 0 || idx + 1 == total_to_restore {
            ui::print_line(&format!(
                "  [{}/{}] Restoring {} ...",
                idx + 1,
                total_to_restore,
                item.path
            ));
        }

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
                        if failed <= 10 {
                            ui::print_err(&format!("Write failed ({}): {}", item.path, e));
                        }
                    }
                }
            }
            Err(e) => {
                failed += 1;
                if failed <= 10 {
                    ui::print_err(&format!("WIM extract failed ({}): {}", item.path, e));
                }
            }
        }
    }

    ui::print_section("Restoration Complete");
    ui::print_ok(&format!("Restored & SHA-1 verified : {}", restored));
    if failed > 0 {
        ui::print_warn(&format!("Failed / skipped          : {}", failed));
    } else {
        ui::print_ok("Failed                    : 0");
    }
    ui::print_line(&format!(
        "Protected config/hives    : {} (UNTOUCHED)",
        inv.skipped_config_count + plan.skipped_config_count
    ));
    ui::wait_for_enter("Return to Main Menu");
}

fn run_malware_ioc_cleaner(target: Option<&DiscoveredWindowsTarget>) {
    ui::print_banner();
    ui::print_section("Offline Malware IOC Scanner (Read-Only Scan)");

    let Some(t) = target else {
        ui::print_err("No target Windows NTFS partition found.");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };

    let Ok(part_reader) = PartitionReader::open(t.location) else {
        ui::print_err("Could not open target Windows partition.");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };
    let Ok(ntfs) = NtfsVolume::open(&part_reader) else {
        ui::print_err("Could not mount target Windows NTFS volume.");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };

    ui::print_line("Scanning Program Files, Drivers, all Users\\* profiles, Tasks & hives...");
    let report = ioc_cleaner::scan_malware_iocs(&ntfs);
    drop(ntfs);
    drop(part_reader);

    ui::print_line(&format!(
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
            ui::print_ok("Task 'Microsoft Compatibility Appraiser': Not present");
        }
        AppraiserTaskStatus::StandardWindows => {
            ui::print_ok("Task 'Microsoft Compatibility Appraiser': Standard Windows (clean)");
        }
        AppraiserTaskStatus::Tampered(why) => {
            ui::print_err(&format!("Task 'Microsoft Compatibility Appraiser': {}", why));
        }
    }

    if report.registry_alerts.is_empty() {
        ui::print_ok("Registry Run/RunOnce/AppInit_DLLs audit (read-only): 0 alerts");
    } else {
        ui::print_warn(&format!(
            "Registry persistence alerts (read-only): {}",
            report.registry_alerts.len()
        ));
        for alert in report.registry_alerts.iter().take(6) {
            ui::print_warn(&format!(
                "  [{}] {}\\{} = {}",
                alert.hive, alert.key, alert.value_name, alert.value_data
            ));
        }
    }

    let has_appinit_alert = report
        .registry_alerts
        .iter()
        .any(|a| a.value_name.eq_ignore_ascii_case("AppInit_DLLs") && a.value_data.to_ascii_lowercase().contains("symsrv.dll"));

    if report.findings.is_empty() && !has_appinit_alert {
        ui::print_ok("Malware IOC files/dirs found: 0 (Target looks clean!)");
        if matches!(report.appraiser_task, AppraiserTaskStatus::StandardWindows) {
            ui::wait_for_enter("Continue");
            let hdr = [
                String::from("0 malware IOC files/dirs detected."),
                String::from("Task 'Microsoft Compatibility Appraiser' is standard Windows."),
            ];
            let items = [
                String::from("Back to Main Menu (Keep Clean Windows Task)"),
                String::from("Delete 'Microsoft Compatibility Appraiser' Task Anyway"),
            ];
            if ui::select_menu(&hdr, "Optional Scheduled Task Removal", &items) != 1 {
                return;
            }
            execute_efi_ioc_clean(t, &report, true);
        } else {
            ui::wait_for_enter("Return to Main Menu");
        }
        return;
    }

    ui::print_warn(&format!(
        "Malware IOC files/dirs detected: {}",
        report.findings.len()
    ));
    for f in report.findings.iter().take(12) {
        let kind = if f.is_dir { "DIR " } else { "FILE" };
        ui::print_warn(&format!("  [{} {}] {}", f.category.tag(), kind, f.path));
    }
    if report.findings.len() > 12 {
        ui::print_line(&format!(
            "  ... and {} more IOC item(s).",
            report.findings.len() - 12
        ));
    }

    if t.volume_dirty || t.has_active_hiberfil {
        ui::print_err(
            "Target NTFS volume is DIRTY or HIBERNATED (Fast Startup). Refusing unsafe writes!",
        );
        ui::wait_for_enter("Return to Main Menu");
        return;
    }

    ui::wait_for_enter("Continue");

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

    let pick = ui::select_menu(&confirm_header, "Clean Malware IOCs", &confirm_items);
    if pick == cancel_idx {
        return;
    }
    execute_efi_ioc_clean(t, &report, has_clean_task && pick == 1);
}

fn execute_efi_ioc_clean(
    t: &DiscoveredWindowsTarget,
    report: &ioc_cleaner::IocScanReport,
    also_delete_clean_task: bool,
) {
    if t.volume_dirty || t.has_active_hiberfil {
        ui::print_banner();
        ui::print_err("Target NTFS volume is DIRTY or HIBERNATED. Refusing unsafe writes!");
        ui::wait_for_enter("Return to Main Menu");
        return;
    }

    ui::print_banner();
    ui::print_section("Cleaning Detected Malware IOCs Offline");
    let Ok(mut writer) = PartitionReader::open(t.location) else {
        ui::print_err("Failed to open target NTFS partition for writing.");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };

    let res = ioc_cleaner::clean_malware_iocs(
        &mut writer,
        report,
        also_delete_clean_task,
        |cur, tot, path| {
            ui::print_line(&format!("  [{}/{}] Cleaning {} ...", cur, tot, path));
        },
    );

    match res {
        Ok(c) => {
            ui::print_section("Malware IOC Cleanup Complete");
            ui::print_ok(&format!("Files deleted (unlinked)   : {}", c.files_deleted));
            ui::print_ok(&format!("Dirs deleted (unlinked)    : {}", c.dirs_deleted));
            if c.appinit_keys_cleared > 0 {
                ui::print_ok(&format!(
                    "Floxif AppInit_DLLs cleared: {}",
                    c.appinit_keys_cleared
                ));
            }
            if c.files_wiped_zero > 0 {
                ui::print_warn(&format!(
                    "Files zero-wiped (0 bytes) : {} (B+ tree preserved)",
                    c.files_wiped_zero
                ));
            }
            if c.dirs_left_empty > 0 {
                ui::print_line(&format!(
                    "Empty dirs kept (B+ tree)  : {}",
                    c.dirs_left_empty
                ));
            }
            if c.failed > 0 {
                ui::print_err(&format!("Errors                     : {}", c.failed));
                for err in c.sample_errors.iter().take(6) {
                    ui::print_err(err);
                }
            } else {
                ui::print_ok("Errors                     : 0");
            }
        }
        Err(e) => {
            ui::print_err(&format!("Cleanup aborted: {}", e));
        }
    }
    ui::wait_for_enter("Return to Main Menu");
}

fn run_deep_floxif_scan(target: Option<&DiscoveredWindowsTarget>) {
    ui::print_banner();
    ui::print_section("Deep Floxif / Pioneer PE + .exe.dat Recovery Scanner");

    let Some(t) = target else {
        ui::print_err("No target Windows NTFS partition found.");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };

    let Ok(part_reader) = PartitionReader::open(t.location) else {
        ui::print_err("Could not open target Windows partition.");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };
    let Ok(ntfs) = NtfsVolume::open(&part_reader) else {
        ui::print_err("Could not mount target Windows NTFS volume.");
        ui::wait_for_enter("Return to Main Menu");
        return;
    };

    ui::print_line("Scanning ALL non-Windows folders on C:\\ (depth 14, up to 60k PEs)...");
    ui::print_line("Detects .exe.dat pairs + exact Floxif.H (0x3A/0xC5/0xD6) lossless repair");

    let deep = ioc_cleaner::scan_floxif_infected_binaries_with_progress(&ntfs, |p| {
        if p.pe_files_scanned > 0 && p.pe_files_scanned % 256 == 0 {
            ui::print_line(&format!(
                "  PEs: {} ({} dirs) | Repair: {} | .dat: {} | Quar: {} | Sus: {}",
                p.pe_files_scanned,
                p.dirs_visited,
                p.repairable_floxif,
                p.restorable_pairs,
                p.confirmed_hits,
                p.heuristic_hits
            ));
        }
    });
    drop(ntfs);
    drop(part_reader);

    ui::print_section("Deep Floxif & .exe.dat Scan Results");
    ui::print_line(&format!(
        "Scanned {} PE binaries across {} dirs{}",
        deep.pe_files_scanned,
        deep.dirs_visited,
        if deep.hit_scan_cap { " (cap reached)" } else { "" }
    ));

    if deep.repairable_floxif.is_empty() {
        ui::print_ok("Lossless Floxif.H repairable  : 0");
    } else {
        ui::print_warn(&format!(
            "Lossless Floxif.H repairable  : {} (exact bit-for-bit repair!)",
            deep.repairable_floxif.len()
        ));
    }
    if deep.restorable_pairs.is_empty() {
        ui::print_ok("Recoverable .exe.dat -> .exe  : 0");
    } else {
        ui::print_warn(&format!(
            "Recoverable .exe.dat -> .exe  : {}",
            deep.restorable_pairs.len()
        ));
    }
    if deep.confirmed.is_empty() {
        ui::print_ok("Unrepairable Floxif (quarant.): 0");
    } else {
        ui::print_err(&format!(
            "Unrepairable Floxif (quarant.): {}",
            deep.confirmed.len()
        ));
    }
    if !deep.heuristic.is_empty() {
        ui::print_warn(&format!(
            "Heuristic suspect PE32 DLLs   : {}",
            deep.heuristic.len()
        ));
    }
    if deep.hit_scan_cap {
        ui::print_warn("Scan cap reached (250,000 PEs) - deep folders may be unscanned!");
    }

    let mut shown = 0usize;
    for p in &deep.repairable_floxif {
        if shown < 12 {
            ui::print_warn(&format!("  [REPAIR ] {}", p));
        }
        shown += 1;
    }
    for pair in &deep.restorable_pairs {
        if shown < 12 {
            ui::print_warn(&format!("  [RESTORE] {}", pair.target_exe_path));
        }
        shown += 1;
    }
    for f in deep.confirmed.iter().chain(deep.heuristic.iter()) {
        if shown < 12 {
            ui::print_warn(&format!("  [{}] {}", f.category.tag(), f.path));
        }
        shown += 1;
    }
    if shown > 12 {
        ui::print_line(&format!("  ... and {} more item(s).", shown - 12));
    }

    if deep.restorable_pairs.is_empty()
        && deep.orphan_clean_dats.is_empty()
        && deep.repairable_floxif.is_empty()
        && deep.confirmed.is_empty()
        && deep.heuristic.is_empty()
    {
        ui::wait_for_enter("Back");
        return;
    }

    if t.volume_dirty || t.has_active_hiberfil {
        ui::print_err("Target NTFS volume is DIRTY or HIBERNATED. Refusing unsafe writes!");
        ui::wait_for_enter("Back");
        return;
    }

    ui::wait_for_enter("Continue");

    let hdr = [format!(
        "Repair:{} | .dat:{} | Quarantine:{} | Sus:{}",
        deep.repairable_floxif.len(),
        deep.restorable_pairs.len(),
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

    let pick = ui::select_menu(&hdr, "Floxif Action", &items);
    if pick == cancel_idx {
        return;
    }
    let (quarantine_mode, include_heuristic) = actions[pick];

    ui::print_banner();
    ui::print_section("Repairing & Quarantining Floxif Files...");
    let Ok(mut writer) = PartitionReader::open(t.location) else {
        ui::print_err("Failed to open target NTFS partition for writing.");
        ui::wait_for_enter("Back");
        return;
    };

    let mut repair_ok = 0usize;
    let mut rest_ok = 0usize;
    let mut rest_fail = 0usize;
    let mut deep_errs: Vec<String> = Vec::new();

    if !deep.repairable_floxif.is_empty() {
        match ioc_cleaner::disinfect_floxif_list(&mut writer, &deep.repairable_floxif, |cur, tot, path| {
            ui::print_line(&format!("  [{}/{}] Repairing {} ...", cur, tot, path));
        }) {
            Ok(r) => {
                repair_ok = r.disinfected;
                rest_fail += r.failed;
                if r.quarantined_fallback > 0 {
                    deep_errs.push(format!(
                        "[REPAIR] {} file(s) failed verify -> quarantined .infected",
                        r.quarantined_fallback
                    ));
                }
                for m in r.sample_errors {
                    deep_errs.push(format!("[REPAIR] {}", m));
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
                ui::print_line(&format!("  [{}/{}] Restoring {} ...", cur, tot, path));
            },
        ) {
            Ok(r) => {
                rest_ok = r.restored_and_cleaned + r.restored_dat_wiped_zero;
                rest_fail += r.failed;
                for m in r.sample_errors {
                    deep_errs.push(format!("[.dat] {}", m));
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
            ui::print_line(&format!("  Restore orphan .dat {}/{}: {}", c, tot, p));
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
                ui::print_line(&format!(
                    "  [{}/{}] Quarantining {}.infected ...",
                    cur, tot, path
                ));
            }) {
                Ok(q) => {
                    renamed_q = q.renamed_as_infected;
                    disarmed_q = q.disarmed_in_place;
                    handle_fail = q.failed;
                }
                Err(e) => ui::print_err(&format!("Quarantine aborted: {}", e)),
            }
        } else {
            match ioc_cleaner::clean_findings_list(&mut writer, &to_handle, |cur, tot, path| {
                ui::print_line(&format!("  [{}/{}] Deleting {} ...", cur, tot, path));
            }) {
                Ok(c) => {
                    del_ok = c.files_deleted;
                    wiped_ok = c.files_wiped_zero;
                    handle_fail = c.failed;
                }
                Err(e) => ui::print_err(&format!("Cleanup aborted: {}", e)),
            }
        }
    }

    ui::print_section("Floxif Repair & Quarantine Complete");
    ui::print_ok(&format!("Floxif PEs repaired (exact): {}", repair_ok));
    ui::print_ok(&format!("Apps restored from .exe.dat: {}", rest_ok));
    if quarantine_mode {
        ui::print_ok(&format!(
            "Quarantined as .infected   : {} (PE disarmed)",
            renamed_q
        ));
        if disarmed_q > 0 {
            ui::print_warn(&format!(
                "Disarmed in-place (non-exe): {} (B+ tree preserved)",
                disarmed_q
            ));
        }
    } else {
        ui::print_ok(&format!("Infected PEs deleted       : {}", del_ok));
        if wiped_ok > 0 {
            ui::print_warn(&format!(
                "Infected PEs zero-wiped 0B : {} (B+ tree preserved)",
                wiped_ok
            ));
        }
    }
    if rest_fail + handle_fail > 0 {
        ui::print_err(&format!(
            "Errors                     : {}",
            rest_fail + handle_fail
        ));
        for msg in deep_errs.iter().take(8) {
            ui::print_err(msg);
        }
    } else {
        ui::print_ok("Errors                     : 0");
    }
    ui::wait_for_enter("Return to Main Menu");
}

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

fn build_plan_for_iso_source(
    src: &DiscoveredIsoSource,
    image_index: u32,
    target_ntfs: &NtfsVolume<'_, PartitionReader>,
    policy: &RestorePolicy,
) -> Option<RestorePlan> {
    let build_with = |r: &dyn ReadAt| -> Option<RestorePlan> {
        let iso = IsoImage::open(r).ok()?;
        let wim_loc = iso.find_windows_install_image().ok()?;
        let wim_reader = wim_loc.open_reader(r);
        let wim = WimArchive::open(&wim_reader).ok()?;
        let lookup = wim.read_lookup_table().ok()?;
        let inv = wim.list_image_files_filtered(&lookup, image_index, policy).ok()?;
        RestorePlan::build_with_progress(target_ntfs, policy, &inv.eligible_files, |p| {
            if p.processed % 1000 == 0 || p.processed == p.total {
                let pct = if p.total > 0 { (p.processed * 100) / p.total } else { 100 };
                ui::print_line(&format!("  [{:3}%] {}/{} | Diff: {}", pct, p.processed, p.total, p.restore));
            }
        })
        .ok()
    };

    match src {
        DiscoveredIsoSource::FatFile { fs_handle, path, .. } => {
            let p16 = CString16::try_from(path.as_str()).ok()?;
            let r = UefiFileReader::open_on_sfs(*fs_handle, &p16).ok()?;
            build_with(&r)
        }
        DiscoveredIsoSource::NtfsFile { partition, filename, .. } => {
            let part = PartitionReader::open(*partition).ok()?;
            let ntfs = NtfsVolume::open(&part).ok()?;
            let r = ntfs.open_file_reader(filename).ok()?;
            build_with(&r)
        }
        DiscoveredIsoSource::RawBlock { handle, .. } => {
            let r = UefiBlockReader::open(*handle).ok()?;
            build_with(&r)
        }
        DiscoveredIsoSource::NestedInUdfMedia { block_handle, inner, .. } => {
            let outer = UefiBlockReader::open(*block_handle).ok()?;
            let r = ExtentReader::new(&outer, inner.extents.clone(), inner.size);
            build_with(&r)
        }
    }
}

fn restore_plan_from_iso_source(
    src: &DiscoveredIsoSource,
    plan: &RestorePlan,
    writer: &mut PartitionReader,
    policy: &RestorePolicy,
) -> (usize, usize, Vec<String>) {
    let mut restored = 0usize;
    let mut errs = 0usize;
    let mut err_msgs: Vec<String> = Vec::new();
    let mut run_with = |r: &dyn ReadAt, restored: &mut usize, errs: &mut usize, msgs: &mut Vec<String>| {
        let Ok(iso) = IsoImage::open(r) else { *errs += 1; msgs.push(String::from("[ISO] Failed opening ISO")); return; };
        let Ok(wim_loc) = iso.find_windows_install_image() else { *errs += 1; msgs.push(String::from("[ISO] Missing install.wim")); return; };
        let wim_reader = wim_loc.open_reader(r);
        let Ok(wim) = WimArchive::open(&wim_reader) else { *errs += 1; msgs.push(String::from("[WIM] Failed opening WIM")); return; };
        let Ok(lookup) = wim.read_lookup_table() else { *errs += 1; msgs.push(String::from("[WIM] Failed reading lookup table")); return; };
        for item in &plan.items {
            let PlannedAction::RestoreFromIso { factory_sha1, .. } = item.action else { continue };
            match wim.extract_file_by_sha1(&lookup, &factory_sha1) {
                Ok(bytes) => {
                    match ntfs_write::replace_existing_file(writer, policy, &item.path, &bytes, &factory_sha1) {
                        Ok(_) => *restored += 1,
                        Err(e) => {
                            *errs += 1;
                            if msgs.len() < 8 {
                                msgs.push(format!("[ISO] {}: {}", item.path, e));
                            }
                        }
                    }
                }
                Err(e) => {
                    *errs += 1;
                    if msgs.len() < 8 {
                        msgs.push(format!("[WIM] {}: {}", item.path, e));
                    }
                }
            }
        }
    };

    match src {
        DiscoveredIsoSource::FatFile { fs_handle, path, .. } => {
            if let Ok(p16) = CString16::try_from(path.as_str()) {
                if let Ok(r) = UefiFileReader::open_on_sfs(*fs_handle, &p16) {
                    run_with(&r, &mut restored, &mut errs, &mut err_msgs);
                }
            }
        }
        DiscoveredIsoSource::NtfsFile { partition, filename, .. } => {
            if let Ok(part) = PartitionReader::open(*partition) {
                if let Ok(ntfs) = NtfsVolume::open(&part) {
                    if let Ok(r) = ntfs.open_file_reader(filename) {
                        run_with(&r, &mut restored, &mut errs, &mut err_msgs);
                    }
                }
            }
        }
        DiscoveredIsoSource::RawBlock { handle, .. } => {
            if let Ok(r) = UefiBlockReader::open(*handle) {
                run_with(&r, &mut restored, &mut errs, &mut err_msgs);
            }
        }
        DiscoveredIsoSource::NestedInUdfMedia { block_handle, inner, .. } => {
            if let Ok(outer) = UefiBlockReader::open(*block_handle) {
                let r = ExtentReader::new(&outer, inner.extents.clone(), inner.size);
                run_with(&r, &mut restored, &mut errs, &mut err_msgs);
            }
        }
    }
    (restored, errs, err_msgs)
}

fn run_full_clean_and_restore(
    target: Option<&DiscoveredWindowsTarget>,
    catalog: &[InspectedIsoEntry],
) {
    ui::print_banner();
    ui::print_section("Full Clean & Restore (Scanning...)");

    let Some(t) = target else {
        ui::print_err("No target Windows NTFS partition found.");
        ui::wait_for_enter("Back");
        return;
    };

    if t.volume_dirty || t.has_active_hiberfil {
        ui::print_err("Volume DIRTY or HIBERNATED â€” run full shutdown/chkdsk first.");
        ui::wait_for_enter("Back");
        return;
    }

    let Ok(part_reader) = PartitionReader::open(t.location) else {
        ui::print_err("Could not open target Windows partition.");
        ui::wait_for_enter("Back");
        return;
    };
    let Ok(target_ntfs) = NtfsVolume::open(&part_reader) else {
        ui::print_err("Could not mount target Windows NTFS volume.");
        ui::wait_for_enter("Back");
        return;
    };

    // Phase 1: Quick IOC scan
    ui::print_line("[1/3] Scanning malware IOCs & AppInit_DLLs...");
    let ioc_rep = ioc_cleaner::scan_malware_iocs(&target_ntfs);
    let has_appinit = ioc_rep.registry_alerts.iter().any(|a| {
        a.value_name.eq_ignore_ascii_case("AppInit_DLLs")
            && a.value_data.to_ascii_lowercase().contains("symsrv.dll")
    });
    ui::print_ok(&format!(
        "IOCs: {} | Floxif AppInit: {}",
        ioc_rep.findings.len(),
        if has_appinit { "YES" } else { "No" }
    ));

    // Phase 2: Deep Floxif + .exe.dat scan (ALL non-Windows folders on C:\)
    ui::print_line("[2/4] Whole-disk Floxif PE + .exe.dat scan...");
    let mut deep = ioc_cleaner::scan_floxif_infected_binaries_with_progress(&target_ntfs, |p| {
        if p.pe_files_scanned > 0 && p.pe_files_scanned % 256 == 0 {
            ui::print_line(&format!(
                "  PEs: {} | Repair: {} | .dat: {} | Quar: {} | Sus: {}",
                p.pe_files_scanned,
                p.repairable_floxif,
                p.restorable_pairs,
                p.confirmed_hits,
                p.heuristic_hits
            ));
        }
    });
    deep.exclude_already_queued(&ioc_rep.findings);
    ui::print_ok(&format!(
        "Repair: {} | .dat: {} | Quar: {} | Sus: {}",
        deep.repairable_floxif.len(),
        deep.restorable_pairs.len(),
        deep.confirmed.len(),
        deep.heuristic.len()
    ));
    if deep.hit_scan_cap {
        ui::print_warn("Scan cap reached (250,000 PEs) - run secondary AV after boot!");
    }

    // Phase 2b: Scan for virus-locked NTFS permissions (DENY ACEs / empty DACLs)
    ui::print_line("[3/4] Scanning for virus-locked folder/file permissions...");
    let acl_rep = ntfs_acl::scan_locked_permissions_with_progress(&target_ntfs, |chk, lck, _| {
        if chk % 1024 == 0 {
            ui::print_line(&format!("  ACLs checked: {} | Locked: {}", chk, lck));
        }
    });
    ui::print_ok(&format!("Virus-locked ACLs found: {}", acl_rep.locked_items.len()));

    // Phase 3: Auto-matched Factory ISO audit
    let policy = RestorePolicy::default();
    let matched_iso = find_best_iso_edition(t, catalog);
    let mut iso_restore_count = 0usize;
    let mut iso_label = String::from("None (no matching .iso on WINISOS)");
    let iso_plan_data = if let Some((entry, idx, ed_name)) = matched_iso {
        iso_label = format!("{} (Idx {}: {})", format_iso_source_label(&entry.source), idx, ed_name);
        ui::print_line(&format!("[3/3] Auditing Windows files vs {} ...", ed_name));
        if let Some(plan) = build_plan_for_iso_source(&entry.source, idx, &target_ntfs, &policy) {
            iso_restore_count = plan.restore_count;
            ui::print_ok(&format!(
                "Windows OS binaries: {} clean | {} modified",
                plan.clean_count, plan.restore_count
            ));
            Some((entry, plan))
        } else {
            None
        }
    } else {
        ui::print_warn("[3/3] No matching Windows .iso found â€” will run virus cleanup only.");
        None
    };

    drop(target_ntfs);
    drop(part_reader);

    let total_actions = ioc_rep.findings.len()
        + usize::from(has_appinit)
        + deep.restorable_pairs.len()
        + deep.orphan_clean_dats.len()
        + deep.repairable_floxif.len()
        + deep.confirmed.len()
        + acl_rep.locked_items.len()
        + iso_restore_count;

    if total_actions == 0 && deep.heuristic.is_empty() {
        ui::print_ok("System is already CLEAN! Nothing to change.");
        ui::wait_for_enter("Back");
        return;
    }

    ui::wait_for_enter("Continue");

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

    let pick = ui::select_menu(&hdr, "Full Clean & Restore", &menu);
    if pick == cancel_idx {
        return;
    }
    let include_heuristic = !deep.heuristic.is_empty() && pick == 1;

    ui::print_banner();
    ui::print_section("Running Full Clean & Restore...");
    let Ok(mut writer) = PartitionReader::open(t.location) else {
        ui::print_err("Failed to open target NTFS partition for writing.");
        ui::wait_for_enter("Back");
        return;
    };

    let mut ioc_del = 0usize;
    let mut appinit_clr = 0usize;
    let mut errs = 0usize;
    let mut err_details: Vec<String> = Vec::new();
    let mut push_err = |tag: &str, msg: String| {
        if err_details.len() < 10 {
            err_details.push(format!("[{}] {}", tag, msg));
        }
    };

    if !ioc_rep.findings.is_empty() || has_appinit {
        match ioc_cleaner::clean_malware_iocs(&mut writer, &ioc_rep, false, |c, tot, p| {
            ui::print_line(&format!("  [1/4] IOC {}/{}: {}", c, tot, p));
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

    let mut rep_ok = 0usize;
    let mut rep_q_fallback = 0usize;
    if !deep.repairable_floxif.is_empty() {
        match ioc_cleaner::disinfect_floxif_list(&mut writer, &deep.repairable_floxif, |c, tot, p| {
            ui::print_line(&format!("  [2/4] Disinfect {}/{}: {}", c, tot, p));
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
        match ioc_cleaner::restore_exe_dat_pairs(&mut writer, &deep.restorable_pairs, |c, tot, p| {
            ui::print_line(&format!("  [2/4] Restore .dat {}/{}: {}", c, tot, p));
        }) {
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
            ui::print_line(&format!("  Restore orphan .dat {}/{}: {}", c, tot, p));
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
            ui::print_line(&format!("  [2/4] Quarantine {}/{}: {}.infected", c, tot, p));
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

    let mut acl_ok = 0usize;
    if !acl_rep.locked_items.is_empty() {
        match ntfs_acl::repair_locked_permissions(&mut writer, &acl_rep, |c, tot, p| {
            ui::print_line(&format!("  [3/4] Unlock ACL {}/{}: {}", c, tot, p));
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

    let mut os_restored = 0usize;
    if let Some((entry, plan)) = iso_plan_data {
        if plan.restore_count > 0 {
            ui::print_line(&format!("  [4/4] Restoring {} Windows OS files from ISO...", plan.restore_count));
            let (ok_n, err_n, iso_msgs) = restore_plan_from_iso_source(&entry.source, &plan, &mut writer, &policy);
            os_restored = ok_n;
            errs += err_n;
            for m in iso_msgs {
                if err_details.len() < 10 {
                    err_details.push(m);
                }
            }
        }
    }

    ui::print_section("Full Clean & Restore Complete");
    ui::print_ok(&format!("IOCs cleaned           : {}", ioc_del));
    if appinit_clr > 0 {
        ui::print_ok(&format!("AppInit_DLLs cleared   : {}", appinit_clr));
    }
    ui::print_ok(&format!("Floxif PEs repaired    : {}", rep_ok));
    ui::print_ok(&format!(".exe.dat apps restored : {}", dat_ok));
    ui::print_ok(&format!("Quarantined (.infected): {}", q_ok));
    if acl_ok > 0 {
        ui::print_ok(&format!("Permissions unlocked   : {}", acl_ok));
    }
    ui::print_ok(&format!("Windows OS restored    : {}", os_restored));
    if errs > 0 {
        ui::print_err(&format!("Errors                 : {}", errs));
        for detail in &err_details {
            ui::print_err(detail);
        }
    } else {
        ui::print_ok("Errors                 : 0");
    }
    ui::wait_for_enter("Done");
}

fn run_acl_permission_repair(target: Option<&DiscoveredWindowsTarget>) {
    ui::print_banner();
    ui::print_section("Locked Folder / File Permission Scanner (ACLs)");

    let Some(t) = target else {
        ui::print_err("No target Windows NTFS partition found.");
        ui::wait_for_enter("Back");
        return;
    };

    let Ok(part_reader) = PartitionReader::open(t.location) else {
        ui::print_err("Could not open target Windows partition.");
        ui::wait_for_enter("Back");
        return;
    };
    let Ok(target_ntfs) = NtfsVolume::open(&part_reader) else {
        ui::print_err("Could not mount target Windows NTFS volume.");
        ui::wait_for_enter("Back");
        return;
    };

    ui::print_line("Analyzing $Secure::$SDS & scanning Program Files, Drivers, Users...");
    let rep = ntfs_acl::scan_locked_permissions_with_progress(&target_ntfs, |chk, lck, _| {
        if chk % 1024 == 0 {
            ui::print_line(&format!("  Checked: {} | Locked: {}", chk, lck));
        }
    });
    drop(target_ntfs);
    drop(part_reader);

    ui::print_line(&format!("Items checked : {}", rep.entries_checked));
    if rep.locked_items.is_empty() {
        ui::print_ok("Locked items  : 0 (No DENY/empty ACL locks found)");
        ui::wait_for_enter("Back");
        return;
    }

    ui::print_warn(&format!("Locked items  : {}", rep.locked_items.len()));
    for item in rep.locked_items.iter().take(12) {
        let kind = if item.is_dir { "DIR " } else { "FILE" };
        ui::print_warn(&format!("  [{}] {}", kind, item.path));
    }
    if rep.locked_items.len() > 12 {
        ui::print_line(&format!("  ... +{} more", rep.locked_items.len() - 12));
    }

    if t.volume_dirty || t.has_active_hiberfil {
        ui::print_err("Volume DIRTY or HIBERNATED — cannot write.");
        ui::wait_for_enter("Back");
        return;
    }

    ui::wait_for_enter("Continue");

    let hdr = [format!("Locked folders/files: {}", rep.locked_items.len())];
    let items = [
        format!("Unlock {} Item(s) (Reset ACL + Unhide)", rep.locked_items.len()),
        String::from("Cancel"),
    ];
    if ui::select_menu(&hdr, "Fix Locked Permissions", &items) != 0 {
        return;
    }

    ui::print_banner();
    ui::print_section("Unlocking Permissions...");
    let Ok(mut writer) = PartitionReader::open(t.location) else {
        ui::print_err("Failed to open target NTFS partition for writing.");
        ui::wait_for_enter("Back");
        return;
    };

    match ntfs_acl::repair_locked_permissions(&mut writer, &rep, |c, tot, p| {
        ui::print_line(&format!("  [{}/{}] Unlocking {}", c, tot, p));
    }) {
        Ok(r) => {
            ui::print_ok(&format!(
                "Unlocked {} folder(s) & {} file(s)",
                r.unlocked_dirs, r.unlocked_files
            ));
            if r.failed > 0 {
                ui::print_err(&format!("Errors: {}", r.failed));
                for msg in r.sample_errors.iter().take(6) {
                    ui::print_err(msg);
                }
            }
        }
        Err(e) => ui::print_err(&format!("Failed: {}", e)),
    }
    ui::wait_for_enter("Done");
}

fn run_offline_immunize(target: Option<&DiscoveredWindowsTarget>) {
    ui::print_banner();
    ui::print_section("Offline Floxif Immunization (SOFTWARE Hive Hardening)");

    let Some(t) = target else {
        ui::print_err("No target Windows NTFS partition detected.");
        ui::wait_for_enter("Back");
        return;
    };
    if t.volume_dirty || t.has_active_hiberfil {
        ui::print_err("Target NTFS volume is DIRTY or HIBERNATED — shut down Windows cleanly first.");
        ui::wait_for_enter("Back");
        return;
    }

    let hdr = [
        String::from("Enforces RequireSignedAppInit_DLLs = 1 offline in SOFTWARE hive"),
        String::from("(64-bit & WOW6432Node) & clears any Floxif symsrv.dll AppInit entry."),
        String::from("Preserves legitimately signed drivers (e.g. NVIDIA Optimus)."),
    ];
    let items = [
        String::from("Apply Offline Immunization Now"),
        String::from("Cancel"),
    ];
    if ui::select_menu(&hdr, "Immunize Windows (Offline)", &items) != 0 {
        return;
    }

    ui::print_banner();
    ui::print_section("Applying Offline Immunization...");
    let Ok(mut writer) = PartitionReader::open(t.location) else {
        ui::print_err("Failed to open target NTFS partition for writing.");
        ui::wait_for_enter("Back");
        return;
    };

    match ntfs_write::harden_floxif_appinit_in_software(&mut writer) {
        Ok(rep) => {
            if rep.keys_hardened > 0 || rep.appinit_cleared > 0 {
                ui::print_ok(&format!(
                    "Hardened {} AppInit key(s) to RequireSignedAppInit_DLLs = 1 (checksum verified).",
                    rep.keys_hardened
                ));
                if rep.appinit_cleared > 0 {
                    ui::print_ok(&format!("Cleared {} malicious symsrv.dll AppInit entry(s).", rep.appinit_cleared));
                }
            } else if rep.already_hardened > 0 {
                ui::print_ok(&format!(
                    "Already hardened ({} key(s) already have RequireSignedAppInit_DLLs = 1).",
                    rep.already_hardened
                ));
            } else {
                ui::print_warn("RequireSignedAppInit_DLLs value not present in offline hive.");
            }
            ui::print_line("Tip: After booting Windows, run Floxif-Vaccine.exe once to also lock");
            ui::print_line("     Common Files\\System\\symsrv.dll\\ with an NTFS kernel DACL.");
        }
        Err(e) => ui::print_err(&format!("Offline immunization failed: {}", e)),
    }
    ui::wait_for_enter("Done");
}
