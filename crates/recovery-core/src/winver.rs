//! Offline installed Windows version & edition detector.
//!
//! Reads `\Windows\System32\config\SOFTWARE` (**strictly read-only**) using a pure `#![no_std]`
//! Windows Registry Hive (`regf`) parser and inspects `\Windows\System32\ntoskrnl.exe`'s PE
//! header to determine the exact installed Windows version, edition, build number, and CPU
//! architecture—without ever booting Windows or modifying any registry hive.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::ntfs::NtfsVolume;
use crate::wim::WimImageInfo;
use crate::{ReadAt, RecoveryError};

/// CPU architecture of a Windows installation or ISO image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsArch {
    X86,
    X64,
    Arm64,
    Unknown,
}

impl WindowsArch {
    pub fn from_wim_arch_code(code: u32) -> Self {
        match code {
            0 => Self::X86,
            9 => Self::X64,
            12 => Self::Arm64,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm64 => "ARM64",
            Self::Unknown => "unknown",
        }
    }
}

/// Detected version/edition metadata of an offline Windows NTFS installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledWindowsInfo {
    pub product_name: String,
    pub edition_id: String,
    pub display_version: String,
    pub build_number: u32,
    pub ubr: Option<u32>,
    pub arch: WindowsArch,
}

impl InstalledWindowsInfo {
    /// Formats a human-readable summary (correcting Windows 11's registry `ProductName` quirk
    /// where builds `>= 22000` still report `"Windows 10 ..."` in `SOFTWARE`).
    pub fn summary(&self) -> String {
        let pretty_name = if self.build_number >= 22000 && self.product_name.starts_with("Windows 10")
        {
            format!("Windows 11{}", &self.product_name["Windows 10".len()..])
        } else if self.product_name.is_empty() {
            String::from("Windows (Unknown Edition)")
        } else {
            self.product_name.clone()
        };

        let ver_tag = if !self.display_version.is_empty() {
            format!(" {}", self.display_version)
        } else {
            String::new()
        };

        match self.ubr {
            Some(ubr) if self.build_number > 0 => format!(
                "{}{} (Build {}.{}, {})",
                pretty_name,
                ver_tag,
                self.build_number,
                ubr,
                self.arch.as_str()
            ),
            _ if self.build_number > 0 => format!(
                "{}{} (Build {}, {})",
                pretty_name,
                ver_tag,
                self.build_number,
                self.arch.as_str()
            ),
            _ => format!("{} ({})", pretty_name, self.arch.as_str()),
        }
    }
}

/// Compatibility classification between an installed Windows OS and an ISO WIM image index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditionMatch {
    /// Architecture, EditionID, and Major Build Number all match.
    ExactMatch,
    /// Architecture and Edition match, but the ISO build differs (e.g., newer/older servicing build).
    EditionMatchDifferentBuild,
    /// Architecture matches, but the ISO image is a different edition (e.g. Home vs Pro).
    DifferentEdition,
    /// CPU architecture mismatch (e.g. x86 vs x64) — DO NOT restore!
    ArchMismatch,
}

impl EditionMatch {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ExactMatch => "EXACT MATCH",
            Self::EditionMatchDifferentBuild => "EDITION MATCH (diff build)",
            Self::DifferentEdition => "different edition",
            Self::ArchMismatch => "ARCH MISMATCH",
        }
    }
}

/// Compares an offline Windows installation against a WIM image edition from an `.iso`.
pub fn match_iso_edition(
    installed: &InstalledWindowsInfo,
    iso_img: &WimImageInfo,
) -> EditionMatch {
    if installed.arch != WindowsArch::Unknown
        && iso_img.arch != WindowsArch::Unknown
        && installed.arch != iso_img.arch
    {
        return EditionMatch::ArchMismatch;
    }

    let edition_matches = if !installed.edition_id.is_empty() && !iso_img.edition_id.is_empty() {
        installed.edition_id.eq_ignore_ascii_case(&iso_img.edition_id)
    } else if !installed.edition_id.is_empty() {
        iso_img
            .name
            .to_ascii_lowercase()
            .contains(&installed.edition_id.to_ascii_lowercase())
    } else {
        false
    };

    if !edition_matches {
        return EditionMatch::DifferentEdition;
    }

    if installed.build_number > 0 && iso_img.build == Some(installed.build_number) {
        EditionMatch::ExactMatch
    } else {
        EditionMatch::EditionMatchDifferentBuild
    }
}

/// Inspects an offline Windows NTFS volume (strictly read-only) to identify the installed
/// Windows version, edition, build, and architecture.
pub fn detect_installed_windows<R: ReadAt + ?Sized>(
    ntfs: &NtfsVolume<'_, R>,
) -> Result<InstalledWindowsInfo, RecoveryError> {
    let arch = detect_kernel_pe_arch(ntfs).unwrap_or(WindowsArch::Unknown);

    // Try reading \Windows\System32\config\SOFTWARE strictly read-only.
    let mut info = InstalledWindowsInfo {
        product_name: String::new(),
        edition_id: String::new(),
        display_version: String::new(),
        build_number: 0,
        ubr: None,
        arch,
    };

    if let Ok(hive_reader) = ntfs.open_file_reader(r"Windows\System32\config\SOFTWARE") {
        if let Ok(reg_info) = read_current_version_from_hive(&hive_reader) {
            info.product_name = reg_info.product_name;
            info.edition_id = reg_info.edition_id;
            info.display_version = reg_info.display_version;
            info.build_number = reg_info.build_number;
            info.ubr = reg_info.ubr;
        }
    }

    Ok(info)
}

/// Reads the PE COFF Machine field of `\Windows\System32\ntoskrnl.exe`.
fn detect_kernel_pe_arch<R: ReadAt + ?Sized>(ntfs: &NtfsVolume<'_, R>) -> Option<WindowsArch> {
    let f = ntfs.open_file_reader(r"Windows\System32\ntoskrnl.exe").ok()?;
    let mut dos = [0u8; 64];
    f.read_exact_at(0, &mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(dos[60..64].try_into().ok()?) as u64;
    let mut pe_hdr = [0u8; 6];
    f.read_exact_at(pe_off, &mut pe_hdr).ok()?;
    if &pe_hdr[0..4] != b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes([pe_hdr[4], pe_hdr[5]]);
    Some(match machine {
        0x014C => WindowsArch::X86,
        0x8664 => WindowsArch::X64,
        0xAA64 => WindowsArch::Arm64,
        _ => WindowsArch::Unknown,
    })
}

// ============================================================================
// Minimal `#![no_std]` Read-Only Windows Registry Hive (`regf`) Parser
// ============================================================================

const REGF_HBIN_BASE: u64 = 4096;

struct RegCurrentVersion {
    product_name: String,
    edition_id: String,
    display_version: String,
    build_number: u32,
    ubr: Option<u32>,
}

/// Computes the standard Windows `regf` base-block XOR-32 checksum over bytes `0..508`.
pub fn compute_regf_checksum(header_508: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 4 <= 508 && i + 4 <= header_508.len() {
        sum ^= u32::from_le_bytes(header_508[i..i + 4].try_into().unwrap());
        i += 4;
    }
    if sum == 0xFFFF_FFFF {
        0xFFFF_FFFE
    } else if sum == 0 {
        1
    } else {
        sum
    }
}

/// A surgical in-place byte patch inside a `regf` registry hive (relative to hive file offset 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiveBytePatch {
    pub hive_offset: u64,
    pub bytes: Vec<u8>,
}

/// Inspects a clean `SOFTWARE` `regf` hive (`sequence1 == sequence2` and valid header checksum)
/// and returns surgical in-place patches to neutralize **ONLY** Floxif's `AppInit_DLLs`
/// (`symsrv.dll`) and its paired `LoadAppInit_DLLs = 1` toggle in both 64-bit and `WOW6432Node`.
///
/// Returns `Ok(None)` if no Floxif `symsrv.dll` `AppInit_DLLs` persistence is present, or if
/// the hive is dirty (`seq1 != seq2`) or fails checksum verification (refusing unsafe edits).
pub fn plan_floxif_appinit_neutralization<R: ReadAt + ?Sized>(
    hive: &R,
) -> Result<Option<(Vec<HiveBytePatch>, usize)>, RecoveryError> {
    let mut base = [0u8; 512];
    hive.read_exact_at(0, &mut base)?;
    if &base[0..4] != b"regf" {
        return Err(RecoveryError::InvalidNtfs("SOFTWARE hive missing regf magic"));
    }

    let seq1 = u32::from_le_bytes(base[4..8].try_into().unwrap());
    let seq2 = u32::from_le_bytes(base[8..12].try_into().unwrap());
    let stored_cksum = u32::from_le_bytes(base[508..512].try_into().unwrap());
    if seq1 != seq2 || compute_regf_checksum(&base[..508]) != stored_cksum {
        // Hive is dirty or non-standard — refuse offline registry patching for safety!
        return Ok(None);
    }

    let root_cell = u32::from_le_bytes(base[36..40].try_into().unwrap());
    let key_paths: [&[&str]; 2] = [
        &["Microsoft", "Windows NT", "CurrentVersion", "Windows"],
        &["WOW6432Node", "Microsoft", "Windows NT", "CurrentVersion", "Windows"],
    ];

    let mut patches: Vec<HiveBytePatch> = Vec::new();
    let mut keys_neutralized = 0usize;

    for key_path in key_paths {
        let mut cur_cell = root_cell;
        let mut found = true;
        for seg in key_path {
            if let Some(next) = reg_find_subkey(hive, cur_cell, seg) {
                cur_cell = next;
            } else {
                found = false;
                break;
            }
        }
        if !found {
            continue;
        }

        let Some(nk) = reg_read_cell(hive, cur_cell) else {
            continue;
        };
        if nk.len() < 44 || &nk[0..2] != b"nk" {
            continue;
        }
        let val_count = u32::from_le_bytes(nk[36..40].try_into().unwrap()) as usize;
        let val_list_off = u32::from_le_bytes(nk[40..44].try_into().unwrap());
        if val_count == 0 || val_list_off == 0xFFFF_FFFF {
            continue;
        }
        let Some(val_list) = reg_read_cell(hive, val_list_off) else {
            continue;
        };

        let mut appinit_patch: Option<Vec<HiveBytePatch>> = None;
        let mut load_appinit_patch: Option<HiveBytePatch> = None;

        for i in 0..val_count {
            let pos = i * 4;
            if pos + 4 > val_list.len() {
                break;
            }
            let vk_off = u32::from_le_bytes(val_list[pos..pos + 4].try_into().unwrap());
            let Some(vk) = reg_read_cell(hive, vk_off) else {
                continue;
            };
            if vk.len() < 20 || &vk[0..2] != b"vk" {
                continue;
            }
            let name_len = u16::from_le_bytes([vk[2], vk[3]]) as usize;
            let data_len_raw = u32::from_le_bytes(vk[4..8].try_into().unwrap());
            let data_off = u32::from_le_bytes(vk[8..12].try_into().unwrap());
            let data_type = u32::from_le_bytes(vk[12..16].try_into().unwrap());
            let flags = u16::from_le_bytes([vk[16], vk[17]]);
            if 20 + name_len > vk.len() {
                continue;
            }
            let name_raw = &vk[20..20 + name_len];
            let name = if (flags & 0x0001) != 0 {
                name_raw.iter().map(|&b| b as char).collect::<String>()
            } else {
                decode_utf16le_trim_nul(name_raw)
            };

            let is_inline = (data_len_raw & 0x8000_0000) != 0;
            let data_len = (data_len_raw & 0x7FFF_FFFF) as usize;
            let vk_body_abs = REGF_HBIN_BASE + (vk_off as u64) + 4;

            if name.eq_ignore_ascii_case("AppInit_DLLs") && (data_type == 1 || data_type == 2) && !is_inline {
                if let Some(cell) = reg_read_cell(hive, data_off) {
                    let n = data_len.min(cell.len());
                    let s = decode_utf16le_trim_nul(&cell[..n]);
                    if s.to_ascii_lowercase().contains("symsrv.dll") {
                        let data_abs = REGF_HBIN_BASE + (data_off as u64) + 4;
                        let mut p = Vec::new();
                        // Zero out the malicious symsrv.dll string in-place and set data_len = 2 (UTF-16 NUL "")
                        p.push(HiveBytePatch {
                            hive_offset: data_abs,
                            bytes: vec![0u8; n.max(2)],
                        });
                        p.push(HiveBytePatch {
                            hive_offset: vk_body_abs + 4,
                            bytes: 2u32.to_le_bytes().to_vec(),
                        });
                        appinit_patch = Some(p);
                    }
                }
            } else if name.eq_ignore_ascii_case("LoadAppInit_DLLs") && data_type == 4 && is_inline && data_len == 4 {
                if data_off != 0 {
                    // Inline REG_DWORD is stored directly at vk body +8..+12 -> zero it in-place!
                    load_appinit_patch = Some(HiveBytePatch {
                        hive_offset: vk_body_abs + 8,
                        bytes: 0u32.to_le_bytes().to_vec(),
                    });
                }
            }
        }

        // Only neutralize LoadAppInit_DLLs if AppInit_DLLs actually held symsrv.dll!
        if let Some(mut ap) = appinit_patch {
            patches.append(&mut ap);
            if let Some(lp) = load_appinit_patch {
                patches.push(lp);
            }
            keys_neutralized += 1;
        }
    }

    if patches.is_empty() {
        return Ok(None);
    }

    // Update regf sequence1 == sequence2 and recompute regf header XOR-32 checksum
    let new_seq = seq1.wrapping_add(1);
    base[4..8].copy_from_slice(&new_seq.to_le_bytes());
    base[8..12].copy_from_slice(&new_seq.to_le_bytes());
    let new_cksum = compute_regf_checksum(&base[..508]);
    base[508..512].copy_from_slice(&new_cksum.to_le_bytes());
    patches.push(HiveBytePatch {
        hive_offset: 0,
        bytes: base.to_vec(),
    });

    Ok(Some((patches, keys_neutralized)))
}

/// Summary of an offline `SOFTWARE` hive immunization check/plan (`RequireSignedAppInit_DLLs = 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OfflineHardeningPlan {
    pub patches: Vec<HiveBytePatch>,
    pub keys_hardened: usize,
    pub already_hardened: usize,
    pub appinit_cleared: usize,
}

/// Plans surgical in-place offline immunization inside `Windows\System32\config\SOFTWARE`:
/// - Sets existing `RequireSignedAppInit_DLLs` DWORD (`0 -> 1`) on both 64-bit & `WOW6432Node`
///   so Windows 7–11 refuses unsigned `AppInit_DLLs` injection while preserving signed drivers.
/// - Also clears any malicious `symsrv.dll` entry from `AppInit_DLLs` (and sets `LoadAppInit_DLLs = 0`
///   only if `AppInit_DLLs` was cleared).
///
/// Safety: refuses dirty hives (`seq1 != seq2` or bad `regf` checksum), never allocates or resizes
/// hive cells, and updates `seq1 == seq2` + exact XOR-32 `regf` checksum.
pub fn plan_floxif_appinit_hardening<R: ReadAt + ?Sized>(
    hive: &R,
) -> Result<OfflineHardeningPlan, RecoveryError> {
    let mut plan = OfflineHardeningPlan::default();
    if hive.size() < REGF_HBIN_BASE + 4096 {
        return Ok(plan);
    }
    let mut base = [0u8; 512];
    hive.read_exact_at(0, &mut base)?;
    if &base[0..4] != b"regf" {
        return Ok(plan);
    }

    let seq1 = u32::from_le_bytes(base[4..8].try_into().unwrap());
    let seq2 = u32::from_le_bytes(base[8..12].try_into().unwrap());
    let stored_cksum = u32::from_le_bytes(base[508..512].try_into().unwrap());
    if seq1 != seq2 || compute_regf_checksum(&base[..508]) != stored_cksum {
        return Err(RecoveryError::VolumeDirtyOrHibernated(
            "SOFTWARE registry hive is dirty — shut down Windows cleanly first",
        ));
    }

    let root_cell = u32::from_le_bytes(base[36..40].try_into().unwrap());
    let key_paths: [&[&str]; 2] = [
        &["Microsoft", "Windows NT", "CurrentVersion", "Windows"],
        &["WOW6432Node", "Microsoft", "Windows NT", "CurrentVersion", "Windows"],
    ];

    for key_path in key_paths {
        let mut cur_cell = root_cell;
        let mut found = true;
        for seg in key_path {
            if let Some(next) = reg_find_subkey(hive, cur_cell, seg) {
                cur_cell = next;
            } else {
                found = false;
                break;
            }
        }
        if !found {
            continue;
        }
        let Some(nk) = reg_read_cell(hive, cur_cell) else {
            continue;
        };
        if nk.len() < 44 || &nk[0..2] != b"nk" {
            continue;
        }
        let val_count = u32::from_le_bytes(nk[36..40].try_into().unwrap()) as usize;
        let val_list_off = u32::from_le_bytes(nk[40..44].try_into().unwrap());
        if val_count == 0 || val_list_off == 0xFFFF_FFFF {
            continue;
        }
        let Some(val_list) = reg_read_cell(hive, val_list_off) else {
            continue;
        };

        let mut appinit_patch: Option<Vec<HiveBytePatch>> = None;
        let mut load_appinit_patch: Option<HiveBytePatch> = None;

        for i in 0..val_count {
            let pos = i * 4;
            if pos + 4 > val_list.len() {
                break;
            }
            let vk_off = u32::from_le_bytes(val_list[pos..pos + 4].try_into().unwrap());
            let Some(vk) = reg_read_cell(hive, vk_off) else {
                continue;
            };
            if vk.len() < 20 || &vk[0..2] != b"vk" {
                continue;
            }
            let name_len = u16::from_le_bytes([vk[2], vk[3]]) as usize;
            let data_len_raw = u32::from_le_bytes(vk[4..8].try_into().unwrap());
            let data_off = u32::from_le_bytes(vk[8..12].try_into().unwrap());
            let data_type = u32::from_le_bytes(vk[12..16].try_into().unwrap());
            let flags = u16::from_le_bytes([vk[16], vk[17]]);
            if 20 + name_len > vk.len() {
                continue;
            }
            let name_raw = &vk[20..20 + name_len];
            let name = if (flags & 0x0001) != 0 {
                name_raw.iter().map(|&b| b as char).collect::<String>()
            } else {
                decode_utf16le_trim_nul(name_raw)
            };

            let is_inline = (data_len_raw & 0x8000_0000) != 0;
            let data_len = (data_len_raw & 0x7FFF_FFFF) as usize;
            let vk_body_abs = REGF_HBIN_BASE + (vk_off as u64) + 4;

            if name.eq_ignore_ascii_case("RequireSignedAppInit_DLLs")
                && data_type == 4
                && is_inline
                && data_len == 4
            {
                if data_off == 1 {
                    plan.already_hardened += 1;
                } else {
                    plan.patches.push(HiveBytePatch {
                        hive_offset: vk_body_abs + 8,
                        bytes: 1u32.to_le_bytes().to_vec(),
                    });
                    plan.keys_hardened += 1;
                }
            } else if name.eq_ignore_ascii_case("AppInit_DLLs")
                && (data_type == 1 || data_type == 2)
                && !is_inline
            {
                if let Some(cell) = reg_read_cell(hive, data_off) {
                    let n = data_len.min(cell.len());
                    let s = decode_utf16le_trim_nul(&cell[..n]);
                    if s.to_ascii_lowercase().contains("symsrv.dll") {
                        let data_abs = REGF_HBIN_BASE + (data_off as u64) + 4;
                        appinit_patch = Some(vec![
                            HiveBytePatch {
                                hive_offset: data_abs,
                                bytes: vec![0u8; n.max(2)],
                            },
                            HiveBytePatch {
                                hive_offset: vk_body_abs + 4,
                                bytes: 2u32.to_le_bytes().to_vec(),
                            },
                        ]);
                    }
                }
            } else if name.eq_ignore_ascii_case("LoadAppInit_DLLs")
                && data_type == 4
                && is_inline
                && data_len == 4
                && data_off != 0
            {
                load_appinit_patch = Some(HiveBytePatch {
                    hive_offset: vk_body_abs + 8,
                    bytes: 0u32.to_le_bytes().to_vec(),
                });
            }
        }

        if let Some(mut ap) = appinit_patch {
            plan.patches.append(&mut ap);
            if let Some(lp) = load_appinit_patch {
                plan.patches.push(lp);
            }
            plan.appinit_cleared += 1;
        }
    }

    if !plan.patches.is_empty() {
        let new_seq = seq1.wrapping_add(1);
        base[4..8].copy_from_slice(&new_seq.to_le_bytes());
        base[8..12].copy_from_slice(&new_seq.to_le_bytes());
        let new_cksum = compute_regf_checksum(&base[..508]);
        base[508..512].copy_from_slice(&new_cksum.to_le_bytes());
        plan.patches.push(HiveBytePatch {
            hive_offset: 0,
            bytes: base.to_vec(),
        });
    }

    Ok(plan)
}

/// Read-only helper: opens a registry key path inside an offline `regf` hive and returns
/// a matching `REG_DWORD` value if present. Strictly read-only — never modifies any registry hive.
pub fn read_hive_dword_value<R: ReadAt + ?Sized>(
    hive: &R,
    key_path: &[&str],
    value_name: &str,
) -> Result<Option<u32>, RecoveryError> {
    let mut base = [0u8; 64];
    hive.read_exact_at(0, &mut base)?;
    if &base[0..4] != b"regf" {
        return Err(RecoveryError::InvalidNtfs("Hive missing regf magic"));
    }

    let mut cur_cell = u32::from_le_bytes(base[36..40].try_into().unwrap());
    for seg in key_path {
        cur_cell = reg_find_subkey(hive, cur_cell, seg)
            .ok_or_else(|| RecoveryError::PathNotFound(String::from(*seg)))?;
    }

    let values = reg_read_key_values(hive, cur_cell)?;
    for (name, val) in values {
        if name.eq_ignore_ascii_case(value_name) {
            if let RegValue::Dword(v) = val {
                return Ok(Some(v));
            }
        }
    }
    Ok(None)
}

/// Read-only helper: lists direct subkey names under `key_path` inside an offline `regf` hive
/// (capped at `max_subkeys`). Strictly read-only — never modifies any registry hive.
pub fn list_hive_subkeys<R: ReadAt + ?Sized>(
    hive: &R,
    key_path: &[&str],
    max_subkeys: usize,
) -> Result<Vec<String>, RecoveryError> {
    let mut base = [0u8; 64];
    hive.read_exact_at(0, &mut base)?;
    if &base[0..4] != b"regf" {
        return Err(RecoveryError::InvalidNtfs("Hive missing regf magic"));
    }
    let mut cur_cell = u32::from_le_bytes(base[36..40].try_into().unwrap());
    for seg in key_path {
        cur_cell = reg_find_subkey(hive, cur_cell, seg)
            .ok_or_else(|| RecoveryError::PathNotFound(String::from(*seg)))?;
    }
    let nk = reg_read_cell(hive, cur_cell)
        .ok_or(RecoveryError::InvalidNtfs("Failed to read registry key cell"))?;
    if nk.len() < 76 || &nk[0..2] != b"nk" {
        return Ok(Vec::new());
    }
    let subkey_count = u32::from_le_bytes(nk[20..24].try_into().unwrap());
    let subkey_list = u32::from_le_bytes(nk[28..32].try_into().unwrap());
    if subkey_count == 0 || subkey_list == 0xFFFF_FFFF {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    reg_collect_subkey_names(hive, subkey_list, 0, max_subkeys, &mut out);
    Ok(out)
}

fn reg_collect_subkey_names<R: ReadAt + ?Sized>(
    hive: &R,
    list_offset: u32,
    depth: u8,
    max_subkeys: usize,
    out: &mut Vec<String>,
) {
    if depth > 4 || out.len() >= max_subkeys {
        return;
    }
    let Some(list) = reg_read_cell(hive, list_offset) else {
        return;
    };
    if list.len() < 4 {
        return;
    }
    let sig = &list[0..2];
    let count = u16::from_le_bytes([list[2], list[3]]) as usize;
    match sig {
        b"lf" | b"lh" => {
            for i in 0..count {
                if out.len() >= max_subkeys {
                    break;
                }
                let pos = 4 + i * 8;
                if pos + 4 > list.len() {
                    break;
                }
                let child_off = u32::from_le_bytes(list[pos..pos + 4].try_into().unwrap());
                if let Some(name) = reg_read_nk_name(hive, child_off) {
                    out.push(name);
                }
            }
        }
        b"li" => {
            for i in 0..count {
                if out.len() >= max_subkeys {
                    break;
                }
                let pos = 4 + i * 4;
                if pos + 4 > list.len() {
                    break;
                }
                let child_off = u32::from_le_bytes(list[pos..pos + 4].try_into().unwrap());
                if let Some(name) = reg_read_nk_name(hive, child_off) {
                    out.push(name);
                }
            }
        }
        b"ri" => {
            for i in 0..count {
                if out.len() >= max_subkeys {
                    break;
                }
                let pos = 4 + i * 4;
                if pos + 4 > list.len() {
                    break;
                }
                let sub_list = u32::from_le_bytes(list[pos..pos + 4].try_into().unwrap());
                reg_collect_subkey_names(hive, sub_list, depth + 1, max_subkeys, out);
            }
        }
        _ => {}
    }
}

fn reg_read_nk_name<R: ReadAt + ?Sized>(hive: &R, nk_offset: u32) -> Option<String> {
    let nk = reg_read_cell(hive, nk_offset)?;
    if nk.len() < 76 || &nk[0..2] != b"nk" {
        return None;
    }
    let flags = u16::from_le_bytes([nk[2], nk[3]]);
    let name_len = u16::from_le_bytes([nk[72], nk[73]]) as usize;
    if 76 + name_len > nk.len() {
        return None;
    }
    let raw = &nk[76..76 + name_len];
    if (flags & 0x0020) != 0 {
        Some(raw.iter().map(|&b| b as char).collect())
    } else {
        Some(decode_utf16le_trim_nul(raw))
    }
}

/// Read-only helper: opens a registry key path (e.g., `["Microsoft", "Windows", "CurrentVersion", "Run"]`)
/// inside an offline `regf` hive and returns all string (`REG_SZ` / `REG_EXPAND_SZ`) `(name, value)` pairs.
/// Strictly read-only — never modifies any registry hive.
pub fn read_hive_string_values<R: ReadAt + ?Sized>(
    hive: &R,
    key_path: &[&str],
) -> Result<Vec<(String, String)>, RecoveryError> {
    let mut base = [0u8; 64];
    hive.read_exact_at(0, &mut base)?;
    if &base[0..4] != b"regf" {
        return Err(RecoveryError::InvalidNtfs("Hive missing regf magic"));
    }

    let mut cur_cell = u32::from_le_bytes(base[36..40].try_into().unwrap());
    for seg in key_path {
        cur_cell = reg_find_subkey(hive, cur_cell, seg)
            .ok_or_else(|| RecoveryError::PathNotFound(String::from(*seg)))?;
    }

    let values = reg_read_key_values(hive, cur_cell)?;
    let mut out = Vec::new();
    for (name, val) in values {
        if let RegValue::Sz(s) = val {
            out.push((name, s));
        }
    }
    Ok(out)
}

fn read_current_version_from_hive<R: ReadAt + ?Sized>(
    hive: &R,
) -> Result<RegCurrentVersion, RecoveryError> {
    let mut base = [0u8; 64];
    hive.read_exact_at(0, &mut base)?;
    if &base[0..4] != b"regf" {
        return Err(RecoveryError::InvalidNtfs("SOFTWARE hive missing regf magic"));
    }

    let root_cell = u32::from_le_bytes(base[36..40].try_into().unwrap());
    let mut cur_cell = root_cell;

    for seg in ["Microsoft", "Windows NT", "CurrentVersion"] {
        cur_cell = reg_find_subkey(hive, cur_cell, seg)
            .ok_or_else(|| RecoveryError::PathNotFound(String::from(seg)))?;
    }

    let values = reg_read_key_values(hive, cur_cell)?;
    let mut out = RegCurrentVersion {
        product_name: String::new(),
        edition_id: String::new(),
        display_version: String::new(),
        build_number: 0,
        ubr: None,
    };

    for (name, val) in values {
        if name.eq_ignore_ascii_case("ProductName") {
            if let RegValue::Sz(s) = val {
                out.product_name = s;
            }
        } else if name.eq_ignore_ascii_case("EditionID") {
            if let RegValue::Sz(s) = val {
                out.edition_id = s;
            }
        } else if name.eq_ignore_ascii_case("DisplayVersion") {
            if let RegValue::Sz(s) = val {
                out.display_version = s;
            }
        } else if name.eq_ignore_ascii_case("ReleaseId") && out.display_version.is_empty() {
            if let RegValue::Sz(s) = val {
                out.display_version = s;
            }
        } else if name.eq_ignore_ascii_case("CurrentBuildNumber")
            || (name.eq_ignore_ascii_case("CurrentBuild") && out.build_number == 0)
        {
            if let RegValue::Sz(s) = val {
                if let Ok(n) = s.trim().parse::<u32>() {
                    out.build_number = n;
                }
            }
        } else if name.eq_ignore_ascii_case("UBR") {
            if let RegValue::Dword(n) = val {
                out.ubr = Some(n);
            }
        }
    }

    Ok(out)
}

fn reg_read_cell<R: ReadAt + ?Sized>(hive: &R, cell_offset: u32) -> Option<Vec<u8>> {
    if cell_offset == 0xFFFF_FFFF {
        return None;
    }
    let abs = REGF_HBIN_BASE.checked_add(cell_offset as u64)?;
    let mut sz_raw = [0u8; 4];
    hive.read_exact_at(abs, &mut sz_raw).ok()?;
    let signed_sz = i32::from_le_bytes(sz_raw);
    if signed_sz >= 0 {
        return None; // Unallocated cell
    }
    let byte_len = signed_sz.unsigned_abs() as usize;
    if byte_len < 8 || byte_len > 4 * 1024 * 1024 {
        return None;
    }
    let mut body = vec![0u8; byte_len - 4];
    hive.read_exact_at(abs + 4, &mut body).ok()?;
    Some(body)
}

fn reg_find_subkey<R: ReadAt + ?Sized>(hive: &R, nk_offset: u32, target: &str) -> Option<u32> {
    let nk = reg_read_cell(hive, nk_offset)?;
    if nk.len() < 76 || &nk[0..2] != b"nk" {
        return None;
    }
    let subkey_count = u32::from_le_bytes(nk[20..24].try_into().ok()?);
    let subkey_list = u32::from_le_bytes(nk[28..32].try_into().ok()?);
    if subkey_count == 0 || subkey_list == 0xFFFF_FFFF {
        return None;
    }
    reg_search_subkey_list(hive, subkey_list, target, 0)
}

fn reg_search_subkey_list<R: ReadAt + ?Sized>(
    hive: &R,
    list_offset: u32,
    target: &str,
    depth: u8,
) -> Option<u32> {
    if depth > 4 {
        return None;
    }
    let list = reg_read_cell(hive, list_offset)?;
    if list.len() < 4 {
        return None;
    }
    let sig = &list[0..2];
    let count = u16::from_le_bytes([list[2], list[3]]) as usize;

    match sig {
        b"lf" | b"lh" => {
            for i in 0..count {
                let pos = 4 + i * 8;
                if pos + 4 > list.len() {
                    break;
                }
                let child_off = u32::from_le_bytes(list[pos..pos + 4].try_into().ok()?);
                if reg_nk_name_matches(hive, child_off, target) {
                    return Some(child_off);
                }
            }
            None
        }
        b"li" => {
            for i in 0..count {
                let pos = 4 + i * 4;
                if pos + 4 > list.len() {
                    break;
                }
                let child_off = u32::from_le_bytes(list[pos..pos + 4].try_into().ok()?);
                if reg_nk_name_matches(hive, child_off, target) {
                    return Some(child_off);
                }
            }
            None
        }
        b"ri" => {
            for i in 0..count {
                let pos = 4 + i * 4;
                if pos + 4 > list.len() {
                    break;
                }
                let sub_list = u32::from_le_bytes(list[pos..pos + 4].try_into().ok()?);
                if let Some(found) = reg_search_subkey_list(hive, sub_list, target, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn reg_nk_name_matches<R: ReadAt + ?Sized>(hive: &R, nk_offset: u32, target: &str) -> bool {
    let Some(nk) = reg_read_cell(hive, nk_offset) else {
        return false;
    };
    if nk.len() < 76 || &nk[0..2] != b"nk" {
        return false;
    }
    let flags = u16::from_le_bytes([nk[2], nk[3]]);
    let name_len = u16::from_le_bytes([nk[72], nk[73]]) as usize;
    if 76 + name_len > nk.len() {
        return false;
    }
    let raw = &nk[76..76 + name_len];
    let name = if (flags & 0x0020) != 0 {
        // Compressed ASCII name
        raw.iter().map(|&b| b as char).collect::<String>()
    } else {
        decode_utf16le_trim_nul(raw)
    };
    name.eq_ignore_ascii_case(target)
}

enum RegValue {
    Sz(String),
    Dword(u32),
}

fn reg_read_key_values<R: ReadAt + ?Sized>(
    hive: &R,
    nk_offset: u32,
) -> Result<Vec<(String, RegValue)>, RecoveryError> {
    let nk = reg_read_cell(hive, nk_offset)
        .ok_or(RecoveryError::InvalidNtfs("Failed to read CurrentVersion nk cell"))?;
    if nk.len() < 44 || &nk[0..2] != b"nk" {
        return Err(RecoveryError::InvalidNtfs("Invalid CurrentVersion nk cell"));
    }
    let val_count = u32::from_le_bytes(nk[36..40].try_into().unwrap()) as usize;
    let val_list_off = u32::from_le_bytes(nk[40..44].try_into().unwrap());
    if val_count == 0 || val_list_off == 0xFFFF_FFFF {
        return Ok(Vec::new());
    }

    let Some(val_list) = reg_read_cell(hive, val_list_off) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for i in 0..val_count {
        let pos = i * 4;
        if pos + 4 > val_list.len() {
            break;
        }
        let vk_off = u32::from_le_bytes(val_list[pos..pos + 4].try_into().unwrap());
        let Some(vk) = reg_read_cell(hive, vk_off) else {
            continue;
        };
        if vk.len() < 20 || &vk[0..2] != b"vk" {
            continue;
        }
        let name_len = u16::from_le_bytes([vk[2], vk[3]]) as usize;
        let data_len_raw = u32::from_le_bytes(vk[4..8].try_into().unwrap());
        let data_off = u32::from_le_bytes(vk[8..12].try_into().unwrap());
        let data_type = u32::from_le_bytes(vk[12..16].try_into().unwrap());
        let flags = u16::from_le_bytes([vk[16], vk[17]]);

        if 20 + name_len > vk.len() {
            continue;
        }
        let name_raw = &vk[20..20 + name_len];
        let name = if (flags & 0x0001) != 0 {
            name_raw.iter().map(|&b| b as char).collect::<String>()
        } else {
            decode_utf16le_trim_nul(name_raw)
        };

        let is_inline = (data_len_raw & 0x8000_0000) != 0;
        let data_len = (data_len_raw & 0x7FFF_FFFF) as usize;

        let data_bytes: Vec<u8> = if is_inline {
            let n = data_len.min(4);
            vk[8..8 + n].to_vec()
        } else if let Some(cell) = reg_read_cell(hive, data_off) {
            let n = data_len.min(cell.len());
            cell[..n].to_vec()
        } else {
            continue;
        };

        match data_type {
            1 | 2 => {
                // REG_SZ / REG_EXPAND_SZ
                out.push((name, RegValue::Sz(decode_utf16le_trim_nul(&data_bytes))));
            }
            4 => {
                // REG_DWORD
                if data_bytes.len() >= 4 {
                    let v = u32::from_le_bytes(data_bytes[0..4].try_into().unwrap());
                    out.push((name, RegValue::Dword(v)));
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

fn decode_utf16le_trim_nul(raw: &[u8]) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceReader;

    #[test]
    fn formats_windows11_and_matches_iso_editions() {
        let installed = InstalledWindowsInfo {
            product_name: String::from("Windows 10 Pro"),
            edition_id: String::from("Professional"),
            display_version: String::from("24H2"),
            build_number: 26100,
            ubr: Some(1742),
            arch: WindowsArch::X64,
        };
        assert_eq!(
            installed.summary(),
            "Windows 11 Pro 24H2 (Build 26100.1742, x64)"
        );

        let exact = WimImageInfo {
            index: 6,
            name: String::from("Windows 11 Pro"),
            description: String::new(),
            edition_id: String::from("Professional"),
            arch: WindowsArch::X64,
            build: Some(26100),
            total_bytes: None,
            version_string: Some(String::from("10.0.26100.1742")),
        };
        assert_eq!(match_iso_edition(&installed, &exact), EditionMatch::ExactMatch);

        let home = WimImageInfo {
            edition_id: String::from("Core"),
            name: String::from("Windows 11 Home"),
            ..exact.clone()
        };
        assert_eq!(
            match_iso_edition(&installed, &home),
            EditionMatch::DifferentEdition
        );

        let wrong_arch = WimImageInfo {
            arch: WindowsArch::X86,
            ..exact
        };
        assert_eq!(
            match_iso_edition(&installed, &wrong_arch),
            EditionMatch::ArchMismatch
        );
    }

    #[test]
    fn parses_synthetic_regf_software_hive() {
        // Build a minimal 8192-byte regf hive with:
        // root -> Microsoft -> Windows NT -> CurrentVersion -> ProductName="Windows 10 Pro", CurrentBuildNumber="19045", UBR=5131
        let mut hive = vec![0u8; 8192];
        hive[0..4].copy_from_slice(b"regf");
        // Root cell at hbin offset 0x20
        hive[36..40].copy_from_slice(&0x20u32.to_le_bytes());

        let write_cell = |h: &mut [u8], hbin_off: usize, body: &[u8]| {
            let abs = 4096 + hbin_off;
            let total = ((body.len() + 4) + 7) & !7;
            let neg = -(total as i32);
            h[abs..abs + 4].copy_from_slice(&neg.to_le_bytes());
            h[abs + 4..abs + 4 + body.len()].copy_from_slice(body);
        };

        let make_nk = |name: &str, sub_cnt: u32, sub_list: u32, val_cnt: u32, val_list: u32| {
            let mut b = vec![0u8; 76 + name.len()];
            b[0..2].copy_from_slice(b"nk");
            b[2..4].copy_from_slice(&0x0020u16.to_le_bytes()); // compressed ASCII name
            b[20..24].copy_from_slice(&sub_cnt.to_le_bytes());
            b[28..32].copy_from_slice(&sub_list.to_le_bytes());
            b[36..40].copy_from_slice(&val_cnt.to_le_bytes());
            b[40..44].copy_from_slice(&val_list.to_le_bytes());
            b[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
            b[76..].copy_from_slice(name.as_bytes());
            b
        };

        let make_li = |child: u32| {
            let mut b = vec![0u8; 8];
            b[0..2].copy_from_slice(b"li");
            b[2..4].copy_from_slice(&1u16.to_le_bytes());
            b[4..8].copy_from_slice(&child.to_le_bytes());
            b
        };

        let make_vk = |name: &str, ty: u32, len_raw: u32, data_off: u32| {
            let mut b = vec![0u8; 20 + name.len()];
            b[0..2].copy_from_slice(b"vk");
            b[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
            b[4..8].copy_from_slice(&len_raw.to_le_bytes());
            b[8..12].copy_from_slice(&data_off.to_le_bytes());
            b[12..16].copy_from_slice(&ty.to_le_bytes());
            b[16..18].copy_from_slice(&0x0001u16.to_le_bytes()); // ASCII name
            b[20..].copy_from_slice(name.as_bytes());
            b
        };

        let utf16_nul = |s: &str| {
            let mut v = Vec::new();
            for u in s.encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v.extend_from_slice(&0u16.to_le_bytes());
            v
        };

        // Layout inside hbin (offset from 4096):
        // 0x020: Root nk -> li at 0x080
        // 0x080: li -> 0x0A0 (Microsoft)
        // 0x0A0: Microsoft nk -> li at 0x100
        // 0x100: li -> 0x120 (Windows NT)
        // 0x120: Windows NT nk -> li at 0x180
        // 0x180: li -> 0x1A0 (CurrentVersion)
        // 0x1A0: CurrentVersion nk -> val_list at 0x220 (3 values)
        // 0x220: val_list [0x240, 0x280, 0x2C0]
        // 0x240: vk ProductName -> data at 0x300
        // 0x280: vk CurrentBuildNumber -> data at 0x340
        // 0x2C0: vk UBR -> inline DWORD 5131
        write_cell(&mut hive, 0x020, &make_nk("ROOT", 1, 0x080, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x080, &make_li(0x0A0));
        write_cell(&mut hive, 0x0A0, &make_nk("Microsoft", 1, 0x100, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x100, &make_li(0x120));
        write_cell(&mut hive, 0x120, &make_nk("Windows NT", 1, 0x180, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x180, &make_li(0x1A0));
        write_cell(&mut hive, 0x1A0, &make_nk("CurrentVersion", 0, 0xFFFF_FFFF, 3, 0x220));

        let mut vlist = Vec::new();
        vlist.extend_from_slice(&0x240u32.to_le_bytes());
        vlist.extend_from_slice(&0x280u32.to_le_bytes());
        vlist.extend_from_slice(&0x2C0u32.to_le_bytes());
        write_cell(&mut hive, 0x220, &vlist);

        let prod_data = utf16_nul("Windows 10 Pro");
        let bld_data = utf16_nul("19045");
        write_cell(&mut hive, 0x240, &make_vk("ProductName", 1, prod_data.len() as u32, 0x300));
        write_cell(&mut hive, 0x280, &make_vk("CurrentBuildNumber", 1, bld_data.len() as u32, 0x340));
        write_cell(&mut hive, 0x2C0, &make_vk("UBR", 4, 0x8000_0004, 5131));
        write_cell(&mut hive, 0x300, &prod_data);
        write_cell(&mut hive, 0x340, &bld_data);

        let reader = SliceReader(&hive);
        let cv = read_current_version_from_hive(&reader).expect("parse regf hive");
        assert_eq!(cv.product_name, "Windows 10 Pro");
        assert_eq!(cv.build_number, 19045);
        assert_eq!(cv.ubr, Some(5131));
    }

    #[test]
    fn surgically_neutralizes_floxif_appinit_dlls_in_regf_hive() {
        let mut hive = vec![0u8; 8192];
        hive[0..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&5u32.to_le_bytes()); // seq1 = 5
        hive[8..12].copy_from_slice(&5u32.to_le_bytes()); // seq2 = 5 (clean!)
        hive[36..40].copy_from_slice(&0x20u32.to_le_bytes());
        let cksum = compute_regf_checksum(&hive[..508]);
        hive[508..512].copy_from_slice(&cksum.to_le_bytes());

        let write_cell = |h: &mut [u8], hbin_off: usize, body: &[u8]| {
            let abs = 4096 + hbin_off;
            let total = ((body.len() + 4) + 7) & !7;
            let neg = -(total as i32);
            h[abs..abs + 4].copy_from_slice(&neg.to_le_bytes());
            h[abs + 4..abs + 4 + body.len()].copy_from_slice(body);
        };
        let make_nk = |name: &str, sub_cnt: u32, sub_list: u32, val_cnt: u32, val_list: u32| {
            let mut b = vec![0u8; 76 + name.len()];
            b[0..2].copy_from_slice(b"nk");
            b[2..4].copy_from_slice(&0x0020u16.to_le_bytes());
            b[20..24].copy_from_slice(&sub_cnt.to_le_bytes());
            b[28..32].copy_from_slice(&sub_list.to_le_bytes());
            b[36..40].copy_from_slice(&val_cnt.to_le_bytes());
            b[40..44].copy_from_slice(&val_list.to_le_bytes());
            b[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
            b[76..].copy_from_slice(name.as_bytes());
            b
        };
        let make_li = |child: u32| {
            let mut b = vec![0u8; 8];
            b[0..2].copy_from_slice(b"li");
            b[2..4].copy_from_slice(&1u16.to_le_bytes());
            b[4..8].copy_from_slice(&child.to_le_bytes());
            b
        };
        let make_vk = |name: &str, ty: u32, len_raw: u32, data_off: u32| {
            let mut b = vec![0u8; 20 + name.len()];
            b[0..2].copy_from_slice(b"vk");
            b[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
            b[4..8].copy_from_slice(&len_raw.to_le_bytes());
            b[8..12].copy_from_slice(&data_off.to_le_bytes());
            b[12..16].copy_from_slice(&ty.to_le_bytes());
            b[16..18].copy_from_slice(&0x0001u16.to_le_bytes());
            b[20..].copy_from_slice(name.as_bytes());
            b
        };
        let utf16_nul = |s: &str| {
            let mut v = Vec::new();
            for u in s.encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v.extend_from_slice(&0u16.to_le_bytes());
            v
        };

        // ROOT -> Microsoft -> Windows NT -> CurrentVersion -> Windows
        write_cell(&mut hive, 0x020, &make_nk("ROOT", 1, 0x080, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x080, &make_li(0x0A0));
        write_cell(&mut hive, 0x0A0, &make_nk("Microsoft", 1, 0x100, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x100, &make_li(0x120));
        write_cell(&mut hive, 0x120, &make_nk("Windows NT", 1, 0x180, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x180, &make_li(0x1A0));
        write_cell(&mut hive, 0x1A0, &make_nk("CurrentVersion", 1, 0x200, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x200, &make_li(0x220));
        write_cell(&mut hive, 0x220, &make_nk("Windows", 0, 0xFFFF_FFFF, 2, 0x280));

        let mut vlist = Vec::new();
        vlist.extend_from_slice(&0x2A0u32.to_le_bytes());
        vlist.extend_from_slice(&0x2E0u32.to_le_bytes());
        write_cell(&mut hive, 0x280, &vlist);

        let mal_dll = utf16_nul(r"C:\Program Files\Common Files\System\symsrv.dll");
        write_cell(&mut hive, 0x2A0, &make_vk("AppInit_DLLs", 1, mal_dll.len() as u32, 0x340));
        write_cell(&mut hive, 0x2E0, &make_vk("LoadAppInit_DLLs", 4, 0x8000_0004, 1));
        write_cell(&mut hive, 0x340, &mal_dll);

        let (patches, cnt) = plan_floxif_appinit_neutralization(&SliceReader(&hive))
            .expect("plan")
            .expect("should detect Floxif AppInit_DLLs");
        assert_eq!(cnt, 1);

        // Apply patches in memory
        for p in patches {
            let off = p.hive_offset as usize;
            hive[off..off + p.bytes.len()].copy_from_slice(&p.bytes);
        }

        // Verify regf checksum & seq1==seq2==6, AppInit_DLLs == "", LoadAppInit_DLLs == 0,
        // and a second plan call returns None!
        assert_eq!(u32::from_le_bytes(hive[4..8].try_into().unwrap()), 6);
        assert_eq!(u32::from_le_bytes(hive[8..12].try_into().unwrap()), 6);
        assert_eq!(
            compute_regf_checksum(&hive[..508]),
            u32::from_le_bytes(hive[508..512].try_into().unwrap())
        );
        let vals = read_hive_string_values(
            &SliceReader(&hive),
            &["Microsoft", "Windows NT", "CurrentVersion", "Windows"],
        )
        .unwrap();
        assert_eq!(vals[0].1, "");
        assert_eq!(
            read_hive_dword_value(
                &SliceReader(&hive),
                &["Microsoft", "Windows NT", "CurrentVersion", "Windows"],
                "LoadAppInit_DLLs"
            )
            .unwrap(),
            Some(0)
        );
        assert!(plan_floxif_appinit_neutralization(&SliceReader(&hive))
            .unwrap()
            .is_none());
    }

    #[test]
    fn hardens_require_signed_appinit_dlls_in_regf_hive_offline() {
        let mut hive = vec![0u8; 8192];
        hive[0..4].copy_from_slice(b"regf");
        hive[4..8].copy_from_slice(&3u32.to_le_bytes());
        hive[8..12].copy_from_slice(&3u32.to_le_bytes());
        hive[36..40].copy_from_slice(&0x020u32.to_le_bytes());
        let cksum = compute_regf_checksum(&hive[..508]);
        hive[508..512].copy_from_slice(&cksum.to_le_bytes());
        hive[4096..4100].copy_from_slice(b"hbin");
        hive[4104..4108].copy_from_slice(&4096u32.to_le_bytes());

        let write_cell = |h: &mut [u8], off: u32, payload: &[u8]| {
            let abs = 4096 + off as usize;
            let total = (4 + payload.len() + 7) & !7;
            h[abs..abs + 4].copy_from_slice(&(-(total as i32)).to_le_bytes());
            h[abs + 4..abs + 4 + payload.len()].copy_from_slice(payload);
        };
        let make_nk = |name: &str, sub_cnt: u32, sub_list: u32, val_cnt: u32, val_list: u32| {
            let mut b = vec![0u8; 76 + name.len()];
            b[0..2].copy_from_slice(b"nk");
            b[2..4].copy_from_slice(&0x0020u16.to_le_bytes());
            b[20..24].copy_from_slice(&sub_cnt.to_le_bytes());
            b[28..32].copy_from_slice(&sub_list.to_le_bytes());
            b[36..40].copy_from_slice(&val_cnt.to_le_bytes());
            b[40..44].copy_from_slice(&val_list.to_le_bytes());
            b[72..74].copy_from_slice(&(name.len() as u16).to_le_bytes());
            b[76..].copy_from_slice(name.as_bytes());
            b
        };
        let make_li = |child: u32| {
            let mut b = vec![0u8; 8];
            b[0..2].copy_from_slice(b"li");
            b[2..4].copy_from_slice(&1u16.to_le_bytes());
            b[4..8].copy_from_slice(&child.to_le_bytes());
            b
        };
        let make_vk = |name: &str, ty: u32, len_raw: u32, data_off: u32| {
            let mut b = vec![0u8; 20 + name.len()];
            b[0..2].copy_from_slice(b"vk");
            b[2..4].copy_from_slice(&(name.len() as u16).to_le_bytes());
            b[4..8].copy_from_slice(&len_raw.to_le_bytes());
            b[8..12].copy_from_slice(&data_off.to_le_bytes());
            b[12..16].copy_from_slice(&ty.to_le_bytes());
            b[16..18].copy_from_slice(&0x0001u16.to_le_bytes());
            b[20..].copy_from_slice(name.as_bytes());
            b
        };

        write_cell(&mut hive, 0x020, &make_nk("ROOT", 1, 0x080, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x080, &make_li(0x0A0));
        write_cell(&mut hive, 0x0A0, &make_nk("Microsoft", 1, 0x100, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x100, &make_li(0x120));
        write_cell(&mut hive, 0x120, &make_nk("Windows NT", 1, 0x180, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x180, &make_li(0x1A0));
        write_cell(&mut hive, 0x1A0, &make_nk("CurrentVersion", 1, 0x200, 0, 0xFFFF_FFFF));
        write_cell(&mut hive, 0x200, &make_li(0x220));
        write_cell(&mut hive, 0x220, &make_nk("Windows", 0, 0xFFFF_FFFF, 2, 0x280));

        let mut vlist = Vec::new();
        vlist.extend_from_slice(&0x2A0u32.to_le_bytes());
        vlist.extend_from_slice(&0x300u32.to_le_bytes());
        write_cell(&mut hive, 0x280, &vlist);
        // Existing signed driver keeps LoadAppInit_DLLs = 1; RequireSignedAppInit_DLLs starts at 0
        write_cell(&mut hive, 0x2A0, &make_vk("RequireSignedAppInit_DLLs", 4, 0x8000_0004, 0));
        write_cell(&mut hive, 0x300, &make_vk("LoadAppInit_DLLs", 4, 0x8000_0004, 1));

        let plan = plan_floxif_appinit_hardening(&SliceReader(&hive)).unwrap();
        assert_eq!(plan.keys_hardened, 1);
        assert_eq!(plan.already_hardened, 0);
        for p in plan.patches {
            let off = p.hive_offset as usize;
            hive[off..off + p.bytes.len()].copy_from_slice(&p.bytes);
        }

        // RequireSignedAppInit_DLLs is now 1, LoadAppInit_DLLs is PRESERVED (1), and checksum valid
        assert_eq!(
            read_hive_dword_value(
                &SliceReader(&hive),
                &["Microsoft", "Windows NT", "CurrentVersion", "Windows"],
                "RequireSignedAppInit_DLLs"
            )
            .unwrap(),
            Some(1)
        );
        assert_eq!(
            read_hive_dword_value(
                &SliceReader(&hive),
                &["Microsoft", "Windows NT", "CurrentVersion", "Windows"],
                "LoadAppInit_DLLs"
            )
            .unwrap(),
            Some(1)
        );
        let plan2 = plan_floxif_appinit_hardening(&SliceReader(&hive)).unwrap();
        assert_eq!(plan2.already_hardened, 1);
        assert!(plan2.patches.is_empty());
    }
}
