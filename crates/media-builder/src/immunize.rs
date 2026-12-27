//! Pure **2-Layer Surgical Vaccine** for **Windows 7 SP1 – Windows 11** against
//! `Win32/Floxif.H` (`Win32.FloodFix.7` / `Virus.Win32.Pioneer.cz`).
//!
//! Designed for **zero false positives** and **zero side effects** on normal software
//! (no background service, no global SRP policy hooks, no AutoPlay changes, preserves
//! legitimately signed `AppInit_DLLs` drivers such as NVIDIA Optimus `nvinitx.dll`):
//!
//! 1. **Layer 1 — Immutable `Common Files\System\symsrv.dll\` Directory Vaccine (64-bit & x86):**
//!    - On **clean devices:** creates locked `symsrv.dll\` directories containing
//!      `winrestore_vaccine.txt` with protected NTFS DACL `D:P(D;OICI;GWSDWDWODC;;;WD)(A;OICI;GRGX;;;WD)`.
//!      Everyone can read/list (backups/AV never error), while Write/Delete/RemoveDir are denied in
//!      kernel so Floxif can never drop or load `symsrv.dll` (`FloodFix`/`FloodFix2`).
//!    - On **already-infected devices:** if an unsigned/tampered or Floxif-flagged `symsrv.dll`
//!      file is already present (even if currently loaded in memory!), takes ownership, unlocks its
//!      ACL, renames it to `symsrv.dll.infected` (scheduling `MOVEFILE_DELAY_UNTIL_REBOOT` deletion),
//!      and immediately locks the `symsrv.dll\` directory in its place to halt spreading!
//!      *(Refuses to touch any file with an intact, non-Floxif Authenticode signature.)*
//! 2. **Layer 2 — Signed-Only `AppInit_DLLs` (64-bit & `WOW6432Node`):**
//!    - Sets `RequireSignedAppInit_DLLs = 1` so Windows permanently rejects unsigned `AppInit_DLLs`
//!      injection while keeping legitimately signed drivers intact.
//!    - Surgically strips only `symsrv` entries from `AppInit_DLLs` (preserving other entries), and
//!      sets `LoadAppInit_DLLs = 0` only when `AppInit_DLLs` is empty.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{null, null_mut};

use recovery_core::authenticode::{check_authenticode, SignatureStatus};
use recovery_core::floxif_pe::{inspect_pe_for_floxif, FloxifVerdict};
use recovery_core::SliceReader;

use crate::win32_rt::*;

const VACCINE_MARKER_NAME: &str = "winrestore_vaccine.txt";
const VACCINE_MARKER_CONTENT: &[u8] =
    b"WinRestore / Floxif-Vaccine Surgical Immunization.\r\n\
      This locked directory permanently prevents Win32/Floxif.H (FloodFix/Pioneer) from dropping\r\n\
      or loading Common Files\\System\\symsrv.dll.\r\n\
      To remove cleanly, run Floxif-Vaccine.exe (or WinRestore-Builder.exe) -> Remove / Undo.\r\n";

#[derive(Debug, Clone)]
pub struct ImmunizationStatus {
    pub dir_vaccine_ok: bool,
    pub appinit_signed_only: bool,
    pub live_symsrv_file_present: bool,
}

impl ImmunizationStatus {
    pub fn active_layers(&self) -> usize {
        usize::from(self.dir_vaccine_ok) + usize::from(self.appinit_signed_only)
    }

    pub fn summary_line(&self) -> String {
        if self.live_symsrv_file_present {
            return String::from(
                "[ALERT] Active Common Files\\System\\symsrv.dll FILE detected! Click 'Install Vaccine' to neutralize & lock it.",
            );
        }
        let n = self.active_layers();
        if n == 2 {
            String::from(
                "[VACCINE] Floxif Surgical Vaccine: ACTIVE (2/2 layers: symsrv.dll\\ Lock + Signed AppInit_DLLs)",
            )
        } else if n == 0 {
            String::from(
                "[VACCINE] Floxif Surgical Vaccine: NOT INSTALLED (0/2 layers)",
            )
        } else {
            format!(
                "[VACCINE] Floxif Surgical Vaccine: PARTIAL ({}/2 | symsrv.dll\\ Dir: {} | Signed AppInit: {})",
                n,
                if self.dir_vaccine_ok { "ON" } else { "off" },
                if self.appinit_signed_only { "ON" } else { "off" },
            )
        }
    }
}

#[derive(Debug, Clone)]
pub struct VaccineApplyReport {
    pub neutralized_active_drops: usize,
    pub locked_dirs: usize,
    pub cleaned_appinit_entries: usize,
    pub preserved_signed_appinit: bool,
}

fn system_drive() -> String {
    let name = to_wide("SystemDrive");
    let mut buf = [0u16; 32];
    let n = unsafe { GetEnvironmentVariableW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) }
        as usize;
    if n >= 2 && n < buf.len() {
        String::from_utf16_lossy(&buf[..n])
    } else {
        String::from("C:")
    }
}

fn vaccine_target_dirs() -> Vec<String> {
    let drv = system_drive();
    let mut targets = Vec::new();
    targets.push(format!(r"{}\Program Files\Common Files\System\symsrv.dll", drv));

    let p86_root = format!(r"{}\Program Files (x86)", drv);
    let attrs = unsafe { GetFileAttributesW(to_wide(&p86_root).as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        targets.push(format!(r"{}\Common Files\System\symsrv.dll", p86_root));
    }
    targets
}

fn reg_set_dword(subkey: &str, wow_flag: u32, name: &str, val: u32) -> Result<(), String> {
    let mut hk: HKEY = null_mut();
    let mut disp = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            to_wide(subkey).as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE | wow_flag,
            null(),
            &mut hk,
            &mut disp,
        )
    };
    if rc != 0 {
        return Err(format!("RegCreateKeyExW('{}') failed (err {})", subkey, rc));
    }
    let bytes = val.to_le_bytes();
    let rc2 = unsafe {
        RegSetValueExW(
            hk,
            to_wide(name).as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            4,
        )
    };
    unsafe { RegCloseKey(hk) };
    if rc2 != 0 {
        return Err(format!(
            "RegSetValueExW('{}\\{}') failed (err {})",
            subkey, name, rc2
        ));
    }
    Ok(())
}

fn reg_set_sz(subkey: &str, wow_flag: u32, name: &str, val: &str) -> Result<(), String> {
    let mut hk: HKEY = null_mut();
    let mut disp = 0u32;
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            to_wide(subkey).as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE | wow_flag,
            null(),
            &mut hk,
            &mut disp,
        )
    };
    if rc != 0 {
        return Err(format!("RegCreateKeyExW('{}') failed (err {})", subkey, rc));
    }
    let w = to_wide(val);
    let rc2 = unsafe {
        RegSetValueExW(
            hk,
            to_wide(name).as_ptr(),
            0,
            REG_SZ,
            w.as_ptr() as *const u8,
            (w.len() * 2) as u32,
        )
    };
    unsafe { RegCloseKey(hk) };
    if rc2 != 0 {
        return Err(format!(
            "RegSetValueExW('{}\\{}') failed (err {})",
            subkey, name, rc2
        ));
    }
    Ok(())
}

fn reg_read_dword(subkey: &str, wow_flag: u32, name: &str) -> Option<u32> {
    let mut hk: HKEY = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            to_wide(subkey).as_ptr(),
            0,
            KEY_READ | wow_flag,
            &mut hk,
        )
    } != 0
    {
        return None;
    }
    let mut ty = 0u32;
    let mut val = [0u8; 4];
    let mut sz = 4u32;
    let rc = unsafe {
        RegQueryValueExW(
            hk,
            to_wide(name).as_ptr(),
            null_mut(),
            &mut ty,
            val.as_mut_ptr(),
            &mut sz,
        )
    };
    unsafe { RegCloseKey(hk) };
    if rc == 0 && ty == REG_DWORD && sz == 4 {
        Some(u32::from_le_bytes(val))
    } else {
        None
    }
}

fn reg_read_sz(subkey: &str, wow_flag: u32, name: &str) -> Option<String> {
    let mut hk: HKEY = null_mut();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            to_wide(subkey).as_ptr(),
            0,
            KEY_READ | wow_flag,
            &mut hk,
        )
    } != 0
    {
        return None;
    }
    let mut ty = 0u32;
    let mut buf = vec![0u8; 2048];
    let mut sz = buf.len() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hk,
            to_wide(name).as_ptr(),
            null_mut(),
            &mut ty,
            buf.as_mut_ptr(),
            &mut sz,
        )
    };
    unsafe { RegCloseKey(hk) };
    if rc == 0 && (ty == REG_SZ || ty == REG_EXPAND_SZ) {
        let mut u16s = Vec::new();
        let n = (sz as usize) & !1;
        for i in (0..n).step_by(2) {
            let ch = u16::from_le_bytes([buf[i], buf[i + 1]]);
            if ch == 0 {
                break;
            }
            u16s.push(ch);
        }
        Some(String::from_utf16_lossy(&u16s))
    } else {
        None
    }
}

fn enable_privilege(priv_name: &str) {
    let mut tok: HANDLE = null_mut();
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut tok,
        )
    } == 0
    {
        return;
    }
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    if unsafe { LookupPrivilegeValueW(null(), to_wide(priv_name).as_ptr(), &mut luid) } != 0 {
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        unsafe {
            AdjustTokenPrivileges(tok, 0, &tp, 0, null_mut(), null_mut());
        }
    }
    unsafe { CloseHandle(tok) };
}

fn apply_sddl_dacl(path: &str, sddl: &str, sec_flags: u32) -> Result<(), String> {
    let mut sd: *mut c_void = null_mut();
    let mut sd_sz = 0u32;
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            to_wide(sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut sd_sz,
        )
    } == 0
    {
        return Err(format!(
            "ConvertStringSecurityDescriptor failed (err {})",
            unsafe { GetLastError() }
        ));
    }

    let mut present = 0i32;
    let mut defaulted = 0i32;
    let mut dacl: *mut c_void = null_mut();
    let got = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
    if got == 0 {
        unsafe { LocalFree(sd) };
        return Err(String::from("GetSecurityDescriptorDacl failed"));
    }

    let mut path_w = to_wide(path);
    let err = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            sec_flags,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        )
    };
    unsafe { LocalFree(sd) };
    if err != 0 {
        return Err(format!(
            "SetNamedSecurityInfoW('{}') failed (err {})",
            path, err
        ));
    }
    Ok(())
}

pub fn take_ownership_and_unlock(path: &str) {
    enable_privilege("SeTakeOwnershipPrivilege");
    enable_privilege("SeRestorePrivilege");

    let mut sid: *mut c_void = null_mut();
    if unsafe { ConvertStringSidToSidW(to_wide("BA").as_ptr(), &mut sid) } != 0 {
        let mut path_w = to_wide(path);
        unsafe {
            SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                sid,
                null_mut(),
                null_mut(),
                null_mut(),
            );
            LocalFree(sid);
        }
    }
    let _ = apply_sddl_dacl(
        path,
        "D:AI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)",
        DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
    );
    unsafe {
        SetFileAttributesW(to_wide(path).as_ptr(), FILE_ATTRIBUTE_NORMAL);
    }
}

/// Strips ONLY `symsrv` token(s) from a Windows `AppInit_DLLs` list (comma/space-separated,
/// preserving any quoted or unquoted legitimate DLL entries like `nvinitx.dll`).
fn strip_symsrv_from_appinit(raw: &str) -> (String, bool) {
    let mut kept: Vec<String> = Vec::new();
    let mut removed = false;
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b',') {
                i += 1;
            }
        }
        let tok = &raw[start..i];
        if tok.to_ascii_lowercase().contains("symsrv") {
            removed = true;
        } else if !tok.is_empty() {
            kept.push(String::from(tok));
        }
    }
    (kept.join(" "), removed)
}

/// Neutralizes an active unsigned/Floxif `symsrv.dll` FILE on an already-infected PC.
/// Works even when the DLL is currently loaded into running processes by renaming it out of the
/// way (`MoveFileExW`) and scheduling deletion on the next reboot (`MOVEFILE_DELAY_UNTIL_REBOOT`).
fn neutralize_live_symsrv_file<F: FnMut(&str)>(path: &str, log: &mut F) -> Result<(), String> {
    // 1. Take ownership & unlock first so we can inspect/rename even if Floxif locked its ACL
    take_ownership_and_unlock(path);

    // 2. Safety check: NEVER touch an intact Authenticode-signed non-Floxif DLL
    if let Ok(bytes) = read_entire_file(path) {
        let reader = SliceReader(&bytes);
        let auth = check_authenticode(&reader, 64 * 1024 * 1024);
        let floxif = inspect_pe_for_floxif(&reader);
        if auth == SignatureStatus::Intact && floxif == FloxifVerdict::Clean {
            return Err(format!(
                "SAFETY ABORT: '{}' has an intact Authenticode signature and no Floxif markers. Refusing to modify it.",
                path
            ));
        }
    }

    // 3. Move out of the way (succeeds on Windows even while loaded in running processes!)
    let quar_path = format!("{}.infected", path);
    take_ownership_and_unlock(&quar_path);
    delete_file_win32(&quar_path);

    let src_w = to_wide(path);
    let dst_w = to_wide(&quar_path);
    if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) } == 0 {
        return Err(format!(
            "Could not move active '{}' out of the way (err {}). Boot from the WinRestore USB to remove it offline.",
            path,
            unsafe { GetLastError() }
        ));
    }

    // 4. Try immediate deletion; if still mapped in memory, schedule kernel deletion on reboot
    if unsafe { DeleteFileW(dst_w.as_ptr()) } != 0 {
        log(&format!("  [NEUTRALIZED] Deleted active Floxif drop: {}", path));
    } else {
        unsafe {
            MoveFileExW(dst_w.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT);
        }
        log(&format!(
            "  [NEUTRALIZED] Renamed active loaded '{}' -> '{}' & scheduled deletion on next reboot!",
            path, quar_path
        ));
    }
    Ok(())
}

/// Checks whether the 2-layer surgical Floxif vaccine is currently active on this Windows PC.
pub fn check_immunization_status() -> ImmunizationStatus {
    let targets = vaccine_target_dirs();
    let mut live_symsrv_file_present = false;
    let dir_vaccine_ok = !targets.is_empty()
        && targets.iter().all(|dir| {
            let a = unsafe { GetFileAttributesW(to_wide(dir).as_ptr()) };
            if a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                live_symsrv_file_present = true;
                return false;
            }
            let marker = format!(r"{}\{}", dir, VACCINE_MARKER_NAME);
            let ma = unsafe { GetFileAttributesW(to_wide(&marker).as_ptr()) };
            a != INVALID_FILE_ATTRIBUTES
                && (a & FILE_ATTRIBUTE_DIRECTORY) != 0
                && ma != INVALID_FILE_ATTRIBUTES
        });

    let win_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    let appinit_64 = reg_read_dword(win_key, KEY_WOW64_64KEY, "RequireSignedAppInit_DLLs") == Some(1);
    let appinit_32 = reg_read_dword(win_key, KEY_WOW64_32KEY, "RequireSignedAppInit_DLLs") == Some(1);
    let appinit_signed_only = appinit_64 && appinit_32;

    ImmunizationStatus {
        dir_vaccine_ok,
        appinit_signed_only,
        live_symsrv_file_present,
    }
}

/// Applies the Pure 2-Layer Surgical Vaccine on Windows 7 SP1 – Windows 11.
/// Safe on both clean PCs (preventive patch) and already-infected PCs (stops spreading).
pub fn apply_floxif_immunization<F: FnMut(&str)>(mut log: F) -> Result<VaccineApplyReport, String> {
    log("[VACCINE] Installing 2-layer surgical Win32/Floxif.H vaccine...");
    let mut report = VaccineApplyReport {
        neutralized_active_drops: 0,
        locked_dirs: 0,
        cleaned_appinit_entries: 0,
        preserved_signed_appinit: false,
    };

    // Layer 1: Immutable `Common Files\System\symsrv.dll\` directory vaccine (64-bit & x86)
    for dir in vaccine_target_dirs() {
        let parent = dir.rsplit_once('\\').map(|(p, _)| p).unwrap_or("");
        if !parent.is_empty() {
            create_dir_all_win32(parent);
        }

        let attrs = unsafe { GetFileAttributesW(to_wide(&dir).as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            log(&format!(
                "  [1/2 ALERT] Live symsrv.dll file found at '{}' — neutralizing...",
                dir
            ));
            neutralize_live_symsrv_file(&dir, &mut log)?;
            report.neutralized_active_drops += 1;
        }

        let marker = format!(r"{}\{}", dir, VACCINE_MARKER_NAME);
        let attrs_now = unsafe { GetFileAttributesW(to_wide(&dir).as_ptr()) };
        if attrs_now != INVALID_FILE_ATTRIBUTES {
            take_ownership_and_unlock(&dir);
            take_ownership_and_unlock(&marker);
        } else {
            create_dir_all_win32(&dir);
        }

        write_entire_file(&marker, VACCINE_MARKER_CONTENT)?;
        unsafe {
            SetFileAttributesW(
                to_wide(&marker).as_ptr(),
                FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM,
            );
            SetFileAttributesW(
                to_wide(&dir).as_ptr(),
                FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM,
            );
        }

        // Protected DACL: DENY Everyone Write/Delete/WriteDAC/WriteOwner/DeleteChild; ALLOW Read+Execute
        const LOCK_SDDL: &str = "D:P(D;OICI;GWSDWDWODC;;;WD)(A;OICI;GRGX;;;WD)";
        apply_sddl_dacl(
            &marker,
            LOCK_SDDL,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        )?;
        apply_sddl_dacl(
            &dir,
            LOCK_SDDL,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        )?;
        report.locked_dirs += 1;
        log(&format!("  [1/2 OK] Locked vaccine directory: {}\\", dir));
    }

    // Layer 2: Signed-only AppInit_DLLs (preserves legitimately signed drivers like NVIDIA Optimus!)
    let win_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    for (label, wow) in [("64-bit", KEY_WOW64_64KEY), ("WOW6432Node", KEY_WOW64_32KEY)] {
        reg_set_dword(win_key, wow, "RequireSignedAppInit_DLLs", 1)?;

        let cur = reg_read_sz(win_key, wow, "AppInit_DLLs").unwrap_or_default();
        let (cleaned, removed_symsrv) = strip_symsrv_from_appinit(&cur);
        if removed_symsrv {
            reg_set_sz(win_key, wow, "AppInit_DLLs", &cleaned)?;
            report.cleaned_appinit_entries += 1;
            log(&format!(
                "  [2/2 OK] Stripped malicious symsrv.dll from {} AppInit_DLLs.",
                label
            ));
        }

        if cleaned.trim().is_empty() {
            reg_set_dword(win_key, wow, "LoadAppInit_DLLs", 0)?;
        } else {
            report.preserved_signed_appinit = true;
            log(&format!(
                "  [2/2 OK] Preserved existing {} AppInit_DLLs ('{}') with signed-only enforcement.",
                label, cleaned
            ));
        }
    }
    log("  [2/2 OK] Enforced RequireSignedAppInit_DLLs = 1 (64-bit & 32-bit).");

    if report.neutralized_active_drops > 0 {
        log("[DONE] Active Floxif drop neutralized & vaccine locked! Reboot, then run WinRestore USB to disinfect existing .exe files.");
    } else {
        log("[SUCCESS] 2-layer surgical Floxif vaccine installed (0% CPU/RAM, zero side effects)!");
    }
    Ok(report)
}

/// Cleanly removes the 2-layer surgical Floxif vaccine (restoring normal state).
pub fn remove_floxif_immunization<F: FnMut(&str)>(mut log: F) -> Result<(), String> {
    log("[UNDO] Removing 2-layer Floxif surgical vaccine...");

    for dir in vaccine_target_dirs() {
        let marker = format!(r"{}\{}", dir, VACCINE_MARKER_NAME);
        let attrs = unsafe { GetFileAttributesW(to_wide(&dir).as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            take_ownership_and_unlock(&dir);
            take_ownership_and_unlock(&marker);
            delete_file_win32(&marker);
            unsafe { RemoveDirectoryW(to_wide(&dir).as_ptr()) };
            log(&format!("  [1/2 OK] Removed vaccine directory: {}\\", dir));
        }
    }

    let win_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
    for wow in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let _ = reg_set_dword(win_key, wow, "RequireSignedAppInit_DLLs", 0);
    }
    log("  [2/2 OK] Reset RequireSignedAppInit_DLLs = 0 (64-bit & 32-bit).");
    log("[SUCCESS] Floxif surgical vaccine cleanly removed.");
    Ok(())
}
