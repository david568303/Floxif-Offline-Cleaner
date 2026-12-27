//! Strict factory-restoration policy engine.
//!
//! Enforces two core invariants:
//! 1. Only restore system files that ALREADY exist on the target Windows installation.
//! 2. NEVER overwrite configuration files, registry hives, boot configuration data,
//!    user data, or machine-local settings.

use alloc::string::String;
use alloc::vec::Vec;

/// Why a candidate file from the Windows ISO was protected and skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedReason {
    RegistryHive,
    ProtectedDirectory,
    ConfigExtension,
    ProtectedFileName,
    InvalidPath,
}

/// Outcome of evaluating a WIM entry against the restoration policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Eligible for factory restoration (after hash comparison).
    AllowRestore,
    /// Skipped because the file does not currently exist on the target Windows volume.
    SkipNotPresent,
    /// Skipped because the file is a configuration file, registry hive, or user/state data.
    SkipProtectedConfig(ProtectedReason),
    /// Skipped because the path lies outside the configured Windows system scope.
    SkipOutsideSystemScope,
}

/// Configuration for the restoration filter.
#[derive(Debug, Clone)]
pub struct RestorePolicy {
    /// Only replace files that already exist on the target Windows installation.
    /// Defaults to `true`.
    pub existing_files_only: bool,
    /// Restrict restoration strictly to core Windows system directories.
    /// Defaults to `true`.
    pub system_dirs_only: bool,
    /// Restrict restoration to known Windows executable/binary/resource system extensions.
    /// Defaults to `true` (defense-in-depth alongside the config denylist).
    pub binary_system_extensions_only: bool,
}

impl Default for RestorePolicy {
    fn default() -> Self {
        Self {
            existing_files_only: true,
            system_dirs_only: true,
            binary_system_extensions_only: true,
        }
    }
}

/// Directories that ALWAYS contain configuration, state, registry hives, or user data.
/// Paths must be lowercase with `/` separators and a trailing `/`.
const PROTECTED_DIR_PREFIXES: &[(&str, ProtectedReason)] = &[
    // Registry hives & SAM/SECURITY/SYSTEM/SOFTWARE/DEFAULT
    ("windows/system32/config/", ProtectedReason::RegistryHive),
    ("windows/syswow64/config/", ProtectedReason::RegistryHive),
    // Network & machine-local config (hosts, lmhosts, services, protocol)
    ("windows/system32/drivers/etc/", ProtectedReason::ProtectedDirectory),
    // Group Policy, Scheduled Tasks, Security DB, Event Logs, Spooler
    ("windows/system32/grouppolicy/", ProtectedReason::ProtectedDirectory),
    ("windows/system32/grouppolicyusers/", ProtectedReason::ProtectedDirectory),
    ("windows/system32/tasks/", ProtectedReason::ProtectedDirectory),
    ("windows/system32/winevt/logs/", ProtectedReason::ProtectedDirectory),
    ("windows/system32/spool/", ProtectedReason::ProtectedDirectory),
    ("windows/system32/spp/", ProtectedReason::ProtectedDirectory),
    ("windows/system32/restore/", ProtectedReason::ProtectedDirectory),
    ("windows/security/database/", ProtectedReason::ProtectedDirectory),
    // Setup / unattend / logs / temp / service profiles
    ("windows/panther/", ProtectedReason::ProtectedDirectory),
    ("windows/logs/", ProtectedReason::ProtectedDirectory),
    ("windows/temp/", ProtectedReason::ProtectedDirectory),
    ("windows/debug/", ProtectedReason::ProtectedDirectory),
    ("windows/minidump/", ProtectedReason::ProtectedDirectory),
    ("windows/serviceprofiles/", ProtectedReason::ProtectedDirectory),
    ("windows/softwaredistribution/", ProtectedReason::ProtectedDirectory),
    ("windows/appcompat/", ProtectedReason::ProtectedDirectory),
    ("windows/provisioning/", ProtectedReason::ProtectedDirectory),
    // User profiles, ProgramData, Boot Configuration Data
    ("users/", ProtectedReason::ProtectedDirectory),
    ("programdata/", ProtectedReason::ProtectedDirectory),
    ("documents and settings/", ProtectedReason::ProtectedDirectory),
    ("recovery/", ProtectedReason::ProtectedDirectory),
    ("system volume information/", ProtectedReason::ProtectedDirectory),
    ("$recycle.bin/", ProtectedReason::ProtectedDirectory),
];

/// Exact file paths (normalized lowercase) that are ALWAYS protected.
const PROTECTED_EXACT_PATHS: &[&str] = &[
    "boot/bcd",
    "boot/bcd.log",
    "efi/microsoft/boot/bcd",
    "windows/win.ini",
    "windows/system.ini",
    "windows/bootstat.dat",
    "windows/pfro.log",
    "hiberfil.sys",
    "pagefile.sys",
    "swapfile.sys",
    "bootmgr",
];

/// File extensions that represent configuration, policy, registry, logs, or databases.
/// NEVER overwritten regardless of directory.
const PROTECTED_EXTENSIONS: &[&str] = &[
    "cfg", "ini", "conf", "config", "xml", "json", "toml", "yaml", "yml", "reg", "hiv", "dat",
    "log", "evtx", "evt", "etl", "db", "sdb", "mdb", "sqlite", "pol", "bcd", "txt", "csv", "inf",
    "pnf", "ps1", "bat", "cmd", "vbs", "js", "prf", "lnk", "pif", "url", "rdp", "pem", "crt",
    "cer", "pfx", "p12", "key", "jks", "keystore", "bak", "old", "tmp",
];

/// Allowed core Windows system directory prefixes.
const ALLOWED_SYSTEM_PREFIXES: &[&str] = &[
    "windows/system32/",
    "windows/syswow64/",
    "windows/winsxs/",
    "windows/boot/",
    "windows/fonts/",
    "windows/globalization/",
    "windows/resources/",
    "windows/servicing/",
    "windows/sysarm32/",
    "windows/systemapps/",
    "windows/immersivecontrolpanel/",
    "windows/explorer.exe",
    "windows/regedit.exe",
    "windows/notepad.exe",
    "windows/hh.exe",
    "windows/splwow64.exe",
    "windows/twain_32.dll",
];

/// Known Windows system binary/driver/resource file extensions.
const ALLOWED_SYSTEM_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "efi", "mui", "bin", "cat", "msc", "ax",
    "tsp", "acm", "ime", "nls", "ttf", "otf", "ttc", "fon", "rom", "winmd", "tlb", "olb", "rll",
    "com", "lex", "dic", "rs", "mun",
];

/// Normalizes a Windows or WIM path into lowercase `/`-separated form without leading slashes.
/// Returns `None` if the path contains traversal (`..`) or null characters.
pub fn normalize_windows_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }

    // Strip optional drive prefix like "C:\" or "C:/"
    let without_drive = if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };

    let mut parts: Vec<String> = Vec::new();
    for segment in without_drive.split(|c| c == '\\' || c == '/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        parts.push(segment.to_ascii_lowercase());
    }

    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn extension_of(normalized_path: &str) -> Option<&str> {
    let filename = normalized_path.rsplit('/').next()?;
    let dot = filename.rfind('.')?;
    if dot + 1 >= filename.len() {
        return None;
    }
    Some(&filename[dot + 1..])
}

impl RestorePolicy {
    /// Evaluates whether a factory file from the Windows ISO may be restored onto the target.
    pub fn evaluate(&self, raw_path: &str, exists_on_target: bool) -> PolicyDecision {
        let Some(norm) = normalize_windows_path(raw_path) else {
            return PolicyDecision::SkipProtectedConfig(ProtectedReason::InvalidPath);
        };

        // 1. Hard-protect exact sensitive files (BCD, win.ini, system.ini, pagefile, etc.)
        if PROTECTED_EXACT_PATHS.iter().any(|&p| p == norm) {
            return PolicyDecision::SkipProtectedConfig(ProtectedReason::ProtectedFileName);
        }

        // 2. Hard-protect sensitive directories (Registry hives, Users, ProgramData, etc.)
        for &(prefix, reason) in PROTECTED_DIR_PREFIXES {
            if norm.starts_with(prefix) {
                return PolicyDecision::SkipProtectedConfig(reason);
            }
        }

        // 3. Hard-protect all config/data/script/log extensions (e.g. .cfg, .ini, .xml, .dat)
        if let Some(ext) = extension_of(&norm) {
            if PROTECTED_EXTENSIONS.iter().any(|&blocked| blocked == ext) {
                return PolicyDecision::SkipProtectedConfig(ProtectedReason::ConfigExtension);
            }
        } else {
            // Extensionless files inside System32/config or similar (or hives without extensions)
            // are never blindly overwritten unless explicitly allowed.
            if self.binary_system_extensions_only {
                return PolicyDecision::SkipProtectedConfig(ProtectedReason::ConfigExtension);
            }
        }

        // 4. Enforce Windows system directory scope
        if self.system_dirs_only {
            let in_scope = ALLOWED_SYSTEM_PREFIXES.iter().any(|&allowed| {
                if allowed.ends_with('/') {
                    norm.starts_with(allowed)
                } else {
                    norm == allowed
                }
            });
            if !in_scope {
                return PolicyDecision::SkipOutsideSystemScope;
            }
        }

        // 5. Defense-in-depth: allow only known system binary/resource extensions
        if self.binary_system_extensions_only {
            let Some(ext) = extension_of(&norm) else {
                return PolicyDecision::SkipOutsideSystemScope;
            };
            if !ALLOWED_SYSTEM_EXTENSIONS.iter().any(|&ok| ok == ext) {
                return PolicyDecision::SkipOutsideSystemScope;
            }
        }

        // 6. Enforce existing-files-only rule
        if self.existing_files_only && !exists_on_target {
            return PolicyDecision::SkipNotPresent;
        }

        PolicyDecision::AllowRestore
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_existing_core_system_binaries() {
        let policy = RestorePolicy::default();
        assert_eq!(
            policy.evaluate(r"\Windows\System32\ntoskrnl.exe", true),
            PolicyDecision::AllowRestore
        );
        assert_eq!(
            policy.evaluate(r"C:\Windows\System32\kernel32.dll", true),
            PolicyDecision::AllowRestore
        );
        assert_eq!(
            policy.evaluate(r"Windows/SysWOW64/ntdll.dll", true),
            PolicyDecision::AllowRestore
        );
        assert_eq!(
            policy.evaluate(r"\Windows\System32\drivers\tcpip.sys", true),
            PolicyDecision::AllowRestore
        );
        assert_eq!(
            policy.evaluate(r"\Windows\explorer.exe", true),
            PolicyDecision::AllowRestore
        );
    }

    #[test]
    fn skips_missing_system_files_when_existing_only() {
        let policy = RestorePolicy::default();
        assert_eq!(
            policy.evaluate(r"\Windows\System32\optional_feature.dll", false),
            PolicyDecision::SkipNotPresent
        );
    }

    #[test]
    fn strictly_protects_cfg_and_registry_and_user_files() {
        let policy = RestorePolicy::default();
        assert_eq!(
            policy.evaluate(r"\Windows\System32\config\SYSTEM", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::RegistryHive)
        );
        assert_eq!(
            policy.evaluate(r"\Windows\System32\config\SOFTWARE", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::RegistryHive)
        );
        assert_eq!(
            policy.evaluate(r"\Windows\System32\app.cfg", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::ConfigExtension)
        );
        assert_eq!(
            policy.evaluate(r"\Windows\System32\desktop.ini", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::ConfigExtension)
        );
        assert_eq!(
            policy.evaluate(r"\Windows\System32\drivers\etc\hosts", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::ProtectedDirectory)
        );
        assert_eq!(
            policy.evaluate(r"\Windows\win.ini", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::ProtectedFileName)
        );
        assert_eq!(
            policy.evaluate(r"\Users\Admin\NTUSER.DAT", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::ProtectedDirectory)
        );
        assert_eq!(
            policy.evaluate(r"\Windows\System32\..\System32\ntoskrnl.exe", true),
            PolicyDecision::SkipProtectedConfig(ProtectedReason::InvalidPath)
        );
    }
}
