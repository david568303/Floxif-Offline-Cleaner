//! Startup binary self-integrity verification (`#![no_std]` + Win7-11 compatible).
//!
//! Detects PE file-infector viruses, binary patching, appended overlays, or tampered embedded
//! `BOOTX64.EFI` payloads immediately on startup:
//! 1. Verifies the on-disk `.exe` SHA-256 against the sealed digest stamped by `build.ps1`.
//! 2. Verifies the embedded `BOOTX64.EFI` bytes against the compile-time SHA-256 digest.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::sha256::{to_hex, Sha256};
use crate::win32_rt;

/// 64-byte sentinel record stored in `.rdata`:
/// - `[0..32]`  : Unique 32-byte marker (`WRST_SELF_SHA256_SLOT_V1________`)
/// - `[32..64]` : Sealed 32-byte SHA-256 of the entire `.exe` (with `[32..64]` zeroed during hashing)
#[used]
#[no_mangle]
pub static SELF_INTEGRITY_RECORD: [u8; 64] = [
    b'W', b'R', b'S', b'T', b'_', b'S', b'E', b'L', b'F', b'_', b'S', b'H', b'A', b'2', b'5', b'6',
    b'_', b'S', b'L', b'O', b'T', b'_', b'V', b'1', b'_', b'_', b'_', b'_', b'_', b'_', b'_', b'_',
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Outcome of startup self-integrity verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityStatus {
    Verified {
        exe_sha256: String,
        efi_sha256: String,
    },
    UnsealedBuild {
        reason: String,
    },
    Tampered {
        reason: String,
    },
}

/// Reconstructs the 32-byte marker at runtime via XOR with a `black_box` mask so LLVM/LTO
/// never emits a duplicate copy of the contiguous marker string in `.rdata`.
fn marker_bytes() -> [u8; 32] {
    const XORED: [u8; 32] = [
        b'W' ^ 0x5A, b'R' ^ 0x5A, b'S' ^ 0x5A, b'T' ^ 0x5A, b'_' ^ 0x5A, b'S' ^ 0x5A, b'E' ^ 0x5A, b'L' ^ 0x5A,
        b'F' ^ 0x5A, b'_' ^ 0x5A, b'S' ^ 0x5A, b'H' ^ 0x5A, b'A' ^ 0x5A, b'2' ^ 0x5A, b'5' ^ 0x5A, b'6' ^ 0x5A,
        b'_' ^ 0x5A, b'S' ^ 0x5A, b'L' ^ 0x5A, b'O' ^ 0x5A, b'T' ^ 0x5A, b'_' ^ 0x5A, b'V' ^ 0x5A, b'1' ^ 0x5A,
        b'_' ^ 0x5A, b'_' ^ 0x5A, b'_' ^ 0x5A, b'_' ^ 0x5A, b'_' ^ 0x5A, b'_' ^ 0x5A, b'_' ^ 0x5A, b'_' ^ 0x5A,
    ];
    let key = core::hint::black_box(0x5Au8);
    let mut m = [0u8; 32];
    for i in 0..32 {
        m[i] = XORED[i] ^ key;
    }
    m
}

/// Verifies only the running executable on disk (used by standalone `Floxif-Vaccine.exe`).
pub fn verify_self_only() -> IntegrityStatus {
    let _keep = unsafe { core::ptr::read_volatile(&SELF_INTEGRITY_RECORD[0]) };

    let exe_path = match win32_rt::get_current_exe_path() {
        Ok(p) => p,
        Err(e) => {
            return IntegrityStatus::Tampered {
                reason: format!("Could not locate running executable path: {}", e),
            };
        }
    };
    let exe_bytes = match win32_rt::read_entire_file(&exe_path) {
        Ok(b) => b,
        Err(e) => {
            return IntegrityStatus::Tampered {
                reason: format!("Could not read executable '{}': {}", exe_path, e),
            };
        }
    };

    verify_pe_bytes(&exe_bytes, &[0u8; 32])
}

/// Verifies the currently running executable on disk AND the embedded `BOOTX64.EFI` bytes.
pub fn verify_self_and_embedded_efi(
    embedded_efi: &[u8],
    expected_efi_sha256: &[u8; 32],
) -> IntegrityStatus {
    let _keep = unsafe { core::ptr::read_volatile(&SELF_INTEGRITY_RECORD[0]) };

    let actual_efi = Sha256::digest(embedded_efi);
    if &actual_efi != expected_efi_sha256 {
        return IntegrityStatus::Tampered {
            reason: format!(
                "Embedded BOOTX64.EFI hash mismatch!\nExpected: {}\nActual  : {}",
                to_hex(expected_efi_sha256),
                to_hex(&actual_efi)
            ),
        };
    }

    let exe_path = match win32_rt::get_current_exe_path() {
        Ok(p) => p,
        Err(e) => {
            return IntegrityStatus::Tampered {
                reason: format!("Could not locate running executable path: {}", e),
            };
        }
    };
    let exe_bytes = match win32_rt::read_entire_file(&exe_path) {
        Ok(b) => b,
        Err(e) => {
            return IntegrityStatus::Tampered {
                reason: format!("Could not read executable '{}': {}", exe_path, e),
            };
        }
    };

    verify_pe_bytes(&exe_bytes, &actual_efi)
}

/// Pure buffer verification helper (also unit-testable!).
pub fn verify_pe_bytes(exe_bytes: &[u8], verified_efi_sha256: &[u8; 32]) -> IntegrityStatus {
    if exe_bytes.len() < 64 || &exe_bytes[0..2] != b"MZ" {
        return IntegrityStatus::Tampered {
            reason: String::from("Executable on disk does not start with a valid MZ PE header."),
        };
    }

    let needle = marker_bytes();
    let mut matches = Vec::new();
    for i in 0..=exe_bytes.len().saturating_sub(64) {
        if &exe_bytes[i..i + 32] == &needle {
            matches.push(i);
        }
    }

    if matches.is_empty() {
        return IntegrityStatus::Tampered {
            reason: String::from(
                "Self-integrity sentinel marker is missing from executable (packed or corrupted binary).",
            ),
        };
    }
    if matches.len() > 1 {
        return IntegrityStatus::Tampered {
            reason: String::from(
                "Multiple self-integrity markers found in executable (suspicious binary modification).",
            ),
        };
    }

    let slot_off = matches[0] + 32;
    let stored_hash = &exe_bytes[slot_off..slot_off + 32];

    if stored_hash.iter().all(|&b| b == 0) {
        return IntegrityStatus::UnsealedBuild {
            reason: String::from(
                "This binary has not been sealed with its release SHA-256 yet (run build.bat / build.ps1).",
            ),
        };
    }

    let mut hasher = Sha256::new();
    hasher.update(&exe_bytes[..slot_off]);
    hasher.update(&[0u8; 32]);
    hasher.update(&exe_bytes[slot_off + 32..]);
    let computed = hasher.finalize();

    if computed.as_slice() != stored_hash {
        return IntegrityStatus::Tampered {
            reason: format!(
                "Executable SHA-256 mismatch — file was modified after build!\nExpected: {}\nActual  : {}",
                to_hex(stored_hash),
                to_hex(&computed)
            ),
        };
    }

    IntegrityStatus::Verified {
        exe_sha256: to_hex(&computed),
        efi_sha256: to_hex(verified_efi_sha256),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn detects_clean_sealed_and_tampered_binary() {
        let mut fake_pe = vec![0u8; 256];
        fake_pe[0..2].copy_from_slice(b"MZ");
        let marker = marker_bytes();
        fake_pe[64..96].copy_from_slice(&marker);

        let efi_hash = [0x11u8; 32];
        assert!(matches!(
            verify_pe_bytes(&fake_pe, &efi_hash),
            IntegrityStatus::UnsealedBuild { .. }
        ));

        let digest = Sha256::digest(&fake_pe);
        fake_pe[96..128].copy_from_slice(&digest);
        assert!(matches!(
            verify_pe_bytes(&fake_pe, &efi_hash),
            IntegrityStatus::Verified { .. }
        ));

        fake_pe[200] ^= 0x01;
        assert!(matches!(
            verify_pe_bytes(&fake_pe, &efi_hash),
            IntegrityStatus::Tampered { .. }
        ));

        fake_pe[200] ^= 0x01;
        fake_pe.extend_from_slice(b"INFECTED");
        assert!(matches!(
            verify_pe_bytes(&fake_pe, &efi_hash),
            IntegrityStatus::Tampered { .. }
        ));
    }
}
