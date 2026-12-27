//! Restoration planner: diffs factory WIM entries against an offline NTFS Windows volume
//! using `RestorePolicy` and SHA-1 verification so ONLY modified existing system files are
//! queued for restoration while all config files and missing components remain untouched.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ntfs::NtfsVolume;
use crate::policy::{PolicyDecision, ProtectedReason, RestorePolicy};
use crate::wim::WimFileEntry;
use crate::{ReadAt, RecoveryError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedAction {
    /// Existing system file matches the ISO's factory SHA-1 digest (no write needed).
    AlreadyFactoryClean,
    /// Existing system file differs from the ISO's factory SHA-1 digest -> restore!
    RestoreFromIso {
        target_sha1: [u8; 20],
        factory_sha1: [u8; 20],
        target_size: u64,
    },
    /// Skipped because the file does not exist on the target Windows installation.
    SkipNotPresent,
    /// Skipped because it is a config file, registry hive, or protected user/machine state.
    SkipProtectedConfig(ProtectedReason),
    /// Skipped because it lies outside Windows system directories.
    SkipOutsideSystemScope,
}

#[derive(Debug, Clone)]
pub struct PlanItem {
    pub path: String,
    pub action: PlannedAction,
}

/// Live progress snapshot delivered to the BIOS/UEFI console during audit.
#[derive(Debug, Clone, Copy)]
pub struct AuditProgress<'a> {
    pub processed: usize,
    pub total: usize,
    pub clean: usize,
    pub restore: usize,
    pub missing: usize,
    pub errors: usize,
    pub current_path: &'a str,
}

#[derive(Debug, Default, Clone)]
pub struct RestorePlan {
    /// Only stores items that actually need restoration (keeps RAM tiny on 25,000+ file scans).
    pub items: Vec<PlanItem>,
    pub clean_count: usize,
    pub restore_count: usize,
    pub skipped_config_count: usize,
    pub skipped_missing_count: usize,
    pub skipped_scope_count: usize,
    pub unreadable_count: usize,
}

impl RestorePlan {
    /// Evaluates factory files against the target NTFS volume without a progress callback.
    pub fn build<R: ReadAt + ?Sized>(
        ntfs: &NtfsVolume<'_, R>,
        policy: &RestorePolicy,
        factory_files: &[WimFileEntry],
    ) -> Result<Self, RecoveryError> {
        Self::build_with_progress(ntfs, policy, factory_files, |_| {})
    }

    /// Evaluates factory files against the target offline NTFS volume in a single cached pass,
    /// invoking `on_progress` periodically so BIOS/UEFI UIs display live status.
    pub fn build_with_progress<R: ReadAt + ?Sized, F: FnMut(AuditProgress<'_>)>(
        ntfs: &NtfsVolume<'_, R>,
        policy: &RestorePolicy,
        factory_files: &[WimFileEntry],
        mut on_progress: F,
    ) -> Result<Self, RecoveryError> {
        let mut plan = Self::default();
        let total = factory_files.len();

        for (idx, entry) in factory_files.iter().enumerate() {
            if idx % 32 == 0 || idx + 1 == total {
                on_progress(AuditProgress {
                    processed: idx + 1,
                    total,
                    clean: plan.clean_count,
                    restore: plan.restore_count,
                    missing: plan.skipped_missing_count,
                    errors: plan.unreadable_count,
                    current_path: &entry.path,
                });
            }

            // Fast pre-check before touching NTFS
            match policy.evaluate(&entry.path, true) {
                PolicyDecision::SkipProtectedConfig(_) => {
                    plan.skipped_config_count += 1;
                    continue;
                }
                PolicyDecision::SkipOutsideSystemScope => {
                    plan.skipped_scope_count += 1;
                    continue;
                }
                _ => {}
            }

            // Single cached NTFS path resolution (no double lookup!)
            let mft_id = match ntfs.resolve_path(&entry.path) {
                Ok(id) => Some(id),
                Err(_) => None,
            };

            match policy.evaluate(&entry.path, mft_id.is_some()) {
                PolicyDecision::SkipNotPresent => {
                    plan.skipped_missing_count += 1;
                }
                PolicyDecision::AllowRestore => {
                    if let Some(id) = mft_id {
                        match ntfs.compute_file_sha1_by_mft(id) {
                            Ok((target_sha1, target_size)) => {
                                if target_sha1 == entry.sha1 {
                                    plan.clean_count += 1;
                                } else {
                                    plan.restore_count += 1;
                                    plan.items.push(PlanItem {
                                        path: entry.path.clone(),
                                        action: PlannedAction::RestoreFromIso {
                                            target_sha1,
                                            factory_sha1: entry.sha1,
                                            target_size,
                                        },
                                    });
                                }
                            }
                            Err(_) => {
                                // Skip NTFS-compressed/sparse/reparse edge cases gracefully without aborting audit
                                plan.unreadable_count += 1;
                            }
                        }
                    }
                }
                PolicyDecision::SkipProtectedConfig(_) => {
                    plan.skipped_config_count += 1;
                }
                PolicyDecision::SkipOutsideSystemScope => {
                    plan.skipped_scope_count += 1;
                }
            }
        }

        Ok(plan)
    }
}
