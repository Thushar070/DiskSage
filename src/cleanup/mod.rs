//! Safe cleanup candidate discovery, validation, and execution.

pub mod safety;
pub mod trash;

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::domain::ByteSize;
use crate::duplicates::DuplicateReport;
use crate::scanner::ScanResult;
use safety::{FileSnapshot, validate_cleanup_target};
use trash::TrashStore;

/// Classification of why a file was proposed for cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CleanupCategory {
    /// Confirmed duplicate with at least one retained identical copy.
    ConfirmedDuplicate,
    /// Explicitly selected by the user via path target.
    ExplicitSelection,
}

impl CleanupCategory {
    /// Human-readable label for display.
    pub fn label(self) -> &'static str {
        match self {
            Self::ConfirmedDuplicate => "Duplicate",
            Self::ExplicitSelection => "Explicit",
        }
    }
}

/// Execution mode for cleanup operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupMode {
    /// Preview only; perform no filesystem modifications.
    DryRun,
    /// Move validated targets to the FreeDesktop.org Trash.
    Trash,
    /// Permanently unlink validated targets.
    PermanentDelete,
}

impl CleanupMode {
    /// Human-readable label for display.
    pub fn label(self) -> &'static str {
        match self {
            Self::DryRun => "Dry Run (preview only)",
            Self::Trash => "Move to Trash (recoverable)",
            Self::PermanentDelete => "Permanent Delete (irreversible)",
        }
    }
}

/// A validated cleanup candidate ready for preview or execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupCandidate {
    pub path: PathBuf,
    pub retained_path: Option<PathBuf>,
    pub size: ByteSize,
    pub reclaimable_size: ByteSize,
    pub reason: String,
    pub category: CleanupCategory,
    pub recoverable: bool,
    pub snapshot: FileSnapshot,
    pub link_count: Option<u64>,
    pub safety_note: Option<String>,
}

/// A target rejected during discovery or validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedTarget {
    pub path: PathBuf,
    pub reason: String,
}

/// Planned cleanup work before confirmation or execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupPlan {
    pub candidates: Vec<CleanupCandidate>,
    pub rejected: Vec<RejectedTarget>,
    pub total_candidate_bytes: ByteSize,
    pub total_reclaimable_bytes: ByteSize,
}

impl CleanupPlan {
    /// Recomputes aggregate byte totals from current candidates.
    pub fn recompute_totals(&mut self) {
        let mut candidate_bytes = 0u64;
        let mut reclaimable_bytes = 0u64;
        for candidate in &self.candidates {
            candidate_bytes = candidate_bytes.saturating_add(candidate.size.as_u64());
            reclaimable_bytes =
                reclaimable_bytes.saturating_add(candidate.reclaimable_size.as_u64());
        }
        self.total_candidate_bytes = ByteSize::new(candidate_bytes);
        self.total_reclaimable_bytes = ByteSize::new(reclaimable_bytes);
    }
}

/// Per-item execution outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupOutcomeStatus {
    Succeeded,
    Skipped,
    Failed,
}

impl CleanupOutcomeStatus {
    /// Human-readable label for display.
    pub fn label(self) -> &'static str {
        match self {
            Self::Succeeded => "OK",
            Self::Skipped => "SKIPPED",
            Self::Failed => "FAILED",
        }
    }
}

/// Detailed result for a single cleanup candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupItemResult {
    pub path: PathBuf,
    pub category: CleanupCategory,
    pub size: ByteSize,
    pub reclaimable_size: ByteSize,
    pub status: CleanupOutcomeStatus,
    pub destination: Option<PathBuf>,
    pub detail: String,
}

/// Summary report produced after running cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    pub mode: CleanupMode,
    pub results: Vec<CleanupItemResult>,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub reclaimed_bytes: ByteSize,
    pub attempted_bytes: ByteSize,
    pub cancelled: bool,
}

/// Discovers safe duplicate cleanup candidates, always retaining the first copy in each group.
pub fn discover_duplicate_candidates(
    scan: &ScanResult,
    report: &DuplicateReport,
    scope_root: &Path,
) -> CleanupPlan {
    let mut plan = CleanupPlan::default();
    let link_map = build_link_count_map(scan);
    let mut seen_paths = HashSet::new();

    for group in &report.groups {
        if group.files.len() < 2 {
            continue;
        }
        let retained = &group.files[0].path;
        for dup in &group.files[1..] {
            if !seen_paths.insert(dup.path.clone()) {
                continue;
            }
            match validate_cleanup_target(&dup.path, scope_root, None) {
                Ok(meta) => {
                    let candidate = make_candidate(
                        dup.path.clone(),
                        Some(retained.clone()),
                        CleanupCategory::ConfirmedDuplicate,
                        format!(
                            "Confirmed duplicate of {} (BLAKE3 {}...)",
                            retained.display(),
                            &group.digest_hex[..group.digest_hex.len().min(12)]
                        ),
                        &meta,
                        link_map.get(&dup.path).copied(),
                    );
                    plan.candidates.push(candidate);
                }
                Err(reason) => {
                    plan.rejected.push(RejectedTarget {
                        path: dup.path.clone(),
                        reason,
                    });
                }
            }
        }
    }

    plan.recompute_totals();
    plan
}

/// Validates and builds a cleanup plan for explicitly selected file paths.
pub fn build_explicit_candidates(targets: &[PathBuf], scope_root: &Path) -> CleanupPlan {
    let mut plan = CleanupPlan::default();
    let mut seen_canonical = HashSet::new();

    for raw_target in targets {
        let resolved = if raw_target.is_absolute() {
            raw_target.clone()
        } else {
            scope_root.join(raw_target)
        };

        match validate_cleanup_target(&resolved, scope_root, None) {
            Ok(meta) => {
                let dedup_key = fs::canonicalize(&resolved).unwrap_or_else(|_| resolved.clone());
                if !seen_canonical.insert(dedup_key) {
                    plan.rejected.push(RejectedTarget {
                        path: resolved,
                        reason: "Duplicate target path in selection".to_string(),
                    });
                    continue;
                }
                let candidate = make_candidate(
                    resolved,
                    None,
                    CleanupCategory::ExplicitSelection,
                    "Explicitly selected by user".to_string(),
                    &meta,
                    metadata_link_count(&meta),
                );
                plan.candidates.push(candidate);
            }
            Err(reason) => {
                plan.rejected.push(RejectedTarget {
                    path: resolved,
                    reason,
                });
            }
        }
    }

    plan.recompute_totals();
    plan
}

/// Executes a cleanup plan in the requested mode, revalidating every target immediately before mutation.
pub fn execute_cleanup(
    plan: &CleanupPlan,
    scope_root: &Path,
    mode: CleanupMode,
    trash: Option<&TrashStore>,
    on_progress: &mut dyn FnMut(usize, usize),
) -> CleanupReport {
    let never_cancel = AtomicBool::new(false);
    execute_cleanup_with_cancel(plan, scope_root, mode, trash, &never_cancel, on_progress)
}

/// Executes a cleanup plan with cooperative cancellation and immediate pre-mutation revalidation.
pub fn execute_cleanup_with_cancel(
    plan: &CleanupPlan,
    scope_root: &Path,
    mode: CleanupMode,
    trash: Option<&TrashStore>,
    cancel: &AtomicBool,
    on_progress: &mut dyn FnMut(usize, usize),
) -> CleanupReport {
    let total = plan.candidates.len();
    let mut results = Vec::with_capacity(total);
    let mut succeeded_count = 0usize;
    let mut failed_count = 0usize;
    let mut skipped_count = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut attempted_bytes = 0u64;
    let mut cancelled = false;

    for (idx, candidate) in plan.candidates.iter().enumerate() {
        on_progress(idx + 1, total);
        attempted_bytes = attempted_bytes.saturating_add(candidate.reclaimable_size.as_u64());

        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            skipped_count += 1;
            results.push(CleanupItemResult {
                path: candidate.path.clone(),
                category: candidate.category,
                size: candidate.size,
                reclaimable_size: candidate.reclaimable_size,
                status: CleanupOutcomeStatus::Skipped,
                destination: None,
                detail: "Cancelled by user".to_string(),
            });
            continue;
        }

        if mode == CleanupMode::DryRun {
            skipped_count += 1;
            results.push(CleanupItemResult {
                path: candidate.path.clone(),
                category: candidate.category,
                size: candidate.size,
                reclaimable_size: candidate.reclaimable_size,
                status: CleanupOutcomeStatus::Skipped,
                destination: None,
                detail: "Dry run: no changes made".to_string(),
            });
            continue;
        }

        if let Some(retained) = &candidate.retained_path {
            let retained_ok = fs::symlink_metadata(retained)
                .map(|m| !m.file_type().is_symlink() && m.is_file())
                .unwrap_or(false);
            if !retained_ok {
                failed_count += 1;
                results.push(CleanupItemResult {
                    path: candidate.path.clone(),
                    category: candidate.category,
                    size: candidate.size,
                    reclaimable_size: candidate.reclaimable_size,
                    status: CleanupOutcomeStatus::Failed,
                    destination: None,
                    detail: format!(
                        "Retained duplicate copy '{}' is no longer a regular file; refusing to remove remaining copy",
                        retained.display()
                    ),
                });
                continue;
            }
        }

        if let Err(reason) =
            validate_cleanup_target(&candidate.path, scope_root, Some(&candidate.snapshot))
        {
            failed_count += 1;
            results.push(CleanupItemResult {
                path: candidate.path.clone(),
                category: candidate.category,
                size: candidate.size,
                reclaimable_size: candidate.reclaimable_size,
                status: CleanupOutcomeStatus::Failed,
                destination: None,
                detail: format!("Pre-cleanup validation failed: {reason}"),
            });
            continue;
        }

        match mode {
            CleanupMode::DryRun => unreachable!(),
            CleanupMode::Trash => {
                let Some(store) = trash else {
                    failed_count += 1;
                    results.push(CleanupItemResult {
                        path: candidate.path.clone(),
                        category: candidate.category,
                        size: candidate.size,
                        reclaimable_size: candidate.reclaimable_size,
                        status: CleanupOutcomeStatus::Failed,
                        destination: None,
                        detail: "Trash store is unavailable; refusing to permanently delete"
                            .to_string(),
                    });
                    continue;
                };

                match store.move_to_trash(&candidate.path) {
                    Ok(dest) => {
                        succeeded_count += 1;
                        reclaimed_bytes =
                            reclaimed_bytes.saturating_add(candidate.reclaimable_size.as_u64());
                        results.push(CleanupItemResult {
                            path: candidate.path.clone(),
                            category: candidate.category,
                            size: candidate.size,
                            reclaimable_size: candidate.reclaimable_size,
                            status: CleanupOutcomeStatus::Succeeded,
                            destination: Some(dest.clone()),
                            detail: format!("Moved to trash: {}", dest.display()),
                        });
                    }
                    Err(err) => {
                        failed_count += 1;
                        results.push(CleanupItemResult {
                            path: candidate.path.clone(),
                            category: candidate.category,
                            size: candidate.size,
                            reclaimable_size: candidate.reclaimable_size,
                            status: CleanupOutcomeStatus::Failed,
                            destination: None,
                            detail: err,
                        });
                    }
                }
            }
            CleanupMode::PermanentDelete => match fs::remove_file(&candidate.path) {
                Ok(()) => {
                    succeeded_count += 1;
                    reclaimed_bytes =
                        reclaimed_bytes.saturating_add(candidate.reclaimable_size.as_u64());
                    results.push(CleanupItemResult {
                        path: candidate.path.clone(),
                        category: candidate.category,
                        size: candidate.size,
                        reclaimable_size: candidate.reclaimable_size,
                        status: CleanupOutcomeStatus::Succeeded,
                        destination: None,
                        detail: "Permanently deleted".to_string(),
                    });
                }
                Err(err) => {
                    failed_count += 1;
                    results.push(CleanupItemResult {
                        path: candidate.path.clone(),
                        category: candidate.category,
                        size: candidate.size,
                        reclaimable_size: candidate.reclaimable_size,
                        status: CleanupOutcomeStatus::Failed,
                        destination: None,
                        detail: format!("Failed to delete: {err}"),
                    });
                }
            },
        }
    }

    CleanupReport {
        mode,
        results,
        succeeded_count,
        failed_count,
        skipped_count,
        reclaimed_bytes: ByteSize::new(reclaimed_bytes),
        attempted_bytes: ByteSize::new(attempted_bytes),
        cancelled,
    }
}

fn make_candidate(
    path: PathBuf,
    retained_path: Option<PathBuf>,
    category: CleanupCategory,
    reason: String,
    meta: &Metadata,
    scan_link_count: Option<u64>,
) -> CleanupCandidate {
    let snapshot = FileSnapshot::from_metadata(meta);
    let size = snapshot.size;
    let link_count = metadata_link_count(meta).or(scan_link_count);
    let (reclaimable_size, safety_note) = match link_count {
        Some(count) if count > 1 => (
            ByteSize::new(0),
            Some(format!(
                "Hard-linked ({count} links): removing this path alone frees 0 bytes"
            )),
        ),
        _ => (size, None),
    };

    CleanupCandidate {
        path,
        retained_path,
        size,
        reclaimable_size,
        reason,
        category,
        recoverable: true,
        snapshot,
        link_count,
        safety_note,
    }
}

fn build_link_count_map(scan: &ScanResult) -> BTreeMap<PathBuf, u64> {
    let mut map = BTreeMap::new();
    for entry in &scan.entries {
        if let Some(count) = entry.link_count {
            map.insert(entry.path.clone(), count);
        }
    }
    map
}

fn metadata_link_count(meta: &Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.nlink())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}
