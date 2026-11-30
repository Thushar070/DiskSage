use std::collections::BTreeMap;
use std::io;

use crate::error::AppError;
use crate::reports::{REPORT_SCHEMA_VERSION, ReportDirEntry, ReportModel};

/// Byte/count change for a directory present in both compared scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryDelta {
    pub path: String,
    pub older_unique_bytes: u64,
    pub newer_unique_bytes: u64,
    pub unique_bytes_delta: i128,
    pub files_delta: i64,
}

/// Byte/count change for an extension category across two scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionDelta {
    pub category: String,
    pub older_unique_bytes: u64,
    pub newer_unique_bytes: u64,
    pub unique_bytes_delta: i128,
    pub files_delta: i64,
}

/// Structured comparison between an older and a newer `ReportModel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonResult {
    pub older_root: String,
    pub newer_root: String,
    pub older_timestamp: u64,
    pub newer_timestamp: u64,
    pub warnings: Vec<String>,
    pub unique_bytes_delta: i128,
    pub apparent_bytes_delta: i128,
    pub files_delta: i64,
    pub directories_delta: i64,
    pub added_directories: Vec<ReportDirEntry>,
    pub removed_directories: Vec<ReportDirEntry>,
    pub changed_directories: Vec<DirectoryDelta>,
    pub extension_deltas: Vec<ExtensionDelta>,
}

/// Compares two versioned reports, surfacing compatibility and completeness warnings.
pub fn compare_reports(
    older: &ReportModel,
    newer: &ReportModel,
) -> Result<ComparisonResult, AppError> {
    if older.schema_version != REPORT_SCHEMA_VERSION
        || newer.schema_version != REPORT_SCHEMA_VERSION
    {
        return Err(AppError::Io {
            operation: "compare reports",
            path: None,
            source: io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "incompatible report schema versions ({} vs {}, expected {})",
                    older.schema_version, newer.schema_version, REPORT_SCHEMA_VERSION
                ),
            ),
        });
    }

    let mut warnings = Vec::new();
    if older.root != newer.root {
        warnings.push(format!(
            "scan roots differ ('{}' vs '{}'); entry deltas may not reflect the same subtree",
            older.root.display, newer.root.display
        ));
    }
    if older.config.mount_policy != newer.config.mount_policy
        || older.config.symlink_policy != newer.config.symlink_policy
        || older.config.excludes != newer.config.excludes
    {
        warnings.push(
            "scan configurations differ (mount policy, symlink policy, or excludes)".to_owned(),
        );
    }
    if older.completeness != "complete" || newer.completeness != "complete" {
        warnings.push(format!(
            "one or both scans are incomplete ({} vs {}); totals may be partial",
            older.completeness, newer.completeness
        ));
    }

    let unique_bytes_delta =
        newer.summary.unique_logical_bytes as i128 - older.summary.unique_logical_bytes as i128;
    let apparent_bytes_delta =
        newer.summary.apparent_logical_bytes as i128 - older.summary.apparent_logical_bytes as i128;
    let files_delta = newer.summary.total_files as i64 - older.summary.total_files as i64;
    let directories_delta =
        newer.summary.total_directories as i64 - older.summary.total_directories as i64;

    let older_dirs: BTreeMap<&str, &ReportDirEntry> = older
        .directories
        .iter()
        .map(|d| (d.path.display.as_str(), d))
        .collect();
    let newer_dirs: BTreeMap<&str, &ReportDirEntry> = newer
        .directories
        .iter()
        .map(|d| (d.path.display.as_str(), d))
        .collect();

    let mut added_directories = Vec::new();
    let mut removed_directories = Vec::new();
    let mut changed_directories = Vec::new();

    for (path, new_d) in &newer_dirs {
        match older_dirs.get(path) {
            None => added_directories.push((*new_d).clone()),
            Some(old_d) => {
                let delta = new_d.unique_bytes as i128 - old_d.unique_bytes as i128;
                let f_delta = new_d.file_count as i64 - old_d.file_count as i64;
                if delta != 0 || f_delta != 0 {
                    changed_directories.push(DirectoryDelta {
                        path: (*path).to_owned(),
                        older_unique_bytes: old_d.unique_bytes,
                        newer_unique_bytes: new_d.unique_bytes,
                        unique_bytes_delta: delta,
                        files_delta: f_delta,
                    });
                }
            }
        }
    }

    for (path, old_d) in &older_dirs {
        if !newer_dirs.contains_key(path) {
            removed_directories.push((*old_d).clone());
        }
    }

    changed_directories.sort_by(|a, b| {
        b.unique_bytes_delta
            .abs()
            .cmp(&a.unique_bytes_delta.abs())
            .then_with(|| a.path.cmp(&b.path))
    });

    let older_ext: BTreeMap<&str, (u64, u64)> = older
        .distribution
        .iter()
        .map(|e| (e.category.as_str(), (e.unique_bytes, e.file_count)))
        .collect();
    let newer_ext: BTreeMap<&str, (u64, u64)> = newer
        .distribution
        .iter()
        .map(|e| (e.category.as_str(), (e.unique_bytes, e.file_count)))
        .collect();

    let mut all_cats: BTreeMap<&str, ()> = BTreeMap::new();
    for k in older_ext.keys().chain(newer_ext.keys()) {
        all_cats.insert(*k, ());
    }

    let mut extension_deltas = Vec::new();
    for cat in all_cats.keys() {
        let (ob, oc) = older_ext.get(cat).copied().unwrap_or((0, 0));
        let (nb, nc) = newer_ext.get(cat).copied().unwrap_or((0, 0));
        let delta = nb as i128 - ob as i128;
        let f_delta = nc as i64 - oc as i64;
        if delta != 0 || f_delta != 0 {
            extension_deltas.push(ExtensionDelta {
                category: (*cat).to_owned(),
                older_unique_bytes: ob,
                newer_unique_bytes: nb,
                unique_bytes_delta: delta,
                files_delta: f_delta,
            });
        }
    }

    Ok(ComparisonResult {
        older_root: older.root.display.clone(),
        newer_root: newer.root.display.clone(),
        older_timestamp: older.generated_at_unix_secs,
        newer_timestamp: newer.generated_at_unix_secs,
        warnings,
        unique_bytes_delta,
        apparent_bytes_delta,
        files_delta,
        directories_delta,
        added_directories,
        removed_directories,
        changed_directories,
        extension_deltas,
    })
}
