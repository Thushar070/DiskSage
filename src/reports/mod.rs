pub mod compare;
pub mod csv_export;
pub mod history;
pub mod json;

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::analyzer::AnalysisResult;
use crate::domain::ScanOptions;
use crate::duplicates::DuplicateReport;
use crate::error::AppError;
use crate::format::format_path_for_display;
use crate::scanner::ScanResult;

/// Current versioned report schema identifier.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Maximum report file size accepted when parsing JSON reports (64 MiB).
pub const MAX_REPORT_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Supported report export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Csv,
}

/// Safe path representation that preserves non-UTF-8 Unix path bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPath {
    pub display: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_bytes: Option<Vec<u8>>,
}

impl ReportPath {
    pub fn from_path(path: &Path) -> Self {
        let display = format_path_for_display(path);
        let os_bytes = non_utf8_bytes(path);
        Self { display, os_bytes }
    }
}

#[cfg(unix)]
fn non_utf8_bytes(path: &Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    if path.to_str().is_none() {
        Some(path.as_os_str().as_bytes().to_vec())
    } else {
        None
    }
}

#[cfg(not(unix))]
fn non_utf8_bytes(_path: &Path) -> Option<Vec<u8>> {
    None
}

/// Scan configuration recorded in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportConfig {
    pub symlink_policy: String,
    pub mount_policy: String,
    pub unit_system: String,
    pub excludes: Vec<String>,
}

/// Aggregate storage summary recorded in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub unique_logical_bytes: u64,
    pub apparent_logical_bytes: u64,
    pub overflowed: bool,
    pub total_files: u64,
    pub total_directories: u64,
    pub hard_links_deduplicated: u64,
    pub skipped_mount_boundaries: u64,
    pub skipped_exclusions: u64,
    pub scan_duration_ms: u64,
    pub error_count: u64,
}

/// File entry recorded in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportFileEntry {
    pub path: ReportPath,
    pub logical_bytes: u64,
}

/// Directory aggregate recorded in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDirEntry {
    pub path: ReportPath,
    pub unique_bytes: u64,
    pub apparent_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub completeness: String,
}

/// Extension distribution entry recorded in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportExtensionEntry {
    pub category: String,
    pub file_count: u64,
    pub unique_bytes: u64,
    pub apparent_bytes: u64,
}

/// Duplicate group recorded in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDuplicateGroup {
    pub digest_hex: String,
    pub file_bytes: u64,
    pub reclaimable_bytes: u64,
    pub files: Vec<ReportPath>,
}

/// Duplicate detection summary recorded in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDuplicatesSummary {
    pub algorithm: String,
    pub completeness: String,
    pub total_groups: u64,
    pub total_duplicate_files: u64,
    pub total_logical_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub groups: Vec<ReportDuplicateGroup>,
}

/// Versioned, self-describing DiskSage report model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportModel {
    pub schema_version: u32,
    pub generated_at_unix_secs: u64,
    pub root: ReportPath,
    pub config: ReportConfig,
    pub completeness: String,
    pub summary: ReportSummary,
    pub directories: Vec<ReportDirEntry>,
    pub largest_files: Vec<ReportFileEntry>,
    pub largest_directories: Vec<ReportDirEntry>,
    pub distribution: Vec<ReportExtensionEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<ReportDuplicatesSummary>,
    pub errors: Vec<String>,
}

impl ReportModel {
    pub fn from_results(
        options: &ScanOptions,
        scan: &ScanResult,
        analysis: &AnalysisResult,
        duplicates: Option<&DuplicateReport>,
    ) -> Self {
        let generated_at_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let excludes = options
            .excludes
            .iter()
            .map(|e| format_path_for_display(Path::new(e)))
            .collect();

        let mut errors: Vec<String> = scan.errors.iter().map(ToString::to_string).collect();
        if let Some(dup) = duplicates {
            errors.extend(dup.errors.iter().map(ToString::to_string));
        }

        let directories = analysis
            .directories
            .iter()
            .map(dir_to_report_entry)
            .collect();
        let largest_files = analysis
            .largest_files
            .iter()
            .map(|f| ReportFileEntry {
                path: ReportPath::from_path(&f.path),
                logical_bytes: f.logical_size.as_u64(),
            })
            .collect();
        let largest_directories = analysis
            .largest_directories
            .iter()
            .map(dir_to_report_entry)
            .collect();
        let distribution = analysis
            .distribution
            .iter()
            .map(|ext| ReportExtensionEntry {
                category: ext.category.to_string(),
                file_count: ext.file_count,
                unique_bytes: ext.unique_size.bytes.as_u64(),
                apparent_bytes: ext.apparent_size.bytes.as_u64(),
            })
            .collect();

        let dup_summary = duplicates.map(|d| ReportDuplicatesSummary {
            algorithm: d.algorithm.to_owned(),
            completeness: d.completeness.as_str().to_owned(),
            total_groups: d.total_groups,
            total_duplicate_files: d.total_duplicate_files,
            total_logical_bytes: d.total_logical_size.bytes.as_u64(),
            total_reclaimable_bytes: d.total_reclaimable_size.bytes.as_u64(),
            groups: d
                .groups
                .iter()
                .map(|g| ReportDuplicateGroup {
                    digest_hex: g.digest_hex.clone(),
                    file_bytes: g.file_size.as_u64(),
                    reclaimable_bytes: g.reclaimable_size.bytes.as_u64(),
                    files: g
                        .files
                        .iter()
                        .map(|f| ReportPath::from_path(&f.path))
                        .collect(),
                })
                .collect(),
        });

        let overall_completeness = if analysis.completeness
            == crate::scanner::ScanCompleteness::Partial
            || duplicates
                .is_some_and(|d| d.completeness == crate::scanner::ScanCompleteness::Partial)
        {
            "partial"
        } else {
            "complete"
        };

        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            generated_at_unix_secs,
            root: ReportPath::from_path(&scan.root),
            config: ReportConfig {
                symlink_policy: options.symlink_policy.as_str().to_owned(),
                mount_policy: options.mount_policy.as_str().to_owned(),
                unit_system: options.unit_system.as_str().to_owned(),
                excludes,
            },
            completeness: overall_completeness.to_owned(),
            summary: ReportSummary {
                unique_logical_bytes: analysis.total_unique_size.bytes.as_u64(),
                apparent_logical_bytes: analysis.total_apparent_size.bytes.as_u64(),
                overflowed: analysis.total_unique_size.overflowed
                    || analysis.total_apparent_size.overflowed,
                total_files: analysis.total_files,
                total_directories: analysis.total_directories,
                hard_links_deduplicated: analysis.hard_links_deduplicated,
                skipped_mount_boundaries: scan.stats.skipped_mount_boundaries,
                skipped_exclusions: scan.stats.skipped_exclusions,
                scan_duration_ms: scan.duration.as_millis() as u64,
                error_count: errors.len() as u64,
            },
            directories,
            largest_files,
            largest_directories,
            distribution,
            duplicates: dup_summary,
            errors,
        }
    }
}

fn dir_to_report_entry(d: &crate::analyzer::DirectoryAggregate) -> ReportDirEntry {
    ReportDirEntry {
        path: ReportPath::from_path(&d.path),
        unique_bytes: d.unique_size.bytes.as_u64(),
        apparent_bytes: d.apparent_size.bytes.as_u64(),
        file_count: d.file_count,
        dir_count: d.dir_count,
        completeness: d.completeness.as_str().to_owned(),
    }
}

/// Writes `content` to `output_path` atomically, refusing to overwrite unless `force` is true.
pub fn write_report_atomically(
    output_path: &Path,
    force: bool,
    content: &[u8],
) -> Result<PathBuf, AppError> {
    if output_path.as_os_str().is_empty() {
        return Err(AppError::Io {
            operation: "validate report output path",
            path: None,
            source: io::Error::new(io::ErrorKind::InvalidInput, "output path must not be empty"),
        });
    }

    if output_path.is_dir() {
        return Err(AppError::Io {
            operation: "validate report output path",
            path: Some(output_path.to_path_buf()),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "output path is an existing directory",
            ),
        });
    }

    let parent = match output_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(AppError::Io {
            operation: "validate report output directory",
            path: Some(parent.to_path_buf()),
            source: io::Error::new(io::ErrorKind::NotFound, "parent directory does not exist"),
        });
    }

    if fs::symlink_metadata(output_path).is_ok() && !force {
        return Err(AppError::Io {
            operation: "write report",
            path: Some(output_path.to_path_buf()),
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output file already exists; pass --force to overwrite",
            ),
        });
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = output_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "report".to_owned());
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(content)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(&tmp_path, output_path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::Io {
            operation: "write report",
            path: Some(output_path.to_path_buf()),
            source,
        });
    }

    Ok(output_path.to_path_buf())
}
