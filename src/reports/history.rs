use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::AppError;
use crate::reports::json::{read_json_report, to_json_bytes};
use crate::reports::{ReportModel, write_report_atomically};

/// Default maximum number of retained scan history files.
pub const DEFAULT_MAX_HISTORY_RECORDS: usize = 100;

static NEXT_HISTORY_SEQ: AtomicU64 = AtomicU64::new(1);

/// Metadata summary for a stored historical scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: String,
    pub path: PathBuf,
    pub generated_at_unix_secs: u64,
    pub root_display: String,
    pub completeness: String,
    pub unique_logical_bytes: u64,
    pub total_files: u64,
    pub total_directories: u64,
}

/// Non-fatal issue encountered while reading a stored history file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryIssue {
    pub file_name: String,
    pub message: String,
}

/// Result of listing the scan history directory.
#[derive(Debug, Default)]
pub struct HistoryListing {
    pub records: Vec<HistoryEntry>,
    pub issues: Vec<HistoryIssue>,
}

/// Discovers the default Linux XDG data directory for DiskSage scan history.
pub fn default_history_dir() -> Result<PathBuf, AppError> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("disksage").join("history"));
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("disksage")
                .join("history"));
        }
    }
    Err(AppError::Io {
        operation: "resolve default history directory",
        path: None,
        source: io::Error::new(
            io::ErrorKind::NotFound,
            "neither XDG_DATA_HOME nor HOME is set; pass --history-dir explicitly",
        ),
    })
}

/// Persistent file-backed store for historical JSON scan reports.
#[derive(Debug, Clone)]
pub struct HistoryStore {
    dir: PathBuf,
    max_records: usize,
}

impl HistoryStore {
    pub fn new(dir: PathBuf, max_records: usize) -> Self {
        Self { dir, max_records }
    }

    pub fn open_default() -> Result<Self, AppError> {
        Ok(Self::new(
            default_history_dir()?,
            DEFAULT_MAX_HISTORY_RECORDS,
        ))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Saves a `ReportModel` atomically and enforces retention on older valid records.
    pub fn save(&self, report: &ReportModel) -> Result<String, AppError> {
        fs::create_dir_all(&self.dir).map_err(|source| AppError::Io {
            operation: "create history directory",
            path: Some(self.dir.clone()),
            source,
        })?;

        let seq = NEXT_HISTORY_SEQ.fetch_add(1, Ordering::Relaxed);
        let id = format!(
            "{}-{}-{seq:04}",
            report.generated_at_unix_secs,
            std::process::id()
        );
        let file_path = self.dir.join(format!("{id}.json"));
        let bytes = to_json_bytes(report)?;
        write_report_atomically(&file_path, false, &bytes)?;

        if self.max_records > 0 {
            let _ = self.prune_oldest();
        }

        Ok(id)
    }

    /// Lists valid history records (newest first) alongside any corrupted/unsupported files.
    pub fn list(&self) -> Result<HistoryListing, AppError> {
        if !self.dir.exists() {
            return Ok(HistoryListing::default());
        }

        let entries = fs::read_dir(&self.dir).map_err(|source| AppError::Io {
            operation: "read history directory",
            path: Some(self.dir.clone()),
            source,
        })?;

        let mut records = Vec::new();
        let mut issues = Vec::new();

        for item in entries {
            let entry = match item {
                Ok(e) => e,
                Err(err) => {
                    issues.push(HistoryIssue {
                        file_name: "<unknown>".to_owned(),
                        message: err.to_string(),
                    });
                    continue;
                }
            };
            let path = entry.path();
            if path.extension() != Some(OsStr::new("json")) {
                continue;
            }
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let id = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();

            match read_json_report(&path) {
                Ok(report) => {
                    records.push(HistoryEntry {
                        id,
                        path,
                        generated_at_unix_secs: report.generated_at_unix_secs,
                        root_display: report.root.display,
                        completeness: report.completeness,
                        unique_logical_bytes: report.summary.unique_logical_bytes,
                        total_files: report.summary.total_files,
                        total_directories: report.summary.total_directories,
                    });
                }
                Err(err) => {
                    issues.push(HistoryIssue {
                        file_name,
                        message: err.to_string(),
                    });
                }
            }
        }

        records.sort_by(|a, b| {
            b.generated_at_unix_secs
                .cmp(&a.generated_at_unix_secs)
                .then_with(|| b.id.cmp(&a.id))
        });
        issues.sort_by(|a, b| a.file_name.cmp(&b.file_name));

        Ok(HistoryListing { records, issues })
    }

    /// Loads a specific historical report by ID, rejecting path-traversal characters.
    pub fn load(&self, id: &str) -> Result<ReportModel, AppError> {
        if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
            return Err(AppError::Io {
                operation: "validate history ID",
                path: None,
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid history record id '{id}'"),
                ),
            });
        }
        let path = self.dir.join(format!("{id}.json"));
        read_json_report(&path)
    }

    fn prune_oldest(&self) -> Result<(), AppError> {
        let listing = self.list()?;
        if listing.records.len() <= self.max_records {
            return Ok(());
        }
        for old in listing.records.iter().skip(self.max_records) {
            let _ = fs::remove_file(&old.path);
        }
        Ok(())
    }
}
