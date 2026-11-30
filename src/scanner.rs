use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, Metadata};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::domain::{ByteSize, MountPolicy, ScanOptions};
use crate::error::{AppError, PathValidationError};
use crate::format::format_path_for_display;

/// Filesystem entry classification collected during traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    RegularFile,
    Directory,
    Symlink,
    BrokenSymlink,
    Other,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RegularFile => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::BrokenSymlink => "broken-symlink",
            Self::Other => "other",
        }
    }
}

/// Metadata record for a single discovered filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanEntry {
    pub path: PathBuf,
    pub kind: EntryKind,
    pub logical_size: ByteSize,
    pub device_id: Option<u64>,
    pub inode: Option<u64>,
    pub link_count: Option<u64>,
}

/// Operation during which a filesystem traversal error occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOperation {
    ReadDir,
    ReadDirEntry,
    Metadata,
}

impl fmt::Display for ScanOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadDir => f.write_str("read directory"),
            Self::ReadDirEntry => f.write_str("read directory entry"),
            Self::Metadata => f.write_str("inspect metadata"),
        }
    }
}

/// Categorized I/O error encountered during traversal.
#[derive(Debug)]
pub enum ScanErrorKind {
    PermissionDenied,
    NotFound,
    Io(io::Error),
}

impl fmt::Display for ScanErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied => f.write_str("permission denied"),
            Self::NotFound => f.write_str("entry disappeared"),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

/// Structured non-fatal error recorded during traversal.
#[derive(Debug)]
pub struct ScanError {
    pub operation: ScanOperation,
    pub path: PathBuf,
    pub kind: ScanErrorKind,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} '{}': {}",
            self.operation,
            format_path_for_display(&self.path),
            self.kind
        )
    }
}

/// Whether the traversal inspected all discovered entries without errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanCompleteness {
    Complete,
    Partial,
}

impl ScanCompleteness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
        }
    }
}

/// Deterministic counters summarizing a filesystem traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanStats {
    /// Regular files discovered and metadata-inspected.
    pub files: u64,
    /// Directories discovered (including the scan root).
    pub directories: u64,
    /// Non-broken symbolic links discovered (never traversed).
    pub symlinks: u64,
    /// Broken symbolic links discovered (target missing).
    pub broken_symlinks: u64,
    /// Other entry types discovered (FIFOs, sockets, device nodes).
    pub other_entries: u64,
    /// Total entries whose metadata was collected (`files + directories + symlinks + broken_symlinks + other_entries`).
    pub entries_processed: u64,
    /// Subdirectories not descended into because `MountPolicy::StayOnFilesystem` blocked crossing a mount boundary.
    pub skipped_mount_boundaries: u64,
    /// Entries skipped because their basename matched an `--exclude` rule.
    pub skipped_exclusions: u64,
    /// Non-fatal traversal or metadata errors encountered.
    pub errors: u64,
}

impl ScanStats {
    pub fn completeness(&self) -> ScanCompleteness {
        if self.errors == 0 {
            ScanCompleteness::Complete
        } else {
            ScanCompleteness::Partial
        }
    }

    fn record_entry(&mut self, kind: EntryKind) {
        match kind {
            EntryKind::RegularFile => self.files = self.files.saturating_add(1),
            EntryKind::Directory => self.directories = self.directories.saturating_add(1),
            EntryKind::Symlink => self.symlinks = self.symlinks.saturating_add(1),
            EntryKind::BrokenSymlink => {
                self.broken_symlinks = self.broken_symlinks.saturating_add(1);
            }
            EntryKind::Other => self.other_entries = self.other_entries.saturating_add(1),
        }
        self.entries_processed = self.entries_processed.saturating_add(1);
    }

    fn record_error(&mut self) {
        self.errors = self.errors.saturating_add(1);
    }
}

/// Complete output of a filesystem traversal.
#[derive(Debug)]
pub struct ScanResult {
    pub root: PathBuf,
    pub entries: Vec<ScanEntry>,
    pub errors: Vec<ScanError>,
    pub stats: ScanStats,
    pub duration: Duration,
}

/// Traverses the validated root directory iteratively without following symlinks.
pub fn scan(options: &ScanOptions) -> Result<ScanResult, AppError> {
    scan_with_progress(options, |_| {})
}

/// Traverses the validated root directory, invoking `on_progress` with total
/// entries processed so far as traversal advances.
pub fn scan_with_progress<P>(options: &ScanOptions, on_progress: P) -> Result<ScanResult, AppError>
where
    P: FnMut(u64),
{
    let cancel = AtomicBool::new(false);
    scan_with_progress_and_cancel(options, on_progress, &cancel)
}

/// Traverses the validated root directory with progress callbacks and cooperative cancellation.
pub fn scan_with_progress_and_cancel<P>(
    options: &ScanOptions,
    mut on_progress: P,
    cancel: &AtomicBool,
) -> Result<ScanResult, AppError>
where
    P: FnMut(u64),
{
    scan_internal(
        options,
        |root_dev, entry_dev| match (root_dev, entry_dev) {
            (Some(r), Some(e)) => r == e,
            _ => true,
        },
        &mut on_progress,
        cancel,
    )
}

#[cfg(test)]
pub(crate) fn scan_with_device_predicate<F>(
    options: &ScanOptions,
    same_filesystem: F,
) -> Result<ScanResult, AppError>
where
    F: Fn(Option<u64>, Option<u64>) -> bool,
{
    let mut noop = |_| {};
    let cancel = AtomicBool::new(false);
    scan_internal(options, same_filesystem, &mut noop, &cancel)
}

fn scan_internal<F, P>(
    options: &ScanOptions,
    same_filesystem: F,
    on_progress: &mut P,
    cancel: &AtomicBool,
) -> Result<ScanResult, AppError>
where
    F: Fn(Option<u64>, Option<u64>) -> bool,
    P: FnMut(u64),
{
    let started = Instant::now();
    let exclude_set: HashSet<OsString> = options.excludes.iter().cloned().collect();
    let root_path = options.root.as_path().to_path_buf();
    let root_meta = fs::metadata(&root_path).map_err(|err| AppError::InvalidPath {
        path: root_path.clone(),
        reason: match err.kind() {
            io::ErrorKind::NotFound => PathValidationError::NotFound,
            io::ErrorKind::PermissionDenied => PathValidationError::PermissionDenied,
            _ => PathValidationError::Metadata(err),
        },
    })?;

    if !root_meta.is_dir() {
        return Err(AppError::InvalidPath {
            path: root_path,
            reason: PathValidationError::NotADirectory,
        });
    }

    let root_dev = device_id(&root_meta);
    let (root_ino, root_nlink) = inode_and_nlink(&root_meta);
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut stats = ScanStats::default();

    stats.record_entry(EntryKind::Directory);
    entries.push(ScanEntry {
        path: root_path.clone(),
        kind: EntryKind::Directory,
        logical_size: ByteSize::ZERO,
        device_id: root_dev,
        inode: root_ino,
        link_count: root_nlink,
    });

    let mut stack = vec![root_path.clone()];

    while let Some(dir_path) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            return Err(AppError::Cancelled);
        }
        let read_dir = match fs::read_dir(&dir_path) {
            Ok(iter) => iter,
            Err(err) => {
                stats.record_error();
                errors.push(ScanError {
                    operation: ScanOperation::ReadDir,
                    path: dir_path,
                    kind: classify_scan_error(err),
                });
                continue;
            }
        };

        for dir_entry_result in read_dir {
            if cancel.load(Ordering::Relaxed) {
                return Err(AppError::Cancelled);
            }
            let dir_entry = match dir_entry_result {
                Ok(entry) => entry,
                Err(err) => {
                    stats.record_error();
                    errors.push(ScanError {
                        operation: ScanOperation::ReadDirEntry,
                        path: dir_path.clone(),
                        kind: classify_scan_error(err),
                    });
                    continue;
                }
            };

            let entry_path = dir_entry.path();
            if !exclude_set.is_empty()
                && entry_path
                    .file_name()
                    .is_some_and(|name| exclude_set.contains(name))
            {
                stats.skipped_exclusions = stats.skipped_exclusions.saturating_add(1);
                continue;
            }

            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(err) => {
                    stats.record_error();
                    errors.push(ScanError {
                        operation: ScanOperation::Metadata,
                        path: entry_path,
                        kind: classify_scan_error(err),
                    });
                    continue;
                }
            };

            let entry_dev = device_id(&meta);
            let (entry_ino, entry_nlink) = inode_and_nlink(&meta);
            let (kind, logical_size) = classify_entry(&entry_path, &meta);

            stats.record_entry(kind);
            on_progress(stats.entries_processed);
            entries.push(ScanEntry {
                path: entry_path.clone(),
                kind,
                logical_size,
                device_id: entry_dev,
                inode: entry_ino,
                link_count: entry_nlink,
            });

            if kind == EntryKind::Directory {
                if options.mount_policy == MountPolicy::StayOnFilesystem
                    && !same_filesystem(root_dev, entry_dev)
                {
                    stats.skipped_mount_boundaries =
                        stats.skipped_mount_boundaries.saturating_add(1);
                } else {
                    stack.push(entry_path);
                }
            }
        }
    }

    Ok(ScanResult {
        root: root_path,
        entries,
        errors,
        stats,
        duration: started.elapsed(),
    })
}

fn classify_entry(path: &PathBuf, meta: &Metadata) -> (EntryKind, ByteSize) {
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        let kind = match fs::metadata(path) {
            Ok(_) => EntryKind::Symlink,
            Err(err) if err.kind() == io::ErrorKind::NotFound => EntryKind::BrokenSymlink,
            Err(_) => EntryKind::Symlink,
        };
        (kind, ByteSize::ZERO)
    } else if file_type.is_file() {
        (EntryKind::RegularFile, ByteSize::new(meta.len()))
    } else if file_type.is_dir() {
        (EntryKind::Directory, ByteSize::ZERO)
    } else {
        (EntryKind::Other, ByteSize::ZERO)
    }
}

fn classify_scan_error(err: io::Error) -> ScanErrorKind {
    match err.kind() {
        io::ErrorKind::PermissionDenied => ScanErrorKind::PermissionDenied,
        io::ErrorKind::NotFound => ScanErrorKind::NotFound,
        _ => ScanErrorKind::Io(err),
    }
}

#[cfg(unix)]
fn device_id(meta: &Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn device_id(_meta: &Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
fn inode_and_nlink(meta: &Metadata) -> (Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    (Some(meta.ino()), Some(meta.nlink()))
}

#[cfg(not(unix))]
fn inode_and_nlink(_meta: &Metadata) -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::UnitSystem;
    use crate::domain::ValidatedPath;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "disksage-scan-unit-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("failed to create temp test directory");
        dir
    }

    #[test]
    fn mount_boundary_policy_skips_descent_when_staying_on_filesystem() {
        let dir = unique_temp_dir("mount-boundary");
        let sub = dir.join("mounted_sub");
        fs::create_dir(&sub).expect("create sub");
        fs::write(sub.join("inside_mount.txt"), b"hello").expect("write inside mount");
        fs::write(dir.join("root_file.txt"), b"world").expect("write root file");

        let root = ValidatedPath::directory(&dir).expect("root should validate");

        let stay_opts = ScanOptions::new(root.clone(), UnitSystem::Binary)
            .with_mount_policy(MountPolicy::StayOnFilesystem);
        let stay_res = scan_with_device_predicate(&stay_opts, |_, _| false)
            .expect("scan with stay policy should succeed");
        assert_eq!(stay_res.stats.skipped_mount_boundaries, 1);
        assert_eq!(stay_res.stats.files, 1);
        assert_eq!(stay_res.stats.directories, 2);

        let cross_opts = ScanOptions::new(root, UnitSystem::Binary)
            .with_mount_policy(MountPolicy::CrossFilesystems);
        let cross_res = scan_with_device_predicate(&cross_opts, |_, _| false)
            .expect("scan with cross policy should succeed");
        assert_eq!(cross_res.stats.skipped_mount_boundaries, 0);
        assert_eq!(cross_res.stats.files, 2);
        assert_eq!(cross_res.stats.directories, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disappearing_root_between_validation_and_scan_returns_invalid_path() {
        let dir = unique_temp_dir("disappearing-root");
        let root = ValidatedPath::directory(&dir).expect("root should validate");
        fs::remove_dir_all(&dir).expect("remove dir before scan");

        let options = ScanOptions::new(root, UnitSystem::Binary);
        let err = scan(&options).unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidPath {
                reason: PathValidationError::NotFound,
                ..
            }
        ));
    }
}
