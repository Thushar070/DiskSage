use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::error::{AppError, PathValidationError};

/// Policy for handling symbolic links during scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SymlinkPolicy {
    /// Do not follow symbolic links during directory traversal.
    #[default]
    NeverFollow,
}

impl SymlinkPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NeverFollow => "never-follow",
        }
    }
}

/// Policy for crossing filesystem mount boundaries during directory traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MountPolicy {
    /// Stay on the same filesystem device as the scan root.
    #[default]
    StayOnFilesystem,
    /// Allow descending into subdirectories mounted on different filesystems.
    CrossFilesystems,
}

impl MountPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StayOnFilesystem => "stay-on-filesystem",
            Self::CrossFilesystems => "cross-filesystems",
        }
    }
}

/// Unit convention used when formatting byte counts for human display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnitSystem {
    /// Base-1024 IEC units (`B`, `KiB`, `MiB`, `GiB`, `TiB`, `PiB`, `EiB`).
    #[default]
    Binary,
    /// Base-1000 SI units (`B`, `KB`, `MB`, `GB`, `TB`, `PB`, `EB`).
    Decimal,
}

impl UnitSystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary (base-1024)",
            Self::Decimal => "decimal (base-1000)",
        }
    }
}

/// Exact integer byte count. Formatted for humans only at presentation boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct ByteSize(u64);

impl ByteSize {
    pub const ZERO: Self = Self(0);

    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }
}

impl From<u64> for ByteSize {
    fn from(bytes: u64) -> Self {
        Self(bytes)
    }
}

/// A filesystem path validated to exist as an inspectable directory.
///
/// Preserves the underlying `PathBuf` without requiring UTF-8 encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPath(PathBuf);

impl ValidatedPath {
    /// Validates that `raw` is non-empty and refers to an existing directory.
    ///
    /// If `raw` is a symbolic link, its target is inspected so broken symlinks
    /// and symlinks to non-directories are rejected with distinct reasons.
    pub fn directory(raw: impl Into<PathBuf>) -> Result<Self, AppError> {
        let path = raw.into();
        if path.as_os_str().is_empty() {
            return Err(AppError::InvalidPath {
                path,
                reason: PathValidationError::Empty,
            });
        }

        let link_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) => {
                return Err(AppError::InvalidPath {
                    path,
                    reason: classify_io_error(err),
                });
            }
        };

        let target_meta = if link_meta.file_type().is_symlink() {
            match fs::metadata(&path) {
                Ok(meta) => meta,
                Err(err) => {
                    let reason = match err.kind() {
                        io::ErrorKind::NotFound => PathValidationError::BrokenSymlink,
                        _ => classify_io_error(err),
                    };
                    return Err(AppError::InvalidPath { path, reason });
                }
            }
        } else {
            link_meta
        };

        if !target_meta.is_dir() {
            return Err(AppError::InvalidPath {
                path,
                reason: PathValidationError::NotADirectory,
            });
        }

        Ok(Self(path))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

fn classify_io_error(err: io::Error) -> PathValidationError {
    match err.kind() {
        io::ErrorKind::NotFound => PathValidationError::NotFound,
        io::ErrorKind::PermissionDenied => PathValidationError::PermissionDenied,
        _ => PathValidationError::Metadata(err),
    }
}

/// Validated configuration for a `scan` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    pub root: ValidatedPath,
    pub symlink_policy: SymlinkPolicy,
    pub mount_policy: MountPolicy,
    pub unit_system: UnitSystem,
    pub excludes: Vec<OsString>,
}

impl ScanOptions {
    pub fn new(root: ValidatedPath, unit_system: UnitSystem) -> Self {
        Self {
            root,
            symlink_policy: SymlinkPolicy::NeverFollow,
            mount_policy: MountPolicy::StayOnFilesystem,
            unit_system,
            excludes: Vec::new(),
        }
    }

    pub fn with_mount_policy(mut self, mount_policy: MountPolicy) -> Self {
        self.mount_policy = mount_policy;
        self
    }

    pub fn with_excludes(mut self, excludes: Vec<OsString>) -> Self {
        self.excludes = excludes;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "disksage-domain-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("failed to create temp test directory");
        dir
    }

    #[test]
    fn byte_size_handles_overflow_safely() {
        let max = ByteSize::new(u64::MAX);
        assert_eq!(max.checked_add(ByteSize::new(1)), None);
        assert_eq!(max.saturating_add(ByteSize::new(1)), max);
        assert_eq!(
            ByteSize::new(10).checked_add(ByteSize::new(20)),
            Some(ByteSize::new(30))
        );
    }

    #[test]
    fn validated_path_rejects_empty_path() {
        let err = ValidatedPath::directory("").unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidPath {
                reason: PathValidationError::Empty,
                ..
            }
        ));
    }

    #[test]
    fn validated_path_rejects_missing_path() {
        let missing = unique_temp_dir("missing-parent").join("does-not-exist");
        let err = ValidatedPath::directory(&missing).unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidPath {
                reason: PathValidationError::NotFound,
                ..
            }
        ));
        let _ = fs::remove_dir_all(missing.parent().expect("parent exists"));
    }

    #[test]
    fn validated_path_rejects_regular_file() {
        let dir = unique_temp_dir("file-target");
        let file = dir.join("sample.txt");
        fs::write(&file, b"hello").expect("failed to write test file");

        let err = ValidatedPath::directory(&file).unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidPath {
                reason: PathValidationError::NotADirectory,
                ..
            }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validated_path_accepts_existing_directory() {
        let dir = unique_temp_dir("valid-dir");
        let validated = ValidatedPath::directory(&dir).expect("directory should validate");
        assert_eq!(validated.as_path(), dir.as_path());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn validated_path_handles_broken_symlink_and_non_utf8_directory() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::symlink;

        let dir = unique_temp_dir("unix-cases");
        let broken = dir.join("broken-link");
        symlink(dir.join("missing-target"), &broken).expect("failed to create broken symlink");

        let err = ValidatedPath::directory(&broken).unwrap_err();
        assert!(matches!(
            err,
            AppError::InvalidPath {
                reason: PathValidationError::BrokenSymlink,
                ..
            }
        ));

        let non_utf8_dir = dir.join(OsString::from_vec(vec![b'd', b'i', b'r', 0xff]));
        fs::create_dir(&non_utf8_dir).expect("failed to create non-UTF-8 directory");
        let validated =
            ValidatedPath::directory(&non_utf8_dir).expect("non-UTF-8 directory should validate");
        assert_eq!(validated.as_path(), non_utf8_dir.as_path());

        let _ = fs::remove_dir_all(&dir);
    }
}
