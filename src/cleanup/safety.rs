use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use crate::domain::ByteSize;
use crate::format::format_path_for_display;

/// Protected Linux system paths that DiskSage must never delete themselves.
const PROTECTED_EXACT_PATHS: &[&str] = &["/", "/home", "/opt", "/root", "/srv", "/tmp", "/var"];

/// Protected Linux system prefixes whose descendants must never be cleaned up.
const PROTECTED_RECURSIVE_PREFIXES: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/run", "/sbin", "/sys",
    "/usr",
];

/// Snapshot of file identity captured at discovery time for pre-cleanup revalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSnapshot {
    pub size: ByteSize,
    pub device_id: Option<u64>,
    pub inode: Option<u64>,
    pub modified: Option<SystemTime>,
}

impl FileSnapshot {
    pub fn from_metadata(meta: &Metadata) -> Self {
        Self {
            size: ByteSize::new(meta.len()),
            device_id: meta_dev(meta),
            inode: meta_ino(meta),
            modified: meta.modified().ok(),
        }
    }
}

/// Validates that `target` is safe to clean up within `scope_root`, without following symlinks.
pub fn validate_cleanup_target(
    target: &Path,
    scope_root: &Path,
    expected: Option<&FileSnapshot>,
) -> Result<Metadata, String> {
    if target.as_os_str().is_empty() {
        return Err("target path is empty".to_owned());
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "path traversal ('..') is not allowed: '{}'",
            format_path_for_display(target)
        ));
    }

    if is_protected_system_path(target) {
        return Err(format!(
            "refusing protected system path '{}'",
            format_path_for_display(target)
        ));
    }

    let canonical_root = fs::canonicalize(scope_root).map_err(|err| {
        format!(
            "failed to resolve cleanup scope '{}': {err}",
            format_path_for_display(scope_root)
        )
    })?;

    if is_protected_recursive_path(&canonical_root) || canonical_root == Path::new("/") {
        return Err(format!(
            "refusing protected system scope '{}'",
            format_path_for_display(&canonical_root)
        ));
    }

    if target == scope_root || target == canonical_root {
        return Err("refusing to delete the scan root directory itself".to_owned());
    }

    let meta = fs::symlink_metadata(target).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => format!(
            "target disappeared before cleanup: '{}'",
            format_path_for_display(target)
        ),
        io::ErrorKind::PermissionDenied => format!(
            "permission denied inspecting '{}'",
            format_path_for_display(target)
        ),
        _ => format!(
            "failed to inspect '{}': {err}",
            format_path_for_display(target)
        ),
    })?;

    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to act on symbolic link '{}'",
            format_path_for_display(target)
        ));
    }

    if !meta.is_file() {
        return Err(format!(
            "target is not a regular file: '{}'",
            format_path_for_display(target)
        ));
    }

    // Verify parent directory resolves inside canonical_root (component-aware check, not string prefix)
    let parent = target.parent().ok_or_else(|| {
        format!(
            "target '{}' has no parent directory",
            format_path_for_display(target)
        )
    })?;
    let canonical_parent = fs::canonicalize(parent).map_err(|err| {
        format!(
            "failed to resolve parent of '{}': {err}",
            format_path_for_display(target)
        )
    })?;

    if !canonical_parent.starts_with(&canonical_root) {
        return Err(format!(
            "target '{}' is outside cleanup scope '{}'",
            format_path_for_display(target),
            format_path_for_display(scope_root)
        ));
    }

    let resolved_target = canonical_parent.join(
        target
            .file_name()
            .ok_or_else(|| "target has no filename".to_owned())?,
    );
    if is_protected_system_path(&resolved_target) {
        return Err(format!(
            "refusing protected system path '{}'",
            format_path_for_display(&resolved_target)
        ));
    }

    // Revalidate no intermediate component between scope_root and target is a symlink
    if has_symlink_ancestor(target, scope_root) {
        return Err(format!(
            "target '{}' traverses a symbolic link",
            format_path_for_display(target)
        ));
    }

    if let Some(snap) = expected {
        let current = FileSnapshot::from_metadata(&meta);
        if current.size != snap.size
            || (snap.device_id.is_some() && current.device_id != snap.device_id)
            || (snap.inode.is_some() && current.inode != snap.inode)
            || (snap.modified.is_some() && current.modified != snap.modified)
        {
            return Err(format!(
                "target '{}' changed or was replaced since discovery",
                format_path_for_display(target)
            ));
        }
    }

    Ok(meta)
}

fn is_protected_system_path(path: &Path) -> bool {
    if path.parent().is_none() {
        return true;
    }
    let normalized: PathBuf = path.components().collect();
    if PROTECTED_EXACT_PATHS
        .iter()
        .any(|p| normalized == Path::new(p))
    {
        return true;
    }
    is_protected_recursive_path(&normalized)
}

fn is_protected_recursive_path(path: &Path) -> bool {
    let normalized: PathBuf = path.components().collect();
    PROTECTED_RECURSIVE_PREFIXES
        .iter()
        .any(|p| normalized.starts_with(Path::new(p)))
}

fn has_symlink_ancestor(target: &Path, scope_root: &Path) -> bool {
    for ancestor in target.ancestors().skip(1) {
        if ancestor == scope_root {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return true;
                }
            }
            Err(_) => return true,
        }
    }
    false
}

#[cfg(unix)]
fn meta_dev(meta: &Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn meta_dev(_meta: &Metadata) -> Option<u64> {
    None
}

#[cfg(unix)]
fn meta_ino(meta: &Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn meta_ino(_meta: &Metadata) -> Option<u64> {
    None
}
