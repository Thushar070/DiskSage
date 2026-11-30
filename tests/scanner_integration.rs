use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use disksage::domain::{ByteSize, MountPolicy, ScanOptions, UnitSystem, ValidatedPath};
use disksage::error::{AppError, PathValidationError};
use disksage::scanner::{EntryKind, ScanCompleteness, ScanErrorKind, ScanOperation, scan};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-scan-int-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("failed to create temp test directory");
    dir
}

#[test]
fn empty_root_directory_reports_single_directory_and_complete() {
    let dir = unique_temp_dir("empty-root");
    let root = ValidatedPath::directory(&dir).expect("root should validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);

    let result = scan(&options).expect("scan should succeed");
    assert_eq!(result.stats.directories, 1);
    assert_eq!(result.stats.files, 0);
    assert_eq!(result.stats.symlinks, 0);
    assert_eq!(result.stats.broken_symlinks, 0);
    assert_eq!(result.stats.other_entries, 0);
    assert_eq!(result.stats.entries_processed, 1);
    assert_eq!(result.stats.errors, 0);
    assert_eq!(result.stats.completeness(), ScanCompleteness::Complete);
    assert!(result.errors.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn nested_and_empty_directories_with_multiple_files_collect_exact_metadata() {
    let dir = unique_temp_dir("nested-files");
    let sub_a = dir.join("a");
    let sub_b = sub_a.join("b");
    let empty_dir = dir.join("empty");
    fs::create_dir_all(&sub_b).expect("create nested dirs");
    fs::create_dir_all(&empty_dir).expect("create empty dir");

    let file1 = dir.join("root.bin");
    let file2 = sub_a.join("mid.txt");
    let file3 = sub_b.join("deep.dat");
    fs::write(&file1, vec![1u8; 10]).expect("write file1");
    fs::write(&file2, vec![2u8; 250]).expect("write file2");
    fs::write(&file3, b"").expect("write empty file3");

    let root = ValidatedPath::directory(&dir).expect("root should validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let result = scan(&options).expect("scan should succeed");

    assert_eq!(result.stats.directories, 4);
    assert_eq!(result.stats.files, 3);
    assert_eq!(result.stats.entries_processed, 7);
    assert_eq!(result.stats.completeness(), ScanCompleteness::Complete);

    let f1_entry = result
        .entries
        .iter()
        .find(|e| e.path == file1)
        .expect("file1 present");
    assert_eq!(f1_entry.kind, EntryKind::RegularFile);
    assert_eq!(f1_entry.logical_size, ByteSize::new(10));

    let f3_entry = result
        .entries
        .iter()
        .find(|e| e.path == file3)
        .expect("file3 present");
    assert_eq!(f3_entry.kind, EntryKind::RegularFile);
    assert_eq!(f3_entry.logical_size, ByteSize::ZERO);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn symlinks_broken_symlinks_and_symlink_loops_are_never_followed() {
    use std::os::unix::fs::symlink;

    let outside = unique_temp_dir("symlink-outside");
    let outside_file = outside.join("secret.txt");
    fs::write(&outside_file, b"must not be traversed").expect("write outside file");

    let dir = unique_temp_dir("symlink-root");
    let inner = dir.join("inner");
    fs::create_dir(&inner).expect("create inner dir");

    let dir_link = dir.join("link_to_outside");
    symlink(&outside, &dir_link).expect("create symlink to outside dir");

    let loop_link = inner.join("loop_to_parent");
    symlink(&dir, &loop_link).expect("create symlink loop");

    let broken_link = dir.join("broken_link");
    symlink(dir.join("nonexistent_target"), &broken_link).expect("create broken symlink");

    let root = ValidatedPath::directory(&dir).expect("root should validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let result = scan(&options).expect("scan should succeed without looping");

    assert_eq!(result.stats.directories, 2);
    assert_eq!(result.stats.files, 0);
    assert_eq!(result.stats.symlinks, 2);
    assert_eq!(result.stats.broken_symlinks, 1);
    assert_eq!(result.stats.entries_processed, 5);
    assert!(!result.entries.iter().any(|e| e.path == outside_file));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_and_other_entry_types_are_preserved() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::process::Command;

    let dir = unique_temp_dir("non-utf8-other");
    let non_utf8_dir = dir.join(OsString::from_vec(vec![b's', b'u', b'b', 0xff]));
    let non_utf8_file = non_utf8_dir.join(OsString::from_vec(vec![b'f', b'i', b'l', b'e', 0xfe]));
    fs::create_dir(&non_utf8_dir).expect("create non-utf8 dir");
    fs::write(&non_utf8_file, b"12345").expect("write non-utf8 file");

    let fifo_path = dir.join("pipe.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("execute mkfifo");
    assert!(mkfifo_status.success());

    let root = ValidatedPath::directory(&dir).expect("root should validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let result = scan(&options).expect("scan should succeed");

    assert_eq!(result.stats.directories, 2);
    assert_eq!(result.stats.files, 1);
    assert_eq!(result.stats.other_entries, 1);
    assert_eq!(result.stats.entries_processed, 4);
    assert!(result.entries.iter().any(|e| e.path == non_utf8_file));
    assert!(
        result
            .entries
            .iter()
            .any(|e| e.path == fifo_path && e.kind == EntryKind::Other)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn permission_denied_directory_marks_scan_partial_and_continues() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_temp_dir("perm-denied");
    let readable = dir.join("readable");
    let locked = dir.join("locked");
    fs::create_dir(&readable).expect("create readable dir");
    fs::create_dir(&locked).expect("create locked dir");
    fs::write(readable.join("ok.txt"), b"ok").expect("write ok.txt");
    fs::write(locked.join("hidden.txt"), b"hidden").expect("write hidden.txt");

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");

    // If running as root (UID 0), chmod 000 still permits root reads.
    let is_unreadable = fs::read_dir(&locked).is_err();

    let root = ValidatedPath::directory(&dir).expect("root should validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let result = scan(&options).expect("scan should not crash on permission denied");

    if is_unreadable {
        assert_eq!(result.stats.completeness(), ScanCompleteness::Partial);
        assert_eq!(result.stats.errors, 1);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].operation, ScanOperation::ReadDir);
        assert_eq!(result.errors[0].path, locked);
        assert!(matches!(
            result.errors[0].kind,
            ScanErrorKind::PermissionDenied
        ));
        assert_eq!(result.stats.files, 1);
    }

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("restore perms");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn large_synthetic_tree_is_traversed_with_exact_counts() {
    let dir = unique_temp_dir("large-tree");
    let dirs_count = 20u64;
    let files_per_dir = 25u64;

    for d in 0..dirs_count {
        let sub = dir.join(format!("dir_{d:02}"));
        fs::create_dir(&sub).expect("create subdir");
        for f in 0..files_per_dir {
            fs::write(sub.join(format!("file_{f:02}.bin")), b"x").expect("write file");
        }
    }

    let root = ValidatedPath::directory(&dir).expect("root should validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let result = scan(&options).expect("large tree scan should succeed");

    assert_eq!(result.stats.directories, 1 + dirs_count);
    assert_eq!(result.stats.files, dirs_count * files_per_dir);
    assert_eq!(
        result.stats.entries_processed,
        result.stats.directories + result.stats.files
    );
    assert_eq!(result.stats.completeness(), ScanCompleteness::Complete);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_and_invalid_root_paths_return_invalid_path_error() {
    let dir = unique_temp_dir("invalid-root");
    let missing = dir.join("missing");
    let file = dir.join("regular.txt");
    fs::write(&file, b"abc").expect("write file");

    let missing_err = ValidatedPath::directory(&missing).unwrap_err();
    assert!(matches!(
        missing_err,
        AppError::InvalidPath {
            reason: PathValidationError::NotFound,
            ..
        }
    ));

    let file_err = ValidatedPath::directory(&file).unwrap_err();
    assert!(matches!(
        file_err,
        AppError::InvalidPath {
            reason: PathValidationError::NotADirectory,
            ..
        }
    ));

    let empty_err = ValidatedPath::directory("").unwrap_err();
    assert!(matches!(
        empty_err,
        AppError::InvalidPath {
            reason: PathValidationError::Empty,
            ..
        }
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mount_policy_defaults_to_stay_on_filesystem() {
    let dir = unique_temp_dir("mount-default");
    let root = ValidatedPath::directory(&dir).expect("root should validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    assert_eq!(options.mount_policy, MountPolicy::StayOnFilesystem);
    let _ = fs::remove_dir_all(&dir);
}
