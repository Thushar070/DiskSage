use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use disksage::cleanup::safety::{FileSnapshot, validate_cleanup_target};
use disksage::cleanup::trash::TrashStore;
use disksage::cleanup::{
    CleanupMode, CleanupOutcomeStatus, build_explicit_candidates, discover_duplicate_candidates,
    execute_cleanup, execute_cleanup_with_cancel,
};
use disksage::domain::{ByteSize, ScanOptions, UnitSystem, ValidatedPath};
use disksage::duplicates::{ParallelConfig, find_duplicates_parallel_with_cancel};
use disksage::scanner::scan;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-cleanup-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn dry_run_performs_no_filesystem_mutations() {
    let dir = unique_temp_dir("dry-run");
    let target = dir.join("sample.txt");
    fs::write(&target, b"keep-me").expect("write target");

    let plan = build_explicit_candidates(std::slice::from_ref(&target), &dir);
    assert_eq!(plan.candidates.len(), 1);
    assert!(plan.rejected.is_empty());
    assert_eq!(plan.total_reclaimable_bytes, ByteSize::new(7));

    let report = execute_cleanup(&plan, &dir, CleanupMode::DryRun, None, &mut |_, _| {});
    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.skipped_count, 1);
    assert_eq!(report.reclaimed_bytes, ByteSize::ZERO);
    assert_eq!(report.results[0].status, CleanupOutcomeStatus::Skipped);
    assert!(target.exists(), "dry-run must never remove target");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_discovery_always_retains_at_least_one_copy() {
    let dir = unique_temp_dir("dup-retain");
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    let c = dir.join("c.bin");
    fs::write(&a, vec![42u8; 512]).expect("write a");
    fs::write(&b, vec![42u8; 512]).expect("write b");
    fs::write(&c, vec![42u8; 512]).expect("write c");

    let validated = ValidatedPath::directory(&dir).expect("validate dir");
    let scan_res = scan(&ScanOptions::new(validated, UnitSystem::Binary)).expect("scan");
    let cancel = AtomicBool::new(false);
    let dup_rep = find_duplicates_parallel_with_cancel(&scan_res, ParallelConfig::new(2), &cancel);

    let plan = discover_duplicate_candidates(&scan_res, &dup_rep, &dir);
    assert_eq!(plan.candidates.len(), 2);
    assert_eq!(plan.total_reclaimable_bytes, ByteSize::new(1024));

    let trash_dir = dir.join("trash");
    let store = TrashStore::new(trash_dir);
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mut |_, _| {},
    );
    assert_eq!(report.succeeded_count, 2);
    assert_eq!(report.failed_count, 0);

    let remaining_count = [&a, &b, &c].iter().filter(|p| p.exists()).count();
    assert_eq!(remaining_count, 1, "at least one copy must remain");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn hard_linked_file_reports_zero_reclaimable_bytes() {
    let dir = unique_temp_dir("hardlink");
    let a = dir.join("orig.bin");
    let b = dir.join("link.bin");
    fs::write(&a, vec![9u8; 256]).expect("write orig");
    fs::hard_link(&a, &b).expect("hard link");

    let plan = build_explicit_candidates(std::slice::from_ref(&b), &dir);
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.candidates[0].size, ByteSize::new(256));
    assert_eq!(plan.candidates[0].reclaimable_size, ByteSize::ZERO);
    assert!(plan.candidates[0].safety_note.is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn safety_validation_rejects_traversal_roots_protected_and_out_of_scope_paths() {
    let dir = unique_temp_dir("safety");
    let outside = unique_temp_dir("outside");
    let outside_file = outside.join("secret.txt");
    fs::write(&outside_file, b"outside").expect("write outside");

    let subdir = dir.join("sub");
    fs::create_dir(&subdir).expect("create sub");

    let invalid_cases: Vec<PathBuf> = vec![
        PathBuf::from(""),
        PathBuf::from("/"),
        PathBuf::from("/etc/passwd"),
        PathBuf::from("/usr/bin/env"),
        dir.join("..").join("outside"),
        subdir.clone(),
        outside_file.clone(),
    ];

    let plan = build_explicit_candidates(&invalid_cases, &dir);
    assert!(
        plan.candidates.is_empty(),
        "no unsafe target should be accepted"
    );
    assert_eq!(plan.rejected.len(), invalid_cases.len());

    // Direct validate_cleanup_target checks
    assert!(validate_cleanup_target(Path::new("/etc"), &dir, None).is_err());
    assert!(validate_cleanup_target(Path::new("/bin"), &dir, None).is_err());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}

#[cfg(unix)]
#[test]
fn safety_validation_rejects_symlinks_and_symlink_ancestors() {
    use std::os::unix::fs::symlink;

    let dir = unique_temp_dir("symlinks");
    let real_file = dir.join("real.txt");
    fs::write(&real_file, b"real").expect("write real");

    let sym_file = dir.join("sym.txt");
    symlink(&real_file, &sym_file).expect("symlink file");

    let real_sub = dir.join("real_sub");
    fs::create_dir(&real_sub).expect("create real_sub");
    let nested = real_sub.join("nested.txt");
    fs::write(&nested, b"nested").expect("write nested");

    let sym_dir = dir.join("sym_dir");
    symlink(&real_sub, &sym_dir).expect("symlink dir");
    let via_sym_dir = sym_dir.join("nested.txt");

    let plan = build_explicit_candidates(&[sym_file, via_sym_dir], &dir);
    assert!(plan.candidates.is_empty());
    assert_eq!(plan.rejected.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_explicit_targets_are_deduplicated_and_rejected() {
    let dir = unique_temp_dir("dedup-targets");
    let f = dir.join("one.txt");
    fs::write(&f, b"abc").expect("write one");

    let plan = build_explicit_candidates(&[f.clone(), f.clone()], &dir);
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.rejected.len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pre_cleanup_revalidation_detects_missing_and_modified_files() {
    let dir = unique_temp_dir("revalidate");
    let missing = dir.join("vanished.txt");
    let modified = dir.join("changed.txt");
    fs::write(&missing, b"1234").expect("write missing");
    fs::write(&modified, b"1234").expect("write modified");

    let plan = build_explicit_candidates(&[missing.clone(), modified.clone()], &dir);
    assert_eq!(plan.candidates.len(), 2);

    // Mutate filesystem between planning and execution
    fs::remove_file(&missing).expect("remove vanished");
    fs::write(&modified, b"123456789").expect("modify changed");

    let trash_dir = dir.join("trash");
    let store = TrashStore::new(trash_dir);
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mut |_, _| {},
    );
    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, 2);
    assert!(
        modified.exists(),
        "modified file must not be trashed after snapshot mismatch"
    );

    // Also verify FileSnapshot directly
    let meta = fs::metadata(&modified).expect("meta");
    let snap = FileSnapshot::from_metadata(&meta);
    assert_eq!(snap.size, ByteSize::new(9));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn trash_writes_spec_info_handles_collisions_and_never_falls_back_to_permanent_delete() {
    let dir = unique_temp_dir("trash-spec");
    let sub1 = dir.join("d1");
    let sub2 = dir.join("d2");
    fs::create_dir_all(&sub1).expect("create d1");
    fs::create_dir_all(&sub2).expect("create d2");

    let f1 = sub1.join("same.txt");
    let f2 = sub2.join("same.txt");
    fs::write(&f1, b"first").expect("write f1");
    fs::write(&f2, b"second").expect("write f2");

    let trash_dir = dir.join("trash");
    let store = TrashStore::new(trash_dir.clone());
    let plan = build_explicit_candidates(&[f1.clone(), f2.clone()], &dir);
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mut |_, _| {},
    );

    assert_eq!(report.succeeded_count, 2);
    assert_eq!(report.failed_count, 0);
    assert!(!f1.exists());
    assert!(!f2.exists());

    // Verify Trash/files and Trash/info/*.trashinfo exist
    let files_entries: Vec<_> = fs::read_dir(trash_dir.join("files"))
        .expect("read files")
        .collect();
    let info_entries: Vec<_> = fs::read_dir(trash_dir.join("info"))
        .expect("read info")
        .collect();
    assert_eq!(files_entries.len(), 2);
    assert_eq!(info_entries.len(), 2);

    let first_info = fs::read_to_string(trash_dir.join("info/same.txt.trashinfo"))
        .expect("read first trashinfo");
    assert!(first_info.contains("[Trash Info]"));
    assert!(first_info.contains("Path="));
    assert!(first_info.contains("DeletionDate="));

    // Verify Trash mode with None store fails cleanly and never permanently deletes
    let f3 = dir.join("must_survive.txt");
    fs::write(&f3, b"important").expect("write f3");
    let plan3 = build_explicit_candidates(std::slice::from_ref(&f3), &dir);
    let fail_report = execute_cleanup(&plan3, &dir, CleanupMode::Trash, None, &mut |_, _| {});
    assert_eq!(fail_report.failed_count, 1);
    assert!(
        f3.exists(),
        "unavailable trash must never fall back to permanent delete"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn permanent_delete_unlinks_validated_file() {
    let dir = unique_temp_dir("perm-del");
    let f = dir.join("gone.txt");
    fs::write(&f, b"bye").expect("write gone");

    let plan = build_explicit_candidates(std::slice::from_ref(&f), &dir);
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::PermanentDelete,
        None,
        &mut |_, _| {},
    );
    assert_eq!(report.succeeded_count, 1);
    assert_eq!(report.reclaimed_bytes, ByteSize::new(3));
    assert!(!f.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn protected_recursive_system_scope_is_rejected_even_when_scope_is_etc() {
    let err = validate_cleanup_target(Path::new("/etc/passwd"), Path::new("/etc"), None)
        .expect_err("must reject /etc/passwd even when scope_root is /etc");
    assert!(
        err.contains("protected"),
        "expected protected error, got: {err}"
    );
}

#[test]
fn retained_duplicate_disappearing_prevents_removing_remaining_copy() {
    let dir = unique_temp_dir("retained-missing");
    let a = dir.join("a.bin");
    let b = dir.join("b.bin");
    fs::write(&a, vec![11u8; 256]).expect("write a");
    fs::write(&b, vec![11u8; 256]).expect("write b");

    let validated = ValidatedPath::directory(&dir).expect("validate dir");
    let scan_res = scan(&ScanOptions::new(validated, UnitSystem::Binary)).expect("scan");
    let cancel = AtomicBool::new(false);
    let dup_rep = find_duplicates_parallel_with_cancel(&scan_res, ParallelConfig::new(2), &cancel);

    let plan = discover_duplicate_candidates(&scan_res, &dup_rep, &dir);
    assert_eq!(plan.candidates.len(), 1);
    let retained = plan.candidates[0]
        .retained_path
        .clone()
        .expect("retained path");
    let candidate_path = plan.candidates[0].path.clone();

    // Simulate external deletion of the retained copy before cleanup runs
    fs::remove_file(&retained).expect("remove retained");

    let store = TrashStore::new(dir.join("trash"));
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mut |_, _| {},
    );
    assert_eq!(report.succeeded_count, 0);
    assert_eq!(report.failed_count, 1);
    assert!(
        candidate_path.exists(),
        "remaining duplicate copy must NOT be removed when retained copy disappeared"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn file_replacement_and_symlink_substitution_before_execution_are_rejected() {
    let dir = unique_temp_dir("replace-race");
    let replaced = dir.join("replaced.txt");
    let decoy = dir.join("decoy.txt");
    fs::write(&replaced, b"1234").expect("write replaced");
    fs::write(&decoy, b"1234").expect("write decoy");

    let plan = build_explicit_candidates(std::slice::from_ref(&replaced), &dir);
    assert_eq!(plan.candidates.len(), 1);

    // Replace `replaced` with a new file of the exact same length (different inode)
    fs::remove_file(&replaced).expect("remove original");
    fs::write(&replaced, b"5678").expect("write replacement");

    let store = TrashStore::new(dir.join("trash"));
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mut |_, _| {},
    );
    assert_eq!(report.failed_count, 1);
    assert_eq!(
        fs::read(&replaced).expect("read replaced"),
        b"5678",
        "replacement file must not be deleted"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_target = dir.join("sym_victim.txt");
        fs::write(&sym_target, b"1234").expect("write sym_victim");
        let plan_sym = build_explicit_candidates(std::slice::from_ref(&sym_target), &dir);
        fs::remove_file(&sym_target).expect("unlink");
        symlink(&decoy, &sym_target).expect("swap with symlink");

        let rep_sym = execute_cleanup(
            &plan_sym,
            &dir,
            CleanupMode::PermanentDelete,
            None,
            &mut |_, _| {},
        );
        assert_eq!(rep_sym.failed_count, 1);
        assert!(decoy.exists(), "symlink target must remain untouched");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn trash_metadata_and_source_removal_failures_preserve_original_and_leave_no_orphans() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_temp_dir("trash-failures");
    let target = dir.join("precious.txt");
    fs::write(&target, b"do-not-lose").expect("write precious");

    // 1. Trash metadata/files dir permission failure
    let ro_trash = dir.join("ro_trash");
    fs::create_dir(&ro_trash).expect("create ro_trash");
    fs::set_permissions(&ro_trash, fs::Permissions::from_mode(0o555)).expect("chmod 555");
    if fs::create_dir(ro_trash.join("test_probe")).is_err() {
        let store = TrashStore::new(ro_trash.clone());
        let plan = build_explicit_candidates(std::slice::from_ref(&target), &dir);
        let report = execute_cleanup(
            &plan,
            &dir,
            CleanupMode::Trash,
            Some(&store),
            &mut |_, _| {},
        );
        assert_eq!(report.failed_count, 1);
        assert!(target.exists(), "original must remain when trash fails");
    }
    fs::set_permissions(&ro_trash, fs::Permissions::from_mode(0o755)).expect("restore perms");

    // 2. Read-only info dir fails trashinfo creation without touching original
    let ro_info_trash = dir.join("ro_info_trash");
    fs::create_dir_all(ro_info_trash.join("files")).expect("create files");
    fs::create_dir_all(ro_info_trash.join("info")).expect("create info");
    fs::set_permissions(
        ro_info_trash.join("info"),
        fs::Permissions::from_mode(0o555),
    )
    .expect("chmod info 555");
    if fs::write(ro_info_trash.join("info/probe"), b"x").is_err() {
        let store = TrashStore::new(ro_info_trash.clone());
        let plan = build_explicit_candidates(std::slice::from_ref(&target), &dir);
        let report = execute_cleanup(
            &plan,
            &dir,
            CleanupMode::Trash,
            Some(&store),
            &mut |_, _| {},
        );
        assert_eq!(report.failed_count, 1);
        assert!(target.exists());
    }
    fs::set_permissions(
        ro_info_trash.join("info"),
        fs::Permissions::from_mode(0o755),
    )
    .expect("restore info perms");

    // 3. Failure to remove original (read-only source parent dir) preserves original & cleans trash
    let locked_parent = dir.join("locked_parent");
    fs::create_dir(&locked_parent).expect("create locked_parent");
    let locked_file = locked_parent.join("stay.txt");
    fs::write(&locked_file, b"stay").expect("write stay");
    let plan_locked = build_explicit_candidates(std::slice::from_ref(&locked_file), &dir);
    let clean_trash = dir.join("clean_trash");
    let clean_store = TrashStore::new(clean_trash.clone());

    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o555))
        .expect("chmod locked_parent 555");
    if fs::remove_file(&locked_file).is_err() {
        let report = execute_cleanup(
            &plan_locked,
            &dir,
            CleanupMode::Trash,
            Some(&clean_store),
            &mut |_, _| {},
        );
        assert_eq!(report.failed_count, 1);
        assert!(locked_file.exists(), "original must remain");
        let info_count = fs::read_dir(clean_trash.join("info"))
            .expect("read info")
            .count();
        assert_eq!(info_count, 0, "no orphaned .trashinfo should remain");
    }
    fs::set_permissions(&locked_parent, fs::Permissions::from_mode(0o755))
        .expect("restore locked_parent perms");

    // 4. Permission-denied target parent fails validation cleanly
    let unreadable_dir = dir.join("unreadable");
    fs::create_dir(&unreadable_dir).expect("create unreadable");
    let hidden = unreadable_dir.join("hidden.txt");
    fs::write(&hidden, b"secret").expect("write hidden");
    fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o000))
        .expect("chmod unreadable 000");
    if fs::symlink_metadata(&hidden).is_err() {
        let plan_unreadable = build_explicit_candidates(std::slice::from_ref(&hidden), &dir);
        assert!(plan_unreadable.candidates.is_empty());
        assert_eq!(plan_unreadable.rejected.len(), 1);
    }
    fs::set_permissions(&unreadable_dir, fs::Permissions::from_mode(0o755))
        .expect("restore unreadable perms");

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn incomplete_orphan_or_dangling_symlink_in_trash_does_not_overwrite_or_fail() {
    use std::os::unix::fs::symlink;

    let dir = unique_temp_dir("trash-recovery");
    let trash_dir = dir.join("trash");
    fs::create_dir_all(trash_dir.join("files")).expect("create files");
    fs::create_dir_all(trash_dir.join("info")).expect("create info");

    // Simulate an interrupted/incomplete trash state: orphan file + dangling symlink
    fs::write(trash_dir.join("files/orphan.txt"), b"old-orphan").expect("write orphan");
    symlink(
        dir.join("nonexistent"),
        trash_dir.join("files/dangling.txt"),
    )
    .expect("create dangling");

    let f1 = dir.join("orphan.txt");
    let f2 = dir.join("dangling.txt");
    fs::write(&f1, b"new-one").expect("write f1");
    fs::write(&f2, b"new-two").expect("write f2");

    let store = TrashStore::new(trash_dir.clone());
    let plan = build_explicit_candidates(&[f1.clone(), f2.clone()], &dir);
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mut |_, _| {},
    );
    assert_eq!(report.succeeded_count, 2);
    assert_eq!(report.failed_count, 0);
    assert_eq!(
        fs::read(trash_dir.join("files/orphan.txt")).expect("read old orphan"),
        b"old-orphan",
        "existing orphan in Trash/files must not be overwritten"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn multiple_hard_links_report_zero_reclaimable_and_partial_failure_reports_accurately() {
    let dir = unique_temp_dir("multi-hardlink-partial");
    let f1 = dir.join("h1.bin");
    let f2 = dir.join("h2.bin");
    let f3 = dir.join("h3.bin");
    let regular_ok = dir.join("ok.bin");
    let regular_vanish = dir.join("vanish.bin");

    fs::write(&f1, vec![1u8; 512]).expect("write h1");
    fs::hard_link(&f1, &f2).expect("link h2");
    fs::hard_link(&f1, &f3).expect("link h3");
    fs::write(&regular_ok, vec![2u8; 100]).expect("write ok");
    fs::write(&regular_vanish, vec![3u8; 200]).expect("write vanish");

    let plan = build_explicit_candidates(
        &[f2.clone(), regular_ok.clone(), regular_vanish.clone()],
        &dir,
    );
    assert_eq!(plan.candidates.len(), 3);
    assert_eq!(plan.candidates[0].link_count, Some(3));
    assert_eq!(plan.candidates[0].reclaimable_size, ByteSize::ZERO);
    assert_eq!(plan.total_reclaimable_bytes, ByteSize::new(300));

    // Remove regular_vanish before execution to force partial failure
    fs::remove_file(&regular_vanish).expect("remove vanish");

    let store = TrashStore::new(dir.join("trash"));
    let report = execute_cleanup(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mut |_, _| {},
    );
    assert_eq!(report.succeeded_count, 2);
    assert_eq!(report.failed_count, 1);
    assert_eq!(report.reclaimed_bytes, ByteSize::new(100));
    assert!(f1.exists() && f3.exists());
    assert!(!f2.exists() && !regular_ok.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cancellation_before_and_during_cleanup_skips_remaining_files() {
    let dir = unique_temp_dir("cancel-cleanup");
    let f1 = dir.join("one.txt");
    let f2 = dir.join("two.txt");
    let f3 = dir.join("three.txt");
    fs::write(&f1, b"111").expect("write f1");
    fs::write(&f2, b"222").expect("write f2");
    fs::write(&f3, b"333").expect("write f3");

    let plan = build_explicit_candidates(&[f1.clone(), f2.clone(), f3.clone()], &dir);
    let store = TrashStore::new(dir.join("trash"));

    // 1. Pre-cancelled before execution
    let pre_cancel = AtomicBool::new(true);
    let rep_pre = execute_cleanup_with_cancel(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &pre_cancel,
        &mut |_, _| {},
    );
    assert!(rep_pre.cancelled);
    assert_eq!(rep_pre.succeeded_count, 0);
    assert_eq!(rep_pre.skipped_count, 3);
    assert!(f1.exists() && f2.exists() && f3.exists());

    // 2. Cancelled after first item
    let mid_cancel = AtomicBool::new(false);
    let rep_mid = execute_cleanup_with_cancel(
        &plan,
        &dir,
        CleanupMode::Trash,
        Some(&store),
        &mid_cancel,
        &mut |done, _| {
            if done >= 2 {
                mid_cancel.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        },
    );
    assert!(rep_mid.cancelled);
    assert_eq!(rep_mid.succeeded_count, 1);
    assert_eq!(rep_mid.skipped_count, 2);
    assert!(!f1.exists());
    assert!(f2.exists() && f3.exists());

    let _ = fs::remove_dir_all(&dir);
}
