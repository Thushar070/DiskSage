use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use disksage::domain::{ByteSize, ScanOptions, UnitSystem, ValidatedPath};
use disksage::duplicates::{
    DIGEST_ALGORITHM, DuplicateErrorKind, HASH_BUFFER_SIZE, ParallelConfig, find_duplicates,
    find_duplicates_parallel,
};
use disksage::scanner::{ScanCompleteness, scan};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-dup-int-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("failed to create temp test directory");
    dir
}

#[test]
fn duplicates_across_names_and_directories_with_same_size_non_duplicates() {
    let dir = unique_temp_dir("groups");
    let sub_a = dir.join("a");
    let sub_b = dir.join("b");
    fs::create_dir(&sub_a).expect("create a");
    fs::create_dir(&sub_b).expect("create b");

    // Group 1: 10 bytes identical across two directories
    fs::write(sub_a.join("alpha.txt"), b"0123456789").expect("write alpha");
    fs::write(sub_b.join("beta.bin"), b"0123456789").expect("write beta");
    // Same length (10 bytes), different content
    fs::write(sub_b.join("different.txt"), b"abcdefghij").expect("write different");

    // Group 2: 20 bytes identical across three files
    fs::write(dir.join("g2_1.dat"), b"twenty-bytes-exactly").expect("write g2_1");
    fs::write(sub_a.join("g2_2.dat"), b"twenty-bytes-exactly").expect("write g2_2");
    fs::write(sub_b.join("g2_3.dat"), b"twenty-bytes-exactly").expect("write g2_3");

    // Unique size: must not be hashed
    fs::write(dir.join("unique.txt"), b"123").expect("write unique");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let report = find_duplicates(&scan_res);

    assert_eq!(report.algorithm, DIGEST_ALGORITHM);
    assert_eq!(report.completeness, ScanCompleteness::Complete);
    assert_eq!(report.total_groups, 2);
    assert_eq!(report.total_duplicate_files, 5);
    // Group 2 reclaimable: 2 * 20 = 40; Group 1 reclaimable: 1 * 10 = 10 -> total 50
    assert_eq!(report.total_reclaimable_size.bytes, ByteSize::new(50));
    // Group 2 logical: 3 * 20 = 60; Group 1 logical: 2 * 10 = 20 -> total 80
    assert_eq!(report.total_logical_size.bytes, ByteSize::new(80));
    // 6 files in candidate buckets (3 + 3); unique.txt was skipped
    assert_eq!(report.files_hashed, 6);

    // Groups sorted by reclaimable_size desc: Group 2 (40 B) then Group 1 (10 B)
    assert_eq!(report.groups[0].file_size, ByteSize::new(20));
    assert_eq!(report.groups[0].files.len(), 3);
    assert_eq!(report.groups[1].file_size, ByteSize::new(10));
    assert_eq!(report.groups[1].files.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_files_and_unique_sizes_and_no_duplicates() {
    let dir = unique_temp_dir("empty-and-unique");
    fs::write(dir.join("e1.txt"), b"").expect("write e1");
    fs::write(dir.join("e2.txt"), b"").expect("write e2");
    fs::write(dir.join("non_empty.txt"), b"x").expect("write non_empty");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let report = find_duplicates(&scan_res);

    assert_eq!(report.total_groups, 1);
    assert_eq!(report.total_duplicate_files, 2);
    assert_eq!(report.total_reclaimable_size.bytes, ByteSize::ZERO);
    assert_eq!(report.files_hashed, 2);

    // Directory with only unique sizes -> 0 hashed, 0 groups
    let unique_dir = unique_temp_dir("only-unique");
    fs::write(unique_dir.join("a.txt"), b"a").expect("write a");
    fs::write(unique_dir.join("b.txt"), b"bb").expect("write b");
    let u_root = ValidatedPath::directory(&unique_dir).expect("validate unique root");
    let u_scan = scan(&ScanOptions::new(u_root, UnitSystem::Binary)).expect("scan unique");
    let u_report = find_duplicates(&u_scan);
    assert_eq!(u_report.total_groups, 0);
    assert_eq!(u_report.files_hashed, 0);
    assert_eq!(u_report.completeness, ScanCompleteness::Complete);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&unique_dir);
}

#[test]
fn large_files_exceeding_hash_buffer_stream_accurately() {
    let dir = unique_temp_dir("large-stream");
    let size = HASH_BUFFER_SIZE * 4 + 123;
    let mut data_a = vec![0xABu8; size];
    data_a[size - 1] = 0x01;
    let mut data_b = vec![0xABu8; size];
    data_b[size - 1] = 0x02;

    fs::write(dir.join("dup1.bin"), &data_a).expect("write dup1");
    fs::write(dir.join("dup2.bin"), &data_a).expect("write dup2");
    fs::write(dir.join("diff_tail.bin"), &data_b).expect("write diff_tail");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let report = find_duplicates(&scan_res);

    assert_eq!(report.total_groups, 1);
    assert_eq!(report.total_duplicate_files, 2);
    assert_eq!(
        report.total_reclaimable_size.bytes,
        ByteSize::new(size as u64)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn hard_links_are_not_counted_as_independent_duplicates() {
    let dir = unique_temp_dir("hardlinks");
    let sub_a = dir.join("a");
    let sub_b = dir.join("b");
    fs::create_dir(&sub_a).expect("create a");
    fs::create_dir(&sub_b).expect("create b");

    let orig = sub_a.join("orig.bin");
    let link = sub_b.join("link.bin");
    fs::write(&orig, b"shared-inode-content").expect("write orig");
    fs::hard_link(&orig, &link).expect("create hard link");

    // Only one underlying inode -> 0 duplicate groups, 0 hashed
    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan1 = scan(&ScanOptions::new(root.clone(), UnitSystem::Binary)).expect("scan1");
    let rep1 = find_duplicates(&scan1);
    assert_eq!(rep1.total_groups, 0);
    assert_eq!(rep1.hard_links_skipped, 1);
    assert_eq!(rep1.files_hashed, 0);

    // Add an independent copy (different inode, same content)
    let copy = dir.join("copy.bin");
    fs::write(&copy, b"shared-inode-content").expect("write copy");
    let scan2 = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan2");
    let rep2 = find_duplicates(&scan2);
    assert_eq!(rep2.total_groups, 1);
    assert_eq!(rep2.total_duplicate_files, 2);
    assert_eq!(rep2.hard_links_skipped, 1);
    assert_eq!(rep2.total_reclaimable_size.bytes, ByteSize::new(20));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn symlinks_non_utf8_and_removed_or_unreadable_candidates_handled_honestly() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = unique_temp_dir("edge-cases");
    let f1 = dir.join(OsString::from_vec(vec![b'f', b'1', 0xff]));
    let f2 = dir.join(OsString::from_vec(vec![b'f', b'2', 0xfe]));
    let f3_removed = dir.join("removed.bin");
    let f4_locked = dir.join("locked.bin");

    fs::write(&f1, b"identical").expect("write f1");
    fs::write(&f2, b"identical").expect("write f2");
    fs::write(&f3_removed, b"identical").expect("write f3");
    fs::write(&f4_locked, b"identical").expect("write f4");
    symlink(&f1, dir.join("sym_to_f1")).expect("create symlink");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");

    // Simulate file disappearing and permission denied after scan but before hashing
    fs::remove_file(&f3_removed).expect("remove f3");
    fs::set_permissions(&f4_locked, fs::Permissions::from_mode(0o000)).expect("chmod 000 f4");
    let is_unreadable = fs::File::open(&f4_locked).is_err();

    let report = find_duplicates(&scan_res);
    assert_eq!(report.completeness, ScanCompleteness::Partial);
    assert_eq!(report.total_groups, 1);
    assert_eq!(report.total_duplicate_files, 2);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.path == f3_removed && matches!(e.kind, DuplicateErrorKind::NotFound))
    );
    if is_unreadable {
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.path == f4_locked
                    && matches!(e.kind, DuplicateErrorKind::PermissionDenied))
        );
    }

    fs::set_permissions(&f4_locked, fs::Permissions::from_mode(0o644)).expect("restore f4");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parallel_and_sequential_duplicates_are_equivalent_and_deterministic() {
    let dir = unique_temp_dir("par-seq-equiv");
    let sub_a = dir.join("a");
    let sub_b = dir.join("b");
    fs::create_dir(&sub_a).expect("create a");
    fs::create_dir(&sub_b).expect("create b");

    let large_payload = vec![0x5Au8; HASH_BUFFER_SIZE * 2 + 17];
    fs::write(sub_a.join("l1.bin"), &large_payload).expect("write l1");
    fs::write(sub_b.join("l2.bin"), &large_payload).expect("write l2");

    for i in 0..12 {
        let content = format!("group-{}-payload", i % 4);
        fs::write(sub_a.join(format!("f_{i:02}.txt")), content.as_bytes()).expect("write f");
    }
    fs::write(dir.join("unique.dat"), b"unique-len-1234567").expect("write unique");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");

    let seq = find_duplicates(&scan_res);
    for workers in [2, 4, 8] {
        let par = find_duplicates_parallel(&scan_res, ParallelConfig::new(workers));
        assert_eq!(par.algorithm, seq.algorithm);
        assert_eq!(par.groups, seq.groups);
        assert_eq!(par.total_groups, seq.total_groups);
        assert_eq!(par.total_duplicate_files, seq.total_duplicate_files);
        assert_eq!(par.total_logical_size, seq.total_logical_size);
        assert_eq!(par.total_reclaimable_size, seq.total_reclaimable_size);
        assert_eq!(par.files_hashed, seq.files_hashed);
        assert_eq!(par.hard_links_skipped, seq.hard_links_skipped);
        assert_eq!(par.completeness, seq.completeness);
        assert_eq!(par.cancelled, seq.cancelled);
        assert_eq!(par.errors.len(), seq.errors.len());
    }

    let _ = fs::remove_dir_all(&dir);
}
