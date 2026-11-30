use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use disksage::analyzer::{AnalysisOptions, ExtensionCategory, HardLinkPolicy, analyze};
use disksage::domain::{ByteSize, ScanOptions, UnitSystem, ValidatedPath};
use disksage::scanner::{ScanCompleteness, scan};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-analyze-int-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("failed to create temp test directory");
    dir
}

#[test]
fn nested_directory_aggregation_and_empty_entries() {
    let dir = unique_temp_dir("nested-agg");
    let sub_a = dir.join("a");
    let sub_b = sub_a.join("b");
    let empty_dir = dir.join("empty");
    fs::create_dir_all(&sub_b).expect("create nested dirs");
    fs::create_dir_all(&empty_dir).expect("create empty dir");

    fs::write(dir.join("root.bin"), vec![0u8; 100]).expect("write root.bin");
    fs::write(sub_a.join("mid.txt"), vec![0u8; 250]).expect("write mid.txt");
    fs::write(sub_b.join("deep.dat"), vec![0u8; 50]).expect("write deep.dat");
    fs::write(sub_b.join("empty.dat"), b"").expect("write empty.dat");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let analysis = analyze(&scan_res, AnalysisOptions::default());

    assert_eq!(analysis.total_files, 4);
    assert_eq!(analysis.total_directories, 4);
    assert_eq!(analysis.total_unique_size.bytes, ByteSize::new(400));
    assert_eq!(analysis.total_apparent_size.bytes, ByteSize::new(400));
    assert_eq!(analysis.completeness, ScanCompleteness::Complete);

    let find_dir = |p: &PathBuf| {
        analysis
            .directories
            .iter()
            .find(|d| &d.path == p)
            .expect("dir present")
    };

    assert_eq!(find_dir(&dir).unique_size.bytes, ByteSize::new(400));
    assert_eq!(find_dir(&dir).file_count, 4);
    assert_eq!(find_dir(&dir).dir_count, 3);

    assert_eq!(find_dir(&sub_a).unique_size.bytes, ByteSize::new(300));
    assert_eq!(find_dir(&sub_a).file_count, 3);
    assert_eq!(find_dir(&sub_a).dir_count, 1);

    assert_eq!(find_dir(&sub_b).unique_size.bytes, ByteSize::new(50));
    assert_eq!(find_dir(&sub_b).file_count, 2);
    assert_eq!(find_dir(&sub_b).dir_count, 0);

    assert_eq!(find_dir(&empty_dir).unique_size.bytes, ByteSize::ZERO);
    assert_eq!(find_dir(&empty_dir).file_count, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_root_and_top_n_limits_handle_empty_and_zero() {
    let dir = unique_temp_dir("empty-top");
    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");

    let analysis = analyze(&scan_res, AnalysisOptions::default());
    assert_eq!(analysis.total_files, 0);
    assert_eq!(analysis.total_directories, 1);
    assert!(analysis.largest_files.is_empty());
    assert_eq!(analysis.largest_directories.len(), 1);
    assert!(analysis.distribution.is_empty());

    let zero_top = analyze(
        &scan_res,
        AnalysisOptions {
            top_n: 0,
            ..Default::default()
        },
    );
    assert!(zero_top.largest_files.is_empty());
    assert!(zero_top.largest_directories.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn largest_files_and_directories_ordering_and_top_n() {
    let dir = unique_temp_dir("largest-order");
    let small_dir = dir.join("small");
    let big_dir = dir.join("big");
    fs::create_dir(&small_dir).expect("create small");
    fs::create_dir(&big_dir).expect("create big");

    fs::write(small_dir.join("s1.txt"), vec![0u8; 20]).expect("write s1");
    fs::write(big_dir.join("b1.bin"), vec![0u8; 500]).expect("write b1");
    fs::write(big_dir.join("b2.bin"), vec![0u8; 300]).expect("write b2");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let analysis = analyze(
        &scan_res,
        AnalysisOptions {
            top_n: 2,
            ..Default::default()
        },
    );

    assert_eq!(analysis.largest_files.len(), 2);
    assert_eq!(analysis.largest_files[0].logical_size, ByteSize::new(500));
    assert_eq!(analysis.largest_files[1].logical_size, ByteSize::new(300));

    assert_eq!(analysis.largest_directories.len(), 2);
    assert_eq!(analysis.largest_directories[0].path, dir);
    assert_eq!(analysis.largest_directories[1].path, big_dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extension_distribution_covers_hidden_no_ext_multi_ext_mixed_case_and_unknown() {
    let dir = unique_temp_dir("ext-dist");
    fs::write(dir.join(".gitignore"), vec![0u8; 10]).expect("write .gitignore");
    fs::write(dir.join("Makefile"), vec![0u8; 20]).expect("write Makefile");
    fs::write(dir.join("archive.tar.gz"), vec![0u8; 40]).expect("write archive");
    fs::write(dir.join("PHOTO.JPG"), vec![0u8; 60]).expect("write PHOTO.JPG");
    fs::write(dir.join("thumb.jpg"), vec![0u8; 15]).expect("write thumb.jpg");
    fs::write(dir.join("blob.xyz123"), vec![0u8; 35]).expect("write blob");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let analysis = analyze(&scan_res, AnalysisOptions::default());

    let find_ext = |cat: ExtensionCategory| {
        analysis
            .distribution
            .iter()
            .find(|e| e.category == cat)
            .expect("category present")
    };

    let no_ext = find_ext(ExtensionCategory::NoExtension);
    assert_eq!(no_ext.file_count, 2);
    assert_eq!(no_ext.unique_size.bytes, ByteSize::new(30));

    let jpg = find_ext(ExtensionCategory::Extension("jpg".to_owned()));
    assert_eq!(jpg.file_count, 2);
    assert_eq!(jpg.unique_size.bytes, ByteSize::new(75));

    let gz = find_ext(ExtensionCategory::Extension("gz".to_owned()));
    assert_eq!(gz.file_count, 1);
    assert_eq!(gz.unique_size.bytes, ByteSize::new(40));

    let unknown = find_ext(ExtensionCategory::Extension("xyz123".to_owned()));
    assert_eq!(unknown.file_count, 1);
    assert_eq!(unknown.unique_size.bytes, ByteSize::new(35));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn hard_links_are_deduplicated_in_unique_totals_and_counted_in_apparent_totals() {
    let dir = unique_temp_dir("hardlinks");
    let sub_a = dir.join("a");
    let sub_b = dir.join("b");
    fs::create_dir(&sub_a).expect("create a");
    fs::create_dir(&sub_b).expect("create b");

    let file_a = sub_a.join("orig.bin");
    let file_b = sub_b.join("link.bin");
    fs::write(&file_a, vec![7u8; 1024]).expect("write orig.bin");
    fs::hard_link(&file_a, &file_b).expect("create hard link");

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");

    let dedup = analyze(&scan_res, AnalysisOptions::default());
    assert_eq!(dedup.total_files, 2);
    assert_eq!(dedup.hard_links_deduplicated, 1);
    assert_eq!(dedup.total_unique_size.bytes, ByteSize::new(1024));
    assert_eq!(dedup.total_apparent_size.bytes, ByteSize::new(2048));

    let all_links = analyze(
        &scan_res,
        AnalysisOptions {
            top_n: 10,
            hard_link_policy: HardLinkPolicy::CountAllLinks,
        },
    );
    assert_eq!(all_links.hard_links_deduplicated, 0);
    assert_eq!(all_links.total_unique_size.bytes, ByteSize::new(2048));
    assert_eq!(all_links.total_apparent_size.bytes, ByteSize::new(2048));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn symlinks_are_excluded_from_file_totals_and_inaccessible_dirs_propagate_partial() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let outside = unique_temp_dir("outside-sym");
    fs::write(outside.join("big.bin"), vec![1u8; 5000]).expect("write outside big.bin");

    let dir = unique_temp_dir("sym-and-perm");
    let clean = dir.join("clean");
    let locked = dir.join("locked");
    fs::create_dir(&clean).expect("create clean");
    fs::create_dir(&locked).expect("create locked");
    fs::write(clean.join("ok.txt"), vec![1u8; 40]).expect("write ok.txt");
    fs::write(locked.join("secret.txt"), vec![1u8; 999]).expect("write secret.txt");
    symlink(outside.join("big.bin"), dir.join("sym_to_big")).expect("create file symlink");

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let is_unreadable = fs::read_dir(&locked).is_err();

    let root = ValidatedPath::directory(&dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let analysis = analyze(&scan_res, AnalysisOptions::default());

    if is_unreadable {
        assert_eq!(analysis.completeness, ScanCompleteness::Partial);
        assert_eq!(analysis.total_unique_size.bytes, ByteSize::new(40));
        assert_eq!(analysis.total_files, 1);

        let clean_agg = analysis
            .directories
            .iter()
            .find(|d| d.path == clean)
            .expect("clean dir");
        assert_eq!(clean_agg.completeness, ScanCompleteness::Complete);

        let root_agg = analysis
            .directories
            .iter()
            .find(|d| d.path == dir)
            .expect("root dir");
        assert_eq!(root_agg.completeness, ScanCompleteness::Partial);
    }

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("restore perms");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&outside);
}
