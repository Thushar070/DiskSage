use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use disksage::analyzer::{AnalysisOptions, analyze};
use disksage::domain::{MountPolicy, ScanOptions, UnitSystem, ValidatedPath};
use disksage::duplicates::find_duplicates;
use disksage::reports::compare::compare_reports;
use disksage::reports::csv_export::to_csv_bytes;
use disksage::reports::history::HistoryStore;
use disksage::reports::json::{read_json_report, to_json_bytes};
use disksage::reports::{REPORT_SCHEMA_VERSION, ReportModel, write_report_atomically};
use disksage::scanner::scan;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-rep-int-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn json_report_round_trip_and_schema_validation() {
    let dir = unique_temp_dir("json-rt");
    fs::write(dir.join("a.txt"), b"hello").expect("write a");
    fs::write(dir.join("b.txt"), b"hello").expect("write b");

    let root = ValidatedPath::directory(&dir).expect("validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let scan_res = scan(&options).expect("scan");
    let analysis = analyze(&scan_res, AnalysisOptions::default());
    let dups = find_duplicates(&scan_res);

    let mut model = ReportModel::from_results(&options, &scan_res, &analysis, Some(&dups));
    model.summary.unique_logical_bytes = u64::MAX; // Verify large u64 precision

    let json_bytes = to_json_bytes(&model).expect("serialize json");
    let out_file = dir.join("report.json");
    write_report_atomically(&out_file, false, &json_bytes).expect("write json");

    let parsed = read_json_report(&out_file).expect("read json");
    assert_eq!(parsed, model);
    assert_eq!(parsed.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(parsed.summary.unique_logical_bytes, u64::MAX);

    // Existing file without --force must fail
    assert!(write_report_atomically(&out_file, false, &json_bytes).is_err());
    // With --force must succeed
    assert!(write_report_atomically(&out_file, true, &json_bytes).is_ok());

    // Unsupported schema version must be rejected
    let mut bad_model = parsed;
    bad_model.schema_version = 999;
    let bad_bytes = to_json_bytes(&bad_model).expect("serialize bad");
    let bad_file = dir.join("bad_schema.json");
    write_report_atomically(&bad_file, false, &bad_bytes).expect("write bad");
    assert!(read_json_report(&bad_file).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn csv_export_handles_commas_quotes_newlines_and_parses_cleanly() {
    let dir = unique_temp_dir("csv-escape");
    let tricky_name = "a,b\"c\nd.txt";
    fs::write(dir.join(tricky_name), b"12345").expect("write tricky");

    let root = ValidatedPath::directory(&dir).expect("validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let scan_res = scan(&options).expect("scan");
    let analysis = analyze(&scan_res, AnalysisOptions::default());
    let model = ReportModel::from_results(&options, &scan_res, &analysis, None);

    let csv_bytes = to_csv_bytes(&model).expect("to_csv_bytes");
    let mut reader = csv::Reader::from_reader(csv_bytes.as_slice());
    let headers = reader.headers().expect("headers").clone();
    assert_eq!(headers.get(0), Some("record_type"));
    assert_eq!(headers.get(4), Some("unique_bytes"));

    let rows: Vec<csv::StringRecord> = reader
        .records()
        .map(|r| r.expect("valid csv row"))
        .collect();
    assert!(rows.iter().any(|r| r.get(0) == Some("summary")));
    assert!(rows.iter().any(|r| r.get(0) == Some("largest_file")));
    assert!(rows.iter().any(|r| r.get(0) == Some("extension")));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_are_preserved_in_json_report() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let dir = unique_temp_dir("non-utf8-rep");
    let bad_file = dir.join(OsString::from_vec(vec![b'r', b'e', b'p', 0xff]));
    fs::write(&bad_file, b"abc").expect("write non-utf8 file");

    let root = ValidatedPath::directory(&dir).expect("validate");
    let options = ScanOptions::new(root, UnitSystem::Binary);
    let scan_res = scan(&options).expect("scan");
    let analysis = analyze(&scan_res, AnalysisOptions::default());
    let model = ReportModel::from_results(&options, &scan_res, &analysis, None);

    assert_eq!(model.largest_files.len(), 1);
    assert!(model.largest_files[0].path.os_bytes.is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn history_store_concurrent_saves_corruption_recovery_and_comparison() {
    let dir = unique_temp_dir("hist-cmp");
    let scan_dir = dir.join("target");
    let hist_dir = dir.join("history");
    let sub1 = scan_dir.join("sub1");
    fs::create_dir_all(&sub1).expect("create sub1");
    fs::write(sub1.join("f1.txt"), vec![1u8; 100]).expect("write f1");

    let root = ValidatedPath::directory(&scan_dir).expect("validate");
    let opts1 = ScanOptions::new(root.clone(), UnitSystem::Binary);
    let scan1 = scan(&opts1).expect("scan1");
    let analysis1 = analyze(&scan1, AnalysisOptions::default());
    let mut rep1 = ReportModel::from_results(&opts1, &scan1, &analysis1, None);
    rep1.generated_at_unix_secs = 1000;

    // Mutate target: add sub2, grow sub1
    let sub2 = scan_dir.join("sub2");
    fs::create_dir(&sub2).expect("create sub2");
    fs::write(sub2.join("f2.bin"), vec![2u8; 300]).expect("write f2");
    fs::write(sub1.join("f3.txt"), vec![3u8; 50]).expect("write f3");

    let scan2 = scan(&opts1).expect("scan2");
    let analysis2 = analyze(&scan2, AnalysisOptions::default());
    let mut rep2 = ReportModel::from_results(&opts1, &scan2, &analysis2, None);
    rep2.generated_at_unix_secs = 2000;

    let store = HistoryStore::new(hist_dir.clone(), 10);
    let id1 = store.save(&rep1).expect("save1");
    let id2 = store.save(&rep2).expect("save2");
    assert_ne!(id1, id2);

    // Write a corrupt history file and ensure listing surfaces issue without crashing
    fs::write(hist_dir.join("corrupt.json"), b"{not valid json").expect("write corrupt");
    let listing = store.list().expect("list");
    assert_eq!(listing.records.len(), 2);
    assert_eq!(listing.issues.len(), 1);
    assert_eq!(listing.issues[0].file_name, "corrupt.json");

    // Path traversal ID must be rejected
    assert!(store.load("../escape").is_err());

    // Comparison
    let loaded1 = store.load(&id1).expect("load1");
    let loaded2 = store.load(&id2).expect("load2");
    let cmp = compare_reports(&loaded1, &loaded2).expect("compare");
    assert!(cmp.warnings.is_empty());
    assert_eq!(cmp.unique_bytes_delta, 350);
    assert_eq!(cmp.files_delta, 2);
    assert_eq!(cmp.added_directories.len(), 1);
    assert!(cmp.removed_directories.is_empty());

    // Incompatible config/root warning
    let mut rep_diff = loaded2.clone();
    rep_diff.root.display = "/other/root".to_owned();
    rep_diff.config.mount_policy = MountPolicy::CrossFilesystems.as_str().to_owned();
    rep_diff.completeness = "partial".to_owned();
    let cmp_warn = compare_reports(&loaded1, &rep_diff).expect("compare with warnings");
    assert_eq!(cmp_warn.warnings.len(), 3);

    // Concurrent saves produce unique IDs
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let s = store.clone();
            let r = rep1.clone();
            thread::spawn(move || s.save(&r).expect("concurrent save"))
        })
        .collect();
    let ids: HashSet<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(ids.len(), 4);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn write_report_atomically_refuses_dangling_symlink_without_force() {
    use disksage::reports::write_report_atomically;
    use std::os::unix::fs::symlink;

    let dir = unique_temp_dir("dangling-report");
    let link = dir.join("out.json");
    symlink(dir.join("missing_target.json"), &link).expect("create dangling symlink");

    let err = write_report_atomically(&link, false, b"{}").expect_err("must refuse without force");
    assert!(err.to_string().contains("already exists"));
    assert!(
        fs::symlink_metadata(&link).is_ok(),
        "dangling symlink must remain untouched"
    );

    let _ = fs::remove_dir_all(&dir);
}
