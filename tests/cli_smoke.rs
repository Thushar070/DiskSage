use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_disksage");

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-smoke-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("failed to create temp test directory");
    dir
}

#[test]
fn cli_help_and_subcommand_help_exit_zero() {
    for args in [
        &["--help"][..],
        &["-h"][..],
        &["scan", "--help"][..],
        &["analyze", "--help"][..],
        &["largest", "--help"][..],
        &["duplicates", "--help"][..],
        &["tui", "--help"][..],
        &["report", "--help"][..],
        &["history", "--help"][..],
        &["compare", "--help"][..],
    ] {
        let output = Command::new(BIN)
            .args(args)
            .output()
            .expect("failed to execute disksage binary");

        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("Usage:"));
        assert!(stderr.is_empty());
    }
}

#[test]
fn cli_version_exits_zero_and_prints_package_version() {
    for flag in ["--version", "-V"] {
        let output = Command::new(BIN)
            .arg(flag)
            .output()
            .expect("failed to execute disksage binary");

        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stdout.trim(),
            format!("disksage {}", env!("CARGO_PKG_VERSION"))
        );
        assert!(stderr.is_empty());
    }
}

#[test]
fn cli_usage_errors_exit_two_on_stderr() {
    for args in [
        &[][..],
        &["scan"][..],
        &["--not-a-flag"][..],
        &["scan", "/tmp", "--unexpected"][..],
        &["scan", "/tmp", "--top", "5"][..],
        &["largest", "/tmp", "--top", "not-a-number"][..],
        &["duplicates", "/tmp", "--jobs", "0"][..],
        &["duplicates", "/tmp", "--jobs", "99"][..],
    ] {
        let output = Command::new(BIN)
            .args(args)
            .output()
            .expect("failed to execute disksage binary");

        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn cli_scan_valid_directory_exits_zero() {
    let dir = unique_temp_dir("valid");
    fs::write(dir.join("sample.txt"), b"abc").expect("write sample file");

    let output = Command::new(BIN)
        .arg("scan")
        .arg(&dir)
        .output()
        .expect("failed to execute disksage binary");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Scan complete"));
    assert!(stdout.contains("stay-on-filesystem"));
    assert!(stdout.contains("binary (base-1024)"));
    assert!(stdout.contains("files: 1, dirs: 1"));
    assert!(stdout.contains("duration:"));
    assert!(output.stderr.is_empty());

    let si_output = Command::new(BIN)
        .arg("scan")
        .arg(&dir)
        .arg("--si")
        .arg("--cross-filesystems")
        .output()
        .expect("failed to execute disksage binary");
    assert_eq!(si_output.status.code(), Some(0));
    let si_stdout = String::from_utf8_lossy(&si_output.stdout);
    assert!(si_stdout.contains("decimal (base-1000)"));
    assert!(si_stdout.contains("cross-filesystems"));

    let analyze_output = Command::new(BIN)
        .arg("analyze")
        .arg(&dir)
        .args(["--top", "5"])
        .output()
        .expect("failed to execute disksage analyze");
    assert_eq!(analyze_output.status.code(), Some(0));
    let analyze_stdout = String::from_utf8_lossy(&analyze_output.stdout);
    assert!(analyze_stdout.contains("Analysis complete"));
    assert!(analyze_stdout.contains("unique logical size: 3 B (3 B)"));
    assert!(analyze_stdout.contains("Extension distribution:"));
    assert!(analyze_output.stderr.is_empty());

    let largest_output = Command::new(BIN)
        .arg("largest")
        .arg(&dir)
        .args(["--top", "1"])
        .output()
        .expect("failed to execute disksage largest");
    assert_eq!(largest_output.status.code(), Some(0));
    let largest_stdout = String::from_utf8_lossy(&largest_output.stdout);
    assert!(largest_stdout.contains("Largest entries (complete"));
    assert!(largest_stdout.contains("sample.txt"));
    assert!(largest_output.stderr.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_scan_empty_dir_and_exclude_rules_work() {
    let dir = unique_temp_dir("exclude-empty");
    let empty_sub = dir.join("empty_sub");
    let ignored_dir = dir.join("ignored_dir");
    fs::create_dir(&empty_sub).expect("create empty_sub");
    fs::create_dir(&ignored_dir).expect("create ignored_dir");
    fs::write(ignored_dir.join("big.bin"), vec![0u8; 4096]).expect("write ignored big.bin");
    fs::write(dir.join("keep.txt"), vec![0u8; 1024]).expect("write keep.txt");
    fs::write(dir.join("skip.tmp"), vec![0u8; 2048]).expect("write skip.tmp");

    let empty_out = Command::new(BIN)
        .arg("scan")
        .arg(&empty_sub)
        .output()
        .expect("execute scan on empty dir");
    assert_eq!(empty_out.status.code(), Some(0));
    let empty_stdout = String::from_utf8_lossy(&empty_out.stdout);
    assert!(empty_stdout.contains("files: 0, dirs: 1"));
    assert!(empty_stdout.contains("duration:"));

    let analyze_out = Command::new(BIN)
        .arg("analyze")
        .arg(&dir)
        .args(["--exclude", "ignored_dir", "--exclude", "skip.tmp", "--si"])
        .output()
        .expect("execute analyze with excludes");
    assert_eq!(analyze_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&analyze_out.stdout);
    assert!(stdout.contains("unique logical size: 1.02 KB (1024 B)"));
    assert!(stdout.contains("files: 1, directories: 2"));
    assert!(!stdout.contains("big.bin"));
    assert!(!stdout.contains("skip.tmp"));
    assert!(analyze_out.stderr.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_largest_top_zero_and_default_handle_empty_and_nested() {
    let dir = unique_temp_dir("largest-edge");
    let sub = dir.join("nested");
    fs::create_dir(&sub).expect("create nested");
    fs::write(sub.join("empty.txt"), b"").expect("write empty.txt");
    fs::write(sub.join("data.bin"), vec![1u8; 2048]).expect("write data.bin");

    let top_zero = Command::new(BIN)
        .arg("largest")
        .arg(&dir)
        .args(["--top", "0"])
        .output()
        .expect("execute largest --top 0");
    assert_eq!(top_zero.status.code(), Some(0));
    let zero_stdout = String::from_utf8_lossy(&top_zero.stdout);
    assert!(zero_stdout.contains("Largest files:\n  (none)"));
    assert!(zero_stdout.contains("Largest directories:\n  (none)"));

    let default_largest = Command::new(BIN)
        .arg("largest")
        .arg(&dir)
        .output()
        .expect("execute largest default");
    assert_eq!(default_largest.status.code(), Some(0));
    let def_stdout = String::from_utf8_lossy(&default_largest.stdout);
    assert!(def_stdout.contains("2.00 KiB"));
    assert!(def_stdout.contains("data.bin"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_scan_missing_and_file_paths_exit_three() {
    let dir = unique_temp_dir("invalid-path");
    let missing = dir.join("missing");
    let file = dir.join("not_a_dir.txt");
    fs::write(&file, b"content").expect("failed to write test file");

    let missing_out = Command::new(BIN)
        .arg("scan")
        .arg(&missing)
        .output()
        .expect("failed to execute disksage binary");
    assert_eq!(missing_out.status.code(), Some(3));
    assert!(missing_out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&missing_out.stderr).contains("path does not exist"));

    let file_out = Command::new(BIN)
        .arg("scan")
        .arg(&file)
        .output()
        .expect("failed to execute disksage binary");
    assert_eq!(file_out.status.code(), Some(3));
    assert!(file_out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&file_out.stderr).contains("path is not a directory"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_scan_preserves_non_utf8_path_and_escapes_control_chars() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let dir = unique_temp_dir("unix-path");
    let non_utf8 = dir.join(OsString::from_vec(vec![b't', b'e', b's', b't', 0xff]));
    fs::create_dir(&non_utf8).expect("failed to create non-UTF-8 dir");

    let output = Command::new(BIN)
        .arg("scan")
        .arg(&non_utf8)
        .output()
        .expect("failed to execute disksage binary");
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());

    let control_dir = dir.join("bad\x1bname");
    fs::create_dir(&control_dir).expect("failed to create dir with escape char");
    let control_out = Command::new(BIN)
        .arg("scan")
        .arg(&control_dir)
        .output()
        .expect("failed to execute disksage binary");
    assert_eq!(control_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&control_out.stdout);
    assert!(!stdout.contains('\x1b'));
    assert!(stdout.contains("\\u{1b}"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_partial_scan_separates_stdout_and_stderr_without_tty_escapes() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_temp_dir("partial-stderr");
    let locked = dir.join("locked");
    fs::create_dir(&locked).expect("create locked");
    fs::write(dir.join("ok.txt"), b"ok").expect("write ok.txt");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    let is_unreadable = fs::read_dir(&locked).is_err();

    let output = Command::new(BIN)
        .arg("scan")
        .arg(&dir)
        .output()
        .expect("execute scan on partial dir");
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains('\x1b'));
    assert!(!stderr.contains('\x1b'));
    assert!(!stderr.contains("Scanning..."));

    if is_unreadable {
        assert!(stdout.contains("Scan partial"));
        assert!(stderr.contains("warning: read directory"));
        assert!(stderr.contains("permission denied"));
    }

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).expect("restore perms");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_duplicates_reports_groups_and_empty_case_cleanly() {
    let dir = unique_temp_dir("duplicates-cli");
    fs::write(dir.join("one.bin"), b"duplicate-bytes").expect("write one");
    fs::write(dir.join("two.bin"), b"duplicate-bytes").expect("write two");
    fs::write(dir.join("unique.bin"), b"only-one").expect("write unique");

    let out = Command::new(BIN)
        .args(["duplicates", "--jobs", "2"])
        .arg(&dir)
        .output()
        .expect("execute duplicates");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Duplicates complete (algorithm: BLAKE3"));
    assert!(stdout.contains("confirmed groups: 1, duplicate files: 2"));
    assert!(stdout.contains("reclaimable size: 15 B (15 B)"));
    assert!(out.stderr.is_empty());

    let empty_dir = unique_temp_dir("duplicates-empty-cli");
    let empty_out = Command::new(BIN)
        .arg("duplicates")
        .arg(&empty_dir)
        .output()
        .expect("execute duplicates on empty dir");
    assert_eq!(empty_out.status.code(), Some(0));
    let empty_stdout = String::from_utf8_lossy(&empty_out.stdout);
    assert!(empty_stdout.contains("No duplicate files found."));
    assert!(empty_out.stderr.is_empty());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&empty_dir);
}

#[test]
fn cli_tui_fails_cleanly_in_non_interactive_environment() {
    let dir = unique_temp_dir("tui-non-tty");
    let output = Command::new(BIN)
        .arg("tui")
        .arg(&dir)
        .output()
        .expect("execute disksage tui");

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("interactive terminal required"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_report_history_and_compare_end_to_end() {
    let dir = unique_temp_dir("rep-hist-cli");
    let target = dir.join("data");
    let hist_dir = dir.join("history");
    fs::create_dir(&target).expect("create target");
    fs::write(target.join("a.txt"), vec![1u8; 100]).expect("write a");

    let json_path = dir.join("rep1.json");
    let csv_path = dir.join("rep1.csv");

    let rep1_out = Command::new(BIN)
        .arg("report")
        .arg(&target)
        .args([
            "--format",
            "json",
            "--output",
            json_path.to_str().unwrap(),
            "--save-history",
            "--history-dir",
            hist_dir.to_str().unwrap(),
        ])
        .output()
        .expect("execute report json");
    assert_eq!(rep1_out.status.code(), Some(0));
    assert!(json_path.exists());

    let csv_out = Command::new(BIN)
        .arg("report")
        .arg(&target)
        .args(["--format", "csv", "--output", csv_path.to_str().unwrap()])
        .output()
        .expect("execute report csv");
    assert_eq!(csv_out.status.code(), Some(0));
    assert!(csv_path.exists());

    // Overwrite without --force fails
    let overwrite_fail = Command::new(BIN)
        .arg("report")
        .arg(&target)
        .args(["--format", "json", "--output", json_path.to_str().unwrap()])
        .output()
        .expect("execute report overwrite");
    assert_eq!(overwrite_fail.status.code(), Some(1));

    // Mutate target and export second report
    fs::write(target.join("b.txt"), vec![2u8; 250]).expect("write b");
    let json_path2 = dir.join("rep2.json");
    let rep2_out = Command::new(BIN)
        .arg("report")
        .arg(&target)
        .args([
            "--format",
            "json",
            "--output",
            json_path2.to_str().unwrap(),
            "--save-history",
            "--history-dir",
            hist_dir.to_str().unwrap(),
        ])
        .output()
        .expect("execute report2 json");
    assert_eq!(rep2_out.status.code(), Some(0));

    let hist_out = Command::new(BIN)
        .args(["history", "--history-dir", hist_dir.to_str().unwrap()])
        .output()
        .expect("execute history");
    assert_eq!(hist_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&hist_out.stdout).contains("Scan history (2 records):"));

    let cmp_out = Command::new(BIN)
        .arg("compare")
        .arg(&json_path)
        .arg(&json_path2)
        .output()
        .expect("execute compare");
    assert_eq!(cmp_out.status.code(), Some(0));
    let cmp_stdout = String::from_utf8_lossy(&cmp_out.stdout);
    assert!(cmp_stdout.contains("unique size delta: +250 B (+250 B)"));
    assert!(cmp_stdout.contains("files delta: +1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_clean_dry_run_confirmation_gates_trash_and_permanent_delete() {
    let dir = unique_temp_dir("cli-clean");
    let target = dir.join("workspace");
    let trash_dir = dir.join("trash");
    fs::create_dir(&target).expect("create target");

    let orig = target.join("a_orig.bin");
    let dup = target.join("b_dup.bin");
    let explicit = target.join("explicit.bin");
    fs::write(&orig, vec![7u8; 300]).expect("write orig");
    fs::write(&dup, vec![7u8; 300]).expect("write dup");
    fs::write(&explicit, vec![9u8; 150]).expect("write explicit");

    // 1. Dry-run by default: exit 0 and files remain untouched
    let dry_out = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .arg("--duplicates")
        .output()
        .expect("execute clean dry-run");
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(dry_stdout.contains("Dry Run"));
    assert!(orig.exists() && dup.exists());

    // 2. Non-interactive --execute without --confirm fails with exit code 2
    let no_confirm = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .args(["--duplicates", "--execute"])
        .output()
        .expect("execute clean without confirm");
    assert_eq!(no_confirm.status.code(), Some(2));
    assert!(orig.exists() && dup.exists());

    // 3. --execute --confirm --trash-dir moves duplicate to Trash and retains one copy
    let trash_out = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .args([
            "--duplicates",
            "--execute",
            "--confirm",
            "--trash-dir",
            trash_dir.to_str().unwrap(),
        ])
        .output()
        .expect("execute clean trash");
    assert_eq!(trash_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&trash_out.stdout).contains("succeeded: 1"));
    assert_eq!([&orig, &dup].iter().filter(|p| p.exists()).count(), 1);
    assert!(trash_dir.join("files").exists());
    assert!(trash_dir.join("info").exists());

    // 4. --permanent --execute without --confirm-permanent fails with exit code 2
    let no_perm_confirm = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .args([
            "--target",
            explicit.to_str().unwrap(),
            "--execute",
            "--permanent",
            "--confirm",
        ])
        .output()
        .expect("execute permanent without confirm-permanent");
    assert_eq!(no_perm_confirm.status.code(), Some(2));
    assert!(explicit.exists());

    // 5. --permanent --execute --confirm-permanent unlinks explicit target
    let perm_out = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .args([
            "--target",
            explicit.to_str().unwrap(),
            "--execute",
            "--permanent",
            "--confirm-permanent",
        ])
        .output()
        .expect("execute permanent delete");
    assert_eq!(perm_out.status.code(), Some(0));
    assert!(!explicit.exists());

    // 6. Protected system path is rejected in dry-run output
    let protected_out = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .args(["--target", "/etc/passwd"])
        .output()
        .expect("execute clean protected");
    assert_eq!(protected_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&protected_out.stdout).contains("REJECTED:"));

    // 7. Invalid confirmation flag combinations fail with exit code 2
    let bad_confirm_perm = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .args(["--duplicates", "--execute", "--confirm-permanent"])
        .output()
        .expect("execute clean invalid confirm-permanent");
    assert_eq!(bad_confirm_perm.status.code(), Some(2));

    let bad_perm_trash = Command::new(BIN)
        .arg("clean")
        .arg(&target)
        .args([
            "--duplicates",
            "--execute",
            "--permanent",
            "--confirm-permanent",
            "--trash-dir",
            trash_dir.to_str().unwrap(),
        ])
        .output()
        .expect("execute clean permanent with trash-dir");
    assert_eq!(bad_perm_trash.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}
