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
    for args in [&["--help"][..], &["-h"][..], &["scan", "--help"][..]] {
        let output = Command::new(BIN)
            .args(args)
            .output()
            .expect("failed to execute disksage binary");

        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("Usage:"));
        assert!(stdout.contains("scan"));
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
