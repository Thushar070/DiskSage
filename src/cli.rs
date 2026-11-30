use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};

use crate::analyzer::{self, AnalysisOptions};
use crate::domain::{MountPolicy, ScanOptions, UnitSystem, ValidatedPath};
use crate::duplicates::{self, MAX_WORKERS_CAP, ParallelConfig};
use crate::error::AppError;
use crate::format::{
    format_analysis_summary, format_duplicates_report, format_duration, format_largest_summary,
    format_scan_errors, format_scan_summary,
};
use crate::scanner;
use crate::tui;

/// Top-level CLI definition for DiskSage.
#[derive(Debug, Parser)]
#[command(
    name = "disksage",
    version,
    about = "A Linux-first disk-usage analyzer",
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Traverse a target directory and report entry counts and completeness.
    Scan(ScanArgs),
    /// Analyze directory totals, largest entries, and extension distribution.
    Analyze(AnalyzeArgs),
    /// List the largest files and directories under a target directory.
    Largest(LargestArgs),
    /// Detect duplicate files by size pre-grouping and streaming BLAKE3 hashing.
    Duplicates(DuplicatesArgs),
    /// Launch the hybrid interactive terminal user interface.
    Tui(TuiArgs),
}

/// Common options shared by filesystem-scanning subcommands.
#[derive(Debug, Args)]
pub struct CommonScanArgs {
    /// Directory path to inspect.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,

    /// Format byte sizes using decimal (base-1000) units instead of binary (base-1024).
    #[arg(long)]
    pub si: bool,

    /// Allow descending into subdirectories on different filesystems.
    #[arg(long)]
    pub cross_filesystems: bool,

    /// Exclude entries whose exact filename/dirname matches NAME (repeatable).
    #[arg(long = "exclude", value_name = "NAME")]
    pub excludes: Vec<OsString>,

    /// Suppress interactive progress updates on stderr.
    #[arg(short, long)]
    pub quiet: bool,
}

/// Arguments for the `scan` subcommand.
#[derive(Debug, Args)]
pub struct ScanArgs {
    #[command(flatten)]
    pub common: CommonScanArgs,
}

/// Arguments for the `analyze` subcommand.
#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    #[command(flatten)]
    pub common: CommonScanArgs,

    /// Maximum number of largest files and directories to display.
    #[arg(long, default_value_t = 10, value_name = "COUNT")]
    pub top: usize,
}

/// Arguments for the `largest` subcommand.
#[derive(Debug, Args)]
pub struct LargestArgs {
    #[command(flatten)]
    pub common: CommonScanArgs,

    /// Maximum number of largest files and directories to display.
    #[arg(long, default_value_t = 20, value_name = "COUNT")]
    pub top: usize,
}

/// Arguments for the `duplicates` subcommand.
#[derive(Debug, Args)]
pub struct DuplicatesArgs {
    #[command(flatten)]
    pub common: CommonScanArgs,

    /// Maximum number of concurrent hashing workers (1..=32).
    #[arg(
        short = 'j',
        long,
        value_name = "COUNT",
        value_parser = clap::value_parser!(u64).range(1..=(MAX_WORKERS_CAP as u64))
    )]
    pub jobs: Option<u64>,
}

/// Arguments for the `tui` subcommand.
#[derive(Debug, Args)]
pub struct TuiArgs {
    /// Directory path to explore (defaults to current directory).
    #[arg(value_name = "PATH")]
    pub path: Option<PathBuf>,

    /// Format byte sizes using decimal (base-1000) units instead of binary (base-1024).
    #[arg(long)]
    pub si: bool,

    /// Allow descending into subdirectories on different filesystems.
    #[arg(long)]
    pub cross_filesystems: bool,

    /// Exclude entries whose exact filename/dirname matches NAME (repeatable).
    #[arg(long = "exclude", value_name = "NAME")]
    pub excludes: Vec<OsString>,

    /// Maximum number of concurrent hashing workers (1..=32).
    #[arg(
        short = 'j',
        long,
        value_name = "COUNT",
        value_parser = clap::value_parser!(u64).range(1..=(MAX_WORKERS_CAP as u64))
    )]
    pub jobs: Option<u64>,
}

/// Parses CLI arguments and dispatches without TTY progress output.
pub fn run<I>(args: I, stdout: &mut impl Write, stderr: &mut impl Write) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
{
    run_with_tty(args, stdout, stderr, false)
}

/// Parses CLI arguments, dispatches, and emits rate-limited progress on TTY stderr.
pub fn run_with_tty<I>(
    args: I,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    stderr_is_tty: bool,
) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
{
    let cancel = AtomicBool::new(false);
    run_with_context(args, stdout, stderr, stderr_is_tty, &cancel)
}

/// Parses CLI arguments, dispatches, and supports TTY progress and cooperative cancellation.
pub fn run_with_context<I>(
    args: I,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    stderr_is_tty: bool,
    cancel: &AtomicBool,
) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => return handle_clap_error(err, stdout, stderr),
    };

    match dispatch(cli, stdout, stderr, stderr_is_tty, cancel) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            err.exit_code()
        }
    }
}

fn handle_clap_error(
    err: clap::Error,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> ExitCode {
    match err.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            if write!(stdout, "{err}").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        _ => {
            let app_err = AppError::CliUsage(err.to_string());
            let _ = write!(stderr, "{app_err}");
            app_err.exit_code()
        }
    }
}

fn dispatch(
    cli: Cli,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    stderr_is_tty: bool,
    cancel: &AtomicBool,
) -> Result<(), AppError> {
    match cli.command {
        Commands::Scan(args) => {
            let options = build_scan_options(&args.common)?;
            let result = run_scan(&options, stderr, stderr_is_tty && !args.common.quiet)?;
            write_output(
                stdout,
                stderr,
                &format_scan_summary(&options, &result),
                &result.errors,
            )
        }
        Commands::Analyze(args) => {
            let options = build_scan_options(&args.common)?;
            let result = run_scan(&options, stderr, stderr_is_tty && !args.common.quiet)?;
            let analysis = analyzer::analyze(
                &result,
                AnalysisOptions {
                    top_n: args.top,
                    ..Default::default()
                },
            );
            write_output(
                stdout,
                stderr,
                &format_analysis_summary(&options, &analysis),
                &result.errors,
            )
        }
        Commands::Largest(args) => {
            let options = build_scan_options(&args.common)?;
            let result = run_scan(&options, stderr, stderr_is_tty && !args.common.quiet)?;
            let analysis = analyzer::analyze(
                &result,
                AnalysisOptions {
                    top_n: args.top,
                    ..Default::default()
                },
            );
            write_output(
                stdout,
                stderr,
                &format_largest_summary(&options, &analysis),
                &result.errors,
            )
        }
        Commands::Duplicates(args) => {
            let options = build_scan_options(&args.common)?;
            let result = run_scan(&options, stderr, stderr_is_tty && !args.common.quiet)?;
            let config = match args.jobs {
                Some(j) => ParallelConfig::new(j as usize),
                None => ParallelConfig::default(),
            };
            let report = duplicates::find_duplicates_parallel_with_cancel(&result, config, cancel);
            write_output(
                stdout,
                stderr,
                &format_duplicates_report(&options, &report),
                &result.errors,
            )?;
            if !report.errors.is_empty() {
                let _ = write!(
                    stderr,
                    "{}",
                    crate::format::format_duplicate_errors(&report.errors)
                );
            }
            if report.cancelled {
                return Err(AppError::Cancelled);
            }
            Ok(())
        }
        Commands::Tui(args) => {
            let path = args.path.unwrap_or_else(|| PathBuf::from("."));
            let unit_system = if args.si {
                UnitSystem::Decimal
            } else {
                UnitSystem::Binary
            };
            let mount_policy = if args.cross_filesystems {
                MountPolicy::CrossFilesystems
            } else {
                MountPolicy::StayOnFilesystem
            };
            tui::run_tui(
                path,
                unit_system,
                mount_policy,
                args.excludes,
                args.jobs.map(|j| j as usize),
            )
        }
    }
}

fn run_scan(
    options: &ScanOptions,
    stderr: &mut impl Write,
    show_progress: bool,
) -> Result<scanner::ScanResult, AppError> {
    if !show_progress {
        return scanner::scan(options);
    }

    let started = Instant::now();
    let mut last_draw = Instant::now();
    let mut drew_progress = false;
    let interval = Duration::from_millis(100);

    let result = scanner::scan_with_progress(options, |count| {
        if count % 100 == 0 || last_draw.elapsed() >= interval {
            let _ = write!(
                stderr,
                "\rScanning... {} entries ({})",
                count,
                format_duration(started.elapsed())
            );
            let _ = stderr.flush();
            last_draw = Instant::now();
            drew_progress = true;
        }
    });

    if drew_progress {
        let _ = write!(stderr, "\r\x1b[2K");
        let _ = stderr.flush();
    }

    result
}

fn build_scan_options(common: &CommonScanArgs) -> Result<ScanOptions, AppError> {
    let root = ValidatedPath::directory(&common.path)?;
    let unit_system = if common.si {
        UnitSystem::Decimal
    } else {
        UnitSystem::Binary
    };
    let mount_policy = if common.cross_filesystems {
        MountPolicy::CrossFilesystems
    } else {
        MountPolicy::StayOnFilesystem
    };
    Ok(ScanOptions::new(root, unit_system)
        .with_mount_policy(mount_policy)
        .with_excludes(common.excludes.clone()))
}

fn write_output(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    summary: &str,
    errors: &[scanner::ScanError],
) -> Result<(), AppError> {
    writeln!(stdout, "{summary}").map_err(|source| AppError::Io {
        operation: "write stdout",
        path: None,
        source,
    })?;

    if !errors.is_empty() {
        let _ = write!(stderr, "{}", format_scan_errors(errors));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EXIT_INVALID_PATH;
    use crate::error::EXIT_USAGE;
    use std::fs;
    use std::io;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn exec_os(args: Vec<OsString>) -> (ExitCode, String, String) {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(args, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    fn exec(args: &[&str]) -> (ExitCode, String, String) {
        exec_os(args.iter().map(OsString::from).collect())
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before UNIX_EPOCH")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "disksage-cli-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("failed to create temp test directory");
        dir
    }

    #[test]
    fn help_and_version_succeed() {
        for flag in ["--help", "-h"] {
            let (code, out, err) = exec(&["disksage", flag]);
            assert_eq!(code, ExitCode::SUCCESS);
            assert!(out.contains("scan"));
            assert!(out.contains("analyze"));
            assert!(out.contains("largest"));
            assert!(err.is_empty());
        }

        for flag in ["--version", "-V"] {
            let (code, out, err) = exec(&["disksage", flag]);
            assert_eq!(code, ExitCode::SUCCESS);
            assert_eq!(
                out.trim(),
                format!("disksage {}", env!("CARGO_PKG_VERSION"))
            );
            assert!(err.is_empty());
        }
    }

    #[test]
    fn scan_help_succeeds() {
        let (code, out, err) = exec(&["disksage", "scan", "--help"]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(out.contains("<PATH>"));
        assert!(out.contains("--si"));
        assert!(out.contains("--exclude"));
        assert!(out.contains("--quiet"));
        assert!(err.is_empty());
    }

    #[test]
    fn missing_and_invalid_arguments_exit_with_usage_code() {
        let (code, out, err) = exec(&["disksage"]);
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert!(out.is_empty());
        assert!(!err.is_empty());

        let (code, out, err) = exec(&["disksage", "scan"]);
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert!(out.is_empty());
        assert!(err.contains("<PATH>"));

        let (code, out, err) = exec(&["disksage", "--unknown"]);
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert!(out.is_empty());
        assert!(err.contains("--unknown"));

        let (code, out, err) = exec(&["disksage", "scan", "/tmp", "--extra"]);
        assert_eq!(code, ExitCode::from(EXIT_USAGE));
        assert!(out.is_empty());
        assert!(err.contains("--extra"));
    }

    #[test]
    fn scan_valid_directory_succeeds_with_binary_and_si_units() {
        let dir = unique_temp_dir("valid-scan");
        let dir_str = dir.to_str().expect("temp dir is UTF-8");

        let (code, out, err) = exec(&["disksage", "scan", dir_str]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(out.contains("binary (base-1024)"));
        assert!(out.contains("never-follow"));
        assert!(out.contains("duration:"));
        assert!(err.is_empty());

        let (code, out, err) = exec(&["disksage", "scan", dir_str, "--si"]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(out.contains("decimal (base-1000)"));
        assert!(err.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_missing_and_non_directory_paths_exit_with_invalid_path_code() {
        let dir = unique_temp_dir("invalid-targets");
        let missing = dir.join("missing");
        let file = dir.join("file.txt");
        fs::write(&file, b"data").expect("failed to write test file");

        let (code, out, err) = exec(&[
            "disksage",
            "scan",
            missing.to_str().expect("UTF-8 test path"),
        ]);
        assert_eq!(code, ExitCode::from(EXIT_INVALID_PATH));
        assert!(out.is_empty());
        assert!(err.contains("path does not exist"));

        let (code, out, err) = exec(&["disksage", "scan", file.to_str().expect("UTF-8 test path")]);
        assert_eq!(code, ExitCode::from(EXIT_INVALID_PATH));
        assert!(out.is_empty());
        assert!(err.contains("path is not a directory"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stdout_write_error_maps_to_failure_exit_code() {
        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let dir = unique_temp_dir("broken-pipe");
        let mut out = FailingWriter;
        let mut err = Vec::new();
        let code = run(
            [
                OsString::from("disksage"),
                OsString::from("scan"),
                dir.as_os_str().to_os_string(),
            ],
            &mut out,
            &mut err,
        );
        assert_eq!(code, ExitCode::FAILURE);
        assert!(String::from_utf8_lossy(&err).contains("write stdout failed"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tty_progress_writes_only_when_not_quiet() {
        let dir = unique_temp_dir("tty-progress");
        for i in 0..105 {
            fs::write(dir.join(format!("f_{i}.txt")), b"x").expect("write file");
        }
        let dir_arg = dir.as_os_str().to_os_string();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_tty(
            [
                OsString::from("disksage"),
                OsString::from("scan"),
                dir_arg.clone(),
            ],
            &mut out,
            &mut err,
            true,
        );
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(String::from_utf8_lossy(&err).contains("Scanning..."));

        let mut out_q = Vec::new();
        let mut err_q = Vec::new();
        let code_q = run_with_tty(
            [
                OsString::from("disksage"),
                OsString::from("scan"),
                dir_arg,
                OsString::from("--quiet"),
            ],
            &mut out_q,
            &mut err_q,
            true,
        );
        assert_eq!(code_q, ExitCode::SUCCESS);
        assert!(err_q.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_duplicates_cancellation_returns_exit_130_and_partial_report() {
        let dir = unique_temp_dir("cli-cancel");
        fs::write(dir.join("a.bin"), b"same-content").expect("write a");
        fs::write(dir.join("b.bin"), b"same-content").expect("write b");

        let cancel = AtomicBool::new(true);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_with_context(
            [
                OsString::from("disksage"),
                OsString::from("duplicates"),
                dir.as_os_str().to_os_string(),
            ],
            &mut out,
            &mut err,
            false,
            &cancel,
        );

        assert_eq!(code, ExitCode::from(crate::error::EXIT_CANCELLED));
        let stdout = String::from_utf8_lossy(&out);
        let stderr = String::from_utf8_lossy(&err);
        assert!(stdout.contains("Duplicates partial"));
        assert!(stderr.contains("hashing cancelled before completion"));
        assert!(stderr.contains("operation cancelled by interrupt signal"));

        let _ = fs::remove_dir_all(&dir);
    }
}
