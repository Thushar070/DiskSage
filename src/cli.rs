use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};

use crate::domain::{MountPolicy, ScanOptions, UnitSystem, ValidatedPath};
use crate::error::AppError;
use crate::format::{format_scan_errors, format_scan_summary};
use crate::scanner;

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
    /// Validate a target directory and prepare scan options.
    Scan(ScanArgs),
}

/// Arguments for the `scan` subcommand.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Directory path to inspect.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,

    /// Format byte sizes using decimal (base-1000) units instead of binary (base-1024).
    #[arg(long)]
    pub si: bool,

    /// Allow descending into subdirectories on different filesystems.
    #[arg(long)]
    pub cross_filesystems: bool,
}

/// Parses CLI arguments, dispatches the command, and maps errors to exit codes.
pub fn run<I>(args: I, stdout: &mut impl Write, stderr: &mut impl Write) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => return handle_clap_error(err, stdout, stderr),
    };

    match dispatch(cli, stdout, stderr) {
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

fn dispatch(cli: Cli, stdout: &mut impl Write, stderr: &mut impl Write) -> Result<(), AppError> {
    match cli.command {
        Commands::Scan(args) => {
            let root = ValidatedPath::directory(args.path)?;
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
            let options = ScanOptions::new(root, unit_system).with_mount_policy(mount_policy);
            let result = scanner::scan(&options)?;

            writeln!(stdout, "{}", format_scan_summary(&options, &result)).map_err(|source| {
                AppError::Io {
                    operation: "write stdout",
                    path: None,
                    source,
                }
            })?;

            if !result.errors.is_empty() {
                let _ = write!(stderr, "{}", format_scan_errors(&result.errors));
            }

            Ok(())
        }
    }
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
}
