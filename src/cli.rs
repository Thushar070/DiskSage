use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::analyzer::{self, AnalysisOptions};
use crate::cleanup::trash::TrashStore;
use crate::cleanup::{
    CleanupMode, CleanupPlan, build_explicit_candidates, discover_duplicate_candidates,
    execute_cleanup_with_cancel,
};
use crate::domain::{MountPolicy, ScanOptions, UnitSystem, ValidatedPath};
use crate::duplicates::{self, MAX_WORKERS_CAP, ParallelConfig};
use crate::error::AppError;
use crate::format::{
    format_analysis_summary, format_cleanup_plan, format_cleanup_report, format_comparison,
    format_duplicates_report, format_duration, format_history_listing, format_largest_summary,
    format_path_for_display, format_scan_errors, format_scan_summary, format_stored_report_summary,
};
use crate::reports::compare::compare_reports;
use crate::reports::csv_export::to_csv_bytes;
use crate::reports::history::HistoryStore;
use crate::reports::json::{read_json_report, to_json_bytes};
use crate::reports::{ReportFormat, ReportModel, write_report_atomically};
use crate::scanner;
use crate::tui;

/// Top-level CLI definition for DiskSage.
#[derive(Debug, Parser)]
#[command(
    name = "disksage",
    version,
    about = "A Linux-first disk-usage analyzer",
    propagate_version = true,
    after_help = "Examples:\n  disksage scan .\n  disksage analyze . --top 10 --exclude target\n  disksage duplicates . --jobs 4\n  disksage tui .\n  disksage clean . --duplicates"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Supported subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Traverse a target directory and report entry counts and completeness.
    #[command(after_help = "Example:\n  disksage scan . --exclude target --exclude .git")]
    Scan(ScanArgs),
    /// Analyze directory totals, largest entries, and extension distribution.
    #[command(after_help = "Example:\n  disksage analyze . --top 10 --si")]
    Analyze(AnalyzeArgs),
    /// List the largest files and directories under a target directory.
    #[command(after_help = "Example:\n  disksage largest . --top 20")]
    Largest(LargestArgs),
    /// Detect duplicate files by size pre-grouping and streaming BLAKE3 hashing.
    #[command(after_help = "Example:\n  disksage duplicates . --jobs 4 --exclude target")]
    Duplicates(DuplicatesArgs),
    /// Launch the hybrid interactive terminal user interface.
    #[command(after_help = "Example:\n  disksage tui . --exclude target")]
    Tui(TuiArgs),
    /// Export scan and analysis results as a JSON or CSV report.
    #[command(
        after_help = "Example:\n  disksage report . --format json --output report.json --save-history"
    )]
    Report(ReportArgs),
    /// List or inspect saved scan history records.
    #[command(after_help = "Example:\n  disksage history\n  disksage history --show <ID>")]
    History(HistoryArgs),
    /// Compare two saved JSON reports or history records.
    #[command(after_help = "Example:\n  disksage compare old.json new.json")]
    Compare(CompareArgs),
    /// Preview or safely clean up confirmed duplicates or explicitly selected files.
    #[command(
        after_help = "Examples:\n  disksage clean . --duplicates\n  disksage clean . --duplicates --execute --confirm"
    )]
    Clean(CleanArgs),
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

/// Output format for `disksage report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliReportFormat {
    Json,
    Csv,
}

/// Arguments for the `report` subcommand.
#[derive(Debug, Args)]
pub struct ReportArgs {
    #[command(flatten)]
    pub common: CommonScanArgs,

    /// Output format (`json` or `csv`).
    #[arg(long, value_enum)]
    pub format: CliReportFormat,

    /// Output file path.
    #[arg(short, long, value_name = "FILE")]
    pub output: PathBuf,

    /// Allow overwriting an existing output file.
    #[arg(long)]
    pub force: bool,

    /// Maximum number of largest files and directories to include.
    #[arg(long, default_value_t = 20, value_name = "COUNT")]
    pub top: usize,

    /// Include duplicate-file detection in the exported report.
    #[arg(long)]
    pub with_duplicates: bool,

    /// Also save the generated JSON report to scan history.
    #[arg(long)]
    pub save_history: bool,

    /// Custom history directory (defaults to XDG data location).
    #[arg(long, value_name = "DIR")]
    pub history_dir: Option<PathBuf>,
}

/// Arguments for the `history` subcommand.
#[derive(Debug, Args)]
pub struct HistoryArgs {
    /// Custom history directory (defaults to XDG data location).
    #[arg(long, value_name = "DIR")]
    pub history_dir: Option<PathBuf>,

    /// Show detailed summary for a specific history record ID.
    #[arg(long, value_name = "ID")]
    pub show: Option<String>,

    /// Format byte sizes using decimal (base-1000) units instead of binary (base-1024).
    #[arg(long)]
    pub si: bool,
}

/// Arguments for the `compare` subcommand.
#[derive(Debug, Args)]
pub struct CompareArgs {
    /// Older baseline report path or history record ID.
    #[arg(value_name = "REPORT_A")]
    pub report_a: String,

    /// Newer target report path or history record ID.
    #[arg(value_name = "REPORT_B")]
    pub report_b: String,

    /// Custom history directory (defaults to XDG data location).
    #[arg(long, value_name = "DIR")]
    pub history_dir: Option<PathBuf>,

    /// Format byte sizes using decimal (base-1000) units instead of binary (base-1024).
    #[arg(long)]
    pub si: bool,
}

/// Arguments for the `clean` subcommand.
#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Target root directory defining cleanup scope.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,

    /// Explicit file paths to include for cleanup (must reside inside PATH).
    #[arg(long = "target", value_name = "FILE")]
    pub targets: Vec<PathBuf>,

    /// Discover confirmed duplicate files under PATH (retaining one copy per group).
    #[arg(long)]
    pub duplicates: bool,

    /// Execute cleanup instead of running in dry-run preview mode.
    #[arg(long)]
    pub execute: bool,

    /// Non-interactive confirmation for moving targets to Trash.
    #[arg(long)]
    pub confirm: bool,

    /// Permanently delete files instead of moving them to Trash (irreversible).
    #[arg(long)]
    pub permanent: bool,

    /// Explicit non-interactive confirmation required alongside `--permanent --execute`.
    #[arg(long)]
    pub confirm_permanent: bool,

    /// Custom FreeDesktop Trash directory (defaults to XDG data Trash).
    #[arg(long, value_name = "DIR")]
    pub trash_dir: Option<PathBuf>,

    /// Format byte sizes using decimal (base-1000) units instead of binary (base-1024).
    #[arg(long)]
    pub si: bool,

    /// Allow traversal across filesystem mount points during duplicate discovery.
    #[arg(long)]
    pub cross_filesystems: bool,

    /// Exclude entries matching an exact file or directory name (repeatable).
    #[arg(long = "exclude", value_name = "NAME")]
    pub exclude: Vec<String>,

    /// Worker threads for parallel duplicate hashing (defaults to bounded CPU count).
    #[arg(long, value_name = "COUNT")]
    pub jobs: Option<u16>,

    /// Suppress non-error progress output.
    #[arg(long)]
    pub quiet: bool,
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
        Commands::Report(args) => dispatch_report(args, stdout, stderr, stderr_is_tty, cancel),
        Commands::History(args) => dispatch_history(args, stdout, stderr),
        Commands::Compare(args) => dispatch_compare(args, stdout),
        Commands::Clean(args) => dispatch_clean(args, stdout, stderr, stderr_is_tty, cancel),
    }
}

fn open_history_store(history_dir: Option<PathBuf>) -> Result<HistoryStore, AppError> {
    match history_dir {
        Some(dir) => Ok(HistoryStore::new(
            dir,
            crate::reports::history::DEFAULT_MAX_HISTORY_RECORDS,
        )),
        None => HistoryStore::open_default(),
    }
}

fn dispatch_report(
    args: ReportArgs,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    stderr_is_tty: bool,
    cancel: &AtomicBool,
) -> Result<(), AppError> {
    let options = build_scan_options(&args.common)?;
    let result = run_scan(&options, stderr, stderr_is_tty && !args.common.quiet)?;
    let analysis = analyzer::analyze(
        &result,
        AnalysisOptions {
            top_n: args.top,
            ..Default::default()
        },
    );
    let dup_report = if args.with_duplicates {
        Some(duplicates::find_duplicates_parallel_with_cancel(
            &result,
            ParallelConfig::default(),
            cancel,
        ))
    } else {
        None
    };

    if dup_report.as_ref().is_some_and(|d| d.cancelled) {
        return Err(AppError::Cancelled);
    }

    let model = ReportModel::from_results(&options, &result, &analysis, dup_report.as_ref());
    let format = match args.format {
        CliReportFormat::Json => ReportFormat::Json,
        CliReportFormat::Csv => ReportFormat::Csv,
    };
    let bytes = match format {
        ReportFormat::Json => to_json_bytes(&model)?,
        ReportFormat::Csv => to_csv_bytes(&model)?,
    };

    let written_path = write_report_atomically(&args.output, args.force, &bytes)?;
    let mut msg = format!(
        "Report written to {}",
        format_path_for_display(&written_path)
    );

    if args.save_history {
        let store = open_history_store(args.history_dir)?;
        let id = store.save(&model)?;
        msg.push_str(&format!(" (saved to history as {id})"));
    }

    write_output(stdout, stderr, &msg, &result.errors)
}

fn dispatch_history(
    args: HistoryArgs,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), AppError> {
    let store = open_history_store(args.history_dir)?;
    let unit_system = if args.si {
        UnitSystem::Decimal
    } else {
        UnitSystem::Binary
    };

    if let Some(id) = args.show {
        let report = store.load(&id)?;
        return write_output(
            stdout,
            stderr,
            &format_stored_report_summary(&report, unit_system),
            &[],
        );
    }

    let listing = store.list()?;
    writeln!(stdout, "{}", format_history_listing(&listing, unit_system)).map_err(|source| {
        AppError::Io {
            operation: "write stdout",
            path: None,
            source,
        }
    })?;
    for issue in &listing.issues {
        let _ = writeln!(
            stderr,
            "warning: history file '{}': {}",
            issue.file_name, issue.message
        );
    }
    Ok(())
}

fn dispatch_compare(args: CompareArgs, stdout: &mut impl Write) -> Result<(), AppError> {
    let store = if Path::new(&args.report_a).exists() && Path::new(&args.report_b).exists() {
        None
    } else {
        Some(open_history_store(args.history_dir)?)
    };

    let load = |spec: &str| -> Result<ReportModel, AppError> {
        let p = Path::new(spec);
        if p.exists() || spec.contains('/') || spec.ends_with(".json") {
            read_json_report(p)
        } else if let Some(s) = &store {
            s.load(spec)
        } else {
            read_json_report(p)
        }
    };

    let older = load(&args.report_a)?;
    let newer = load(&args.report_b)?;
    let cmp = compare_reports(&older, &newer)?;
    let unit_system = if args.si {
        UnitSystem::Decimal
    } else {
        UnitSystem::Binary
    };
    writeln!(stdout, "{}", format_comparison(&cmp, unit_system)).map_err(|source| AppError::Io {
        operation: "write stdout",
        path: None,
        source,
    })
}

fn dispatch_clean(
    args: CleanArgs,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    stderr_is_tty: bool,
    cancel: &AtomicBool,
) -> Result<(), AppError> {
    if args.targets.is_empty() && !args.duplicates {
        return Err(AppError::CliUsage(
            "specify --duplicates and/or at least one --target <FILE>".to_string(),
        ));
    }
    if args.confirm_permanent && !args.permanent {
        return Err(AppError::CliUsage(
            "--confirm-permanent requires --permanent".to_string(),
        ));
    }
    if args.permanent && args.trash_dir.is_some() {
        return Err(AppError::CliUsage(
            "--trash-dir cannot be combined with --permanent".to_string(),
        ));
    }

    if let Some(jobs) = args.jobs {
        if jobs == 0 || usize::from(jobs) > MAX_WORKERS_CAP {
            return Err(AppError::CliUsage(format!(
                "invalid --jobs value {jobs}: expected 1..={MAX_WORKERS_CAP}"
            )));
        }
    }

    let scope_root = ValidatedPath::directory(&args.path)?;
    let unit_system = if args.si {
        UnitSystem::Decimal
    } else {
        UnitSystem::Binary
    };

    if args.execute {
        let stdin_is_tty = std::io::stdin().is_terminal();
        if args.permanent && !args.confirm_permanent && !stdin_is_tty {
            return Err(AppError::CliUsage(
                "permanent deletion requires --confirm-permanent in non-interactive mode"
                    .to_string(),
            ));
        }
        if !args.permanent && !args.confirm && !stdin_is_tty {
            return Err(AppError::CliUsage(
                "cleanup execution requires --confirm in non-interactive mode".to_string(),
            ));
        }
    }

    let mut plan = CleanupPlan::default();
    let mut scan_result_opt = None;

    if args.duplicates {
        let mount_policy = if args.cross_filesystems {
            MountPolicy::CrossFilesystems
        } else {
            MountPolicy::StayOnFilesystem
        };
        let options = ScanOptions::new(scope_root.clone(), unit_system)
            .with_mount_policy(mount_policy)
            .with_excludes(args.exclude.iter().map(OsString::from).collect());
        let show_progress = stderr_is_tty && !args.quiet;
        let scan_result = run_scan(&options, stderr, show_progress)?;

        let parallel_config = match args.jobs {
            Some(j) => ParallelConfig::new(usize::from(j)),
            None => ParallelConfig::default(),
        };
        let dup_report =
            duplicates::find_duplicates_parallel_with_cancel(&scan_result, parallel_config, cancel);
        if dup_report.cancelled || cancel.load(Ordering::Relaxed) {
            return Err(AppError::Cancelled);
        }

        let dup_plan =
            discover_duplicate_candidates(&scan_result, &dup_report, scope_root.as_path());
        merge_cleanup_plans(&mut plan, dup_plan);
        scan_result_opt = Some(scan_result);
    }

    let scan_errors = scan_result_opt
        .as_ref()
        .map(|s| s.errors.as_slice())
        .unwrap_or(&[]);

    if !args.targets.is_empty() {
        let explicit_plan = build_explicit_candidates(&args.targets, scope_root.as_path());
        merge_cleanup_plans(&mut plan, explicit_plan);
    }

    let planned_mode = if !args.execute {
        CleanupMode::DryRun
    } else if args.permanent {
        CleanupMode::PermanentDelete
    } else {
        CleanupMode::Trash
    };

    if !args.execute {
        return write_output(
            stdout,
            stderr,
            &format_cleanup_plan(&plan, CleanupMode::DryRun, unit_system),
            scan_errors,
        );
    }

    if plan.candidates.is_empty() {
        write_output(
            stdout,
            stderr,
            &format_cleanup_plan(&plan, planned_mode, unit_system),
            scan_errors,
        )?;
        if !plan.rejected.is_empty() {
            return Err(AppError::CliUsage(
                "no valid cleanup targets remained after safety validation".to_string(),
            ));
        }
        return Ok(());
    }

    let confirmed = if planned_mode == CleanupMode::PermanentDelete {
        args.confirm_permanent
            || prompt_confirmation(
                stdout,
                &plan,
                planned_mode,
                unit_system,
                "DELETE PERMANENTLY",
                cancel,
            )?
    } else {
        args.confirm
            || prompt_confirmation(stdout, &plan, planned_mode, unit_system, "yes", cancel)?
    };

    if !confirmed {
        writeln!(stdout, "Cleanup aborted by user.").map_err(|source| AppError::Io {
            operation: "write stdout",
            path: None,
            source,
        })?;
        return Ok(());
    }

    let trash_store = if planned_mode == CleanupMode::Trash {
        Some(match args.trash_dir {
            Some(dir) => TrashStore::new(dir),
            None => TrashStore::open_default()?,
        })
    } else {
        None
    };

    let report = execute_cleanup_with_cancel(
        &plan,
        scope_root.as_path(),
        planned_mode,
        trash_store.as_ref(),
        cancel,
        &mut |_done, _total| {},
    );

    write_output(
        stdout,
        stderr,
        &format_cleanup_report(&report, unit_system),
        scan_errors,
    )?;

    if report.cancelled {
        return Err(AppError::Cancelled);
    }

    if report.failed_count > 0 {
        return Err(AppError::Io {
            operation: "cleanup",
            path: None,
            source: std::io::Error::other(format!(
                "{} cleanup item(s) failed",
                report.failed_count
            )),
        });
    }

    Ok(())
}

fn merge_cleanup_plans(target: &mut CleanupPlan, other: CleanupPlan) {
    let mut existing: HashSet<PathBuf> = target.candidates.iter().map(|c| c.path.clone()).collect();
    for candidate in other.candidates {
        if existing.insert(candidate.path.clone()) {
            target.candidates.push(candidate);
        }
    }
    target.rejected.extend(other.rejected);
    target.recompute_totals();
}

fn prompt_confirmation(
    stdout: &mut impl Write,
    plan: &CleanupPlan,
    mode: CleanupMode,
    unit_system: UnitSystem,
    expected_token: &str,
    cancel: &AtomicBool,
) -> Result<bool, AppError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(AppError::Cancelled);
    }

    writeln!(stdout, "{}", format_cleanup_plan(plan, mode, unit_system)).map_err(|source| {
        AppError::Io {
            operation: "write stdout",
            path: None,
            source,
        }
    })?;
    write!(
        stdout,
        "Type '{expected_token}' to proceed with {}: ",
        mode.label()
    )
    .map_err(|source| AppError::Io {
        operation: "write stdout",
        path: None,
        source,
    })?;
    stdout.flush().map_err(|source| AppError::Io {
        operation: "flush stdout",
        path: None,
        source,
    })?;

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let res = std::io::stdin().read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });

    let line = loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(AppError::Cancelled);
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(res) => {
                break res.map_err(|source| AppError::Io {
                    operation: "read stdin",
                    path: None,
                    source,
                })?;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(AppError::Cancelled);
            }
        }
    };

    if cancel.load(Ordering::Relaxed) {
        return Err(AppError::Cancelled);
    }
    Ok(line.trim() == expected_token)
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
