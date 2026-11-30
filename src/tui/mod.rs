pub mod render;
pub mod state;
pub mod terminal;

use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{self, Event};

use crate::analyzer::{AnalysisOptions, analyze};
use crate::cleanup::{CleanupMode, execute_cleanup, trash::TrashStore};
use crate::domain::{MountPolicy, ScanOptions, UnitSystem, ValidatedPath};
use crate::duplicates::{ParallelConfig, find_duplicates_parallel_with_cancel};
use crate::error::AppError;
use crate::reports::compare::compare_reports;
use crate::reports::history::HistoryStore;
use crate::scanner::scan_with_progress_and_cancel;
use crate::tui::state::{ScanStatus, TuiAction, TuiAppState, TuiScanData};
use crate::tui::terminal::{TerminalGuard, restore_terminal_on_panic};

enum WorkerMessage {
    Progress(u64),
    Finished(Box<Result<TuiScanData, AppError>>),
}

struct ActiveScan {
    rx: Receiver<WorkerMessage>,
    cancel: Arc<AtomicBool>,
    started: Instant,
    handle: Option<thread::JoinHandle<()>>,
}

impl ActiveScan {
    fn cancel_and_join(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Launches the hybrid interactive TUI after verifying terminal interactivity and root path.
pub fn run_tui(
    initial_path: PathBuf,
    unit_system: UnitSystem,
    mount_policy: MountPolicy,
    excludes: Vec<OsString>,
    jobs: Option<usize>,
) -> Result<(), AppError> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(AppError::Io {
            operation: "launch TUI (interactive terminal required)",
            path: None,
            source: io::Error::new(
                io::ErrorKind::Unsupported,
                "stdin and stdout must be attached to a terminal",
            ),
        });
    }

    let validated = ValidatedPath::directory(&initial_path)?;

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal_on_panic();
        prev_hook(info);
    }));

    let mut guard = TerminalGuard::enter().map_err(|source| AppError::Io {
        operation: "initialize terminal",
        path: None,
        source,
    })?;

    let mut state = TuiAppState::new(
        validated.as_path().to_path_buf(),
        unit_system,
        mount_policy,
        excludes,
        jobs,
    );
    let mut active_scan = start_background_scan(&mut state);

    let loop_result = event_loop(&mut guard, &mut state, &mut active_scan);

    if let Some(mut scan) = active_scan {
        scan.cancel_and_join();
    }
    guard.restore();

    loop_result
}

fn event_loop(
    guard: &mut TerminalGuard,
    state: &mut TuiAppState,
    active_scan: &mut Option<ActiveScan>,
) -> Result<(), AppError> {
    loop {
        poll_background_scan(state, active_scan);

        guard
            .terminal_mut()
            .draw(|frame| render::draw(frame, state))
            .map_err(|source| AppError::Io {
                operation: "draw TUI frame",
                path: None,
                source,
            })?;

        let has_event = event::poll(Duration::from_millis(50)).map_err(|source| AppError::Io {
            operation: "poll terminal events",
            path: None,
            source,
        })?;

        if !has_event {
            continue;
        }

        match event::read().map_err(|source| AppError::Io {
            operation: "read terminal event",
            path: None,
            source,
        })? {
            Event::Key(key) => match state.handle_key(key) {
                TuiAction::Quit => return Ok(()),
                TuiAction::CancelScan => {
                    if let Some(scan) = active_scan.as_ref() {
                        scan.cancel.store(true, Ordering::SeqCst);
                    }
                }
                TuiAction::StartScan => {
                    if let Some(mut prev) = active_scan.take() {
                        prev.cancel_and_join();
                    }
                    *active_scan = start_background_scan(state);
                }
                TuiAction::RefreshHistory => refresh_history(state),
                TuiAction::CompareHistory { older_id, newer_id } => {
                    compare_history_entries(state, &older_id, &newer_id);
                }
                TuiAction::ExecuteCleanup => execute_tui_cleanup(state),
                TuiAction::None => {}
            },
            Event::Resize(_, _) => {}
            _ => {}
        }
    }
}

fn poll_background_scan(state: &mut TuiAppState, active_scan: &mut Option<ActiveScan>) {
    let Some(scan) = active_scan.as_mut() else {
        return;
    };

    loop {
        match scan.rx.try_recv() {
            Ok(WorkerMessage::Progress(entries)) => {
                state.status = ScanStatus::Scanning {
                    entries,
                    elapsed: scan.started.elapsed(),
                };
            }
            Ok(WorkerMessage::Finished(result)) => {
                if let Some(handle) = scan.handle.take() {
                    let _ = handle.join();
                }
                *active_scan = None;
                match *result {
                    Ok(data) => state.apply_scan_data(data),
                    Err(AppError::Cancelled) => {
                        state.status = ScanStatus::Cancelled;
                    }
                    Err(err) => {
                        state.status = ScanStatus::Failed(err.to_string());
                    }
                }
                return;
            }
            Err(TryRecvError::Empty) => {
                if let ScanStatus::Scanning { entries, .. } = state.status {
                    state.status = ScanStatus::Scanning {
                        entries,
                        elapsed: scan.started.elapsed(),
                    };
                }
                return;
            }
            Err(TryRecvError::Disconnected) => {
                *active_scan = None;
                state.status = ScanStatus::Failed("scan worker disconnected".to_owned());
                return;
            }
        }
    }
}

fn start_background_scan(state: &mut TuiAppState) -> Option<ActiveScan> {
    let validated = match ValidatedPath::directory(&state.path_input) {
        Ok(path) => path,
        Err(err) => {
            state.status = ScanStatus::Failed(err.to_string());
            return None;
        }
    };

    let options = ScanOptions::new(validated, state.unit_system)
        .with_mount_policy(state.mount_policy)
        .with_excludes(state.excludes.clone());
    let config = ParallelConfig::new(state.jobs);

    let (tx, rx) = mpsc::sync_channel(16);
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_worker = Arc::clone(&cancel);
    let started = Instant::now();

    state.status = ScanStatus::Scanning {
        entries: 0,
        elapsed: Duration::ZERO,
    };

    let handle = thread::spawn(move || {
        let mut last_sent = 0u64;
        let scan_res = scan_with_progress_and_cancel(
            &options,
            |count| {
                if count.saturating_sub(last_sent) >= 50 {
                    last_sent = count;
                    let _ = tx.try_send(WorkerMessage::Progress(count));
                }
            },
            &cancel_worker,
        );

        let outcome = match scan_res {
            Ok(scan) => {
                let analysis = analyze(&scan, AnalysisOptions::default());
                let duplicates =
                    find_duplicates_parallel_with_cancel(&scan, config, &cancel_worker);
                Ok(TuiScanData {
                    scan,
                    analysis,
                    duplicates,
                })
            }
            Err(err) => Err(err),
        };

        let _ = tx.send(WorkerMessage::Finished(Box::new(outcome)));
    });

    Some(ActiveScan {
        rx,
        cancel,
        started,
        handle: Some(handle),
    })
}

fn refresh_history(state: &mut TuiAppState) {
    match HistoryStore::open_default().and_then(|store| store.list()) {
        Ok(listing) => {
            state.history_records = listing.records;
            state.history_issues = listing.issues;
            state.history_selected = 0;
            state.history_error = None;
        }
        Err(err) => {
            state.history_error = Some(err.to_string());
        }
    }
}

fn compare_history_entries(state: &mut TuiAppState, older_id: &str, newer_id: &str) {
    let result = HistoryStore::open_default().and_then(|store| {
        let older = store.load(older_id)?;
        let newer = store.load(newer_id)?;
        compare_reports(&older, &newer)
    });
    match result {
        Ok(cmp) => {
            state.history_comparison = Some(cmp);
            state.history_error = None;
        }
        Err(err) => {
            state.history_error = Some(err.to_string());
        }
    }
}

fn execute_tui_cleanup(state: &mut TuiAppState) {
    let plan = state.selected_cleanup_plan();
    if plan.candidates.is_empty() {
        state.cleanup_error = Some("No cleanup candidates selected.".to_string());
        return;
    }

    let scope_root = state
        .data
        .as_ref()
        .map(|d| d.scan.root.clone())
        .unwrap_or_else(|| state.current_dir.clone());

    let store = match TrashStore::open_default() {
        Ok(store) => store,
        Err(err) => {
            state.cleanup_error = Some(err.to_string());
            return;
        }
    };

    let report = execute_cleanup(
        &plan,
        &scope_root,
        CleanupMode::Trash,
        Some(&store),
        &mut |done, total| {
            state.cleanup_in_progress = Some((done, total));
        },
    );
    state.apply_cleanup_report(report);
}
