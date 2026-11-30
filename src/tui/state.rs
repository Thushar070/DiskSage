use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;

use crate::analyzer::{AnalysisResult, DirectoryAggregate};
use crate::cleanup::{
    CleanupCandidate, CleanupMode, CleanupOutcomeStatus, CleanupPlan, CleanupReport,
    discover_duplicate_candidates,
};
use crate::domain::{ByteSize, MountPolicy, UnitSystem};
use crate::duplicates::{DuplicateReport, ParallelConfig};
use crate::format::{format_cleanup_plan, format_path_for_display};
use crate::reports::compare::ComparisonResult;
use crate::reports::history::{HistoryEntry, HistoryIssue};
use crate::scanner::{EntryKind, ScanCompleteness, ScanEntry, ScanResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Largest,
    Distribution,
    Duplicates,
    Errors,
    Config,
    History,
    Cleanup,
}

impl Tab {
    pub const ALL: [Tab; 8] = [
        Tab::Overview,
        Tab::Largest,
        Tab::Distribution,
        Tab::Duplicates,
        Tab::Errors,
        Tab::Config,
        Tab::History,
        Tab::Cleanup,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => "1:Overview",
            Self::Largest => "2:Largest",
            Self::Distribution => "3:Distribution",
            Self::Duplicates => "4:Duplicates",
            Self::Errors => "5:Errors",
            Self::Config => "6:Config",
            Self::History => "7:History",
            Self::Cleanup => "8:Cleanup",
        }
    }

    pub fn next(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        let idx = Self::ALL.iter().position(|&t| t == self).unwrap_or(0);
        Self::ALL[(idx + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    SizeDesc,
    NameAsc,
}

impl SortMode {
    pub fn toggle(self) -> Self {
        match self {
            Self::SizeDesc => Self::NameAsc,
            Self::NameAsc => Self::SizeDesc,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SizeDesc => "size desc",
            Self::NameAsc => "name asc",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    Idle,
    Scanning { entries: u64, elapsed: Duration },
    Complete,
    Partial,
    Failed(String),
    Cancelled,
}

impl ScanStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Idle => "IDLE",
            Self::Scanning { .. } => "SCANNING",
            Self::Complete => "COMPLETE",
            Self::Partial => "PARTIAL",
            Self::Failed(_) => "FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeChild {
    pub path: PathBuf,
    pub display_name: String,
    pub kind: EntryKind,
    pub unique_size: ByteSize,
    pub apparent_size: ByteSize,
    pub file_count: u64,
    pub dir_count: u64,
    pub completeness: ScanCompleteness,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreemapTile {
    pub rect: Rect,
    pub label: String,
    pub size: ByteSize,
    pub is_dir: bool,
    pub selected: bool,
}

/// Complete outcome produced by a background scan/analysis/duplicate run.
#[derive(Debug)]
pub struct TuiScanData {
    pub scan: ScanResult,
    pub analysis: AnalysisResult,
    pub duplicates: DuplicateReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Filter,
    EditPath,
}

/// A cleanup candidate paired with its TUI selection checkbox state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiCleanupItem {
    pub candidate: CleanupCandidate,
    pub selected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiAction {
    None,
    Quit,
    StartScan,
    CancelScan,
    RefreshHistory,
    CompareHistory { older_id: String, newer_id: String },
    ExecuteCleanup,
}

/// Pure application state for the hybrid TUI.
pub struct TuiAppState {
    pub tab: Tab,
    pub input_mode: InputMode,
    pub show_help: bool,
    pub status: ScanStatus,
    pub path_input: String,
    pub unit_system: UnitSystem,
    pub mount_policy: MountPolicy,
    pub excludes: Vec<OsString>,
    pub jobs: usize,
    pub sort_mode: SortMode,
    pub filter_query: String,
    pub current_dir: PathBuf,
    pub tree_selected: usize,
    pub list_scroll: usize,
    pub data: Option<TuiScanData>,
    pub history_records: Vec<HistoryEntry>,
    pub history_issues: Vec<HistoryIssue>,
    pub history_selected: usize,
    pub history_baseline_id: Option<String>,
    pub history_comparison: Option<ComparisonResult>,
    pub history_error: Option<String>,
    pub cleanup_items: Vec<TuiCleanupItem>,
    pub cleanup_cursor: usize,
    pub cleanup_confirm_modal: bool,
    pub cleanup_dry_run_preview: Option<String>,
    pub cleanup_report: Option<CleanupReport>,
    pub cleanup_error: Option<String>,
    pub cleanup_in_progress: Option<(usize, usize)>,
    children_index: HashMap<PathBuf, Vec<TreeChild>>,
}

impl TuiAppState {
    pub fn new(
        initial_path: PathBuf,
        unit_system: UnitSystem,
        mount_policy: MountPolicy,
        excludes: Vec<OsString>,
        jobs: Option<usize>,
    ) -> Self {
        let default_jobs = jobs.unwrap_or_else(|| ParallelConfig::default().workers);
        let path_input = initial_path.to_string_lossy().into_owned();
        Self {
            tab: Tab::Overview,
            input_mode: InputMode::Normal,
            show_help: false,
            status: ScanStatus::Idle,
            path_input,
            unit_system,
            mount_policy,
            excludes,
            jobs: ParallelConfig::new(default_jobs).workers,
            sort_mode: SortMode::SizeDesc,
            filter_query: String::new(),
            current_dir: initial_path,
            tree_selected: 0,
            list_scroll: 0,
            data: None,
            history_records: Vec::new(),
            history_issues: Vec::new(),
            history_selected: 0,
            history_baseline_id: None,
            history_comparison: None,
            history_error: None,
            cleanup_items: Vec::new(),
            cleanup_cursor: 0,
            cleanup_confirm_modal: false,
            cleanup_dry_run_preview: None,
            cleanup_report: None,
            cleanup_error: None,
            cleanup_in_progress: None,
            children_index: HashMap::new(),
        }
    }

    pub fn apply_scan_data(&mut self, data: TuiScanData) {
        self.current_dir = data.scan.root.clone();
        self.tree_selected = 0;
        self.list_scroll = 0;
        self.status = if data.duplicates.cancelled {
            ScanStatus::Cancelled
        } else if data.analysis.completeness == ScanCompleteness::Partial
            || data.duplicates.completeness == ScanCompleteness::Partial
        {
            ScanStatus::Partial
        } else {
            ScanStatus::Complete
        };
        self.children_index = build_children_index(&data.scan.entries, &data.analysis.directories);
        let plan = discover_duplicate_candidates(&data.scan, &data.duplicates, &data.scan.root);
        self.cleanup_items = plan
            .candidates
            .into_iter()
            .map(|candidate| TuiCleanupItem {
                candidate,
                selected: false,
            })
            .collect();
        self.cleanup_cursor = 0;
        self.cleanup_confirm_modal = false;
        self.cleanup_dry_run_preview = None;
        self.cleanup_report = None;
        self.cleanup_error = None;
        self.cleanup_in_progress = None;
        self.data = Some(data);
    }

    pub fn selected_cleanup_plan(&self) -> CleanupPlan {
        let mut plan = CleanupPlan::default();
        for item in &self.cleanup_items {
            if item.selected {
                plan.candidates.push(item.candidate.clone());
            }
        }
        plan.recompute_totals();
        plan
    }

    pub fn apply_cleanup_report(&mut self, report: CleanupReport) {
        let succeeded_paths: std::collections::HashSet<PathBuf> = report
            .results
            .iter()
            .filter(|r| r.status == CleanupOutcomeStatus::Succeeded)
            .map(|r| r.path.clone())
            .collect();
        self.cleanup_items
            .retain(|item| !succeeded_paths.contains(&item.candidate.path));
        if self.cleanup_cursor >= self.cleanup_items.len() {
            self.cleanup_cursor = self.cleanup_items.len().saturating_sub(1);
        }
        self.cleanup_confirm_modal = false;
        self.cleanup_in_progress = None;
        self.cleanup_dry_run_preview = None;
        self.cleanup_error = None;
        self.cleanup_report = Some(report);
    }

    pub fn visible_children(&self) -> Vec<&TreeChild> {
        let Some(children) = self.children_index.get(&self.current_dir) else {
            return Vec::new();
        };
        let query = self.filter_query.to_ascii_lowercase();
        let mut filtered: Vec<&TreeChild> = children
            .iter()
            .filter(|c| query.is_empty() || c.display_name.to_ascii_lowercase().contains(&query))
            .collect();

        match self.sort_mode {
            SortMode::SizeDesc => filtered.sort_by(|a, b| {
                b.unique_size
                    .cmp(&a.unique_size)
                    .then_with(|| a.display_name.cmp(&b.display_name))
            }),
            SortMode::NameAsc => filtered.sort_by(|a, b| a.display_name.cmp(&b.display_name)),
        }
        filtered
    }

    pub fn selected_child(&self) -> Option<&TreeChild> {
        let children = self.visible_children();
        children.get(self.tree_selected).copied()
    }

    pub fn treemap_tiles(&self, area: Rect) -> Vec<TreemapTile> {
        let children = self.visible_children();
        if children.is_empty() || area.width < 4 || area.height < 2 {
            return Vec::new();
        }
        let items: Vec<(String, ByteSize, bool, bool)> = children
            .iter()
            .enumerate()
            .filter(|(_, c)| c.unique_size.as_u64() > 0)
            .take(12)
            .map(|(idx, c)| {
                (
                    c.display_name.clone(),
                    c.unique_size,
                    c.kind == EntryKind::Directory,
                    idx == self.tree_selected,
                )
            })
            .collect();
        compute_treemap_tiles(&items, area)
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> TuiAction {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return if matches!(self.status, ScanStatus::Scanning { .. }) {
                TuiAction::CancelScan
            } else {
                TuiAction::Quit
            };
        }

        if self.show_help {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?' | 'q')) {
                self.show_help = false;
            }
            return TuiAction::None;
        }

        if self.cleanup_confirm_modal {
            return match key.code {
                KeyCode::Char('y' | 'Y') => {
                    self.cleanup_confirm_modal = false;
                    TuiAction::ExecuteCleanup
                }
                KeyCode::Char('n' | 'N' | 'q') | KeyCode::Esc => {
                    self.cleanup_confirm_modal = false;
                    TuiAction::None
                }
                _ => TuiAction::None,
            };
        }

        match self.input_mode {
            InputMode::Filter => self.handle_filter_key(key),
            InputMode::EditPath => self.handle_edit_path_key(key),
            InputMode::Normal => self.handle_normal_key(key),
        }
    }

    fn handle_filter_key(&mut self, key: KeyEvent) -> TuiAction {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                self.input_mode = InputMode::Normal;
            }
            KeyCode::Backspace => {
                self.filter_query.pop();
                self.tree_selected = 0;
            }
            KeyCode::Char(c) if !c.is_control() => {
                self.filter_query.push(c);
                self.tree_selected = 0;
            }
            _ => {}
        }
        TuiAction::None
    }

    fn handle_edit_path_key(&mut self, key: KeyEvent) -> TuiAction {
        match key.code {
            KeyCode::Esc => {
                self.input_mode = InputMode::Normal;
            }
            KeyCode::Enter => {
                self.input_mode = InputMode::Normal;
                return TuiAction::StartScan;
            }
            KeyCode::Backspace => {
                self.path_input.pop();
            }
            KeyCode::Char(c) if !c.is_control() => {
                self.path_input.push(c);
            }
            _ => {}
        }
        TuiAction::None
    }

    fn handle_normal_key(&mut self, key: KeyEvent) -> TuiAction {
        match key.code {
            KeyCode::Char('q') => TuiAction::Quit,
            KeyCode::Esc => {
                if !self.filter_query.is_empty() {
                    self.filter_query.clear();
                    self.tree_selected = 0;
                    TuiAction::None
                } else {
                    TuiAction::Quit
                }
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                TuiAction::None
            }
            KeyCode::Char('1') => self.switch_tab(Tab::Overview),
            KeyCode::Char('2') => self.switch_tab(Tab::Largest),
            KeyCode::Char('3') => self.switch_tab(Tab::Distribution),
            KeyCode::Char('4') => self.switch_tab(Tab::Duplicates),
            KeyCode::Char('5') => self.switch_tab(Tab::Errors),
            KeyCode::Char('6') => self.switch_tab(Tab::Config),
            KeyCode::Char('7') => self.switch_tab(Tab::History),
            KeyCode::Char('8') => self.switch_tab(Tab::Cleanup),
            KeyCode::Tab => self.switch_tab(self.tab.next()),
            KeyCode::BackTab => self.switch_tab(self.tab.prev()),
            KeyCode::Char('c') if matches!(self.status, ScanStatus::Scanning { .. }) => {
                TuiAction::CancelScan
            }
            KeyCode::Char(' ') if self.tab == Tab::Cleanup => {
                if let Some(item) = self.cleanup_items.get_mut(self.cleanup_cursor) {
                    item.selected = !item.selected;
                    self.cleanup_dry_run_preview = None;
                    self.cleanup_error = None;
                }
                TuiAction::None
            }
            KeyCode::Char('a') if self.tab == Tab::Cleanup => {
                let any_unselected = self.cleanup_items.iter().any(|i| !i.selected);
                for item in &mut self.cleanup_items {
                    item.selected = any_unselected;
                }
                self.cleanup_dry_run_preview = None;
                self.cleanup_error = None;
                TuiAction::None
            }
            KeyCode::Char('d') if self.tab == Tab::Cleanup => {
                let plan = self.selected_cleanup_plan();
                self.cleanup_dry_run_preview = Some(format_cleanup_plan(
                    &plan,
                    CleanupMode::DryRun,
                    self.unit_system,
                ));
                self.cleanup_error = None;
                TuiAction::None
            }
            KeyCode::Char('x') if self.tab == Tab::Cleanup => {
                if self.cleanup_items.iter().any(|i| i.selected) {
                    self.cleanup_error = None;
                    self.cleanup_confirm_modal = true;
                } else {
                    self.cleanup_error =
                        Some("No cleanup candidates selected (press Space to select)".to_string());
                }
                TuiAction::None
            }
            KeyCode::Char('r') if self.tab == Tab::History => TuiAction::RefreshHistory,
            KeyCode::Char(' ') if self.tab == Tab::History => {
                if let Some(rec) = self.history_records.get(self.history_selected) {
                    self.history_baseline_id = Some(rec.id.clone());
                }
                TuiAction::None
            }
            KeyCode::Enter if self.tab == Tab::History => {
                if let (Some(base), Some(target)) = (
                    &self.history_baseline_id,
                    self.history_records.get(self.history_selected),
                ) {
                    return TuiAction::CompareHistory {
                        older_id: base.clone(),
                        newer_id: target.id.clone(),
                    };
                }
                TuiAction::None
            }
            KeyCode::Char('r' | 's') => TuiAction::StartScan,
            KeyCode::Char('/') if self.tab == Tab::Overview => {
                self.input_mode = InputMode::Filter;
                TuiAction::None
            }
            KeyCode::Char('o') if self.tab == Tab::Overview => {
                self.sort_mode = self.sort_mode.toggle();
                self.tree_selected = 0;
                TuiAction::None
            }
            KeyCode::Char('u') => {
                self.unit_system = match self.unit_system {
                    UnitSystem::Binary => UnitSystem::Decimal,
                    UnitSystem::Decimal => UnitSystem::Binary,
                };
                TuiAction::None
            }
            KeyCode::Char('m') if self.tab == Tab::Config => {
                self.mount_policy = match self.mount_policy {
                    MountPolicy::StayOnFilesystem => MountPolicy::CrossFilesystems,
                    MountPolicy::CrossFilesystems => MountPolicy::StayOnFilesystem,
                };
                TuiAction::None
            }
            KeyCode::Char('e') if self.tab == Tab::Config => {
                self.input_mode = InputMode::EditPath;
                TuiAction::None
            }
            KeyCode::Char('+') if self.tab == Tab::Config => {
                self.jobs = ParallelConfig::new(self.jobs + 1).workers;
                TuiAction::None
            }
            KeyCode::Char('-') if self.tab == Tab::Config => {
                self.jobs = ParallelConfig::new(self.jobs.saturating_sub(1)).workers;
                TuiAction::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.move_selection_down();
                TuiAction::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.move_selection_up();
                TuiAction::None
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') if self.tab == Tab::Overview => {
                self.enter_selected_dir();
                TuiAction::None
            }
            KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h')
                if self.tab == Tab::Overview =>
            {
                self.leave_current_dir();
                TuiAction::None
            }
            _ => TuiAction::None,
        }
    }

    fn switch_tab(&mut self, tab: Tab) -> TuiAction {
        self.tab = tab;
        self.list_scroll = 0;
        if tab == Tab::History && self.history_records.is_empty() && self.history_error.is_none() {
            TuiAction::RefreshHistory
        } else {
            TuiAction::None
        }
    }

    fn move_selection_down(&mut self) {
        if self.tab == Tab::Overview {
            let len = self.visible_children().len();
            if len > 0 && self.tree_selected + 1 < len {
                self.tree_selected += 1;
            }
        } else if self.tab == Tab::History {
            let len = self.history_records.len();
            if len > 0 && self.history_selected + 1 < len {
                self.history_selected += 1;
            }
        } else if self.tab == Tab::Cleanup {
            let len = self.cleanup_items.len();
            if len > 0 && self.cleanup_cursor + 1 < len {
                self.cleanup_cursor += 1;
            }
        } else {
            self.list_scroll = self.list_scroll.saturating_add(1);
        }
    }

    fn move_selection_up(&mut self) {
        if self.tab == Tab::Overview {
            self.tree_selected = self.tree_selected.saturating_sub(1);
        } else if self.tab == Tab::History {
            self.history_selected = self.history_selected.saturating_sub(1);
        } else if self.tab == Tab::Cleanup {
            self.cleanup_cursor = self.cleanup_cursor.saturating_sub(1);
        } else {
            self.list_scroll = self.list_scroll.saturating_sub(1);
        }
    }

    fn enter_selected_dir(&mut self) {
        if let Some(child) = self.selected_child() {
            if child.kind == EntryKind::Directory {
                self.current_dir = child.path.clone();
                self.tree_selected = 0;
                self.filter_query.clear();
            }
        }
    }

    fn leave_current_dir(&mut self) {
        let Some(data) = &self.data else {
            return;
        };
        if self.current_dir == data.scan.root {
            return;
        }
        if let Some(parent) = self.current_dir.parent() {
            self.current_dir = parent.to_path_buf();
            self.tree_selected = 0;
            self.filter_query.clear();
        }
    }
}

fn build_children_index(
    entries: &[ScanEntry],
    directories: &[DirectoryAggregate],
) -> HashMap<PathBuf, Vec<TreeChild>> {
    let dir_map: HashMap<&Path, &DirectoryAggregate> =
        directories.iter().map(|d| (d.path.as_path(), d)).collect();
    let mut index: HashMap<PathBuf, Vec<TreeChild>> = HashMap::new();

    for entry in entries {
        let Some(parent) = entry.path.parent() else {
            continue;
        };
        let name = entry
            .path
            .file_name()
            .map(|n| format_path_for_display(Path::new(n)))
            .unwrap_or_else(|| format_path_for_display(&entry.path));

        let (unique_size, apparent_size, file_count, dir_count, completeness) =
            if entry.kind == EntryKind::Directory {
                match dir_map.get(entry.path.as_path()) {
                    Some(agg) => (
                        agg.unique_size.bytes,
                        agg.apparent_size.bytes,
                        agg.file_count,
                        agg.dir_count,
                        agg.completeness,
                    ),
                    None => (
                        ByteSize::ZERO,
                        ByteSize::ZERO,
                        0,
                        0,
                        ScanCompleteness::Complete,
                    ),
                }
            } else {
                (
                    entry.logical_size,
                    entry.logical_size,
                    u64::from(entry.kind == EntryKind::RegularFile),
                    0,
                    ScanCompleteness::Complete,
                )
            };

        index
            .entry(parent.to_path_buf())
            .or_default()
            .push(TreeChild {
                path: entry.path.clone(),
                display_name: name,
                kind: entry.kind,
                unique_size,
                apparent_size,
                file_count,
                dir_count,
                completeness,
            });
    }

    index
}

fn compute_treemap_tiles(items: &[(String, ByteSize, bool, bool)], area: Rect) -> Vec<TreemapTile> {
    let mut tiles = Vec::new();
    let total: u128 = items.iter().map(|(_, s, _, _)| s.as_u64() as u128).sum();
    if total == 0 {
        return tiles;
    }

    let mut remaining_rect = area;
    let mut remaining_total = total;

    for (idx, (label, size, is_dir, selected)) in items.iter().enumerate() {
        if remaining_rect.width == 0 || remaining_rect.height == 0 {
            break;
        }
        let val = size.as_u64() as u128;
        if idx + 1 == items.len() || remaining_total == 0 {
            tiles.push(TreemapTile {
                rect: remaining_rect,
                label: label.clone(),
                size: *size,
                is_dir: *is_dir,
                selected: *selected,
            });
            break;
        }

        let split_horizontally = remaining_rect.width >= remaining_rect.height;
        if split_horizontally {
            let w = ((remaining_rect.width as u128 * val) / remaining_total).max(1) as u16;
            let w = w.min(remaining_rect.width);
            let tile_rect = Rect::new(remaining_rect.x, remaining_rect.y, w, remaining_rect.height);
            tiles.push(TreemapTile {
                rect: tile_rect,
                label: label.clone(),
                size: *size,
                is_dir: *is_dir,
                selected: *selected,
            });
            remaining_rect.x = remaining_rect.x.saturating_add(w);
            remaining_rect.width = remaining_rect.width.saturating_sub(w);
        } else {
            let h = ((remaining_rect.height as u128 * val) / remaining_total).max(1) as u16;
            let h = h.min(remaining_rect.height);
            let tile_rect = Rect::new(remaining_rect.x, remaining_rect.y, remaining_rect.width, h);
            tiles.push(TreemapTile {
                rect: tile_rect,
                label: label.clone(),
                size: *size,
                is_dir: *is_dir,
                selected: *selected,
            });
            remaining_rect.y = remaining_rect.y.saturating_add(h);
            remaining_rect.height = remaining_rect.height.saturating_sub(h);
        }

        remaining_total = remaining_total.saturating_sub(val);
    }

    tiles
}
