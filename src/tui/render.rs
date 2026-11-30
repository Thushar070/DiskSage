use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};

use crate::format::{
    format_byte_size, format_duration, format_path_for_display, format_signed_bytes_delta,
    format_size_total,
};
use crate::scanner::EntryKind;
use crate::tui::state::{InputMode, ScanStatus, Tab, TuiAppState};

/// Pure rendering entry point; never initiates scans or mutates persistent state.
pub fn draw(frame: &mut Frame, state: &TuiAppState) {
    let area = frame.area();
    if area.width < 20 || area.height < 6 {
        let msg = Paragraph::new("Terminal too small (min 20x6)").wrap(Wrap { trim: true });
        frame.render_widget(msg, area);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(frame, chunks[0], state);
    render_tabs(frame, chunks[1], state);

    match state.tab {
        Tab::Overview => render_overview(frame, chunks[2], state),
        Tab::Largest => render_largest(frame, chunks[2], state),
        Tab::Distribution => render_distribution(frame, chunks[2], state),
        Tab::Duplicates => render_duplicates(frame, chunks[2], state),
        Tab::Errors => render_errors(frame, chunks[2], state),
        Tab::Config => render_config(frame, chunks[2], state),
        Tab::History => render_history(frame, chunks[2], state),
        Tab::Cleanup => render_cleanup(frame, chunks[2], state),
    }

    render_footer(frame, chunks[3], state);

    if state.show_help {
        render_help_popup(frame, area);
    } else if state.cleanup_confirm_modal {
        render_cleanup_confirm_popup(frame, area, state);
    }
}

fn render_header(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let status_color = match state.status {
        ScanStatus::Complete => Color::Green,
        ScanStatus::Partial | ScanStatus::Cancelled => Color::Yellow,
        ScanStatus::Failed(_) => Color::Red,
        ScanStatus::Scanning { .. } => Color::Cyan,
        ScanStatus::Idle => Color::Gray,
    };

    let summary_text = match (&state.status, &state.data) {
        (ScanStatus::Scanning { entries, elapsed }, _) => {
            format!(" | {} entries ({})", entries, format_duration(*elapsed))
        }
        (ScanStatus::Failed(msg), _) => format!(" | {msg}"),
        (_, Some(data)) => format!(
            " | unique: {} | files: {} | dirs: {} | errors: {} | {}",
            format_size_total(data.analysis.total_unique_size, state.unit_system),
            data.analysis.total_files,
            data.analysis.total_directories,
            data.scan.stats.errors + data.duplicates.errors.len() as u64,
            format_duration(data.scan.duration),
        ),
        (_, None) => String::from(" | press 's' to scan"),
    };

    let line = Line::from(vec![
        Span::styled(
            format!(" [{}] ", state.status.label()),
            Style::default()
                .fg(status_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "root: {}",
            format_path_for_display(&state.current_dir)
        )),
        Span::raw(summary_text),
    ]);

    let header = Paragraph::new(line)
        .block(Block::default().borders(Borders::ALL).title("DiskSage"))
        .wrap(Wrap { trim: true });
    frame.render_widget(header, area);
}

fn compact_tab_label(tab: Tab) -> &'static str {
    match tab {
        Tab::Overview => "1:Over",
        Tab::Largest => "2:Large",
        Tab::Distribution => "3:Dist",
        Tab::Duplicates => "4:Dup",
        Tab::Errors => "5:Err",
        Tab::Config => "6:Cfg",
        Tab::History => "7:Hist",
        Tab::Cleanup => "8:Clean",
    }
}

fn render_tabs(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let compact = area.width < 105;
    let mut spans = Vec::new();
    for tab in Tab::ALL {
        let active = tab == state.tab;
        let style = if active {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        let label = if compact {
            compact_tab_label(tab)
        } else {
            tab.label()
        };
        let marker = if active { "*" } else { "" };
        spans.push(Span::styled(format!("{marker}{label}"), style));
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_overview(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let cols = if area.width >= 70 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area)
    };

    render_directory_tree(frame, cols[0], state);

    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(cols[1]);

    render_treemap(frame, right_rows[0], state);
    render_details_and_dist(frame, right_rows[1], state);
}

fn render_directory_tree(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let children = state.visible_children();
    let title = if state.filter_query.is_empty() {
        format!(
            "Directory ({} items, sort: {})",
            children.len(),
            state.sort_mode.label()
        )
    } else {
        format!(
            "Directory ({} items, filter: '{}')",
            children.len(),
            state.filter_query
        )
    };

    if children.is_empty() {
        let msg = if state.data.is_none() {
            "No scan results yet. Press 's' to start."
        } else {
            "Empty directory or no matching items."
        };
        let empty = Paragraph::new(msg)
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }

    let inner_height = area.height.saturating_sub(2) as usize;
    let offset = if inner_height > 0 && state.tree_selected >= inner_height {
        state.tree_selected + 1 - inner_height
    } else {
        0
    };

    let items: Vec<ListItem> = children
        .iter()
        .enumerate()
        .skip(offset)
        .take(inner_height.max(1))
        .map(|(idx, child)| {
            let selected = idx == state.tree_selected;
            let marker = if selected { "> " } else { "  " };
            let tag = match child.kind {
                EntryKind::Directory => "[DIR]",
                EntryKind::RegularFile => "[FIL]",
                EntryKind::Symlink => "[SYM]",
                EntryKind::BrokenSymlink => "[BRK]",
                EntryKind::Other => "[OTH]",
            };
            let size = format_byte_size(child.unique_size, state.unit_system);
            let line = format!("{marker}{tag} {:>10}  {}", size, child.display_name);
            let style = if selected {
                Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
            } else {
                Style::default()
            };
            ListItem::new(line).style(style)
        })
        .collect();

    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(list, area);
}

fn render_treemap(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title("Treemap: direct children (by unique logical size)");
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let tiles = state.treemap_tiles(inner);
    if tiles.is_empty() {
        let msg = Paragraph::new("No non-zero entries in current directory.");
        frame.render_widget(msg, inner);
        return;
    }

    for tile in tiles {
        let border_style = if tile.selected {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else if tile.is_dir {
            Style::default().fg(Color::Cyan)
        } else {
            Style::default().fg(Color::Green)
        };
        let label = format!(
            "{} ({})",
            tile.label,
            format_byte_size(tile.size, state.unit_system)
        );
        let tile_widget = Paragraph::new(label)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(border_style),
            )
            .wrap(Wrap { trim: true });
        frame.render_widget(tile_widget, tile.rect);
    }
}

fn render_details_and_dist(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let mut lines = Vec::new();
    if let Some(child) = state.selected_child() {
        lines.push(Line::from(format!(
            "Selected: {} ({})",
            child.display_name,
            child.kind.as_str()
        )));
        lines.push(Line::from(format!(
            "  unique: {} | apparent: {} | files: {} | dirs: {}",
            format_byte_size(child.unique_size, state.unit_system),
            format_byte_size(child.apparent_size, state.unit_system),
            child.file_count,
            child.dir_count,
        )));
        lines.push(Line::from(format!(
            "  status: {}",
            child.completeness.as_str()
        )));
    } else {
        lines.push(Line::from("No item selected."));
    }

    if let Some(data) = &state.data {
        lines.push(Line::from("Top extensions:"));
        for ext in data.analysis.distribution.iter().take(3) {
            lines.push(Line::from(format!(
                "  {} ({} files, {})",
                ext.category,
                ext.file_count,
                format_size_total(ext.unique_size, state.unit_system),
            )));
        }
    }

    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Details & Distribution"),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn render_largest(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let mut lines = Vec::new();
    if let Some(data) = &state.data {
        lines.push(Line::styled(
            "Largest Files:",
            Style::default().add_modifier(Modifier::BOLD),
        ));
        if data.analysis.largest_files.is_empty() {
            lines.push(Line::from("  (none)"));
        } else {
            for f in &data.analysis.largest_files {
                lines.push(Line::from(format!(
                    "  {:>12}  {}",
                    format_byte_size(f.logical_size, state.unit_system),
                    format_path_for_display(&f.path),
                )));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "Largest Directories:",
            Style::default().add_modifier(Modifier::BOLD),
        ));
        for d in &data.analysis.largest_directories {
            lines.push(Line::from(format!(
                "  {:>12}  {} [{}]",
                format_size_total(d.unique_size, state.unit_system),
                format_path_for_display(&d.path),
                d.completeness.as_str(),
            )));
        }
    } else {
        lines.push(Line::from("No scan data yet. Press 's' to scan."));
    }

    render_scrollable_lines(
        frame,
        area,
        "Largest Files & Directories",
        lines,
        state.list_scroll,
    );
}

fn render_distribution(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let mut lines = Vec::new();
    if let Some(data) = &state.data {
        if data.analysis.distribution.is_empty() {
            lines.push(Line::from("No regular files found."));
        } else {
            for ext in &data.analysis.distribution {
                lines.push(Line::from(format!(
                    "  {:<18} {:>6} files  unique: {:>12}  apparent: {}",
                    ext.category,
                    ext.file_count,
                    format_size_total(ext.unique_size, state.unit_system),
                    format_size_total(ext.apparent_size, state.unit_system),
                )));
            }
        }
    } else {
        lines.push(Line::from("No scan data yet. Press 's' to scan."));
    }

    render_scrollable_lines(
        frame,
        area,
        "Storage Distribution (by Extension)",
        lines,
        state.list_scroll,
    );
}

fn render_duplicates(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let mut lines = Vec::new();
    if let Some(data) = &state.data {
        let rep = &data.duplicates;
        lines.push(Line::from(format!(
            "Algorithm: {} | status: {} | groups: {} | files: {} | reclaimable: {}",
            rep.algorithm,
            rep.completeness.as_str(),
            rep.total_groups,
            rep.total_duplicate_files,
            format_size_total(rep.total_reclaimable_size, state.unit_system),
        )));
        lines.push(Line::from(""));
        if rep.groups.is_empty() {
            lines.push(Line::from("No confirmed duplicate groups found."));
        } else {
            for (idx, group) in rep.groups.iter().enumerate() {
                lines.push(Line::styled(
                    format!(
                        "Group {} ({} each, {} files, reclaimable: {})",
                        idx + 1,
                        format_byte_size(group.file_size, state.unit_system),
                        group.files.len(),
                        format_size_total(group.reclaimable_size, state.unit_system),
                    ),
                    Style::default().add_modifier(Modifier::BOLD),
                ));
                for file in &group.files {
                    lines.push(Line::from(format!(
                        "  {}",
                        format_path_for_display(&file.path)
                    )));
                }
            }
        }
    } else {
        lines.push(Line::from("No scan data yet. Press 's' to scan."));
    }

    render_scrollable_lines(
        frame,
        area,
        "Duplicate File Groups",
        lines,
        state.list_scroll,
    );
}

fn render_errors(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let mut lines = Vec::new();
    if let Some(data) = &state.data {
        if data.scan.errors.is_empty() && data.duplicates.errors.is_empty() {
            lines.push(Line::from("No traversal or hashing errors recorded."));
        } else {
            for err in &data.scan.errors {
                lines.push(Line::from(format!("[scan] {err}")));
            }
            for err in &data.duplicates.errors {
                lines.push(Line::from(format!("[hash] {err}")));
            }
        }
    } else if let ScanStatus::Failed(msg) = &state.status {
        lines.push(Line::from(format!("Scan failed: {msg}")));
    } else {
        lines.push(Line::from("No errors recorded."));
    }

    render_scrollable_lines(
        frame,
        area,
        "Errors & Incomplete Scan Details",
        lines,
        state.list_scroll,
    );
}

fn render_config(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let path_marker = if state.input_mode == InputMode::EditPath {
        " (editing: Enter to scan, Esc to cancel)"
    } else {
        " (press 'e' to edit)"
    };
    let lines = vec![
        Line::from(format!("Scan path{path_marker}: {}", state.path_input)),
        Line::from(format!("Units (press 'u'): {}", state.unit_system.as_str())),
        Line::from(format!(
            "Mount policy (press 'm'): {}",
            state.mount_policy.as_str()
        )),
        Line::from(format!("Hashing workers (press '+' / '-'): {}", state.jobs)),
        Line::from("Symlink policy: never-follow"),
        Line::from(""),
        Line::from("Press 's' or 'r' to start/re-run scan with these settings."),
    ];

    let panel = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Scan Configuration"),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn render_history(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let mut list_lines = Vec::new();
    if let Some(err) = &state.history_error {
        list_lines.push(Line::from(format!("History error: {err}")));
    } else if state.history_records.is_empty() {
        list_lines.push(Line::from(
            "No saved history records. Use 'disksage report --save-history' to record scans.",
        ));
    } else {
        for (idx, rec) in state.history_records.iter().enumerate() {
            let sel = if idx == state.history_selected {
                ">"
            } else {
                " "
            };
            let base = if state.history_baseline_id.as_deref() == Some(rec.id.as_str()) {
                "[A]"
            } else {
                "   "
            };
            list_lines.push(Line::from(format!(
                "{sel}{base} {} [{}] {} ({})",
                rec.id,
                rec.completeness,
                format_byte_size(
                    crate::domain::ByteSize::new(rec.unique_logical_bytes),
                    state.unit_system
                ),
                rec.root_display,
            )));
        }
    }
    for issue in &state.history_issues {
        list_lines.push(Line::from(format!(
            "[corrupt] {}: {}",
            issue.file_name, issue.message
        )));
    }
    let top_panel =
        Paragraph::new(list_lines)
            .block(Block::default().borders(Borders::ALL).title(
                "Scan History (Space: mark [A], Enter: compare [A] vs selected, r: refresh)",
            ))
            .wrap(Wrap { trim: true });
    frame.render_widget(top_panel, rows[0]);

    let mut cmp_lines = Vec::new();
    if let Some(cmp) = &state.history_comparison {
        cmp_lines.push(Line::from(format!(
            "A: {} (ts={}) -> B: {} (ts={})",
            cmp.older_root, cmp.older_timestamp, cmp.newer_root, cmp.newer_timestamp
        )));
        for w in &cmp.warnings {
            cmp_lines.push(Line::from(format!("warning: {w}")));
        }
        cmp_lines.push(Line::from(format!(
            "unique delta: {} | apparent delta: {} | files: {:+} | dirs: {:+}",
            format_signed_bytes_delta(cmp.unique_bytes_delta, state.unit_system),
            format_signed_bytes_delta(cmp.apparent_bytes_delta, state.unit_system),
            cmp.files_delta,
            cmp.directories_delta,
        )));
        cmp_lines.push(Line::from(format!(
            "directories: +{} added, -{} removed, ~{} changed",
            cmp.added_directories.len(),
            cmp.removed_directories.len(),
            cmp.changed_directories.len(),
        )));
    } else {
        cmp_lines.push(Line::from(
            "Select a baseline with Space, move to another scan, and press Enter to compare.",
        ));
    }
    let bottom_panel = Paragraph::new(cmp_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Comparison Summary"),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(bottom_panel, rows[1]);
}

fn render_cleanup(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(9)])
        .split(area);

    if state.cleanup_items.is_empty() {
        let mut msg_lines = vec![Line::from(
            "No confirmed duplicate cleanup candidates available from current scan.",
        )];
        if let Some(report) = &state.cleanup_report {
            msg_lines.push(Line::from(format!(
                "Last cleanup ({}): {} succeeded, {} failed, reclaimed {}",
                report.mode.label(),
                report.succeeded_count,
                report.failed_count,
                format_byte_size(report.reclaimed_bytes, state.unit_system),
            )));
        }
        let empty = Paragraph::new(msg_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title("Safe Cleanup (Space:Select  a:All  d:DryRun  x:Trash)"),
            )
            .wrap(Wrap { trim: true });
        frame.render_widget(empty, rows[0]);
    } else {
        let items: Vec<ListItem> = state
            .cleanup_items
            .iter()
            .enumerate()
            .map(|(idx, item)| {
                let mark = if item.selected { "[x]" } else { "[ ]" };
                let line = format!(
                    "{mark} [{}] {} ({})",
                    item.candidate.category.label(),
                    format_path_for_display(&item.candidate.path),
                    format_byte_size(item.candidate.reclaimable_size, state.unit_system),
                );
                let style = if idx == state.cleanup_cursor {
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default()
                };
                ListItem::new(line).style(style)
            })
            .collect();

        let visible_height = rows[0].height.saturating_sub(2) as usize;
        let start = if visible_height == 0 {
            0
        } else {
            state
                .cleanup_cursor
                .saturating_sub(visible_height.saturating_sub(1))
        };
        let end = (start + visible_height.max(1)).min(items.len());
        let list = List::new(items[start..end].to_vec()).block(
            Block::default()
                .borders(Borders::ALL)
                .title("Safe Cleanup Candidates (Space:Select  a:All  d:DryRun  x:Move to Trash)"),
        );
        frame.render_widget(list, rows[0]);
    }

    let mut detail_lines = Vec::new();
    let selected_plan = state.selected_cleanup_plan();
    detail_lines.push(Line::from(format!(
        "Selected: {} file(s) | Estimated reclaimable: {}",
        selected_plan.candidates.len(),
        format_byte_size(selected_plan.total_reclaimable_bytes, state.unit_system),
    )));

    if let Some((done, total)) = state.cleanup_in_progress {
        detail_lines.push(Line::from(format!("Progress: {done}/{total}")));
    }
    if let Some(err) = &state.cleanup_error {
        detail_lines.push(Line::from(Span::styled(
            format!("Error: {err}"),
            Style::default().fg(Color::Red),
        )));
    } else if let Some(preview) = &state.cleanup_dry_run_preview {
        for line in preview.lines().take(5) {
            detail_lines.push(Line::from(line.to_owned()));
        }
    } else if let Some(report) = &state.cleanup_report {
        detail_lines.push(Line::from(format!(
            "Last cleanup ({}): {} succeeded, {} failed, reclaimed {}",
            report.mode.label(),
            report.succeeded_count,
            report.failed_count,
            format_byte_size(report.reclaimed_bytes, state.unit_system),
        )));
    } else if let Some(item) = state.cleanup_items.get(state.cleanup_cursor) {
        detail_lines.push(Line::from(format!("Reason: {}", item.candidate.reason)));
        if let Some(note) = &item.candidate.safety_note {
            detail_lines.push(Line::from(format!("Note: {note}")));
        }
    }

    let details = Paragraph::new(detail_lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Cleanup Preview & Details"),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(details, rows[1]);
}

fn render_cleanup_confirm_popup(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let popup_area = Rect::new(
        area.width / 8,
        area.height / 4,
        (area.width * 3 / 4).max(24).min(area.width),
        (area.height / 2).max(8).min(area.height),
    );
    frame.render_widget(Clear, popup_area);
    let plan = state.selected_cleanup_plan();
    let lines = vec![
        Line::from(Span::styled(
            "Confirm Move to Trash",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("Target count: {} file(s)", plan.candidates.len())),
        Line::from(format!(
            "Estimated reclaimable space: {}",
            format_byte_size(plan.total_reclaimable_bytes, state.unit_system),
        )),
        Line::from("Action: Move selected files to FreeDesktop Trash (recoverable)."),
        Line::from("Press 'y' to confirm and move to Trash, or 'n' / Esc to cancel."),
    ];
    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title("Cleanup Confirmation"),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, popup_area);
}

fn render_scrollable_lines(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    lines: Vec<Line<'static>>,
    scroll: usize,
) {
    let visible = area.height.saturating_sub(2) as usize;
    let max_scroll = lines.len().saturating_sub(visible);
    let clamped = scroll.min(max_scroll);
    let p = Paragraph::new(lines)
        .scroll((clamped as u16, 0))
        .block(Block::default().borders(Borders::ALL).title(title))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, area);
}

fn render_footer(frame: &mut Frame, area: Rect, state: &TuiAppState) {
    let text = match state.input_mode {
        InputMode::Filter => format!("Filter: {}_  (Enter/Esc to finish)", state.filter_query),
        InputMode::EditPath => {
            format!("Path: {}_  (Enter to scan, Esc to cancel)", state.path_input)
        }
        InputMode::Normal => {
            "q:Quit  Tab/1-8:View  j/k:Move  Enter/h:Dir  /:Filter  o:Sort  u:Units  s:Scan  c:Cancel  ?:Help"
                .to_owned()
        }
    };
    frame.render_widget(
        Paragraph::new(text).style(Style::default().fg(Color::DarkGray)),
        area,
    );
}

fn render_help_popup(frame: &mut Frame, area: Rect) {
    let popup_area = Rect::new(
        area.width / 8,
        area.height / 8,
        (area.width * 3 / 4).max(20).min(area.width),
        (area.height * 3 / 4).max(8).min(area.height),
    );
    frame.render_widget(Clear, popup_area);
    let help = Paragraph::new(vec![
        Line::from("Keyboard Shortcuts:"),
        Line::from("  1..8 / Tab / Shift-Tab : Switch views"),
        Line::from("  Up/Down or j/k         : Navigate or scroll"),
        Line::from("  Enter / Right / l      : Open directory"),
        Line::from("  Backspace / Left / h   : Parent directory"),
        Line::from("  Space / a / d / x      : Cleanup select / all / dry-run / trash"),
        Line::from("  /                      : Filter current directory"),
        Line::from("  o                      : Toggle sort (size / name)"),
        Line::from("  u                      : Toggle Binary / SI units"),
        Line::from("  s / r                  : Start or re-run scan"),
        Line::from("  c / Ctrl-C             : Cancel active scan"),
        Line::from("  q / Esc                : Quit (or close help/filter)"),
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title("Help (? / Esc to close)"),
    )
    .wrap(Wrap { trim: true });
    frame.render_widget(help, popup_area);
}
