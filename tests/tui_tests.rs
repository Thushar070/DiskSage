use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;

use disksage::analyzer::{AnalysisOptions, analyze};
use disksage::domain::{MountPolicy, ScanOptions, UnitSystem, ValidatedPath};
use disksage::duplicates::find_duplicates;
use disksage::scanner::scan;
use disksage::tui::render::draw;
use disksage::tui::state::{
    InputMode, ScanStatus, SortMode, Tab, TuiAction, TuiAppState, TuiScanData,
};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "disksage-tui-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("failed to create temp test directory");
    dir
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl_c() -> KeyEvent {
    KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
}

fn build_populated_state(dir: &PathBuf) -> TuiAppState {
    let root = ValidatedPath::directory(dir).expect("validate root");
    let scan_res = scan(&ScanOptions::new(root, UnitSystem::Binary)).expect("scan");
    let analysis = analyze(&scan_res, AnalysisOptions::default());
    let duplicates = find_duplicates(&scan_res);

    let mut state = TuiAppState::new(
        dir.clone(),
        UnitSystem::Binary,
        MountPolicy::StayOnFilesystem,
        Vec::new(),
        Some(2),
    );
    state.apply_scan_data(TuiScanData {
        scan: scan_res,
        analysis,
        duplicates,
    });
    state
}

#[test]
fn tui_state_navigation_filtering_sorting_and_config_editing() {
    let dir = unique_temp_dir("nav");
    let sub = dir.join("alpha_dir");
    fs::create_dir(&sub).expect("create sub");
    fs::write(sub.join("inside.txt"), vec![1u8; 500]).expect("write inside");
    fs::write(dir.join("big.bin"), vec![2u8; 1000]).expect("write big");
    fs::write(dir.join("zero.txt"), b"").expect("write zero");

    let mut state = build_populated_state(&dir);
    assert_eq!(state.status, ScanStatus::Complete);
    assert_eq!(state.tab, Tab::Overview);
    assert_eq!(state.visible_children().len(), 3);
    // SizeDesc default: big.bin (1000) first, alpha_dir (500) second, zero.txt (0) third
    assert_eq!(state.selected_child().unwrap().display_name, "big.bin");

    // Toggle sort to NameAsc -> alpha_dir first
    state.handle_key(key(KeyCode::Char('o')));
    assert_eq!(state.sort_mode, SortMode::NameAsc);
    assert_eq!(state.selected_child().unwrap().display_name, "alpha_dir");

    // Enter alpha_dir
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.current_dir, sub);
    assert_eq!(state.visible_children().len(), 1);
    assert_eq!(state.selected_child().unwrap().display_name, "inside.txt");

    // Leave alpha_dir back to root
    state.handle_key(key(KeyCode::Backspace));
    assert_eq!(state.current_dir, dir);

    // Filter mode
    state.handle_key(key(KeyCode::Char('/')));
    assert_eq!(state.input_mode, InputMode::Filter);
    state.handle_key(key(KeyCode::Char('z')));
    state.handle_key(key(KeyCode::Enter));
    assert_eq!(state.input_mode, InputMode::Normal);
    assert_eq!(state.visible_children().len(), 1);
    assert_eq!(state.selected_child().unwrap().display_name, "zero.txt");

    // Esc clears filter before quitting
    assert_eq!(state.handle_key(key(KeyCode::Esc)), TuiAction::None);
    assert!(state.filter_query.is_empty());

    // Tab switching and Config editing
    state.handle_key(key(KeyCode::Char('6')));
    assert_eq!(state.tab, Tab::Config);
    state.handle_key(key(KeyCode::Char('7')));
    assert_eq!(state.tab, Tab::History);
    state.handle_key(key(KeyCode::Char('6')));
    assert_eq!(state.tab, Tab::Config);
    state.handle_key(key(KeyCode::Char('m')));
    assert_eq!(state.mount_policy, MountPolicy::CrossFilesystems);
    state.handle_key(key(KeyCode::Char('u')));
    assert_eq!(state.unit_system, UnitSystem::Decimal);
    state.handle_key(key(KeyCode::Char('+')));
    assert_eq!(state.jobs, 3);

    // Help popup and Quit
    state.handle_key(key(KeyCode::Char('?')));
    assert!(state.show_help);
    state.handle_key(key(KeyCode::Esc));
    assert!(!state.show_help);
    assert_eq!(state.handle_key(key(KeyCode::Char('q'))), TuiAction::Quit);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tui_ctrl_c_cancels_when_scanning_and_quits_when_idle() {
    let mut state = TuiAppState::new(
        PathBuf::from("."),
        UnitSystem::Binary,
        MountPolicy::StayOnFilesystem,
        Vec::new(),
        None,
    );
    assert_eq!(state.handle_key(ctrl_c()), TuiAction::Quit);

    state.status = ScanStatus::Scanning {
        entries: 10,
        elapsed: std::time::Duration::from_millis(50),
    };
    assert_eq!(state.handle_key(ctrl_c()), TuiAction::CancelScan);
    assert_eq!(
        state.handle_key(key(KeyCode::Char('c'))),
        TuiAction::CancelScan
    );
}

#[test]
fn treemap_handles_zero_size_and_empty_directories() {
    let dir = unique_temp_dir("treemap-edge");
    fs::write(dir.join("zero_a.txt"), b"").expect("write zero_a");
    fs::write(dir.join("zero_b.txt"), b"").expect("write zero_b");

    let state = build_populated_state(&dir);
    let tiles = state.treemap_tiles(Rect::new(0, 0, 40, 10));
    assert!(tiles.is_empty());

    fs::write(dir.join("non_zero.bin"), vec![1u8; 1024]).expect("write non_zero");
    let state2 = build_populated_state(&dir);
    let tiles2 = state2.treemap_tiles(Rect::new(0, 0, 40, 10));
    assert_eq!(tiles2.len(), 1);
    assert_eq!(tiles2[0].label, "non_zero.bin");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_backend_renders_cleanly_at_small_typical_and_large_terminal_sizes() {
    let dir = unique_temp_dir("render-sizes");
    fs::write(dir.join("a.txt"), b"hello").expect("write a");
    fs::write(dir.join("b.txt"), b"hello").expect("write b");

    let mut state = build_populated_state(&dir);

    for (w, h) in [(16, 4), (40, 12), (80, 24), (140, 40)] {
        for tab in Tab::ALL {
            state.tab = tab;
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).expect("create test terminal");
            terminal
                .draw(|frame| draw(frame, &state))
                .expect("draw frame");
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tui_cleanup_tab_selection_dry_run_and_confirmation_modal() {
    let dir = unique_temp_dir("tui-cleanup");
    fs::write(dir.join("a.bin"), vec![5u8; 256]).expect("write a");
    fs::write(dir.join("b.bin"), vec![5u8; 256]).expect("write b");

    let mut state = build_populated_state(&dir);
    assert_eq!(state.cleanup_items.len(), 1);
    assert!(!state.cleanup_items[0].selected);

    state.handle_key(key(KeyCode::Char('8')));
    assert_eq!(state.tab, Tab::Cleanup);

    // Pressing 'x' before selecting shows error and does not open modal
    state.handle_key(key(KeyCode::Char('x')));
    assert!(!state.cleanup_confirm_modal);
    assert!(state.cleanup_error.is_some());

    // Select candidate with Space, preview dry-run with 'd'
    state.handle_key(key(KeyCode::Char(' ')));
    assert!(state.cleanup_items[0].selected);
    state.handle_key(key(KeyCode::Char('d')));
    assert!(
        state
            .cleanup_dry_run_preview
            .as_deref()
            .unwrap_or("")
            .contains("Dry Run")
    );

    // Open confirmation modal with 'x', cancel with 'n' and Esc
    state.handle_key(key(KeyCode::Char('x')));
    assert!(state.cleanup_confirm_modal);
    assert_eq!(state.handle_key(key(KeyCode::Char('n'))), TuiAction::None);
    assert!(!state.cleanup_confirm_modal);

    state.handle_key(key(KeyCode::Char('x')));
    assert!(state.cleanup_confirm_modal);
    assert_eq!(state.handle_key(key(KeyCode::Esc)), TuiAction::None);
    assert!(!state.cleanup_confirm_modal);

    // Ctrl-C while modal is open quits without executing cleanup
    state.handle_key(key(KeyCode::Char('x')));
    assert!(state.cleanup_confirm_modal);
    assert_eq!(state.handle_key(ctrl_c()), TuiAction::Quit);

    // Re-open modal and confirm with 'y'
    state.handle_key(key(KeyCode::Char('x')));
    assert!(state.cleanup_confirm_modal);
    assert_eq!(
        state.handle_key(key(KeyCode::Char('y'))),
        TuiAction::ExecuteCleanup
    );
    assert!(!state.cleanup_confirm_modal);

    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| draw(frame, &state))
        .expect("draw cleanup tab");

    let rendered: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| cell.symbol())
        .collect();
    assert!(
        rendered.contains("8:Clean"),
        "8:Cleanup tab must remain visible at 80-column terminal width"
    );

    let _ = fs::remove_dir_all(&dir);
}
