# DiskSage

A Linux-first disk-usage analyzer written in Rust.

> **Project status:** Phase 7 (Hybrid interactive TUI). Reports, scan history, comparison, and safe cleanup are planned for later phases and are not yet implemented.

## Currently Implemented (Phases 0–7)

- `disksage` CLI with `clap` argument parsing, `--help` / `-h`, `--version` / `-V`:
  - `scan <PATH> [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `analyze <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `largest <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `duplicates <PATH> [--jobs <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `tui [PATH] [--jobs <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]...`
- Hybrid interactive TUI (`disksage tui [PATH]`):
  - Directory tree navigation, direct-children treemap, details panel, storage distribution, largest entries, duplicate groups, error viewer, and live scan configuration.
  - Non-blocking background scan with cooperative cancellation (`c` / `Ctrl-C`) and RAII/panic-safe terminal restoration.
  - Rejects non-interactive terminals cleanly without emitting escape sequences.
- Iterative filesystem traversal (`scanner::scan`), deterministic storage aggregation (`analyzer::analyze`), and bounded parallel BLAKE3 duplicate detection (`duplicates::find_duplicates_parallel`) with `Ctrl-C` cancellation.
- Deterministic exit codes (`0` success, `1` I/O or terminal failure, `2` CLI usage error, `3` invalid path, `130` cancelled by `SIGINT`).
- Linux CI workflow for formatting, build, tests, Clippy, documentation, and MSRV (`1.85`).

## Requirements

- Rust `1.85` or newer (Edition `2024`).
- Target platform: Linux.

## Building and Running

```bash
cargo build --release
cargo run -- --help
cargo run -- scan .
cargo run -- analyze . --top 10 --exclude target --exclude .git
cargo run -- largest . --top 20
cargo run -- duplicates . --jobs 4 --exclude target --exclude .git
cargo run -- tui .
```

## Verification Commands

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```
