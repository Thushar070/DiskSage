# DiskSage

A Linux-first disk-usage analyzer written in Rust.

> **Project status:** Phase 9 (Safe cleanup and file management). Hardening and release-candidate preparation are planned for Phase 10 and are not yet implemented.

## Currently Implemented (Phases 0–9)

- `disksage` CLI with `clap` argument parsing, `--help` / `-h`, `--version` / `-V`:
  - `scan <PATH> [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `analyze <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `largest <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `duplicates <PATH> [--jobs <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `tui [PATH] [--jobs <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]...`
  - `report <PATH> --format <json|csv> --output <FILE> [--force] [--save-history] [--history-dir <DIR>] [--with-duplicates]`
  - `history [--history-dir <DIR>] [--show <ID>] [--si]`
  - `compare <REPORT_A> <REPORT_B> [--history-dir <DIR>] [--si]`
  - `clean <PATH> [--duplicates] [--target <FILE>]... [--execute] [--confirm] [--permanent] [--confirm-permanent] [--trash-dir <DIR>] [--jobs <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
- Versioned JSON (`schema_version = 1`) and RFC-4180 CSV reports with atomic file replacement, explicit `--force` overwrite gating, and non-UTF-8 Unix path preservation.
- Persistent scan history in `$XDG_DATA_HOME/disksage/history` (or `$HOME/.local/share/disksage/history`), with corruption reporting and retention pruning.
- Historical comparison (`compare`) validating schema compatibility and surfacing root/configuration/completeness warnings.
- Safe cleanup (`clean` and `8:Cleanup` TUI tab) with dry-run default, strict scope/protected-root/symlink safety validation, pre-execution snapshot revalidation, FreeDesktop.org Trash recovery, and explicit confirmation gates for Trash and permanent deletion.
- Hybrid interactive TUI including `7:History` and `8:Cleanup` tabs.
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
cargo run -- duplicates . --jobs 4 --exclude target --exclude .git
cargo run -- report . --format json --output report.json --save-history --exclude target --exclude .git
cargo run -- history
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
