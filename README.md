# DiskSage

A Linux-first disk-usage analyzer written in Rust.

> **Project status:** Phase 3 (Storage aggregation and largest-entry analysis). Duplicate detection, parallel processing, reports, cleanup, and the interactive TUI are planned for later phases and are not yet implemented.

## Currently Implemented (Phases 0–3)

- `disksage` CLI with `clap` argument parsing, `--help` / `-h`, `--version` / `-V`:
  - `scan <PATH> [--si] [--cross-filesystems]`
  - `analyze <PATH> [--top <COUNT>] [--si] [--cross-filesystems]`
  - `largest <PATH> [--top <COUNT>] [--si] [--cross-filesystems]`
- Iterative filesystem traversal (`scanner::scan`) without following symbolic links (`SymlinkPolicy::NeverFollow`) and staying on the root filesystem by default (`MountPolicy::StayOnFilesystem`), preserving non-UTF-8 Unix paths.
- Deterministic storage aggregation (`analyzer::analyze`):
  - Unique logical size (hard-link deduplication by `(device_id, inode)`) and apparent logical size.
  - Per-directory totals, file/directory counts, and incomplete-scan propagation to parent directories.
  - Top-N largest files and largest directories with deterministic tie-breaking.
  - Metadata/filename-based extension distribution (dotfiles, extensionless files, multi-extension names, case normalization).
- Deterministic binary (base-1024) and decimal (base-1000) byte-size formatting and control-character-safe path display.
- Deterministic exit codes (`0` success, `1` I/O failure, `2` CLI usage error, `3` invalid path).
- Linux CI workflow for formatting, build, tests, Clippy, documentation, and MSRV (`1.85`).

## Requirements

- Rust `1.85` or newer (Edition `2024`).
- Target platform: Linux.

## Building and Running

```bash
cargo build
cargo run -- --help
cargo run -- scan .
cargo run -- analyze . --top 10
cargo run -- largest . --top 20
```

## Verification Commands

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```
