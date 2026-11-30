# DiskSage

A Linux-first disk-usage analyzer written in Rust.

> **Project status:** Phase 6 (Parallel processing and performance). Reports, scan history, cleanup, and the interactive TUI are planned for later phases and are not yet implemented.

## Currently Implemented (Phases 0–6)

- `disksage` CLI with `clap` argument parsing, `--help` / `-h`, `--version` / `-V`:
  - `scan <PATH> [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `analyze <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `largest <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `duplicates <PATH> [--jobs <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
- Iterative filesystem traversal (`scanner::scan`) without following symbolic links (`SymlinkPolicy::NeverFollow`), staying on the root filesystem by default (`MountPolicy::StayOnFilesystem`), supporting exact-basename `--exclude` rules, preserving non-UTF-8 Unix paths, and measuring scan duration.
- Deterministic storage aggregation (`analyzer::analyze`):
  - Unique logical size (hard-link deduplication by `(device_id, inode)`) and apparent logical size.
  - Per-directory totals, file/directory counts, and incomplete-scan propagation to parent directories.
  - Top-N largest files and largest directories with deterministic tie-breaking.
  - Metadata/filename-based extension distribution.
- Bounded parallel duplicate detection (`duplicates::find_duplicates_parallel`):
  - Groups regular files by length first, deduplicates hard links of the same inode, and hashes candidate files in a bounded Rayon pool (default `min(cpus, 8)`, configurable `1..=32` via `--jobs`) with a fixed 64 KiB streaming buffer per worker.
  - Rechecks file metadata before and after hashing and supports cooperative cancellation.
- Script-friendly `stdout`/`stderr` separation and deterministic exit codes (`0` success, `1` I/O failure, `2` CLI usage error, `3` invalid path).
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
cargo run --release --example perf_bench
```

## Verification Commands

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```
