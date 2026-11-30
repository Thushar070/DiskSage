# DiskSage

A Linux-first disk-usage analyzer written in Rust.

> **Project status:** Phase 5 (Duplicate detection). Parallel processing, reports, cleanup, and the interactive TUI are planned for later phases and are not yet implemented.

## Currently Implemented (Phases 0–5)

- `disksage` CLI with `clap` argument parsing, `--help` / `-h`, `--version` / `-V`:
  - `scan <PATH> [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `analyze <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `largest <PATH> [--top <COUNT>] [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
  - `duplicates <PATH> [--si] [--cross-filesystems] [--exclude <NAME>]... [--quiet]`
- Iterative filesystem traversal (`scanner::scan`) without following symbolic links (`SymlinkPolicy::NeverFollow`), staying on the root filesystem by default (`MountPolicy::StayOnFilesystem`), supporting exact-basename `--exclude` rules, preserving non-UTF-8 Unix paths, and measuring scan duration.
- Deterministic storage aggregation (`analyzer::analyze`):
  - Unique logical size (hard-link deduplication by `(device_id, inode)`) and apparent logical size.
  - Per-directory totals, file/directory counts, and incomplete-scan propagation to parent directories.
  - Top-N largest files and largest directories with deterministic tie-breaking.
  - Metadata/filename-based extension distribution.
- Duplicate content detection (`duplicates::find_duplicates`):
  - Groups regular files by length first, deduplicates hard links of the same inode, and streams candidate files through `BLAKE3` using a fixed 64 KiB buffer.
  - Rechecks file metadata before and after hashing to flag disappeared or modified files instead of reporting unverified duplicates.
- Script-friendly `stdout`/`stderr` separation:
  - `stdout` receives command results only.
  - `stderr` receives warnings, errors, and rate-limited progress updates only when attached to an interactive terminal (suppressed when redirected or with `--quiet`).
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
cargo run -- analyze . --top 10 --exclude target --exclude .git
cargo run -- largest . --top 20
cargo run -- duplicates . --exclude target --exclude .git
```

## Verification Commands

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```
