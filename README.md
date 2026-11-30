# DiskSage

A Linux-first disk-usage analyzer written in Rust.

> **Project status:** Phase 1 (CLI and domain foundation). Filesystem traversal, storage aggregation, duplicate detection, reports, cleanup, and the interactive TUI are planned for later phases and are not yet implemented.

## Currently Implemented (Phase 1)

- `disksage` CLI with `clap` argument parsing, `--help` / `-h`, `--version` / `-V`, and `scan <PATH> [--si]`.
- Directory target validation (`ValidatedPath`) preserving non-UTF-8 Unix paths and rejecting empty, missing, broken-symlink, or non-directory paths.
- Core domain types (`ByteSize`, `SymlinkPolicy::NeverFollow`, `UnitSystem`, `ScanOptions`).
- Structured error handling (`AppError`) and deterministic exit codes:
  - `0`: success
  - `1`: I/O or runtime failure
  - `2`: invalid CLI usage or arguments
  - `3`: invalid or inaccessible target path
- Deterministic binary (base-1024) and decimal (base-1000) byte-size formatting and control-character-safe path display.
- Unit and CLI integration smoke tests.
- Linux CI workflow for formatting, build, tests, Clippy, documentation, and MSRV (`1.85`).

## Requirements

- Rust `1.85` or newer (Edition `2024`).
- Target platform: Linux.

## Building and Running

```bash
cargo build
cargo run -- --help
cargo run -- --version
cargo run -- scan .
cargo run -- scan . --si
```

## Verification Commands

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```
