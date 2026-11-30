# DiskSage

A Linux-first disk-usage analyzer written in Rust.

> **Project status:** Phase 2 (Filesystem traversal engine). Storage aggregation, largest-entry analysis, duplicate detection, reports, cleanup, and the interactive TUI are planned for later phases and are not yet implemented.

## Currently Implemented (Phases 0–2)

- `disksage` CLI with `clap` argument parsing, `--help` / `-h`, `--version` / `-V`, and `scan <PATH> [--si] [--cross-filesystems]`.
- Iterative filesystem traversal (`scanner::scan`) without following symbolic links (`SymlinkPolicy::NeverFollow`) and staying on the root filesystem by default (`MountPolicy::StayOnFilesystem`).
- Entry classification for regular files, directories, symbolic links, broken symbolic links, and other entry types (FIFOs, sockets, device nodes), preserving non-UTF-8 Unix paths.
- Non-fatal traversal error recording (permission denied, disappearing entries, metadata errors) with explicit `complete` vs. `partial` status and warnings on `stderr`.
- Directory target validation (`ValidatedPath`) and deterministic exit codes:
  - `0`: success
  - `1`: I/O or runtime failure
  - `2`: invalid CLI usage or arguments
  - `3`: invalid or inaccessible target path
- Deterministic binary (base-1024) and decimal (base-1000) byte-size formatting and control-character-safe path display.
- Unit and filesystem integration tests.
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
cargo run -- scan . --si --cross-filesystems
```

## Verification Commands

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```
