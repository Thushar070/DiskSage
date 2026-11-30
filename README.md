# DiskSage

A Linux-first disk-usage analyzer written in Rust with a scriptable CLI and a hybrid interactive Terminal User Interface (TUI).

> **Project status:** Phase 10 complete (Release-Candidate Preparation). All planned phases (0–10) are implemented and verified.

## Features

- **Filesystem Scanning (`scan`)**: Iterative traversal that never follows symlinks, respects filesystem mount boundaries by default (`--cross-filesystems` to override), supports exact-name exclusions (`--exclude`), tracks hard links, and reports partial scans honestly when permission errors occur.
- **Storage Analysis (`analyze`, `largest`)**: Computes unique logical size (hard-link deduplicated by `(dev, ino)`) and apparent logical size, largest files and directories, and file extension distribution.
- **Duplicate Detection (`duplicates`)**: Groups candidate files by exact byte length first to avoid unnecessary reads, then hashes candidates with streaming bounded-buffer BLAKE3 across a bounded worker pool (`--jobs`), supporting `Ctrl+C` cancellation and reporting files that change or disappear during hashing.
- **Hybrid Interactive TUI (`tui`)**: 8-tab terminal interface (`1:Overview`, `2:Largest`, `3:Distribution`, `4:Duplicates`, `5:Errors`, `6:Config`, `7:History`, `8:Cleanup`) with treemap visualization, directory navigation, filtering, sorting, unit toggling, background scan cancellation, and safe cleanup confirmation.
- **Reports, History, and Comparison (`report`, `history`, `compare`)**:
  - Versioned JSON (`schema_version = 1`) and RFC-4180 CSV reports with atomic file replacement, explicit `--force` overwrite gating, and non-UTF-8 Unix path preservation.
  - Persistent scan history in `$XDG_DATA_HOME/disksage/history` (or `$HOME/.local/share/disksage/history`), with corruption isolation and retention pruning (100 records default).
  - Historical comparison (`compare`) validating schema compatibility and surfacing root, configuration, and completeness warnings.
- **Safe Cleanup (`clean` and `8:Cleanup`)**:
  - Dry-run preview by default (`--execute` required to mutate).
  - Strict scope, traversal (`..`), protected Linux system path, symlink, and symlink-ancestor rejection.
  - Pre-execution snapshot revalidation (size, device, inode, mtime) and retained-copy verification for duplicates.
  - FreeDesktop.org Trash recovery (`files/` + `info/<name>.trashinfo`) with collision-safe naming and verified cross-filesystem fallback (never silently falling back to permanent deletion).
  - Explicit confirmation gates for both Trash (`--confirm` or `"yes"` on TTY) and permanent deletion (`--permanent --confirm-permanent` or `"DELETE PERMANENTLY"` on TTY).

## Requirements & Installation

- **Rust**: `1.85` or newer (Edition `2024`). Primary verification toolchain: `1.95.0`; MSRV: `1.85.0`.
- **Target platform**: Linux.

Build from source:

```bash
cargo build --release
```

Install locally from the repository:

```bash
cargo install --path .
```

## CLI Usage & Examples

```bash
# Traverse a directory and report entry counts and completeness
disksage scan . --exclude target --exclude .git

# Analyze directory totals, largest entries, and extension distribution
disksage analyze . --top 10 --si

# List the largest files and directories
disksage largest . --top 20

# Detect duplicate files with bounded parallel BLAKE3 hashing
disksage duplicates . --jobs 4 --exclude target --exclude .git

# Launch the interactive TUI
disksage tui . --exclude target

# Export a JSON report and save it to scan history
disksage report . --format json --output report.json --save-history --with-duplicates

# Export a CSV report
disksage report . --format csv --output report.csv --force

# List or inspect scan history, and compare two scans
disksage history
disksage history --show <ID>
disksage compare old.json new.json

# Preview duplicate cleanup (dry-run by default)
disksage clean . --duplicates

# Move confirmed duplicates to FreeDesktop Trash (non-interactive confirmation)
disksage clean . --duplicates --execute --confirm

# Permanently delete an explicitly selected file (irreversible)
disksage clean . --target ./stale.tmp --execute --permanent --confirm-permanent
```

## TUI Navigation

- `1`–`8` / `Tab` / `Shift-Tab`: Switch between `Overview`, `Largest`, `Distribution`, `Duplicates`, `Errors`, `Config`, `History`, and `Cleanup`
- `Up`/`Down` or `j`/`k`: Move cursor or scroll
- `Enter`/`Right`/`l` and `Backspace`/`Left`/`h`: Enter or leave directories in `Overview`
- `/`: Filter entries in `Overview`
- `o`: Toggle sort order (`size desc` / `name asc`)
- `u`: Toggle Binary (`KiB`/`MiB`) vs Decimal/SI (`KB`/`MB`) units
- `s` / `r`: Start or re-run scan (in `History`, `r` refreshes history; `Space` selects baseline; `Enter` compares)
- `c` / `Ctrl-C`: Cancel an active scan (or quit when idle)
- In `8:Cleanup`: `Space` toggles selection, `a` toggles all, `d` previews dry-run, `x` opens confirmation modal (`y` moves to Trash, `n`/`Esc` cancels)
- `?` / `q` / `Esc`: Toggle help or quit

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including dry-run previews and partial scans with reported errors) |
| `1` | Runtime I/O, report, history, or cleanup execution failure |
| `2` | Invalid CLI usage, missing confirmation flags, or invalid flag combinations |
| `3` | Invalid, missing, or inaccessible target root path |
| `130` | Operation cancelled via interrupt signal (`Ctrl-C` / `SIGINT`) |

## Safety & Known Limitations

- **Path-based POSIX TOCTOU window**: Cleanup uses `std::fs` path-based operations (`rename`, `remove_file`) rather than raw `openat`/`unlinkat`/`renameat2` syscalls. Pre-execution identity revalidation and Linux trailing-symlink non-following mitigate file/symlink swaps, but a narrow race window remains if a parent directory is replaced concurrently.
- **Cross-filesystem Trash**: Same-filesystem moves use atomic `rename`; cross-filesystem (`EXDEV`) moves copy, verify byte count and file identity, `sync_all`, and only then unlink the source. True multi-mount `EXDEV` behavior is verified by inspection and single-filesystem permission-failure tests (multi-mount fixtures require elevated mount privileges).
- **Reports & Privacy**: JSON reports and scan history store absolute paths, which may expose local directory names.
- **Platform Scope**: DiskSage is designed and tested for Linux; Windows and macOS are not verified.

## Verification Commands

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```
