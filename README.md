# DiskSage

A Linux-first disk-usage analyzer written in Rust with a scriptable CLI and a hybrid interactive Terminal User Interface (TUI).

> **Project status:** Feature-complete through Phase 10 (Release-Candidate Preparation).

## Features

- **Safe Filesystem Traversal (`scan`)**: Iterative traversal that never follows symlinks, respects filesystem mount boundaries by default (`--cross-filesystems` to override), supports exact-name exclusions (`--exclude`), tracks hard links, and reports partial scans honestly when permission errors occur.
- **Storage Analysis (`analyze`, `largest`)**: Computes unique logical size (hard-link deduplicated by `(dev, ino)`) and apparent logical size, largest files and directories, and file extension distribution.
- **Duplicate Detection (`duplicates`)**: Groups candidate files by exact byte length first to avoid unnecessary reads, then hashes candidates with streaming bounded-buffer BLAKE3 across a bounded worker pool (`--jobs`), supporting `Ctrl-C` cancellation and reporting files that change or disappear during hashing.
- **Hybrid Interactive TUI (`tui`)**: 8-tab terminal interface (`Overview`, `Largest`, `Distribution`, `Duplicates`, `Errors`, `Config`, `History`, `Cleanup`) with treemap visualization, directory navigation, filtering, sorting, unit toggling, background scan cancellation, and safe cleanup confirmation.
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

- **Operating System**: Linux `x86_64` (`amd64`) — verified on Kali Linux Rolling (`2026.3`), Debian `trixie` (`13`), and Ubuntu `24.04` (glibc `2.39+`; Windows and macOS are not tested).
- **Runtime Shared Libraries**: `libc6` (`libc.so.6`) and `libgcc-s1` (`libgcc_s.so.1`).
- **Rust Toolchain (for building from source)**: `1.85` or newer (Edition `2024`; verified on Rust `1.85.0` MSRV and Rust `1.95.0`).

### Option 1: Debian / Ubuntu / Kali Package (`.deb`)

Verify the checksum first, then install and verify:

```bash
sha256sum -c SHA256SUMS --ignore-missing
sudo dpkg -i disksage_0.1.0_amd64.deb
disksage --version
```

Remove the package when no longer needed:

```bash
sudo dpkg -r disksage
```

### Option 2: Standalone Linux Archive (`.tar.gz`)

Verify the checksum, extract, and run (or copy to `/usr/local/bin` or `~/.local/bin`):

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf disksage-v0.1.0-linux-x86_64.tar.gz
cd disksage-v0.1.0-linux-x86_64
./disksage --version
```

Optional installation to `PATH`:

```bash
sudo install -m 0755 ./disksage /usr/local/bin/disksage
```

### Option 3: Build from Source

```bash
cargo build --release --locked
./target/release/disksage --version
```

Or install locally via Cargo:

```bash
cargo install --path . --locked
disksage --help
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

### Example Output

```text
$ disksage analyze ./fixtures --top 3
Analysis complete (root: ./fixtures)
  unique logical size: 7.40 MiB (7757421 B)
  apparent logical size: 7.65 MiB (8019565 B)
  files: 218, directories: 14, hard links deduplicated: 1
```

## TUI Navigation

The TUI adapts its tab bar automatically for narrow terminals (`1:Over`..`8:Clean` below 105 columns, full `1:Overview`..`8:Cleanup` at 105+ columns):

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
- **Cross-filesystem Trash**: Same-filesystem moves use atomic `rename`; cross-filesystem (`EXDEV`) moves copy, verify byte count and file identity, `sync_all`, and only then unlink the source without ever silently falling back to permanent deletion.
- **Reports & Privacy**: JSON reports and scan history store absolute paths, which may expose local directory names.
- **Platform Scope**: DiskSage is designed and tested for Linux; Windows and macOS are not verified.

## Testing & Verification

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) (`MIT OR Apache-2.0`).
