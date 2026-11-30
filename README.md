# DiskSage

[![Release v0.1.0](https://img.shields.io/badge/release-v0.1.0-blue)](https://github.com/Thushar070/DiskSage/releases/tag/v0.1.0)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green)](LICENSE-MIT)
[![Rust MSRV 1.85](https://img.shields.io/badge/rust-1.85%2B-orange)](Cargo.toml)
[![Platform: Linux x86_64](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey)](https://github.com/Thushar070/DiskSage/releases/tag/v0.1.0)
[![CI](https://github.com/Thushar070/DiskSage/actions/workflows/ci.yml/badge.svg)](https://github.com/Thushar070/DiskSage/actions/workflows/ci.yml)

**DiskSage** is a fast, Linux-first disk-usage analyzer written in Rust with both a scriptable Command-Line Interface (CLI) and a hybrid interactive Terminal User Interface (TUI).

Finding where disk space went—and safely reclaiming it—often means juggling slow `du` commands, manual hash scripts, and risky `rm` invocations. DiskSage brings safe directory traversal, hard-link-aware storage analysis, BLAKE3 duplicate detection, versioned reporting, scan history comparison, and Trash-backed cleanup into one self-contained tool.

![DiskSage TUI Overview](assets/screenshots/tui-overview.png)

---

## Features

- **Safe Filesystem Scanning**: Walks directories iteratively without following symbolic links, stays on the starting filesystem by default (`--cross-filesystems` to override), supports exact-name exclusions (`--exclude`), and reports permission errors honestly as partial scans.
- **Storage Analysis**: Computes both **unique logical size** (hard-links deduplicated by `(device, inode)`) and **apparent logical size**, along with file/directory counts and extension breakdowns. *(Note: DiskSage measures logical file byte lengths rather than physical disk blocks allocated by the filesystem.)*
- **Largest Files & Directories**: Ranks the largest files and directories under a target path for quick triage.
- **Duplicate Detection**: Groups files by exact byte length first so unique-sized files are never read, then hashes candidates with streaming, bounded-memory BLAKE3.
- **Bounded Parallel Hashing**: Uses a configurable worker pool (`--jobs 1..=32`) to speed up duplicate detection while supporting cooperative `Ctrl-C` cancellation.
- **Interactive 8-Tab TUI**: Explore directories with a live treemap, inspect largest entries, extensions, duplicates, scan errors, scan history comparisons, and interactive cleanup previews.
- **JSON & CSV Reports**: Exports structured, versioned JSON (`schema_version = 1`) and RFC-4180 CSV reports atomically with explicit `--force` overwrite protection.
- **Scan History & Comparison**: Saves JSON snapshots locally (`$XDG_DATA_HOME/disksage/history`), isolates corrupted entries, and diffs two scans to show byte and file deltas.
- **Safe Cleanup & Trash Recovery**: Defaults to non-destructive dry-run previews, validates scope/symlinks/protected paths before acting, moves files to the FreeDesktop.org Trash (`files/` + `.trashinfo`), and requires explicit confirmation for both Trash and permanent deletion.

---

## Screenshots

<details open>
<summary><strong>CLI Output, Duplicate Detection, Storage Analysis, History, and Cleanup Previews</strong></summary>

### CLI Analysis & Duplicate Detection
![DiskSage CLI Usage](assets/screenshots/cli-usage.png)

### Largest Entries (`2:Largest`)
![DiskSage Largest Entries](assets/screenshots/largest-entries.png)

### Extension Distribution (`3:Distribution`)
![DiskSage Storage Analysis](assets/screenshots/storage-analysis.png)

### Duplicate Detection (`4:Duplicates`)
![DiskSage Duplicate Detection](assets/screenshots/duplicate-detection.png)

### Scan History & Comparison (`7:History`)
![DiskSage History Comparison](assets/screenshots/history-comparison.png)

### Safe Cleanup Dry-Run Preview (`8:Cleanup`)
![DiskSage Cleanup Preview](assets/screenshots/cleanup-preview.png)

</details>

---

## Installation

Pre-built `v0.1.0` binaries are available on the [DiskSage v0.1.0 Release Page](https://github.com/Thushar070/DiskSage/releases/tag/v0.1.0).

**Supported platform & runtime requirements**:
- **OS / Architecture**: Linux `x86_64` (`amd64`)
- **Shared libraries**: `glibc 2.39+` (`libc6`) and `libgcc-s1` (tested on Kali Linux Rolling `2026.3`, Debian `trixie`, and Ubuntu `24.04`)

### Option 1: Debian / Ubuntu / Kali (`.deb`)

Download [`disksage_0.1.0_amd64.deb`](https://github.com/Thushar070/DiskSage/releases/download/v0.1.0/disksage_0.1.0_amd64.deb) and [`SHA256SUMS`](https://github.com/Thushar070/DiskSage/releases/download/v0.1.0/SHA256SUMS), verify the checksum, and install:

```bash
sha256sum -c SHA256SUMS --ignore-missing
sudo dpkg -i disksage_0.1.0_amd64.deb
disksage --version
```

To uninstall:

```bash
sudo dpkg -r disksage
```

### Option 2: Standalone Linux Archive (`.tar.gz`)

Download [`disksage-v0.1.0-linux-x86_64.tar.gz`](https://github.com/Thushar070/DiskSage/releases/download/v0.1.0/disksage-v0.1.0-linux-x86_64.tar.gz) and [`SHA256SUMS`](https://github.com/Thushar070/DiskSage/releases/download/v0.1.0/SHA256SUMS), verify, and extract:

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf disksage-v0.1.0-linux-x86_64.tar.gz
cd disksage-v0.1.0-linux-x86_64
./disksage --version
```

Optional system-wide install:

```bash
sudo install -m 0755 ./disksage /usr/local/bin/disksage
```

### Option 3: Build from Source (Rust `1.85`+)

```bash
git clone https://github.com/Thushar070/DiskSage.git
cd DiskSage
cargo build --release --locked
./target/release/disksage --version
```

---

## Getting Started

1. **Verify installation**:
   ```bash
   disksage --version
   ```
2. **Run a quick filesystem scan**:
   ```bash
   disksage scan ~/Projects --exclude target --exclude .git
   ```
3. **Analyze directory totals and file types**:
   ```bash
   disksage analyze ~/Projects --top 10 --exclude target
   ```
4. **Find the largest files and directories**:
   ```bash
   disksage largest ~/Downloads --top 20
   ```
5. **Detect duplicate files**:
   ```bash
   disksage duplicates ~/Downloads --jobs 4
   ```
6. **Open the interactive TUI**:
   ```bash
   disksage tui ~/Projects --exclude target
   ```

---

## Command Reference

All scanning commands share `--si` (base-1000 units instead of base-1024), `--cross-filesystems`, `--exclude <NAME>` (repeatable exact filename/dirname match), and `-q, --quiet`.

| Command | Purpose | Syntax & Key Options | Example |
| --- | --- | --- | --- |
| `scan` | Traverse directory, count entries, report errors | `disksage scan [OPTIONS] <PATH>` | `disksage scan . --exclude target` |
| `analyze` | Directory totals, largest entries, extensions | `disksage analyze [--top <COUNT>] <PATH>` | `disksage analyze . --top 10 --si` |
| `largest` | List largest files and directories (`default: 20`) | `disksage largest [--top <COUNT>] <PATH>` | `disksage largest . --top 15` |
| `duplicates` | Detect duplicates via size + BLAKE3 (`--jobs 1..=32`) | `disksage duplicates [-j <COUNT>] <PATH>` | `disksage duplicates . --jobs 4` |
| `tui` | Launch interactive 8-tab terminal UI | `disksage tui [-j <COUNT>] [PATH]` | `disksage tui . --exclude .git` |
| `report` | Export JSON or CSV report (`--force`, `--with-duplicates`, `--save-history`) | `disksage report --format <json\|csv> -o <FILE> <PATH>` | `disksage report . --format json -o rep.json --save-history` |
| `history` | List or inspect saved scan history records | `disksage history [--history-dir <DIR>] [--show <ID>] [--si]` | `disksage history --show <ID>` |
| `compare` | Compare two JSON reports or history IDs | `disksage compare [--history-dir <DIR>] [--si] <A> <B>` | `disksage compare old.json new.json` |
| `clean` | Preview or execute safe cleanup (`--duplicates`, `--target <FILE>`) | `disksage clean [--execute] [--confirm] [--permanent --confirm-permanent] <PATH>` | `disksage clean . --duplicates` |

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (including dry-run previews and partial scans with reported errors) |
| `1` | Runtime I/O, report, history, or cleanup execution failure |
| `2` | Invalid CLI usage, missing confirmation flags, or invalid flag combinations |
| `3` | Invalid, missing, or inaccessible target root path |
| `130` | Operation cancelled via `Ctrl-C` (`SIGINT`) |

---

## Interactive TUI Guide

Launch with `disksage tui [PATH]`. On terminals narrower than 105 columns, tab labels automatically compact (`1:Over`..`8:Clean`) so all 8 tabs remain visible.

- **Tabs**: `1:Overview` (directory tree + treemap + details), `2:Largest`, `3:Distribution`, `4:Duplicates`, `5:Errors`, `6:Config`, `7:History`, `8:Cleanup`
- **Global**: `1`–`8` / `Tab` / `Shift-Tab` switch tabs, `u` toggles Binary/SI units, `s`/`r` starts or re-runs scan, `c`/`Ctrl-C` cancels active scan, `?` toggles help, `q`/`Esc` quits
- **Overview (`1`)**: `j`/`k` or `Up`/`Down` move, `Enter`/`Right`/`l` open directory, `Backspace`/`Left`/`h` parent directory, `/` filter, `o` toggle sort (`size desc` / `name asc`)
- **History (`7`)**: `r` refresh list, `Space` mark baseline `[A]`, `Enter` compare `[A]` against selected scan
- **Cleanup (`8`)**: `Space` toggle candidate, `a` toggle all, `d` preview dry-run, `x` open confirmation modal (`y` moves selected to Trash, `n`/`Esc` cancels)

---

## Cleanup & Safety

`disksage clean` is **dry-run by default** and never modifies files unless `--execute` is passed:

1. **Dry-Run (default)**: Prints candidate paths, sizes, estimated reclaimable bytes, and rejected paths without touching the filesystem.
2. **Trash (`--execute` + `--confirm` or `"yes"` on TTY)**: Moves validated targets to FreeDesktop.org Trash (`$XDG_DATA_HOME/Trash` or `--trash-dir`), writing `info/<name>.trashinfo` for recovery. Never silently falls back to permanent deletion if Trash fails.
3. **Permanent Deletion (`--execute --permanent` + `--confirm-permanent` or `"DELETE PERMANENTLY"` on TTY)**: Irreversibly unlinks validated targets.

Always inspect candidates carefully before confirming. DiskSage rejects empty paths, `..` traversal, protected Linux system paths (`/`, `/bin`, `/boot`, `/dev`, `/etc`, `/home`, `/lib*`, `/opt`, `/proc`, `/root`, `/run`, `/sbin`, `/srv`, `/sys`, `/tmp`, `/usr`, `/var`), out-of-scope targets, symlinks, symlink ancestors, and files whose identity (`size`, `dev`, `ino`, `mtime`) changed since discovery. Duplicate cleanup always verifies that at least one retained copy still exists, and hard-linked files (`link_count > 1`) report `0 B` reclaimable when unlinking a single path.

---

## Reports & History

- **JSON (`--format json`)**: Versioned (`schema_version = 1`), preserves non-UTF-8 Unix paths via lossless byte arrays alongside display strings, and enforces a 64 MiB read limit.
- **CSV (`--format csv`)**: RFC-4180 tabular output with summary, directory, largest-entry, extension, duplicate, and error rows.
- **History (`--save-history`)**: Stored in `$XDG_DATA_HOME/disksage/history` (or `$HOME/.local/share/disksage/history`), keeping up to 100 recent records by default. Corrupted JSON files are reported as warnings without breaking `history` listings.

---

## Compatibility & Known Limitations

- **Supported Platforms**: Verified on **Linux `x86_64`** (Kali Rolling `2026.3`, Debian `trixie`, Ubuntu `24.04`). Published `v0.1.0` binaries require **`glibc 2.39` or newer**; older systems (such as Debian 12 Bookworm with `glibc 2.36`) require building from source or on an older baseline. Windows, macOS, and `aarch64` are not validated.
- **Logical vs. Physical Size**: Reported sizes are logical file byte counts, not physical allocated disk blocks (sparse files or filesystem compression may differ from `df`).
- **Cleanup Path-Race Limitation**: Cleanup uses `std::fs` path-based operations (`rename`, `remove_file`) rather than raw `openat`/`unlinkat`/`renameat2` syscalls, leaving a narrow parent-directory TOCTOU race window if a parent directory is replaced concurrently.
- **Dependency Advisories**: `cargo-audit` reported **0 CVEs/vulnerabilities** across 112 crates; 3 non-CVE transitive warnings remain via `ratatui 0.29.0` (`paste 1.0.15` unmaintained; `lru 0.12.5` `pop()`/`IterMut` soundness, neither API called by DiskSage or Ratatui).

---

## Development

Prerequisites: Rust `1.85` or newer (Edition `2024`), `rustfmt`, `clippy`. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```

---

## License & Support

- **License**: Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) (`MIT OR Apache-2.0`).
- **Issues & Bugs**: [GitHub Issues](https://github.com/Thushar070/DiskSage/issues)
- **Security Reports**: See [SECURITY.md](SECURITY.md) for private vulnerability reporting.
