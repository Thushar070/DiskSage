# Security Policy

## Supported Scope

DiskSage is a Linux-first CLI and TUI disk-usage analyzer. Security-sensitive areas include:

- Filesystem traversal (symlink non-following, mount boundaries)
- Report/history parsing and atomic file writes
- Safe cleanup validation, FreeDesktop.org Trash recovery, and permanent deletion confirmation gates

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities (such as path-traversal bypasses, symlink-following bugs, or accidental deletion risks).

Instead, report vulnerabilities privately to the repository maintainer via GitHub Security Advisories (`https://github.com/Thushar070/DiskSage/security/advisories/new`) with:

- DiskSage version (`disksage --version`)
- Linux distribution, kernel, and filesystem type
- Minimal reproduction steps using isolated temporary directories
- Observed vs. expected behavior

## Known Architectural Limitations

- Path-based POSIX `std::fs` cleanup operations (`rename`, `remove_file`) retain a narrow parent-directory TOCTOU race window compared to raw `openat`/`unlinkat`/`renameat2` syscalls. Pre-execution metadata/inode revalidation and Linux trailing-symlink semantics mitigate file/symlink swaps.
- JSON reports and scan history store absolute paths, which may expose local directory names when shared.
