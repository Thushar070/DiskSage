# Contributing to DiskSage

Thank you for your interest in contributing to DiskSage!

## Development Requirements

- Linux environment (`x86_64` primary target)
- Rust `1.85` or newer (Edition `2024`; CI checks both `stable` and `1.85`)
- `rustfmt` and `clippy`

## Before Submitting Changes

1. Keep changes focused and preserve existing CLI/TUI safety invariants (never follow symlinks during traversal or cleanup, never silently fall back from Trash to permanent deletion, and never weaken confirmation gates).
2. Add or update unit/integration tests using isolated temporary directories only—never test destructive operations against real user or system directories.
3. Run all verification checks locally on both `stable` and Rust `1.85.0` (if installed):

```bash
cargo fmt --check
cargo check --all-targets
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps
```

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in DiskSage is dual-licensed under `MIT OR Apache-2.0`, without any additional terms or conditions.
