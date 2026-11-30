#!/usr/bin/env bash
set -euo pipefail

# Build reproducible Linux x86_64 release artifacts (.deb, .tar.gz, SHA256SUMS)
# from the repository root without modifying system files.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
if [[ -z "$VERSION" ]]; then
  echo "error: failed to read package version from Cargo.toml" >&2
  exit 1
fi

BIN_SRC="$REPO_ROOT/target/release/disksage"
if [[ ! -x "$BIN_SRC" ]]; then
  echo "error: release binary not found at $BIN_SRC; run 'cargo build --release --locked' first" >&2
  exit 1
fi

DIST_DIR="$REPO_ROOT/target/dist"
STAGE_DIR="$REPO_ROOT/target/package-stage"
rm -rf "$STAGE_DIR"
mkdir -p "$DIST_DIR" "$STAGE_DIR"

# Stage and strip a copy of the release binary without mutating target/release/disksage
BIN_STAGED="$STAGE_DIR/disksage"
cp "$BIN_SRC" "$BIN_STAGED"
chmod 0755 "$BIN_STAGED"
strip --strip-unneeded "$BIN_STAGED"

# ---------------------------------------------------------------------------
# 1. Debian package (.deb)
# ---------------------------------------------------------------------------
DEB_ROOT="$STAGE_DIR/deb"
DEB_NAME="disksage_${VERSION}_amd64.deb"
DEB_PATH="$DIST_DIR/$DEB_NAME"

mkdir -p "$DEB_ROOT/DEBIAN" "$DEB_ROOT/usr/bin" "$DEB_ROOT/usr/share/doc/disksage"
install -m 0755 "$BIN_STAGED" "$DEB_ROOT/usr/bin/disksage"
install -m 0644 "$REPO_ROOT/README.md" "$DEB_ROOT/usr/share/doc/disksage/README.md"
install -m 0644 "$REPO_ROOT/LICENSE-MIT" "$DEB_ROOT/usr/share/doc/disksage/LICENSE-MIT"
install -m 0644 "$REPO_ROOT/LICENSE-APACHE" "$DEB_ROOT/usr/share/doc/disksage/LICENSE-APACHE"

cat > "$DEB_ROOT/usr/share/doc/disksage/copyright" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: disksage
Source: https://github.com/Thushar070/DiskSage

Files: *
Copyright: 2026 DiskSage Contributors
License: MIT or Apache-2.0

License: MIT
 See /usr/share/doc/disksage/LICENSE-MIT for the full MIT License text.

License: Apache-2.0
 See /usr/share/doc/disksage/LICENSE-APACHE for the full Apache-2.0 License text.
EOF
chmod 0644 "$DEB_ROOT/usr/share/doc/disksage/copyright"

INSTALLED_KB="$(du -sk "$DEB_ROOT/usr" | awk '{print $1}')"
cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: disksage
Version: $VERSION
Section: utils
Priority: optional
Architecture: amd64
Maintainer: DiskSage Contributors <https://github.com/Thushar070/DiskSage>
Homepage: https://github.com/Thushar070/DiskSage
Installed-Size: $INSTALLED_KB
Depends: libc6, libgcc-s1
Description: Linux-first disk-usage analyzer with a CLI and hybrid TUI
 DiskSage inspects directory storage usage without following symlinks,
 deduplicates hard links, detects duplicate files with streaming BLAKE3
 hashing, exports JSON/CSV reports, tracks scan history, and supports
 safe FreeDesktop.org Trash cleanup.
EOF
chmod 0644 "$DEB_ROOT/DEBIAN/control"

dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_PATH"

# ---------------------------------------------------------------------------
# 2. Standalone Linux archive (.tar.gz)
# ---------------------------------------------------------------------------
TAR_TOP="disksage-v${VERSION}-linux-x86_64"
TAR_STAGE="$STAGE_DIR/$TAR_TOP"
TAR_NAME="${TAR_TOP}.tar.gz"
TAR_PATH="$DIST_DIR/$TAR_NAME"

mkdir -p "$TAR_STAGE"
install -m 0755 "$BIN_STAGED" "$TAR_STAGE/disksage"
install -m 0644 "$REPO_ROOT/README.md" "$TAR_STAGE/README.md"
install -m 0644 "$REPO_ROOT/LICENSE-MIT" "$TAR_STAGE/LICENSE-MIT"
install -m 0644 "$REPO_ROOT/LICENSE-APACHE" "$TAR_STAGE/LICENSE-APACHE"

cat > "$TAR_STAGE/INSTALL.md" <<EOF
# Installing DiskSage ($TAR_TOP)

## Quick Run

\`\`\`bash
tar -xzf $TAR_NAME
cd $TAR_TOP
./disksage --version
./disksage --help
\`\`\`

## System-Wide Installation (Optional)

\`\`\`bash
sudo install -m 0755 ./disksage /usr/local/bin/disksage
disksage --version
\`\`\`

## User-Local Installation (No Root Required)

\`\`\`bash
mkdir -p ~/.local/bin
install -m 0755 ./disksage ~/.local/bin/disksage
\`\`\`

Ensure \`~/.local/bin\` is in your \`PATH\`.

## Requirements

- Linux \`x86_64\` (\`amd64\`) with \`glibc\` (\`libc.so.6\`) and \`libgcc_s.so.1\`
EOF
chmod 0644 "$TAR_STAGE/INSTALL.md"

tar --owner=0 --group=0 --numeric-owner -C "$STAGE_DIR" -czf "$TAR_PATH" "$TAR_TOP"

# ---------------------------------------------------------------------------
# 3. Checksums
# ---------------------------------------------------------------------------
(
  cd "$DIST_DIR"
  sha256sum "$DEB_NAME" "$TAR_NAME" > SHA256SUMS
  sha256sum -c SHA256SUMS
)

rm -rf "$STAGE_DIR"
echo "Artifacts written to $DIST_DIR:"
ls -lh "$DIST_DIR"
