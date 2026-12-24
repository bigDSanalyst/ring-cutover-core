#!/usr/bin/env bash
# Install the pinned Lean toolchain from its GitHub release archive, checked against SHA-256.
# Used by CI and the notebook instead of piping elan's installer into a shell.
#
#   export PATH="$(bash formal/install_lean.sh [prefix])/bin:$PATH"
set -euo pipefail
VERSION="$(sed 's/.*:v//' "$(dirname "${BASH_SOURCE[0]}")/lean-toolchain")"
SHA256="2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb"  # lean-4.36.0-linux.tar.zst
PREFIX="${1:-$HOME/.local/lean-$VERSION}"

if [ ! -x "$PREFIX/bin/lean" ]; then
  ARCHIVE="$(mktemp)"
  trap 'rm -f "$ARCHIVE"' EXIT
  curl -fsSL "https://github.com/leanprover/lean4/releases/download/v$VERSION/lean-$VERSION-linux.tar.zst" -o "$ARCHIVE"
  echo "$SHA256  $ARCHIVE" | sha256sum -c - >&2
  mkdir -p "$PREFIX"
  tar --zstd -xf "$ARCHIVE" -C "$PREFIX" --strip-components=1
fi
echo "$PREFIX"
