#!/usr/bin/env bash
# Build the software token Kryoptic for tests/test_approve.py. Its source is checked against SHA-256, and that has the hashes
# of all other packages (Cargo.lock). Needs Rust, clang and, as in Ubuntu 26.04, OpenSSL 3.5 or later (libssl-dev) and SQLite
# (libsqlite3-dev).
#
#   export PKCS11_MODULE="$(bash tests/install_kryoptic.sh [directory])"
set -euo pipefail
VERSION=1.5.5
SHA256=be84b6ce029b23da0698dc305e6867cdc15d186c7b5c335aaff82928e9eb8c87
DIR="$(realpath -m "${1:-$HOME/.local/ring-kryoptic}")"
MODULE="$DIR/libkryoptic_pkcs11-$VERSION.so"
if [ ! -f "$MODULE" ]; then
  NEW="$(mktemp -d)"
  trap 'rm -rf "$NEW"' EXIT
  curl -fsSL "https://static.crates.io/crates/kryoptic/kryoptic-$VERSION.crate" -o "$NEW/crate"
  echo "$SHA256  $NEW/crate" | sha256sum -c - >&2
  tar -xzf "$NEW/crate" -C "$NEW" --strip-components=1
  cargo build --quiet --release --locked --features pqc --manifest-path "$NEW/Cargo.toml" --target-dir "$NEW/target" >&2
  install -D -m 0755 "$NEW/target/release/libkryoptic_pkcs11.so" "$MODULE"
fi
echo "$MODULE"
