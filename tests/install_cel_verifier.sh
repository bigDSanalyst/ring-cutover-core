#!/usr/bin/env bash
# Download Google's CEL verifier for tests/test_cel_proofs.py, checked against SHA-256. It contains the solver Z3 and
# needs Java.
#
#   export PATH="$(bash tests/install_cel_verifier.sh [directory]):$PATH"
set -euo pipefail
VERSION=0.16.0
SHA256=c13c6e9ae55b4eb0efaedd0133679dead9b0fdab5ac0a1a058ce4d9097ce13a3
DIR="$(realpath -m "${1:-$HOME/.local/ring-cel-verifier}")"
JAR="$DIR/verifier-cli-$VERSION.jar"
mkdir -p "$DIR"
if [ ! -f "$JAR" ]; then
  # Maven sometimes answers "too many requests".
  curl -fsSL --retry 5 "https://repo1.maven.org/maven2/dev/cel/verifier-cli/$VERSION/verifier-cli-$VERSION.jar" -o "$JAR.new"
  echo "$SHA256  $JAR.new" | sha256sum -c - >&2
  mv "$JAR.new" "$JAR"
fi
printf '#!/bin/sh\nexec java -jar "%s" "$@"\n' "$JAR" > "$DIR/cel-verifier"
chmod +x "$DIR/cel-verifier"
echo "$DIR"
