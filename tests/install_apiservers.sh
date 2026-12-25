#!/usr/bin/env bash
# Download etcd and the Kubernetes API servers for tests/test_apiserver.py, each checked against SHA-256.
#
#   export PATH="$(bash tests/install_apiservers.sh [directory]):$PATH"
set -euo pipefail
DIR="${1:-$HOME/.local/ring-apiservers}"
mkdir -p "$DIR"
NEW="$(mktemp -d)"
trap 'rm -rf "$NEW"' EXIT

fetch() { # <SHA-256> <file> <URL>
  curl -fsSL "$3" -o "$NEW/$2"
  echo "$1  $NEW/$2" | sha256sum -c - >&2
}
if [ ! -x "$DIR/etcd" ]; then
  fetch 5dfa9cc3b3ce3b4b491fbcc2057d3daa166bcc6676f743fcd20f8e5760cb9775 etcd.tar.gz \
    https://github.com/etcd-io/etcd/releases/download/v3.7.3/etcd-v3.7.3-linux-amd64.tar.gz
  tar -xzf "$NEW/etcd.tar.gz" -C "$NEW" --strip-components=1 etcd-v3.7.3-linux-amd64/etcd
  install -m 0755 "$NEW/etcd" "$DIR/etcd"
fi
while read -r version sha256; do
  if [ ! -x "$DIR/kube-apiserver-$version" ]; then
    fetch "$sha256" "kube-apiserver-$version" "https://dl.k8s.io/release/$version/bin/linux/amd64/kube-apiserver"
    install -m 0755 "$NEW/kube-apiserver-$version" "$DIR/kube-apiserver-$version"
  fi
done << 'EOF'
v1.34.11 7ef8286b3cda61c781bb7c529830f09be35481663311cba1b4eaa7255f183de1
v1.38.0 de50ec2634148f2682dd83842f5c601a37cca5a4ba76553b830019d6a9a8ef68
EOF
echo "$DIR"
