#!/usr/bin/env bash
# Shared settings for the lab scripts. Sourced, not executed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# Every path below is relative to the repo root so the same scripts work in
# Git Bash on Windows, Linux and macOS without path translation.
export MSYS_NO_PATHCONV=1

WORK=".work"
mkdir -p "$WORK"

CLUSTER_NAME="${CLUSTER_NAME:-zt}"
NODE="${CLUSTER_NAME}-control-plane"
REG_NAME="kind-registry"
REG_PORT="${REG_PORT:-5001}"
REG_IN="kind-registry:5000"        # registry name as seen from inside the cluster
REG_OUT="localhost:${REG_PORT}"    # registry name as seen from the host (push/sign)
IMAGE_TAG="v1.0.0"

REGISTRY_IMAGE="registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"
BUSYBOX_IMAGE="docker.io/library/busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"

KYVERNO_VERSION="v1.20.0"
# sha256 of the release's install.yaml. I checked it once against the
# Sigstore bundle published with the release (cosign verify-blob, identity
# https://github.com/kyverno/kyverno/...); pinning the hash means later runs
# do not depend on the network being honest.
KYVERNO_INSTALL_SHA256="a93cbe980ce77142f6a5b2c0fdee72a2aaa7b1d0434116d2adbed1909dc9483e"

# Kubeconfig stays inside the repo (gitignored) so the lab never touches
# ~/.kube/config.
export KUBECONFIG="$WORK/kubeconfig"

# Optional: directory holding kind/kubectl/cosign/kyverno/syft binaries.
if [ -n "${ZT_BIN:-}" ]; then export PATH="$ZT_BIN:$PATH"; fi

log()  { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need() { for t in "$@"; do command -v "$t" >/dev/null 2>&1 || die "missing tool: $t (put it on PATH or set ZT_BIN)"; done; }

# Absolute host path in a form Docker Desktop and kind accept on every OS.
native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else (cd "$1" && pwd); fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

python_bin() {
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys' >/dev/null 2>&1; then echo python3;
  else echo python; fi
}
