#!/usr/bin/env bash
# Offline tests: Python detector unit tests and Kyverno CLI policy tests.
# No cluster needed. Uses the kyverno CLI from PATH (or ZT_BIN); if it is not
# installed but Docker is, runs the same CLI release from its container image,
# pinned by digest.
source "$(dirname "$0")/lib.sh"
PY="$(python_bin)"
KYVERNO_CLI_IMAGE="ghcr.io/kyverno/kyverno-cli:${KYVERNO_VERSION}@sha256:bd2b8b7c9d550ecf04e0bacaf351adce2f82ce67fd3f291075edcee7f8ab4ab4"

log "detector unit tests"
"$PY" -m unittest discover -s detector -v
if command -v kyverno >/dev/null 2>&1; then
  log "kyverno CLI policy tests"
  kyverno test policies/tests
elif command -v docker >/dev/null 2>&1; then
  log "kyverno CLI policy tests (kyverno not on PATH, using ${KYVERNO_CLI_IMAGE%@*} in Docker)"
  docker run --rm -v "$(native_path "$ROOT"):/work" -w /work "$KYVERNO_CLI_IMAGE" test policies/tests
else
  die "kyverno CLI not found and Docker not available (set ZT_BIN or add kyverno to PATH)"
fi
