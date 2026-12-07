#!/usr/bin/env bash
# Offline tests: Python detector unit tests and Kyverno CLI policy tests.
source "$(dirname "$0")/lib.sh"
PY="$(python_bin)"
log "detector unit tests"
"$PY" -m unittest discover -s detector -v
if command -v kyverno >/dev/null 2>&1; then
  log "kyverno CLI policy tests"
  kyverno test policies/tests
else
  die "kyverno CLI not found (set ZT_BIN or add it to PATH)"
fi
