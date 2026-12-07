#!/usr/bin/env bash
# Full run: up -> deploy -> attack -> evidence. Run scripts/down.sh afterwards.
set -euo pipefail
here="$(dirname "$0")"
bash "$here/up.sh"
bash "$here/deploy.sh"
bash "$here/attack.sh"
bash "$here/evidence.sh"
