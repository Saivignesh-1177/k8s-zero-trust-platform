#!/usr/bin/env bash
# Delete the kind cluster and the registry container to free memory.
source "$(dirname "$0")/lib.sh"
need docker kind
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  kind delete cluster --name "$CLUSTER_NAME" --kubeconfig "$KUBECONFIG"
fi
docker rm -f "$REG_NAME" >/dev/null 2>&1 && log "registry container removed" || true
rm -f "$WORK/kubeconfig" "$WORK/ca.crt" "$WORK/empty.kubeconfig"
log "down: done (keys/ kept; delete it to rotate the signing key)"
