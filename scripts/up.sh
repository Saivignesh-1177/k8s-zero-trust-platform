#!/usr/bin/env bash
# Create the registry and a single-node kind cluster with audit logging,
# prove the CNI enforces NetworkPolicy, then install Kyverno.
source "$(dirname "$0")/lib.sh"
need docker kind kubectl curl

# 1. Local registry (registry:2) on 127.0.0.1 only.
if ! docker inspect "$REG_NAME" >/dev/null 2>&1; then
  log "starting registry $REG_NAME on 127.0.0.1:$REG_PORT"
  docker run -d --restart=no --name "$REG_NAME" -p "127.0.0.1:${REG_PORT}:5000" "$REGISTRY_IMAGE" >/dev/null
else
  docker start "$REG_NAME" >/dev/null
fi

# 2. kind cluster. The audit policy directory is bind-mounted into the node.
if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  log "cluster $CLUSTER_NAME already exists"
else
  audit_dir="$(native_path "$ROOT/cluster/audit")"
  sed "s|__AUDIT_POLICY_DIR__|${audit_dir}|" cluster/kind-config.yaml > "$WORK/kind-config.yaml"
  log "creating kind cluster $CLUSTER_NAME"
  kind create cluster --name "$CLUSTER_NAME" --config "$WORK/kind-config.yaml" --kubeconfig "$KUBECONFIG" --wait 180s
fi

# 3. Put the registry on the kind network and tell containerd how to reach it.
docker network connect kind "$REG_NAME" 2>/dev/null || true
docker exec "$NODE" mkdir -p "/etc/containerd/certs.d/${REG_IN}"
printf '[host."http://%s"]\n  capabilities = ["pull", "resolve"]\n' "$REG_IN" \
  | docker exec -i "$NODE" tee "/etc/containerd/certs.d/${REG_IN}/hosts.toml" >/dev/null

# Confirm the API server picked up the audit flags.
docker exec "$NODE" test -s /var/log/kubernetes/audit/audit.log || die "audit log is empty or missing"
log "audit log is being written on the node"

# 4. Prove NetworkPolicy enforcement before relying on it.
bash scripts/verify-cni.sh

# 5. Kyverno from the pinned release manifest.
if [ ! -f "$WORK/kyverno-install.yaml" ]; then
  log "downloading Kyverno $KYVERNO_VERSION install.yaml"
  curl -fsSL -o "$WORK/kyverno-install.yaml" \
    "https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}/install.yaml"
fi
got="$(sha256_of "$WORK/kyverno-install.yaml")"
[ "$got" = "$KYVERNO_INSTALL_SHA256" ] || die "kyverno install.yaml sha256 mismatch: $got"
log "kyverno install.yaml sha256 verified"
kubectl apply --server-side --force-conflicts -f "$WORK/kyverno-install.yaml" >/dev/null
# Let Kyverno read pods/ephemeralcontainers (see the file for why).
kubectl apply -f platform/kyverno-ephemeral-rbac.yaml >/dev/null

# Memory budget (8 GB laptop): this lab uses no cleanup policies and reads
# admission results from the API response, so two controllers are scaled to 0.
kubectl -n kyverno scale deploy kyverno-cleanup-controller kyverno-reports-controller --replicas=0 >/dev/null
kubectl -n kyverno rollout status deploy/kyverno-admission-controller --timeout=300s
kubectl -n kyverno rollout status deploy/kyverno-background-controller --timeout=300s
log "up: done"
