#!/usr/bin/env bash
# Build, SBOM, sign and push the demo images; apply policies; deploy the app.
source "$(dirname "$0")/lib.sh"
need docker kubectl cosign
PY="$(python_bin)"
mkdir -p keys results/sbom

# 1. Signing key. Generated locally, never committed (keys/ is gitignored).
if [ ! -f keys/cosign.key ]; then
  log "generating cosign key pair in keys/"
  if [ ! -f keys/.cosign-password ]; then
    "$PY" -c 'import secrets; print(secrets.token_urlsafe(24))' > keys/.cosign-password
  fi
  COSIGN_PASSWORD="$(cat keys/.cosign-password)" cosign generate-key-pair --output-key-prefix keys/cosign >/dev/null
fi
export COSIGN_PASSWORD="$(cat keys/.cosign-password)"

# 2. Images. Signed: frontend, api, db (+ frontend:latest, same digest).
#    Unsigned on purpose: api:v1.0.0-unsigned (used by attack 5).
sign() {
  local ref="$1" digest
  digest="$(docker inspect --format '{{index .RepoDigests 0}}' "$ref")"
  log "signing $digest"
  cosign sign --yes --key keys/cosign.key --tlog-upload=false \
    --new-bundle-format=false --use-signing-config=false "$digest" >/dev/null 2>"$WORK/cosign-sign.log" \
    || { cat "$WORK/cosign-sign.log" >&2; die "cosign sign failed for $ref"; }
}
for tier in frontend api db; do
  ref="${REG_OUT}/${tier}:${IMAGE_TAG}"
  log "building $ref"
  docker build -q --build-arg "TIER=$tier" -t "$ref" apps/image >/dev/null
  docker push -q "$ref" >/dev/null
  sign "$ref"
done
docker tag "${REG_OUT}/frontend:${IMAGE_TAG}" "${REG_OUT}/frontend:latest"
docker push -q "${REG_OUT}/frontend:latest" >/dev/null
docker build -q --build-arg "TIER=api-unsigned" -t "${REG_OUT}/api:${IMAGE_TAG}-unsigned" apps/image >/dev/null
docker push -q "${REG_OUT}/api:${IMAGE_TAG}-unsigned" >/dev/null
log "pushed unsigned image ${REG_OUT}/api:${IMAGE_TAG}-unsigned (not signed on purpose)"

# 3. SBOMs. `docker sbom` was removed from recent Docker releases, so use syft.
if command -v syft >/dev/null 2>&1; then
  for tier in frontend api db; do
    syft scan "registry:${REG_OUT}/${tier}:${IMAGE_TAG}" -q -o "spdx-json=results/sbom/${tier}.spdx.json" \
      2>/dev/null || SYFT_REGISTRY_INSECURE_USE_HTTP=true syft scan "registry:${REG_OUT}/${tier}:${IMAGE_TAG}" -q -o "spdx-json=results/sbom/${tier}.spdx.json"
  done
  log "SBOMs written to results/sbom/"
else
  log "syft not found: SBOM step skipped (see README)"
fi

# 4. Policies. Render the public key into the verify policy.
"$PY" - "$WORK/verify-image-signatures.yaml" <<'PYEOF'
import sys
pub = open("keys/cosign.pub").read().strip().splitlines()
src = open("policies/verify-image-signatures.yaml").read()
indent = " " * 12
out = src.replace("__COSIGN_PUBLIC_KEY__", ("\n" + indent).join(pub))
open(sys.argv[1], "w", newline="\n").write(out)
PYEOF
for f in policies/*.yaml; do
  [ "$(basename "$f")" = "verify-image-signatures.yaml" ] && continue
  kubectl apply -f "$f" >/dev/null
done
kubectl apply -f "$WORK/verify-image-signatures.yaml" >/dev/null
# Wait until every policy reports ready (webhook configured and RBAC granted).
log "waiting for policies to report ready"
for kind in validatingpolicies imagevalidatingpolicies generatingpolicies; do
  for p in $(kubectl get "$kind" -o name); do
    kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true "$p" --timeout=120s >/dev/null       || die "$p did not become ready: $(kubectl get "$p" -o jsonpath='{.status.conditionStatus.conditions}')"
  done
done
sleep 5   # webhook configuration propagation

# 5. Namespaces (the generate policy adds default-deny-all to each).
kubectl apply -f apps/manifests/00-namespaces.yaml >/dev/null
for ns in zt-app zt-sandbox; do
  for i in $(seq 1 30); do
    kubectl -n "$ns" get netpol default-deny-all >/dev/null 2>&1 && break
    sleep 2
  done
  kubectl -n "$ns" get netpol default-deny-all >/dev/null || die "default-deny-all was not generated in $ns"
done
log "default-deny-all generated in zt-app and zt-sandbox"

# 6. App: identity, a random DB secret (never in git), workloads, network.
kubectl apply -f apps/manifests/10-identity.yaml >/dev/null
if ! kubectl -n zt-app get secret db-credentials >/dev/null 2>&1; then
  kubectl -n zt-app create secret generic db-credentials \
    --from-literal=password="$("$PY" -c 'import secrets; print(secrets.token_urlsafe(18))')" >/dev/null
fi
kubectl apply -f apps/manifests/30-network.yaml >/dev/null
kubectl apply -f apps/manifests/20-workloads.yaml >/dev/null
for d in frontend api db; do kubectl -n zt-app rollout status "deploy/$d" --timeout=180s; done

# 7. Positive controls: the allowed paths must work, otherwise "blocked"
#    results later would prove nothing.
fe_api="$(kubectl -n zt-app exec deploy/frontend -- wget -q -T 3 -O- http://api:8080/ 2>&1 || true)"
api_db="$(kubectl -n zt-app exec deploy/api -- wget -q -T 3 -O- http://db:5432/ 2>&1 || true)"
log "positive control frontend -> api: $fe_api"
log "positive control api -> db:       $api_db"
[[ "$fe_api" == *"api ok"* && "$api_db" == *"db ok"* ]] || die "allowed paths are not working; fix before attacking"
log "deploy: done"
