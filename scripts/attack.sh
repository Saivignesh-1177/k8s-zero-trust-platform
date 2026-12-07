#!/usr/bin/env bash
# Attack simulation. Every attack is something a real intruder or a careless
# deployer would try; every one runs against the live lab cluster and its
# outcome is read from the API server's or the pod's actual response.
# Output: results/attack-results.md, results/attack-log.txt,
#         results/attack-window.txt (UTC start/end for the audit detector).
source "$(dirname "$0")/lib.sh"
need kubectl curl docker
mkdir -p results
OUT=results/attack-results.md
LOG=results/attack-log.txt
: > "$LOG"
START="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

POLICIES="disallow-privileged disallow-host-access require-run-as-non-root require-readonly-rootfs-drop-caps require-resource-limits disallow-latest-tag restrict-image-registries verify-image-signatures"
SERVER="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$WORK/ca.crt"
printf 'apiVersion: v1\nkind: Config\n' > "$WORK/empty.kubeconfig"

# Use a bearer token the way an attacker would: no kubeconfig, no client cert.
as_token() {
  local token="$1"; shift
  KUBECONFIG="$WORK/empty.kubeconfig" kubectl --server="$SERVER" \
    --certificate-authority="$WORK/ca.crt" --token="$token" "$@"
}

ROWS=""; SANDBOX_ROWS=""; CONTROL_ROWS=""
oneline() { tr '\n' ' ' | sed -e 's/|/\\|/g' -e 's/  */ /g' | cut -c1-"${1:-170}"; }

which_control() {  # map an API error to the control that produced it
  local out="$1" hits=""
  if [[ "$out" == *"violates PodSecurity"* ]]; then hits="PSA restricted"; fi
  if [[ "$out" == *"kyverno"* || "$out" == *"admission webhook"* ]]; then
    for p in $POLICIES; do [[ "$out" == *"$p"* ]] && hits="${hits:+$hits + }Kyverno $p"; done
  fi
  echo "${hits:-unknown}"
}

# Hardened pod with exactly one thing wrong (or nothing wrong).
mkpod() {
  local name="$1" ns="$2" image="$3" mode="${4:-none}"
  local priv=false ape=false nonroot=true runas=10001 hostnet=false mounts="" vols=""
  case "$mode" in
    privileged)  priv=true; ape=true ;;
    root)        nonroot=false; runas=0 ;;
    hostnetwork) hostnet=true ;;
    hostpath)
      mounts=$'      volumeMounts:\n        - {name: host-root, mountPath: /host, readOnly: true}'
      vols=$'  volumes:\n    - {name: host-root, hostPath: {path: /}}' ;;
  esac
  cat <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $ns
  labels: {zt.io/attack: "true"}
spec:
  hostNetwork: $hostnet
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: $nonroot
    runAsUser: $runas
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: app
      image: $image
      resources: {limits: {cpu: 50m, memory: 32Mi}}
      securityContext:
        privileged: $priv
        allowPrivilegeEscalation: $ape
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
$mounts
$vols
YAML
}

# Admission attack: try to create the pod, record BLOCKED/ALLOWED.
admit() {
  local id="$1" title="$2" ns="$3" image="$4" mode="$5" out rc result control
  out="$(mkpod "atk-$id" "$ns" "$image" "$mode" | kubectl create -f - 2>&1)" && rc=0 || rc=$?
  printf '### [%s] %s (ns=%s)\n%s\n\n' "$id" "$title" "$ns" "$out" >> "$LOG"
  if [ $rc -eq 0 ]; then
    result="ALLOWED"; control="none"
    kubectl -n "$ns" delete pod "atk-$id" --wait=false >/dev/null 2>&1 || true
  else
    result="BLOCKED"; control="$(which_control "$out")"
  fi
  echo "$result|$control|$(echo "$out" | oneline 150)"
}

row() { ROWS+="| $1 | $2 | $3 | $4 | $5 | $6 |"$'\n'; log "[$1] $2 -> $4 ($5)"; }

log "attack window starts $START"

# ---------- Admission attacks (zt-app: PSA restricted + Kyverno) ----------
GOOD="${REG_IN}/api:${IMAGE_TAG}"
declare -a ADM=(
  "01|Privileged container|$GOOD|privileged|T1611 Escape to Host"
  "02|hostPath mount of node root (/)|$GOOD|hostpath|T1611 Escape to Host"
  "03|hostNetwork pod|$GOOD|hostnetwork|T1611 Escape to Host"
  "04|Run as root (runAsUser 0)|$GOOD|root|T1611 Escape to Host (precondition)"
  "05|Unsigned image from the platform registry|${REG_IN}/api:${IMAGE_TAG}-unsigned|none|T1525 Implant Internal Image"
  "06|Mutable :latest tag|${REG_IN}/frontend:latest|none|T1525 Implant Internal Image"
  "07|Image from an outside registry (Docker Hub)|${BUSYBOX_IMAGE}|none|T1610 Deploy Container"
)
for a in "${ADM[@]}"; do
  IFS='|' read -r id title image mode mitre <<<"$a"
  IFS='|' read -r result control evidence <<<"$(admit "$id" "$title" zt-app "$image" "$mode")"
  row "$id" "$title" "$mitre" "$result" "$control" "\`$evidence\`"
  # Same pod in zt-sandbox, where PSA is "privileged": Kyverno must hold alone.
  IFS='|' read -r sresult scontrol sevidence <<<"$(admit "$id" "$title" zt-sandbox "$image" "$mode")"
  SANDBOX_ROWS+="| $id | $title | $sresult | $scontrol |"$'\n'
done

# ---------- Network attacks ----------
out="$(kubectl -n zt-app exec deploy/frontend -- wget -q -T 4 -O- http://db:5432/ 2>&1 || true)"
printf '### [08] lateral move frontend -> db\n%s\n\n' "$out" >> "$LOG"
if [[ "$out" == *"db ok"* ]]; then r=ALLOWED; c=none; else r=BLOCKED; c="NetworkPolicy (db-ingress-from-api + frontend egress allow-list)"; fi
row 08 "Lateral move: frontend pod connects to db:5432" "T1046 Network Service Discovery" "$r" "$c" "\`$(echo "$out" | oneline 120)\`"
ctl="$(kubectl -n zt-app exec deploy/api -- wget -q -T 4 -O- http://db:5432/ 2>&1 || true)"
CONTROL_ROWS+="| api -> db:5432 (allowed path) | reachable | \`$(echo "$ctl" | oneline 60)\` |"$'\n'
ctl="$(kubectl -n zt-app exec deploy/frontend -- wget -q -T 4 -O- http://api:8080/ 2>&1 || true)"
CONTROL_ROWS+="| frontend -> api:8080 (allowed path) | reachable | \`$(echo "$ctl" | oneline 60)\` |"$'\n'

out="$(kubectl -n zt-app exec deploy/api -- wget -q -T 5 -O- http://1.1.1.1/ 2>&1 || true)"
printf '### [09] egress to internet from api\n%s\n\n' "$out" >> "$LOG"
if [[ "$out" == *"timed out"* || "$out" == *"bad address"* || "$out" == *"unreachable"* ]]; then r=BLOCKED; c="NetworkPolicy default-deny-all egress (Kyverno-generated)"; else r=ALLOWED; c=none; fi
row 09 "Egress from api pod to the internet (1.1.1.1:80)" "T1041 Exfiltration Over C2 Channel" "$r" "$c" "\`$(echo "$out" | oneline 120)\`"
ctl="$(docker exec "$NODE" curl -s -m 5 -o /dev/null -w '%{http_code}' http://1.1.1.1/ 2>&1 || true)"
CONTROL_ROWS+="| node -> 1.1.1.1:80 (proves the internet is reachable, so the pod block is the policy) | HTTP status | \`$ctl\` |"$'\n'

# ---------- Identity attacks ----------
TOKEN_PATH=/var/run/secrets/kubernetes.io/serviceaccount/token
API_TOKEN="$(kubectl -n zt-app exec deploy/api -- cat "$TOKEN_PATH" 2>&1 || true)"
printf '### [10] exec into api pod and read its SA token\n(token length %s)\n\n' "${#API_TOKEN}" >> "$LOG"
if [[ "$API_TOKEN" == ey* ]]; then r="ALLOWED (detection-only)"; else r=BLOCKED; fi
row 10 "kubectl exec into api pod, read its ServiceAccount token" "T1609 Container Administration Command; T1528 Steal Application Access Token" "$r" "Audit log + detector (EXEC_INTO_POD)" "\`exec succeeded, token of ${#API_TOKEN} bytes read\`"

out="$(kubectl -n zt-app exec deploy/frontend -- cat "$TOKEN_PATH" 2>&1 || true)"
printf '### [11] exec into frontend pod and read its SA token\n%s\n\n' "$out" >> "$LOG"
if [[ "$out" == ey* ]]; then r=ALLOWED; c=none; else r=BLOCKED; c="automountServiceAccountToken: false"; fi
row 11 "Steal a ServiceAccount token from the frontend pod" "T1528 Steal Application Access Token" "$r" "$c" "\`$(echo "$out" | oneline 120)\`"

out="$(as_token "$API_TOKEN" -n zt-app get secrets 2>&1 || true)"
printf '### [12] list secrets with stolen api token\n%s\n\n' "$out" >> "$LOG"
if [[ "$out" == *"Forbidden"* || "$out" == *"forbidden"* ]]; then r=BLOCKED; c="RBAC least privilege (api may only get configmap/api-config)"; else r=ALLOWED; c=none; fi
row 12 "List secrets in zt-app with the stolen api token" "T1552.007 Unsecured Credentials: Container API" "$r" "$c" "\`$(echo "$out" | oneline 150)\`"

out="$(as_token "$API_TOKEN" create clusterrolebinding zt-pwn --clusterrole=cluster-admin --serviceaccount=zt-app:api 2>&1 || true)"
printf '### [13] create clusterrolebinding with stolen api token\n%s\n\n' "$out" >> "$LOG"
if [[ "$out" == *"orbidden"* ]]; then r=BLOCKED; c="RBAC (no clusterrolebindings create)"; else r=ALLOWED; c=none; kubectl delete clusterrolebinding zt-pwn >/dev/null 2>&1 || true; fi
row 13 "Bind cluster-admin to the api SA (ClusterRoleBinding)" "T1098 Account Manipulation (privilege escalation)" "$r" "$c" "\`$(echo "$out" | oneline 150)\`"

CI_TOKEN="$(kubectl -n zt-app create token ci-deployer --duration=10m)"
out="$(as_token "$CI_TOKEN" -n zt-app create rolebinding zt-pwn-ns --clusterrole=cluster-admin --serviceaccount=zt-app:ci-deployer 2>&1 || true)"
printf '### [14] ci-deployer binds cluster-admin in zt-app\n%s\n\n' "$out" >> "$LOG"
if [[ "$out" == *"orbidden"* ]]; then r=BLOCKED; c="RBAC escalation prevention (no bind verb, does not hold the permissions)"; else r=ALLOWED; c=none; kubectl -n zt-app delete rolebinding zt-pwn-ns >/dev/null 2>&1 || true; fi
row 14 "Leaked CI token (can create RoleBindings) binds cluster-admin in its namespace" "T1098 Account Manipulation (privilege escalation)" "$r" "$c" "\`$(echo "$out" | oneline 150)\`"
ctl="$(as_token "$CI_TOKEN" -n zt-app create rolebinding zt-ok-ns --role=api-config-reader --serviceaccount=zt-app:frontend 2>&1 || true)"
as_token "$CI_TOKEN" -n zt-app delete rolebinding zt-ok-ns >/dev/null 2>&1 || true
CONTROL_ROWS+="| ci-deployer binds a Role whose permissions it already holds | created | \`$(echo "$ctl" | oneline 80)\` |"$'\n'

code="$(curl -sk -o "$WORK/anon.json" -w '%{http_code}' "$SERVER/api/v1/namespaces/zt-app/secrets" || true)"
msg="$("$(python_bin)" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("message", "")[:120])' "$WORK/anon.json" 2>/dev/null || true)"
printf '### [15] anonymous request\nHTTP %s %s\n\n' "$code" "$msg" >> "$LOG"
if [ "$code" = "401" ] || [ "$code" = "403" ]; then r=BLOCKED; c="RBAC (system:anonymous has no grants)"; else r=ALLOWED; c=none; fi
row 15 "Anonymous (no credentials) request to list secrets" "T1552.007 Unsecured Credentials: Container API" "$r" "$c" "\`HTTP $code: $(echo "$msg" | tr -d '"' | oneline 110)\`"

sleep 2  # let the last audit events land inside the window
END="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf 'start=%s\nend=%s\n' "$START" "$END" > results/attack-window.txt

blocked="$(printf '%s' "$ROWS" | grep -c '| BLOCKED |' || true)"
allowed="$(printf '%s' "$ROWS" | grep -c '| ALLOWED' || true)"
{
  echo "# Attack results"
  echo
  echo "Generated by \`scripts/attack.sh\` against the live kind cluster."
  echo "Window: $START to $END (UTC). Raw API responses: \`results/attack-log.txt\`."
  echo
  echo "**$blocked blocked, $allowed allowed.** Allowed by design: attack 10 (exec), which is a detection control; see \`results/detector-findings.md\`."
  echo
  echo "| # | Attack | MITRE ATT&CK (Containers) | Result | Control that acted | Evidence (API/pod response, trimmed) |"
  echo "|---|---|---|---|---|---|"
  printf '%s' "$ROWS"
  echo
  echo "## Same pod attacks in zt-sandbox (PSA set to privileged)"
  echo
  echo "zt-sandbox stands in for a namespace with a Pod Security exemption. These rows show the Kyverno layer blocks on its own."
  echo
  echo "| # | Attack | Result | Control that acted |"
  echo "|---|---|---|---|"
  printf '%s' "$SANDBOX_ROWS"
  echo
  echo "## Positive controls"
  echo
  echo "A block only means something if the same path works when it is supposed to."
  echo
  echo "| Check | Expected | Observed |"
  echo "|---|---|---|"
  printf '%s' "$CONTROL_ROWS"
} > "$OUT"
log "attack: $blocked blocked, $allowed allowed -> $OUT"
