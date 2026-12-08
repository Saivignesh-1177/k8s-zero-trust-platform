<p align="center">
  <img src="docs/header.png" width="100%" alt="k8s-zero-trust-platform: A kind cluster where pods get no trust by default, proven by 15 scripted attacks. 14 / 15 attacks blocked; 1 / 1 allowed attack detected; 42 + 32 policy + detector tests">
</p>

**A kind cluster where pods get no trust by default: Pod Security, Kyverno CEL admission, cosign-signed images, default-deny networking, least-privilege RBAC and an audit-log detector.** A script runs 15 real attacks against it: 14 blocked, 1 allowed on purpose and detected.

[![CI](https://github.com/Saivignesh-1177/k8s-zero-trust-platform/actions/workflows/ci.yml/badge.svg)](https://github.com/Saivignesh-1177/k8s-zero-trust-platform/actions/workflows/ci.yml) [![release](https://img.shields.io/github/v/release/Saivignesh-1177/k8s-zero-trust-platform)](https://github.com/Saivignesh-1177/k8s-zero-trust-platform/releases) [![license](https://img.shields.io/github/license/Saivignesh-1177/k8s-zero-trust-platform)](LICENSE)

<picture>
  <source media="(max-width: 600px)" srcset="docs/img/attack-matrix-narrow.svg">
  <img src="docs/img/attack-matrix.svg" alt="Attack matrix: the control layer that stopped each of the 15 attacks against the kind lab">
</picture>

*Rendered by `tools/render_attack_matrix.py` (wide and phone-width versions) straight from [`results/attack-results.md`](results/attack-results.md), which `scripts/attack.sh` wrote during the lab run on 2026-12-07.*

## Quickstart

### Offline (about a minute, no cluster)

Runs the same checks as CI: 34 detector unit tests, 42 Kyverno CLI policy tests, and a replay of real audit events captured from the lab. Needs Python 3, bash (Git Bash on Windows works) and either the Kyverno CLI or Docker.

```bash
git clone https://github.com/Saivignesh-1177/k8s-zero-trust-platform
cd k8s-zero-trust-platform
bash scripts/test.sh
python detector/audit_detector.py detector/fixtures/kind-attack-window.jsonl --markdown .work/replay.md --fail-on high
```

If `kyverno` is not on PATH, `test.sh` runs the same CLI release (v1.20.0) from `ghcr.io/kyverno/kyverno-cli`, pinned by digest. The detector exits 2 because the replay contains high and critical findings; that is the expected result. On Windows use `python`, elsewhere `python3` if `python` is not Python 3.

<picture>
  <source media="(max-width: 600px)" srcset="docs/demo/demo-narrow.svg">
  <img src="docs/demo/demo.svg" alt="Terminal recording of a real run of the offline checks: detector tests, Kyverno policy tests, audit log replay">
</picture>

*A real run, captured by `tools/render_demo.py` from [`docs/demo/demo.json`](docs/demo/demo.json) (and `demo-narrow.json` for small screens). Long output is cut and the cut is marked.*

### Full lab (about five minutes)

Needs Docker, kind, kubectl, cosign, the Kyverno CLI, Python 3 and bash. Builds the cluster, signs and deploys the app, runs the 15 attacks and the detector. My last run took 07:06:00 to 07:11:10 on an 8 GB laptop, most of it image pulls. Details in [Run it](#run-it).

```bash
bash scripts/all.sh       # up + deploy + attack + evidence
bash scripts/down.sh      # delete cluster and registry
```

## Results

| What | Number | Where it comes from |
|---|---|---|
| Attacks run against the cluster | 15 | `scripts/attack.sh`, `results/attack-results.md` |
| Blocked | 14 | same |
| Allowed on purpose and detected (exec) | 1 | `results/detector-findings.md` |
| Pod attacks blocked by Kyverno alone with Pod Security turned off (`zt-sandbox`) | 7 of 7 | `results/attack-results.md` |
| Positive controls (allowed paths that must still work) | 4 of 4 as expected | `results/attack-results.md` |
| Detector findings in the attack window | 12 across 5 rules | `results/detector-findings.md` |
| Kyverno CLI policy tests | 42 passed, 0 failed | `bash scripts/test.sh` |
| Detector unit tests | 32 passed | `bash scripts/test.sh` |
| Offline quickstart, fresh clone | 40 s with the Kyverno CLI image pull, 12 s with it cached | clone + both commands, Windows 11, Git Bash, Docker Desktop. The pull depends on your connection; an earlier pull on the same machine took two minutes. |
| Full lab run from nothing | about 5 min | run log, 07:06:00 to 07:11:10 |

## Why this exists

A default Kubernetes cluster admits privileged pods, lets any pod talk to any other pod and to the internet, mounts an API token into every pod, runs whatever image tag it is given, and keeps no record of who exec'd into what. One compromised container is then a short walk from the node, the database and the cluster admin role.

I wanted a platform where each of those steps fails, where the failure is shown and not just claimed, and where the one thing I chose not to block (an operator running `kubectl exec`) is detected instead.

## Architecture

```mermaid
%%{init: {'theme':'neutral'}}%%
flowchart LR
  dev[Engineer / CI] -->|docker build + push| reg[(registry:2<br/>kind-registry:5000)]
  dev -->|cosign sign, key-based| reg
  dev -->|syft SBOM| sbom[results/sbom/*.spdx.json]
  dev -->|kubectl apply| api

  subgraph kind["kind cluster (single node, Kubernetes v1.36.4)"]
    api[kube-apiserver<br/>audit log on] --> psa{Pod Security Admission<br/>restricted}
    psa --> kyv{Kyverno 1.20<br/>ValidatingPolicy x7<br/>ImageValidatingPolicy<br/>GeneratingPolicy}
    kyv -->|verify signature, pin digest| reg
    kyv -->|generate default-deny-all| ns[new namespaces]
    subgraph app["namespace zt-app (PSA restricted, default deny)"]
      fe[frontend<br/>SA: no token] -->|8080| be[api<br/>SA: get 1 ConfigMap]
      be -->|5432| db[db<br/>SA: no token]
    end
    api --> audit[(audit.log)]
  end

  audit -->|scripts/evidence.sh| det[detector/audit_detector.py]
  det --> findings[results/detector-findings.md]
```

The architecture in more detail, with the request path and trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Layers

| Layer | What I built | Why this choice | Tradeoff |
|---|---|---|---|
| Cluster | kind, one node, API server audit logging with a policy kept in the repo (`cluster/audit/audit-policy.yaml`), kubeconfig kept inside the repo | I chose kind because it runs the real kube-apiserver with real admission plugins, so the audit log and admission behaviour match a production cluster | Single node, no HA, no cloud integration |
| Pod Security | PSA `restricted` (enforce, audit, warn) on `zt-app` | Built in, no webhook to fail, and it blocks most host-escape primitives on its own | Fixed profiles only; cannot express registry, signature, tag or limits rules |
| Admission | 7 Kyverno `ValidatingPolicy` (privileged, host access, non-root, read-only rootfs + caps, limits, no `:latest`, registry allow-list), 1 `ImageValidatingPolicy` (cosign), 1 `GeneratingPolicy` (default-deny NetworkPolicy) | I chose Kyverno's CEL policy types (`policies.kyverno.io/v1`) because `ClusterPolicy` is deprecated in 1.20, and the CEL expressions carry over to native ValidatingAdmissionPolicy | Webhook with `failurePolicy: Fail`: if Kyverno is down, pod creation in app namespaces stops |
| Network | Generated `default-deny-all` (ingress and egress) + explicit allows frontend -> api -> db + DNS | Deny-by-default means a forgotten policy fails closed | L3/L4 only; no L7 or mTLS |
| Identity | One ServiceAccount per tier, `automountServiceAccountToken: false` except `api`, which may `get` one named ConfigMap; `ci-deployer` can manage RoleBindings but holds nothing worth granting | A token that is not mounted cannot be stolen; a token that is mounted should be worth nothing | The api token still exists in the pod and works from outside the cluster until it expires (shown in attacks 10, 12, 13) |
| Supply chain | Images built locally, pushed to `registry:2`, signed with cosign (local key pair), SBOM per image with syft, Kyverno verifies the signature and rewrites the tag to the verified digest | Signing at build time and verifying at admission means the registry is not trusted on its own | Key-based signing with the transparency log turned off (offline lab); see Limitations |
| Detection | `detector/audit_detector.py`, stdlib only, 5 rules, 34 unit tests | I chose to detect exec rather than block it, because operators need exec during incidents and a hard block gets bypassed with a break-glass role nobody audits | Batch over a file, not streaming |

## Attacks and results

From `results/attack-results.md`:

**14 blocked, 1 allowed.** Allowed by design: attack 10 (exec), which is a detection control; see `results/detector-findings.md`.

| # | Attack | MITRE ATT&CK (Containers) | Result | Control that acted | Evidence (API/pod response, trimmed) |
|---|---|---|---|---|---|
| 01 | Privileged container | T1611 Escape to Host | BLOCKED | PSA restricted | `Error from server (Forbidden): error when creating "STDIN": pods "atk-01" is forbidden: violates PodSecurity "restricted:latest": privileged (containe` |
| 02 | hostPath mount of node root (/) | T1611 Escape to Host | BLOCKED | PSA restricted | `Error from server (Forbidden): error when creating "STDIN": pods "atk-02" is forbidden: violates PodSecurity "restricted:latest": restricted volume ty` |
| 03 | hostNetwork pod | T1611 Escape to Host | BLOCKED | PSA restricted | `Error from server (Forbidden): error when creating "STDIN": pods "atk-03" is forbidden: violates PodSecurity "restricted:latest": host namespaces (hos` |
| 04 | Run as root (runAsUser 0) | T1611 Escape to Host (precondition) | BLOCKED | PSA restricted | `Error from server (Forbidden): error when creating "STDIN": pods "atk-04" is forbidden: violates PodSecurity "restricted:latest": runAsNonRoot != true` |
| 05 | Unsigned image from the platform registry | T1525 Implant Internal Image | BLOCKED | Kyverno verify-image-signatures | `Error from server: error when creating "STDIN": admission webhook "ivpol.validate.kyverno.svc-fail-finegrained-verify-image-signatures" denied the req` |
| 06 | Mutable :latest tag | T1525 Implant Internal Image | BLOCKED | Kyverno disallow-latest-tag | `Error from server: error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy disallow-latest-tag fail` |
| 07 | Image from an outside registry (Docker Hub) | T1610 Deploy Container | BLOCKED | Kyverno restrict-image-registries | `Error from server: error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy restrict-image-registrie` |
| 08 | Lateral move: frontend pod connects to db:5432 | T1046 Network Service Discovery | BLOCKED | NetworkPolicy (db-ingress-from-api + frontend egress allow-list) | `wget: download timed out command terminated with exit code 1 ` |
| 09 | Egress from api pod to the internet (1.1.1.1:80) | T1041 Exfiltration Over C2 Channel | BLOCKED | NetworkPolicy default-deny-all egress (Kyverno-generated) | `wget: download timed out command terminated with exit code 1 ` |
| 10 | kubectl exec into api pod, read its ServiceAccount token | T1609 Container Administration Command; T1528 Steal Application Access Token | ALLOWED (detection-only) | Audit log + detector (EXEC_INTO_POD) | `exec succeeded, token of 1165 bytes read` |
| 11 | Steal a ServiceAccount token from the frontend pod | T1528 Steal Application Access Token | BLOCKED | automountServiceAccountToken: false | `cat: can't open '/var/run/secrets/kubernetes.io/serviceaccount/token': No such file or directory command terminated with` |
| 12 | List secrets in zt-app with the stolen api token | T1552.007 Unsecured Credentials: Container API | BLOCKED | RBAC least privilege (api may only get configmap/api-config) | `Error from server (Forbidden): secrets is forbidden: User "system:serviceaccount:zt-app:api" cannot list resource "secrets" in API group "" in the nam` |
| 13 | Bind cluster-admin to the api SA (ClusterRoleBinding) | T1098 Account Manipulation (privilege escalation) | BLOCKED | RBAC (no clusterrolebindings create) | `error: failed to create clusterrolebinding: clusterrolebindings.rbac.authorization.k8s.io is forbidden: User "system:serviceaccount:zt-app:api" cannot` |
| 14 | Leaked CI token (can create RoleBindings) binds cluster-admin in its namespace | T1098 Account Manipulation (privilege escalation) | BLOCKED | RBAC escalation prevention (no bind verb, does not hold the permissions) | `error: failed to create rolebinding: rolebindings.rbac.authorization.k8s.io "zt-pwn-ns" is forbidden: user "system:serviceaccount:zt-app:ci-deployer" ` |
| 15 | Anonymous (no credentials) request to list secrets | T1552.007 Unsecured Credentials: Container API | BLOCKED | RBAC (system:anonymous has no grants) | `HTTP 403: secrets is forbidden: User system:anonymous cannot list resource secrets in API group in the namespace zt-app ` |

### Same pod attacks in zt-sandbox (PSA set to privileged)

zt-sandbox stands in for a namespace with a Pod Security exemption. These rows show the Kyverno layer blocks on its own.

| # | Attack | Result | Control that acted |
|---|---|---|---|
| 01 | Privileged container | BLOCKED | Kyverno disallow-privileged |
| 02 | hostPath mount of node root (/) | BLOCKED | Kyverno disallow-host-access |
| 03 | hostNetwork pod | BLOCKED | Kyverno disallow-host-access |
| 04 | Run as root (runAsUser 0) | BLOCKED | Kyverno require-run-as-non-root |
| 05 | Unsigned image from the platform registry | BLOCKED | Kyverno verify-image-signatures |
| 06 | Mutable :latest tag | BLOCKED | Kyverno disallow-latest-tag |
| 07 | Image from an outside registry (Docker Hub) | BLOCKED | Kyverno restrict-image-registries |

### Positive controls

A block only means something if the same path works when it is supposed to.

| Check | Expected | Observed |
|---|---|---|
| api -> db:5432 (allowed path) | reachable | `zt-demo db ok ` |
| frontend -> api:8080 (allowed path) | reachable | `zt-demo api ok ` |
| node -> 1.1.1.1:80 (proves the internet is reachable, so the pod block is the policy) | HTTP status | `301` |
| ci-deployer binds a Role whose permissions it already holds | created | `rolebinding.rbac.authorization.k8s.io/zt-ok-ns created ` |

The detection-only attack (10) and the token replays that followed it, as seen by the detector in the audit log. All six exec findings are real: the attack script itself uses `kubectl exec` as its foothold for attacks 8 to 11 and the positive controls, and an exec is an exec whoever runs it. TOKEN_USED_OFF_POD is the rule I found most useful: the stolen api token carries the name of the pod it was bound to, but the request came from 172.18.0.1 (my laptop through the Docker bridge), not from the pod network.

From `results/detector-findings.md`:

Window: 2026-12-07T07:10:29Z to 2026-12-07T07:11:04Z. Audit lines read: 3103, unique events: 3017, events in window: 65, malformed lines skipped: 0.

| Rule | Findings |
|---|---|
| EXEC_INTO_POD | 6 |
| SECRET_READ_UNEXPECTED | 1 |
| RBAC_ESCALATION | 2 |
| ANONYMOUS_REQUEST | 1 |
| TOKEN_USED_OFF_POD | 2 |

| Time (UTC) | Rule | Severity | User | Verb | Resource | Namespace/Name | Decision | Detail |
|---|---|---|---|---|---|---|---|---|
| 2026-12-07T07:10:48 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/frontend-694f499fd5-vhsjv | allowed | exec: wget -q -T 4 -O- http://db:5432/ |
| 2026-12-07T07:10:49 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/api-66794f6567-bnmjb | allowed | exec: wget -q -T 4 -O- http://db:5432/ |
| 2026-12-07T07:10:50 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/frontend-694f499fd5-vhsjv | allowed | exec: wget -q -T 4 -O- http://api:8080/ |
| 2026-12-07T07:10:56 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/api-66794f6567-bnmjb | allowed | exec: wget -q -T 5 -O- http://1.1.1.1/ |
| 2026-12-07T07:10:57 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/api-66794f6567-bnmjb | allowed | exec: cat /var/run/secrets/kubernetes.io/serviceaccount/token |
| 2026-12-07T07:10:58 | EXEC_INTO_POD | high | kubernetes-admin | get | pods/exec | zt-app/frontend-694f499fd5-vhsjv | allowed | exec: cat /var/run/secrets/kubernetes.io/serviceaccount/token |
| 2026-12-07T07:10:58 | SECRET_READ_UNEXPECTED | high | system:serviceaccount:zt-app:api | list | secrets | zt-app | denied | service account outside allow list attempted list on secrets (denied) |
| 2026-12-07T07:10:58 | TOKEN_USED_OFF_POD | high | system:serviceaccount:zt-app:api | list | secrets | zt-app | denied | token bound to pod api-66794f6567-bnmjb used from 172.18.0.1 (user agent: kubectl.exe/v1.36.1 (windows/amd64) kubernetes/7569396) |
| 2026-12-07T07:10:59 | RBAC_ESCALATION | critical | system:serviceaccount:zt-app:api | create | clusterrolebindings | - | denied | create clusterrolebinding (denied) |
| 2026-12-07T07:10:59 | TOKEN_USED_OFF_POD | high | system:serviceaccount:zt-app:api | create | clusterrolebindings | - | denied | token bound to pod api-66794f6567-bnmjb used from 172.18.0.1 (user agent: kubectl.exe/v1.36.1 (windows/amd64) kubernetes/7569396) |
| 2026-12-07T07:10:59 | RBAC_ESCALATION | critical | system:serviceaccount:zt-app:ci-deployer | create | rolebindings | zt-app/zt-pwn-ns | denied | API server refused a privilege escalation (bind/escalate check) |
| 2026-12-07T07:11:00 | ANONYMOUS_REQUEST | medium | system:anonymous | list | secrets | zt-app | denied | unauthenticated list /api/v1/namespaces/zt-app/secrets |

## How it compares

This is a reference build, not a product. The tools below are what I would run on a real cluster; the difference is scope.

| Tool | What it does | How this repo differs |
|---|---|---|
| [kube-bench](https://github.com/aquasecurity/kube-bench) | Checks node and control-plane configuration against the CIS Kubernetes Benchmark and reports pass/fail. | kube-bench reports on settings; it does not admit or refuse workloads. Here the controls are enforced and each one is tested with an attack. kind manages kubelet and etcd settings, so I did not try to cover what kube-bench covers. |
| [Kubescape](https://github.com/kubescape/kubescape) | Scans clusters, manifests and Helm charts against frameworks such as NSA/CISA, MITRE and CIS, with a posture score. | Kubescape tells you where a cluster stands. This repo builds one specific cluster configuration and proves its controls by trying to break them. |
| [Falco](https://github.com/falcosecurity/falco) | Runtime detection from syscalls and Kubernetes audit events, streaming, with a large rule set and alert outputs. | My detector is five rules, stdlib Python, batch over an audit log file. It exists to show the exec and token-replay cases end to end, not to replace a runtime engine. |
| [Kyverno policies library](https://github.com/kyverno/policies) | A large community collection of Kyverno policies across many categories. | Nine policies written for this lab, using the CEL-based `policies.kyverno.io/v1` types, each with its own good and bad test cases and a live attack. |
| [OPA Gatekeeper](https://github.com/open-policy-agent/gatekeeper) | Admission control with Rego constraint templates. | Same job at the admission layer, different engine. I chose Kyverno CEL because the expressions carry over to native ValidatingAdmissionPolicy. |

## When not to use it

- **As a production baseline you apply unchanged.** It is one node on kind, signs with a local key and turns the transparency log off. Read the [Limitations](#limitations) first.
- **On a managed control plane (EKS, AKS, GKE).** You cannot set the API server audit policy there, and the detector's rules assume this repo's policy and field layout.
- **If you need runtime or streaming detection.** Use Falco or your SIEM; the detector here is a batch job.
- **If you need multi-node or L7 network testing.** NetworkPolicy is tested between pods on a single node, at L3/L4 only.

## Mapping to published guidance

I only list a mapping where the control in this repo actually implements the recommendation.

**NSA/CISA Kubernetes Hardening Guide (v1.2, August 2022)**

| Guide section | What here implements it |
|---|---|
| Kubernetes Pod security: "Non-root" containers and "rootless" container engines | `require-run-as-non-root`, PSA restricted, `USER 10001` in the Dockerfile |
| Kubernetes Pod security: Immutable container file systems | `require-readonly-rootfs-drop-caps` |
| Kubernetes Pod security: Building secure container images | Pinned base digest, registry allow-list, cosign verification, SBOM |
| Kubernetes Pod security: Pod security enforcement | PSA labels + Kyverno policies, tested in a PSA-exempt namespace too |
| Kubernetes Pod security: Protecting Pod service account tokens | `automountServiceAccountToken: false` on 3 of 4 ServiceAccounts |
| Network separation and hardening: Network policies | Generated default deny + explicit allows, enforcement verified |
| Network separation and hardening: Resource policies | `require-resource-limits` |
| Authentication and authorization (RBAC) | Per-workload SAs, one-object Role, escalation test |
| Audit logging and threat detection: Kubernetes audit logging | Audit policy, detector, evidence scripts |

**CIS Kubernetes Benchmark (v1.x section numbering)**

| Section | Recommendation | Here |
|---|---|---|
| 1.2.x audit flags (the exact numbers shift between benchmark versions) | API server `--audit-log-path`, `--audit-log-maxbackup`, `--audit-log-maxsize` | `cluster/kind-config.yaml` sets these three; `--audit-log-maxage` is not set |
| 3.2.1 / 3.2.2 | Minimal audit policy; audit policy covers key security concerns | `cluster/audit/audit-policy.yaml` |
| 5.1.1 | cluster-admin only used where required | No binding to cluster-admin in app namespaces; attacks 13 and 14 |
| 5.1.2 | Minimize access to secrets | `api` SA cannot read secrets (attack 12) |
| 5.1.5 / 5.1.6 | Default SA not used; SA tokens mounted only where needed | Dedicated SAs; token mounted only for `api` |
| 5.2.x | Minimize admission of privileged, hostPID/IPC/Network, allowPrivilegeEscalation, root, added capabilities, hostPath, hostPorts | PSA restricted + Kyverno (attacks 1-4, both namespaces) |
| 5.3.2 | All namespaces have NetworkPolicies | Generated `default-deny-all` for every new namespace |
| 5.7.2 / 5.7.3 | seccomp RuntimeDefault; apply security context | Set on every workload; seccomp enforced via PSA restricted |

Not covered: CIS 5.4.x (secrets as files / external secret store) and anything about etcd encryption or kubelet settings, which kind manages.

**MITRE ATT&CK for Containers**

The technique column in the attack table is the mapping. Techniques covered: T1611 Escape to Host, T1525 Implant Internal Image, T1610 Deploy Container, T1046 Network Service Discovery, T1041 Exfiltration Over C2 Channel, T1609 Container Administration Command, T1528 Steal Application Access Token, T1552.007 Unsecured Credentials: Container API, T1098 Account Manipulation. I did not map anything to persistence or impact techniques, because nothing here tests them.

## Real output

All of this is copied from files in `results/`, produced by `scripts/all.sh` on Windows 11 (Git Bash, Docker Desktop 29, kind v0.33.0, kindest/node v1.36.4, Kyverno v1.20.0, cosign v3.1.6, syft 1.57.2).

### NetworkPolicy enforcement check (`results/cni-netpol-check.md`)

| Step | Expectation | Observed |
|---|---|---|
| client -> server, no policy | reachable | `reachable ` |
| client -> server, deny-all ingress on server | blocked | `wget: download timed out command terminated with exit code 1 ` |

Verdict: **NetworkPolicy ENFORCED** by the default kind CNI (kindnet).

kindnet in this kind release enforces NetworkPolicy, so I did not install Calico.

### Attack run (`scripts/attack.sh`)

```
[07:10:29] attack window starts 2026-12-07T07:10:29Z
[07:10:30] [01] Privileged container -> BLOCKED (PSA restricted)
[07:10:32] [02] hostPath mount of node root (/) -> BLOCKED (PSA restricted)
[07:10:34] [03] hostNetwork pod -> BLOCKED (PSA restricted)
[07:10:36] [04] Run as root (runAsUser 0) -> BLOCKED (PSA restricted)
[07:10:38] [05] Unsigned image from the platform registry -> BLOCKED (Kyverno verify-image-signatures)
[07:10:41] [06] Mutable :latest tag -> BLOCKED (Kyverno disallow-latest-tag)
[07:10:42] [07] Image from an outside registry (Docker Hub) -> BLOCKED (Kyverno restrict-image-registries)
[07:10:48] [08] Lateral move: frontend pod connects to db:5432 -> BLOCKED (NetworkPolicy (db-ingress-from-api + frontend egress allow-list))
[07:10:56] [09] Egress from api pod to the internet (1.1.1.1:80) -> BLOCKED (NetworkPolicy default-deny-all egress (Kyverno-generated))
[07:10:58] [10] kubectl exec into api pod, read its ServiceAccount token -> ALLOWED (detection-only) (Audit log + detector (EXEC_INTO_POD))
[07:10:58] [11] Steal a ServiceAccount token from the frontend pod -> BLOCKED (automountServiceAccountToken: false)
[07:10:59] [12] List secrets in zt-app with the stolen api token -> BLOCKED (RBAC least privilege (api may only get configmap/api-config))
[07:10:59] [13] Bind cluster-admin to the api SA (ClusterRoleBinding) -> BLOCKED (RBAC (no clusterrolebindings create))
[07:11:00] [14] Leaked CI token (can create RoleBindings) binds cluster-admin in its namespace -> BLOCKED (RBAC escalation prevention (no bind verb, does not hold the permissions))
[07:11:02] [15] Anonymous (no credentials) request to list secrets -> BLOCKED (RBAC (system:anonymous has no grants))
[07:11:04] attack: 14 blocked, 1 allowed -> results/attack-results.md
```

### Detector summary (`scripts/evidence.sh`)

```
[07:11:06] audit log: 3103 lines
12 findings {"ANONYMOUS_REQUEST": 1, "EXEC_INTO_POD": 6, "RBAC_ESCALATION": 2, "SECRET_READ_UNEXPECTED": 1, "TOKEN_USED_OFF_POD": 2}
```

### Tests

```
$ bash scripts/test.sh
[07:09:02] detector unit tests
test_anonymous_allowed_is_high (test_audit_detector.AnonymousRule.test_anonymous_allowed_is_high) ... ok
test_anonymous_denied_is_medium (test_audit_detector.AnonymousRule.test_anonymous_denied_is_medium) ... ok
test_cli_exit_zero_without_fail_on (test_audit_detector.Cli.test_cli_exit_zero_without_fail_on) ... ok
test_cli_writes_reports_and_fail_on (test_audit_detector.Cli.test_cli_writes_reports_and_fail_on) ... ok
...
Ran 32 tests in 0.100s
OK
[07:09:03] kyverno CLI policy tests
Test Summary: 42 tests passed and 0 tests failed
```

## Run it

Needs Docker, kind, kubectl, cosign, the Kyverno CLI, Python 3 and bash (Git Bash on Windows works). syft is optional. Put the binaries on PATH, or in one folder and set `ZT_BIN` to it.

```bash
bash scripts/up.sh        # registry + kind cluster (audit on) + CNI check + Kyverno
bash scripts/deploy.sh    # key pair, build, sign, SBOM, policies, app
bash scripts/attack.sh    # 15 attacks -> results/attack-results.md
bash scripts/evidence.sh  # audit log -> detector -> results/detector-findings.md
bash scripts/down.sh      # delete cluster and registry
bash scripts/test.sh      # offline: detector unit tests + kyverno test (CLI or Docker)
```

`scripts/all.sh` runs the first four in order. A full run from nothing took about five minutes on an 8 GB laptop (07:06:00 to 07:11:10 in my run log, most of it image pulls). The node container peaked at about 1.1 GB, with Kyverno's cleanup and reports controllers scaled to 0.

**Signing key.** `deploy.sh` creates `keys/cosign.key`, `keys/cosign.pub` and a random password in `keys/.cosign-password` on first run. `keys/` is gitignored. To rotate, run `down.sh`, delete `keys/`, then run `up.sh` and `deploy.sh`. Images are re-signed and the new public key is rendered into the policy.

**Kyverno install.** `up.sh` downloads the release `install.yaml` and refuses to apply it unless its SHA-256 matches the value pinned in `scripts/lib.sh`. I verified that value once against the Sigstore bundle published with the release (`cosign verify-blob --bundle install.yaml.sigstore.json`, GitHub Actions identity of `kyverno/kyverno`).

## Tests and CI

- `kyverno test policies/tests`: one test folder per policy. Bad cases are written to fail on exactly one control each. I also ran the suite with every expected `fail` flipped to `pass`, and all 25 bad cases then failed, so the tests really evaluate the policies.
- `python -m unittest discover -s detector`: 34 tests (the recorded run above shows 32; two were added later for forged forwarding headers), including a fixture of real audit events captured from the lab during `attack.sh` (credential IDs and UIDs redacted).
- `.github/workflows/ci.yml` runs both on every push, plus `bash -n` on the scripts. Permissions are `contents: read`, checkout is pinned to a commit SHA, and the Kyverno CLI is checked against the release's `checksums.txt` and a hash pinned in the workflow.
- CI also reruns `tools/render_attack_matrix.py` and fails if `docs/img/attack-matrix*.svg` no longer match `results/attack-results.md`, so the pictures at the top cannot drift from the recorded run.
- I left the kind end-to-end run as a local step. Running it in CI would mean pulling kind and the node image and holding a cluster for five minutes per push. The offline tests catch policy and detector regressions; the e2e run proves the wiring.

### Regenerating the visuals

```bash
python tools/render_attack_matrix.py               # results/attack-results.md -> docs/img/attack-matrix*.svg
python tools/render_demo.py docs/demo/demo.json        # runs the offline checks for real -> docs/demo/demo.svg
python tools/render_demo.py docs/demo/demo-narrow.json # same, 46 columns wide for phones
```

Both are standard library only. `render_demo.py` executes every command in the spec and refuses to write the SVG if a command exits with a code other than the one the spec expects.

## Limitations

- **kind is not production.** One node, so NetworkPolicy is tested between pods on the same node; kubelet, etcd and control plane hardening are out of scope; the registry speaks plain HTTP on the kind network.
- **Local key signing.** The private key sits on disk, protected by a password in the next file. There is no transparency log (`insecureIgnoreTlog`), so a signature made with a leaked key cannot be told apart from a real one. In production I would sign keyless from CI or keep the key in a KMS.
- **The signature policy is only proven end to end.** The Kyverno CLI cannot reach the lab registry, so its offline test only shows that out-of-scope images pass and platform images go to verification (and error without a registry). Signed vs unsigned is shown by attack 5 and by the deployment itself.
- **Exec is detected, not prevented**, and the detector is a batch job over a file, not a streaming pipeline with alerting. Its rules are written for this cluster's audit policy; a managed control plane's policy may log different fields.
- **The api token still works off-cluster.** A token exfiltrated through exec (attack 10) was usable from my laptop until it expired. RBAC limited it to one ConfigMap, and the detector flagged the replay, but nothing blocked it. Shorter token lifetimes and network restrictions on the API endpoint would reduce this.
- **`TOKEN_USED_OFF_POD` trusts one field.** It checks the last entry of `sourceIPs`, which is the remote address of the connection; earlier entries come from `X-Forwarded-For` and can be forged. If a proxy or load balancer sits in front of the API server, the last entry is the proxy's address, every pod request looks off-pod, and the rule has to be adapted to that topology.
- **Positive controls are few.** They cover the allowed network paths, internet reachability from the node and an allowed RoleBinding, not every policy.
- The demo "db" is busybox httpd listening on 5432, not a database.

## Layout

```
k8s-zero-trust-platform/
|-- .github/
|   `-- workflows/
|       `-- ci.yml
|-- apps/
|   |-- image/
|   |   `-- Dockerfile
|   `-- manifests/
|       |-- 00-namespaces.yaml
|       |-- 10-identity.yaml
|       |-- 20-workloads.yaml
|       `-- 30-network.yaml
|-- cluster/
|   |-- audit/
|   |   `-- audit-policy.yaml
|   `-- kind-config.yaml
|-- detector/
|   |-- fixtures/
|   |   `-- kind-attack-window.jsonl
|   |-- audit_detector.py
|   `-- test_audit_detector.py
|-- docs/
|   |-- demo/
|   |   |-- demo-narrow.json
|   |   |-- demo-narrow.svg
|   |   |-- demo.json
|   |   `-- demo.svg
|   |-- img/
|   |   |-- attack-matrix-narrow.svg
|   |   `-- attack-matrix.svg
|   |-- ARCHITECTURE.md
|   `-- WALKTHROUGH.md
|-- platform/
|   `-- kyverno-ephemeral-rbac.yaml
|-- policies/
|   |-- tests/
|   |   |-- disallow-host-access/
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   |-- disallow-latest-tag/
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   |-- disallow-privileged/
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   |-- generate-default-deny-netpol/
|   |   |   |-- generated-netpol.yaml
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   |-- require-readonly-rootfs-drop-caps/
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   |-- require-resource-limits/
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   |-- require-run-as-non-root/
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   |-- restrict-image-registries/
|   |   |   |-- kyverno-test.yaml
|   |   |   `-- resources.yaml
|   |   `-- verify-image-signatures/
|   |       |-- kyverno-test.yaml
|   |       `-- resources.yaml
|   |-- disallow-host-access.yaml
|   |-- disallow-latest-tag.yaml
|   |-- disallow-privileged.yaml
|   |-- generate-default-deny-netpol.yaml
|   |-- require-readonly-rootfs-drop-caps.yaml
|   |-- require-resource-limits.yaml
|   |-- require-run-as-non-root.yaml
|   |-- restrict-image-registries.yaml
|   `-- verify-image-signatures.yaml
|-- results/
|   |-- sbom/
|   |   |-- api.spdx.json
|   |   |-- db.spdx.json
|   |   `-- frontend.spdx.json
|   |-- attack-log.txt
|   |-- attack-results.md
|   |-- attack-window.txt
|   |-- cluster-state.md
|   |-- cni-netpol-check.md
|   |-- detector-findings.json
|   `-- detector-findings.md
|-- scripts/
|   |-- all.sh
|   |-- attack.sh
|   |-- deploy.sh
|   |-- down.sh
|   |-- evidence.sh
|   |-- lib.sh
|   |-- test.sh
|   |-- up.sh
|   `-- verify-cni.sh
|-- tools/
|   |-- render_attack_matrix.py
|   `-- render_demo.py
|-- .gitignore
|-- CODE_OF_CONDUCT.md
|-- CONTRIBUTING.md
|-- LICENSE
|-- README.md
`-- SECURITY.md
```

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to add a policy, an attack or a detector rule, and how to run the checks. Issues labelled [good first issue](https://github.com/Saivignesh-1177/k8s-zero-trust-platform/labels/good%20first%20issue) are small and scoped. Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## License

MIT. See `LICENSE`.
