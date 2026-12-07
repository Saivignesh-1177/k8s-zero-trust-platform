# Architecture

How the lab is put together, what each layer is trusted to do, and what happens when one fails. The README has the short version; [WALKTHROUGH.md](WALKTHROUGH.md) has the file-by-file tour and the design questions.

## Components

```mermaid
flowchart TB
  subgraph host["Host (Docker Desktop or Linux Docker)"]
    reg[("registry:2<br/>kind-registry:5000<br/>plain HTTP, kind network only")]
    keys["keys/ (gitignored)<br/>cosign key pair"]
    scripts["scripts/*.sh"]
    det["detector/audit_detector.py"]
    results["results/*.md, *.json"]
  end

  subgraph node["kind node zt-control-plane (Kubernetes v1.36.4)"]
    api["kube-apiserver<br/>audit policy: cluster/audit/audit-policy.yaml"]
    authn["Authentication<br/>bound SA tokens, client certs, anonymous"]
    rbac["RBAC authorizer"]
    psa["Pod Security Admission<br/>zt-app: restricted<br/>zt-sandbox: privileged"]
    kyv["Kyverno 1.20 webhook<br/>7 ValidatingPolicy<br/>1 ImageValidatingPolicy<br/>1 GeneratingPolicy"]
    cni["kindnet<br/>NetworkPolicy enforced (verified by verify-cni.sh)"]
    log[("/var/log/kubernetes/audit.log")]
    subgraph app["namespace zt-app"]
      fe["frontend"] --> be["api"] --> db["db"]
    end
  end

  scripts -->|build, push| reg
  keys -->|cosign sign| reg
  scripts -->|kubectl| api
  api --> authn --> rbac --> psa --> kyv
  kyv -->|fetch signature, resolve digest| reg
  api --> log
  log -->|evidence.sh copies window| det --> results
  cni -.enforces.- app
```

## The path of one request

Creating a pod in `zt-app` goes through these steps in order. Each step is a place where an attack in `scripts/attack.sh` is expected to stop.

| Step | Control | Refuses | Attacks it stopped in the last run |
|---|---|---|---|
| 1. Authentication | API server | No credentials map to `system:anonymous`, which has no grants | 15 |
| 2. Authorization | RBAC | Anything the ServiceAccount's Role does not grant, and binding a role the caller does not already hold | 12, 13, 14 |
| 3. Built-in admission | Pod Security Admission, `restricted` | Privileged, host namespaces, hostPath, root, added capabilities | 01 to 04 |
| 4. Webhook admission | Kyverno CEL policies | Unsigned images, `:latest`, outside registries, missing limits, writable root filesystem; plus everything PSA covers, for namespaces where PSA is relaxed | 05 to 07 (and 01 to 04 again in `zt-sandbox`) |
| 5. Runtime network | NetworkPolicy, generated `default-deny-all` | Any pod-to-pod or egress flow not explicitly allowed | 08, 09 |
| 6. Identity inside the pod | `automountServiceAccountToken: false` | Nothing to steal in frontend and db | 11 |
| 7. After the fact | Audit log + detector | Nothing; it records and flags | 10 (exec), plus the token replays in 12 and 13 |

PSA runs before validating webhooks, so in `zt-app` the pod attacks 01 to 04 are refused by PSA. `zt-sandbox` exists to show the Kyverno layer refusing the same specs on its own.

## Trust boundaries

| Boundary | What crosses it | What I rely on |
|---|---|---|
| Host to registry | Image push and cosign signatures | Nothing about the registry itself. Kyverno checks the signature against the public key in the policy, so a swapped image fails admission. |
| Engineer to API server | kubectl as `kubernetes-admin` | This is the trusted operator. Exec is allowed and audited, not blocked (see attack 10). |
| Pod to API server | The api pod's bound ServiceAccount token | RBAC limits it to `get` on one ConfigMap. The token still works from outside the cluster until it expires; the detector's `TOKEN_USED_OFF_POD` rule flags that. |
| Pod to pod, pod to internet | TCP | NetworkPolicy, default deny both ways, explicit allows frontend -> api -> db and DNS. |
| Audit log to detector | JSON lines | The detector trusts the log content. It deduplicates by `auditID` and skips malformed lines, and counts both. |

## Failure modes I chose

| If this fails | What happens | Why I accepted it |
|---|---|---|
| Kyverno is down | Pod creation in app namespaces stops (`failurePolicy: Fail`). `kube-system` and `kyverno` are excluded so the cluster can recover. | Fail closed is the point of the platform. |
| The CNI ignores NetworkPolicy | The objects would be accepted and silently do nothing. | `verify-cni.sh` tests enforcement before anything relies on it and records the result. |
| The signing key leaks | A signature made with it is indistinguishable from mine (no transparency log in this offline lab). | Documented limit; production would sign keyless from CI or keep the key in a KMS. |
| The detector misses an event | No alert; nothing is blocked either way. | It is a batch job over a file. Falco or a SIEM is the production answer. |

## Offline vs live checks

| Check | Needs a cluster | Runs in CI |
|---|---|---|
| `kyverno test policies/tests` (42 cases) | No | Yes |
| Detector unit tests (32), including real audit events from the lab | No | Yes |
| Attack matrix picture matches `results/attack-results.md` | No | Yes |
| `bash -n` on all scripts | No | Yes |
| 15 attacks, 4 positive controls, detector over the live audit log | Yes (kind) | No, run locally with `scripts/all.sh` |
