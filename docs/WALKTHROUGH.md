# Walkthrough

My notes for explaining this project in a review or an interview: what each file does, the questions I expect, and where I would take it next.

## 1. File-by-file tour

Read in this order; it follows the path a request takes through the platform.

### Cluster

| File | What it does | What to point out |
|---|---|---|
| `cluster/kind-config.yaml` | One control-plane node, API server on 127.0.0.1, kubeadm patch that turns on audit logging, containerd patch that enables `certs.d` registry config. | The node image is pinned by digest. `extraArgs` uses the kubeadm v1beta4 list form (name/value), which is what Kubernetes 1.31+ expects. |
| `cluster/audit/audit-policy.yaml` | Audit policy, first match wins. Drops health checks, leases, events and node reads; Metadata for secrets and exec; Request (body) for RBAC writes. | Secrets are logged at Metadata on purpose. At Request level the audit log would contain secret values and become a secret store itself. |

### Platform and policies

| File | What it does |
|---|---|
| `platform/kyverno-ephemeral-rbac.yaml` | Aggregated ClusterRole so Kyverno can read `pods/ephemeralcontainers`. Without it, the policies that cover `kubectl debug` report not-ready. |
| `policies/disallow-privileged.yaml` | Denies `privileged: true` and requires `allowPrivilegeEscalation: false` on containers, init containers and ephemeral containers. |
| `policies/disallow-host-access.yaml` | Denies hostNetwork/hostPID/hostIPC, hostPath volumes and hostPorts. |
| `policies/require-run-as-non-root.yaml` | Requires `runAsNonRoot: true` (pod or container level, container wins) and forbids `runAsUser: 0` at either level. |
| `policies/require-readonly-rootfs-drop-caps.yaml` | Requires read-only root filesystem, `drop: [ALL]`, and allows only `NET_BIND_SERVICE` to be added back. |
| `policies/require-resource-limits.yaml` | CPU and memory limits on containers and init containers. |
| `policies/disallow-latest-tag.yaml` | Denies `:latest` and untagged images; a digest-only reference passes. Parses the tag after the last `/` so a registry port (`kind-registry:5000`) is not mistaken for a tag. |
| `policies/restrict-image-registries.yaml` | Only `kind-registry:5000/` is allowed. The trailing slash matters: `kind-registry:5000.evil.example/...` is a test case. |
| `policies/verify-image-signatures.yaml` | `ImageValidatingPolicy`: cosign signature with the platform key, Rekor/SCT checks off (offline), tag rewritten to the verified digest (`mutateDigest`). Public key is a placeholder that `deploy.sh` fills in. |
| `policies/generate-default-deny-netpol.yaml` | `GeneratingPolicy`: every new namespace gets `default-deny-all` (ingress and egress). `synchronize` puts it back if deleted. |
| `policies/tests/*` | Kyverno CLI tests: one folder per policy, a `resources.yaml` with good and bad objects and a `kyverno-test.yaml` with the expected result for each. |

All policies use the CEL-based `policies.kyverno.io/v1` types. Kyverno 1.20 marks `ClusterPolicy` as deprecated, so I did not start a new project on it.

### Application

| File | What it does |
|---|---|
| `apps/image/Dockerfile` | busybox (pinned digest) + static page + `USER 10001`. One Dockerfile, three tiers via `--build-arg TIER`. |
| `apps/manifests/00-namespaces.yaml` | `zt-app` with PSA `restricted` (enforce, audit, warn). `zt-sandbox` with PSA `privileged`, used to prove Kyverno blocks without PSA's help. |
| `apps/manifests/10-identity.yaml` | One ServiceAccount per tier; only `api` mounts a token. `api` gets `get` on one named ConfigMap. `ci-deployer` can manage RoleBindings but holds almost nothing, which is what the escalation test needs. |
| `apps/manifests/20-workloads.yaml` | Three Deployments with the full restricted security context, limits, and digests injected at admission. |
| `apps/manifests/30-network.yaml` | DNS egress for everyone, then frontend -> api -> db, each hop allowed on both sides (egress of the caller, ingress of the callee). |

### Scripts

| File | What it does |
|---|---|
| `scripts/lib.sh` | Shared settings: pinned image digests, Kyverno release hash, repo-local kubeconfig, `MSYS_NO_PATHCONV` so Git Bash does not rewrite `/var/run/...` arguments. |
| `scripts/up.sh` | Registry, cluster, containerd host config, audit check, CNI check, Kyverno install (hash-verified), scale-down of two controllers. |
| `scripts/verify-cni.sh` | The NetworkPolicy enforcement test: reachability before and after a deny policy, written to `results/cni-netpol-check.md`. |
| `scripts/deploy.sh` | Key pair, build, push, sign, SBOM, policies, namespaces, app, positive connectivity checks. |
| `scripts/attack.sh` | 15 attacks and 4 positive controls; outcomes come from real API and pod responses. |
| `scripts/evidence.sh` | Pulls the audit log, runs the detector on the attack window, snapshots cluster state and `cosign verify` results. |
| `scripts/down.sh` | Deletes the cluster and the registry container. |
| `scripts/test.sh` | Offline tests: detector unit tests and `kyverno test` (falls back to the pinned Kyverno CLI image in Docker when `kyverno` is not installed). |

### Detection

| File | What it does |
|---|---|
| `detector/audit_detector.py` | Stdlib-only detector with five rules. Deduplicates by `auditID` (exec produces two stages per request). Counts and skips malformed lines. |
| `detector/test_audit_detector.py` | 32 unit tests, including a fixture of real events from the lab (IDs redacted). |

## 2. Six hard questions

### Q1. Pod Security Admission already enforces "restricted". Why also run Kyverno?

PSA is built in, has no webhook to fail, and costs nothing to run, so it is my first line. But it has three limits. It is a fixed set of profiles: it cannot say "images must come from this registry", "images must be signed", "no :latest", or "limits are required", which are half of my controls. It is per namespace and all-or-nothing, so the moment a team needs one exemption (a CNI agent, a log shipper) the whole namespace often drops to `privileged`. And it has no mutate or generate, so it cannot rewrite a tag to a digest or create a default-deny NetworkPolicy.

Kyverno covers those, at a cost: it is a webhook, so it adds latency and becomes an availability dependency. With `failurePolicy: Fail`, a broken Kyverno blocks pod creation. I accept that for the app namespaces and exclude `kube-system` and `kyverno` itself so the cluster can still heal.

The attack results show the layering. In `zt-app`, PSA rejects the privileged, hostPath, hostNetwork and root pods first, because the PodSecurity plugin runs before validating webhooks. In `zt-sandbox` (PSA `privileged`), the same four pods are rejected by Kyverno. Either layer can fail and the control still holds.

### Q2. You have default-deny NetworkPolicies. Why is that not enough on its own?

1. NetworkPolicy is L3/L4. It allows "frontend to api on 8080" and has no opinion on which HTTP paths or methods are used on that port. A compromised frontend can still send any request the api accepts. That needs L7 policy or mTLS with authorization (a service mesh, or Cilium L7 rules).
2. It depends on the CNI. If the CNI does not enforce it, the objects are accepted and silently ignored. That is why `verify-cni.sh` tests enforcement before anything relies on it.
3. Host-network pods and the node itself are outside it, which is why hostNetwork is blocked at admission.
4. It identifies peers by label and namespace. Anyone who can create a pod with `tier=api` in `zt-app` becomes "api" as far as the network is concerned. RBAC on pod creation and admission policy are what make labels trustworthy.
5. It does nothing about the API server path. A stolen token is used from outside the cluster (attack 12), where pod NetworkPolicy does not apply. RBAC and short-lived bound tokens handle that.

### Q3. Keyless signing vs key-based signing: why did you use a key here, and what would you use in production?

Keyless (Fulcio + Rekor) binds the signature to an OIDC identity, for example "this GitHub Actions workflow on this repo and ref". There is no long-lived private key to steal or rotate, and every signature is in a public transparency log, so a signature made by a stolen identity is at least visible. Verification checks the certificate identity and issuer, not a key.

Key-based signing needs no network access to Sigstore, which is the only reason I used it here: the lab is offline. The costs are the ones keyless removes. The private key is a long-lived secret (it lives in `keys/`, is gitignored and protected by a random password), rotation means re-signing and updating the policy, and with `insecureIgnoreTlog` there is no transparency log, so a signature made with a leaked key looks exactly like a real one.

In production I would sign keyless from CI and verify the subject (workflow path and ref) and issuer in the `ImageValidatingPolicy`. If I had to use keys, I would keep them in a KMS (cosign supports `awskms://`, `gcpkms://` and others) so the key never leaves the HSM, and I would also verify an SBOM or provenance attestation, not just the signature.

### Q4. Walk me through audit policy levels and what they cost.

There are four levels: `None`, `Metadata` (user, verb, resource, source IP, decision, timestamps), `Request` (Metadata plus the request body), and `RequestResponse` (plus the response body). Stages are `RequestReceived`, `ResponseStarted` (long-running requests such as exec and watch), `ResponseComplete` and `Panic`.

The cost is volume and sensitivity. `RequestResponse` on everything roughly multiplies log size by the size of the objects. A `list pods` response in a large cluster is megabytes, and it lands in your SIEM bill. It also puts secret values and tokens into the log. My policy:

- `omitStages: RequestReceived`, which halves the event count for nearly no loss.
- `None` for health probes, leases, events and node and kube-system reads. These are the bulk of the traffic.
- `Metadata` for secrets and tokens, so I know who read what without storing the value.
- `Request` only for RBAC writes, because the roleRef and subjects are the evidence for an escalation.
- `Metadata` as the catch-all.

One honest gap: a request denied by RBAC is rejected before the body is decoded, so even at `Request` level, a forbidden ClusterRoleBinding create has no `requestObject`. The detector handles that by flagging the attempt from the verb and resource alone.

On a managed control plane (EKS) you do not write the policy. You enable control plane logging and get the provider's policy. That changes the detector's assumptions, which is worth saying in an interview.

### Q5. What are the RBAC escalation paths, and what do `bind` and `escalate` do?

Kubernetes RBAC has built-in escalation prevention. You cannot create or update a Role/ClusterRole that grants permissions you do not hold, unless you have the `escalate` verb on roles. You cannot create a RoleBinding/ClusterRoleBinding to a role whose permissions you do not hold, unless you have the `bind` verb on that role. Attack 14 shows this: `ci-deployer` may create RoleBindings, but binding `cluster-admin` fails with "attempting to grant RBAC permissions not currently held". The positive control shows it can bind a role whose permissions it already has.

The paths that remain, and that I would audit for:

- `bind` or `escalate` granted directly (the detector flags roles that grant them, or `*`).
- `impersonate` on users, groups or service accounts. That means becoming someone more privileged.
- `create pods` in a namespace with a powerful ServiceAccount. The pod mounts that SA's token. This is why app namespaces should not contain privileged SAs.
- `create serviceaccounts/token`, which mints tokens for any SA in scope.
- `get secrets`, which on older clusters includes long-lived SA token secrets.
- `patch` on nodes, `create` on `certificatesigningrequests` plus `approve`, and write access to webhook configurations. Each one controls the control plane.
- Write access to the Kyverno policies themselves, which can remove the admission layer.

### Q6. How would you run this on EKS or OpenShift?

**EKS**

- The audit log comes from control plane logging into CloudWatch (`audit` log type). I would ship it to the SIEM with a subscription filter and run the same detector logic there. The audit policy is AWS's, so I would validate which events actually appear.
- Identity: IRSA or EKS Pod Identity for AWS access, so pods never hold AWS keys. Disable the instance metadata hop for pods (IMDSv2 with hop limit 1), or a pod can take the node role.
- Network: the VPC CNI enforces NetworkPolicy natively (network policy agent) on current versions. Otherwise use Calico or Cilium. Security groups for pods for AWS-side segmentation.
- Images: ECR with immutable tags and scan-on-push. Signing keyless from CI or with an AWS KMS key; Kyverno verifies with `kms` or keyless identities.
- Access: EKS access entries instead of `aws-auth`, private API endpoint, no long-lived admin users.

**OpenShift**

- Security Context Constraints (SCCs) play the role of PSA and are stricter by default (`restricted-v2`: random UID, no root). PSA labels are also synced. Kyverno runs alongside for registry, signature and tag rules. My fixed `runAsUser: 10001` would conflict with the namespace's UID range, so on OpenShift I would drop it and keep `runAsNonRoot`.
- OpenShift has its own image signature verification (ClusterImagePolicy / sigstore support in recent releases). I would decide which layer owns signature checks and not run two.
- Audit: the API server audit profile is set on the `APIServer` config (`Default`, `WriteRequestBodies`, `AllRequestBodies`), and logs are forwarded with the logging operator.
- Network: OVN-Kubernetes enforces NetworkPolicy; `AdminNetworkPolicy` lets the platform team set guardrails that namespace admins cannot override.

## 3. Extension exercises

1. **Attest the SBOM, then require it.** Use `cosign attest --type spdxjson --predicate results/sbom/api.spdx.json` to attach the SBOM as a signed attestation, then add an `attestations` block to `verify-image-signatures.yaml` that rejects images without one. Add an attack: a signed image with no SBOM attestation must be blocked.

2. **Block `kubectl debug` escalation and write the attack.** The policies already match `pods/ephemeralcontainers`. Run a compliant pod in `zt-sandbox`, then try `kubectl debug --profile=sysadmin` against it and record the result in `attack.sh`. Then add a detector rule that treats ephemeral container creation as its own finding type.

3. **Replace key-based signing with keyless in CI.** In a GitHub Actions workflow with `id-token: write`, build and push to GHCR and sign with `cosign sign` (keyless). Change the policy's attestor to `keyless` with the workflow identity as `subject` and `https://token.actions.githubusercontent.com` as `issuer`. Then show that an image signed by a different workflow in the same repo is rejected.
