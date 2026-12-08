#!/usr/bin/env python3
"""Kubernetes audit log detector (stdlib only).

Reads API server audit events (JSON lines, audit.k8s.io/v1) and flags:

  EXEC_INTO_POD          exec/attach/portforward/ephemeral container into a pod
  SECRET_READ_UNEXPECTED get/list/watch on secrets by a service account that is
                         not on the allow list (allowed or denied, both matter)
  RBAC_ESCALATION        writes to ClusterRoleBindings, bindings to powerful
                         roles, roles that grant bind/escalate/impersonate/*,
                         and any write the API server refused as an escalation
  ANONYMOUS_REQUEST      requests made as system:anonymous / system:unauthenticated
  TOKEN_USED_OFF_POD     a pod-bound service account token used from an address
                         outside the pod network (a stolen token being replayed)

Usage:
  python detector/audit_detector.py AUDIT_LOG [--since ISO] [--until ISO]
         [--config detector/config.json] [--json OUT.json] [--markdown OUT.md]
         [--fail-on high]

Exit code is 0 unless --fail-on is given and a finding at or above that
severity exists (then 2). Malformed lines are counted and skipped.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Iterator
from urllib.parse import parse_qs, urlsplit

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

DEFAULT_CONFIG = {
    # Service accounts allowed to read secrets (prefix match on username).
    "secret_reader_allowlist": [
        "system:serviceaccount:kube-system:",
        "system:serviceaccount:kyverno:",
    ],
    # Actors whose RBAC writes are expected (bootstrap and controllers).
    "rbac_actor_allowlist": [
        "system:apiserver",
        "system:kube-controller-manager",
    ],
    # Roles that should never be bound casually.
    "privileged_roles": ["cluster-admin", "admin", "edit", "system:masters"],
    # Pod network(s). A pod-bound token used from elsewhere was taken out of the pod.
    "pod_cidrs": ["10.244.0.0/16"],
    # Namespaces where exec is routine (lower severity).
    "exec_low_risk_namespaces": [],
}

INTERACTIVE_SUBRESOURCES = {"exec", "attach", "portforward", "ephemeralcontainers"}
READ_VERBS = {"get", "list", "watch"}
WRITE_VERBS = {"create", "update", "patch"}
DANGEROUS_RBAC_VERBS = {"bind", "escalate", "impersonate", "*"}


@dataclass
class Finding:
    rule: str
    severity: str
    timestamp: str
    user: str
    verb: str
    resource: str
    namespace: str
    name: str
    decision: str
    source_ips: list = field(default_factory=list)
    detail: str = ""
    audit_id: str = ""


# ---------------------------------------------------------------- parsing


def parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    # Python < 3.11 cannot parse more than 6 fractional digits.
    if "." in text:
        head, _, tail = text.partition(".")
        frac = "".join(ch for ch in tail if ch.isdigit())
        tz = tail[len(frac):]
        text = f"{head}.{frac[:6]}{tz}"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def read_events(lines: Iterable[str], stats: dict) -> Iterator[dict]:
    """Yield one event per auditID, preferring the ResponseComplete stage."""
    pending: dict[str, dict] = {}
    order: list[str] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            event = json.loads(raw)
        except json.JSONDecodeError:
            stats["malformed"] = stats.get("malformed", 0) + 1
            continue
        if not isinstance(event, dict) or event.get("kind") not in (None, "Event"):
            stats["malformed"] = stats.get("malformed", 0) + 1
            continue
        stats["lines"] = stats.get("lines", 0) + 1
        audit_id = event.get("auditID") or f"_noid_{stats['lines']}"
        if audit_id not in pending:
            order.append(audit_id)
            pending[audit_id] = event
        elif event.get("stage") == "ResponseComplete":
            pending[audit_id] = event
    for audit_id in order:
        yield pending[audit_id]


def decision_of(event: dict) -> str:
    code = (event.get("responseStatus") or {}).get("code")
    annotation = (event.get("annotations") or {}).get("authorization.k8s.io/decision")
    if code in (401,):
        return "unauthenticated"
    if code == 403 or annotation == "forbid":
        return "denied"
    if isinstance(code, int) and code >= 400:
        return f"error-{code}"
    return "allowed"


def _base(event: dict, rule: str, severity: str, detail: str) -> Finding:
    ref = event.get("objectRef") or {}
    resource = ref.get("resource", "")
    if ref.get("subresource"):
        resource = f"{resource}/{ref['subresource']}"
    return Finding(
        rule=rule,
        severity=severity,
        timestamp=event.get("stageTimestamp") or event.get("requestReceivedTimestamp") or "",
        user=(event.get("user") or {}).get("username", ""),
        verb=event.get("verb", ""),
        resource=resource or event.get("requestURI", ""),
        namespace=ref.get("namespace", ""),
        name=ref.get("name", ""),
        decision=decision_of(event),
        source_ips=list(event.get("sourceIPs") or []),
        detail=detail,
        audit_id=event.get("auditID", ""),
    )


# ---------------------------------------------------------------- rules


def rule_exec(event: dict, cfg: dict) -> Finding | None:
    ref = event.get("objectRef") or {}
    sub = ref.get("subresource")
    if ref.get("resource") != "pods" or sub not in INTERACTIVE_SUBRESOURCES:
        return None
    if sub == "ephemeralcontainers" and event.get("verb") in READ_VERBS:
        return None
    query = parse_qs(urlsplit(event.get("requestURI", "")).query)
    command = " ".join(query.get("command", [])) or "(interactive)"
    severity = "medium" if ref.get("namespace") in cfg["exec_low_risk_namespaces"] else "high"
    if decision_of(event) != "allowed":
        severity = "medium"
    return _base(event, "EXEC_INTO_POD", severity, f"{sub}: {command}")


def rule_secret_read(event: dict, cfg: dict) -> Finding | None:
    ref = event.get("objectRef") or {}
    if ref.get("resource") != "secrets" or ref.get("subresource"):
        return None
    if event.get("verb") not in READ_VERBS:
        return None
    user = (event.get("user") or {}).get("username", "")
    if not user.startswith("system:serviceaccount:"):
        return None
    if any(user.startswith(prefix) for prefix in cfg["secret_reader_allowlist"]):
        return None
    decision = decision_of(event)
    severity = "critical" if decision == "allowed" else "high"
    return _base(event, "SECRET_READ_UNEXPECTED", severity,
                 f"service account outside allow list attempted {event.get('verb')} on secrets ({decision})")


def _role_ref(event: dict) -> str:
    body = event.get("requestObject") or {}
    ref = body.get("roleRef") or {}
    return ref.get("name", "")


def _grants_dangerous_verbs(event: dict) -> list[str]:
    body = event.get("requestObject") or {}
    found = set()
    for rule in body.get("rules") or []:
        for verb in rule.get("verbs") or []:
            if verb in DANGEROUS_RBAC_VERBS:
                found.add(verb)
    return sorted(found)


def rule_rbac(event: dict, cfg: dict) -> Finding | None:
    ref = event.get("objectRef") or {}
    if ref.get("apiGroup") != "rbac.authorization.k8s.io":
        return None
    verb = event.get("verb")
    if verb not in WRITE_VERBS:
        return None
    user = (event.get("user") or {}).get("username", "")
    if user in cfg["rbac_actor_allowlist"]:
        return None
    resource = ref.get("resource")
    decision = decision_of(event)
    message = ((event.get("responseStatus") or {}).get("message") or "")
    is_sa = user.startswith("system:serviceaccount:")

    if "attempting to grant RBAC permissions not currently held" in message:
        return _base(event, "RBAC_ESCALATION", "critical",
                     "API server refused a privilege escalation (bind/escalate check)")
    if resource == "clusterrolebindings":
        severity = "critical" if is_sa else "high"
        role = _role_ref(event)
        return _base(event, "RBAC_ESCALATION", severity,
                     f"{verb} clusterrolebinding{' to ' + role if role else ''} ({decision})")
    if resource == "rolebindings":
        role = _role_ref(event)
        if role in cfg["privileged_roles"]:
            return _base(event, "RBAC_ESCALATION", "critical" if is_sa else "high",
                         f"rolebinding to privileged role {role} ({decision})")
        return None
    if resource in ("clusterroles", "roles"):
        verbs = _grants_dangerous_verbs(event)
        if verbs:
            return _base(event, "RBAC_ESCALATION", "high",
                         f"{resource[:-1]} grants {', '.join(verbs)} ({decision})")
    return None


def rule_anonymous(event: dict, cfg: dict) -> Finding | None:
    user = event.get("user") or {}
    if user.get("username") != "system:anonymous" and "system:unauthenticated" not in (user.get("groups") or []):
        return None
    severity = "high" if decision_of(event) == "allowed" else "medium"
    return _base(event, "ANONYMOUS_REQUEST", severity,
                 f"unauthenticated {event.get('verb')} {event.get('requestURI', '')}")


def _in_networks(ip: str, networks: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def rule_token_off_pod(event: dict, cfg: dict) -> Finding | None:
    user = event.get("user") or {}
    extra = user.get("extra") or {}
    pod = (extra.get("authentication.kubernetes.io/pod-name") or [""])[0]
    if not pod or not user.get("username", "").startswith("system:serviceaccount:"):
        return None
    networks = [ipaddress.ip_network(c) for c in cfg["pod_cidrs"]]
    ips = event.get("sourceIPs") or []
    # The API server lists X-Forwarded-For and X-Real-Ip values first and the remote address of the
    # connection last. Only the last entry is not set by the caller, so that is the one checked.
    if not ips or _in_networks(ips[-1], networks):
        return None
    return _base(event, "TOKEN_USED_OFF_POD", "high",
                 f"token bound to pod {pod} used from {', '.join(ips)} "
                 f"(user agent: {event.get('userAgent', '?')})")


RULES = (rule_exec, rule_secret_read, rule_rbac, rule_anonymous, rule_token_off_pod)


# ---------------------------------------------------------------- driver


def detect(lines: Iterable[str], config: dict | None = None,
           since: datetime | None = None, until: datetime | None = None) -> tuple[list[Finding], dict]:
    cfg = dict(DEFAULT_CONFIG)
    if config:
        cfg.update(config)
    stats: dict = {"lines": 0, "malformed": 0, "events": 0, "in_window": 0}
    findings: list[Finding] = []
    for event in read_events(lines, stats):
        stats["events"] += 1
        ts = parse_time(event.get("stageTimestamp") or event.get("requestReceivedTimestamp"))
        if since and ts and ts < since:
            continue
        if until and ts and ts > until:
            continue
        stats["in_window"] += 1
        for rule in RULES:
            finding = rule(event, cfg)
            if finding:
                findings.append(finding)
    return findings, stats


def to_markdown(findings: list[Finding], stats: dict, window: str) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.rule] = counts.get(f.rule, 0) + 1
    out = [
        "# Audit detector findings",
        "",
        f"Window: {window}. Audit lines read: {stats['lines']}, unique events: {stats['events']}, "
        f"events in window: {stats['in_window']}, malformed lines skipped: {stats['malformed']}.",
        "",
        "| Rule | Findings |",
        "|---|---|",
    ]
    for rule in ("EXEC_INTO_POD", "SECRET_READ_UNEXPECTED", "RBAC_ESCALATION", "ANONYMOUS_REQUEST", "TOKEN_USED_OFF_POD"):
        out.append(f"| {rule} | {counts.get(rule, 0)} |")
    out += ["", "| Time (UTC) | Rule | Severity | User | Verb | Resource | Namespace/Name | Decision | Detail |",
            "|---|---|---|---|---|---|---|---|---|"]
    for f in findings:
        target = "/".join(p for p in (f.namespace, f.name) if p) or "-"
        detail = f.detail.replace("|", "\\|")
        if len(detail) > 140:
            detail = detail[:137] + "..."
        out.append(f"| {f.timestamp[:19]} | {f.rule} | {f.severity} | {f.user} | {f.verb} | "
                   f"{f.resource} | {target} | {f.decision} | {detail} |")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Flag risky activity in a Kubernetes audit log.")
    parser.add_argument("audit_log")
    parser.add_argument("--since", help="ISO-8601 UTC start of window")
    parser.add_argument("--until", help="ISO-8601 UTC end of window")
    parser.add_argument("--config", help="JSON file overriding DEFAULT_CONFIG keys")
    parser.add_argument("--json", dest="json_out", help="write findings as JSON")
    parser.add_argument("--markdown", dest="md_out", help="write a Markdown report")
    parser.add_argument("--fail-on", choices=sorted(SEVERITY_ORDER), help="exit 2 if a finding is at or above this severity")
    args = parser.parse_args(argv)

    config = None
    if args.config:
        with open(args.config, encoding="utf-8") as fh:
            config = json.load(fh)
    since, until = parse_time(args.since), parse_time(args.until)
    with open(args.audit_log, encoding="utf-8", errors="replace") as fh:
        findings, stats = detect(fh, config, since, until)

    window = f"{args.since or 'start of log'} to {args.until or 'end of log'}"
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"window": window, "stats": stats, "findings": [asdict(f) for f in findings]}, fh, indent=2)
    report = to_markdown(findings, stats, window)
    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(report)
    by_rule: dict[str, int] = {}
    for f in findings:
        by_rule[f.rule] = by_rule.get(f.rule, 0) + 1
    print(f"{len(findings)} findings " + json.dumps(by_rule, sort_keys=True))

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
