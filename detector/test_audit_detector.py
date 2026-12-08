"""Unit tests for audit_detector. Run: python -m unittest discover -s detector -v"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_detector as d  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "kind-attack-window.jsonl")
_counter = 0


def ev(**kw):
    """Build a minimal audit event; keyword args override fields."""
    global _counter
    _counter += 1
    event = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": f"id-{_counter}",
        "stage": "ResponseComplete",
        "verb": "get",
        "requestURI": "/api/v1/namespaces/default/pods",
        "user": {"username": "kubernetes-admin", "groups": ["system:authenticated"]},
        "sourceIPs": ["172.18.0.1"],
        "objectRef": {"resource": "pods", "namespace": "default", "apiVersion": "v1"},
        "responseStatus": {"code": 200},
        "stageTimestamp": "2026-12-07T07:00:00.000000Z",
    }
    event.update(kw)
    return event


def run(events, **kw):
    lines = [json.dumps(e) for e in events]
    findings, stats = d.detect(lines, **kw)
    return findings, stats


def rules(findings):
    return [f.rule for f in findings]


class ExecRule(unittest.TestCase):
    def test_exec_flagged_with_decoded_command(self):
        e = ev(verb="get",
               requestURI="/api/v1/namespaces/zt-app/pods/api-1/exec?command=cat&command=%2Fetc%2Fpasswd&stdout=true",
               objectRef={"resource": "pods", "subresource": "exec", "namespace": "zt-app", "name": "api-1"},
               responseStatus={"code": 101})
        findings, _ = run([e])
        self.assertEqual(rules(findings), ["EXEC_INTO_POD"])
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("cat /etc/passwd", findings[0].detail)

    def test_attach_and_portforward_flagged(self):
        for sub in ("attach", "portforward"):
            e = ev(verb="create", objectRef={"resource": "pods", "subresource": sub, "namespace": "a", "name": "p"})
            self.assertEqual(rules(run([e])[0]), ["EXEC_INTO_POD"], sub)

    def test_ephemeral_container_write_flagged_but_read_not(self):
        w = ev(verb="patch", objectRef={"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "a", "name": "p"})
        r = ev(verb="get", objectRef={"resource": "pods", "subresource": "ephemeralcontainers", "namespace": "a", "name": "p"})
        self.assertEqual(rules(run([w, r])[0]), ["EXEC_INTO_POD"])

    def test_plain_pod_read_not_flagged(self):
        self.assertEqual(run([ev()])[0], [])

    def test_two_stages_of_one_request_counted_once(self):
        base = dict(auditID="same", verb="get",
                    objectRef={"resource": "pods", "subresource": "exec", "namespace": "a", "name": "p"},
                    responseStatus={"code": 101})
        findings, stats = run([ev(stage="ResponseStarted", **base), ev(stage="ResponseComplete", **base)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(stats["events"], 1)

    def test_low_risk_namespace_lowers_severity(self):
        e = ev(objectRef={"resource": "pods", "subresource": "exec", "namespace": "debug", "name": "p"})
        findings, _ = run([e], config={"exec_low_risk_namespaces": ["debug"]})
        self.assertEqual(findings[0].severity, "medium")


class SecretRule(unittest.TestCase):
    def secret_event(self, user, code=403, verb="list"):
        return ev(verb=verb, user={"username": user}, responseStatus={"code": code},
                  objectRef={"resource": "secrets", "namespace": "zt-app"})

    def test_app_sa_denied_read_is_high(self):
        findings, _ = run([self.secret_event("system:serviceaccount:zt-app:api")])
        self.assertEqual(rules(findings), ["SECRET_READ_UNEXPECTED"])
        self.assertEqual(findings[0].severity, "high")
        self.assertEqual(findings[0].decision, "denied")

    def test_app_sa_successful_read_is_critical(self):
        findings, _ = run([self.secret_event("system:serviceaccount:zt-app:api", code=200, verb="get")])
        self.assertEqual(findings[0].severity, "critical")

    def test_allowlisted_controller_not_flagged(self):
        e = self.secret_event("system:serviceaccount:kube-system:generic-garbage-collector", code=200)
        self.assertEqual(run([e])[0], [])

    def test_human_user_not_in_scope(self):
        self.assertEqual(run([self.secret_event("kubernetes-admin", code=200)])[0], [])

    def test_secret_write_not_in_scope(self):
        e = self.secret_event("system:serviceaccount:zt-app:api", code=201, verb="create")
        self.assertEqual(run([e])[0], [])


class RbacRule(unittest.TestCase):
    def rbac(self, resource, verb="create", user="kubernetes-admin", code=201, body=None, message=None, ns=None):
        status = {"code": code}
        if message:
            status["message"] = message
        ref = {"resource": resource, "apiGroup": "rbac.authorization.k8s.io", "apiVersion": "v1"}
        if ns:
            ref["namespace"] = ns
        return ev(verb=verb, user={"username": user}, objectRef=ref, responseStatus=status,
                  requestObject=body, level="Request")

    def test_clusterrolebinding_by_sa_is_critical(self):
        e = self.rbac("clusterrolebindings", user="system:serviceaccount:zt-app:api", code=403)
        findings, _ = run([e])
        self.assertEqual(rules(findings), ["RBAC_ESCALATION"])
        self.assertEqual(findings[0].severity, "critical")

    def test_clusterrolebinding_by_admin_is_high_and_names_role(self):
        e = self.rbac("clusterrolebindings", body={"roleRef": {"name": "cluster-admin"}})
        findings, _ = run([e])
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("cluster-admin", findings[0].detail)

    def test_refused_escalation_is_critical(self):
        msg = 'rolebindings "x" is forbidden: user "u" is attempting to grant RBAC permissions not currently held'
        e = self.rbac("rolebindings", user="system:serviceaccount:zt-app:ci-deployer", code=403, message=msg, ns="zt-app")
        findings, _ = run([e])
        self.assertEqual(findings[0].severity, "critical")
        self.assertIn("escalation", findings[0].detail)

    def test_rolebinding_to_privileged_role_flagged(self):
        e = self.rbac("rolebindings", body={"roleRef": {"kind": "ClusterRole", "name": "admin"}}, ns="zt-app")
        self.assertEqual(rules(run([e])[0]), ["RBAC_ESCALATION"])

    def test_rolebinding_to_narrow_role_not_flagged(self):
        e = self.rbac("rolebindings", body={"roleRef": {"kind": "Role", "name": "api-config-reader"}}, ns="zt-app")
        self.assertEqual(run([e])[0], [])

    def test_role_granting_bind_or_escalate_flagged(self):
        body = {"rules": [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["clusterroles"], "verbs": ["bind", "escalate"]}]}
        findings, _ = run([self.rbac("clusterroles", body=body)])
        self.assertEqual(rules(findings), ["RBAC_ESCALATION"])
        self.assertIn("bind, escalate", findings[0].detail)

    def test_wildcard_role_flagged(self):
        body = {"rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}
        self.assertEqual(rules(run([self.rbac("roles", body=body, ns="a")])[0]), ["RBAC_ESCALATION"])

    def test_harmless_role_not_flagged(self):
        body = {"rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]}
        self.assertEqual(run([self.rbac("roles", body=body, ns="a")])[0], [])

    def test_allowlisted_actor_and_reads_ignored(self):
        a = self.rbac("clusterrolebindings", user="system:apiserver")
        b = self.rbac("clusterrolebindings", verb="list", code=200)
        self.assertEqual(run([a, b])[0], [])


class AnonymousRule(unittest.TestCase):
    def test_anonymous_denied_is_medium(self):
        e = ev(user={"username": "system:anonymous", "groups": ["system:unauthenticated"]},
               verb="list", objectRef={"resource": "secrets", "namespace": "zt-app"}, responseStatus={"code": 403})
        findings, _ = run([e])
        self.assertEqual(rules(findings), ["ANONYMOUS_REQUEST"])
        self.assertEqual(findings[0].severity, "medium")

    def test_anonymous_allowed_is_high(self):
        e = ev(user={"username": "system:anonymous", "groups": ["system:unauthenticated"]},
               requestURI="/api", objectRef=None, responseStatus={"code": 200})
        self.assertEqual(run([e])[0][0].severity, "high")


class TokenOffPodRule(unittest.TestCase):
    def sa_event(self, ips, pod="api-1"):
        user = {"username": "system:serviceaccount:zt-app:api",
                "extra": {"authentication.kubernetes.io/pod-name": [pod]}}
        return ev(user=user, sourceIPs=ips, verb="get",
                  objectRef={"resource": "configmaps", "namespace": "zt-app", "name": "api-config"})

    def test_token_from_outside_pod_network_flagged(self):
        findings, _ = run([self.sa_event(["172.18.0.1"])])
        self.assertEqual(rules(findings), ["TOKEN_USED_OFF_POD"])
        self.assertIn("api-1", findings[0].detail)

    def test_token_from_pod_network_not_flagged(self):
        self.assertEqual(run([self.sa_event(["10.244.0.7"])])[0], [])

    def test_forged_forwarded_for_does_not_hide_a_replay(self):
        # sourceIPs lists X-Forwarded-For entries first and the connection's remote address last.
        # A caller outside the cluster can put a pod address in the header.
        findings, _ = run([self.sa_event(["10.244.0.7", "172.18.0.1"])])
        self.assertEqual(rules(findings), ["TOKEN_USED_OFF_POD"])

    def test_pod_connection_with_other_forwarded_addresses_not_flagged(self):
        self.assertEqual(run([self.sa_event(["203.0.113.9", "10.244.0.7"])])[0], [])

    def test_unbound_token_not_flagged(self):
        e = ev(user={"username": "system:serviceaccount:zt-app:api"}, sourceIPs=["172.18.0.1"])
        self.assertEqual(run([e])[0], [])


class Parsing(unittest.TestCase):
    def test_malformed_lines_counted_and_skipped(self):
        lines = ["not json", "", json.dumps([1, 2]), json.dumps(ev())]
        findings, stats = d.detect(lines)
        self.assertEqual(stats["malformed"], 2)
        self.assertEqual(stats["events"], 1)
        self.assertEqual(findings, [])

    def test_time_window_filters(self):
        early = ev(stageTimestamp="2026-12-07T06:00:00.123456789Z",
                   objectRef={"resource": "pods", "subresource": "exec", "namespace": "a", "name": "p"})
        late = ev(stageTimestamp="2026-12-07T08:00:00Z",
                  objectRef={"resource": "pods", "subresource": "exec", "namespace": "a", "name": "p"})
        findings, stats = run([early, late], since=d.parse_time("2026-12-07T07:00:00Z"))
        self.assertEqual(len(findings), 1)
        self.assertEqual(stats["in_window"], 1)

    def test_nanosecond_timestamps_parse(self):
        self.assertEqual(d.parse_time("2026-12-07T07:02:17.473024123Z").microsecond, 473024)


class RealClusterFixture(unittest.TestCase):
    """Events captured from the lab cluster during scripts/attack.sh (IDs redacted)."""

    def test_fixture_produces_every_rule(self):
        with open(FIXTURE, encoding="utf-8") as fh:
            findings, stats = d.detect(fh)
        found = set(rules(findings))
        self.assertEqual(found, {"EXEC_INTO_POD", "SECRET_READ_UNEXPECTED", "RBAC_ESCALATION",
                                 "ANONYMOUS_REQUEST", "TOKEN_USED_OFF_POD"})
        self.assertEqual(stats["malformed"], 0)

    def test_fixture_token_theft_chain(self):
        with open(FIXTURE, encoding="utf-8") as fh:
            findings, _ = d.detect(fh)
        exec_token = [f for f in findings if f.rule == "EXEC_INTO_POD" and "serviceaccount/token" in f.detail]
        self.assertTrue(exec_token, "exec that read the SA token must be flagged")
        replay = [f for f in findings if f.rule == "TOKEN_USED_OFF_POD"]
        self.assertTrue(all(f.user == "system:serviceaccount:zt-app:api" for f in replay))


class Cli(unittest.TestCase):
    def test_cli_writes_reports_and_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            js, md = os.path.join(tmp, "f.json"), os.path.join(tmp, "f.md")
            with redirect_stdout(io.StringIO()) as out:
                rc = d.main([FIXTURE, "--json", js, "--markdown", md, "--fail-on", "critical"])
            self.assertEqual(rc, 2)
            self.assertIn("findings", out.getvalue())
            with open(js, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertGreater(len(data["findings"]), 0)
            with open(md, encoding="utf-8") as fh:
                self.assertIn("| EXEC_INTO_POD |", fh.read())

    def test_cli_exit_zero_without_fail_on(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(d.main([FIXTURE]), 0)


if __name__ == "__main__":
    unittest.main()
