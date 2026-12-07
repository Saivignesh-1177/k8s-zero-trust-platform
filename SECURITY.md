# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/k8s-zero-trust-platform/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is a zero-trust Kubernetes lab on kind. It is a portfolio project, not a hosted service.

In scope:

- The Kyverno policies in `policies/`, the NetworkPolicies and RBAC in `platform/` and `apps/`, and the scripts in `scripts/`: a pod, image or request that should be refused but is admitted.
- The audit detector in `detector/`: crafted audit log lines that crash it or hide an event from its rules.

Out of scope:

- Kubernetes, kind, Kyverno, cosign and other upstream projects. Please report those upstream.
- Limits already listed in the README (single-node kind, local key signing without a transparency log, exec detected rather than blocked).

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
