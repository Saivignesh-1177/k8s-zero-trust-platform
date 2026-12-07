# Contributing

Thanks for looking. This is a lab I built to show how the layers of a zero-trust Kubernetes setup fit together, and to prove each one with an attack. Fixes, new attacks, new policies and detector rules are all welcome, as long as each one comes with a test or a recorded result.

By taking part you agree to follow the [Contributor Covenant 2.1](https://www.contributor-covenant.org/version/2/1/code_of_conduct/) (see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).

## Setup

Offline work (policies, detector, docs) needs Python 3, bash (Git Bash on Windows works) and either the Kyverno CLI v1.20 or Docker.

```bash
bash scripts/test.sh     # 32 detector unit tests + 42 kyverno policy tests
```

Changes that touch the live lab (scripts, manifests, attacks) also need Docker, kind, kubectl and cosign. Run the full lab before opening the pull request:

```bash
bash scripts/all.sh      # about five minutes on an 8 GB laptop
bash scripts/down.sh
```

Commit the updated files in `results/` with your change, then rerun `python tools/render_attack_matrix.py` so the picture in the README matches. CI fails if it does not.

## Adding a Kyverno policy

1. Put the policy in `policies/<name>.yaml`, using the CEL-based `policies.kyverno.io/v1` types (not `ClusterPolicy`).
2. Add `policies/tests/<name>/resources.yaml` with one good object and one bad object per thing the policy refuses. Each bad object should break exactly one rule, so a failure points at one cause.
3. Add `policies/tests/<name>/kyverno-test.yaml` with the expected result for every object.
4. Check that the test really evaluates the policy: flip one expected `fail` to `pass` and confirm `kyverno test` then fails.

## Adding an attack

1. Add it to `scripts/attack.sh` next to the others. The outcome must come from a real API or pod response, never from a hard-coded string.
2. Give it a MITRE ATT&CK for Containers technique, and name the control you expect to stop it.
3. If the attack is meant to succeed (like exec, attack 10), say why, and make sure the detector flags it.
4. Run the full lab and commit the new `results/` files.

## Adding a detector rule

1. Add the rule in `detector/audit_detector.py`. Standard library only.
2. Add unit tests in `detector/test_audit_detector.py`: at least one event that should fire and one near miss that should not.
3. If you have real events from the lab, add them to the fixture with credential IDs and UIDs redacted.

## Style

- Keep README claims tied to a file in `results/` or a test. If a number changes, update it from a rerun, not by hand.
- Keep the Limitations section honest. If your change removes a limit, say so; if it adds one, add it.
- Shell scripts must pass `bash -n` and keep LF line endings (`.gitattributes` enforces this).
- Never commit anything from `keys/` or `.work/`. Both are gitignored.

## Pull requests

One change per pull request. Fill in the template, say how you tested it, and paste the relevant output. Security problems go through [SECURITY.md](SECURITY.md), not a public issue or pull request.
