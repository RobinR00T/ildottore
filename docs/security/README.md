# Security of Il Dottore itself

How this repository keeps the scanner, its pipeline and its dependencies safe, organized by
seven defensive practices that apply to any software team: observability, an inventory of what
is in use, resilient infrastructure, short patch timelines, a security review of every change,
incident readiness and post-quantum cryptography. For each one: what is in place, with the file
that holds it, and what is not. Written 2026-12-19; the status lines are updated with the code.

The safety model of a scan (what the scanner must never do to a target or an operator) is
[`docs/02-threat-model.md`](../02-threat-model.md). This page is about the project around it.

| Practice | In place | Not in place |
|----------|----------|--------------|
| **Security review of every change** | Threat model kept current in the same PR (docs/02 §7, PR template); advisory AI security review on every same-repository PR (`.github/workflows/security-review.yml`, told the invariants S1 to S9 in `.github/security-review/instructions.txt`); CODEOWNERS review | The AI review is not a required check (SECURITY.md, "Making a check required") |
| **Short patch timelines** | Patch policy with targets (SECURITY.md); daily `pip-audit` of the pinned set and the newest releases, and `bandit` (`.github/workflows/vulnerabilities.yml`); Dependabot with a 7-day cooldown; PR jobs on one pinned set (SUPPLY-CHAIN.md); measured by [METRICS.md](METRICS.md) | Hash-locked installs; a published SBOM; the scan is not a required check |
| **Post-quantum cryptography** | [CRYPTO-INVENTORY.md](CRYPTO-INVENTORY.md): every primitive, what it protects, what would move it. No long-term key, no signature of its own | Hybrid post-quantum TLS depends on the operator's Python and OpenSSL; no minimum recorded yet |
| **Resilient infrastructure** | Default-deny endpoint allowlist and scope gate (docs/02 S3, S4); credentials only as `env://NAME`, read at send time; a deployed agent's JWT checked for tenant and remaining lifetime before it is sent (`adapters/agent_guard.py`); stdio MCP servers in a container with no network, read-only root and no capabilities (`adapters/isolation.py`); CI read-only, every action pinned to a commit SHA, no token left in the checkout (`tests/test_workflow_hardening.py`) | Scope integrity is a checksum, not a signature (docs/02 S4); evidence is not encrypted at rest (S6) |
| **Observability** | Each run records its spec, target, judge and rules digests, its scopes in order, and its start and end in UTC (docs/02 §3); CLI output passes the redactor and has control characters neutralized, so a target cannot write a workflow command into a CI log (`tests/test_terminal_control_chars.py`) | The operator is not recorded; attempts carry no time of their own (docs/02 §3) |
| **Inventory of what is in use** | The dependency set, direct and transitive, is `ci-constraints-requirements.txt`; licenses in SUPPLY-CHAIN.md; the cryptographic inventory above | No SBOM published with a release |
| **Incident readiness** | Private reporting with an acknowledgement target, and a short runbook for a compromised release (SECURITY.md); a fix ships as a signed release (RELEASING.md) | No rehearsal of that runbook yet |
