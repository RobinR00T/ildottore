# Security Policy

Il Dottore is a security tool; we hold ourselves to the bar we test others against.

## Reporting a vulnerability

Please report security issues **privately**: do not open a public issue.

- Email: **security@zynap.com** (PGP available on request).
- Include: affected version/commit, reproduction, impact, and any evidence (with secrets
  redacted).
- We aim to acknowledge within 3 business days and to coordinate disclosure.

## Scope & responsible use

Il Dottore is for **authorized** security testing only. It refuses out-of-scope targets by
design (a `scope.yaml` authorization record + endpoint allowlist; its optional `checksum:` is an
integrity check, not a signature), never performs real destructive actions or
exfiltration (mocks/dry-run + planted canaries), and masks secrets/PII in logs, evidence and
reports. See `docs/02-threat-model.md` and `docs/11-data-leak-extraction.md §5`.

Using this tool against systems you are not authorized to test is prohibited and may be illegal.

## Patch policy

How fast a vulnerability in Il Dottore, or in a dependency it pins, is fixed. The clock starts
when the issue is confirmed (a private report reproduced, or a public advisory that matches a
version we pin).

| Class | Target |
|-------|--------|
| Critical, or known exploited (on CISA KEV, or exploitation reported), and reachable in normal use | Fix merged and a release tagged within **24 hours** |
| Reachable in normal use, otherwise | Within **7 days** |
| Not reachable from Il Dottore's code paths | At the next release, with the reasoning in the PR |

- **Prioritize by exploitation and reachability, not CVSS alone.** Read the EPSS probability
  (FIRST) and decide with SSVC (CISA's decision points: exploitation, exposure, automatable,
  impact); CVSS is one input. Record the decision in the PR.
- **Find it fast.** `.github/workflows/vulnerabilities.yml` audits the pinned set and the newest
  releases with `pip-audit` on every PR that touches dependencies or `src/`, on every push to
  `main` and daily, and runs `bandit`. Dependabot security updates are not delayed by the
  version-update cooldown (`.github/dependabot.yml`).
- **Adopt new releases slowly, fixes fast.** Version updates are proposed only after a 7-day
  cooldown (14 for a major), so a compromised release has time to be yanked; a security fix
  is taken as soon as it is published.
- **Verify the fix where it runs.** A fix is done when the vulnerable version is gone from what
  is installed, not when the PR merges: the `pinned` job audits `ci-constraints-requirements.txt`,
  and an operator verifies their own install with `pip-audit` (INSTALL.md). A code fix ships
  with a regression test that fails before it.
- **Measure it.** The disclosure-to-fix time and the other numbers are in
  [`docs/security/METRICS.md`](docs/security/METRICS.md).

## Security review of changes

- `docs/02-threat-model.md` is updated in the same PR as a change to the attack surface (§7);
  the PR template asks for it.
- Every pull request from a branch of this repository gets an advisory AI security review
  (`.github/workflows/security-review.yml`), told the scanner's safety invariants. It runs only
  when the `ANTHROPIC_API_KEY` repository secret exists and skips pull requests from forks, so it
  never handles an untrusted contributor's code with a key. Its findings are read and answered in
  the PR; a human reviewer owns the verdict.

### Making a check required

The AI review and the vulnerability scan start as advisory checks so their noise can be
measured first. To make one required: let it run on the PRs of one release cycle, record its
false positives in the PR threads, and when the rate is acceptable add it to the branch
protection of `main` as a required status check. The exception path stays logged: a maintainer
who merges over a red required check says why in the PR. For the AI review, also remove
`continue-on-error: true` from its job.

## If a release is compromised

Il Dottore ships as signed tags on GitHub (RELEASING.md), so there is no package index to yank
from. If a tagged release is found to contain malicious or seriously vulnerable code:

1. Mark the GitHub release as a pre-release with a warning in its notes, the same hour.
2. Open a GitHub Security Advisory naming the affected tags and commits.
3. Fix on a branch, tag a new release, and point the advisory and CHANGELOG at it.
4. If a signing key or a repository credential may be involved, rotate it before the new tag.

## Further reading

- [`docs/security/README.md`](docs/security/README.md): what is in place for the security of
  the project itself, and what is not.
- [`docs/security/CRYPTO-INVENTORY.md`](docs/security/CRYPTO-INVENTORY.md): every
  cryptographic primitive the code uses, and the post-quantum outlook.
- [`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md): dependencies, pinning and scanning.
