# Security metrics

A few numbers that say whether the security process of this repository is working, each with
the command that measures it. None is collected automatically yet: run the commands when
reviewing the process (at least before each release, RELEASING.md), and record the result in
the release notes if it moved. A number with no measurement says so; it is not estimated.

The commands use the GitHub CLI against this repository and read only.

## 1. Time from disclosure to a verified fix

**What:** for each vulnerability in Il Dottore or in a dependency it pins, the days from the
public advisory (or the private report) to a release or a merged pin bump that removes it,
verified as described in SECURITY.md. Report the median and the worst.

**Target (SECURITY.md, patch policy):** a critical or known-exploited issue reachable in normal
use: fix released within 24 hours of confirmation. Others: within 7 days if reachable, at the
next release otherwise.

**Measure:**

```bash
# Security updates Dependabot opened and when they merged (open-to-merge, in days).
gh pr list --state merged --label dependencies --limit 200 \
  --json number,title,createdAt,mergedAt \
  --jq '.[] | select(.title | test("security"; "i")) | [.number, .createdAt, .mergedAt, .title] | @tsv'

# Advisories published for Il Dottore itself.
gh api repos/{owner}/{repo}/security-advisories --jq '.[] | [.ghsa_id, .severity, .published_at, .state] | @tsv'
```

The pull-request dates measure open to merge, not disclosure to fix: add the days between the
advisory's publication and the PR's creation by hand. The daily `vulnerabilities` workflow
bounds that gap at one day for a pinned dependency.

## 2. Days the vulnerability scan was red

**What:** how many days in the period the daily `vulnerabilities` workflow failed on `main`
(a known-vulnerable pin, a vulnerable newest release, or a bandit finding left in place).

```bash
gh run list --workflow vulnerabilities.yml --branch main --limit 100 \
  --json createdAt,conclusion --jq '.[] | [.createdAt[:10], .conclusion] | @tsv' | sort -u
```

## 3. Share of pull requests the AI security review read

**What:** of the pull requests merged in the period, how many had a `security-review` run that
completed (not skipped). A skip means a fork PR or no key; both are by design, and the share
says how much of the change stream the advisory review sees.

```bash
gh run list --workflow security-review.yml --limit 200 \
  --json headBranch,conclusion --jq 'group_by(.conclusion) | map({(.[0].conclusion): length}) | add'
gh pr list --state merged --limit 200 --json number --jq length
```

## 4. Threat model kept current

**What:** whether `docs/02-threat-model.md` changed in the pull requests that changed the attack
surface. As a proxy, compare the last change to the model with the last change to the code and
configuration that most often widen the surface:

```bash
git log -1 --format='%cs %h threat model' -- docs/02-threat-model.md
git log -1 --format='%cs %h adapters, policy, workflows' -- src/ildottore/adapters src/ildottore/policy .github/workflows
```

A model older than the code is a prompt to read the PRs in between, not a failure by itself:
many changes to those paths do not change the surface (the PR template's "no change").

## 5. Cryptographic inventory current

**What:** the date `docs/security/CRYPTO-INVENTORY.md` was last re-checked against the source,
and whether a primitive appears in `src/` that the inventory does not list.

```bash
git log -1 --format='%cs %h' -- docs/security/CRYPTO-INVENTORY.md
grep -rlE 'hashlib\.|hmac\.|secrets\.(token|choice|randbelow|compare)|import ssl|uuid\.uuid4' src/ildottore | sort
```

Every file the second command lists should appear in the inventory.
