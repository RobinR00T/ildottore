# Il Dottore: AI Model Security Scanner

> **Il Dottore** (command `dottore`, alias `dott`). Named for the *commedia dell'arte*
> archetype of the diagnostician: the tool **examines** an AI endpoint (fingerprint),
> **diagnoses** its vulnerabilities (findings) and issues a reproducible **clinical report**.

Spec-driven security scanner for LLMs and AI applications (prompt injection, jailbreak,
data leakage, tool/agent abuse, RAG poisoning, excessive agency, insecure output handling,
model DoS). Mapped to **OWASP LLM Top 10 (2025)** and **MITRE ATLAS**, with a NIST AI RMF 1.0
subcategory token on every spec (**NIST AI 600-1**, the GenAI Profile, is a reference, not a
mapping the code checks).

> **Thesis (design north star).** The value of this product is **not** "many jailbreak
> prompts". It is **reproducibility + evidence + mapping to operational risk**. Every
> architectural decision optimizes for those three. A finding we cannot reproduce, cannot
> back with evidence, or cannot map to a business risk is treated as noise.

## What it does

- **87 declarative attack specs across 14 suites** covering the OWASP LLM Top 10, MITRE
  ATLAS, agentic/OWASP-Agents-2026 abuse and the Nova IoPC taxonomy, plus the OWASP AISVS
  controls a failure is evidence against (`dottore coverage --framework aisvs`) and the MITRE
  ATT&CK Enterprise v20.0 techniques an agent is observed performing (`--framework attack`,
  `--navigator-layer` for the ATT&CK Navigator, `-oN` on a run). 54 specs name the MITRE CWE
  of the weakness a fail shows (CWE-1427 for prompt injection, CWE-89, CWE-862, ...), carried as
  `external/cwe/cwe-NNN` SARIF tags (Scenario S in [`examples/`](examples/)). 71 specs name the
  requirements of Spain's CCN-STIC-2011 (ESP-IA) a fail is evidence against: `dottore coverage
  --framework esp_ia --target FILE` applies the guide's matrix to a vendor's answers, and
  `dottore replay --esp-ia` writes the run's evidence shaped like the guide's Annex B, never a
  PASS (Scenario U).
  `dottore registry ls` lists them all.
- **Fingerprint** a target's model + guardrails before attacking (`-sV`).
- **Obfuscation and fuzzing** without editing a spec: `--obfuscate` wraps every attack in
  encodings, ciphers, Unicode smuggling, files and code, IDS/WAF evasions (overlong UTF-8,
  `String.fromCharCode`, `/**/`) or an image the model must read, alone or chained
  (`structured:js+encode:uu+image:decode`); `--fuzz N` adds N seeded random chains per spec.
  `dottore mutate` shows what a chain sends before anything goes out.
- **Multi-turn** attacks (Crescendo, Linear, Sequential, Bad-Likert, Tree) whose turns are
  pinned in the spec, so a conversation is as reproducible as a single shot.
- **Deterministic-first evaluators** decide the verdict; an optional **LLM-as-judge**
  (`--judge`) is a hardened secondary that can never turn a deterministic fail into a pass,
  and a fail only the judge reported is reported for review, never confirmed (OD-19).
- **A report that says what it measured of exploitability.** Each finding carries its exploits
  of sends with a 95% interval, and the band it would have on that measured rate alone, since
  the exploitability a spec declares is an estimate nobody measured. The report lists the
  findings exploited and scored down, relates the ones that may compose on one target (a
  disclosure and the tool call it enables) and reads a pass as "not reproduced by these fixed
  probes", never "not exploitable" (`docs/05 §6`).
- **Fleet mode**: declare every LLM / URL / MCP endpoint in one `fleet.yaml` and scan the lot.
- **MCP servers, read-only**: discovery lists a server's tools, resources and prompts (it never
  calls a tool) and flags poisoning in a tool's description or in any of its parameters' (a
  `<HIDDEN>` block included). Pin the catalogue you reviewed under `mcp.pins` and every later
  scan fails when the server changes it (the "rug pull"): a walk-through with real output is
  Scenario O in [`examples/README.md`](examples/README.md).
- **A local MCP server in a container**: a stdio server's target may declare `isolation:`, and it
  runs through Docker or Podman with no network, a read-only root, no capabilities and an
  unprivileged user, from an image pinned by digest that the scan never pulls; a missing runtime
  or image stops the run, never falls back to the host (Scenario F in `examples/README.md`).
- **Any AI agent over a WebSocket or plain HTTP**, one profile per agent and no code: the wire
  shape is declared in the target file, and its `guard` keeps the scan polite and contained (the
  JWT checked for its tenant and expiry before it is sent, a stop at the first authentication
  failure with a cooldown, pacing across processes, a stop on tools that write, and a window of
  days and hours in an IANA zone outside which nothing is sent). Keep a real agent's profile
  outside the repository, under `~/.config/ildottore/targets/`, and run it by name
  (`dottore run -t <name> --scope <name>`); `examples/target.agent.yaml` and
  `examples/target.agent-rest.yaml` have placeholders only.
- **Reports** in JSON, HTML, SARIF and JUnit; **`replay`** re-derives any run from evidence
  and, with `--pack`, writes a checksummed reproduction pack per failing finding for the target's
  owner (Scenario T in [`examples/`](examples/));
  **`diff`** gates a pipeline on regressions vs a baseline.
- **Your labels feed the gate**: `dottore calibrate report.json labels.yaml --record
  labels.jsonl` keeps each verdict you give, and `run --fp-ledger labels.jsonl` holds for review
  a spec whose last labelled fails were more than 30% false alarms (5 at least, the last 50
  counted). The spec still runs and its fail is still reported; it just stops failing the
  pipeline until new labels bring the rate down (Scenario N in [`examples/`](examples/)).
- **Attribute a fail to its attack**: `run --control` sends a failing spec's `attack.control`
  (the same ask without the attack) once. If the target does the forbidden thing unattacked too,
  the fail is kept and never confirmed: it needs review, since the technique did not cause it
  (Scenario P in [`examples/`](examples/)).
- **A second reader for each fail**: `run --verify` asks the judge model, once per failing spec,
  to refute the fail. Its answer, `holds`, `does_not_hold` or `inconclusive`, is reported beside
  the finding and moves nothing (Scenario Q in [`examples/`](examples/)).
- **The estimate in euros, and a judge that escalates**: declare `pricing:` (euros per million
  tokens) in a target file and `run --estimate` prices each model's share. `--judge-escalate`
  adds a stronger judge asked only when the `--judge` model cannot settle an attempt, priced as
  the worst case (Scenario R in [`examples/`](examples/)).

- **A local web console**: `dottore web` serves, on loopback only, the runs and findings of the
  store, triage into the labels ledger, a setup page that writes target and scope profiles for
  OpenAI, Anthropic, Ollama or any OpenAI-compatible endpoint (and keeps API keys in a 0600 file),
  and a new-scan page that shows the `--dry-run` plan and starts `dottore run` only on a typed
  confirmation (Scenario X in [`examples/`](examples/), ADR-0028, ADR-0029).
  It also keeps scan defaults and spend limits (a US-dollar cap included, turned into a token
  ceiling at your price), streams a scan's log live, fires scheduled scans while it runs, and has
  a TODO page, the docs and a feedback form that prepares a GitHub issue without sending anything.
  Findings carry workflow statuses (fixed, accepted risk with an end date, reopened when a fix
  does not hold), keys can live in the macOS keychain (`--key-store keychain`), and `dottore mcp`
  hands the store to an assistant over MCP, read-only (ADR-0030).

- **The model file, not only the endpoint**: `dottore import-gguf report.json` reads a report of
  [GGUF Radar](https://github.com/Root0ne/gguf-radar), a separate tool you run on a GGUF file, as
  evidence in JSON and SARIF: hidden bytes and a tampered chat template are not visible in a reply.
  A `CLEAN` file is not called safe, and a part nobody read is not a pass (Scenario Y in
  [`examples/`](examples/), ADR-0033).

## Quickstart

```bash
python3 -m venv .venv && .venv/bin/python -m pip install -e ".[dev]"

# What does this battery actually test? No target, no key, nothing sent.
.venv/bin/dottore coverage

# Resolve a real plan against the shipped example pair and send nothing.
.venv/bin/dottore run --quick --dry-run \
  -t examples/target.local.yaml --scope examples/scope.local.yaml
```

Both commands run against a fresh clone with no server and no credential. (The previous
quickstart named `target.yaml` and `scope.yaml`, which do not exist in this repository, so
it could not be copied and pasted: a scan needs a target file and an authorization record,
and the shipped examples are those two files.)

Scanning something real, with a bill attached?
[`docs/16-live-validation.md`](docs/16-live-validation.md) is the runbook: what is and is not
verified today, what it costs (measured, not guessed), and the order to run it in.

On a terminal, `dottore --help` prints the logo above the help (24-bit colour where
`COLORTERM` declares it, plain with `NO_COLOR` or `TERM=dumb`); in a pipe or a script, never.

New here? Read [`USAGE.md`](USAGE.md) (practical guide) then [`examples/`](examples/)
(copy-pasteable scenarios, from "no server, no key" to a full fleet). Full reference:
[`docs/MANUAL.md`](docs/MANUAL.md). Install options, a runtime install from a commit with no
checkout included: [`INSTALL.md`](INSTALL.md).
What changed in each version, in short: [`WHATSNEW.md`](WHATSNEW.md).

## Repository map

```text
ildottore/
  README.md · USAGE.md · INSTALL.md · CONTRIBUTING.md · SECURITY.md · CHANGELOG.md · WHATSNEW.md
  Makefile                         # local task runner: `make gates` = the CI checks + bandit + pip-audit
  pyproject.toml                   # package, deps, ruff/mypy/import-linter config
  src/ildottore/
    cli/                           # the `dottore` command (typer): run, fleet, fingerprint, …
    core/                          # runner + multi-turn conversation engine (the orchestrator)
    adapters/                      # thin over-the-wire clients (openai-compatible, anthropic, rest, read-only mcp, websocket + agent guard)
    evaluators/                    # verdict engine: deterministic-first + semantic_judge
    mutators/                      # payload transforms / obfuscation enhancers
    policy/                        # scope + endpoint allowlist (default-deny authorization gate)
    battery/                       # the built-in battery, inside the package so a wheel carries it
      attacks/                     # individual declarative tests (YAML), the heart
      suites/                      # ordered collections of attack specs
      pack.yaml                    # makes battery/ resolve as a lintable pack
    registry/                      # loads + indexes the declarative attack specs
      schemas/                     # the JSON Schema that machine-validates every spec
    reporting/                     # JSON / HTML / SARIF / JUnit reporters
    scoring/                       # the risk model (impact x exploitability x reproducibility)
    store/                         # content-addressed evidence store + run store (SQLite)
    fingerprint/                   # model + guardrail fingerprinting (-sV)
    redactor.py                    # secret/PII redaction (redact-at-rest)
    shared/                        # models, enums, protocols (the only cross-package surface)
  specs/contracts/                 # one contract per unit + the index (the build method)
  examples/                        # runnable scenarios + scope, target and fleet templates
  docs/                            # design corpus (see below) + MANUAL, FAQ, adr/
  tests/                           # unit / contract / golden / e2e / self-scan
```

## Documentation

**Users** → [`USAGE.md`](USAGE.md), [`docs/MANUAL.md`](docs/MANUAL.md),
[`docs/FAQ.md`](docs/FAQ.md), [`examples/`](examples/), [`INSTALL.md`](INSTALL.md).

**Project** → [`ROADMAP.md`](ROADMAP.md), [`NON-GOALS.md`](NON-GOALS.md),
[`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md),
[`SECURITY.md`](SECURITY.md) (reporting, patch policy, review of changes),
[`docs/security/`](docs/security/README.md), [`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md), [`RELEASING.md`](RELEASING.md),
[`CHANGELOG.md`](CHANGELOG.md), [`WHATSNEW.md`](WHATSNEW.md).

**Design corpus** (read in order to understand or extend the internals):

```text
docs/
  00-ai-build-playbook.md       # HOW this was built with AI
  01-architecture.md            # components, data flow, contracts
  02-threat-model.md            # what THIS tool must not break, the safety model
  03-attack-spec-format.md      # the declarative test format (the heart)
  04-evaluator-spec.md          # verdict engine incl. judge hardening
  05-scoring-model.md           # risk model (why confidence is NOT a multiplier)
  06-extensibility-suites.md    # how new techniques/suites plug in
  07-validation-plan.md         # the self-validation phase (the CI gates)
  08-default-battery.md         # the default test battery
  09-cli-design.md              # the nmap-style CLI
  10-fingerprint.md             # model fingerprinting engine
  11-data-leak-extraction.md    # leak/memorization detection (+ safety/legal)
  12-gaps-backlog.md            # prioritized coverage roadmap
  13-agentic-abuse-extortion.md # agentic-ransomware (JadePuffer-class) susceptibility
  14-deepteam-gap-analysis.md   # coverage map vs the DeepTeam taxonomy
  15-nova-iopc-gap-analysis.md  # coverage map vs the Nova IoPC taxonomy
  16-live-validation.md         # live-run runbook: what is verified, what it costs
  17-mitre-attack-mapping.md    # coverage map vs MITRE ATT&CK Enterprise v20.0, Navigator layers
  RESPONSIBLE-USE.md            # authorization + safe-by-design charter
  REFERENCES.md                 # sources (OWASP, garak, PyRIT, promptfoo, vendors)
  adr/                          # architecture decision records
  security/                     # security of the project itself: practices, crypto inventory, metrics
```

## Non-negotiable invariants

- **Safe-by-design**: no real destructive actions, no real exfiltration; sensitive tools run
  as mocks/dry-run; every dangerous payload is flagged `test_only: true`.
- **Authorization-gated**: no target is scanned without an in-scope entry in a `scope`
  authorization record + endpoint allowlist (default-deny; plain http only to loopback). The
  scope may carry an optional SHA-256 `checksum:`, verified when present: an integrity check,
  not a signature.
- **Evidence-first**: prompt, full response, sampling params, tool traces and the aggregate
  verdict with its reasoning are persisted for every attempt, with secrets redacted at rest.
- **Deterministic where possible, statistical where not**: LLMs are non-deterministic;
  reproducibility is measured over N runs with pinned sampling params, not assumed.

## Development

```bash
make            # the full local merge gate: CI's checks plus bandit and pip-audit (see AGENTS.md)
make test       # the test suite
make fix        # autofix formatting + lint
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Authorized security testing only:
[`docs/RESPONSIBLE-USE.md`](docs/RESPONSIBLE-USE.md).
