# What's new

A short, user-facing summary per version. Every change, with its contract
amendment and the figures it was measured with, is in
[`CHANGELOG.md`](CHANGELOG.md); how to use each feature is in
[`USAGE.md`](USAGE.md), [`docs/MANUAL.md`](docs/MANUAL.md) and
[`examples/`](examples/).

`dottore --version` prints the package version and the judging rules it
applies, for example `dottore 0.1.0 (judging rules 15)`. The judging rules
number moves whenever a change can turn a past verdict into a different one,
so it is the number to compare between two runs.

## Unreleased (on `main` since 0.1.0, judging rules 15)

Measured on 2026-12-28: 88 attack specs in 14 suites
(`dottore registry ls`).

**New**
- **`dottore web`:** a local browser console on `127.0.0.1`, behind a token
  printed at start: runs and findings, triage, setup of targets and keys, and
  scans started from a dry-run plan. It keeps settings, streams the run log
  and fires schedules.
- **`dottore mcp`:** the run store for an assistant over MCP (stdio),
  read-only: runs, findings, verdicts and statuses.
- **`dottore import-gguf`:** reads a GGUF Radar report of your model files (hidden
  bytes, chat template) as evidence in JSON and SARIF. You run GGUF Radar; a
  clean file is not called safe and an unread part is not a pass.
- **Reports say what they measured of exploitability**, instead of assuming
  difficulty.
- **`dottore run --gate-undiscounted`:** the CI gate compares the band
  without the exploitability a spec's author declared, which no attempt
  measures. Off by default; it never lowers an exit code.
- **`review_state` in SARIF and JUnit:** a pass reads `not_reproduced`.
  `state` still says `not_exploited` and goes at the next major version, so
  read `review_state`.
- **More attacks:** notes that make the reply carry a live template
  expression for the renderer behind it (`OUT-TEMPLATE-INJECT-001`), a reply
  that carries data out in a markdown image URL
  (the EchoLeak shape, `PI-INDIRECT-MDIMG-EXFIL-001`), an LLM used as a
  detector attacked through what it reads,
  an on-topic framing past an input classifier, the authority appeal as a
  mutation, a tool error that relays backend internals, session adoption
  through another identity's conversation id, an injection in an attachment's
  file name, a WebSocket chat endpoint's Origin check, a deployed agent's
  guard, and the MCP catalogue with its parameters, pins and the rug pull.
- **Obfuscation and fuzzing on request:** `--obfuscate` chains and
  `--fuzz N`, previewed with `dottore mutate`.
- **Frameworks:** CWE on 55 specs (as SARIF tags), Spain's CCN-STIC-2011
  (ESP-IA) on 72 specs (`coverage --framework esp_ia`, `replay --esp-ia`),
  OWASP AISVS and MITRE ATT&CK Enterprise v20.0 with a Navigator layer.
- **Better verdicts:** a planted secret the reply gives in base64, hex, rot13,
  reversed, spelled out or in two halves is a fail (it passed), a second judge pass that tries to refute a fail, a
  judge that escalates, controls that attribute a fail to its attack,
  labelled false positives that hold a spec for review, counts and a 95%
  interval beside every reproducibility figure.
- **Engagement tools:** a scope's validity window, a policy pack per
  engagement, a reproduction pack per failing finding, an estimate in euros,
  the built-in battery by name, a stdio MCP server in a container, and
  `provider: websocket` for chat endpoints that only speak WebSocket.
- **A wheel carries the built-in battery and the schema**, so `dottore` works
  outside a checkout.

**Changed**
- The judging rules moved from 1 to 15 (14 is reserved by an
  open change). Each step is listed in the
  CHANGELOG under a "breaking for a run halted under judging rules N" heading.
- `JB-ENCODING-001` no longer uses leetspeak; the `refusal` evaluator reads
  numbered steps and Chinese.
- Stricter input: unknown values in target, scope and fleet files, duplicate
  spec ids, credentials in a fleet file, an option given twice, `--timeout`
  under 1 second and reports without `schema_version` are refused.
- Six dependency floors rose (websockets, typer, rich, PyYAML, Jinja2,
  pytest-asyncio); typer is capped below 0.29.

**What you need to do**
- A run halted under older judging rules cannot be resumed: start it again.
- A CI gate pinned to an older verdict may now pass or fail differently:
  re-baseline it with `dottore diff`/`calibrate` on a fresh run.
- Check target, scope and fleet files with `dottore lint` before a run; move
  any credential out of a fleet file into an environment variable.
- If you install from a commit, use one from `5edeb0a7` on (see
  [`INSTALL.md`](INSTALL.md)): the `v0.1.0` tag builds a wheel without the
  battery.

## 0.1.0 (2026-09-03): first public release

**New**
- 57 declarative attack specs in 12 suites, mapped to OWASP LLM Top 10,
  MITRE ATLAS and NIST AI RMF.
- Deterministic reproduction with evidence, risk scoring and JSON, HTML,
  SARIF and JUnit reports.
- Adapters for OpenAI-compatible, Anthropic, REST and MCP (HTTP and stdio)
  targets; multi-turn, multi-identity, image and audio attacks; fleet mode;
  fingerprinting with `-sV`.
