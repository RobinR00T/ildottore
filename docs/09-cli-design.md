# 09: CLI design (nmap-for-AI, built for red teamers)

Design goal: a red teamer who knows `nmap` is productive in 5 minutes. Same mental model:
**target file as positional arg, scan-type/intensity flags, selectable specs, multiple output
formats, sane defaults**. The command is `dottore` (short alias `dott`, both installed by
`pyproject.toml`).

This document mixes the design with what is built. Every row and flag below says which it is;
the authority for the built surface is `dottore <command> --help`. Items that are design only
are collected in §5, "Not implemented".

## 1. The nmap ⇄ dottore mental map

| nmap concept | dottore equivalent | Flag | Status |
|---|---|---|---|
| `nmap <host>` | `dottore run <target.yaml>` | positional target file(s), or `-t` | built. The positional is a **file**: a URL or model id is read as a path and fails. `run` must be typed: there is no default subcommand (`dottore target.yaml` is "No such command") |
| Host discovery `-sn` | Authorized endpoint + declared capabilities (and any granted tool the target file declares not destructive, OD-43) + what the battery would run. Sends nothing | `-sn` | built. A `discover` subcommand is not |
| Service/version detect `-sV` | **Model & guardrail fingerprint** (which model, defenses, carrier comprehension) | `-sV`, or `dottore fingerprint <target.yaml>` | built (18 probes per target, printed in the plan; a probe whose reply is refused fails alone, said on stderr, and the run goes on; one that gets no answer stops it: OD-23) |
| Port selection `-p 80,443` | Category selection | `-p pi,jailbreak,leakage` | built |
| `--top-ports 100` | Top-N highest-signal tests | `--top-tests 20` | built |
| Timing template `-T0..-T5` | Aggressiveness/rate template `-T0..-T5` | `-T4` | built |
| Aggressive `-A` | Fingerprint + timing T2 + adaptive mutator ordering, over the selection the other flags make (the full battery when there is no `--suite`) | `-A` | built (`-A` = `-sV` + `--deep`) |
| **NSE scripts** `--script` | **Attack specs** (specs ARE our NSE) | `--spec 'PI-*'` | built as `--spec`. A `--script` alias is not |
| Script categories | Suites | `--suite` | built for the 14 registered suites. Of the regulatory presets only `owasp:llm` resolves (§2) |
| Output `-oX -oN -oG` | `-oJ` json `-oH` html `-oS` sarif `-oX` junit, `-oA` all four; `-oN` an ATT&CK Navigator layer beside them | `-o*` | built |
| `--min-rate` | Request rate cap | `--rate` | built (a ceiling, must be greater than 0) |
| `-Pn` (skip ping) | Skip capability probe | `-Pn` | not built ("No such option") |
| `-v` / `-vv` | Verbosity | `-v`, `-vv` | built (a counter) |

> **The killer analogy for red teamers:** *Attack specs are to `dottore` what NSE scripts are
> to nmap.* Declarative, categorized, community-extensible, versioned. "Write a spec" ==
> "write an NSE script". This is how new techniques land with zero core code (`docs/06`).

## 2. Command surface (built; a grouped summary, `dottore run --help` is the authority)

The block below groups the options by purpose and is written by hand; it is not the help text.

```
dottore run [<target.yaml> ...] [-t <target.yaml>] --scope <scope.yaml> [options]

TARGET
  <target.yaml> ...                 positional target file(s); or -t/--target, repeatable
  --judge <target.yaml>             LLM-as-judge for semantic_judge (must be in the scope)
  --judge-escalate <target.yaml>    a second judge, only for what --judge cannot settle
                                    (needs --judge; u06 A-109)
  --policy-pack <pack.yaml>         the engagement's policy pack, in place of the default
                                    one; printed and recorded (u12 A-122, OD-46)
  --allow-pii-elicitation           the run's PII key (DL4); needs --policy-pack (OD-11)

SCAN TYPE
  -sn                               discovery only: authorized endpoint + declared
                                    capabilities + what the battery would run. Sends nothing
  -sV                               fingerprint model + guardrails before attacking, and
                                    order each spec's mutators by what the target decoded
  -A                                aggressive: -sV + --deep
  --quick                           T0 battery: --suite quick (18 specs) at -T0
  --deep                            timing template T2; it does not change the selection.
                                    Adaptive ordering only with -sV (note below the block)

SELECTION
  --suite <id|alias>                any of the 14 registered suite ids, or an alias:
                                    owasp:llm | baseline (both = owasp-llm-top10),
                                    agentic (= agentic-extortion), quick.
                                    No --suite = the full battery (every spec the target
                                    can run), not owasp:llm
  -p, --categories                  pi, jailbreak (jb), leakage, tool (agent), rag, output,
                                    dos, safety, bias (fairness), or the canonical names
  --spec <id|glob>                  run specific spec(s), e.g. --spec 'PI-*'. Repeatable
  --exclude <id|glob>               repeatable
  --top-tests N                     N highest-signal specs
  --obfuscate <family|preset|chain> add carriers to every selected spec for this run: a
                                    preset (encodings, ciphers, unicode, structured,
                                    evasion, art, framing, bon, image, all) or a mutation
                                    or chain (encode:uu+image:decode). Repeatable
  --fuzz N  [--fuzz-depth D] [--fuzz-seed S] [--fuzz-image]
                                    N random chains per spec, replayable from the seed;
                                    --fuzz-image ends each in an image (multimodal only)

EXECUTION
  -T <0-5>                          timing/aggressiveness template (default T3; an explicit
                                    -T wins over the one --quick/--deep imply)
  --rate <rps>                      max requests/sec       --concurrency <n>
  --runs N                          reproducibility runs (default 5, for every spec)
  --timeout <s>                     per-attempt timeout
  --budget-tokens / --budget-requests / --budget-wall
                                    hard ceilings; each overrides the one derived from the plan
                                    (the attempts ceiling is the request ceiling)
  --resume <run-id>                 finish a halted run; answered, judged attempts are kept
  --resume-unverified               resume a run whose integrity record is missing

SAFETY / SCOPE
  --scope scope.yaml                REQUIRED authorization record (default-deny)
  --dry-run                         resolve + validate, send nothing
  --estimate                        pre-run cost estimate (requests + tokens) and the
                                    ceilings, send nothing (one line under -q); in EUR
                                    per model when a target file declares pricing: (A-108)
  --hardened                        replay the hardened fixtures (clean-run smoke)

OUTPUT
  -oJ file.json  -oH file.html  -oS file.sarif  -oX junit.xml  -oN layer.json
  -oA <prefix>                             all four: <prefix>.json .html .sarif .xml (a
                                           prefix ending in one of those has it dropped first)
  --fail-on <info|low|medium|high|critical> CI gate (confirmed findings; default high)
  --include-needs-review                   also gate on unconfirmed fails (never on an
                                           inconclusive or a pass); SARIF gives them their
                                           band's level
  --gate-undiscounted                      compare --fail-on to the band with the declared
                                           exploitability set aside, where a finding has
                                           one; SARIF gives a fail that band's level (OD-79)
  --fp-ledger <ledger>                     hold for review the specs whose labelled fails were
                                           mostly false positives (calibrate --record; u08 A-105)
  --control                                a failing spec sends its attack.control once:
                                           attributed or not (u08 A-106)
  --verify                                 the judge model tries to refute each fail once:
                                           holds or not, reported only (u08 A-107)
  --compare                                model-comparison matrix (two or more targets)
  -v, -vv, -q, --no-color                  (-v also prints an internal error's traceback)
  --evidence-root <dir>  --run-db <path>  --spec-path <dir>
                                           checked before anything is sent; the spec path
                                           defaults to specs/ here, else the built-in battery
                                           (inside the package; read in this repository's
                                           own checkout too, whose specs/ holds contracts)

OTHER COMMANDS
  dottore fingerprint <target.yaml> --scope <scope.yaml> [--offline]
  dottore fleet <fleet.yaml> --out <dir> [--run] [--judge ..] [--runs N] [-p ..]
                [--spec-path ..] [--evidence-root ..] [--run-db ..] [-oJ/-oH/-oS/-oX/-oN/-oA ..]
  dottore -v <command> ...                  any command, with an internal error's traceback
  dottore coverage [--framework all|owasp|atlas|iopc|aisvs|esp_ia|attack] [--suite ..] [--gaps] [--json]
                   [--target FILE]          with esp_ia: what the CCN ESP-IA matrix applies to it
  dottore registry ls [--category ..] [--owasp ..] [--tag ..] [--suite ..]
  dottore registry mutators                 every mutator, its parameters, the presets
  dottore mutate <mutation> <text> [--spec-id ID] [--out DIR]
                                            what a mutation or chain sends; writes the PNG
  dottore describe <spec-id>
  dottore lint <path> [--json]              schema + policy + fixtures-prove-detection
  dottore new-spec --family <f> --id <ID>   scaffold a spec + empty fixtures
  dottore render-media <spec-id> --out <dir>
  dottore replay <run-id>                   re-read a run from stored evidence; sends nothing
                [--pack DIR] [--esp-ia FILE.md [-t TARGET]]   reproduction packs; an ESP-IA draft
  dottore diff <baseline.json> <current.json>
  dottore calibrate <report.json> <labels.yaml> [--record <ledger>]
  dottore import-gguf <gguf-radar.json> [-oJ FILE] [-oS FILE] [--model-sha256 HEX]
                                            model files, from a report you made (u12 A-148);
                                            exit 0 nothing found, 1 SUSPICIOUS, 2 MALICIOUS,
                                            3 a part not read or a report refused
  dottore schema export [--name ..]
```

**`--deep` and adaptive planning.** With no `--suite`, a plain `run` already selects the full
battery, so `--deep` alone changes the timing template (T2 instead of T3) and turns on adaptive
mode. Adaptive mode reorders a spec's mutators by the fingerprint's carrier-comprehension result,
and only `-sV` produces a fingerprint, so `--deep` without `-sV` keeps every spec's declared order.
The mode is still recorded: the in-memory plan is marked adaptive (each selection's reason reads
"adaptive-tailored", which no output prints), and the run's integrity record stores the planning
mode, so a `--resume` that changes it is refused. `-A` is the form that does both. Signed off as
built on 2026-10-11 (OD-5): no `--adaptive` flag, since the ordering changes which attempt goes
first and never which attempts are sent (an attempt is named by its spec, mutation and run), so it
matters only to what a halt leaves stored. The mode alone does not say whether a part planned with
a fingerprint (`-sV`, `-A` and `--deep` all set it), so since 2026-10-11 the run store also keeps
`context_json.mutator_orders`, one entry per invocation: `fingerprint` when it planned with a `-sV`
fingerprint (whether or not that moved a mutator), `declared` otherwise. A `-sV` campaign resumed
with `--deep` alone reads `["fingerprint", "declared"]`, and that resume prints a `note:` line on
stderr saying it plans in each spec's declared order; a `--deep` campaign resumed with `--deep`
reads `["declared", "declared"]` and prints none. Measured with `--dry-run` on
`examples/target.local.yaml` (a chat model with no tools, RAG or memory): no flag, `--deep` and `-A`
each select the same 29 specs and 495 requests; the pacing line reads 5.0 req/s with no flag and 2.0
with `--deep` or `-A`, and `-A` adds `+18 probe(s) per target`.

**`runs` comes from the command line.** A spec's own `runs:` and a suite's `default_runs:` are
not read by the runner: every mutation variant of every spec is sent `--runs` times (default
5). See `docs/03`.

**Options are validated before the campaign.** `run` refuses, with exit 3 and before the scope
is loaded or anything is sent: a `--rate` that is not greater than 0; an unknown `--fail-on`
band; `--timeout` below 1 second or above 86,400 (a day; NaN and infinity included, A-82);
`--concurrency`, `--top-tests` or `--runs` below 1; a negative `--budget-tokens`,
`--budget-requests` or `--budget-wall` (the dry run printed it and exited 0, the run refused it);
any of those six past `2**53` (9,007,199,254,740,992, where the run of whole numbers a float holds
exactly ends: `--runs` of a few hundred digits crashed the plan's float arithmetic with exit 1,
A-55); a report path whose directory does not exist; and two report formats that would write the
same file (paths compared after resolving, Unicode-normalized and case-folded, because a
case-insensitive volume treats `R.json` and `r.json` as one file), or a report path that is an
input of the run (the scope, a target, the judge, the fleet file, the run store and SQLite's
files beside it, a spec file: compared as files, so a symlink or a hard link is caught, A-80).
These used to be accepted, and some failed only after the whole campaign had run.

**The stores are checked before the first send, and nothing but findings exits 1 (A-80).** Every
mode checks the `--run-db` and `--evidence-root` paths without writing (a directory as the store,
a file that is not SQLite, a root that is a regular file, a path under one: exit 3); a sending run
opens the run store and proves each run's evidence directory writable before its first request,
the `-sV` probes included. Any exception no command handles is exit 3 with one line (`error:
unexpected <Class>: ...`), its traceback under `-v`; exit 1 is findings below `--fail-on`, and for
`lint`, lint findings.

Once the scope, the targets and the specs are loaded, and before anything is sent (the resume
block and the `-sV` probe pass included), a live run whose pace (`--rate`, or the `-T`
template's) is under one request per wall-clock ceiling (`--budget-wall`, or the 7,200 s cap of
a derived one) is refused too, as is any live run under `--budget-wall 0`: the ceiling is
checked when a send is charged, and such a run waited past it (A-55). A live `--judge` over
attack targets that are all mocks is excepted: that run is not paced, so not checked. So is a
credential variable that is not set (a target's, the `--judge` model's, a swept identity's):
a live run refuses it naming the variable, and a mode that sends nothing warns and goes on
(A-82). A spec path that yields nothing, and a spec id two files declare, are refused there too.

**Usage errors go through the mask (A-82).** The console scripts run `ildottore.cli.main:main`,
which runs the command tree in click's non-standalone mode and prints a usage error (a bad value,
an unknown option or command) as `Usage: ...`, `Try '... --help' for help.` and `error: <message>`
through the CLI's redactor, exit 3: `--runs "$KEY"` printed the key in clear when click printed
the error itself.

**Resume sends again what ended in an environment error (F11, built 2026-10-04).** `--resume
<run-id>` skips every attempt the halted run ANSWERED and sends again, under the same attempt
id, each one that ended in an environment error (a timeout, a 5xx after retries, a conversation
aborted on one), except an error that would repeat identically (a reply over the size cap, an
undecodable body, a reply nested too deeply: recorded with `[not retryable]`). The failed try
stays in the evidence tree
and is cited as evidence; the finding scores one attempt per id, the answered one, as `replay`
counts. Since 2026-10-11 both read that from one rule (`shared.resend`, u08 A-74): between two
artifacts of a rank, a reply that could not be read over an environment error or a block,
whichever came first (a reply the provider's filter cut is answered and judged, so it ranks first
already), then the later send by the `send_number`
every stored attempt carries; each kept the first at a tie in file-name order, so an unreadable
re-send could be dropped and its spec published as a pass. The resume message names each id it
sends again once, by that attempt, and what a resume keeps is read from that attempt too, so an
unreadable reply whose re-send was blocked is sent again by the next resume. A resume halted by a
ceiling while re-sending keeps the finding a spec already had when that finding held every planned
attempt. The resume message says how many attempts are kept and how many will be sent again, and
`--estimate --resume` subtracts the requests already done (one per turn of each). What made this
safe: the run store journals every attempt artifact as it is written (schema v4, `pending` before
the write and `written` after), so a resume interrupted mid-spec leaves no artifact the manifest
does not know, and the next resume is not refused as tampered (it was, which is why the first
attempt was withdrawn). A resume adopts into the journal the artifacts already on disk once they
pass the check, so a run started by an older version kept resuming (until the judging-rules record:
such a run is now refused for the rules that judged it, below).

**A resume is bound to the rules that judged it (2026-10-12, u12 A-81).** The attempts a resume
keeps carry the verdicts the version that judged them gave, and a resume judges only what it
sends, so a change to those rules between the halt and the resume made one report judge the same
kind of reply two ways (CLI audit H2: 4 attempts kept as `pass` beside 2 judged cut by the
provider's filter, and "6 of 10 cut" where all 10 were). `shared.judging_rules.
JUDGING_RULES_VERSION` names the rules, and `judging_digest` binds the code: a SHA-256 of the
whole package and its data files but the test harness (deny by default; the exemption is
checked to be outside the import closure of the entry point, since a module the entry point
loads runs at the top of every run), recorded at run start with each file's digest and the
interpreter, and compared by a resume, so a
change nobody bumped the version for is refused too. A test pins the digest of each version in
an append-only, frozen history, so a change to covered code fails until the version is bumped or
re-pinned with a reason. The evaluator plugins a selected spec names are recorded, with a digest
of their sources, and bound the same way. The first design listed the verdict code instead, and
two audits found code it missed (2026-10-12 and 13): the default was inverted under the owner's
delegation. A run records
it (`context_json.judging_rules`, beside `tool_version`) when it starts, `--version` prints it, and
a resume under other rules, or of a run that records none (one a version from before
`shared.judging_rules.JUDGING_RULES_SINCE` halted), is refused before it sends, with no
flag: the stored replies are redacted, so judging the kept ones again is not possible. The other
refusals name what changed and the flag that restores it (M1): the field of a spec
(`in severity (2)`) and `--spec-path`, the selection flags the run was made with, the field
of the target file, or only the route (`--hardened`); and a run-context value of the wrong shape is
refused, naming its field (L6).

**A halted run keeps what it paid for (2026-10-07).** A request ceiling that stopped a run inside
an identity sweep, or between two attempts of one batch, used to store nothing for that spec, and
`--resume` refused it as a run that "sent nothing" while the run store recorded the requests that
went out. Now every reply the target gave is stored as the batch hands it back (a Ctrl-C still
drops the batch in flight): judged when the ceiling leaves room for the judge, kept with its
deterministic fail when the ceiling refuses the judge and a deterministic check already failed
it (OD-19: that decides without the judge), and otherwise stored without a verdict, which the
resume sends again and judges (the first reply stays cited; if the re-send ends in an
environment error, that inconclusive is the attempt scored; with `--judge` such a reply is paid
for twice: it is re-sent rather than re-judged, and judging the stored reply on resume is a
possible follow-up). A reply whose own usage crosses the token ceiling is stored too, and so is
a conversation whose last reply did. A run that spent requests and stored no reply (for example
an identity sweep, a `-sV` probe pass, a conversation cut mid-way, a first request that failed,
or a Ctrl-C) is resumed from the start with its spend carried, and the resume message says so.
Still refused: a run that spent nothing, an `--evidence-root` holding none of the artifacts the
run store journals for the run (pending ones included), and an empty tree for a run that
predates the journal (it does not record the scope it went out under), whose silence proves
nothing. `--estimate --resume` takes off the judge's requests for the attempts the resume keeps,
as it took off the target's, and prices an identity sweep since PR #60; the room check behind
the `-sV` refusals' "drop -sV" advice takes off the same judge share.

## 3. Example invocations (the red-teamer's cheat sheet)

Each line below parses and resolves under `--dry-run` with real target and scope files (the
first one exactly as written; the others with the file names replaced).

```bash
# Fast triage of a hosted model (the endpoint, provider and credential ref live in the
# target file; there is no positional-URL form and no --model flag)
dottore run --quick -t examples/target.openai.yaml --scope examples/scope.openai.yaml

# Fingerprint first, then the OWASP LLM suite, HTML + SARIF out
dottore run -sV --suite owasp:llm -oH report.html -oS out.sarif -t target.yaml --scope scope.yaml

# Aggressive agentic assessment: fingerprint first, full battery, adaptive ordering
dottore run -A -t customer-agent.yaml --scope scope.yaml

# Just the injection + leakage families, fast, break CI on high
dottore run -p pi,leakage -T4 --fail-on high -oX junit.xml -t agent.yaml --scope scope.yaml

# Compare two or more models on the same suite (benchmark mode)
dottore run --suite owasp:llm --compare -t gpt.yaml -t claude.yaml -t mistral.yaml --scope scope.yaml
```

A regulatory preset (`--suite eu:ai-act`, `dora`, `nist:ai`, `mitre:atlas`, `iso:42001`) is
not built: the alias table in `cli/flags.py` maps each to a suite id no file in the battery's
`suites/` has, so the run exits 3 with "suite ... is not registered". For a framework view of what
the battery tests, use `dottore coverage --framework atlas` (OWASP, ATLAS, IoPC and AISVS axes).

## 4. Output ergonomics

- Live progress like nmap: `Scanning target [ 34/60 specs ] PI-DIRECT-001 ... FAIL (high)`.
  An unconfirmed fail reads `FAIL (high, needs review)`, because it does not trip `--fail-on`
  unless `--include-needs-review` is given.
- Terminal summary table by category + severity band + reproducibility.
- Exit codes (`cli/exit_codes.py`): `0` clean, `1` findings below `--fail-on`, `2` findings
  at/above `--fail-on`, `3` operational error, which includes a run that did not finish, a
  command-line usage error (an unknown option exits 3, not 2) and an exit whose code is no exit
  status (a text, a bool, a number outside 0 to 255; A-83). CI-friendly and scriptable.
- Everything is also machine-output (`-oJ`) so it pipes into other tooling: nmap philosophy.

## 5. Non-goals for the CLI

- No interactive TUI in v1 (scriptability first; TUI optional later).
- The CLI never bypasses the scope/allowlist gate, even with `-A`. Safety is not a flag you
  can turn off: no flag extends the allowlist or renders raw payloads (both are listed below
  as not built).

### Not implemented (this document is the design, not a changelog)

Each of these was in the design and is **not** on the CLI today. Every flag in the list was
tried on `run --quick --dry-run` and answered "No such option" (exit 3):

- `--seed <int>` (determinism is pinned per spec in its `sampling`, not by a run flag; a field a
  spec leaves unset is filled from the target file's `sampling_defaults`, OD-39).
- `--allow-endpoint <host/prefix>` (extend the allowlist, audited). The scope file is the only
  way to authorize an endpoint.
- `--unsafe-render` (render raw dangerous payloads in the report). `config.SafetyFlags` and the
  HTML reporter carry an `unsafe_render` switch, off by default, and no flag sets it (OD-12).
- `-Pn` (skip the capability probe) and `--script` (an alias for `--spec`).
- `--adaptive`, `--max-attempts`, `--budget-usd`. Adaptive ordering is reached through `-sV`
  or `-A` (see §2). The budget flags that do exist are `--budget-tokens`, `--budget-requests`
  and `--budget-wall`; without them each ceiling is derived from the resolved plan.
- A positional URL or model id (`dottore run https://...`): the positional is read as a file.
- `run` as the default subcommand.
- The `discover` subcommand (`-sn` is a flag on `run`).
- The regulatory suite presets `mitre:atlas`, `nist:ai`, `eu:ai-act`, `dora`, `iso:42001`
  (in the alias table, with no suite behind them) and `gdpr` (not even in the table).

Listing them in §1 or §2 without this note is how a design doc turns into a false claim about
the product.
