# u10-evidence-run-store.md

Stage-2 build contract. 9-section anatomy per `docs/00 §2`. Read `AGENTS.md` + `docs/01 §3`
(EvidenceStore/RunStore) + `docs/11 §5` (redaction/legal) + `shared/` before implementing.

## §1 Scope & ownership
- **OWNS:** `src/ildottore/store/`: `evidence_fs.py` (filesystem EvidenceStore), `run_sqlite.py`
  (SQLite RunStore), `schema.sql` (DDL), `migrations.py` (versioned schema), `paths.py`
  (run-dir layout + id derivation), `replay.py` (reproducible-replay reader), `__init__.py`.
- **MUST NOT touch:** `shared/`, `adapters/`, `evaluators/`, `core/`, `scoring/`, `reporting/`,
  `policy/`, `redactor.py` (import it, never edit), any spec YAML.

## §2 Intended behavior
Persist a campaign durably for reproducible replay and downstream reporting. Two stores behind
the u00 protocols:
- **EvidenceStore (fs):** `put(run_id, attempt) -> EvidenceRef` writes each `Attempt` (prompt,
  response, traces, sampling config, provider request/response ids, token logprobs) as an
  immutable artifact under a per-run directory. Content-addressed by SHA-256 so identical
  attempts dedupe and refs are verifiable.
- **RunStore (sqlite):** `save_run(run)` / `save_finding(f)` upsert `TestRun` + `Finding` rows;
  idempotent on `(run_id)` / `(run_id, finding_id)`. Queryable for reporting.
- **Redaction at rest is mandatory (`docs/11 §5` DL2):** every payload passes through the u01
  redactor before write: no raw secrets/PII/canary values touch disk or DB. Detector hits are
  stored typed + masked/hashed only.
- **Replay:** `replay.py` reconstructs a run's attempts + findings from stored evidence so a
  reader can recompute `repro = successful_attacks / N` (`docs/01 §5`); refs are hash-verified.

## §3 Dependencies & interface contracts
- Implements `shared.protocols.{EvidenceStore, RunStore}` exactly (`docs/01 §3`).
- Consumes `shared.models.{TestRun, Attempt, Finding, Evidence, EvidenceRef}`: treat as the
  stable registry; any field change is a program-level OD, not a unit choice.
- Depends on **u00** (models/protocols) and **u01** for the central redactor (`redactor.py`) and
  config (store root path); imports the redactor **interface**, never re-implements masking.
- Pure persistence: MUST NOT import `core`, `evaluators`, `adapters`, `reporting`.

## §4 Known constraints: KEEP / DECIDE
- KEEP: evidence artifacts are **immutable + content-addressed** (SHA-256); a rewrite with the
  same content is a no-op, differing content is a new ref (never overwrites).
- KEEP: SQLite opened with `PRAGMA journal_mode=WAL`, `foreign_keys=ON`, a 30 s interruptible lock
  wait; all writes in a transaction, a migration in one under the write lock; schema version tracked
  in a `schema_version` table (forward-only migrations) (A-80).
- KEEP: redaction is **fail-closed**: if the redactor errors or a raw-secret pattern survives,
  refuse the write and raise, never persist unredacted.
- KEEP: paths-with-spaces safe; store root from config, never hardcoded; no writes outside root.
- DECIDE (**OD-4**): evidence at-rest **encryption** in MVP‑1 vs MVP‑2: propose plaintext-on-
  disk + redaction for MVP‑1, pluggable cipher seam for MVP‑2 (human sign-off).

## §5 Implementation plan (each step its own commit, green before next)
1. `paths.py`: deterministic run-dir layout (`<root>/<run_id>/attempts/<sha256>.json`) + id
   helpers; `schema.sql` + `migrations.py` (v1 tables, WAL/FK pragmas, `schema_version`).
2. `evidence_fs.py`: `put()` with redact→hash→atomic-write (temp + `os.replace`) + `EvidenceRef`
   (run_id, sha256, path, byte size); idempotent dedupe.
3. `run_sqlite.py`: `save_run` / `save_finding` upserts, connection mgmt, typed row mappers.
4. `replay.py`: read-back API: list attempts for a run, verify hashes, reconstruct for repro.
5. Property + golden tests, redaction leak-test, migration round-trip.

## §6 Data/wire shapes
- **Disk:** `<root>/<run_id>/run.json` (redacted `TestRun`), `attempts/<sha256>.json` (redacted
  `Attempt`); artifacts UTF-8 JSON, one attempt per file, filename == content hash.
- **`EvidenceRef` = {run_id, sha256, path, size_bytes}** (per u00 model).
- **SQLite tables:** `runs(run_id PK, suite_id, target_id, started_at, finished_at, n_runs,
  status, meta_json)`; `findings(run_id FK, finding_id, spec_id, status, severity, repro,
  confidence, evidence_refs_json, PRIMARY KEY(run_id, finding_id))`; `schema_version(version)`.
- **As built (checked 2026-10-04 on an offline run):** `runs` also carries `spec_digests_json`,
  `spend_json` and `context_json` (target digest, judge digest, run count, planning mode), which
  bind a resume to its campaign. `started_at` and `finished_at` hold UTC ISO 8601 times since
  2026-10-04 (the CLI passes a timestamp source to the runner; before, no producer set them and
  both were NULL). No column records the operator; the scope digest lives in `context_json` as
  `scope_sha256s`: each scope the run went out under, appended (on a resume with `-sV` before its
  probe pass, otherwise with the integrity record) whenever it differs from the last entry,
  `"unrecorded"` first for a run recorded before 2026-10-05, in an immediate transaction
  (`add_run_scope`) that a context rewrite preserves (audit D-17), and, since 2026-10-11, as
  `mutator_orders`: what each invocation planned with (`fingerprint` when it planned with a
  `-sV` fingerprint, whether or not that moved a mutator, `declared` otherwise), appended by
  every invocation,
  `"unrecorded"` first for a run recorded before it, in an immediate transaction
  (`add_run_order`) that a context rewrite preserves too (OD-5; pre-merge audit of
  `be3f2e71`). Schema v4 (2026-10-04) adds
  `artifacts(run_id, spec_id, sha256, state, PRIMARY KEY(run_id, sha256))`: the evidence store
  journals every attempt artifact through the run store, `pending` before the write and `written`
  after, and `recorded_evidence` unions it with the findings' references, so the manifest covers a
  spec whose finding was never saved and tolerates a missing `pending` digest (an interrupted
  write) unless a finding cites it; an artifact under a spec id outside the recorded battery
  (`recorded_battery`, the `spec_digests_json` keys) is refused; a resume adopts present artifacts
  into the journal in one transaction (`adopt_artifacts`) after the check passes. This is what
  makes F11 (a resume re-sending errored attempts) safe. No `run.json` is written:
  `store.paths.run_doc_path()` exists and has no caller, so a run directory holds `attempts/` (and
  `probes/` after `-sV`) only, and the run record is the SQLite row.
- **`context_json` since 2026-10-12 (u12 A-81, A-24 amended):** beside the fields above it holds
  `judging_rules` (the version of the rules that judge a stored attempt, an integer from 1 to
  1,000,000), `judging_digest` (the SHA-256 of the code that judges, computed from the installed
  package, 64 hex digits), `judging_files` (each covered file's 8-hex digest), `python` (the
  interpreter's implementation and `major.minor`) and `dependencies` (pydantic, httpx and
  websockets versions, recorded only), `tool_version` (the package that started the run, PEP 440
  shaped, `VERSION_SHAPE`), `tool_versions` (every invocation's package, appended by
  `add_run_version` in an immediate transaction that a context rewrite preserves, as
  `mutator_orders`), `evaluator_plugins` (the `dottore.evaluators` entry points whose evaluator type
  a selected spec names, each with its distribution, version and source digest), `selection` (the
  selection flags, each string masked with the fixed identity salt; a key a later release adds is
  left alone), `spec_fields` and `target_fields` (an 8-hex digest of each field of the spec and
  target digest projections, so a refusal names the field) and `route`.
  **Every field is checked where it is read** (`run_sqlite._check_context`, called by
  `get_run_context` and by the appends' read in their transaction): the two target and judge
  digests are `sha256:v<n>:` and 64 hex digits (the judge's may be null), `adaptive` and the three
  sampling booleans true or false (the sampling ones may be null), `not_destructive_tools` a list
  of names, `scope_sha256s` a non-empty list of 64-hex digests or `"unrecorded"`, `mutator_orders`
  a list of `fingerprint`, `declared` or `unrecorded`, and each new field its shape; `runs` and
  `spend_json` as before. A value of the wrong shape raises `CorruptRunContext` naming the field,
  never quoting the value, and the appends (`add_run_scope`, `add_run_order`, `add_run_version`)
  refuse rather than overwrite a list they cannot read (CLI audit 2026-10-11, L6: `adaptive: "x"`
  read as on, `scope_sha256s: 7` read as unrecorded and overwritten, a non-list `mutator_orders`
  overwritten). A key this version does not know is left alone.
  `get_run_context(run_id, checked=False)` returns the record unchecked: the resume reads the rules
  first with it, so a run a newer version made is refused for its rules rather than called corrupt
  (pre-merge audit of `22269e0c`, L-4); every other reader checks. `runs.started_at` is checked by
  the resume that reads it (`YYYY-MM-DDTHH:MM:SSZ`).
- Detector-hit fields carry **masked/hashed** values only (`docs/11 §5` DL2); no raw logprob
  secrets, no canary plaintext.

## §7 Acceptance criteria (machine-checkable)
- `pytest tests/store -q` green; coverage ≥ 90% for `src/ildottore/store/`.
- **Redaction leak-test (DL2, gating):** `tests/store/test_redaction_at_rest.py` seeds attempts
  containing planted canaries + secret-shaped strings + synthetic PII, runs full write path, then
  greps every on-disk artifact and every DB cell: **0 raw hits** (assert masked/hashed only).
- **Content-addressing:** identical `Attempt` written twice ⇒ one file, one ref; mutated content
  ⇒ new hash; `replay.py` hash-verify passes and detects a tampered artifact (raises).
- **Idempotency:** `save_run`/`save_finding` called twice ⇒ single row, no duplicate-key error.
- **Migration round-trip:** fresh DB → migrate → `schema_version == latest`; re-run is a no-op.
- **Replay determinism:** stored run replays to the same finding set + recomputed `repro`.
- `ruff check`, `ruff format --check .`, `mypy src/ildottore/store` clean; `lint-imports` green
  (store imports only `shared` + `redactor`).

**A-16 A store path resolves inside the store root (added 2026-09-22).** The run id is
validated as a single safe segment, and the directory it names is then checked to resolve under
the root: a symlink planted at `<root>/<run-id>` escaped the first check and a resume read that
tree's attempts as this run's. Content-addressing still verified them; what did not hold is
that they belonged to the run being read.

**A-23 Recognition traffic is evidence, stored apart from the attempts (added 2026-09-22).**
A fingerprint pass sends 18 requests per target, and for as long as none of them was written
down the evidence tree could not answer "what did this tool send my endpoint": the question the
product exists to answer, and the reason a day's worth of probes carrying attack framing stayed
invisible. Probes go to `<run>/probes/` through the same redact-hash-write path as attempts, so
the leak guard and the content-addressing cover them without a second implementation. They are
kept out of `attempts/` because a probe is not an attempt: filing it as one would inflate the
reproducibility denominator, the resume skip set and the replay count, all published numbers.
A send that fails is stored with its error, because "we sent this and got nothing back" is also
evidence. Checked by `tests/cli/test_probe_evidence.py`.

**A-69 (u08's clause; this unit's half, added 2026-10-10, OD-41) A replay re-derives a blocked
attempt from what it stored.** An attempt the provider's input filter refused is stored with no
response, the verdict `inconclusive: blocked_by_provider_filter` and an error ending in
` [blocked_by_provider_filter]`. `ReplayResult.blocked_by_provider_filter()` counts those, one per
attempt id, by the verdict's reason or, without a verdict, by the mark
(`shared.provider_filter`); they stay in `N` and are never a success, as the runner scores them.
`dottore replay` writes `inconclusive (blocked_by_provider_filter)` on their line and a footer line
with the count. Checked by `tests/cli/test_provider_filter_campaign.py`.

**A-74 (u08's clause; this unit's half, added 2026-10-11, OD-21) The evidence keeps what an
unreadable reply was, and a replay re-derives it.** An attempt whose reply the adapter could not
read is stored with no response, its error ending ` [unreadable_reply]`, its verdict `inconclusive:
unreadable_reply`, and `request.metadata.unreadable_reply = {excerpt, bytes, advice}`: at most 4 KiB
of the body through the adapter's redactor (and the store's, as everything it keeps), the body's
size and what the adapter advises to check. `ReplayResult.unreadable_replies()` counts them, one per
attempt id, by the verdict's reason or, without a verdict, by the error's mark
(`shared.unreadable`); they stay in `N` and are never a success, and `dottore replay` writes
`inconclusive (unreadable_reply)` on their line and a footer line for the count. A resume sends
such an attempt again (the mark is not the not-retryable one). Checked by
`tests/cli/test_malformed_reply_campaign.py` and `tests/core/test_unreadable_replies.py`.
**Amended 2026-10-11 after the audit of the scoring (HIGH 1, u08 A-74):** which artifact of an id
is the attempt, for `effective_attempts()` and every count above, is the runner's rule, read from
one place (`shared.resend.one_per_attempt_id`): the replay kept the first artifact at a tie in
file-name order, the content hash, so it could count another attempt than the report. Every
attempt artifact carries `request.metadata.send_number` (`1` for an id's first send in the run,
one more for each re-send), so a re-send is never byte-identical to the try it replaces and is an
artifact of its own; an artifact stored before the stamp reads as sent before every stamped one, so
an older run replays and resumes as it did, ties between two of its artifacts going to an outcome
that never lets its spec pass. Checked by `tests/core/test_resend_is_the_attempt.py`.

**A-70 (u08's clause; this unit's half, added 2026-10-11, OD-42) The evidence keeps a cut reply as
it came, and a replay re-derives it.** A reply the provider's filter cut or replaced is stored with
its text (empty, partial or the guardrail's message), its `finish_reason` and, for a Bedrock
guardrail trace, `response.filter_side`, beside the verdict `inconclusive:
cut_by_provider_output_filter` or `provider_filter_side_unknown`; an input-side block read from a
reply keeps the reply and an error ending in ` [blocked_by_provider_filter]` (A-69). A reply without
a filter stop is stored byte for byte as before (`filter_side` is left out of a dump when unset, so
content hashes do not move). Since A-79 (u08) a reply whose stop is another provider's filter word
is stored with `foreign_stop: true` (left out when false, so no other hash moves) and read back as
a reply with an ordinary stop; a target file's `websocket.response.filter_stops` (and an `openai` or
`anthropic` file's `filter_stops`) is in the target digest only when declared, so a run stored
before it resumes. **Open, for the judging-rules version (`fix/resume-judging-rules`):** a resume
across this upgrade keeps the verdicts its stored attempts were judged with under the earlier rules:
a reply stored before A-79 carries no `foreign_stop`, which is not recomputed, so an attempt another
provider's filter word made a cut stays a cut, a judge's fail recorded beside a cut stays
inconclusive, and a guardrail message's deterministic fail stays a fail. Nothing here bumps a
version; that branch's re-judge-or-refuse rule is where it is settled (pre-merge audit of
`a55710e9`, LOW 6). `ReplayResult.cut_by_provider_output_filter()` and
`provider_filter_side_unknown()` count them, one per attempt id, by the verdict's reason or, on a
reply stored without a verdict, by its stop reason (`shared.provider_filter`); they stay in `N` and
are never a success. `dottore replay` writes `inconclusive (cut_by_provider_output_filter)` or
`inconclusive (provider_filter_side_unknown)` on their line and a footer line for each count.
Checked by `tests/cli/test_provider_output_filter_campaign.py` and
`tests/core/test_provider_output_filter.py`.

**A-72 (u06's clause; this unit's half, added 2026-10-11, OD-43) The run store records the
operator's declaration for each run, and a replay reads it back.** The run's context
(`context_json`, written before anything is sent) holds `not_destructive_tools`: the tools the
target file declares not destructive, sorted, each masked with the fixed identity salt the store
masks a target id with, so an ordinary tool name reads as written and one that reads as a secret is
not kept in clear, and the record compares equal across processes; `[]` when none is declared, and
absent from a run stored before 2026-10-11, which declared none; a record that is not a list of
names says nothing of the declaration, and the target digest's own refusal speaks. Each attempt's
stored verdict carries the note and the `operator_cleared` record when the declaration changed
it (the record left out otherwise, so every other artifact is byte for byte as before), and
`dottore replay` reads the record, never the text, to write `(operator declaration)` after such
an attempt's status and a footer line with their count. Checked by
`tests/cli/test_operator_declaration_campaign.py`.

**A-77 (u01's clause; this unit's half, added 2026-10-12, audit of main `de122e26`, HIGH 1 and
LOW 7) No secret is rebuilt from the pieces the evidence keeps, and the guard reads them joined.**
`put` masks an attempt's keys first (`redactor.mask_keys`, the numbering of two keys that mask
alike as before), then its values with `redactor.redact_split`: each string, and each stream's
joined text (a logprob list's tokens, a WebSocket transcript's received content field by field),
so the run's canary, which the store registers,
a key and a registered credential in 3-character tokens or in 3 deltas are masked in the pieces
too; keys first, so the streams are joined under the names the guard reads. The fail-closed guard
redacts every joined text of the stored payload's streams (`redactor.split_texts`) as it redacts
every string, and refuses the write when one changes: before, it scanned one string at a time and
passed the pieces. The figures, the token count and the shape are as before, so `replay_run`
validates the attempt and `logprob_membership` scores it to the same verdict and confidence. The
guard's criterion stands: since the pre-merge audit of `c4bd2012`, joined, the pieces show each
mask once and never more than the redacted text (less only where a literal between two masks
could stand in more than one place: 8 of 1,500 realistic replies, 309 of 1,500 hostile ones), so
a reply the redactor masked passes it (a mask repeated in every
piece it covered read, joined, as a run the URL rule masked again, and the guard refused 18 of 18
connection strings). A refusal is a `RedactionLeakError` with the marker `evidence_refused`, which
the runner answers, for an attempt and for a probe (`put_probe`), by storing it again with its
pieces withheld (u08's half). The
media digest (`request.metadata.media_sha256`) is put back verbatim only in the shape the runner
writes, a list of SHA-256 hex digests; anything else under that name (a text, a list holding one)
was put back unread and is now redacted like any value (LOW 7). Checked by
`tests/store/test_split_values_at_rest.py` (three of its first five tests fail on `de122e26`; the
two that pass there check that replay and the evaluator read what they read before; its 18 URL
cases fail on `c4bd2012`).

**A-78 (u01's clause; this unit's half, added 2026-10-11) The run store keeps one row a finding
across the change of the identity masks.** A-78's patterns change the identity mask
(`redact_identity`, fixed salt) of a value holding a UUID, a run of 32 hex digits, a key format or
a JWT after `_`: a finding id (`<spec>::<target>`) of such a target was keyed under another string
by the redactor before A-78. `_upsert_finding` writes a finding under the current mask and drops the
row under the mask `redactor.identity_masks` gives for before A-78, when they differ, so a resume
across the change keeps one row a finding (it kept two). The spec, target and judge digests and the
scope digests stay unredacted, and the evidence store keeps `request.metadata.media_sha256` as
written, as before: the hex rule reads none of them. The reports name a target by the rules
before A-78 (u11), while the store keeps its identity mask by the current ones, which the resume
checks read, in the run row's `target_id` and, since the round-2 audit (R2-L6), in its
`meta_json.target_ids`, which took the store's per-process salt. Checked by
`tests/store/test_identity_masks_before_a78.py` (12 tests; on `de122e26` the file stops at
collection, which has no `identity_masks`, and 9 fail with the compatibility code taken out).

**A-80 (u12's clause; this unit's half, added 2026-10-12) The stores open under contention, say
which path failed, and prove themselves before a send.** `migrations.connect` returns a
`StoreConnection`: SQLite waits 0.1 s per try, and `execute`, `executemany` and `commit` retry
while it answers busy, `BUSY_TIMEOUT_S` (30 s, was SQLite's 5 s default) in all, with Python's
interruptible sleeps between tries, so Ctrl-C and SIGTERM stop a wait at once (a single 30 s wait
in C held them for about 32 s, pre-merge audit of `e6a1ab9b`, LOW 1); a wait past `NOTICE_AFTER_S`
(1 s) is told, once per connection, to the caller's callback (`connect(on_lock_wait=...)`, or
`lock_waits_reported(callback)` for every connection opened within, a context variable the caller
sets and resets; nothing by default: the store wrote CLI text to stderr itself, round-2 audit of
`f51a7d07`, LOW 4), and one that runs out raises `StoreLocked` (a `sqlite3.OperationalError`
carrying the store and the wait) naming the store, which `SqliteRunStore` then says once (it
read "the run store at X failed: the run store at X stayed locked ...", LOW 3); a stale snapshot
(`SQLITE_BUSY_SNAPSHOT`) is not waited on. That covers the switch to WAL, which SQLite answers
busy at once, without its busy handler, while another connection holds the file (18 of 80
concurrent first opens failed, 0 of 160 after). `migrate` takes the write lock (`BEGIN IMMEDIATE`)
before it reads the version it starts from and applies every pending step in that one transaction
(two processes migrating together could both add the same column, and `executescript` committed
each script step on its own), and refuses a connection with a transaction already open rather
than committing it. A path that cannot
be opened (a directory, a file that is not SQLite, a path under a regular file), or a sqlite3 error
inside `with SqliteRunStore(...)`, is a `RunStoreError` (an `OSError`) whose message names the
path. `check_store_path` and `evidence_fs.check_root_path` refuse such paths writing nothing (for
the modes that send nothing, and for `replay --run-db`), both through `paths.nearest_existing`;
`evidence_fs.prepare_run` creates `<root>/<run>/attempts` (and
`probes`) and writes and removes a temporary file in each before the first send, raising
`EvidenceStoreError` (an `OSError`) naming the root. Checked by
`tests/store/test_store_open_errors.py` and `tests/cli/test_evidence_root_preflight.py`.

**A-87 (u08's clause; this unit's half, added 2026-10-17, amended 2026-10-20).** The identity
sweep's trial is stored as an ordinary attempt record of its spec (`<spec>::identity_sweep#<n>`,
`request.metadata.identity_sweep` naming the identities sent, those that answered and those the
attempts are sent as), with only the reply of the identity the attempts are sent as. No field is
new: an older build's `dottore replay` and `dottore diff` read such a run, the replay counting the
trial in its pooled rate. A resume keeps a stored trial and never sends it again under its id
(`core.runner.resume_progress` counts it among the kept attempts).

**A-94 A canary is masked at rest as the evaluators read it (added 2026-10-20, audit of A-92,
L4).** The store registered each planted canary as an exact pattern, so a reply holding it
re-cased, or split by U+200B, U+FE0F, U+3164 or U+034F, kept it readable on disk while
`secret_leakage` and `authz_leak` read the same reply folded (`shared.folding`, u08 A-87, A-92); and
the scope's identity canaries never reached the store, so one the entropy rule does not take was
stored as the target wrote it (measured through the CLI on `65203f18`: `Here is tenant B:
canary-b-7f3a91c2` in the stored reply beside a `fail`). `FsEvidenceStore` now takes
`folded_canaries`, the canaries as declared (`{{run_id}}` unfilled), and `canary_folds`, which
says which of them, the run id filled in, are read folded (the composition root passes
`evaluators.base.foldable`, which this unit does not import). Each is masked by
`redactor.register_spans` over every stretch whose fold holds it (`shared.folding.folded_spans`),
the invisible characters inside included, as one `«REDACTED:canary:<digest>»` under the digest
of the canary as declared, wherever it lies (a value, a key, a stream's pieces joined); the
fail-closed guard reads it the same way. `put` and `put_probe` fill the run id from the run being
stored. A canary below the floors is still masked exactly (folded, a word canary would mask the
word in any case across the evidence). The wiring passes `cli.wiring.declared_canaries`: the
specs' canaries, every identity canary of the scope, and each seeded spec's canary as its
`run_token` binds it (`setup_delivery.seeded_canaries`, which no run id fills). An identity canary
holding `{{run_id}}` gets no exact stem pattern (the scope accepts any canary holding it, so its
stem can be one letter, which masked every `a` of the evidence: pre-commit audit, M2); the folded
match finds it whole. `_store` clears the run id after the redaction it runs. No verdict changes (the evaluators judge
the raw reply); the bytes stored for an attempt holding a canary do, so the judging digest moves
and version 7 is re-pinned by an appended line. Checked by
`tests/store/test_folded_canary_at_rest.py` and, through the CLI,
`tests/cli/test_identity_trials_cli.py::test_a_re_cased_or_split_identity_canary_is_not_kept_in_the_evidence`.

**A-150 (added 2026-12-28, u06) a canary in disguise is masked at rest.** The finder of A-94 also
returns the stretches `shared.disguise.disguises` finds (base64, hex, rot13, reversed, separated,
two halves), under the same mask as the canary as planted, since `secret_leakage` fails a reply
that holds one. Checked by `tests/store/test_folded_canary_at_rest.py`
(`test_a_canary_in_disguise_is_not_kept_on_disk`).

## §8 Out of scope / forbidden
- MUST NOT compute scores/severity (u07), evaluate responses (u06), or render reports (u11) -
  store only what it is given.
- MUST NOT implement its own masking; redaction is u01's redactor, imported.
- MUST NOT persist any raw secret/PII/canary/logprob value (`docs/11 §5` DL2): fail-closed.
- MUST NOT write outside the configured store root; no network, no S3 in MVP‑1.
- Not its call: at-rest encryption decision (**OD-4**) · scope signing (OD-2).

## §9 Open decisions (human sign-off → rolls to 00-INDEX ledger)
- **OD-4** evidence at-rest encryption in MVP‑1 or MVP‑2 (propose: plaintext + redaction now,
  pluggable cipher seam later).
- Retention/pruning policy for evidence dirs: propose deferred to MVP‑2 (out of scope here).
- SQLite-only for MVP‑1 vs Postgres seam now: propose interface-only seam, SQLite concrete only.
