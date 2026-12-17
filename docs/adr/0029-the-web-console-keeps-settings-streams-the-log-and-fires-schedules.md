# ADR-0029: The web console keeps settings, streams the log and fires schedules (u12 A-138, OD-78)

* **Status:** proposed, 2026-12-08. The owner chose each fork below on 2026-12-08; built as the
  smallest reversible version (OD-78 in `specs/contracts/u12-cli.md` §9 and the index ledger).
* **Date:** 2026-12-08
* **Followed by:** ADR-0030 (2026-12-08), which closes OD-78.
* **Context:** the first console (ADR-0028) asked for every limit on every scan, showed a scan's
  log by reloading the page, and could start a scan only by hand. The owner asked for saved
  settings (spend limits and keys, to go faster), a live verbose box, scheduled scans, the docs
  inside the console, a TODO section and a way to send feedback or report a bug.

## The decision

* **Saved settings.** `<workdir>/web/settings.json` (0600) keeps what a new scan's form starts
  from: target, scope, mode, runs, log detail, and the ceilings `dottore run` already enforces
  (`--budget-tokens`, `--budget-requests`, `--budget-wall`, `--rate`, `--concurrency`,
  `--timeout`). A value loaded out of range is dropped, not trusted.
* **A spend cap in US dollars is a token ceiling.** The owner asked for a cap in dollars too. The
  engine has no price table and gets none: the console turns the cap into `--budget-tokens` at the
  price the operator enters for the target's profile, at the dearer of the input and output rates,
  so the cap holds whatever the mix; with a token ceiling set too, the lower one is passed. A
  dollar cap for a profile with no price is refused (the gate fails closed). The console ships no
  prices, since they go stale.
* **The console serves one script of its own.** The owner chose a live log over a script-free
  page. `static/live.js` polls `/launches/<id>/log?offset=N` (JSON, the session cookie, a 64 KiB
  chunk) and appends text nodes, never HTML. The policy becomes `script-src 'self';
  connect-src 'self'`: no inline script, no other origin. Without JavaScript the page still
  reloads every 3 seconds (`<noscript>`). The log detail is the run's own `-v` or `-vv`.
* **Schedules fire inside the console.** The owner chose this over launchd or cron: nothing is
  installed in the operating system. A schedule is created only from a dry run that passes and the
  target's profile name typed, which is the consent each firing relies on; each firing plans again
  (a fresh dry run, so a changed profile is validated again) and starts through the same launcher
  as a scan by hand, one at a time. A time passed more than 10 minutes ago (the console was
  closed) is recorded as `missed`, a time due while a scan runs as `busy`; neither is run late or
  queued. A launch records `origin: schedule:<id>`; every firing is an audit line.
* **Docs, TODO and feedback inside the console.** `/docs` in English and Spanish. `/todo` is the
  operator's own list (0600, seeded with OD-78's open items) beside the console's read-only
  roadmap. `/feedback` saves a report locally, masked by the redactor with every stored key
  registered first, and links a prefilled issue on the public tracker: **the console sends
  nothing**; the operator submits the issue, or not, from their own browser session.

## Consequences

* The console now runs code in the browser. It is one file of the package, served by the
  console, under a policy that allows nothing else; it reads one endpoint and writes text.
* A schedule starts a scan with no one at the keyboard. Its consent is the one given when it was
  saved, and its checks are the scan's: the scope, the allowlist, the guard, the budgets.
* A dollar cap is as right as the price the operator entered.

## Open (OD-78, unchanged here)

Workflow statuses beside the verdict, a team deployment, the keychain, an MCP mode: decided in
ADR-0030.

## Reversal

Remove `settings.py`, `schedules.py`, `todo.py`, `feedback.py`, `static/live.js`, their templates
and routes, and the `Limits` of `launcher.py`; restore the script-free policy. No store, report or
ledger format changed.
