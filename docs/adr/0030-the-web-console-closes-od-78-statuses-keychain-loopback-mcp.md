# ADR-0030: The web console closes OD-78: statuses, the keychain, loopback, a read-only MCP (u12 A-139)

* **Status:** decided, 2026-12-08. The owner chose each fork below on 2026-12-08; OD-78 is closed
  (`specs/contracts/u12-cli.md` §9 and the index ledger).
* **Date:** 2026-12-08
* **Context:** ADR-0028 and ADR-0029 left four forks of OD-78 open: workflow statuses beside the
  verdict, a team deployment, keys in the operating system's keychain, and a read-only MCP mode.

## The decision

* **Workflow statuses live in their own ledger.** `<workdir>/web/workflow.jsonl` (0600,
  append-only, the latest record per target and spec in force) holds `open`, `fixed` and
  `accepted_risk`. An accepted risk needs a reason and an end date at most 365 days ahead; past it
  the page reads `expired`. A `fixed` spec that fails again in a run started after the record
  reads `reopened`. The labels ledger `run --fp-ledger` reads does not change: a verdict says what
  a finding is, a status what the team did about it. Every change is an audit line.
* **No team deployment.** The console stays on `127.0.0.1` with one operator behind a start
  token. A teammate reaches it through an SSH tunnel to the same port number
  (`ssh -L 8765:127.0.0.1:8765 host`; the Host check refuses another local port). No users,
  roles, passwords or TLS of the console's own: no new surface to defend.
* **The keychain is optional.** `dottore web --key-store keychain` keeps each key as a generic
  password of the macOS keychain (service `ildottore`, account the variable's name) through
  `/usr/bin/security`, with no new dependency. A key goes in on `security -i`'s standard input and
  comes back on a pipe: never on an argv. A write is read back before the console says it is kept,
  because `security -i` exits 0 when its inner command fails. Names are kept apart in a 0600 index
  (the keychain cannot list one service's accounts without dumping itself). A key with a quote or
  a backslash is refused there, not echoed. The 0600 key file stays the default and the only
  store on Linux.
* **`dottore mcp`: read-only, over stdio.** Newline-delimited JSON-RPC 2.0, MCP 2025-06-18, four
  tools marked read-only: `list_runs`, `list_findings`, `run_labels`, `workflow_statuses`. No tool
  starts a scan, writes a label or a status, or returns evidence: evidence holds what a target
  wrote, and an assistant reading it is one prompt injection away from acting on it. Every result
  goes through the redactor; a line over 1 MiB is refused unread past the cap; batches and unknown
  methods are refused.

## Consequences

* A finding can be closed as fixed or accepted without touching what the engine reads, and a fix
  that did not hold shows up on the next run.
* Sharing the console needs SSH access to the machine that runs it, which is the access control.
* A keychain-stored key is as safe as the login keychain; a locked keychain fails the write loudly.
* An assistant can triage from the store but cannot act on a target.

## Reversal

Remove `workflow.py`, `keychain.py`, `cli/mcp_serve.py`, the `mcp` command, `--key-store`, the
statuses page and column, and the `KeyStore` hooks (`_names`, `_put`, `_remove`, `check_key`).
No report, store or ledger format changed.
