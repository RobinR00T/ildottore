# ADR-0028: A local web console starts the CLI; it does not replace it (u12 A-137, OD-78)

* **Status:** proposed, 2026-12-08. Built as the smallest reversible version; the owner decides
  (OD-78 in `specs/contracts/u12-cli.md` §9 and in the index ledger).
* **Date:** 2026-12-08
* **Closed by:** ADR-0030 (2026-12-08): OD-78 decided; the open items below are settled there, and
  an SSH tunnel to the same port is now the supported way to reach the console from elsewhere.
* **Amended by:** ADR-0029 (2026-12-08): the console serves one script of its own for the live
  log, so the policy is `script-src 'self'; connect-src 'self'` (still no inline script).
* **Context:** everything the scanner keeps (the run store, the JSON reports, the labels ledger)
  was read from a terminal. Triage meant editing a labels file and running `calibrate --record`;
  adding an LLM to test meant writing a target file and a scope file by hand or through a fleet
  file. The owner asked for a browser front end that also starts scans and has a setup section
  for the LLMs to test and their API keys. The idea came from a public MCP security-review
  project whose controller pairs a web UI (triage with statuses) with the engine over one store.
  A console that can start a scan is a new way to send attacks, so it must add no path around the
  checks a terminal run makes.

## The decision

* **`dottore web`, loopback only.** A `ThreadingHTTPServer` from the standard library and the
  Jinja2 the reports already use: no new dependency. It binds `127.0.0.1` with no option to bind
  elsewhere and no address or port reuse. It is not a service to deploy; a team server is a
  different decision with its own authentication.
* **One operator, one token.** A random start token is printed once, in the URL the operator
  opens. The first request with it sets an `HttpOnly`, `SameSite=Strict` session cookie and
  redirects to the page without it. The request log strips query strings.
* **Forms are guarded three ways.** A per-console form token in every form; an `Origin` other
  than the console's own refused (`null` included); a `Host` other than `127.0.0.1:<port>` or
  `localhost:<port>` refused (DNS rebinding). A form body is capped at 64 KiB and 64 fields.
  Every page carries a Content-Security-Policy with no script source at all; reports are served
  as downloads, never rendered in the console's origin. `Referrer-Policy` is `same-origin`, not
  `no-referrer`: under `no-referrer` a browser posts the page's own forms with `Origin: null`
  (found driving a real browser, not in the first tests).
* **A scan is the CLI's `dottore run`, as a child process.** The console builds the argument list
  from choices it validated (a target profile and a scope profile it lists from the profile
  directories `-t <name>` reads, a mode out of three, up to 20 spec ids or globs of `[A-Z0-9*?_-]`,
  1 to 10 runs) and never from text it passes through. The scope, the allowlist, the guard, the
  budgets, the redactor and `--fp-ledger` apply as they do in a terminal. The child runs in the
  console's work directory, so a console started in a checkout does not scan that checkout's
  loose `specs/`.
* **Plan, then confirm.** Every scan is first a `--dry-run` with the same choices, whose output
  the operator reads. A real scan starts only from that plan (kept server-side under an id for
  ten minutes, so a form cannot change what runs) and only when the operator types the target's
  profile name. One scan at a time. Stop sends SIGINT, which `dottore run` treats as Ctrl-C (it
  keeps what it has for `--resume`).
* **Triage writes the labels ledger.** A verdict given in the browser is one ledger record
  written by `record_labels`, the code `calibrate --record` uses, so it holds a spec for review in
  the next `run --fp-ledger` as a terminal label does. The verdicts are the ledger's (`fail`,
  `pass`, `inconclusive`); workflow statuses such as "accepted risk" are not built (OD-78).
* **Setup writes profiles the way `fleet` does.** The setup form's entry is a `FleetTarget`
  (every check of a fleet entry, a key pasted as a variable name and a credential in the
  endpoint included); `fleet.profile_documents` renders the target and scope files `fleet` would
  write; both are loaded by `load_target` and `load_scope` before either is written, then written
  0600. An existing profile is replaced only when the form says so.
* **Keys stay out of every file the scanner reads.** A profile names a variable (`env://NAME`).
  The operator exports it, or pastes the key into the setup page, which keeps it in a key file
  (default `~/.config/ildottore/keys.json`, 0600, refused when others can read it, never written
  through a symbolic link). A key is never shown again, never logged, never put on a command line:
  it reaches a scan's child process in its environment, where `dottore run` reads it from a
  terminal. A variable set in the console's own environment wins over a stored key.
* **An audit log.** Every plan, start, stop, label, profile written, key stored or deleted is a
  JSON line in `<workdir>/web/audit.jsonl` (0600): who did what is one operator, so it records
  what and when. A key's value is never in it.

## Consequences

* A scan from the browser costs what the same `dottore run` costs and sends what it sends; the
  console adds a dry run before it, which sends nothing.
* A plaintext key file on disk is new. It is the convenience the owner asked for; the stricter
  path (export the variable, store nothing) stays the default the page explains.
* The console has no notion of users, roles or a remote browser. Exposing it beyond loopback
  (a tunnel, a reverse proxy) is out of scope and unsupported.

## Open (OD-78)

* Workflow statuses beside the verdict (fixed, accepted risk) and where they would live.
* A team deployment: authentication, roles, TLS, and whether scans may be started remotely.
* Key storage in the operating system's keychain rather than a 0600 file.
* An MCP server mode exposing read-only views (runs, findings, coverage) to an assistant; starting
  a scan from an assistant would need its own decision on authorization.

## Reversal

Remove `src/ildottore/cli/web/`, the `web` command in `cli/app.py`, `fleet.profile_documents`,
and `tests/cli/test_web_console.py`. No store, report or ledger format changed.
