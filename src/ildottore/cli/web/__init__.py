"""The local web console: ``dottore web`` (u12 A-137, OD-78, ADR-0028).

A browser view over what the scanner already keeps, and a way to start a scan from it:

* :mod:`.store_view` reads the run store (``runs.sqlite``) read-only: every run, the CLI's
  included, and its findings.
* :mod:`.launcher` starts ``dottore run`` as a child process from a target profile and a scope
  profile the operator picks, after a dry run the operator reads and confirms. The child is the
  same command a terminal runs, so the scope, the allowlist, the guard, the budgets and the
  redactor apply exactly as they do there; the console adds nothing the CLI would refuse.
* :mod:`.triage` writes the operator's verdict on a finding to the labels ledger that
  ``run --fp-ledger`` reads, through the same code ``calibrate --record`` uses.
* :mod:`.server` serves it on the loopback interface only, behind a token printed at start.

Every action that changes something (a launch, a stop, a label) is appended to an audit log.
"""

from __future__ import annotations

from ildottore.cli.web.server import ConsoleConfig, serve

__all__ = ["ConsoleConfig", "serve"]
