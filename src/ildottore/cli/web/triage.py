"""Triage from the web console, and the console's audit log (u12 A-137, OD-78).

A verdict the operator gives a finding is written to the labels ledger, one record, by the code
``calibrate --record`` uses (:func:`~ildottore.cli.labels_ledger.record_labels`): the console has
no triage store of its own, so a label given in the browser holds a spec for review in the next
``run --fp-ledger`` exactly as one given in a terminal does (Scenario N). The verdicts are the
ledger's: ``fail`` confirms the finding, ``pass`` calls it a false alarm, ``inconclusive`` says the
operator cannot tell.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ildottore.cli.calibrate import calibrate
from ildottore.cli.diff import load_findings
from ildottore.cli.labels_ledger import read_ledger, record_labels
from ildottore.shared.enums import VerdictStatus
from ildottore.shared.files import MAX_FILE_BYTES

__all__ = ["append_audit", "label_finding", "labels_of_run"]


def _run_id(report: Path) -> object:
    data = json.loads(report.read_text(encoding="utf-8"))
    run = data.get("run") if isinstance(data, dict) else None
    return run.get("run_id") if isinstance(run, dict) else None


def label_finding(ledger: Path, report: Path, spec_id: str, verdict: str) -> None:
    """Record the operator's ``verdict`` on ``spec_id`` of the run ``report`` holds."""

    try:
        status = VerdictStatus(verdict)
    except ValueError:
        raise ValueError(
            f"a verdict is one of {', '.join(v.value for v in VerdictStatus)}"
        ) from None
    findings = load_findings(report)
    if spec_id not in findings:
        raise ValueError(f"the run holds no finding for {spec_id}")
    ledger.parent.mkdir(parents=True, exist_ok=True)
    record_labels(ledger, _run_id(report), findings, calibrate(findings, {spec_id: status}))


def labels_of_run(ledger: Path, run_id: str) -> dict[str, str]:
    """The operator's latest verdict per spec of ``run_id`` in the ledger; none without one."""

    if not run_id or not ledger.is_file():
        return {}
    return {r.spec_id: r.operator.value for r in read_ledger(ledger) if r.run_id == run_id}


def append_audit(path: Path, action: str, **fields: Any) -> None:
    """Append one line to the console's audit log (0600, never through a symbolic link)."""

    record = {"at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "action": action, **fields}
    line = (json.dumps(record, sort_keys=True, default=str) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if os.fstat(fd).st_size + len(line) > MAX_FILE_BYTES * 64:
            raise ValueError(f"the audit log {path} is full; move it aside to keep auditing")
        os.write(fd, line)
    finally:
        os.close(fd)
