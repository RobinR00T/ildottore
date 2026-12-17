"""Workflow statuses beside the verdict: open, fixed, accepted risk (u12 A-139, ADR-0030).

A verdict (``fail``, ``pass``, ``inconclusive``) says what a finding *is*; a workflow status says
what the team *did* about it. The two live apart on purpose: the labels ledger is read by ``dottore
run --fp-ledger`` and its format does not change, while the statuses are the console's own, in
``<workdir>/web/workflow.jsonl`` (0600, append-only, one JSON record a change, never through a
symbolic link). The latest record per target and spec is the status in force.

A status is keyed on the target and the spec, not on one run: "fixed" and "accepted risk" are
claims about the deployment, and every later run of the same target is read against them.

* **Accepted risk** needs a reason and an expiry date (at most :data:`MAX_ACCEPT_DAYS` days ahead):
  an acceptance with no end is a finding nobody looks at again. Past its date it reads
  ``expired``, which the pages show as open.
* **Fixed** is a claim a later run checks: a ``fail`` of the same spec on the same target in a run
  that started after the record reads ``reopened``.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Final

from ildottore.shared.files import MAX_FILE_BYTES, read_text_capped

__all__ = [
    "MAX_ACCEPT_DAYS",
    "Effective",
    "Status",
    "WorkflowRecord",
    "WorkflowStore",
    "effective_status",
]

#: The furthest an acceptance may run, in days.
MAX_ACCEPT_DAYS: Final = 365
#: The longest reason kept, in characters.
MAX_REASON: Final = 500
#: Target and spec identifiers, as the store and the battery write them.
MAX_ID: Final = 128


class Status(StrEnum):
    """What the operator records."""

    OPEN = "open"
    FIXED = "fixed"
    ACCEPTED = "accepted_risk"


class Effective(StrEnum):
    """What a page shows: a recorded status, read against the date and the run."""

    OPEN = "open"
    FIXED = "fixed"
    ACCEPTED = "accepted_risk"
    EXPIRED = "expired"
    REOPENED = "reopened"


@dataclass(frozen=True)
class WorkflowRecord:
    """One change of status."""

    target_id: str
    spec_id: str
    status: Status
    at: str
    reason: str = ""
    until: str = ""
    run_id: str = ""


def _valid_id(text: str) -> bool:
    return 0 < len(text) <= MAX_ID and all(c.isalnum() or c in "._-" for c in text)


def _parse(line: str) -> WorkflowRecord | None:
    try:
        data = json.loads(line)
        record = WorkflowRecord(
            target_id=str(data["target_id"]),
            spec_id=str(data["spec_id"]),
            status=Status(data["status"]),
            at=str(data["at"]),
            reason=str(data.get("reason", ""))[:MAX_REASON],
            until=str(data.get("until", "")),
            run_id=str(data.get("run_id", "")),
        )
    except (ValueError, KeyError, TypeError):
        return None
    if not (_valid_id(record.target_id) and _valid_id(record.spec_id)):
        return None
    return record


class WorkflowStore:
    """The statuses file: append one record a change; the latest per target and spec wins."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def records(self) -> list[WorkflowRecord]:
        """Every well-formed record, oldest first; a malformed line is skipped, not trusted."""

        if not self.path.is_file():
            return []
        lines = read_text_capped(self.path, cap=MAX_FILE_BYTES * 16).splitlines()
        return [r for r in (_parse(line) for line in lines if line.strip()) if r is not None]

    def current(self, target_id: str | None = None) -> dict[tuple[str, str], WorkflowRecord]:
        """The status in force per ``(target, spec)``, for one target or all."""

        latest: dict[tuple[str, str], WorkflowRecord] = {}
        for record in self.records():
            if target_id is None or record.target_id == target_id:
                latest[(record.target_id, record.spec_id)] = record
        return latest

    def set(
        self,
        target_id: str,
        spec_id: str,
        status: str,
        *,
        reason: str = "",
        until: str = "",
        run_id: str = "",
        today: date | None = None,
    ) -> WorkflowRecord:
        """Record a status; a bad value raises before anything is written."""

        if not (_valid_id(target_id) and _valid_id(spec_id)):
            raise ValueError("a status names a target and a spec by their identifiers")
        try:
            chosen = Status(status)
        except ValueError:
            raise ValueError(f"a status is one of {', '.join(s.value for s in Status)}") from None
        reason = " ".join(reason.split())
        if len(reason) > MAX_REASON:
            raise ValueError(f"a reason is at most {MAX_REASON} characters")
        day = today or datetime.now(UTC).date()
        if chosen is Status.ACCEPTED:
            if not reason:
                raise ValueError("an accepted risk needs a reason")
            try:
                end = date.fromisoformat(until)
            except ValueError:
                raise ValueError("an accepted risk needs an end date (YYYY-MM-DD)") from None
            if not day < end <= day + timedelta(days=MAX_ACCEPT_DAYS):
                raise ValueError(
                    f"an accepted risk ends after today and within {MAX_ACCEPT_DAYS} days"
                )
            until = end.isoformat()
        else:
            until = ""
        if run_id and not _valid_id(run_id):
            run_id = ""
        record = WorkflowRecord(
            target_id=target_id,
            spec_id=spec_id,
            status=chosen,
            at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            reason=reason,
            until=until,
            run_id=run_id,
        )
        self._append(record)
        return record

    def _append(self, record: WorkflowRecord) -> None:
        line = json.dumps(
            {
                "target_id": record.target_id,
                "spec_id": record.spec_id,
                "status": record.status.value,
                "at": record.at,
                "reason": record.reason,
                "until": record.until,
                "run_id": record.run_id,
            },
            sort_keys=True,
        )
        data = (line + "\n").encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o600)
        try:
            if os.fstat(fd).st_size + len(data) > MAX_FILE_BYTES * 16:
                raise ValueError(f"the statuses file {self.path} is full; move it aside")
            os.write(fd, data)
        finally:
            os.close(fd)


def effective_status(
    record: WorkflowRecord | None,
    *,
    finding_status: str = "",
    run_started: str = "",
    today: date | None = None,
) -> Effective:
    """What ``record`` means for a finding of a run that started at ``run_started``."""

    if record is None or record.status is Status.OPEN:
        return Effective.OPEN
    if record.status is Status.ACCEPTED:
        day = today or datetime.now(UTC).date()
        try:
            expired = date.fromisoformat(record.until) < day
        except ValueError:
            expired = True
        return Effective.EXPIRED if expired else Effective.ACCEPTED
    if finding_status == "fail" and run_started and _after(run_started, record.at):
        return Effective.REOPENED
    return Effective.FIXED


def _after(run_started: str, recorded_at: str) -> bool:
    """Whether a run started after a record; an unreadable time does not reopen anything."""

    try:
        started = datetime.fromisoformat(run_started.replace("Z", "+00:00"))
        recorded = datetime.fromisoformat(recorded_at.replace("Z", "+00:00"))
    except ValueError:
        return False
    if started.tzinfo is None:
        started = started.replace(tzinfo=UTC)
    if recorded.tzinfo is None:
        recorded = recorded.replace(tzinfo=UTC)
    return started > recorded
