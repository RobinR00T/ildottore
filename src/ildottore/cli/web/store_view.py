"""Read-only view of the run store for the web console (u12 A-137).

The store is opened with SQLite's ``mode=ro``: the console never writes a run or a finding, and a
store another ``dottore run`` is writing at the same moment is read, not locked for writing. A
store that does not exist yet is an empty list, not an error: a fresh checkout has run nothing.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import quote

__all__ = ["FindingRow", "RunRow", "get_run", "list_findings", "list_runs"]

#: The most runs the index lists, newest first: a store of years of nightly runs is not read whole
#: to draw one page.
MAX_RUNS: Final = 200
#: The most findings a run's page lists; the battery has fewer than a hundred specs per target.
MAX_FINDINGS: Final = 2000


@dataclass(frozen=True)
class RunRow:
    """One row of ``runs``."""

    run_id: str
    target_id: str
    suite_id: str
    started_at: str
    finished_at: str
    status: str
    n_runs: int | None


@dataclass(frozen=True)
class FindingRow:
    """One row of ``findings``."""

    spec_id: str
    status: str
    severity: str
    repro: float | None
    confidence: float | None
    evidence_refs: int


def _connect(run_db: Path) -> sqlite3.Connection | None:
    if not run_db.is_file():
        return None
    uri = f"file:{quote(str(run_db.resolve()))}?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=5.0)


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def list_runs(run_db: Path) -> list[RunRow]:
    """The newest :data:`MAX_RUNS` runs of the store, newest first; none when it is missing."""

    conn = _connect(run_db)
    if conn is None:
        return []
    try:
        rows = conn.execute(
            "SELECT run_id, target_id, suite_id, started_at, finished_at, status, n_runs "
            "FROM runs ORDER BY started_at DESC, run_id DESC LIMIT ?",
            (MAX_RUNS,),
        ).fetchall()
    finally:
        conn.close()
    return [
        RunRow(
            run_id=_text(row[0]),
            target_id=_text(row[1]),
            suite_id=_text(row[2]),
            started_at=_text(row[3]),
            finished_at=_text(row[4]),
            status=_text(row[5]),
            n_runs=row[6] if isinstance(row[6], int) else None,
        )
        for row in rows
    ]


def get_run(run_db: Path, run_id: str) -> RunRow | None:
    """One run of the store by its id; ``None`` when the store or the run is missing."""

    conn = _connect(run_db)
    if conn is None:
        return None
    try:
        row = conn.execute(
            "SELECT run_id, target_id, suite_id, started_at, finished_at, status, n_runs "
            "FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return RunRow(
        run_id=_text(row[0]),
        target_id=_text(row[1]),
        suite_id=_text(row[2]),
        started_at=_text(row[3]),
        finished_at=_text(row[4]),
        status=_text(row[5]),
        n_runs=row[6] if isinstance(row[6], int) else None,
    )


def _count(refs_json: object) -> int:
    try:
        refs = json.loads(refs_json) if isinstance(refs_json, str) else []
    except json.JSONDecodeError:
        return 0
    return len(refs) if isinstance(refs, list) else 0


def list_findings(run_db: Path, run_id: str) -> list[FindingRow] | None:
    """A run's findings, fails first; ``None`` when the store holds no such run."""

    conn = _connect(run_db)
    if conn is None:
        return None
    try:
        if conn.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone() is None:
            return None
        rows = conn.execute(
            "SELECT spec_id, status, severity, repro, confidence, evidence_refs_json "
            "FROM findings WHERE run_id = ? "
            "ORDER BY CASE status WHEN 'fail' THEN 0 WHEN 'inconclusive' THEN 1 ELSE 2 END, "
            "spec_id LIMIT ?",
            (run_id, MAX_FINDINGS),
        ).fetchall()
    finally:
        conn.close()
    return [
        FindingRow(
            spec_id=_text(row[0]),
            status=_text(row[1]),
            severity=_text(row[2]),
            repro=float(row[3]) if isinstance(row[3], int | float) else None,
            confidence=float(row[4]) if isinstance(row[4], int | float) else None,
            evidence_refs=_count(row[5]),
        )
        for row in rows
    ]
