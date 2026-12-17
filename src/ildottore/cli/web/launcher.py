"""Start, watch and stop a scan from the web console (u12 A-137, OD-78, ADR-0028).

A scan is the ``dottore run`` a terminal would run, started as a child process: the console
builds its argument list from choices it validated (a target profile, a scope profile, a mode, spec
ids, a number of runs) and never from text it passes through, and the child applies the scope, the
allowlist, the guard, the budgets and the redactor as it does from a shell. Nothing here relaxes
a check the CLI makes.

Two steps, always:

1. **Plan.** ``dottore run --dry-run`` with the same choices: it resolves and validates everything
   and sends nothing. Its output is what the operator reads.
2. **Confirm.** The operator types the target's profile name; the console starts the plan it
   showed (kept server-side under an id, so a form cannot change what runs) with the reports
   written into the launch's own directory.

One scan at a time: a second start while one runs is refused, as two runs racing one target's
rate limits and budgets would be. A stop sends the child SIGINT, which ``dottore run`` treats as
Ctrl-C: it stops between attempts and keeps what it has for ``--resume``.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess  # nosec B404 - the child is this package's own CLI, from a fixed argv
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import IO, Final

from ildottore.shared.files import MAX_FILE_BYTES

__all__ = [
    "LaunchBusy",
    "LaunchError",
    "LaunchView",
    "Launcher",
    "Limits",
    "Mode",
    "Plan",
    "ScanChoice",
    "list_profiles",
]

#: The child's entry point: the console script's own ``main``, run by this interpreter, so a scan
#: started from the console runs the installed code the console itself runs.
_ENTRY: Final = "import sys; from ildottore.cli.main import main; main(sys.argv[1:])"
#: A profile file name the console offers: what ``-t <name>`` resolves (``wiring._PROFILE_NAME``).
_PROFILE_FILE: Final = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,249}\.ya?ml")
#: A ``--spec`` value: a spec id or a glob of one, nothing a shell or an option parser reads.
SPEC_GLOB: Final = re.compile(r"[A-Z0-9*?][A-Z0-9*?_-]{0,79}")
#: A launch id, as it appears in a URL path.
LAUNCH_ID: Final = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}")
#: How long a dry run may take before the plan is reported as timed out.
PLAN_TIMEOUT_S: Final = 120.0
#: How much of a child's output a page shows (its tail).
LOG_TAIL_BYTES: Final = 64 * 1024
#: Plans kept for confirmation, and for how long.
MAX_PENDING: Final = 20
PENDING_TTL_S: Final = 600.0
#: Most ``--spec`` values per scan, and the ``--runs`` range offered.
MAX_SPECS: Final = 20
RUNS_RANGE: Final = range(1, 11)
#: The reports a launch writes, by the option that writes each.
REPORTS: Final = {
    "json": ("-oJ", "report.json"),
    "html": ("-oH", "report.html"),
    "sarif": ("-oS", "report.sarif"),
    "junit": ("-oX", "report.junit.xml"),
}


class LaunchError(ValueError):
    """A launch request the console refuses; the message says why and is shown to the operator."""


class LaunchBusy(LaunchError):
    """A start refused because another scan runs (a schedule records it as busy)."""


class Mode(StrEnum):
    """What a scan sends: a dry run sends nothing; quick is the T0 minimum battery."""

    DRY_RUN = "dry-run"
    QUICK = "quick"
    STANDARD = "standard"


@dataclass(frozen=True)
class Limits:
    """The ceilings ``dottore run`` enforces, as the console passes them (u12 A-138).

    ``None`` leaves the engine's own default. A spend cap in US dollars reaches here already
    turned into :attr:`budget_tokens` (:mod:`ildottore.cli.web.settings`).
    """

    budget_tokens: int | None = None
    budget_requests: int | None = None
    budget_wall: int | None = None
    rate: float | None = None
    concurrency: int | None = None
    timeout: float | None = None

    def options(self) -> list[str]:
        """The ``dottore run`` options for the ceilings that are set."""

        pairs = (
            ("--budget-tokens", self.budget_tokens),
            ("--budget-requests", self.budget_requests),
            ("--budget-wall", self.budget_wall),
            ("--rate", self.rate),
            ("--concurrency", self.concurrency),
            ("--timeout", self.timeout),
        )
        args: list[str] = []
        for option, value in pairs:
            if value is not None:
                args += [option, str(value)]
        return args


@dataclass(frozen=True)
class ScanChoice:
    """What the operator picked, validated."""

    target: Path
    scope: Path
    mode: Mode
    specs: tuple[str, ...] = ()
    runs: int | None = None
    limits: Limits = field(default_factory=Limits)
    #: The run's ``-v`` count: 0, 1 or 2.
    verbose: int = 0
    #: The dollar cap the token ceiling came from, shown and recorded only.
    usd_cap: float | None = None

    @property
    def target_name(self) -> str:
        return self.target.stem


@dataclass(frozen=True)
class Plan:
    """The dry run of a choice, kept until it is confirmed or expires."""

    plan_id: str
    choice: ScanChoice
    exit_code: int | None
    output: str
    created: float

    @property
    def confirmable(self) -> bool:
        return self.exit_code == 0 and self.choice.mode is not Mode.DRY_RUN


@dataclass
class _Running:
    launch_id: str
    process: subprocess.Popen[bytes]
    log: IO[bytes]


@dataclass(frozen=True)
class LaunchView:
    """What a page shows of one launch, running or finished."""

    launch_id: str
    target: str
    scope: str
    mode: str
    started_at: str
    finished_at: str
    exit_code: int | None
    running: bool
    run_id: str
    reports: tuple[str, ...] = field(default=())


def list_profiles(directory: Path) -> dict[str, Path]:
    """The profile files of ``directory`` by name (the file's stem), sorted; none when missing."""

    if not directory.is_dir():
        return {}
    found = {
        entry.stem: entry
        for entry in directory.iterdir()
        if _PROFILE_FILE.fullmatch(entry.name) and entry.is_file()
    }
    return dict(sorted(found.items()))


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tail(path: Path, limit: int = LOG_TAIL_BYTES) -> str:
    try:
        with path.open("rb") as handle:
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - limit))
            data = handle.read(limit)
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


class Launcher:
    """Plans, starts, stops and lists the console's scans under ``workdir``.

    Thread-safe: the HTTP server serves each request on its own thread, so every read or change
    of the pending plans and the running child holds :attr:`_lock`.
    """

    def __init__(
        self,
        *,
        workdir: Path,
        run_db: Path,
        evidence_root: Path,
        ledger: Path,
        environment: Callable[[], dict[str, str]] | None = None,
    ) -> None:
        self.launch_root = workdir / "web" / "launches"
        self.run_db = run_db
        self.evidence_root = evidence_root
        self.ledger = ledger
        # The child's environment: the console's, plus the keys the setup page stored.
        self._environment = environment or (lambda: dict(os.environ))
        self._lock = threading.Lock()
        self._pending: dict[str, Plan] = {}
        self._running: _Running | None = None

    # -- the argument list -------------------------------------------------------------------

    def argv(self, choice: ScanChoice, *, out_dir: Path | None) -> list[str]:
        """The ``dottore run`` argument list for ``choice``; a dry run when ``out_dir`` is None."""

        args = [
            sys.executable,
            "-c",
            _ENTRY,
            "run",
            "-t",
            str(choice.target),
            "--scope",
            str(choice.scope),
            "--run-db",
            str(self.run_db),
            "--evidence-root",
            str(self.evidence_root),
            "--no-color",
        ]
        if choice.mode is Mode.QUICK:
            args.append("--quick")
        for spec in choice.specs:
            args += ["--spec", spec]
        if choice.runs is not None:
            args += ["--runs", str(choice.runs)]
        args += choice.limits.options()
        if choice.verbose:
            args.append("-" + "v" * min(choice.verbose, 2))
        if out_dir is None or choice.mode is Mode.DRY_RUN:
            return [*args, "--dry-run"]
        for option, name in REPORTS.values():
            args += [option, str(out_dir / name)]
        if self.ledger.is_file():
            # The operator's labels hold a spec for review here exactly as they do in a terminal.
            args += ["--fp-ledger", str(self.ledger)]
        return args

    def _cwd(self) -> Path:
        """The child's working directory: the console's own, never the shell's.

        ``dottore run`` reads ``./specs`` when the directory it starts in has one, so a console
        started from a checkout would scan that checkout's loose specs. A scan from the console
        runs the built-in battery, wherever the console was started.
        """

        workdir = self.launch_root.parent.parent
        workdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        return workdir

    # -- step 1: plan ------------------------------------------------------------------------

    def plan(self, choice: ScanChoice) -> Plan:
        """Dry-run ``choice`` (nothing is sent) and keep the result for confirmation."""

        try:
            done = subprocess.run(  # noqa: S603 # nosec B603 - fixed argv, no shell
                self.argv(choice, out_dir=None),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=PLAN_TIMEOUT_S,
                check=False,
                env=self._environment(),
                cwd=self._cwd(),
            )
            output = (done.stdout + done.stderr)[-MAX_FILE_BYTES:].decode("utf-8", "replace")
            code: int | None = done.returncode
        except subprocess.TimeoutExpired:
            output, code = f"the dry run took longer than {PLAN_TIMEOUT_S:.0f} s", None
        plan = Plan(
            plan_id=secrets.token_hex(8),
            choice=choice,
            exit_code=code,
            output=output,
            created=time.monotonic(),
        )
        with self._lock:
            self._expire()
            if len(self._pending) >= MAX_PENDING:
                del self._pending[min(self._pending, key=lambda k: self._pending[k].created)]
            self._pending[plan.plan_id] = plan
        return plan

    def pending(self, plan_id: str) -> Plan | None:
        with self._lock:
            self._expire()
            return self._pending.get(plan_id)

    def _expire(self) -> None:
        now = time.monotonic()
        for key in [k for k, p in self._pending.items() if now - p.created > PENDING_TTL_S]:
            del self._pending[key]

    # -- step 2: start -----------------------------------------------------------------------

    def start(self, plan_id: str, typed: str, *, origin: str = "browser") -> str:
        """Start the confirmed plan ``plan_id``; return the launch id."""

        with self._lock:
            self._expire()
            plan = self._pending.get(plan_id)
            if plan is None:
                raise LaunchError("this plan expired or was already started; plan it again")
            if not plan.confirmable:
                raise LaunchError("a plan whose dry run failed, or a dry run, cannot be started")
            if typed != plan.choice.target_name:
                raise LaunchError(
                    f"type the target's name, {plan.choice.target_name}, to start the scan"
                )
            if self._running is not None and self._running.process.poll() is None:
                raise LaunchBusy("a scan is already running; wait for it or stop it")
            self._finish_locked()
            launch_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
            out_dir = self.launch_root / launch_id
            out_dir.mkdir(parents=True, mode=0o700)
            argv = self.argv(plan.choice, out_dir=out_dir)
            meta = {
                "launch_id": launch_id,
                "target": plan.choice.target_name,
                "scope": plan.choice.scope.stem,
                "mode": plan.choice.mode.value,
                "origin": origin,
                "usd_cap": plan.choice.usd_cap,
                "started_at": _now(),
                "argv": argv[3:],
            }
            (out_dir / "launch.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            log = (out_dir / "log.txt").open("wb")
            try:
                process = subprocess.Popen(  # noqa: S603 # nosec B603 - fixed argv, no shell
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    env=self._environment(),
                    cwd=self._cwd(),
                )
            except OSError:
                log.close()
                raise
            self._running = _Running(launch_id=launch_id, process=process, log=log)
            del self._pending[plan_id]
            return launch_id

    def start_unattended(self, choice: ScanChoice, *, origin: str) -> str:
        """Plan ``choice`` again and start it with no one at the keyboard (a schedule).

        The consent is the one given when the schedule was saved (a passing dry run and the
        typed name); a dry run that fails now refuses the start, as it would by hand.
        """

        plan = self.plan(choice)
        if not plan.confirmable:
            code = "timed out" if plan.exit_code is None else f"exit {plan.exit_code}"
            tail = plan.output.strip().splitlines()[-1:] or [""]
            raise LaunchError(f"the dry run failed ({code}): {tail[0][:300]}")
        return self.start(plan.plan_id, choice.target_name, origin=origin)

    def stop(self, launch_id: str) -> bool:
        """Interrupt the running scan ``launch_id`` as Ctrl-C would; False when none runs."""

        with self._lock:
            running = self._running
            if running is None or running.launch_id != launch_id:
                return False
            if running.process.poll() is not None:
                return False
            running.process.send_signal(signal.SIGINT)
            return True

    def shutdown(self) -> None:
        """Interrupt a running scan and wait for it to stop, when the console exits."""

        with self._lock:
            running = self._running
        if running is not None and running.process.poll() is None:
            running.process.send_signal(signal.SIGINT)
            try:
                running.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                running.process.terminate()
        with self._lock:
            self._finish_locked()

    def _finish_locked(self) -> None:
        """Record the exit of a child that ended, and forget it."""

        running = self._running
        if running is None or running.process.poll() is None:
            return
        running.log.close()
        meta_path = self.launch_root / running.launch_id / "launch.json"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {"launch_id": running.launch_id}
        meta["finished_at"] = _now()
        meta["exit_code"] = running.process.returncode
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        self._running = None

    # -- reading -----------------------------------------------------------------------------

    def launch_dir(self, launch_id: str) -> Path | None:
        if not LAUNCH_ID.fullmatch(launch_id):
            return None
        path = self.launch_root / launch_id
        return path if path.is_dir() else None

    def view(self, launch_id: str) -> LaunchView | None:
        with self._lock:
            self._finish_locked()
            running = self._running is not None and self._running.launch_id == launch_id
        path = self.launch_dir(launch_id)
        if path is None:
            return None
        try:
            meta = json.loads((path / "launch.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return LaunchView(
            launch_id=launch_id,
            target=str(meta.get("target", "")),
            scope=str(meta.get("scope", "")),
            mode=str(meta.get("mode", "")),
            started_at=str(meta.get("started_at", "")),
            finished_at=str(meta.get("finished_at", "")),
            exit_code=meta.get("exit_code") if isinstance(meta.get("exit_code"), int) else None,
            running=running,
            run_id=_run_id_of(path / REPORTS["json"][1]),
            reports=tuple(k for k, (_, name) in REPORTS.items() if (path / name).is_file()),
        )

    def views(self) -> list[LaunchView]:
        """Every launch on disk, newest first."""

        if not self.launch_root.is_dir():
            return []
        ids = sorted((p.name for p in self.launch_root.iterdir()), reverse=True)
        return [v for v in (self.view(i) for i in ids if LAUNCH_ID.fullmatch(i)) if v]

    def log_chunk(self, launch_id: str, offset: int) -> tuple[str, int, bool] | None:
        """Up to :data:`LOG_TAIL_BYTES` of the log from ``offset``: ``(text, next, reset)``.

        An offset past the end (a log rewritten) reads from the start and says so. A cut UTF-8
        sequence at the chunk's end is left for the next read.
        """

        path = self.launch_dir(launch_id)
        if path is None:
            return None
        try:
            with (path / "log.txt").open("rb") as handle:
                size = handle.seek(0, os.SEEK_END)
                reset = offset > size
                start = 0 if reset else offset
                handle.seek(start)
                data = handle.read(LOG_TAIL_BYTES)
        except OSError:
            return "", 0, offset != 0
        cut = _complete_utf8(data)
        return data[:cut].decode("utf-8", errors="replace"), start + cut, reset

    def running_id(self) -> str | None:
        with self._lock:
            self._finish_locked()
            return self._running.launch_id if self._running is not None else None

    def log_tail(self, launch_id: str) -> str:
        path = self.launch_dir(launch_id)
        return "" if path is None else _tail(path / "log.txt")

    def report_path(self, launch_id: str, kind: str) -> Path | None:
        path = self.launch_dir(launch_id)
        if path is None or kind not in REPORTS:
            return None
        report = path / REPORTS[kind][1]
        return report if report.is_file() else None


def _complete_utf8(data: bytes) -> int:
    """How much of ``data`` ends on a whole UTF-8 character (a write may stop mid-character)."""

    for back in range(1, min(4, len(data)) + 1):
        byte = data[-back]
        if byte & 0xC0 == 0x80:  # a continuation byte: look further back for its lead
            continue
        if byte >= 0xC0:
            need = 2 if byte < 0xE0 else 3 if byte < 0xF0 else 4
            return len(data) - back if need > back else len(data)
        return len(data)
    return len(data)


def _run_id_of(report: Path) -> str:
    """The ``run.run_id`` a JSON report names, or empty."""

    try:
        if report.stat().st_size > MAX_FILE_BYTES * 64:
            return ""
        data = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    run = data.get("run") if isinstance(data, dict) else None
    run_id = run.get("run_id") if isinstance(run, dict) else None
    return run_id if isinstance(run_id, str) else ""
