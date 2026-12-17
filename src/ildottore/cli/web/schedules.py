"""Scheduled scans, started by the console while it runs (u12 A-138, ADR-0029).

A schedule is a scan the operator planned once (a dry run that passed, and the target's profile
name typed, as for a scan started by hand) plus a cadence: every N hours, every day at a time, or
one day a week at a time, in the computer's local time. It lives in
``<workdir>/web/schedules.json`` (0600).

**The console fires it, nothing else.** A thread of ``dottore web`` looks every
:data:`TICK_S` seconds. A schedule that comes due is planned again (a fresh dry run, so a profile
changed since is validated again) and started as a scan started by hand would be, through the same
launcher: one scan at a time, the same ``dottore run`` child, the same checks. Nothing is installed
in the operating system, so a schedule whose time passes while the console is closed is not run
late: it is recorded as **missed** and moved to its next time. A schedule due while another scan
runs is recorded as **busy** and moved on, never queued behind it.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, time, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Final

from ildottore.cli.web.setup import write_private
from ildottore.shared.files import read_text_capped

__all__ = [
    "Cadence",
    "Outcome",
    "Schedule",
    "ScheduleStore",
    "Scheduler",
    "next_after",
]

#: How often the scheduler looks, and how late a start may still be.
TICK_S: Final = 30.0
GRACE: Final = timedelta(minutes=10)
#: Schedules kept, at most, and the bounds of a cadence.
MAX_SCHEDULES: Final = 50
HOURS_RANGE: Final = range(1, 169)
_AT: Final = re.compile(r"([01]\d|2[0-3]):([0-5]\d)")
_ID: Final = re.compile(r"[0-9a-f]{12}")


class Cadence(StrEnum):
    """How often a schedule comes due."""

    HOURS = "hours"
    DAILY = "daily"
    WEEKLY = "weekly"


class Outcome(StrEnum):
    """What happened the last time a schedule came due."""

    STARTED = "started"
    MISSED = "missed"
    BUSY = "busy"
    FAILED = "failed"


@dataclass(frozen=True)
class Schedule:
    """One scheduled scan: what to run (the scan form's fields) and when."""

    schedule_id: str
    name: str
    scan: Mapping[str, str]
    cadence: Cadence
    every_hours: int = 24
    at: str = "03:00"
    weekday: int = 0
    enabled: bool = True
    next_run: str = ""
    last_run: str = ""
    last_outcome: str = ""
    last_detail: str = ""
    last_launch: str = ""
    created: str = field(default="")

    @property
    def target(self) -> str:
        return self.scan.get("target", "")


def parse_cadence(form: Mapping[str, str]) -> tuple[Cadence, int, str, int]:
    """The cadence a form names: ``(cadence, every_hours, at, weekday)``; a bad value raises."""

    try:
        cadence = Cadence(form.get("cadence", ""))
    except ValueError:
        raise ValueError("pick how often: every N hours, daily or weekly") from None
    hours_text = form.get("every_hours", "24").strip() or "24"
    if not hours_text.isdigit() or int(hours_text) not in HOURS_RANGE:
        raise ValueError("every N hours is a number from 1 to 168")
    at = form.get("at", "03:00").strip() or "03:00"
    if not _AT.fullmatch(at):
        raise ValueError("the time is HH:MM, 24-hour, in this computer's local time")
    weekday_text = form.get("weekday", "0").strip() or "0"
    if weekday_text not in {str(d) for d in range(7)}:
        raise ValueError("the weekday is 0 (Monday) to 6 (Sunday)")
    return cadence, int(hours_text), at, int(weekday_text)


def _local(naive: datetime) -> datetime:
    """A naive local wall-clock time as an aware one (the offset of that day, DST included)."""

    return naive.astimezone()


def next_after(schedule: Schedule, now: datetime) -> datetime:
    """The first time ``schedule`` comes due strictly after ``now`` (aware, local)."""

    wall = now.astimezone().replace(tzinfo=None)
    if schedule.cadence is Cadence.HOURS:
        return _local(wall.replace(second=0, microsecond=0) + timedelta(hours=schedule.every_hours))
    match = _AT.fullmatch(schedule.at)
    hour, minute = (int(match[1]), int(match[2])) if match else (3, 0)
    candidate = datetime.combine(wall.date(), time(hour, minute))
    if schedule.cadence is Cadence.WEEKLY:
        candidate += timedelta(days=(schedule.weekday - candidate.weekday()) % 7)
        if candidate <= wall:
            candidate += timedelta(days=7)
    elif candidate <= wall:
        candidate += timedelta(days=1)
    return _local(candidate)


class ScheduleStore:
    """The schedules file: read whole, written whole, 0600. Callers hold the scheduler's lock."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> list[Schedule]:
        if not self.path.is_file():
            return []
        try:
            data = json.loads(read_text_capped(self.path))
        except json.JSONDecodeError as exc:
            raise ValueError(f"the schedules file {self.path} is not JSON") from exc
        if not isinstance(data, list):
            raise ValueError(f"the schedules file {self.path} is not a list")
        found = []
        for raw in data:
            schedule = _schedule_of(raw)
            if schedule is not None:
                found.append(schedule)
        return found

    def save(self, schedules: list[Schedule]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = [{**asdict(s), "scan": dict(s.scan), "cadence": s.cadence.value} for s in schedules]
        write_private(self.path, json.dumps(data, indent=2).encode("utf-8"))


def _schedule_of(raw: object) -> Schedule | None:
    if not isinstance(raw, dict):
        return None
    scan = raw.get("scan")
    schedule_id = raw.get("schedule_id")
    if (
        not isinstance(scan, dict)
        or not isinstance(schedule_id, str)
        or not _ID.fullmatch(schedule_id)
    ):
        return None
    try:
        cadence, hours, at, weekday = parse_cadence(
            {
                "cadence": str(raw.get("cadence", "")),
                "every_hours": str(raw.get("every_hours", 24)),
                "at": str(raw.get("at", "03:00")),
                "weekday": str(raw.get("weekday", 0)),
            }
        )
    except ValueError:
        return None
    text = {
        k: str(raw.get(k) or "")
        for k in (
            "name",
            "next_run",
            "last_run",
            "last_outcome",
            "last_detail",
            "last_launch",
            "created",
        )
    }
    return Schedule(
        schedule_id=schedule_id,
        scan={str(k): str(v) for k, v in scan.items()},
        cadence=cadence,
        every_hours=hours,
        at=at,
        weekday=weekday,
        enabled=raw.get("enabled") is True,
        **text,
    )


def new_schedule_id() -> str:
    return secrets.token_hex(6)


#: Starts the scan a schedule's form names and returns its launch id; raises
#: :class:`~ildottore.cli.web.launcher.LaunchError` (busy, or a dry run that failed) or
#: ``ValueError`` (a form no longer valid: a profile removed, a price cleared).
Starter = Callable[[Schedule], str]


class Scheduler:
    """Fires due schedules through ``starter``; :meth:`tick` is the whole of its logic."""

    def __init__(
        self,
        store: ScheduleStore,
        starter: Starter,
        *,
        busy: Callable[[BaseException], bool],
        audit: Callable[..., None],
        clock: Callable[[], datetime] = lambda: datetime.now().astimezone(),
    ) -> None:
        self.store = store
        self._starter = starter
        self._busy = busy
        self._audit = audit
        self._clock = clock
        self.lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- editing -----------------------------------------------------------------------------

    def add(self, schedule: Schedule) -> Schedule:
        with self.lock:
            schedules = self.store.load()
            if len(schedules) >= MAX_SCHEDULES:
                raise ValueError(f"at most {MAX_SCHEDULES} schedules")
            now = self._clock()
            added = replace(
                schedule,
                next_run=next_after(schedule, now).isoformat(timespec="minutes"),
                created=now.isoformat(timespec="seconds"),
            )
            self.store.save([*schedules, added])
            return added

    def toggle(self, schedule_id: str) -> bool:
        with self.lock:
            schedules = self.store.load()
            now = self._clock()
            changed = False
            for index, schedule in enumerate(schedules):
                if schedule.schedule_id == schedule_id:
                    enabled = not schedule.enabled
                    schedules[index] = replace(
                        schedule,
                        enabled=enabled,
                        # Re-enabled: from now on, not from a time that passed while it was off.
                        next_run=next_after(schedule, now).isoformat(timespec="minutes")
                        if enabled
                        else schedule.next_run,
                    )
                    changed = True
            if changed:
                self.store.save(schedules)
            return changed

    def delete(self, schedule_id: str) -> bool:
        with self.lock:
            schedules = self.store.load()
            kept = [s for s in schedules if s.schedule_id != schedule_id]
            if len(kept) == len(schedules):
                return False
            self.store.save(kept)
            return True

    def schedules(self) -> list[Schedule]:
        with self.lock:
            return self.store.load()

    # -- firing ------------------------------------------------------------------------------

    def tick(self) -> list[Schedule]:
        """Fire every enabled schedule that is due; return the ones that came due."""

        with self.lock:
            schedules = self.store.load()
            now = self._clock()
            fired = []
            for index, schedule in enumerate(schedules):
                if not schedule.enabled or not schedule.next_run:
                    continue
                try:
                    due = datetime.fromisoformat(schedule.next_run)
                except ValueError:
                    due = now
                if due > now:
                    continue
                outcome, detail, launch = self._fire(schedule, now - due)
                schedules[index] = replace(
                    schedule,
                    last_run=now.isoformat(timespec="seconds"),
                    last_outcome=outcome.value,
                    last_detail=detail,
                    last_launch=launch,
                    next_run=next_after(schedule, now).isoformat(timespec="minutes"),
                )
                self._audit(
                    "schedule-fired",
                    schedule_id=schedule.schedule_id,
                    outcome=outcome.value,
                    launch_id=launch,
                )
                fired.append(schedules[index])
            if fired:
                self.store.save(schedules)
            return fired

    def _fire(self, schedule: Schedule, late: timedelta) -> tuple[Outcome, str, str]:
        if late > GRACE:
            return Outcome.MISSED, f"due {schedule.next_run}; the console was not running", ""
        try:
            return Outcome.STARTED, "", self._starter(schedule)
        except (ValueError, OSError) as exc:
            outcome = Outcome.BUSY if self._busy(exc) else Outcome.FAILED
            return outcome, str(exc)[:500], ""

    def start(self) -> None:
        """Look every :data:`TICK_S` seconds on a daemon thread until :meth:`stop`."""

        def loop() -> None:
            while not self._stop.is_set():
                try:
                    self.tick()
                except (ValueError, OSError) as exc:
                    self._audit("schedule-error", error=str(exc)[:500])
                self._stop.wait(TICK_S)

        self._thread = threading.Thread(target=loop, name="dottore-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=TICK_S + 5)
