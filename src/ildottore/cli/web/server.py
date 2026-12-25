"""The console's HTTP server: loopback only, one operator, one token (u12 A-137, OD-78, ADR-0028).

What keeps a page that can start a scan from being driven by anything but its operator:

* **Loopback only.** The socket is bound to ``127.0.0.1``; there is no option to bind elsewhere.
* **A token.** A random token is printed once at start, in a URL the operator opens. The first
  request carrying it sets an ``HttpOnly``, ``SameSite=Strict`` cookie and redirects to the same
  page without it; every other request needs that cookie.
* **The Host header.** A request whose ``Host`` is not ``127.0.0.1:<port>`` or ``localhost:<port>``
  is refused, so a DNS-rebinding page cannot reach the console under its own name.
* **Every form posts a second token**, and a request with an ``Origin`` other than the console's
  own is refused: a cross-site form cannot start, stop or label anything.
* **Bounded input.** A form body over 64 KiB, or with more than 64 fields, is refused unread.
* **Headers.** A strict Content-Security-Policy (scripts, styles and fetches from the console
  only: its one script, the live log, u12 A-138; nothing inline, nothing from another origin),
  ``no-store``, ``same-origin`` referrers and ``nosniff`` on every response; a report is served as a
  download, never rendered in the console's origin.
* The request log never prints a query string, which is where the start token travels.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, quote, urlsplit

from jinja2 import Environment, PackageLoader, select_autoescape

from ildottore.cli.credentials import keychain_available, reference_problem, secret_keys_dir
from ildottore.cli.diff import load_findings
from ildottore.cli.web import setup as setup_page
from ildottore.cli.web.feedback import save_report
from ildottore.cli.web.i18n import translator
from ildottore.cli.web.keychain import KeychainStore
from ildottore.cli.web.launcher import (
    MAX_SPECS,
    RUNS_RANGE,
    SPEC_GLOB,
    LaunchBusy,
    Launcher,
    LaunchError,
    Mode,
    ScanChoice,
    list_profiles,
)
from ildottore.cli.web.schedules import (
    Schedule,
    Scheduler,
    ScheduleStore,
    new_schedule_id,
    parse_cadence,
)
from ildottore.cli.web.settings import (
    ScanDefaults,
    SettingsStore,
    apply_usd_cap,
    limits_from_form,
    price_from_form,
)
from ildottore.cli.web.store_view import get_run, list_findings, list_runs
from ildottore.cli.web.todo import ROADMAP, SEED, TodoStore
from ildottore.cli.web.triage import append_audit, label_finding, labels_of_run
from ildottore.cli.web.workflow import (
    MAX_ACCEPT_DAYS,
    Status,
    WorkflowStore,
    effective_status,
)
from ildottore.cli.wiring import load_target
from ildottore.shared.credential_refs import NO_CREDENTIAL_NAME, env_name_of, secret_name_of
from ildottore.shared.enums import VerdictStatus

__all__ = ["Console", "ConsoleConfig", "build_server", "serve"]

MAX_BODY: Final = 64 * 1024
MAX_FIELDS: Final = 64
_COOKIE: Final = "dottore_console"
_RUN_ID: Final = re.compile(r"[A-Za-z0-9._-]{1,128}")
#: Where a status form may send the browser back to: one of the console's own pages.
_BACK: Final = re.compile(
    r"/(?:workflow|runs/[A-Za-z0-9._-]{1,128}|launches/[A-Za-z0-9TZ_-]{1,64})"
)


@dataclass(frozen=True)
class ConsoleConfig:
    """Where the console reads and writes, and how it is served."""

    workdir: Path
    run_db: Path
    evidence_root: Path
    ledger: Path
    targets_dir: Path
    scopes_dir: Path
    key_file: Path
    port: int = 8765
    lang: str = "en"
    #: Where API keys are kept: ``file`` (the 0600 key file), ``keychain`` (macOS, A-139) or
    #: ``secret`` (where ``secret://`` reads, profiles written with it, A-145).
    key_store: str = "file"

    @property
    def audit_log(self) -> Path:
        return self.workdir / "web" / "audit.jsonl"

    @property
    def web_dir(self) -> Path:
        return self.workdir / "web"


def _key_store(config: ConsoleConfig) -> setup_page.KeyStore:
    """The store ``--key-store`` names. ``secret`` is where ``secret://`` reads on this computer:
    the keychain on macOS, else one file per key (u12 A-145)."""

    keychain_index = config.key_file.with_name("keychain-index.json")
    if config.key_store == "keychain" or (config.key_store == "secret" and keychain_available()):
        return KeychainStore(keychain_index)
    if config.key_store == "secret":
        return setup_page.SecretDirStore(secret_keys_dir())
    return setup_page.KeyStore(config.key_file)


class Refused(Exception):
    """A request the console answers with an error page."""

    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status


class Console:
    """The state one console serves: its configuration, tokens, launcher and templates."""

    def __init__(self, config: ConsoleConfig, *, environ: dict[str, str] | None = None) -> None:
        self.config = config
        self.environ = dict(os.environ) if environ is None else environ
        self.start_token = secrets.token_urlsafe(32)
        self.session_token = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(32)
        self.keys = _key_store(config)
        self.workflow = WorkflowStore(config.web_dir / "workflow.jsonl")
        self.launcher = Launcher(
            workdir=config.workdir,
            run_db=config.run_db,
            evidence_root=config.evidence_root,
            ledger=config.ledger,
            # Under `secret`, a scan reads its key from the store itself (u12 A-145).
            environment=lambda: (
                dict(self.environ)
                if config.key_store == "secret"
                else self.keys.child_environment(self.environ)
            ),
        )
        self.settings = SettingsStore(config.web_dir / "settings.json")
        self.todo = TodoStore(config.web_dir / "todo.json")
        self.scheduler = Scheduler(
            ScheduleStore(config.web_dir / "schedules.json"),
            self._start_scheduled,
            busy=lambda exc: isinstance(exc, LaunchBusy),
            audit=self.audit,
        )
        self.t = translator(config.lang)
        self.templates = Environment(
            loader=PackageLoader("ildottore.cli.web", "templates"),
            autoescape=select_autoescape(default=True, default_for_string=True),
        )
        self.port = config.port

    def render(self, name: str, **context: Any) -> bytes:
        template = self.templates.get_template(name)
        html = template.render(t=self.t, lang=self.config.lang, csrf=self.csrf_token, **context)
        return html.encode("utf-8")

    def audit(self, action: str, **fields: Any) -> None:
        append_audit(self.config.audit_log, action, **fields)

    def defaults(self) -> ScanDefaults:
        try:
            return self.settings.load().defaults
        except ValueError:
            return ScanDefaults()

    def _start_scheduled(self, schedule: Schedule) -> str:
        """The scheduler's starter: the schedule's form, validated now, started unattended."""

        try:
            choice = _choice(self, dict(schedule.scan))
        except Refused as exc:
            raise ValueError(str(exc)) from None
        return self.launcher.start_unattended(choice, origin=f"schedule:{schedule.schedule_id}")


# -- pages -------------------------------------------------------------------------------------


def _index(console: Console, _match: re.Match[str], _form: dict[str, str]) -> bytes:
    return console.render(
        "index.html",
        launches=console.launcher.views(),
        runs=list_runs(console.config.run_db),
    )


def _run(console: Console, match: re.Match[str], _form: dict[str, str]) -> bytes:
    run_id = match["run_id"]
    findings = list_findings(console.config.run_db, run_id)
    if findings is None:
        raise Refused(HTTPStatus.NOT_FOUND, f"no run {run_id} in {console.config.run_db}")
    return console.render(
        "run.html",
        run_id=run_id,
        findings=findings,
        workflow=_workflow_of(console, run_id, {f.spec_id: f.status for f in findings}),
        statuses=[st.value for st in Status],
        max_accept=MAX_ACCEPT_DAYS,
        back=f"/runs/{run_id}",
    )


def _workflow_of(console: Console, run_id: str, finding_status: dict[str, str]) -> dict[str, Any]:
    """The run's target and, per spec, the status in force and what it means for this run."""

    run = get_run(console.config.run_db, run_id) if run_id else None
    if run is None or not run.target_id:
        return {"target_id": "", "rows": {}}
    current = console.workflow.current(run.target_id)
    rows = {}
    for spec_id, status in finding_status.items():
        record = current.get((run.target_id, spec_id))
        shown = effective_status(record, finding_status=status, run_started=run.started_at)
        rows[spec_id] = {"record": record, "effective": shown.value}
    return {"target_id": run.target_id, "rows": rows}


def _workflow_page(console: Console, _match: re.Match[str], _form: dict[str, str]) -> bytes:
    records = sorted(console.workflow.current().values(), key=lambda r: (r.target_id, r.spec_id))
    rows = [
        {"record": r, "effective": effective_status(r).value}
        for r in records
        if r.status is not Status.OPEN
    ]
    return console.render("workflow.html", rows=rows)


def _set_workflow(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    back = form.get("back", "/workflow")
    if not _BACK.fullmatch(back):
        back = "/workflow"
    run_id = form.get("run_id", "")
    run = get_run(console.config.run_db, run_id) if _RUN_ID.fullmatch(run_id) else None
    if run is None:
        raise Refused(HTTPStatus.NOT_FOUND, f"no run {run_id} in {console.config.run_db}")
    try:
        record = console.workflow.set(
            run.target_id,
            form.get("spec_id", ""),
            form.get("status", ""),
            reason=form.get("reason", ""),
            until=form.get("until", ""),
            run_id=run.run_id,
        )
    except ValueError as exc:
        raise Refused(HTTPStatus.BAD_REQUEST, str(exc)) from None
    console.audit(
        "workflow",
        target_id=record.target_id,
        spec_id=record.spec_id,
        status=record.status.value,
        until=record.until,
        run_id=record.run_id,
    )
    return back


def _form_context(console: Console) -> dict[str, Any]:
    """What a page with the scan form needs: the profiles, the modes, the saved defaults."""

    return {
        "targets": list(list_profiles(console.config.targets_dir)),
        "scopes": list(list_profiles(console.config.scopes_dir)),
        "modes": [m.value for m in Mode],
        "d": console.defaults(),
    }


def _scan(console: Console, _match: re.Match[str], _form: dict[str, str]) -> bytes:
    return console.render(
        "scan.html",
        targets_dir=console.config.targets_dir,
        scopes_dir=console.config.scopes_dir,
        **_form_context(console),
    )


def _choice(console: Console, form: dict[str, str]) -> ScanChoice:
    targets = list_profiles(console.config.targets_dir)
    scopes = list_profiles(console.config.scopes_dir)
    target = targets.get(form.get("target", ""))
    scope = scopes.get(form.get("scope", ""))
    if target is None or scope is None:
        raise Refused(HTTPStatus.BAD_REQUEST, "pick a target profile and a scope profile")
    try:
        mode = Mode(form.get("mode", ""))
    except ValueError:
        raise Refused(HTTPStatus.BAD_REQUEST, "pick a mode") from None
    specs = tuple(form.get("specs", "").split())
    if len(specs) > MAX_SPECS or not all(SPEC_GLOB.fullmatch(s) for s in specs):
        raise Refused(
            HTTPStatus.BAD_REQUEST,
            f"specs are up to {MAX_SPECS} ids or globs of A-Z, 0-9, -, _, * and ?",
        )
    runs_text = form.get("runs", "").strip()
    runs = None
    if runs_text:
        if not runs_text.isdigit() or int(runs_text) not in RUNS_RANGE:
            raise Refused(HTTPStatus.BAD_REQUEST, "runs is a number from 1 to 10")
        runs = int(runs_text)
    try:
        limits, usd, verbose = limits_from_form(form)
        price = console.settings.load().prices.get(target.stem) if usd is not None else None
        limits = apply_usd_cap(limits, usd, price, target.stem)
    except ValueError as exc:
        raise Refused(HTTPStatus.BAD_REQUEST, str(exc)) from None
    return ScanChoice(
        target=target,
        scope=scope,
        mode=mode,
        specs=specs,
        runs=runs,
        limits=limits,
        verbose=verbose,
        usd_cap=usd,
    )


def _plan(console: Console, _match: re.Match[str], form: dict[str, str]) -> bytes:
    choice = _choice(console, form)
    plan = console.launcher.plan(choice)
    console.audit(
        "plan",
        target=choice.target_name,
        scope=choice.scope.stem,
        mode=choice.mode.value,
        specs=list(choice.specs),
        limits=choice.limits.options(),
        usd_cap=choice.usd_cap,
        exit_code=plan.exit_code,
    )
    return console.render("plan.html", plan=plan)


def _start(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    plan_id = form.get("plan_id", "")
    plan = console.launcher.pending(plan_id)
    launch_id = console.launcher.start(plan_id, form.get("confirm", "").strip())
    console.audit(
        "start",
        launch_id=launch_id,
        target=plan.choice.target_name if plan else "",
        scope=plan.choice.scope.stem if plan else "",
        mode=plan.choice.mode.value if plan else "",
    )
    return f"/launches/{launch_id}"


def _launch(console: Console, match: re.Match[str], _form: dict[str, str]) -> bytes:
    launch_id = match["launch_id"]
    view = console.launcher.view(launch_id)
    if view is None:
        raise Refused(HTTPStatus.NOT_FOUND, f"no scan {launch_id}")
    report = console.launcher.report_path(launch_id, "json")
    findings = []
    if report is not None:
        try:
            findings = sorted(
                load_findings(report).values(),
                key=lambda f: (f.status != VerdictStatus.FAIL, -f.risk.risk, f.spec_id),
            )
        except ValueError:
            findings = []
    labels = labels_of_run(console.config.ledger, view.run_id) if findings else {}
    workflow = _workflow_of(console, view.run_id, {f.spec_id: f.status.value for f in findings})
    return console.render(
        "launch.html",
        workflow=workflow,
        statuses=[st.value for st in Status],
        max_accept=MAX_ACCEPT_DAYS,
        back=f"/launches/{launch_id}",
        view=view,
        log=console.launcher.log_tail(launch_id),
        findings=findings,
        labels=labels,
        verdicts=[v.value for v in VerdictStatus],
        has_report=report is not None,
    )


def _log_json(console: Console, launch_id: str, query: dict[str, str]) -> bytes:
    """A chunk of a scan's log from ``offset``, for the live box (``static/live.js``)."""

    offset_text = query.get("offset", "0")
    if not offset_text.isdigit() or len(offset_text) > 12:
        raise Refused(HTTPStatus.BAD_REQUEST, "offset is a byte count")
    chunk = console.launcher.log_chunk(launch_id, int(offset_text))
    if chunk is None:
        raise Refused(HTTPStatus.NOT_FOUND, f"no scan {launch_id}")
    text, offset, reset = chunk
    running = console.launcher.running_id() == launch_id
    body = {
        "text": text,
        "offset": offset,
        "reset": reset,
        "running": running,
        "state": console.t("status.running" if running else "status.done"),
    }
    return json.dumps(body).encode("utf-8")


def _stop(console: Console, match: re.Match[str], _form: dict[str, str]) -> str:
    launch_id = match["launch_id"]
    if console.launcher.stop(launch_id):
        console.audit("stop", launch_id=launch_id)
    return f"/launches/{launch_id}"


def _label(console: Console, match: re.Match[str], form: dict[str, str]) -> str:
    launch_id = match["launch_id"]
    report = console.launcher.report_path(launch_id, "json")
    if report is None:
        raise Refused(HTTPStatus.NOT_FOUND, f"scan {launch_id} has no JSON report to label")
    spec_id, verdict = form.get("spec_id", ""), form.get("verdict", "")
    label_finding(console.config.ledger, report, spec_id, verdict)
    console.audit("label", launch_id=launch_id, spec_id=spec_id, verdict=verdict)
    return f"/launches/{launch_id}"


def _key_state(console: Console, auth_ref: str) -> tuple[setup_page.KeyState, str | None]:
    """A profile's key state as a scan would find it, and the name it is kept under.

    A ``secret://`` key is judged where a scan reads it (``reference_problem``), whatever store
    the console writes to; under ``--key-store secret`` an ``env://`` key is only what the
    console's environment sets, since no stored key reaches a scan's environment there.
    """

    secret = secret_name_of(auth_ref)
    if secret is not None:
        return (
            setup_page.KeyState.MISSING
            if reference_problem(auth_ref)
            else setup_page.KeyState.STORED
        ), secret
    variable = env_name_of(auth_ref)
    if console.config.key_store == "secret":
        missing = variable and variable != NO_CREDENTIAL_NAME and not console.environ.get(variable)
        if missing:
            return setup_page.KeyState.MISSING, variable
    try:
        return console.keys.state(variable, console.environ), variable
    except ValueError:
        return setup_page.KeyState.MISSING, variable


def _profile_rows(console: Console) -> list[dict[str, str]]:
    rows = []
    for name, path in list_profiles(console.config.targets_dir).items():
        try:
            target = load_target(path)
        except (ValueError, OSError):
            rows.append({"name": name, "endpoint": "", "model": "", "key": "invalid"})
            continue
        state, variable = _key_state(console, target.auth_ref or "")
        rows.append(
            {
                "name": name,
                "endpoint": target.endpoint or "",
                "model": target.model or "",
                "key": state.value,
                "variable": variable or "",
            }
        )
    return rows


def _setup(console: Console, _match: re.Match[str], form: dict[str, str]) -> bytes:
    try:
        stored = console.keys.names()
        key_problem = ""
    except ValueError as exc:
        stored, key_problem = [], str(exc)
    try:
        prices = dict(console.settings.load().prices)
        settings_problem = ""
    except ValueError as exc:
        prices, settings_problem = {}, str(exc)
    return console.render(
        "setup.html",
        key_store=console.config.key_store,
        profiles=_profile_rows(console),
        presets=setup_page.PRESETS,
        stored=stored,
        key_problem=key_problem,
        saved=form.get("saved", ""),
        key_saved=form.get("key", ""),
        key_deleted=form.get("deleted", ""),
        targets_dir=console.config.targets_dir,
        scopes_dir=console.config.scopes_dir,
        defaults_saved=form.get("defaults", ""),
        price_saved=form.get("price", ""),
        settings_problem=settings_problem,
        prices=prices,
        **_form_context(console),
    )


def _save_defaults(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    targets = list_profiles(console.config.targets_dir)
    scopes = list_profiles(console.config.scopes_dir)
    target, scope = form.get("target", ""), form.get("scope", "")
    if (target and target not in targets) or (scope and scope not in scopes):
        raise Refused(HTTPStatus.BAD_REQUEST, "pick a listed profile, or none")
    mode = form.get("mode", Mode.QUICK.value)
    if mode not in {m.value for m in Mode}:
        raise Refused(HTTPStatus.BAD_REQUEST, "pick a mode")
    runs_text = form.get("runs", "").strip()
    if runs_text and (not runs_text.isdigit() or int(runs_text) not in RUNS_RANGE):
        raise Refused(HTTPStatus.BAD_REQUEST, "runs is a number from 1 to 10")
    limits, usd, verbose = limits_from_form(form)
    defaults = ScanDefaults(
        target=target,
        scope=scope,
        mode=mode,
        runs=int(runs_text) if runs_text else None,
        verbose=verbose,
        usd_cap=usd,
        limits=limits,
    )
    console.settings.set_defaults(defaults)
    console.audit(
        "defaults", target=target, scope=scope, mode=mode, usd_cap=usd, limits=limits.options()
    )
    return "/setup?defaults=1#defaults"


def _save_price(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    profile = form.get("profile", "")
    if profile not in list_profiles(console.config.targets_dir):
        raise Refused(HTTPStatus.BAD_REQUEST, "pick a target profile")
    price = price_from_form(form)
    console.settings.set_price(profile, price)
    console.audit(
        "price",
        profile=profile,
        input_per_mtok=price.input_per_mtok,
        output_per_mtok=price.output_per_mtok,
    )
    return f"/setup?price={quote(profile)}#prices"


def _delete_price(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    profile = form.get("profile", "")
    console.settings.set_price(profile, None)
    console.audit("price-deleted", profile=profile)
    return "/setup#prices"


def _save_profile(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    profile = setup_page.ProfileForm(
        name=form.get("name", "").strip(),
        preset=form.get("preset", ""),
        endpoint=form.get("endpoint", ""),
        model=form.get("model", ""),
        key_env=form.get("key_env", ""),
        overwrite=form.get("overwrite") == "on",
    )
    target, scope = setup_page.save_profile(
        profile,
        targets_dir=console.config.targets_dir,
        scopes_dir=console.config.scopes_dir,
        scheme="secret" if console.config.key_store == "secret" else "env",
    )
    console.audit("profile", name=profile.name, target=target, scope=scope)
    return f"/setup?saved={quote(profile.name)}"


def _save_key(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    name = form.get("key_name", "").strip()
    console.keys.set(name, form.get("key_value", ""))
    console.audit("key-stored", variable=name)
    return f"/setup?key={quote(name)}"


def _delete_key(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    name = form.get("key_name", "").strip()
    if console.keys.delete(name):
        console.audit("key-deleted", variable=name)
    return f"/setup?deleted={quote(name)}"


def _schedules(console: Console, _match: re.Match[str], form: dict[str, str]) -> bytes:
    try:
        schedules, problem = console.scheduler.schedules(), ""
    except ValueError as exc:
        schedules, problem = [], str(exc)
    return console.render(
        "schedules.html",
        schedules=schedules,
        added=form.get("added", ""),
        problem=problem,
        tz=datetime.now().astimezone().strftime("%Z (UTC%z)"),
        **_form_context(console),
    )


def _new_schedule(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    name = " ".join(form.get("name", "").split())
    if not name or len(name) > 80:
        raise Refused(HTTPStatus.BAD_REQUEST, "a schedule's name is 1 to 80 characters")
    choice = _choice(console, form)
    if form.get("confirm", "").strip() != choice.target_name:
        raise LaunchError(f"type the target's name, {choice.target_name}, to save the schedule")
    if choice.mode is Mode.DRY_RUN:
        raise LaunchError("a schedule runs a scan; pick quick or standard")
    plan = console.launcher.plan(choice)
    if plan.exit_code != 0:
        raise LaunchError(f"the dry run failed (exit {plan.exit_code}); fix it before scheduling")
    cadence, hours, at, weekday = parse_cadence(form)
    fields = ("target", "scope", "mode", "specs", "runs", "verbose", "usd_cap", *_LIMIT_KEYS)
    schedule = console.scheduler.add(
        Schedule(
            schedule_id=new_schedule_id(),
            name=name,
            scan={k: form.get(k, "") for k in fields},
            cadence=cadence,
            every_hours=hours,
            at=at,
            weekday=weekday,
        )
    )
    console.audit(
        "schedule",
        schedule_id=schedule.schedule_id,
        target=choice.target_name,
        cadence=cadence.value,
        next_run=schedule.next_run,
    )
    return f"/schedules?added={quote(name)}"


def _toggle_schedule(console: Console, match: re.Match[str], _form: dict[str, str]) -> str:
    if console.scheduler.toggle(match["schedule_id"]):
        console.audit("schedule-toggled", schedule_id=match["schedule_id"])
    return "/schedules"


def _delete_schedule(console: Console, match: re.Match[str], _form: dict[str, str]) -> str:
    if console.scheduler.delete(match["schedule_id"]):
        console.audit("schedule-deleted", schedule_id=match["schedule_id"])
    return "/schedules"


def _todo(console: Console, _match: re.Match[str], _form: dict[str, str]) -> bytes:
    items = console.todo.load(seed=tuple(console.t(key) for key in SEED))
    return console.render("todo.html", items=items, roadmap=ROADMAP)


def _todo_add(console: Console, _match: re.Match[str], form: dict[str, str]) -> str:
    console.todo.add(form.get("text", ""))
    return "/todo"


def _todo_toggle(console: Console, match: re.Match[str], _form: dict[str, str]) -> str:
    console.todo.toggle(match["item_id"])
    return "/todo"


def _todo_delete(console: Console, match: re.Match[str], _form: dict[str, str]) -> str:
    console.todo.delete(match["item_id"])
    return "/todo"


def _docs(console: Console, _match: re.Match[str], _form: dict[str, str]) -> bytes:
    lang = console.config.lang if console.config.lang in {"en", "es"} else "en"
    return console.render(
        f"docs_{lang}.html", workdir=console.config.workdir, key_file=console.config.key_file
    )


def _feedback(console: Console, _match: re.Match[str], _form: dict[str, str]) -> bytes:
    return console.render("feedback.html", report=None)


def _send_feedback(console: Console, _match: re.Match[str], form: dict[str, str]) -> bytes:
    try:
        stored = console.keys.secrets()
    except ValueError as exc:  # fail closed: a report is never saved unmasked
        raise Refused(
            HTTPStatus.BAD_REQUEST,
            "the stored keys cannot be read to mask them in the report, so it was not saved: "
            f"{exc}",
        ) from None
    report = save_report(
        console.config.web_dir / "feedback",
        kind=form.get("kind", ""),
        title=form.get("title", ""),
        body=form.get("body", ""),
        include_environment=form.get("environment") == "on",
        known_secrets=stored,
    )
    console.audit("feedback", kind=form.get("kind", ""), file=report.path.name)
    return console.render("feedback.html", report=report)


_LIMIT_KEYS: Final = (
    "budget_tokens",
    "budget_requests",
    "budget_wall",
    "rate",
    "concurrency",
    "timeout",
)

Page = Callable[[Console, re.Match[str], dict[str, str]], bytes]
Action = Callable[[Console, re.Match[str], dict[str, str]], str]

_LAUNCH = r"(?P<launch_id>\d{8}T\d{6}Z-[0-9a-f]{6})"
_SCHEDULE = r"(?P<schedule_id>[0-9a-f]{12})"
_ITEM = r"(?P<item_id>[0-9a-f]{8})"
_GET: Final[list[tuple[re.Pattern[str], Page]]] = [
    (re.compile(r"/"), _index),
    (re.compile(r"/runs/(?P<run_id>[A-Za-z0-9._-]{1,128})"), _run),
    (re.compile(r"/scan"), _scan),
    (re.compile(rf"/launches/{_LAUNCH}"), _launch),
    (re.compile(r"/setup"), _setup),
    (re.compile(r"/schedules"), _schedules),
    (re.compile(r"/todo"), _todo),
    (re.compile(r"/docs"), _docs),
    (re.compile(r"/feedback"), _feedback),
    (re.compile(r"/workflow"), _workflow_page),
]
_POST_PAGES: Final[list[tuple[re.Pattern[str], Page]]] = [
    (re.compile(r"/scan/plan"), _plan),
    (re.compile(r"/feedback"), _send_feedback),
]
_POST_ACTIONS: Final[list[tuple[re.Pattern[str], Action]]] = [
    (re.compile(r"/scan/start"), _start),
    (re.compile(rf"/launches/{_LAUNCH}/stop"), _stop),
    (re.compile(rf"/launches/{_LAUNCH}/label"), _label),
    (re.compile(r"/setup/profile"), _save_profile),
    (re.compile(r"/setup/key"), _save_key),
    (re.compile(r"/setup/key/delete"), _delete_key),
    (re.compile(r"/setup/defaults"), _save_defaults),
    (re.compile(r"/setup/price"), _save_price),
    (re.compile(r"/setup/price/delete"), _delete_price),
    (re.compile(r"/schedules/new"), _new_schedule),
    (re.compile(rf"/schedules/{_SCHEDULE}/toggle"), _toggle_schedule),
    (re.compile(rf"/schedules/{_SCHEDULE}/delete"), _delete_schedule),
    (re.compile(r"/todo/add"), _todo_add),
    (re.compile(r"/workflow/set"), _set_workflow),
    (re.compile(rf"/todo/{_ITEM}/toggle"), _todo_toggle),
    (re.compile(rf"/todo/{_ITEM}/delete"), _todo_delete),
]
_REPORT: Final = re.compile(rf"/launches/{_LAUNCH}/report/(?P<kind>json|html|sarif|junit)")
_REPORT_TYPES: Final = {
    "json": "application/json",
    "html": "text/html; charset=utf-8",
    "sarif": "application/json",
    "junit": "application/xml",
}
_LOG: Final = re.compile(rf"/launches/{_LAUNCH}/log")
#: The console's own static files: its style sheet and its one script (the live log).
_STATIC: Final = {
    "/static/app.css": ("static/app.css", "text/css; charset=utf-8"),
    "/static/live.js": ("static/live.js", "text/javascript; charset=utf-8"),
}
_CSP: Final = (
    "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "
    "img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


class _Handler(BaseHTTPRequestHandler):
    server: _ConsoleServer
    server_version = "dottore-web"
    sys_version = ""

    # -- plumbing ----------------------------------------------------------------------------

    def log_message(self, format: str, *args: Any) -> None:
        """The request line without its query (the start token travels there)."""

        line = re.sub(r"\?[^ ]*", "", format % args)
        sys.stderr.write(f"{line}\n")

    def _headers(self, status: HTTPStatus, content_type: str, length: int) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("Cache-Control", "no-store")
        # same-origin, not no-referrer: under no-referrer a browser posts the console's own forms
        # with `Origin: null`, which the Origin check refuses; nothing is sent to another site.
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")

    def _send(self, status: HTTPStatus, body: bytes, content_type: str, **extra: str) -> None:
        self._headers(status, content_type, len(body))
        for name, value in extra.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _redirect(self, location: str, **extra: str) -> None:
        self._send(HTTPStatus.SEE_OTHER, b"", "text/plain", Location=location, **extra)

    def _error(self, status: HTTPStatus, message: str) -> None:
        console = self.server.console
        body = console.render("error.html", status=int(status), message=message)
        self._send(status, body, "text/html; charset=utf-8")

    @property
    def _origin(self) -> str:
        return f"http://127.0.0.1:{self.server.console.port}"

    def _host_ok(self) -> bool:
        port = self.server.console.port
        return self.headers.get("Host", "") in {f"127.0.0.1:{port}", f"localhost:{port}"}

    def _session_ok(self) -> bool:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        morsel = cookie.get(_COOKIE)
        return morsel is not None and hmac.compare_digest(
            morsel.value, self.server.console.session_token
        )

    def _form(self) -> dict[str, str]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise Refused(HTTPStatus.BAD_REQUEST, "a form needs a Content-Length") from None
        if length < 0 or length > MAX_BODY:
            raise Refused(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "the form is over 64 KiB")
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip()
        if content_type != "application/x-www-form-urlencoded":
            raise Refused(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "the console takes forms only")
        raw = self.rfile.read(length).decode("utf-8", errors="strict")
        try:
            parsed = parse_qs(raw, keep_blank_values=True, max_num_fields=MAX_FIELDS)
        except ValueError:
            raise Refused(HTTPStatus.BAD_REQUEST, "the form has too many fields") from None
        return {key: values[-1] for key, values in parsed.items()}

    # -- dispatch ----------------------------------------------------------------------------

    def do_GET(self) -> None:
        self._dispatch(post=False)

    def do_HEAD(self) -> None:
        self._dispatch(post=False)

    def do_POST(self) -> None:
        self._dispatch(post=True)

    def _dispatch(self, *, post: bool) -> None:
        console = self.server.console
        if not self._host_ok():
            self._send(HTTPStatus.MISDIRECTED_REQUEST, b"wrong host\n", "text/plain")
            return
        parts = urlsplit(self.path)
        path = parts.path
        if not post and path in _STATIC:
            name, content_type = _STATIC[path]
            data = files("ildottore.cli.web").joinpath(name).read_bytes()
            self._send(HTTPStatus.OK, data, content_type)
            return
        query = {k: v[-1] for k, v in parse_qs(parts.query, max_num_fields=MAX_FIELDS).items()}
        token = query.get("token")
        if not post and token is not None:
            if hmac.compare_digest(token, console.start_token):
                cookie = f"{_COOKIE}={console.session_token}; HttpOnly; SameSite=Strict; Path=/"
                self._redirect(path, Set_Cookie=cookie)
            else:
                self._send(HTTPStatus.FORBIDDEN, b"wrong token\n", "text/plain")
            return
        if not self._session_ok():
            self._send(
                HTTPStatus.UNAUTHORIZED,
                b"open the URL dottore web printed (it carries the token)\n",
                "text/plain",
            )
            return
        try:
            if post:
                self._post(console, path)
            else:
                self._get(console, path, query)
        except Refused as exc:
            self._error(exc.status, str(exc))
        except (LaunchError, ValueError, OSError) as exc:
            self._error(HTTPStatus.BAD_REQUEST, str(exc))

    def _get(self, console: Console, path: str, query: dict[str, str]) -> None:
        log = _LOG.fullmatch(path)
        if log is not None:
            body = _log_json(console, log["launch_id"], query)
            self._send(HTTPStatus.OK, body, "application/json; charset=utf-8")
            return
        report = _REPORT.fullmatch(path)
        if report is not None:
            file = console.launcher.report_path(report["launch_id"], report["kind"])
            if file is None:
                raise Refused(HTTPStatus.NOT_FOUND, "no such report")
            self._send(
                HTTPStatus.OK,
                file.read_bytes(),
                _REPORT_TYPES[report["kind"]],
                Content_Disposition=f'attachment; filename="{file.name}"',
            )
            return
        for pattern, page in _GET:
            match = pattern.fullmatch(path)
            if match is not None:
                self._send(HTTPStatus.OK, page(console, match, query), "text/html; charset=utf-8")
                return
        raise Refused(HTTPStatus.NOT_FOUND, f"no page {path}")

    def _post(self, console: Console, path: str) -> None:
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {
            self._origin,
            f"http://localhost:{console.port}",
        }:
            raise Refused(HTTPStatus.FORBIDDEN, "a form from another site is refused")
        form = self._form()
        if not hmac.compare_digest(form.get("csrf", ""), console.csrf_token):
            raise Refused(HTTPStatus.FORBIDDEN, "the form's token is missing or stale; reload")
        for pattern, page in _POST_PAGES:
            match = pattern.fullmatch(path)
            if match is not None:
                self._send(HTTPStatus.OK, page(console, match, form), "text/html; charset=utf-8")
                return
        for pattern, action in _POST_ACTIONS:
            match = pattern.fullmatch(path)
            if match is not None:
                self._redirect(action(console, match, form))
                return
        raise Refused(HTTPStatus.NOT_FOUND, f"no action {path}")


class _ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    # No address or port reuse: another process must not be able to listen on the console's
    # port beside it and answer the operator's browser (or read its form posts).
    allow_reuse_address = False
    allow_reuse_port = False

    def __init__(self, console: Console) -> None:
        super().__init__(("127.0.0.1", console.config.port), _Handler)
        self.console = console
        console.port = self.server_address[1]


def build_server(config: ConsoleConfig, *, environ: dict[str, str] | None = None) -> _ConsoleServer:
    """The server for ``config``, bound and not yet serving (tests serve it on a thread)."""

    return _ConsoleServer(Console(config, environ=environ))


def serve(config: ConsoleConfig, *, echo: Callable[[str], None] = print) -> None:
    """Serve the console until Ctrl-C; a running scan is interrupted and waited for."""

    server = build_server(config)
    console = server.console
    echo(f"Il Dottore console: http://127.0.0.1:{console.port}/?token={console.start_token}")
    echo("Loopback only. Open the URL above; Ctrl-C stops the console (and a running scan).")
    console.scheduler.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        echo("stopping")
    finally:
        console.scheduler.stop()
        server.server_close()
        console.launcher.shutdown()
