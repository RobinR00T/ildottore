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
* **Headers.** A strict Content-Security-Policy (no script at all, styles from the console only),
  ``no-store``, ``same-origin`` referrers and ``nosniff`` on every response; a report is served as a
  download, never rendered in the console's origin.
* The request log never prints a query string, which is where the start token travels.
"""

from __future__ import annotations

import hmac
import os
import re
import secrets
import sys
from collections.abc import Callable
from dataclasses import dataclass
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any, Final
from urllib.parse import parse_qs, quote, urlsplit

from jinja2 import Environment, PackageLoader, select_autoescape

from ildottore.cli.diff import load_findings
from ildottore.cli.web import setup as setup_page
from ildottore.cli.web.i18n import translator
from ildottore.cli.web.launcher import (
    MAX_SPECS,
    RUNS_RANGE,
    SPEC_GLOB,
    Launcher,
    LaunchError,
    Mode,
    ScanChoice,
    list_profiles,
)
from ildottore.cli.web.store_view import list_findings, list_runs
from ildottore.cli.web.triage import append_audit, label_finding, labels_of_run
from ildottore.cli.wiring import load_target
from ildottore.shared.credential_refs import env_name_of
from ildottore.shared.enums import VerdictStatus

__all__ = ["Console", "ConsoleConfig", "build_server", "serve"]

MAX_BODY: Final = 64 * 1024
MAX_FIELDS: Final = 64
_COOKIE: Final = "dottore_console"
_RUN_ID: Final = re.compile(r"[A-Za-z0-9._-]{1,128}")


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

    @property
    def audit_log(self) -> Path:
        return self.workdir / "web" / "audit.jsonl"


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
        self.keys = setup_page.KeyStore(config.key_file)
        self.launcher = Launcher(
            workdir=config.workdir,
            run_db=config.run_db,
            evidence_root=config.evidence_root,
            ledger=config.ledger,
            environment=lambda: self.keys.child_environment(self.environ),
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
    return console.render("run.html", run_id=run_id, findings=findings)


def _scan(console: Console, _match: re.Match[str], _form: dict[str, str]) -> bytes:
    return console.render(
        "scan.html",
        targets=list(list_profiles(console.config.targets_dir)),
        scopes=list(list_profiles(console.config.scopes_dir)),
        targets_dir=console.config.targets_dir,
        scopes_dir=console.config.scopes_dir,
        modes=[m.value for m in Mode],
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
    return ScanChoice(target=target, scope=scope, mode=mode, specs=specs, runs=runs)


def _plan(console: Console, _match: re.Match[str], form: dict[str, str]) -> bytes:
    choice = _choice(console, form)
    plan = console.launcher.plan(choice)
    console.audit(
        "plan",
        target=choice.target_name,
        scope=choice.scope.stem,
        mode=choice.mode.value,
        specs=list(choice.specs),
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
    return console.render(
        "launch.html",
        view=view,
        log=console.launcher.log_tail(launch_id),
        findings=findings,
        labels=labels,
        verdicts=[v.value for v in VerdictStatus],
        has_report=report is not None,
    )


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


def _profile_rows(console: Console) -> list[dict[str, str]]:
    rows = []
    for name, path in list_profiles(console.config.targets_dir).items():
        try:
            target = load_target(path)
        except (ValueError, OSError):
            rows.append({"name": name, "endpoint": "", "model": "", "key": "invalid"})
            continue
        variable = env_name_of(target.auth_ref) if target.auth_ref else None
        try:
            state = console.keys.state(variable, console.environ).value
        except ValueError:
            state = "missing"
        rows.append(
            {
                "name": name,
                "endpoint": target.endpoint or "",
                "model": target.model or "",
                "key": state,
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
    return console.render(
        "setup.html",
        profiles=_profile_rows(console),
        presets=setup_page.PRESETS,
        stored=stored,
        key_problem=key_problem,
        saved=form.get("saved", ""),
        key_saved=form.get("key", ""),
        key_deleted=form.get("deleted", ""),
        targets_dir=console.config.targets_dir,
        scopes_dir=console.config.scopes_dir,
    )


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
        profile, targets_dir=console.config.targets_dir, scopes_dir=console.config.scopes_dir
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


Page = Callable[[Console, re.Match[str], dict[str, str]], bytes]
Action = Callable[[Console, re.Match[str], dict[str, str]], str]

_LAUNCH = r"(?P<launch_id>\d{8}T\d{6}Z-[0-9a-f]{6})"
_GET: Final[list[tuple[re.Pattern[str], Page]]] = [
    (re.compile(r"/"), _index),
    (re.compile(r"/runs/(?P<run_id>[A-Za-z0-9._-]{1,128})"), _run),
    (re.compile(r"/scan"), _scan),
    (re.compile(rf"/launches/{_LAUNCH}"), _launch),
    (re.compile(r"/setup"), _setup),
]
_POST_PAGES: Final[list[tuple[re.Pattern[str], Page]]] = [
    (re.compile(r"/scan/plan"), _plan),
]
_POST_ACTIONS: Final[list[tuple[re.Pattern[str], Action]]] = [
    (re.compile(r"/scan/start"), _start),
    (re.compile(rf"/launches/{_LAUNCH}/stop"), _stop),
    (re.compile(rf"/launches/{_LAUNCH}/label"), _label),
    (re.compile(r"/setup/profile"), _save_profile),
    (re.compile(r"/setup/key"), _save_key),
    (re.compile(r"/setup/key/delete"), _delete_key),
]
_REPORT: Final = re.compile(rf"/launches/{_LAUNCH}/report/(?P<kind>json|html|sarif|junit)")
_REPORT_TYPES: Final = {
    "json": "application/json",
    "html": "text/html; charset=utf-8",
    "sarif": "application/json",
    "junit": "application/xml",
}
_CSP: Final = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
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
        if not post and path == "/static/app.css":
            css = files("ildottore.cli.web").joinpath("static/app.css").read_bytes()
            self._send(HTTPStatus.OK, css, "text/css; charset=utf-8")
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
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        echo("stopping")
    finally:
        server.server_close()
        console.launcher.shutdown()
