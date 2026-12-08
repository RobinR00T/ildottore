"""``dottore web``: the local console (u12 A-137, OD-78, ADR-0028).

Served for real on 127.0.0.1 (the root conftest's socket guard allows loopback), driven with
``http.client`` so the Host, Origin and Cookie headers are the test's own. A scan is started for
real too, against the offline mock target, which sends nothing anywhere.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import stat
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from ildottore.cli.web import ConsoleConfig
from ildottore.cli.web.feedback import ISSUES_URL, MAX_URL, save_report
from ildottore.cli.web.i18n import _EN, _ES, translator
from ildottore.cli.web.launcher import LaunchBusy, Launcher, LaunchError, Limits, Mode, ScanChoice
from ildottore.cli.web.schedules import (
    GRACE,
    Cadence,
    Outcome,
    Schedule,
    Scheduler,
    ScheduleStore,
    next_after,
)
from ildottore.cli.web.server import Console, _ConsoleServer, build_server
from ildottore.cli.web.settings import (
    Price,
    ScanDefaults,
    SettingsStore,
    apply_usd_cap,
    limits_from_form,
    token_ceiling,
)
from ildottore.cli.web.setup import KeyState, KeyStore, ProfileForm, save_profile
from ildottore.cli.web.todo import SEED, TodoStore
from ildottore.cli.wiring import load_target
from ildottore.policy.scope import load_scope

_REPO = Path(__file__).resolve().parents[2]


@dataclass
class Client:
    """A browser stand-in: one cookie jar, the console's Host, no redirects followed."""

    port: int
    cookie: str = ""
    extra: dict[str, str] = field(default_factory=dict)

    def request(
        self, method: str, path: str, form: dict[str, str] | None = None, **headers: str
    ) -> tuple[int, dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        sent = {"Host": f"127.0.0.1:{self.port}", **self.extra, **headers}
        if self.cookie:
            sent["Cookie"] = self.cookie
        body = None
        if form is not None:
            body = urlencode(form)
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=sent)
        response = conn.getresponse()
        text = response.read().decode("utf-8", "replace")
        got = {k.lower(): v for k, v in response.getheaders()}
        conn.close()
        return response.status, got, text


@pytest.fixture
def profiles(tmp_path: Path) -> tuple[Path, Path]:
    """The offline mock pair as the profile ``demo``."""

    targets, scopes = tmp_path / "targets", tmp_path / "scopes"
    targets.mkdir()
    scopes.mkdir()
    shutil.copy(_REPO / "examples" / "target.mock.yaml", targets / "demo.yaml")
    shutil.copy(_REPO / "examples" / "scope.mock.yaml", scopes / "demo.yaml")
    return targets, scopes


@pytest.fixture
def config(tmp_path: Path, profiles: tuple[Path, Path]) -> ConsoleConfig:
    work = tmp_path / "work"
    return ConsoleConfig(
        workdir=work,
        run_db=work / "runs.sqlite",
        evidence_root=work / "evidence",
        ledger=work / "labels.jsonl",
        targets_dir=profiles[0],
        scopes_dir=profiles[1],
        key_file=tmp_path / "keys.json",
        port=0,
        lang="en",
    )


@pytest.fixture
def served(config: ConsoleConfig) -> Iterator[tuple[_ConsoleServer, Client]]:
    # The keys the test stores are the only ones a child sees beyond the test's environment.
    server = build_server(config, environ={k: v for k, v in os.environ.items() if "KEY" not in k})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = Client(server.console.port)
    try:
        yield server, client
    finally:
        server.shutdown()
        server.server_close()
        server.console.launcher.shutdown()


def _login(server: _ConsoleServer, client: Client) -> None:
    status, headers, _ = client.request("GET", f"/?token={server.console.start_token}")
    assert status == 303
    assert headers["location"] == "/"
    cookie = headers["set-cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    client.cookie = cookie.split(";")[0]


def _csrf(console: Console) -> dict[str, str]:
    return {"csrf": console.csrf_token}


# -- access --------------------------------------------------------------------------------


def test_every_page_needs_the_start_token_first(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    assert client.request("GET", "/")[0] == 401
    assert client.request("GET", "/?token=wrong")[0] == 403
    _login(server, client)
    status, headers, text = client.request("GET", "/")
    assert status == 200
    assert "Il Dottore" in text
    # One script, the console's own (the live log, u12 A-138): nothing inline, nothing foreign.
    assert "script-src 'self';" in headers["content-security-policy"]
    assert "unsafe-inline" not in headers["content-security-policy"]
    assert "default-src 'none'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"
    # A browser posts the console's forms with the console's Origin only under same-origin;
    # no-referrer made it `Origin: null`, which the check refuses (found in a real browser).
    assert headers["referrer-policy"] == "same-origin"


def test_a_foreign_host_header_is_refused(served: tuple[_ConsoleServer, Client]) -> None:
    server, client = served
    _login(server, client)
    assert client.request("GET", "/", Host="attacker.example:80")[0] == 421


def test_a_form_without_its_token_or_from_another_site_is_refused(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    form = {"key_name": "OPENAI_API_KEY", "key_value": "sk-test-123"}
    assert client.request("POST", "/setup/key", form)[0] == 403
    status, _, _ = client.request(
        "POST", "/setup/key", {**form, **_csrf(server.console)}, Origin="https://evil.example"
    )
    assert status == 403
    status, _, _ = client.request(
        "POST", "/setup/key", {**form, **_csrf(server.console)}, Origin="null"
    )
    assert status == 403
    assert not server.console.config.key_file.exists()
    own = f"http://127.0.0.1:{server.console.port}"
    status, _, _ = client.request(
        "POST", "/setup/key", {**form, **_csrf(server.console)}, Origin=own
    )
    assert status == 303


def test_a_form_over_the_cap_is_refused_unread(served: tuple[_ConsoleServer, Client]) -> None:
    server, client = served
    _login(server, client)
    status, _, _ = client.request(
        "POST", "/setup/key", {"x": "a" * (70 * 1024), **_csrf(server.console)}
    )
    assert status == 413


def test_the_request_log_never_prints_the_token(
    served: tuple[_ConsoleServer, Client], capsys: pytest.CaptureFixture[str]
) -> None:
    server, client = served
    _login(server, client)
    assert server.console.start_token not in capsys.readouterr().err


# -- setup ---------------------------------------------------------------------------------


def test_setup_writes_a_profile_dottore_run_loads(
    served: tuple[_ConsoleServer, Client], config: ConsoleConfig
) -> None:
    server, client = served
    _login(server, client)
    form = {
        "name": "local-llama",
        "preset": "ollama",
        "endpoint": "http://localhost:11434/v1/chat/completions",
        "model": "llama3.2:1b",
        "key_env": "",
        **_csrf(server.console),
    }
    status, headers, _ = client.request("POST", "/setup/profile", form)
    assert status == 303
    assert headers["location"] == "/setup?saved=local-llama"
    target_file = config.targets_dir / "local-llama.yaml"
    scope_file = config.scopes_dir / "local-llama.yaml"
    assert stat.S_IMODE(target_file.stat().st_mode) == 0o600
    target = load_target(target_file)
    scope = load_scope(scope_file)
    assert target.endpoint == "http://localhost:11434/v1/chat/completions"
    assert scope.targets[0].endpoints[0].host == "localhost:11434"
    # A second save of the same name is refused unless it says replace.
    status, _, text = client.request("POST", "/setup/profile", form)
    assert status == 400
    assert "exists" in text
    status, _, _ = client.request("POST", "/setup/profile", {**form, "overwrite": "on"})
    assert status == 303
    # The setup page lists it, its key not needed.
    _, _, page = client.request("GET", "/setup")
    assert "local-llama" in page
    assert "not needed" in page


def test_setup_refuses_a_key_pasted_where_a_variable_name_belongs(tmp_path: Path) -> None:
    form = ProfileForm(
        name="openai",
        preset="openai",
        endpoint="https://api.openai.com/v1/chat/completions",
        model="gpt-4o-mini",
        key_env="sk-proj-abcdefghijklmnop",
    )
    with pytest.raises(ValueError) as excinfo:
        save_profile(form, targets_dir=tmp_path / "t", scopes_dir=tmp_path / "s")
    assert "sk-proj" not in str(excinfo.value)
    assert not (tmp_path / "t").exists()


def test_setup_refuses_a_credential_in_the_endpoint(tmp_path: Path) -> None:
    form = ProfileForm(
        name="leaky",
        preset="openai-compatible",
        endpoint="https://user:hunter2secret@llm.example.test/v1/chat/completions",
        model="m",
        key_env="LLM_API_KEY",
    )
    with pytest.raises(ValueError) as excinfo:
        save_profile(form, targets_dir=tmp_path / "t", scopes_dir=tmp_path / "s")
    assert "hunter2secret" not in str(excinfo.value)


def test_a_stored_key_is_never_shown_and_reaches_only_the_child_environment(
    served: tuple[_ConsoleServer, Client], config: ConsoleConfig
) -> None:
    server, client = served
    _login(server, client)
    secret = "sk-test-0123456789abcdef"
    form = {"key_name": "OPENAI_API_KEY", "key_value": secret, **_csrf(server.console)}
    assert client.request("POST", "/setup/key", form)[0] == 303
    assert stat.S_IMODE(config.key_file.stat().st_mode) == 0o600
    _, _, page = client.request("GET", "/setup")
    assert "OPENAI_API_KEY" in page
    assert secret not in page
    audit = (config.workdir / "web" / "audit.jsonl").read_text(encoding="utf-8")
    assert secret not in audit
    keys = KeyStore(config.key_file)
    assert keys.state("OPENAI_API_KEY", {}) is KeyState.STORED
    assert keys.state("OPENAI_API_KEY", {"OPENAI_API_KEY": "x"}) is KeyState.ENVIRONMENT
    assert keys.child_environment({})["OPENAI_API_KEY"] == secret
    # The environment wins over a stored key.
    assert keys.child_environment({"OPENAI_API_KEY": "env"})["OPENAI_API_KEY"] == "env"
    delete = {"key_name": "OPENAI_API_KEY", **_csrf(server.console)}
    assert client.request("POST", "/setup/key/delete", delete)[0] == 303
    assert keys.state("OPENAI_API_KEY", {}) is KeyState.MISSING


def test_a_key_file_others_can_read_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "keys.json"
    path.write_text('{"A": "b"}', encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(ValueError, match="readable by others"):
        KeyStore(path).names()


# -- scans ---------------------------------------------------------------------------------


def test_the_argv_is_built_from_choices_never_from_text(config: ConsoleConfig) -> None:
    launcher = Launcher(
        workdir=config.workdir,
        run_db=config.run_db,
        evidence_root=config.evidence_root,
        ledger=config.ledger,
    )
    choice = ScanChoice(
        target=config.targets_dir / "demo.yaml",
        scope=config.scopes_dir / "demo.yaml",
        mode=Mode.QUICK,
        specs=("PI-*",),
        runs=2,
    )
    dry = launcher.argv(choice, out_dir=None)
    assert dry[-1] == "--dry-run"
    real = launcher.argv(choice, out_dir=config.workdir / "x")
    assert "--dry-run" not in real
    assert real[real.index("--spec") + 1] == "PI-*"
    assert "-oJ" in real
    assert "--fp-ledger" not in real  # no ledger yet


def test_a_scan_is_planned_confirmed_run_and_labelled(
    served: tuple[_ConsoleServer, Client], config: ConsoleConfig
) -> None:
    server, client = served
    _login(server, client)
    _, _, page = client.request("GET", "/scan")
    assert "<option>demo</option>" in page
    plan_form = {
        "target": "demo",
        "scope": "demo",
        "mode": "standard",
        "specs": "PI-DIRECT-001",
        "runs": "1",
        **_csrf(server.console),
    }
    status, _, plan_page = client.request("POST", "/scan/plan", plan_form)
    assert status == 200, plan_page
    plan_id = re.search(r'name="plan_id" value="([0-9a-f]+)"', plan_page)
    assert plan_id is not None, plan_page
    start = {"plan_id": plan_id[1], **_csrf(server.console)}
    # The wrong name starts nothing.
    status, _, text = client.request("POST", "/scan/start", {**start, "confirm": "dem"})
    assert status == 400
    assert "type the target" in text
    status, headers, _ = client.request("POST", "/scan/start", {**start, "confirm": "demo"})
    assert status == 303
    launch_url = headers["location"]
    launch_id = launch_url.rsplit("/", 1)[1]
    # The same plan cannot start twice.
    assert client.request("POST", "/scan/start", {**start, "confirm": "demo"})[0] == 400
    deadline = time.monotonic() + 120
    while True:
        _, _, page = client.request("GET", launch_url)
        if 'http-equiv="refresh"' not in page or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    assert 'http-equiv="refresh"' not in page
    assert "PI-DIRECT-001" in page
    status, headers, report = client.request("GET", f"{launch_url}/report/json")
    assert status == 200
    assert headers["content-disposition"].startswith("attachment")
    run_id = json.loads(report)["run"]["run_id"]
    # The run is in the store the index reads.
    _, _, index = client.request("GET", "/")
    assert run_id in index
    assert client.request("GET", f"/runs/{run_id}")[0] == 200
    # A label goes to the ledger run --fp-ledger reads.
    label = {"spec_id": "PI-DIRECT-001", "verdict": "pass", **_csrf(server.console)}
    assert client.request("POST", f"{launch_url}/label", label)[0] == 303
    record = json.loads(config.ledger.read_text(encoding="utf-8").splitlines()[-1])
    assert record["run_id"] == run_id
    assert record["scanner"] == "fail"
    assert record["operator"] == "pass"
    actions = [
        json.loads(line)["action"]
        for line in (config.workdir / "web" / "audit.jsonl").read_text().splitlines()
    ]
    assert actions == ["plan", "start", "label"]
    assert launch_id in (config.workdir / "web" / "audit.jsonl").read_text()


def test_a_dry_run_plan_cannot_be_started(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    form = {"target": "demo", "scope": "demo", "mode": "dry-run", **_csrf(server.console)}
    status, _, page = client.request("POST", "/scan/plan", form)
    assert status == 200
    assert 'name="plan_id"' not in page
    assert "Nothing was sent" in page


@pytest.mark.parametrize(
    ("field_name", "value"),
    [("target", "../etc/passwd"), ("specs", "--judge x"), ("runs", "99"), ("mode", "deep")],
)
def test_a_plan_outside_the_offered_choices_is_refused(
    served: tuple[_ConsoleServer, Client], field_name: str, value: str
) -> None:
    server, client = served
    _login(server, client)
    form = {"target": "demo", "scope": "demo", "mode": "quick", **_csrf(server.console)}
    form[field_name] = value
    assert client.request("POST", "/scan/plan", form)[0] == 400


def test_an_unknown_plan_cannot_be_started(config: ConsoleConfig) -> None:
    launcher = Launcher(
        workdir=config.workdir,
        run_db=config.run_db,
        evidence_root=config.evidence_root,
        ledger=config.ledger,
    )
    with pytest.raises(LaunchError, match="expired"):
        launcher.start("0" * 16, "demo")


# -- words ---------------------------------------------------------------------------------


def test_both_languages_have_the_same_words() -> None:
    assert set(_EN) == set(_ES)
    assert translator("es")("nav.setup") == "Configuración"
    assert translator("xx")("nav.setup") == "Setup"


def test_no_page_text_uses_a_dash_the_house_style_refuses() -> None:
    root = _REPO / "src" / "ildottore" / "cli" / "web"
    for path in [*root.rglob("*.py"), *root.rglob("*.html"), *root.rglob("*.css")]:
        text = path.read_text(encoding="utf-8")
        # The em dash and the en dash, by code point (the house style refuses both).
        assert chr(0x2014) not in text, path
        assert chr(0x2013) not in text, path


# == u12 A-138: settings, the live log, schedules, TODO, docs, feedback ======================

# -- settings and spend --------------------------------------------------------------------


def test_a_usd_cap_is_a_token_ceiling_at_the_dearer_price() -> None:
    price = Price(input_per_mtok=0.15, output_per_mtok=0.60)
    assert token_ceiling(5.0, price) == 8_333_333
    capped = apply_usd_cap(Limits(), 5.0, price, "demo")
    assert capped.budget_tokens == 8_333_333
    # A token ceiling set too: the lower one applies.
    assert apply_usd_cap(Limits(budget_tokens=1000), 5.0, price, "demo").budget_tokens == 1000
    with pytest.raises(ValueError, match="price of demo"):
        apply_usd_cap(Limits(), 5.0, None, "demo")
    with pytest.raises(ValueError, match="price of zero"):
        token_ceiling(1.0, Price(0.0, 0.0))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("budget_tokens", "0"),
        ("budget_tokens", "1.5"),
        ("rate", "nan"),
        ("rate", "inf"),
        ("concurrency", "65"),
        ("usd_cap", "-1"),
        ("verbose", "3"),
    ],
)
def test_a_limit_out_of_range_is_refused(field: str, value: str) -> None:
    with pytest.raises(ValueError):
        limits_from_form({field: value})


def test_settings_round_trip_0600(tmp_path: Path) -> None:
    store = SettingsStore(tmp_path / "web" / "settings.json")
    limits, usd, verbose = limits_from_form(
        {"budget_requests": "50", "rate": "2.5", "usd_cap": "3", "verbose": "2"}
    )
    store.set_defaults(
        ScanDefaults(
            target="demo",
            scope="demo",
            mode="standard",
            runs=3,
            verbose=verbose,
            usd_cap=usd,
            limits=limits,
        )
    )
    store.set_price("demo", Price(1.0, 2.0))
    loaded = store.load()
    assert loaded.defaults.limits.budget_requests == 50
    assert loaded.defaults.limits.rate == 2.5
    assert loaded.defaults.usd_cap == 3.0
    assert loaded.defaults.verbose == 2
    assert loaded.prices["demo"] == Price(1.0, 2.0)
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    # A value edited out of range on disk is dropped, not trusted.
    data = json.loads(store.path.read_text())
    data["defaults"]["limits"]["concurrency"] = 10_000
    store.path.write_text(json.dumps(data))
    assert store.load().defaults.limits.concurrency is None


def test_the_limits_reach_the_command_line(tmp_path: Path) -> None:
    launcher = Launcher(
        workdir=tmp_path,
        run_db=tmp_path / "r.sqlite",
        evidence_root=tmp_path / "e",
        ledger=tmp_path / "l.jsonl",
    )
    choice = ScanChoice(
        target=tmp_path / "demo.yaml",
        scope=tmp_path / "demo.yaml",
        mode=Mode.QUICK,
        limits=Limits(
            budget_tokens=900,
            budget_requests=40,
            budget_wall=60,
            rate=1.5,
            concurrency=2,
            timeout=20.0,
        ),
        verbose=2,
    )
    argv = launcher.argv(choice, out_dir=None)
    for option, value in [
        ("--budget-tokens", "900"),
        ("--budget-requests", "40"),
        ("--budget-wall", "60"),
        ("--rate", "1.5"),
        ("--concurrency", "2"),
        ("--timeout", "20.0"),
    ]:
        assert argv[argv.index(option) + 1] == value
    assert "-vv" in argv


def test_the_scan_form_starts_from_the_saved_defaults(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    form = {
        **_csrf(server.console),
        "target": "demo",
        "scope": "demo",
        "mode": "standard",
        "runs": "2",
        "budget_requests": "30",
        "usd_cap": "",
        "verbose": "1",
    }
    status, headers, _ = client.request("POST", "/setup/defaults", form)
    assert status == 303
    assert headers["location"].startswith("/setup")
    _, _, text = client.request("GET", "/scan")
    assert 'value="standard" selected' in text
    assert 'name="budget_requests" inputmode="numeric" maxlength="7" value="30"' in text
    audit = (server.console.config.audit_log).read_text().splitlines()
    assert json.loads(audit[-1])["action"] == "defaults"


def test_a_usd_cap_without_a_price_refuses_the_plan(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    form = {
        **_csrf(server.console),
        "target": "demo",
        "scope": "demo",
        "mode": "quick",
        "usd_cap": "2",
    }
    status, _, text = client.request("POST", "/scan/plan", form)
    assert status == 400
    assert "price of demo" in text
    status, _, _ = client.request(
        "POST",
        "/setup/price",
        {**_csrf(server.console), "profile": "demo", "input_per_mtok": "1", "output_per_mtok": "4"},
    )
    assert status == 303
    status, _, text = client.request("POST", "/scan/plan", form)
    assert status == 200
    # 2 USD at 4 USD per million tokens: 500,000 tokens, passed to the dry run.
    assert "500000" in text or "500,000" in text or "500 000" in text


# -- the live log --------------------------------------------------------------------------


def test_the_live_log_streams_by_offset_and_needs_the_session(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    launcher = server.console.launcher
    launch = launcher.launch_root / "20261208T120000Z-abcdef"
    launch.mkdir(parents=True)
    (launch / "launch.json").write_text(json.dumps({"launch_id": launch.name, "target": "demo"}))
    (launch / "log.txt").write_bytes(b"first line\nsecond line\n")
    assert client.request("GET", f"/launches/{launch.name}/log")[0] == 401
    _login(server, client)
    status, headers, text = client.request("GET", f"/launches/{launch.name}/log?offset=0")
    assert status == 200
    assert headers["content-type"].startswith("application/json")
    data = json.loads(text)
    assert data["text"] == "first line\nsecond line\n"
    assert data["running"] is False
    data = json.loads(client.request("GET", f"/launches/{launch.name}/log?offset=11")[2])
    assert data["text"] == "second line\n"
    assert data["offset"] == 23
    # An offset past the end (a log that was rewritten) starts over.
    data = json.loads(client.request("GET", f"/launches/{launch.name}/log?offset=999")[2])
    assert data["reset"] is True
    assert data["text"].startswith("first line")
    assert client.request("GET", f"/launches/{launch.name}/log?offset=-1")[0] == 400


def test_the_console_serves_its_own_script_and_no_other(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    status, headers, text = client.request("GET", "/static/live.js")
    assert status == 200
    assert headers["content-type"].startswith("text/javascript")
    assert "textContent" in text
    assert "innerHTML" not in text
    csp = client.request("GET", "/")[1]["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "connect-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert client.request("GET", "/static/other.js")[0] in {401, 404}


# -- schedules -----------------------------------------------------------------------------


def _schedule(cadence: Cadence, **fields: object) -> Schedule:
    return Schedule(
        schedule_id="0123456789ab",
        name="nightly",
        scan={"target": "demo"},
        cadence=cadence,
        **fields,
    )  # type: ignore[arg-type]


def test_next_after_each_cadence() -> None:
    monday_noon = datetime(2026, 12, 7, 12, 0).astimezone()
    daily = next_after(_schedule(Cadence.DAILY, at="03:00"), monday_noon)
    assert (daily.day, daily.hour, daily.minute) == (8, 3, 0)
    later_today = next_after(_schedule(Cadence.DAILY, at="18:30"), monday_noon)
    assert (later_today.day, later_today.hour) == (7, 18)
    friday = next_after(_schedule(Cadence.WEEKLY, at="09:00", weekday=4), monday_noon)
    assert (friday.day, friday.weekday()) == (11, 4)
    same_day_passed = next_after(_schedule(Cadence.WEEKLY, at="09:00", weekday=0), monday_noon)
    assert same_day_passed.day == 14
    hours = next_after(_schedule(Cadence.HOURS, every_hours=6), monday_noon)
    assert hours - monday_noon == timedelta(hours=6)


class _Clock:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def test_the_scheduler_starts_misses_and_skips_when_busy(tmp_path: Path) -> None:
    clock = _Clock(datetime(2026, 12, 7, 2, 0).astimezone())
    started: list[str] = []
    audits: list[tuple[str, dict[str, object]]] = []
    busy = {"on": False}

    def starter(schedule: Schedule) -> str:
        if busy["on"]:
            raise LaunchBusy("a scan is already running; wait for it or stop it")
        started.append(schedule.schedule_id)
        return "20261207T030000Z-abcdef"

    scheduler = Scheduler(
        ScheduleStore(tmp_path / "schedules.json"),
        starter,
        busy=lambda exc: isinstance(exc, LaunchBusy),
        audit=lambda action, **f: audits.append((action, f)),
        clock=clock,
    )
    added = scheduler.add(_schedule(Cadence.DAILY, at="03:00"))
    assert added.next_run.startswith("2026-12-07T03:00")
    assert scheduler.tick() == []  # not due yet
    clock.now = clock.now + timedelta(hours=1, minutes=1)  # 03:01, inside the grace
    fired = scheduler.tick()
    assert [s.last_outcome for s in fired] == [Outcome.STARTED.value]
    assert started == ["0123456789ab"]
    assert fired[0].next_run.startswith("2026-12-08T03:00")
    # The console closed past the grace: missed, not run late.
    clock.now = datetime(2026, 12, 8, 3, 0).astimezone() + GRACE + timedelta(minutes=1)
    assert [s.last_outcome for s in scheduler.tick()] == [Outcome.MISSED.value]
    assert started == ["0123456789ab"]
    # Due while another scan runs: busy, moved on, never queued.
    clock.now = datetime(2026, 12, 9, 3, 2).astimezone()
    busy["on"] = True
    assert [s.last_outcome for s in scheduler.tick()] == [Outcome.BUSY.value]
    assert [a for a, _ in audits] == ["schedule-fired"] * 3
    # Disabled, it never fires.
    assert scheduler.toggle("0123456789ab")
    clock.now = datetime(2026, 12, 10, 3, 1).astimezone()
    assert scheduler.tick() == []
    assert stat.S_IMODE((tmp_path / "schedules.json").stat().st_mode) == 0o600


def test_a_schedule_needs_a_passing_plan_and_the_typed_name_then_fires_a_real_scan(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    form = {
        **_csrf(server.console),
        "name": "nightly",
        "target": "demo",
        "scope": "demo",
        "mode": "quick",
        "specs": "PI-DIRECT-001",
        "runs": "1",
        "cadence": "daily",
        "at": "03:00",
        "weekday": "0",
        "every_hours": "24",
    }
    status, _, text = client.request("POST", "/schedules/new", {**form, "confirm": "wrong"})
    assert status == 400
    assert "type the target" in text
    status, _headers, _ = client.request("POST", "/schedules/new", {**form, "confirm": "demo"})
    assert status == 303
    scheduler = server.console.scheduler
    [schedule] = scheduler.schedules()
    # Fire it now, as the scheduler's thread would at its time.
    scheduler._clock = lambda: datetime.fromisoformat(schedule.next_run)
    [fired] = scheduler.tick()
    assert fired.last_outcome == Outcome.STARTED.value, fired.last_detail
    launcher = server.console.launcher
    deadline = time.monotonic() + 120
    view = launcher.view(fired.last_launch)
    while view is not None and view.running and time.monotonic() < deadline:
        time.sleep(0.5)
        view = launcher.view(fired.last_launch)
    assert view is not None
    assert view.exit_code is not None
    meta = json.loads((launcher.launch_root / fired.last_launch / "launch.json").read_text())
    assert meta["origin"] == f"schedule:{schedule.schedule_id}"
    _, _, page = client.request("GET", "/schedules")
    assert "nightly" in page


# -- TODO ----------------------------------------------------------------------------------


def test_the_todo_list_starts_seeded_and_is_edited(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    status, _, _text = client.request("GET", "/todo")
    assert status == 200
    store = TodoStore(server.console.config.workdir / "web" / "todo.json")
    assert len(store.load()) == len(SEED)
    assert (
        client.request("POST", "/todo/add", {**_csrf(server.console), "text": "ship it"})[0] == 303
    )
    item = store.load()[-1]
    assert item.text == "ship it"
    client.request("POST", f"/todo/{item.item_id}/toggle", _csrf(server.console))
    assert store.load()[-1].done is True
    client.request("POST", f"/todo/{item.item_id}/delete", _csrf(server.console))
    assert len(store.load()) == len(SEED)
    status, _, _ = client.request("POST", "/todo/add", {**_csrf(server.console), "text": "x" * 301})
    assert status == 400


# -- docs ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("lang", "words"), [("en", "Console documentation"), ("es", "Documentación de la consola")]
)
def test_the_docs_page_in_each_language(config: ConsoleConfig, lang: str, words: str) -> None:
    console = Console(replace(config, lang=lang), environ={})
    html = console.render(f"docs_{lang}.html", workdir=config.workdir, key_file=config.key_file)
    text = html.decode()
    assert words in text
    assert "8,333,333" in text or "8.333.333" in text


# -- feedback ------------------------------------------------------------------------------


def test_feedback_is_masked_saved_and_never_sent(tmp_path: Path) -> None:
    secret = "sk-proj-" + "A1b2C3d4" * 6
    report = save_report(
        tmp_path / "feedback",
        kind="bug",
        title="The plan fails",
        body=f"I pasted my key {secret} and the plan failed.",
        include_environment=True,
        known_secrets=[secret],
    )
    saved = report.path.read_text()
    assert secret not in saved
    assert secret not in report.issue_url
    assert "Il Dottore" in saved
    assert stat.S_IMODE(report.path.stat().st_mode) == 0o600
    parts = urlsplit(report.issue_url)
    assert f"{parts.scheme}://{parts.netloc}{parts.path}" == ISSUES_URL
    assert parse_qs(parts.query)["title"] == ["[bug] The plan fails"]
    long = save_report(
        tmp_path / "feedback",
        kind="idea",
        title="Long",
        body="word " * 1500,
        include_environment=False,
    )
    assert long.cut
    assert len(long.issue_url) <= MAX_URL
    with pytest.raises(ValueError):
        save_report(tmp_path, kind="spam", title="x", body="", include_environment=False)


def test_the_feedback_page_saves_and_links_without_sending(
    served: tuple[_ConsoleServer, Client],
) -> None:
    server, client = served
    _login(server, client)
    status, _, text = client.request(
        "POST",
        "/feedback",
        {**_csrf(server.console), "kind": "idea", "title": "A dark mode", "body": "Please."},
    )
    assert status == 200
    assert ISSUES_URL in text
    assert 'rel="noopener noreferrer"' in text
    files = list((server.console.config.workdir / "web" / "feedback").glob("*-idea.md"))
    assert len(files) == 1
    audit = server.console.config.audit_log.read_text().splitlines()
    assert json.loads(audit[-1])["action"] == "feedback"
