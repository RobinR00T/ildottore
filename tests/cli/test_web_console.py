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
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlencode

import pytest

from ildottore.cli.web import ConsoleConfig
from ildottore.cli.web.i18n import _EN, _ES, translator
from ildottore.cli.web.launcher import Launcher, LaunchError, Mode, ScanChoice
from ildottore.cli.web.server import Console, _ConsoleServer, build_server
from ildottore.cli.web.setup import KeyState, KeyStore, ProfileForm, save_profile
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
    assert "script-src" not in headers["content-security-policy"]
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
