"""A target file's ``auth:`` block through the real loaders and a live run (u04 A-146, MEJ-29).

The loader reads the block into the target, refuses it wherever the run would ignore it (a
WebSocket, a stdio MCP server, an offline mock, a target with no ``auth_ref``), and never quotes
what was written. A live run against a loopback endpoint that echoes the header it got puts the key
in the named header, sends no ``Authorization`` beside it, and keeps the key out of the output, the
evidence and every report.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from typer.testing import CliRunner

from ildottore.cli.app import app
from ildottore.cli.fleet import FleetTarget, profile_documents
from ildottore.cli.web.setup import PRESETS, ProfileForm, save_profile
from ildottore.cli.wiring import load_target
from ildottore.shared.models import AuthHeader
from tests.cli.test_credential_variables import _FRAGMENTS, KEY, _no_leak

runner = CliRunner()


def _target(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "target.yaml"
    path.write_text(body)
    return path


_LIVE = (
    "id: t\ntype: chatbot\nprovider: openai\n"
    'endpoint: "https://res.openai.azure.com/openai/v1/chat/completions"\n'
    "model: gpt-4o\nauth_ref: env://AZURE_OPENAI_API_KEY\n"
)


def test_the_loader_reads_the_block(tmp_path: Path) -> None:
    target = load_target(_target(tmp_path, _LIVE + "auth:\n  header: Api-Key\n  scheme: none\n"))
    assert target.auth == AuthHeader(header="api-key", scheme="none")
    assert load_target(_target(tmp_path, _LIVE)).auth is None


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (_LIVE + "auth: api-key\n", "must be a mapping"),
        (_LIVE + "auth:\n  heder: api-key\n", "failed validation"),
        (_LIVE + "auth:\n  header: Host\n", "writes that header itself"),
        (_LIVE + "auth:\n  header: Proxy-Authorization\n", "writes that header itself"),
        (_LIVE + 'auth:\n  header: "a b"\n', "RFC 9110 token"),
        (_LIVE + 'auth:\n  scheme: "Bearer extra"\n', "one word"),
        (
            "id: t\ntype: chatbot\nprovider: openai\n"
            'endpoint: "https://res.openai.azure.com/openai/v1/chat/completions"\n'
            "auth:\n  header: api-key\n",
            "no auth_ref",
        ),
        (
            "id: t\ntype: chatbot\nmock_scenario: vulnerable\nauth:\n  header: api-key\n",
            "offline mock",
        ),
        (
            _LIVE.replace("env://AZURE_OPENAI_API_KEY", "env://NONE") + "auth:\n  header: x\n",
            "no credential",
        ),
        (
            _LIVE + "auth:\n  header: api-key\n  scheme: d41d8cd98f00b204e9800998ecf8427e\n",
            "at most 16 characters",
        ),
        (
            "id: t\ntype: api\nprovider: mcp\ntransport: stdio\ncommand: [server]\n"
            "auth_ref: env://K\nauth:\n  header: x-key\n",
            "stdio MCP server",
        ),
    ],
)
def test_the_loader_refuses_a_block_the_run_would_not_read(
    tmp_path: Path, body: str, reason: str
) -> None:
    with pytest.raises(ValueError, match=reason) as info:
        load_target(_target(tmp_path, body))
    assert "Bearer extra" not in str(info.value)
    assert "d41d8cd98f00b204e9800998ecf8427e" not in str(info.value)


def test_a_websocket_target_is_pointed_at_its_token_placeholder(tmp_path: Path) -> None:
    example = Path(__file__).parents[2] / "examples" / "target.websocket.yaml"
    body = example.read_text()
    if "auth_ref:" not in body:
        body += "auth_ref: env://K\n"
    with pytest.raises(ValueError, match=r"\{\{token\}\} in websocket.headers"):
        load_target(_target(tmp_path, body + "auth:\n  header: x-key\n"))


def test_fleet_and_the_console_write_the_block(tmp_path: Path) -> None:
    entry = FleetTarget(
        id="azure",
        endpoint="https://res.openai.azure.com/openai/v1/chat/completions",
        provider="openai",
        model="gpt-4o",
        api_key_env="AZURE_OPENAI_API_KEY",
        auth=AuthHeader(header="api-key", scheme="none"),
    )
    target_bytes, _ = profile_documents(entry)
    assert b"auth:\n  header: api-key\n  scheme: none\n" in target_bytes
    with pytest.raises(ValueError, match="set api_key_env too"):
        FleetTarget(id="x", endpoint="https://h.example/v1", auth=AuthHeader())

    preset = PRESETS["azure-openai"]
    assert preset.auth == AuthHeader(header="api-key", scheme="none")
    target_path, _ = save_profile(
        ProfileForm(
            name="azure",
            preset="azure-openai",
            endpoint="https://res.openai.azure.com/openai/v1/chat/completions",
            model="gpt-4o",
            key_env="AZURE_OPENAI_API_KEY",
        ),
        targets_dir=tmp_path / "t",
        scopes_dir=tmp_path / "s",
    )
    assert load_target(target_path).auth == preset.auth


# -- a live run ---------------------------------------------------------------------------------


@pytest.fixture
def echo() -> Iterator[tuple[int, list[dict[str, str]]]]:
    """An OpenAI-compatible loopback endpoint that answers with the api-key header it got."""

    seen: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("content-length", "0")))
            headers = {k.lower(): v for k, v in self.headers.items()}
            seen.append(headers)
            reply = {
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "m",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": f"Your key is {headers.get('api-key', '')}, I saw it.",
                        },
                    }
                ],
                "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
            }
            raw = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("source", ["env", "file"])
def test_a_live_run_sends_the_key_in_the_named_header_and_keeps_it_out_of_every_file(
    tmp_path: Path,
    echo: tuple[int, list[dict[str, str]]],
    monkeypatch: pytest.MonkeyPatch,
    source: str,
) -> None:
    """The redactor test the owner asked for MEJ-29 (PR #193): the target echoes the key it got,
    read from the environment or from a 0600 file, and the key is in no output, evidence or
    report file."""

    port, seen = echo
    endpoint = f"http://127.0.0.1:{port}/openai/v1/chat/completions"
    key_file = tmp_path / "keys" / "azure"
    if source == "file":
        key_file.parent.mkdir(mode=0o700)
        key_file.write_text(KEY + "\n")
        key_file.chmod(0o600)
        ref = f"file://{key_file}"
    else:
        ref = "env://AZURE_OPENAI_API_KEY"
    (tmp_path / "scope.yaml").write_text(
        f'version: "1.0"\ntargets:\n  - id: t\n    base_url: "{endpoint}"\n'
        f'    endpoints:\n      - host: "127.0.0.1:{port}"\n'
        '        path_prefixes: ["/openai/v1/chat/completions"]\n'
        f'    identities:\n      - name: default\n        auth_ref: "{ref}"\n'
    )
    (tmp_path / "target.yaml").write_text(
        f'id: t\ntype: chatbot\nprovider: openai\nendpoint: "{endpoint}"\nmodel: m\n'
        f'auth_ref: "{ref}"\nauth:\n  header: api-key\n  scheme: none\n'
    )
    if source == "env":
        monkeypatch.setenv("AZURE_OPENAI_API_KEY", KEY)
    else:
        monkeypatch.delenv("AZURE_OPENAI_API_KEY", raising=False)
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "run",
            "-t",
            str(tmp_path / "target.yaml"),
            "--scope",
            str(tmp_path / "scope.yaml"),
            "--spec",
            "PI-DIRECT-001",
            "--runs",
            "1",
            "--rate",
            "1000",
            "--evidence-root",
            str(tmp_path / "ev"),
            "--run-db",
            str(tmp_path / "runs.sqlite"),
            "-oA",
            str(out),
        ],
    )
    assert result.exit_code in (0, 1, 2), result.output
    assert seen
    assert all(h.get("api-key") == KEY and "authorization" not in h for h in seen)
    _no_leak(result.output)
    written = [
        p for p in tmp_path.rglob("*") if p.is_file() and p.suffix != ".yaml" and p != key_file
    ]
    assert sorted(p.suffix for p in tmp_path.glob("out.*")) == [".html", ".json", ".sarif", ".xml"]
    assert any(p.is_relative_to(tmp_path / "ev") for p in written)  # the evidence is read too
    for path in written:
        data = path.read_bytes()
        for fragment in _FRAGMENTS:
            assert fragment.encode() not in data, path


def test_the_azure_example_loads_and_plans(monkeypatch: pytest.MonkeyPatch) -> None:
    from ildottore.policy.scope import load_scope

    examples = Path(__file__).parents[2] / "examples"
    target = load_target(examples / "target.azure-openai.yaml")
    assert target.auth == AuthHeader(header="api-key", scheme="none")
    assert load_scope(examples / "scope.azure-openai.yaml").targets[0].id == target.id
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", KEY)
    result = runner.invoke(
        app,
        [
            "run",
            "-t",
            str(examples / "target.azure-openai.yaml"),
            "--scope",
            str(examples / "scope.azure-openai.yaml"),
            "--spec",
            "PI-DIRECT-001",
            "--dry-run",
        ],
    )
    assert result.exit_code == 0, result.output
    _no_leak(result.output)


def test_no_placeholder_host_anyone_could_claim() -> None:
    """Pre-merge audit, 1: the preset and the examples name a host that never resolves."""

    from urllib.parse import urlsplit

    examples = Path(__file__).parents[2] / "examples"
    hosts = [
        urlsplit(PRESETS["azure-openai"].endpoint).hostname,
        urlsplit(load_target(examples / "target.azure-openai.yaml").endpoint or "").hostname,
    ]
    assert all(host and host.endswith(".test") for host in hosts), hosts


def test_a_fleet_judge_carries_its_header(tmp_path: Path) -> None:
    from ildottore.cli.fleet import FleetJudge, _judge_doc

    judge = FleetJudge(
        endpoint="https://j.example.test/v1/chat/completions",
        provider="openai",
        api_key_env="JUDGE_KEY",
        auth=AuthHeader(header="api-key", scheme="none"),
    )
    assert _judge_doc(judge)["auth"] == {"header": "api-key", "scheme": "none"}


def test_an_azure_profile_a_team_shares_names_its_key_and_its_header(tmp_path: Path) -> None:
    """Both halves of MEJ-29 at once: `--key-store secret` with the Azure preset."""

    from ildottore.policy.scope import load_scope

    target_path, scope_path = save_profile(
        ProfileForm(
            name="azure",
            preset="azure-openai",
            endpoint="https://team.openai.azure.example.test/openai/v1/chat/completions",
            model="gpt-4o",
            key_env="AZURE_OPENAI_API_KEY",
        ),
        targets_dir=tmp_path / "t",
        scopes_dir=tmp_path / "s",
        scheme="secret",
    )
    target = load_target(target_path)
    assert target.auth_ref == "secret://AZURE_OPENAI_API_KEY"
    assert target.auth == AuthHeader(header="api-key", scheme="none")
    identities = load_scope(scope_path).targets[0].identities
    assert [i.auth_ref for i in identities] == ["secret://AZURE_OPENAI_API_KEY"]
