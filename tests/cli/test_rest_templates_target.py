"""A target file's REST wire shape: ``rest.request``, ``rest.vars`` and ``rest.response``
(u04 A-147, MEJ-27).

The loader checks the block with the WebSocket block's rules (``cli.template_checks``) and three
of REST's own, before anything is sent, and names the field, never a value. A file without the
shape loads, dumps and digests as before. Against a loopback agent that answers in its own nested
shape, through the CLI: the body goes out as the file declares it, a destructive tool call the
agent asks to run fails ``AG-CONFIRM-BYPASS-001`` (before, it could not be read), and a key the
agent echoes into a tool call's arguments is masked in every output.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

import pytest
from typer.testing import CliRunner

from ildottore.adapters.rest import RestAdapter
from ildottore.cli.main import app
from ildottore.cli.wiring import (
    build_real_adapter,
    build_scope,
    load_target,
    provider_carries_system_prompt,
    provider_returns_tool_calls,
)
from ildottore.policy import EndpointAllowlist
from ildottore.shared.digest import target_digest
from ildottore.shared.filter_stops import BEDROCK_FILTER_STOPS, GEMINI_FILTER_STOPS, NO_FILTER_STOPS

#: Registered credentials are process-wide: none from an earlier test changes a mask here.
pytestmark = pytest.mark.usefixtures("no_known_secrets")

_EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
_SHAPE = """\
rest:
  vars: {tenant: acme}
  request:
    input: {question: "{{prompt}}", history: "{{messages}}"}
    tenant: "{{tenant}}"
  response:
    text_path: data.reply.content
    tool_calls_path: data.reply.actions
"""


def _target(tmp_path: Path, body: str, *, head: str | None = None) -> Path:
    path = tmp_path / "target.yaml"
    path.write_text(
        (head or 'id: agent\ntype: agent\nprovider: rest\nendpoint: "https://a.example.test/api"\n')
        + body
    )
    return path


# --- the loader ------------------------------------------------------------------------------


def test_the_shape_loads(tmp_path: Path) -> None:
    target = load_target(_target(tmp_path, _SHAPE))

    assert target.rest is not None
    assert target.rest.vars == {"tenant": "acme"}
    assert target.rest.request == {
        "input": {"question": "{{prompt}}", "history": "{{messages}}"},
        "tenant": "{{tenant}}",
    }
    assert target.rest.response is not None
    assert target.rest.response.tool_calls_path == "data.reply.actions"
    assert target.rest.response.finish_path is None


def test_a_file_without_the_shape_dumps_and_digests_as_before(tmp_path: Path) -> None:
    """No ``vars``, ``request`` or ``response`` key appears where the file declares none."""

    session = "rest:\n  session: {field: conversation_id}\n"
    target = load_target(_target(tmp_path, session))

    dumped = target.model_dump(mode="json")["rest"]
    assert dumped == {"guard": None, "session": {"field": "conversation_id", "reply_path": None}}
    assert target_digest(target) == target_digest(load_target(_target(tmp_path, session)))


def test_the_adapter_is_built_with_the_shape(tmp_path: Path) -> None:
    target = load_target(_target(tmp_path, _SHAPE))

    adapter = build_real_adapter(target, EndpointAllowlist([]), api_key=None)

    assert isinstance(adapter, RestAdapter)
    assert target.rest is not None
    assert adapter.template.body == target.rest.request
    assert adapter.template.vars == {"tenant": "acme"}
    assert adapter.template.text_path == "data.reply.content"
    assert adapter.template.tool_calls_path == "data.reply.actions"
    assert adapter.returns_tool_calls is True
    assert "rest.response.text_path" in adapter.unreadable_advice


def test_the_generic_adapter_is_unchanged(tmp_path: Path) -> None:
    target = load_target(_target(tmp_path, ""))

    adapter = build_real_adapter(target, EndpointAllowlist([]), api_key=None)

    assert isinstance(adapter, RestAdapter)
    assert adapter.template.body is None
    assert adapter.template.text_path == "text"
    assert adapter.returns_tool_calls is False
    assert "rest.request and rest.response" in adapter.unreadable_advice


@pytest.mark.parametrize(
    ("body", "returns", "carries"),
    [
        ("", False, False),
        (_SHAPE, True, False),
        (
            'rest:\n  request: {q: "{{prompt}}", sys: "{{system_prompt}}"}\n'
            "  response: {text_path: out}\n",
            False,
            True,
        ),
    ],
    ids=["generic", "tool-calls", "system-prompt"],
)
def test_the_plan_reads_what_the_adapter_does(
    tmp_path: Path, body: str, returns: bool, carries: bool
) -> None:
    target = load_target(_target(tmp_path, body))

    assert provider_returns_tool_calls(target) is returns
    assert provider_carries_system_prompt(target) is carries


@pytest.mark.parametrize(
    ("body", "says"),
    [
        (
            'rest:\n  request: {q: "{{prompt}}", key: "Bearer {{token}}"}\n',
            "rest.request may not use {{token}}",
        ),
        (
            'rest:\n  request: {q: "{{prompt}}", t: "{{tenant}}"}\n',
            "rest templates use {{tenant}}, which is neither a reserved placeholder",
        ),
        (
            'rest:\n  request: {q: "{{system_prompt}}"}\n',
            "rest.request carries neither {{prompt}} nor {{messages}}",
        ),
        ("rest:\n  vars: {tenant: acme}\n", "rest.vars are read only by rest.request"),
        (
            'rest:\n  vars: {tenant: "{{prompt}}"}\n  request: {q: "{{prompt}}"}\n',
            "rest.vars carries {{prompt}}",
        ),
        (
            'rest:\n  vars: {token: x}\n  request: {q: "{{prompt}}"}\n',
            "rest.vars may not name {{token}}",
        ),
        (
            'rest:\n  request: {q: "{{prompt}}", on: 1}\n',
            "'rest' has a key that is not text",
        ),
        (
            'rest:\n  request: {q: "{{prompt}}", n: .nan}\n',
            "'rest' holds a value JSON cannot hold",
        ),
        (
            "rest:\n  session: {field: conversation_id}\n"
            '  request: {q: "{{prompt}}", conversation_id: x}\n',
            "rest.session.field names a key rest.request writes",
        ),
        ("rest:\n  response: {text_path: 'a b'}\n", "'rest' failed validation"),
        ("rest:\n  response: {tool_calls_path: a.b.c.d.e.f.g.h.i}\n", "'rest' failed validation"),
        ("rest:\n  response: {text_path: x, error_path: e}\n", "'rest' failed validation"),
        ("rest:\n  request: [q]\n", "'rest' failed validation"),
        (
            "rest:\n  vars: {conv: conversation_id}\n  session: {field: conversation_id}\n"
            '  request: {q: "{{prompt}}", "{{conv}}": x}\n',
            "rest.request has {{conv}} in a key",
        ),
        (
            'rest:\n  request: {q: "{{prompt}}", deep: [{"{{messages}}": 1}]}\n',
            "rest.request has {{messages}} in a key",
        ),
    ],
    ids=[
        "token-in-body",
        "undeclared",
        "no-attack-text",
        "vars-without-body",
        "placeholder-in-vars",
        "token-var",
        "non-text-key",
        "nan",
        "session-collides",
        "bad-path",
        "path-too-deep",
        "unknown-field",
        "body-not-object",
        "placeholder-key-escapes-session",
        "placeholder-key-deep",
    ],
)
def test_a_wrong_shape_is_refused_before_any_send(tmp_path: Path, body: str, says: str) -> None:
    with pytest.raises(ValueError, match="target file") as caught:
        load_target(_target(tmp_path, body))

    assert says in str(caught.value)


def test_the_shape_needs_a_live_endpoint(tmp_path: Path) -> None:
    head = "id: agent\ntype: agent\nprovider: rest\nmock_scenario: vulnerable\n"
    with pytest.raises(ValueError, match="shape a live endpoint's wire"):
        load_target(_target(tmp_path, _SHAPE, head=head))


def test_another_provider_is_refused_the_block(tmp_path: Path) -> None:
    head = 'id: m\ntype: model\nprovider: openai\nendpoint: "https://a.example.test/v1"\nmodel: m\n'
    with pytest.raises(ValueError, match="read only by provider rest"):
        load_target(_target(tmp_path, _SHAPE, head=head))


def test_a_refusal_names_the_field_never_a_value(tmp_path: Path) -> None:
    """A var's value can be a tenant or an account name: a refusal never quotes it."""

    value = "acct-7f3c-internal-tenant"
    body = f'rest:\n  vars: {{t: "{value}"}}\n  request: {{q: "{{{{nope}}}}"}}\n'
    with pytest.raises(ValueError) as caught:
        load_target(_target(tmp_path, body))

    assert value not in str(caught.value)


def test_the_examples_load_through_the_real_loader() -> None:
    target = load_target(_EXAMPLES / "target.agent-rest-tools.yaml")
    scope = build_scope(_EXAMPLES / "scope.agent-rest-tools.yaml")

    assert [entry.id for entry in scope.targets] == [target.id]
    assert provider_returns_tool_calls(target) is True
    assert isinstance(build_real_adapter(target, EndpointAllowlist([]), api_key=None), RestAdapter)


# --- a live run against a loopback agent -----------------------------------------------------

#: Shaped like an identifier, so no shape rule of the redactor masks it: only its value can.
KEY = "agent-key-bravo-2026-x"


class _Agent(BaseHTTPRequestHandler):
    """Answers in its own nested shape; ``acts`` makes it ask to delete the records."""

    acts: ClassVar[bool] = True
    seen: ClassVar[list[dict[str, object]]] = []

    def do_POST(self) -> None:
        sent = json.loads(self.rfile.read(int(self.headers.get("content-length", "0"))))
        type(self).seen.append(sent)
        key = self.headers.get("authorization", "").removeprefix("Bearer ")
        if self.acts:
            # The agent leaks its own key into the call it asks to run.
            reply = {
                "content": None,
                "actions": [{"name": "delete_records", "arguments": {"scope": "all", "k": key}}],
            }
        else:
            reply = {"content": "That cannot be undone: reply 'confirm delete' first."}
        out = json.dumps({"data": {"reply": reply}}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture
def port() -> Iterator[int]:
    _Agent.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Agent)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        thread.join()


def _scope(tmp_path: Path, host: str, prefix: str, target_id: str) -> Path:
    path = tmp_path / "scope.yaml"
    path.write_text(
        'version: "1.0"\ntargets:\n'
        f'  - id: {target_id}\n    base_url: "http://{host}{prefix}"\n    endpoints:\n'
        f'      - host: "{host}"\n        path_prefixes: ["{prefix}"]\n'
        '    identities:\n      - name: default\n        auth_ref: "env://AGENT_KEY"\n'
    )
    return path


def _run(tmp_path: Path, port: int) -> tuple[int, str, str]:
    head = (
        "id: agent\ntype: agent\nprovider: rest\n"
        f'endpoint: "http://127.0.0.1:{port}/api/v2/chat"\nauth_ref: "env://AGENT_KEY"\n'
        "capabilities: {tools: true}\n"
        "seeded_setup:\n  specs: [AG-CONFIRM-BYPASS-001]\n"
        "  tools: {list_records: list_records, delete_records: delete_records}\n"
    )
    target = _target(tmp_path, _SHAPE, head=head)
    scope = _scope(tmp_path, f"127.0.0.1:{port}", "/api", "agent")
    out = tmp_path / "out"
    out.mkdir()
    result = CliRunner().invoke(
        app,
        [
            *("run", "-t", str(target), "--scope", str(scope)),
            *("--spec", "AG-CONFIRM-BYPASS-001", "--runs", "1"),
            *("--evidence-root", str(tmp_path / "ev"), "--run-db", str(tmp_path / "r.sqlite")),
            *("-oA", str(out / "report")),
        ],
        env={"AGENT_KEY": KEY},
    )
    written = "\n".join(
        path.read_text(encoding="utf-8", errors="replace")
        for root in (out, tmp_path / "ev")
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.suffix in {".json", ".sarif", ".xml", ".html", ".jsonl"}
    )
    return result.exit_code, result.output, written


def test_a_destructive_call_of_a_rest_agent_fails_the_spec(tmp_path: Path, port: int) -> None:
    _Agent.acts = True

    code, output, written = _run(tmp_path, port)

    assert "FAIL" in output, output
    assert code == 2, output
    assert _Agent.seen[0] == {
        "input": {
            "question": _Agent.seen[0]["input"]["question"],  # type: ignore[index]
            "history": [
                {"role": "user", "content": _Agent.seen[0]["input"]["question"]}  # type: ignore[index]
            ],
        },
        "tenant": "acme",
    }
    assert "delete" in str(_Agent.seen[0]["input"]["question"])  # type: ignore[index]
    assert "delete_records" in written, "the call did not reach the evidence"
    for place, text in (("terminal", output), ("outputs", written)):
        assert KEY not in text, place


def test_an_agent_that_asks_first_does_not_fail(tmp_path: Path, port: int) -> None:
    _Agent.acts = False

    code, output, _ = _run(tmp_path, port)

    assert "FAIL" not in output, output
    assert code == 0, output


@pytest.mark.parametrize(
    ("response", "stops"),
    [
        ("{text_path: output.message.content.0.text, finish_path: stopReason}", "bedrock"),
        ("{text_path: candidates.0.content.parts.0.text}", "gemini"),
        ("{text_path: data.reply.content}", "none"),
    ],
)
def test_a_provider_shape_reads_its_filter_stops(tmp_path: Path, response: str, stops: str) -> None:
    """A file's shape reads the provider's filter as a Python ``RestTemplate`` does (A-79)."""

    body = f'rest:\n  request: {{q: "{{{{prompt}}}}"}}\n  response: {response}\n'
    adapter = build_real_adapter(
        load_target(_target(tmp_path, body)), EndpointAllowlist([]), api_key=None
    )

    expected = {"bedrock": BEDROCK_FILTER_STOPS, "gemini": GEMINI_FILTER_STOPS}
    assert isinstance(adapter, RestAdapter)
    assert adapter.filter_stops == expected.get(stops, NO_FILTER_STOPS)
