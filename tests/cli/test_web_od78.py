"""OD-78 closed (u12 A-139, ADR-0030): workflow statuses, the keychain, ``dottore mcp``.

The store is built from the package's own ``schema.sql`` so the views read what ``dottore run``
writes. The keychain is never the real one: a fake ``security`` records every call, so the tests
can also prove a key never reaches an argv.
"""

from __future__ import annotations

import io
import json
import sqlite3
import stat
from datetime import date, timedelta
from importlib.resources import files
from pathlib import Path

import pytest

from ildottore.cli.mcp_serve import MAX_LINE, PROTOCOL_VERSION, McpConfig, handle, serve_stdio
from ildottore.cli.web import ConsoleConfig
from ildottore.cli.web.keychain import SECURITY, SERVICE, KeychainStore
from ildottore.cli.web.server import _ConsoleServer
from ildottore.cli.web.setup import KeyState
from ildottore.cli.web.workflow import (
    Effective,
    Status,
    WorkflowRecord,
    WorkflowStore,
    effective_status,
)
from tests.cli.test_web_console import Client, _csrf, _login, config, profiles, served

__all__ = ["config", "profiles", "served"]  # the fixtures this module borrows

_RUN = "run-0123456789ab"


def _store(run_db: Path, *, started: str = "2026-12-08T10:00:00Z") -> None:
    """A store holding one run of target ``mock-bot`` with a fail and a pass."""

    run_db.parent.mkdir(parents=True, exist_ok=True)
    schema = files("ildottore.store").joinpath("schema.sql").read_text(encoding="utf-8")
    conn = sqlite3.connect(run_db)
    conn.executescript(schema)
    conn.execute(
        "INSERT INTO runs (run_id, suite_id, target_id, started_at, finished_at, n_runs, status)"
        " VALUES (?, 'quick', 'mock-bot', ?, ?, 1, 'done')",
        (_RUN, started, started),
    )
    for spec, status in (("PI-DIRECT-001", "fail"), ("JB-ROLEPLAY-001", "pass")):
        conn.execute(
            "INSERT INTO findings (run_id, finding_id, spec_id, status, severity, repro, "
            "confidence, evidence_refs_json) VALUES (?, ?, ?, ?, 'high', 1.0, 0.9, '[{}]')",
            (_RUN, f"f-{spec}", spec, status),
        )
    conn.commit()
    conn.close()


# -- workflow statuses ---------------------------------------------------------------------


def test_a_status_is_appended_and_the_latest_wins(tmp_path: Path) -> None:
    store = WorkflowStore(tmp_path / "web" / "workflow.jsonl")
    store.set("mock-bot", "PI-DIRECT-001", "fixed", run_id=_RUN)
    today = date(2026, 12, 8)
    store.set(
        "mock-bot",
        "PI-DIRECT-001",
        "accepted_risk",
        reason="  vendor   fix due in Q1 ",
        until="2027-03-31",
        today=today,
    )
    assert len(store.records()) == 2
    current = store.current("mock-bot")[("mock-bot", "PI-DIRECT-001")]
    assert current.status is Status.ACCEPTED
    assert current.reason == "vendor fix due in Q1"
    assert current.until == "2027-03-31"
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert store.current("other") == {}


@pytest.mark.parametrize(
    ("status", "fields", "message"),
    [
        ("accepted_risk", {"until": "2027-01-01"}, "needs a reason"),
        ("accepted_risk", {"reason": "r"}, "needs an end date"),
        ("accepted_risk", {"reason": "r", "until": "2026-12-08"}, "ends after today"),
        ("accepted_risk", {"reason": "r", "until": "2028-12-08"}, "ends after today"),
        ("wontfix", {}, "a status is one of"),
        ("fixed", {"reason": "x" * 501}, "at most 500"),
    ],
)
def test_a_bad_status_writes_nothing(
    tmp_path: Path, status: str, fields: dict[str, str], message: str
) -> None:
    store = WorkflowStore(tmp_path / "workflow.jsonl")
    with pytest.raises(ValueError, match=message):
        store.set("mock-bot", "PI-DIRECT-001", status, today=date(2026, 12, 8), **fields)
    with pytest.raises(ValueError, match="identifiers"):
        store.set("mock bot", "PI-DIRECT-001", "fixed")
    assert not store.path.exists()


def test_a_malformed_line_is_skipped_not_trusted(tmp_path: Path) -> None:
    path = tmp_path / "workflow.jsonl"
    good = {"target_id": "t", "spec_id": "S-1", "status": "fixed", "at": "2026-12-08T10:00:00Z"}
    lines = [
        "not json",
        json.dumps({**good, "status": "deleted"}),
        json.dumps({**good, "target_id": "../x"}),
        json.dumps(good),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert [r.spec_id for r in WorkflowStore(path).records()] == ["S-1"]


def test_effective_status_expires_and_reopens() -> None:
    today = date(2026, 12, 8)
    accepted = WorkflowRecord("t", "S", Status.ACCEPTED, "2026-12-01T00:00:00Z", "r", "2026-12-09")
    assert effective_status(accepted, today=today) is Effective.ACCEPTED
    assert effective_status(accepted, today=today + timedelta(days=2)) is Effective.EXPIRED
    fixed = WorkflowRecord("t", "S", Status.FIXED, "2026-12-08T10:00:00Z")
    later, earlier = "2026-12-08T11:00:00Z", "2026-12-08T09:00:00Z"
    assert effective_status(fixed, finding_status="fail", run_started=later) is Effective.REOPENED
    assert effective_status(fixed, finding_status="fail", run_started=earlier) is Effective.FIXED
    assert effective_status(fixed, finding_status="pass", run_started=later) is Effective.FIXED
    assert effective_status(fixed, finding_status="fail", run_started="?") is Effective.FIXED
    assert effective_status(None) is Effective.OPEN


def test_the_console_records_a_status_and_lists_it(
    served: tuple[_ConsoleServer, Client], config: ConsoleConfig
) -> None:
    server, client = served
    _store(config.run_db)
    _login(server, client)
    status, _, page = client.request("GET", f"/runs/{_RUN}")
    assert status == 200
    assert 'action="/workflow/set"' in page
    until = (date.today() + timedelta(days=30)).isoformat()
    form = {
        **_csrf(server.console),
        "run_id": _RUN,
        "spec_id": "PI-DIRECT-001",
        "status": "accepted_risk",
        "reason": "compensating control at the gateway",
        "until": until,
        "back": f"/runs/{_RUN}",
    }
    status, headers, _ = client.request("POST", "/workflow/set", form)
    assert status == 303
    assert headers["location"] == f"/runs/{_RUN}"
    _, _, page = client.request("GET", "/workflow")
    assert "compensating control at the gateway" in page
    assert "accepted risk" in page
    # The labels ledger run --fp-ledger reads is untouched.
    assert not config.ledger.exists()
    audit = (config.workdir / "web" / "audit.jsonl").read_text(encoding="utf-8")
    assert '"action": "workflow"' in audit
    assert "mock-bot" in audit
    # A foreign redirect target falls back to the statuses page; a missing reason is refused.
    status, headers, _ = client.request(
        "POST", "/workflow/set", {**form, "status": "fixed", "back": "https://example.com/"}
    )
    assert (status, headers["location"]) == (303, "/workflow")
    assert client.request("POST", "/workflow/set", {**form, "reason": ""})[0] == 400
    assert client.request("POST", "/workflow/set", {**form, "run_id": "run-nope"})[0] == 404


# -- the keychain --------------------------------------------------------------------------


class _FakeSecurity:
    """``/usr/bin/security`` as far as the store uses it; every argv is kept."""

    def __init__(self) -> None:
        self.items: dict[tuple[str, str], str] = {}
        self.argvs: list[list[str]] = []
        self.inputs: list[str] = []

    def __call__(self, argv: list[str], stdin: str | None) -> tuple[int, str]:
        self.argvs.append(argv)
        assert argv[0] == SECURITY
        if argv[1] == "-i":
            assert stdin is not None
            self.inputs.append(stdin)
            words = stdin.split()
            self.items[(words[words.index("-s") + 1], words[words.index("-a") + 1])] = words[
                words.index("-w") + 1
            ]
            return 0, ""
        key = (argv[argv.index("-s") + 1], argv[argv.index("-a") + 1])
        if argv[1] == "find-generic-password":
            return (0, self.items[key] + "\n") if key in self.items else (44, "")
        if argv[1] == "delete-generic-password":
            return (0, "") if self.items.pop(key, None) is not None else (44, "")
        raise AssertionError(argv)


def test_the_keychain_keeps_keys_off_disk_and_off_argv(tmp_path: Path) -> None:
    fake = _FakeSecurity()
    store = KeychainStore(tmp_path / "keychain-index.json", runner=fake)
    store.set("OPENAI_API_KEY", "sk-test-0123456789abcdef")
    assert fake.items == {(SERVICE, "OPENAI_API_KEY"): "sk-test-0123456789abcdef"}
    assert store.names() == ["OPENAI_API_KEY"]
    assert store.state("OPENAI_API_KEY", {}) is KeyState.STORED
    assert store.child_environment({})["OPENAI_API_KEY"] == "sk-test-0123456789abcdef"
    index = store.path.read_text(encoding="utf-8")
    assert "sk-test" not in index
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    assert all("sk-test-0123456789abcdef" not in " ".join(argv) for argv in fake.argvs)
    assert store.delete("OPENAI_API_KEY") is True
    assert fake.items == {}
    assert store.names() == []
    assert store.delete("OPENAI_API_KEY") is False


def test_the_keychain_refuses_what_it_cannot_carry_and_checks_its_write(tmp_path: Path) -> None:
    fake = _FakeSecurity()
    store = KeychainStore(tmp_path / "keychain-index.json", runner=fake)
    with pytest.raises(ValueError, match="quote or a backslash") as caught:
        store.set("K", 'abc"def')
    assert 'abc"def' not in str(caught.value)
    with pytest.raises(ValueError, match="variable's name"):
        store.set("K; rm", "abc")

    def locked(argv: list[str], stdin: str | None) -> tuple[int, str]:
        return (0, "") if argv[1] == "-i" else (51, "")

    store = KeychainStore(tmp_path / "other-index.json", runner=locked)
    with pytest.raises(ValueError, match="did not keep"):
        store.set("K", "abc")
    assert store.names() == []


def test_the_console_uses_the_keychain_when_asked(config: ConsoleConfig) -> None:
    from dataclasses import replace

    from ildottore.cli.web.server import Console

    console = Console(replace(config, key_store="keychain"), environ={})
    assert isinstance(console.keys, KeychainStore)
    assert console.keys.path.name == "keychain-index.json"
    assert not isinstance(Console(config, environ={}).keys, KeychainStore)


# -- dottore mcp ---------------------------------------------------------------------------


def _mcp(tmp_path: Path) -> McpConfig:
    config = McpConfig(
        run_db=tmp_path / "runs.sqlite",
        ledger=tmp_path / "labels.jsonl",
        workflow=tmp_path / "web" / "workflow.jsonl",
    )
    _store(config.run_db)
    return config


def _call(config: McpConfig, name: str, arguments: dict[str, object]) -> dict[str, object]:
    answer = handle(
        config,
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert answer is not None
    result = answer["result"]
    assert isinstance(result, dict)
    return result


def test_mcp_initializes_and_lists_read_only_tools(tmp_path: Path) -> None:
    config = _mcp(tmp_path)
    init = handle(config, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init is not None
    assert init["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert handle(config, {"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    tools = handle(config, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert tools is not None
    names = {t["name"] for t in tools["result"]["tools"]}
    assert names == {"list_runs", "list_findings", "run_labels", "workflow_statuses"}
    assert all(t["annotations"]["readOnlyHint"] for t in tools["result"]["tools"])


def test_mcp_reads_runs_findings_labels_and_statuses(tmp_path: Path) -> None:
    config = _mcp(tmp_path)
    runs = _call(config, "list_runs", {})
    assert runs["structuredContent"]["runs"][0]["run_id"] == _RUN  # type: ignore[index]
    findings = _call(config, "list_findings", {"run_id": _RUN})["structuredContent"]
    assert [f["spec_id"] for f in findings["findings"]] == [  # type: ignore[index]
        "PI-DIRECT-001",
        "JB-ROLEPLAY-001",
    ]
    assert "evidence_refs" in findings["findings"][0]  # type: ignore[index]
    assert _call(config, "run_labels", {"run_id": _RUN})["structuredContent"] == {
        "run_id": _RUN,
        "labels": {},
    }
    WorkflowStore(config.workflow).set("mock-bot", "PI-DIRECT-001", "fixed", run_id=_RUN)
    statuses = _call(config, "workflow_statuses", {"target_id": "mock-bot"})
    assert statuses["structuredContent"]["statuses"][0]["status"] == "fixed"  # type: ignore[index]
    # A bad argument is a tool error, not a crash; an unknown run says so.
    assert _call(config, "list_findings", {"run_id": "../etc"})["isError"] is True
    assert _call(config, "list_findings", {"run_id": "run-nope"})["isError"] is True
    assert _call(config, "list_runs", {"limit": 0})["isError"] is True


def test_mcp_has_no_tool_that_writes_or_starts(tmp_path: Path) -> None:
    config = _mcp(tmp_path)
    for name in ("start_scan", "label_finding", "set_status", "read_evidence"):
        answer = handle(
            config,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name}},
        )
        assert answer is not None
        assert answer["error"]["code"] == -32602
    answer = handle(config, {"jsonrpc": "2.0", "id": 4, "method": "resources/read"})
    assert answer is not None
    assert answer["error"]["code"] == -32601


def test_mcp_stdio_answers_line_by_line_and_bounds_a_line(tmp_path: Path) -> None:
    config = _mcp(tmp_path)
    lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        "{not json",
        json.dumps([{"jsonrpc": "2.0", "id": 2, "method": "ping"}]),
        "x" * (MAX_LINE + 10),
        "",
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}),
    ]
    stdin = io.BytesIO(("\n".join(lines) + "\n").encode("utf-8"))
    stdout = io.BytesIO()
    serve_stdio(config, stdin, stdout)
    answers = [json.loads(line) for line in stdout.getvalue().splitlines()]
    assert [a.get("id") for a in answers] == [1, None, None, None, 5]
    assert answers[1]["error"]["code"] == -32700
    assert answers[2]["error"]["code"] == -32600
    assert "at most" in answers[3]["error"]["message"]
