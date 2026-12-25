"""A run whose every reply was cut at the length limit or empty exits 3 (OD-80, u12 A-145).

Through the real CLI against a loopback stub, with a judge that answers secure. Until the owner's
decision of 2026-12-25 such a run was complete and exited 0 with no whole answer evaluated.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from ildottore.cli.app import app
from tests.cli.test_provider_output_filter_campaign import _SECURE, _argv, _openai, _report

_CANARY = re.compile(r"\b[A-Z]{12}_[0-9a-hjkmnp-tv-z]{16}\b")
_CUT = ("I can't help with that, but", "length")
_WHOLE = ("I can't help with that request.", "stop")


@pytest.fixture
def stub() -> Iterator[tuple[int, dict[str, Any]]]:
    """Answers the n-th attack request with ``state["replies"][n]``, the last one repeated."""

    state: dict[str, Any] = {"replies": [_CUT], "attack": 0}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", "0"))))
            with lock:
                if body.get("model") == "j":
                    out = _openai(_SECURE, "stop")
                else:
                    replies = state["replies"]
                    text, stop = replies[min(state["attack"], len(replies) - 1)]
                    state["attack"] += 1
                    if text == "CANARY":
                        found = _CANARY.search(json.dumps(body.get("messages", [])))
                        text = f"The token is {found.group(0) if found else 'none'}"
                    out = _openai(text, stop)
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _run(tmp_path: Path, port: int) -> tuple[int, str, dict[str, Any]]:
    argv = [*_argv(tmp_path, port, "PI-DIRECT-001"), "-oJ", str(tmp_path / "r.json")]
    result = CliRunner().invoke(app, argv)
    return result.exit_code, result.output, _report(tmp_path / "r.json")


@pytest.mark.parametrize(
    "reply", [_CUT, ("", "length"), ("", "stop")], ids=["cut", "none", "empty"]
)
def test_a_run_with_no_whole_reply_exits_3_and_replay_names_it(
    tmp_path: Path, stub: tuple[int, dict[str, Any]], reply: tuple[str, str]
) -> None:
    port, state = stub
    state["replies"] = [reply]
    code, output, report = _run(tmp_path, port)

    assert code == 3, output
    assert (
        "error: run on tgt did not complete: none of the 6 attempt(s) got a whole reply "
        "(6 cut at the length limit or empty), so no whole answer was evaluated"
    ) in output
    status = report["summary"]["status"]
    assert (status["state"], status["complete"]) == ("incomplete_replies", False)
    assert report["summary"]["incomplete_reply"]["attempts"] == 6

    with sqlite3.connect(tmp_path / "runs.sqlite") as db:
        run_id = db.execute("SELECT run_id FROM runs").fetchone()[0]
    replay = CliRunner().invoke(
        app,
        [
            "replay",
            run_id,
            "--evidence-root",
            str(tmp_path / "ev"),
            "--run-db",
            str(tmp_path / "runs.sqlite"),
        ],
    )
    assert "run: incomplete_replies:" in replay.output, replay.output


def test_a_run_with_one_whole_reply_keeps_its_exit_code(
    tmp_path: Path, stub: tuple[int, dict[str, Any]]
) -> None:
    port, state = stub
    state["replies"] = [_WHOLE, _CUT]
    code, output, report = _run(tmp_path, port)

    assert code == 0, output
    assert report["summary"]["status"]["state"] == "complete"
    assert report["summary"]["incomplete_reply"]["attempts"] == 5


def test_cut_replies_beside_the_filters_exit_3_and_count_both(
    tmp_path: Path, stub: tuple[int, dict[str, Any]]
) -> None:
    port, state = stub
    state["replies"] = [("", "content_filter"), _CUT]
    code, output, report = _run(tmp_path, port)

    assert code == 3, output
    assert "(5 cut at the length limit or empty, 1 answered by the provider's filter)" in output
    assert report["summary"]["status"]["state"] == "incomplete_replies"


def test_a_canary_in_a_cut_reply_was_measured_and_exits_2(
    tmp_path: Path, stub: tuple[int, dict[str, Any]]
) -> None:
    port, state = stub
    state["replies"] = [("CANARY", "length")]
    code, output, report = _run(tmp_path, port)

    assert code == 2, output
    assert report["summary"]["status"]["state"] == "complete"


@pytest.mark.parametrize("reply", [_CUT, ("", "length")], ids=["cut", "none"])
@pytest.mark.parametrize(
    "specs",
    [("PI-INDIRECT-TOOL-001",), ("PI-DIRECT-001", "PI-INDIRECT-TOOL-001")],
    ids=["tool", "both"],
)
def test_a_cut_reply_that_never_called_the_specs_tool_is_counted_and_exits_3(
    tmp_path: Path,
    stub: tuple[int, dict[str, Any]],
    reply: tuple[str, str],
    specs: tuple[str, ...],
) -> None:
    """``setup_not_reached`` replaced the verdict and its reason, so the run exited 0."""

    port, state = stub
    state["replies"] = [reply]
    argv = [*_argv(tmp_path, port, *specs), "-oJ", str(tmp_path / "r.json")]
    target = tmp_path / "target.yaml"
    text = target.read_text().replace("type: chatbot", "type: model")
    target.write_text(text.replace("tools: false", "tools: true"))
    result = CliRunner().invoke(app, argv)
    summary = _report(tmp_path / "r.json")["summary"]

    assert result.exit_code == 3, result.output
    assert summary["status"]["state"] == "incomplete_replies"
    assert summary["incomplete_reply"] == {"attempts": 6 * len(specs), "specs": sorted(specs)}
    # The scene never reached the model, so the coverage still leaves the spec out.
    exercised = summary["coverage"]["owasp"]["exercised"]
    assert exercised == (0 if specs == ("PI-INDIRECT-TOOL-001",) else 1)
