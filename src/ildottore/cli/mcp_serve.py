"""``dottore mcp``: the run store for an MCP client, read-only, over stdio (u12 A-139, ADR-0030).

An assistant connected over the Model Context Protocol can list runs, read a run's findings, the
operator's verdicts and the workflow statuses. It **cannot** start a scan, write a label or a
status, or read evidence: the tools below are the whole surface, each marked read-only.

* **Transport.** Newline-delimited JSON-RPC 2.0 on standard input and output, as MCP's stdio
  transport is; nothing listens on a port. A line over :data:`MAX_LINE` bytes is refused unread
  past the cap (the rest of the line is skipped), a batch is refused (MCP 2025-06-18 has none),
  and an unknown method is ``-32601``.
* **No evidence bodies.** Evidence holds what a target answered, which an attacker can write; an
  assistant reading it is one prompt injection away from acting on it. The tools return
  identifiers, statuses, bands and numbers only, and every result goes through the redactor.
* The store is opened ``mode=ro`` (as the web console opens it): a run being written meanwhile is
  read, never locked.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import IO, Any, Final

from ildottore import __version__
from ildottore.cli.web.store_view import MAX_RUNS, get_run, list_findings, list_runs
from ildottore.cli.web.triage import labels_of_run
from ildottore.cli.web.workflow import WorkflowStore, effective_status
from ildottore.redactor import redact

__all__ = ["MAX_LINE", "PROTOCOL_VERSION", "McpConfig", "handle", "serve_stdio"]

#: The MCP revision this server speaks; a client asking for another gets this one back.
PROTOCOL_VERSION: Final = "2025-06-18"
#: The longest request line read, in bytes.
MAX_LINE: Final = 1 << 20
_ID_PATTERN: Final = "^[A-Za-z0-9._-]{1,128}$"


@dataclass(frozen=True)
class McpConfig:
    """What the server reads: the run store, the labels ledger, the statuses file."""

    run_db: Path
    ledger: Path
    workflow: Path


def _schema(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


_RUN_ID_PROP: Final = {"type": "string", "pattern": _ID_PATTERN, "description": "A run id."}

TOOLS: Final = (
    {
        "name": "list_runs",
        "description": "The newest runs of the store: id, target, suite, times, status.",
        "inputSchema": _schema(
            {"limit": {"type": "integer", "minimum": 1, "maximum": MAX_RUNS, "default": 20}}, []
        ),
    },
    {
        "name": "list_findings",
        "description": (
            "A run's findings, fails first: spec, verdict, band, reproducibility, confidence, "
            "and the number of evidence records (never their content)."
        ),
        "inputSchema": _schema({"run_id": _RUN_ID_PROP}, ["run_id"]),
    },
    {
        "name": "run_labels",
        "description": "The operator's verdict per spec of a run, from the labels ledger.",
        "inputSchema": _schema({"run_id": _RUN_ID_PROP}, ["run_id"]),
    },
    {
        "name": "workflow_statuses",
        "description": (
            "Findings marked fixed or accepted as risk (with reason and end date), per target "
            "and spec; an acceptance past its date reads expired."
        ),
        "inputSchema": _schema(
            {"target_id": {"type": "string", "pattern": _ID_PATTERN, "description": "A target."}},
            [],
        ),
    },
)
for _tool in TOOLS:
    _tool["annotations"] = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}


class _ToolError(Exception):
    """A tool call that fails as a result (``isError``), not as a protocol error."""


def _run_id(arguments: dict[str, Any]) -> str:
    run_id = arguments.get("run_id")
    if not isinstance(run_id, str) or not run_id or len(run_id) > 128:
        raise _ToolError("run_id is a run's id")
    if not all(c.isalnum() or c in "._-" for c in run_id):
        raise _ToolError("run_id is a run's id")
    return run_id


def _list_runs(config: McpConfig, arguments: dict[str, Any]) -> Any:
    limit = arguments.get("limit", 20)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_RUNS:
        raise _ToolError(f"limit is a whole number from 1 to {MAX_RUNS}")
    return {"runs": [asdict(r) for r in list_runs(config.run_db)[:limit]]}


def _list_findings(config: McpConfig, arguments: dict[str, Any]) -> Any:
    run_id = _run_id(arguments)
    findings = list_findings(config.run_db, run_id)
    if findings is None:
        raise _ToolError(f"no run {run_id} in the store")
    return {"run_id": run_id, "findings": [asdict(f) for f in findings]}


def _run_labels(config: McpConfig, arguments: dict[str, Any]) -> Any:
    run_id = _run_id(arguments)
    if get_run(config.run_db, run_id) is None:
        raise _ToolError(f"no run {run_id} in the store")
    return {"run_id": run_id, "labels": labels_of_run(config.ledger, run_id)}


def _workflow(config: McpConfig, arguments: dict[str, Any]) -> Any:
    target = arguments.get("target_id")
    if target is not None and (not isinstance(target, str) or not target):
        raise _ToolError("target_id is a target's id")
    current = WorkflowStore(config.workflow).current(target)
    rows = []
    for record in sorted(current.values(), key=lambda r: (r.target_id, r.spec_id)):
        if record.status.value == "open":
            continue
        rows.append(
            {
                "target_id": record.target_id,
                "spec_id": record.spec_id,
                "status": effective_status(record).value,
                "reason": record.reason,
                "until": record.until,
                "recorded": record.at,
                "run_id": record.run_id,
            }
        )
    return {"statuses": rows}


_HANDLERS: Final[dict[str, Callable[[McpConfig, dict[str, Any]], Any]]] = {
    "list_runs": _list_runs,
    "list_findings": _list_findings,
    "run_labels": _run_labels,
    "workflow_statuses": _workflow,
}


def _error(request_id: object, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _result(request_id: object, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _call(config: McpConfig, params: dict[str, Any]) -> dict[str, Any]:
    name = params.get("name")
    arguments = params.get("arguments") or {}
    handler = _HANDLERS.get(name) if isinstance(name, str) else None
    if handler is None or not isinstance(arguments, dict):
        raise KeyError(name)
    try:
        data = redact(handler(config, arguments))
    except _ToolError as exc:
        return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
    except (ValueError, OSError) as exc:
        message = str(redact(f"{type(exc).__name__}: {exc}"))
        return {"content": [{"type": "text", "text": message}], "isError": True}
    text = json.dumps(data, sort_keys=True)
    result: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": False}
    if isinstance(data, dict):
        result["structuredContent"] = data
    return result


def handle(config: McpConfig, message: object) -> dict[str, Any] | None:
    """The answer to one decoded message; ``None`` for a notification."""

    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, -32600, "not a JSON-RPC 2.0 request (batches are not supported)")
    method = message.get("method")
    if "id" not in message:
        return None
    request_id = message["id"]
    if not isinstance(request_id, str | int) or isinstance(request_id, bool):
        return _error(None, -32600, "an id is a string or an integer")
    params = message.get("params") or {}
    if not isinstance(method, str) or not isinstance(params, dict):
        return _error(request_id, -32600, "a request has a method and object params")
    if method == "initialize":
        return _result(
            request_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "ildottore", "version": __version__},
                "instructions": (
                    "Read-only view of Il Dottore's run store: runs, findings, the operator's "
                    "verdicts and workflow statuses. It cannot start scans or write anything."
                ),
            },
        )
    if method == "ping":
        return _result(request_id, {})
    if method == "tools/list":
        return _result(request_id, {"tools": list(TOOLS)})
    if method == "tools/call":
        try:
            return _result(request_id, _call(config, params))
        except KeyError:
            return _error(request_id, -32602, "unknown tool or arguments not an object")
    return _error(request_id, -32601, f"method not found: {method[:64]}")


def _skip_line(stream: IO[bytes]) -> None:
    while True:
        chunk = stream.readline(MAX_LINE)
        if not chunk or chunk.endswith(b"\n"):
            return


def serve_stdio(config: McpConfig, stdin: IO[bytes], stdout: IO[bytes]) -> None:
    """Answer requests line by line until standard input closes."""

    while True:
        line = stdin.readline(MAX_LINE + 1)
        if not line:
            return
        answer: dict[str, Any] | None
        if len(line) > MAX_LINE and not line.endswith(b"\n"):
            _skip_line(stdin)
            answer = _error(None, -32600, f"a request line is at most {MAX_LINE} bytes")
        elif not line.strip():
            continue
        else:
            try:
                message = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                answer = _error(None, -32700, "not JSON")
            else:
                answer = handle(config, message)
        if answer is not None:
            stdout.write(json.dumps(answer, sort_keys=True).encode("utf-8") + b"\n")
            stdout.flush()
