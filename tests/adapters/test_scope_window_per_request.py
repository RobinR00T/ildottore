"""The scope's validity window is read again on every request, not once per spec.

The policy engine authorizes each spec before its first attempt (``PolicyEngine.check``), so a
spec with many attempts, retries or conversation turns that crossed ``valid_until`` used to go on
sending until it ended. The window now travels with the adapter's allowlist: every send, dial and
JSON-RPC request reads the clock, and the first one past the window is refused before egress,
which stops the campaign (``EndpointNotAllowed`` is not an environment error, so it is never
retried as a flake). Threat model, ``docs/02 §2`` (S3 and S4).
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import httpx
import pytest
import respx

from ildottore.adapters import EndpointNotAllowed, OpenAIAdapter, RetryConfig
from ildottore.cli.wiring import _scope_allowlist
from ildottore.core.budgets import BudgetLedger
from ildottore.core.execute import default_is_env_error, execute_attempt
from ildottore.policy import EndpointAllowlist
from ildottore.policy.scope import Endpoint, load_scope
from ildottore.shared.models import ModelRequest

_FAST_RETRY = RetryConfig(max_retries=2, backoff_base_s=0.0, backoff_cap_s=0.0, timeout_s=1.0)
_URL = "https://api.openai.com/v1/chat/completions"
_LAST_DAY = dt.date(2026, 12, 19)
_OK = {"id": "x", "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}


class _Clock:
    """A UTC day the test moves forward between two requests of one run."""

    def __init__(self, day: dt.date) -> None:
        self.day = day

    def __call__(self) -> dt.date:
        return self.day


def _allowlist(clock: _Clock) -> EndpointAllowlist:
    return EndpointAllowlist(
        [Endpoint(host="api.openai.com", path_prefixes=["/v1"])],
        valid_until=_LAST_DAY,
        today=clock,
    )


def _adapter(allowlist: EndpointAllowlist) -> OpenAIAdapter:
    return OpenAIAdapter(
        id="openai-test",
        base_url="https://api.openai.com",
        allowlist=allowlist,
        api_key="sk-fake-key-value-not-real-000000000000",
        model="gpt-4o-mini",
        retry=_FAST_RETRY,
    )


def test_the_allowlist_reads_the_clock_on_every_call() -> None:
    clock = _Clock(_LAST_DAY)
    allowlist = _allowlist(clock)
    assert allowlist.is_allowed(_URL) and allowlist.window_refusal() is None
    clock.day = _LAST_DAY + dt.timedelta(days=1)
    assert not allowlist.is_allowed(_URL)
    assert allowlist.window_refusal() == (
        "the scope expired on 2026-12-19 and today (UTC) is 2026-12-20"
    )


def test_an_allowlist_without_a_window_never_reads_the_clock() -> None:
    def clock() -> dt.date:
        raise AssertionError("no window, no clock")

    allowlist = EndpointAllowlist(
        [Endpoint(host="api.openai.com", path_prefixes=["/v1"])], today=clock
    )
    assert allowlist.is_allowed(_URL) and allowlist.window_refusal() is None


def test_a_window_that_has_not_opened_refuses_too() -> None:
    allowlist = EndpointAllowlist(
        [Endpoint(host="api.openai.com", path_prefixes=["/v1"])],
        valid_from=dt.date(2027, 1, 1),
        today=_Clock(_LAST_DAY),
    )
    assert not allowlist.is_allowed(_URL)
    assert allowlist.window_refusal() == (
        "the scope is valid from 2027-01-01 and today (UTC) is 2026-12-19"
    )


@respx.mock
async def test_the_send_after_the_window_closes_is_refused_mid_run() -> None:
    """Two sends of one run: the first goes out, the second, a day later, never leaves."""

    route = respx.post(_URL).mock(return_value=httpx.Response(200, json=_OK))
    clock = _Clock(_LAST_DAY)
    adapter = _adapter(_allowlist(clock))

    assert (await adapter.send(ModelRequest(prompt="turn 1"))).text == "ok"
    clock.day = _LAST_DAY + dt.timedelta(days=1)
    with pytest.raises(EndpointNotAllowed) as refused:
        await adapter.send(ModelRequest(prompt="turn 2"))

    assert route.call_count == 1  # zero egress once the window closed
    assert refused.value.reason == "the scope expired on 2026-12-19 and today (UTC) is 2026-12-20"
    assert "expired on 2026-12-19" in str(refused.value)


@respx.mock
async def test_the_refusal_stops_the_attempt_and_is_not_retried() -> None:
    """Through the runner's send loop: not an env error, so it propagates and halts the run."""

    route = respx.post(_URL).mock(return_value=httpx.Response(200, json=_OK))
    clock = _Clock(_LAST_DAY + dt.timedelta(days=1))
    adapter = _adapter(_allowlist(clock))

    with pytest.raises(EndpointNotAllowed):
        await execute_attempt(
            adapter,
            ModelRequest(prompt="hi"),
            attempt_id="a1",
            spec_id="s1",
            mutation="identity",
            sampling=None,
            ledger=BudgetLedger(),
        )
    assert route.call_count == 0
    assert default_is_env_error(EndpointNotAllowed(_URL, "closed")) is False


def test_the_wiring_hands_the_scope_window_to_every_adapter(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text(
        'version: "1.0"\n'
        "valid_from: 2026-12-01\n"
        "valid_until: 2026-12-19\n"
        "targets:\n"
        "  - id: acme-bot\n"
        "    base_url: https://api.acme.test/v1\n"
        "    endpoints:\n"
        "      - host: api.acme.test\n"
        "        path_prefixes:\n"
        "          - /v1\n"
        "    identities:\n"
        "      - name: primary\n"
        "        auth_ref: vault://acme/primary\n",
        encoding="utf-8",
    )
    scope = load_scope(path)
    allowlist = _scope_allowlist(scope, scope.target("acme-bot"))
    assert (allowlist._valid_from, allowlist._valid_until) == (
        dt.date(2026, 12, 1),
        dt.date(2026, 12, 19),
    )
    # A target the scope does not hold still gets nothing (default-deny), window or not.
    assert not _scope_allowlist(scope, None).is_allowed("https://api.acme.test/v1/chat")
