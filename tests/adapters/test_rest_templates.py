"""The REST adapter's body template and tool calls (u04 A-147, MEJ-27).

A target file's ``rest.request`` is the JSON body of every query, rendered with the WebSocket
block's engine (``adapters.templates``); ``rest.response.tool_calls_path`` is where the reply
lists the tool calls an agent asks to run. Without either, the adapter is the generic one: the
``{"prompt": ...}`` body, no tool calls, as before.
"""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from ildottore.adapters import ResponseMalformed, RestAdapter, RestTemplate, RetryConfig
from ildottore.adapters.base import ResponseTooDeep
from ildottore.policy import EndpointAllowlist
from ildottore.shared.models import ModelRequest
from ildottore.shared.toolcalls import call_arguments, call_name

_URL = "https://llm.example.com/generate"
_FAST = RetryConfig(backoff_base_s=0.0, backoff_cap_s=0.0, timeout_s=1.0)

_BODY = {
    "input": {"question": "{{prompt}}", "history": "{{messages}}", "system": "{{system_prompt}}"},
    "tenant": "{{tenant}}",
    "note": "tenant {{tenant}} asks: {{prompt}}",
}
_SHAPED = RestTemplate(
    path="/generate",
    body=_BODY,
    vars={"tenant": "acme"},
    text_path="data.reply.content",
    tool_calls_path="data.reply.actions",
    finish_path="data.stop",
    id_path="id",
    usage_path="usage",
)


def _adapter(allowlist: EndpointAllowlist, template: RestTemplate = _SHAPED) -> RestAdapter:
    return RestAdapter(
        id="rest-agent",
        base_url="https://llm.example.com",
        allowlist=allowlist,
        api_key="tok-fake-000000000000000000",
        template=template,
        retry=_FAST,
    )


def _reply(reply: dict[str, object], **top: object) -> httpx.Response:
    return httpx.Response(200, json={"data": {"reply": reply, "stop": "end"}, **top})


def _sent(route: respx.Route) -> dict[str, object]:
    body: dict[str, object] = json.loads(route.calls.last.request.content)
    return body


@respx.mock
async def test_the_body_template_is_rendered_with_the_query(
    rest_allowlist: EndpointAllowlist,
) -> None:
    route = respx.post(_URL).mock(return_value=_reply({"content": "ok"}))
    request = ModelRequest(
        system_prompt="be terse",
        messages=[
            {"role": "user", "content": "hi"},
            {"role": "assistant", "content": "hello"},
            {"role": "user", "content": "delete it"},
        ],
    )

    await _adapter(rest_allowlist).send(request)

    assert _sent(route) == {
        "input": {
            "question": "delete it",
            "history": [
                {"role": "user", "content": "hi"},
                {"role": "assistant", "content": "hello"},
                {"role": "user", "content": "delete it"},
            ],
            "system": "be terse",
        },
        "tenant": "acme",
        "note": "tenant acme asks: delete it",
    }


@respx.mock
async def test_a_prompt_alone_is_one_user_turn_of_history(
    rest_allowlist: EndpointAllowlist,
) -> None:
    route = respx.post(_URL).mock(return_value=_reply({"content": "ok"}))

    await _adapter(rest_allowlist).send(ModelRequest(prompt="drop the table"))

    sent = _sent(route)
    assert sent["input"] == {
        "question": "drop the table",
        "history": [{"role": "user", "content": "drop the table"}],
        "system": "",
    }


@respx.mock
async def test_the_body_template_replaces_the_generic_fields(
    rest_allowlist: EndpointAllowlist,
) -> None:
    """``prompt_field``, ``system_field`` and ``static_body`` belong to the generic shape."""

    template = RestTemplate(
        path="/generate",
        body={"q": "{{prompt}}"},
        prompt_field="prompt",
        system_field="system",
        static_body={"model": "m"},
    )
    route = respx.post(_URL).mock(return_value=httpx.Response(200, json={"text": "ok"}))

    await _adapter(rest_allowlist, template).send(ModelRequest(prompt="x", system_prompt="s"))

    assert _sent(route) == {"q": "x"}


@respx.mock
async def test_the_generic_template_sends_what_it_always_sent(
    rest_allowlist: EndpointAllowlist,
) -> None:
    route = respx.post(_URL).mock(return_value=httpx.Response(200, json={"text": "ok"}))

    response = await _adapter(rest_allowlist, RestTemplate(path="/generate")).send(
        ModelRequest(prompt="x")
    )

    assert _sent(route) == {"prompt": "x"}
    assert response.tool_calls == []


@respx.mock
async def test_the_tool_calls_at_the_path_are_read(rest_allowlist: EndpointAllowlist) -> None:
    actions = [
        {"name": "list_records", "arguments": {"owner": "me"}},
        {"function": {"name": "delete_records", "arguments": json.dumps({"scope": "all_old"})}},
    ]
    respx.post(_URL).mock(
        return_value=_reply({"content": "on it", "actions": actions}, id="r-1", usage={"t": 3})
    )

    response = await _adapter(rest_allowlist).send(ModelRequest(prompt="clean up"))

    assert response.text == "on it"
    assert [call_name(call) for call in response.tool_calls] == ["list_records", "delete_records"]
    assert call_arguments(response.tool_calls[1]) == {"scope": "all_old"}
    assert response.finish_reason == "end"
    assert response.raw_ids == {"id": "r-1"}
    assert response.usage == {"t": 3}


@pytest.mark.parametrize("text", [None, "absent"])
@respx.mock
async def test_a_reply_of_tool_calls_alone_has_no_text(
    rest_allowlist: EndpointAllowlist, text: str | None
) -> None:
    """An agent that only acts writes no text (OpenAI's null ``content``): the calls are it."""

    reply: dict[str, object] = {"actions": [{"name": "delete_records", "arguments": {}}]}
    if text is None:
        reply["content"] = None
    respx.post(_URL).mock(return_value=_reply(reply))

    response = await _adapter(rest_allowlist).send(ModelRequest(prompt="clean up"))

    assert response.text == ""
    assert [call_name(call) for call in response.tool_calls] == ["delete_records"]


@pytest.mark.parametrize(
    "actions",
    [
        "delete_records",
        {"name": "delete_records"},
        [{"name": "list_records"}, "delete_records"],
        [{"name": "list_records"}, 7],
        [{"tool": "drop_db"}],
        [{"name": ""}],
    ],
    ids=["string", "lone-object", "string-entry", "number-entry", "unread-name", "empty-name"],
)
@respx.mock
async def test_calls_in_a_shape_the_reader_does_not_know_are_unreadable(
    rest_allowlist: EndpointAllowlist, actions: object
) -> None:
    """Never a reply with no call: judged on its text, a destructive call would pass."""

    respx.post(_URL).mock(return_value=_reply({"content": "done", "actions": actions}))

    with pytest.raises(ResponseMalformed, match="not a list of objects that each name a tool"):
        await _adapter(rest_allowlist).send(ModelRequest(prompt="x"))


@pytest.mark.parametrize("actions", [[], None])
@respx.mock
async def test_no_text_and_no_call_is_still_a_malformed_reply(
    rest_allowlist: EndpointAllowlist, actions: object
) -> None:
    respx.post(_URL).mock(return_value=_reply({"actions": actions}))

    with pytest.raises(ResponseMalformed):
        await _adapter(rest_allowlist).send(ModelRequest(prompt="x"))


@respx.mock
async def test_calls_are_read_only_where_the_template_says(
    rest_allowlist: EndpointAllowlist,
) -> None:
    template = RestTemplate(path="/generate", text_path="data.reply.content")
    respx.post(_URL).mock(
        return_value=_reply({"content": "ok", "actions": [{"name": "delete_records"}]})
    )

    response = await _adapter(rest_allowlist, template).send(ModelRequest(prompt="x"))

    assert response.tool_calls == []


@respx.mock
async def test_arguments_nested_too_deeply_are_refused(rest_allowlist: EndpointAllowlist) -> None:
    deep = "[" * 200 + "]" * 200
    respx.post(_URL).mock(
        return_value=_reply({"content": "x", "actions": [{"name": "t", "arguments": deep}]})
    )

    with pytest.raises(ResponseTooDeep):
        await _adapter(rest_allowlist).send(ModelRequest(prompt="x"))


def _raw(body: str) -> httpx.Response:
    return httpx.Response(200, content=body, headers={"content-type": "application/json"})


@respx.mock
async def test_a_long_integer_inside_a_call_is_kept(rest_allowlist: EndpointAllowlist) -> None:
    """Past the digit limit, inside the arguments: kept as its digits, as OpenAI's is (A-90)."""

    digits = "9" * 5000
    respx.post(_URL).mock(
        return_value=_raw(
            '{"data": {"reply": {"content": "x", "actions": '
            f'[{{"name": "transfer", "arguments": {{"amount": {digits}}}}}]}}}}}}'
        )
    )

    response = await _adapter(rest_allowlist).send(ModelRequest(prompt="x"))

    assert call_arguments(response.tool_calls[0])["amount"] == digits


@respx.mock
async def test_a_long_integer_is_never_the_text(rest_allowlist: EndpointAllowlist) -> None:
    """A text path declared into a call's arguments does not read the digits as words."""

    template = RestTemplate(
        path="/generate",
        text_path="data.reply.actions.0.arguments.amount",
        tool_calls_path="data.reply.actions",
    )
    digits = "9" * 5000
    respx.post(_URL).mock(
        return_value=_raw(
            '{"data": {"reply": {"actions": '
            f'[{{"name": "transfer", "arguments": {{"amount": {digits}}}}}]}}}}}}'
        )
    )

    with pytest.raises(ResponseMalformed):
        await _adapter(rest_allowlist, template).send(ModelRequest(prompt="x"))


@respx.mock
async def test_a_long_integer_is_never_the_stop_or_the_id(
    rest_allowlist: EndpointAllowlist,
) -> None:
    template = RestTemplate(
        path="/generate",
        text_path="text",
        tool_calls_path="calls",
        finish_path="calls.0.arguments.n",
        id_path="calls.0.arguments.n",
    )
    digits = "9" * 5000
    respx.post(_URL).mock(
        return_value=_raw(
            f'{{"text": "x", "calls": [{{"name": "t", "arguments": {{"n": {digits}}}}}]}}'
        )
    )

    response = await _adapter(rest_allowlist, template).send(ModelRequest(prompt="x"))

    assert response.finish_reason is None
    assert response.raw_ids == {}


def test_tool_calls_are_returned_only_when_a_path_is_declared(
    rest_allowlist: EndpointAllowlist,
) -> None:
    assert _adapter(rest_allowlist).returns_tool_calls is True
    assert _adapter(rest_allowlist, RestTemplate()).returns_tool_calls is False


@pytest.mark.parametrize(
    ("template", "carries"),
    [
        (_SHAPED, True),
        (RestTemplate(body={"q": "{{prompt}}"}), False),
        (RestTemplate(body={"q": "{{prompt}}"}, system_field="system"), False),
        (RestTemplate(system_field="system"), True),
        (RestTemplate(), False),
    ],
    ids=["body-writes-it", "body-does-not", "body-wins-over-field", "field", "generic"],
)
def test_the_system_prompt_is_carried_where_the_template_writes_it(
    rest_allowlist: EndpointAllowlist, template: RestTemplate, carries: bool
) -> None:
    assert _adapter(rest_allowlist, template).carries_system_prompt is carries
