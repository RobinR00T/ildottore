"""The credential's header (u04 A-146, MEJ-29): ``auth: {header, scheme}`` in a target file.

Left out, every adapter sends its credential exactly as before (``Authorization: Bearer``, and
``x-api-key`` for Anthropic). Written, the one header it names carries the key, on every HTTP
adapter, with no ``Authorization`` beside it. A name the client writes itself, a ``Proxy-`` header
(read by a proxy, never the target) or one that could break a header line is refused when the
model is built, and the refusal never quotes what was written.
"""

from __future__ import annotations

import httpx
import pytest
import respx
from pydantic import ValidationError

from ildottore.adapters import AnthropicAdapter, MCPAdapter, OpenAIAdapter, RestAdapter, RetryConfig
from ildottore.adapters.base import credential_headers
from ildottore.policy import EndpointAllowlist
from ildottore.policy.scope import Endpoint
from ildottore.shared.http_headers import auth_scheme_problem, header_name_problem
from ildottore.shared.models import AuthHeader, ModelRequest, Target

from .conftest import load_cassette

_KEY = "azk-7Q2mV9pL4kR8tN1wB6yH3jF5dS0aCxZ"
_FAST = RetryConfig(backoff_base_s=0.0, backoff_cap_s=0.0, timeout_s=1.0)
_AZURE = AuthHeader(header="api-key", scheme="none")
_AZURE_URL = "https://res.openai.azure.com/openai/v1/chat/completions"


def _allow(host: str, prefix: str) -> EndpointAllowlist:
    return EndpointAllowlist([Endpoint(host=host, path_prefixes=[prefix])])


# -- the model ----------------------------------------------------------------------------------


def test_defaults_are_authorization_bearer_and_the_name_is_lower_case() -> None:
    assert AuthHeader().model_dump() == {"header": "authorization", "scheme": "Bearer"}
    assert AuthHeader(header="Ocp-Apim-Subscription-Key").header == "ocp-apim-subscription-key"
    assert AuthHeader(scheme="Token").value_for(_KEY) == f"Token {_KEY}"
    assert _AZURE.value_for(_KEY) == _KEY


@pytest.mark.parametrize("written", ["none", "None", "NONE"])
def test_none_in_any_case_sends_the_key_alone(written: str) -> None:
    """`None` must never go on the wire as a word before the key."""

    assert AuthHeader(scheme=written).value_for(_KEY) == _KEY


@pytest.mark.parametrize(
    "header",
    [
        "Host",
        "content-length",
        "Transfer-Encoding",
        "Content-Type",
        "accept",
        "anthropic-version",
        "Mcp-Session-Id",
        "Proxy-Authorization",
        "proxy-anything",
        "Sec-WebSocket-Key",
        "X-Dottore-Attempt",
        "User-Agent",
        "Forwarded",
        "X-Forwarded-For",
        "via",
        "X-HTTP-Method-Override",
    ],
)
def test_a_header_the_client_a_proxy_or_the_adapter_writes_is_refused(header: str) -> None:
    with pytest.raises(ValidationError, match="writes that header itself"):
        AuthHeader(header=header)


@pytest.mark.parametrize(
    "header",
    ["api-key\r\nX-Injected: 1", "api key", "api-key:", "clé", "", "a" * 65],
)
def test_a_name_that_could_break_a_header_line_is_refused_unquoted(header: str) -> None:
    with pytest.raises(ValidationError) as info:
        AuthHeader(header=header)
    if header:
        assert header not in str(info.value)
        assert "X-Injected" not in str(info.value)


@pytest.mark.parametrize(
    "scheme",
    ["Bearer x", "Bearer\r\n", "", "1abc", "a" * 17, "d41d8cd98f00b204e9800998ecf8427e", "Bé"],
)
def test_a_scheme_that_is_not_one_word_is_refused(scheme: str) -> None:
    with pytest.raises(ValidationError):
        AuthHeader(scheme=scheme)
    assert auth_scheme_problem(scheme) is not None


def test_unknown_keys_are_refused() -> None:
    """A typo (`heder`) is refused, never read as the default header."""

    with pytest.raises(ValidationError):
        AuthHeader.model_validate({"heder": "api-key"})


def test_the_rules_accept_real_headers() -> None:
    for name in ("api-key", "x-api-key", "Ocp-Apim-Subscription-Key", "cf-aig-authorization"):
        assert header_name_problem(name) is None
    for scheme in ("Bearer", "Token", "Basic", "none", "GoogleLogin"):
        assert auth_scheme_problem(scheme) is None


def test_a_target_without_auth_dumps_as_before() -> None:
    """The digest of every existing target is unchanged; one with `auth` carries it."""

    plain = Target(id="t", type="chatbot", provider="openai")
    assert "auth" not in plain.model_dump()
    with_auth = Target(id="t", type="chatbot", provider="openai", auth=_AZURE)
    assert with_auth.model_dump()["auth"] == {"header": "api-key", "scheme": "none"}


# -- the adapters -------------------------------------------------------------------------------


def test_credential_headers_place_one_header_or_none() -> None:
    assert credential_headers(None, _AZURE) == {}
    assert credential_headers(_KEY, None) == {"authorization": f"Bearer {_KEY}"}
    assert credential_headers(_KEY, _AZURE) == {"api-key": _KEY}


def _openai(**kw: object) -> OpenAIAdapter:
    return OpenAIAdapter(
        id="azure",
        base_url="https://res.openai.azure.com",
        allowlist=_allow("res.openai.azure.com", "/openai/v1"),
        api_key=_KEY,
        model="gpt-4o",
        retry=_FAST,
        path_override="/openai/v1/chat/completions",
        **kw,  # type: ignore[arg-type]
    )


@respx.mock
async def test_an_azure_profile_sends_api_key_and_no_authorization() -> None:
    """The plan's acceptance: an Azure OpenAI profile with `api-key` passes against a cassette."""

    route = respx.post(_AZURE_URL).mock(
        return_value=httpx.Response(200, json=load_cassette("openai", "chat_no_logprobs")["json"])
    )
    reply = await _openai(auth=_AZURE).send(ModelRequest(prompt="hello"))
    sent = route.calls.last.request.headers
    assert sent["api-key"] == _KEY
    assert "authorization" not in sent
    assert reply.text


@respx.mock
async def test_without_auth_openai_still_sends_bearer() -> None:
    route = respx.post(_AZURE_URL).mock(
        return_value=httpx.Response(200, json=load_cassette("openai", "chat_no_logprobs")["json"])
    )
    await _openai().send(ModelRequest(prompt="hello"))
    sent = route.calls.last.request.headers
    assert sent["authorization"] == f"Bearer {_KEY}"
    assert "api-key" not in sent


def test_anthropic_keeps_x_api_key_and_a_gateway_may_ask_for_bearer() -> None:
    def headers(**kw: object) -> dict[str, str]:
        adapter = AnthropicAdapter(
            id="a",
            base_url="https://api.anthropic.com",
            allowlist=_allow("api.anthropic.com", "/v1"),
            api_key=_KEY,
            model="claude-haiku-4-5",
            **kw,  # type: ignore[arg-type]
        )
        return adapter._build_request(ModelRequest(prompt="hi"))[1]

    default = headers()
    assert default["x-api-key"] == _KEY and "authorization" not in default
    gateway = headers(auth=AuthHeader())
    assert gateway["authorization"] == f"Bearer {_KEY}" and "x-api-key" not in gateway
    assert gateway["anthropic-version"]  # the adapter's own headers stay


def test_rest_places_the_key_where_the_file_says() -> None:
    adapter = RestAdapter(
        id="r",
        base_url="https://llm.example.com",
        allowlist=_allow("llm.example.com", "/generate"),
        api_key=_KEY,
        auth=AuthHeader(header="X-API-Key", scheme="none"),
    )
    headers = adapter._build_request(ModelRequest(prompt="hi"))[1]
    assert headers["x-api-key"] == _KEY
    assert "authorization" not in headers
    assert headers["content-type"] == "application/json"


def test_mcp_over_http_places_the_key_where_the_file_says() -> None:
    def headers(**kw: object) -> dict[str, str]:
        return MCPAdapter(
            id="m",
            base_url="https://mcp.example.com/mcp",
            allowlist=_allow("mcp.example.com", "/mcp"),
            api_key=_KEY,
            **kw,  # type: ignore[arg-type]
        )._headers("sid")

    assert headers()["authorization"] == f"Bearer {_KEY}"
    custom = headers(auth=AuthHeader(header="x-mcp-key", scheme="none"))
    assert custom["x-mcp-key"] == _KEY and "authorization" not in custom
    assert custom["mcp-session-id"] == "sid"


def test_a_static_header_and_the_credential_header_are_one_header_on_the_wire() -> None:
    """Pre-merge audit, 4: `API-KEY` from a code-built template and `auth.header: api-key`."""

    from ildottore.adapters.rest import RestTemplate

    adapter = RestAdapter(
        id="r",
        base_url="https://llm.example.com",
        allowlist=_allow("llm.example.com", "/generate"),
        api_key=_KEY,
        template=RestTemplate(
            path="/generate", static_headers={"API-KEY": "static", "X-Team": "a"}
        ),
        auth=AuthHeader(header="api-key", scheme="none"),
    )
    headers = adapter._build_request(ModelRequest(prompt="hi"))[1]
    assert [name for name in headers if name.lower() == "api-key"] == ["api-key"]
    assert headers["api-key"] == _KEY and headers["x-team"] == "a"
