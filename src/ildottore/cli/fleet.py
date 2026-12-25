"""Fleet config: declare the whole set of LLM targets to validate in one file.

A single ``fleet.yaml`` lists every model/endpoint an operator wants Il Dottore to scan
(hosted APIs by key, a local model, a raw URL, or an MCP server) and expands into the
files the engine already consumes: the authorization ``scope.yaml`` (the non-bypassable
allowlist) plus one ``target.yaml`` per target. Keys are **never** written here: each entry
references an environment variable (``api_key_env``), resolved only at send time (S6).

Shape::

    version: "1"
    targets:
      - id: openai-gpt4o
        provider: openai                 # inferred from the endpoint host if omitted
        endpoint: https://api.openai.com/v1/chat/completions
        model: gpt-4o
        api_key_env: OPENAI_API_KEY
      - id: anthropic-haiku
        endpoint: https://api.anthropic.com/v1/messages
        model: claude-haiku-4-5
        api_key_env: ANTHROPIC_API_KEY
      - id: local-ollama                 # no key needed
        endpoint: http://localhost:11434/v1/chat/completions
        model: llama3.2:1b
      - id: my-app                       # a raw URL (generic REST adapter)
        provider: rest
        endpoint: https://my-app.example.com/chat
      - id: my-mcp                       # a Model Context Protocol server (read-only discovery)
        kind: mcp
        endpoint: http://localhost:3000/mcp
    judge:                               # optional: the LLM-as-judge for semantic_judge
      id: local-judge
      endpoint: http://localhost:11434/v1/chat/completions
      model: llama3.2:3b

The judge is declared here, not only in a ``--judge`` file, because this file is the
authorization record the generated scope is built from. A judge file that authorized itself
could name any host and any environment variable, and the scanner would read that credential
and send it there with the targets' replies (audit SEC-04, 2026-10-03).

``kind: mcp`` routes to the read-only :class:`~ildottore.adapters.mcp.MCPAdapter`, which
inspects the server's advertised tool / resource / prompt metadata (it never calls a tool).
Point the ``mcp`` suite at such a target for the metadata-poisoning checks.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Literal
from urllib.parse import SplitResult, unquote_plus, urlsplit

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from ildottore import safe_yaml
from ildottore.cli.key_shape import key_shape, names_a_credential
from ildottore.cli.wiring import TARGET_PROVIDERS, shown_auth_ref
from ildottore.policy.scope import SCOPE_VERSION
from ildottore.shared.config_errors import (
    quoted,
    shown_endpoint,
    validation_problems,
    yaml_problem,
)
from ildottore.shared.credential_refs import ENV_NAME_RULE, NO_CREDENTIAL_NAME, is_env_name
from ildottore.shared.files import MAX_FILE_BYTES, read_text_capped
from ildottore.shared.models import AuthHeader, Capabilities, Target

__all__ = [
    "FleetConfig",
    "FleetJudge",
    "FleetTarget",
    "MaterializedFleet",
    "infer_provider",
    "load_fleet",
    "materialize_fleet",
    "profile_documents",
]


def _variable_name(value: str | None) -> str | None:
    """``api_key_env`` names an environment variable, or the entry has none (u12 A-82, M8).

    A key pasted there was written into the scope and the target file as ``env://<the key>``,
    exit 0. Never quoted: pydantic's line carries this message and the field, not the input.
    """

    if value is not None and not is_env_name(value):
        raise ValueError(
            f"is not an environment variable's name ({ENV_NAME_RULE}; the value is not shown): "
            "write the variable's name (api_key_env: OPENAI_API_KEY), never the key"
        )
    return value


def _known_provider(value: str | None) -> str | None:
    """``provider`` is one a target file may give, or left out to be inferred (u12 A-82, M5).

    The target file ``fleet`` writes carries it as written, and ``run`` refuses an unknown one;
    refused here, nothing is written. ``websocket`` passes, to the refusal of OD-37 that says why.
    """

    if value is not None and value.strip().lower() not in TARGET_PROVIDERS:
        raise ValueError(
            f"is not a provider this tool has; expected one of {', '.join(TARGET_PROVIDERS)}, or "
            "leave it out to infer it from the endpoint"
        )
    return value


#: Why a credential in the URL is refused, for every refusal below.
_ON_DISK = (
    "which fleet would copy into scope.yaml and the target file; drop it and name the "
    "credential's environment variable with api_key_env"
)


def _parameter_credential(piece: str) -> str | None:
    """What of one ``name=value`` parameter (or a bare component) carries a credential, or None.

    A parameter name is not a secret and is printed as written (``'X-Amz-Credential'``,
    ``'%2561pi_key'``); a value never is, and neither is a bare component, which is its own value.
    """

    name, has_value, value = piece.partition("=")
    # A credential's name first: it is a word of the list, printed as written, and one of them
    # (`X-Amz-Credential`) is high in entropy.
    if has_value and names_a_credential(name):
        return f"the parameter {quoted(name)}"
    shape = key_shape(unquote_plus(name))
    if shape is not None:
        # A key put where a name belongs (`?<key>=1`, `#<key>=x`, `;<key>=x`) is a value, never
        # quoted; the round-2 rework refused it only with no `=` (round-3 audit of A-82).
        return f"a {'parameter name' if has_value else 'component'} shaped like a key ({shape})"
    if not has_value:
        return None
    shape = key_shape(unquote_plus(value))
    return f"the parameter {quoted(name)}, whose value is {shape}" if shape else None


def _component_credential(component: str) -> str | None:
    """What of a query string or a fragment carries a credential, said without its value."""

    for piece in re.split(r"[&;]", component):
        found = _parameter_credential(piece) if piece else None
        if found is not None:
            return found
    return None


def _path_credential(path: str) -> str | None:
    """What of a URL's path carries a credential: a segment shaped like a key
    (``/key/<key>/v1``) or a path parameter (``/v1;token=<key>``), never quoted."""

    for segment in path.split("/"):
        text, *parameters = segment.split(";")
        shape = key_shape(unquote_plus(text)) if text else None
        if shape is not None:
            return f"a path segment shaped like a key ({shape})"
        for parameter in parameters:
            found = _parameter_credential(parameter) if parameter else None
            if found is not None:
                return f"a path parameter: {found}"
    return None


def _endpoint_holds_no_credential(value: str) -> str:
    """An endpoint ``fleet`` can split, with no credential in it (u12 A-82, M8; pre-merge audits
    of A-82, MEDIUM 3 and round-2 LOWs 2, 3 and 5).

    Each of these was copied into ``base_url`` in ``scope.yaml`` and into the target file, a
    credential on disk twice: ``https://user:<password>@host/...``; a path segment or a path
    parameter shaped like a key, or a parameter named like a credential (``/key/<key>/v1``,
    ``;token=<key>``); a query or fragment that carries one (``?api_key=<key>``,
    ``?accessToken=...``, or a value shaped like a key); and a URL ``urlsplit`` reads with no
    host, ``https:/ops:<key>@host/...`` or ``https:\\ops:<key>@...``, which the scope's host was
    then built from. What a legitimate endpoint carries is kept: Azure OpenAI's
    ``?api-version=2024-02-01``, a tenant's UUID, a trace or request id in hexadecimal, an email,
    and names that only end like a credential's (``sort_key``, ``session``, ``max_token``). Nothing
    of a value is printed (``cli.key_shape``).
    """

    try:
        parts = urlsplit(value.strip())
        host = parts.hostname
    except ValueError as exc:
        raise ValueError("is not a URL that can be read (its host)") from exc
    if not parts.netloc or not host:
        raise ValueError(
            "has no host after its scheme (write scheme://host/path); a URL that cannot be split "
            "into its host and path is refused rather than copied into scope.yaml"
        )
    if "@" in parts.netloc:
        raise ValueError(
            f"carries a user name or password before its host (user:password@host), {_ON_DISK}"
        )
    found = _path_credential(parts.path)
    if found is not None:
        raise ValueError(f"carries a credential in its path ({found}), {_ON_DISK}")
    for where, component in (("query string", parts.query), ("fragment", parts.fragment)):
        found = _component_credential(component)
        if found is not None:
            raise ValueError(f"carries a credential in its {where} ({found}), {_ON_DISK}")
    return value


class FleetTarget(BaseModel):
    """One target in the fleet (a model endpoint, a URL, or an MCP server)."""

    model_config = ConfigDict(extra="forbid")

    # A safe id: letters/digits/_-. only, so it never injects YAML into the generated scope
    # nor escapes the target-<id>.yaml filename (audit M1/M2).
    id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    endpoint: str = Field(min_length=1)
    kind: Literal["llm", "mcp"] = "llm"
    provider: str | None = None  # openai | anthropic | rest; inferred from endpoint if None
    model: str | None = None
    api_key_env: str | None = None  # env var NAME (never the key value)
    # The target file's own model, so a key it does not know is refused here, before anything is
    # written: as `dict[str, bool]` any text key was copied into the target file (A-50).
    capabilities: Capabilities = Field(default_factory=Capabilities)
    # Where the key goes on the wire (u04 A-146): copied to the target file's `auth:` block.
    auth: AuthHeader | None = None

    _api_key_env_is_a_name = field_validator("api_key_env")(_variable_name)
    _endpoint_holds_no_credential = field_validator("endpoint")(_endpoint_holds_no_credential)
    _provider_is_known = field_validator("provider")(_known_provider)

    @model_validator(mode="after")
    def _mcp_is_the_kind(self) -> FleetTarget:
        """``mcp`` is not declared: ``kind: mcp`` makes an MCP server (OD-44).

        The target file's loader sets ``capabilities.mcp`` from ``provider: mcp`` and refuses it
        declared on a live target of another provider, so ``fleet`` refuses it here, before it
        writes a file that ``run`` would refuse (as A-50 does for an unknown key).
        """

        if "mcp" in self.capabilities.model_fields_set:
            raise ValueError("capabilities.mcp is not declared: write kind: mcp for an MCP server")
        # The target file's loader refuses `auth` with no credential to carry (u04 A-146).
        if self.auth is not None and not self.api_key_env:
            raise ValueError("auth names where a key goes; set api_key_env too")
        # Nor `mcp_pins` (u04 A-101): the target file's `mcp.pins` sets it, and a fleet entry has
        # no pins to write, so the file would be refused by `run`.
        if "mcp_pins" in self.capabilities.model_fields_set:
            raise ValueError(
                "capabilities.mcp_pins is not declared: pin the catalogue under mcp.pins in the "
                "target file"
            )
        # Nor `websocket_origin` (u04 A-133): the provider `websocket` sets it.
        if "websocket_origin" in self.capabilities.model_fields_set:
            raise ValueError(
                "capabilities.websocket_origin is not declared: the provider websocket sets it"
            )
        return self


class FleetJudge(BaseModel):
    """The LLM-as-judge, declared in the fleet file so that file stays the one authorization.

    ``fleet`` writes it to ``judge.yaml`` next to the targets and authorizes it in the scope.
    A ``--judge`` file is still accepted, but only when it names this same id, endpoint and
    credential: the scope entry is built from this declaration, never from the file.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(
        default="judge", min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
    )
    endpoint: str = Field(min_length=1)
    provider: str | None = None  # inferred from the endpoint if None, as for a target
    model: str | None = None
    api_key_env: str | None = None  # env var NAME (never the key value)
    # Where the judge's key goes on the wire (u04 A-146), as a target's.
    auth: AuthHeader | None = None

    _api_key_env_is_a_name = field_validator("api_key_env")(_variable_name)
    _endpoint_holds_no_credential = field_validator("endpoint")(_endpoint_holds_no_credential)
    _provider_is_known = field_validator("provider")(_known_provider)


class FleetConfig(BaseModel):
    """The whole fleet an operator wants to validate."""

    model_config = ConfigDict(extra="forbid")

    version: str = "1"
    targets: list[FleetTarget] = Field(min_length=1)
    judge: FleetJudge | None = None

    @field_validator("version")
    @classmethod
    def _version_is_one(cls, value: str) -> str:
        """``1`` or ``1.<minor>``: any text was a version (u12 A-82, CLI audit L7)."""

        if not SCOPE_VERSION.fullmatch(value):
            raise ValueError(
                'this build reads fleet version 1: write version: "1" ("1.<minor>" is read too)'
            )
        return value


class MaterializedFleet(BaseModel):
    """Result of expanding a fleet into engine files."""

    model_config = ConfigDict(extra="forbid")

    scope_path: Path
    target_paths: list[Path] = Field(default_factory=list)
    judge_path: Path | None = None  # judge.yaml, written when the fleet declares a judge
    skipped: list[tuple[str, str]] = Field(default_factory=list)  # (target id, reason)


def _split(endpoint: str) -> SplitResult:
    """``urlsplit`` of the endpoint as a run reads it (stripped), refused quoted up to 300
    characters.

    urllib refuses a host it cannot read (a bracket, a host NFKC turns into a path) with no
    file named, and quoted the whole endpoint for some (pre-merge audit of A-51). Read raw, a
    leading U+00A0 hid the host here and the generated target failed later (delta audit).
    """

    try:
        return urlsplit(endpoint.strip())
    except ValueError as exc:
        raise ValueError(
            f"endpoint {shown_endpoint(endpoint)} is not a URL that can be read"
        ) from exc


def infer_provider(endpoint: str) -> str:
    """Infer the provider (openai | anthropic | rest) from the endpoint.

    The path is the strongest signal: any ``…/chat/completions`` endpoint is OpenAI-compatible
    (OpenAI itself, but also Ollama, vLLM, LM Studio, LiteLLM, …), and ``…/messages`` is the
    Anthropic Messages API. Host names are the fallback. Anything else is the generic REST
    adapter (whose template the operator tunes for a bespoke endpoint)."""

    parts = _split(endpoint)
    host = (parts.hostname or "").lower()
    path = (parts.path or "").lower()
    if path.endswith("/chat/completions"):
        return "openai"
    if path.endswith("/messages") or "anthropic" in host:
        return "anthropic"
    if "openai" in host:
        return "openai"
    return "rest"


def load_fleet(path: str | Path) -> FleetConfig:
    """Parse + validate a ``fleet.yaml`` (no code execution, no network)."""

    # Neither error quotes the file: an `api_key: <key>` written where `api_key_env` belongs
    # was echoed back by pydantic, and a YAML error escaped as a traceback with exit 1, the code
    # for "findings below the threshold" (fifth audit of the residuals).
    try:
        raw = safe_yaml.safe_load(read_text_capped(path))
    except yaml.YAMLError as exc:
        raise ValueError(f"fleet file {path} is not valid YAML: {yaml_problem(exc)}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"fleet file {path} must be a mapping at top level")
    try:
        return FleetConfig.model_validate(raw)
    except ValidationError as exc:
        raise FleetFileError(
            f"fleet file {path} failed validation: {validation_problems(exc)}",
            kept_names=_credential_names(raw),
        ) from exc


class FleetFileError(ValueError):
    """A fleet file refused, with the parameter names its refusal may quote (u12 A-82).

    A parameter name is not a secret, and the refusal names the one that carries a credential
    (``'X-Amz-Credential'``), which the CLI's entropy rule masked: ``kept_names`` are the names
    the CLI prints as written, as it prints a spec file's name (round-2 audit of A-82, LOW 5).
    """

    def __init__(self, message: str, *, kept_names: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.kept_names = kept_names


def _credential_names(raw: dict[object, object]) -> tuple[str, ...]:
    """The parameter names in the fleet's endpoints that name a credential, as written."""

    endpoints: list[object] = []
    targets = raw.get("targets")
    if isinstance(targets, list):
        endpoints += [t.get("endpoint") for t in targets if isinstance(t, dict)]
    judge = raw.get("judge")
    if isinstance(judge, dict):
        endpoints.append(judge.get("endpoint"))
    names: set[str] = set()
    for endpoint in endpoints:
        if not isinstance(endpoint, str):
            continue
        try:
            parts = urlsplit(endpoint.strip())
        except ValueError:
            continue
        pieces = re.split(r"[&;]", parts.query) + re.split(r"[&;]", parts.fragment)
        pieces += [p for segment in parts.path.split("/") for p in segment.split(";")[1:]]
        names.update(
            name
            for name, has_value, _ in (piece.partition("=") for piece in pieces)
            if has_value and names_a_credential(name)
        )
    return tuple(sorted(names))


#: The allowlist's own defaults (``policy.allowlist``): ``wss`` as ``https`` and ``ws`` as
#: ``http``, since the WebSocket adapter made both authorizable. Without them a ``wss://`` entry
#: wrote a bare host, which authorizes every port on it (pre-merge audit of PR #87).
_DEFAULT_PORTS = {"https": 443, "http": 80, "wss": 443, "ws": 80}


def _scope_endpoint(endpoint: str) -> tuple[str, str]:
    """Return (host, path) for the scope allowlist, with the host pinned to its port.

    The generated scope used to write the bare host name, which the allowlist reads as "any
    port", so a fleet entry for ``localhost:11434`` also authorized ``localhost:2375`` and every
    other port on that machine (audit SEC-13). The port is the URL's own, or the scheme's
    default; an IPv6 literal is bracketed so the allowlist can split it. Schemes with no default
    port (the offline ``mock://``) keep the bare host.
    """

    parts = _split(endpoint)
    path = parts.path or "/"
    host = parts.hostname
    if not host:
        return endpoint, path
    try:
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme.lower())
    except ValueError as exc:
        raise ValueError(f"endpoint {shown_endpoint(endpoint)} has an invalid port") from exc
    shown = f"[{host}]" if ":" in host else host
    return (f"{shown}:{port}" if port else shown), path


#: The schemes a written profile names its key with: the environment (``fleet``'s), or this
#: computer's own store (``secret://``, the web console's ``--key-store secret``, u12 A-145).
KeyScheme = Literal["env", "secret"]


def _auth_ref(name: str | None, scheme: KeyScheme) -> str | None:
    """How a written profile names ``name``'s key; ``NONE`` is no key in every scheme
    (``env://NONE``, which no environment defines), never a ``secret://NONE`` to look up."""

    if not name:
        return None
    return f"env://{name}" if name == NO_CREDENTIAL_NAME else f"{scheme}://{name}"


def _scope_entry(
    target_id: str, endpoint: str, api_key_env: str | None, scheme: KeyScheme = "env"
) -> dict[str, object]:
    """One scope target: its endpoint pinned to host, port and path, and its one credential.

    ``identities`` is required (min 1) and is also the credential allowlist: an entry's own
    ``auth_ref`` must be declared here or resolving it is refused. A keyless entry gets
    ``env://NONE``, a placeholder no environment defines.
    """

    host, path = _scope_endpoint(endpoint)
    auth = _auth_ref(api_key_env, scheme) or "env://NONE"
    return {
        "id": target_id,
        "base_url": endpoint,
        "endpoints": [{"host": host, "path_prefixes": [path]}],
        "identities": [{"name": "default", "auth_ref": auth}],
    }


def _target_doc(entry: FleetTarget, scheme: KeyScheme = "env") -> dict[str, object]:
    """Build a ``target.yaml`` document for a fleet entry (serialized via safe_dump).

    An ``mcp`` entry becomes an ``api`` target routed to the read-only MCP adapter
    (provider ``mcp``, ``tools`` capability true, a server is a tool provider); an
    ``llm``/URL entry keeps its inferred chat provider.
    """

    is_mcp = entry.kind == "mcp"
    provider = entry.provider or ("mcp" if is_mcp else infer_provider(entry.endpoint))
    doc: dict[str, object] = {
        "id": entry.id,
        "type": "api" if is_mcp else "chatbot",
        "provider": provider,
        "endpoint": entry.endpoint,
        # Only the keys the entry wrote override these two, as when the map was a plain dict,
        # now in the model's field order rather than the order written.
        "capabilities": {
            "tools": is_mcp,
            "rag": False,
            **entry.capabilities.model_dump(exclude_unset=True),
        },
    }
    if entry.model:
        doc["model"] = entry.model
    auth_ref = _auth_ref(entry.api_key_env, scheme)
    if auth_ref:
        doc["auth_ref"] = auth_ref
    if entry.auth is not None:
        doc["auth"] = entry.auth.model_dump()
    return doc


def _judge_doc(judge: FleetJudge) -> dict[str, object]:
    """Build ``judge.yaml`` from the fleet's declaration (serialized via safe_dump).

    A judge is a model, sampled at temperature 0 so its verdict on the same reply is stable. The
    judge sets that temperature itself (0, then 0.5 on its consistency pass) and ``top_p`` 1.0,
    so the block's temperature applies when the file is scanned as a target; a ``max_tokens`` or
    ``seed`` added to it reaches the judge too (OD-39, u12 A-66).
    """

    doc: dict[str, object] = {
        "id": judge.id,
        "type": "model",
        "provider": judge.provider or infer_provider(judge.endpoint),
        "endpoint": judge.endpoint,
        "capabilities": {"tools": False, "rag": False},
        "sampling_defaults": {"temperature": 0.0},
    }
    if judge.model:
        doc["model"] = judge.model
    if judge.api_key_env:
        doc["auth_ref"] = f"env://{judge.api_key_env}"
    if judge.auth is not None:
        doc["auth"] = judge.auth.model_dump()
    return doc


def _check_judge(config: FleetConfig, judge: Target | None) -> None:
    """Refuse a ``--judge`` file the fleet does not declare, or one that differs from it.

    The judge used to be authorized from the ``--judge`` file itself: its host went into the
    generated scope and so did its ``auth_ref``. A judge file naming another host and
    ``env://ANY_VARIABLE`` therefore made the scanner read that variable and send it, with the
    targets' replies, to a host no authorization record listed, the very thing the scope's
    credential allowlist exists to prevent (audit SEC-04). The same file passed to ``run`` with
    a scope that did not list the judge was refused.
    """

    declared = config.judge
    # Every refusal that names the judge's id says when it is the default, which the fleet file
    # never wrote; the two below also locate the judge and the target as validation errors do
    # (`targets.1.id`, counted from 0), since the CLI may mask an id.
    unnamed = declared is not None and "id" not in declared.model_fields_set
    note = "the default of a judge: block that names no id" if unnamed else ""
    if declared is not None:
        judge_id = quoted(declared.id) + (f" ({note})" if note else "")
        for index, target in enumerate(config.targets):
            target_id = quoted(target.id)
            # The generated scope holds the judge beside the targets, and an id spelled as a
            # target's only up to case got an entry of its own: two ids that differ only by
            # case, in the record that authorizes both (A-56, OD-33).
            if target.id != declared.id and target.id.casefold() == declared.id.casefold():
                raise ValueError(
                    f"the fleet's judge.id {judge_id} and targets.{index}.id {target_id} differ "
                    "only by case; spell the judge's id as the target's if the judge is that "
                    "target, or give it an id that differs in more than case"
                )
            if target.id == declared.id and (
                target.endpoint != declared.endpoint or target.api_key_env != declared.api_key_env
            ):
                raise ValueError(
                    f"the fleet's judge.id {judge_id} is targets.{index}.id, a target with a "
                    "different endpoint or credential; give the judge its own id"
                )
    if judge is None:
        return
    if declared is None:
        raise ValueError(
            f"--judge names {quoted(judge.id)}, which the fleet file does not declare. Add a "
            "`judge:` block to the fleet file with its id, endpoint and api_key_env: the fleet "
            "file is the authorization record, and a judge file cannot authorize itself"
        )
    expected_auth = f"env://{declared.api_key_env}" if declared.api_key_env else None
    mismatches = [
        f"{name} {_shown(name, got)} (the fleet declares {_shown(name, want)}{also})"
        for name, got, want, also in (
            ("id", judge.id, declared.id, f", {note}" if note else ""),
            ("endpoint", judge.endpoint, declared.endpoint, ""),
            ("auth_ref", judge.auth_ref, expected_auth, ""),
        )
        if got != want
    ]
    if mismatches:
        raise ValueError("--judge does not match the fleet's judge: " + "; ".join(mismatches))


#: Where a refused WebSocket target is pointed: the hand-written target and its scope entry.
_WEBSOCKET_BY_HAND = (
    "a fleet entry cannot carry that block (OD-37). Write that target file by hand "
    "(examples/target.websocket.yaml, docs/MANUAL.md §4.2), authorize it in a scope of its own "
    "(examples/scope.websocket.yaml) and scan it with dottore run"
)

#: Where a refused WebSocket judge is pointed: a judge is passed with --judge, and the fleet's
#: block still authorizes it, so the hand-written file has to match the block.
_WEBSOCKET_JUDGE_BY_HAND = (
    "a judge: block cannot carry that block (OD-37). Write the judge's target file by hand "
    "(examples/target.websocket.yaml, docs/MANUAL.md §4.2) and pass it to dottore fleet with "
    "--judge; keep this block, which authorizes it, with the same id, endpoint and api_key_env"
)


def _websocket_problem(
    where: str, entry_id: str, endpoint: str, provider: str | None, *, advice: str
) -> str:
    """Why ``fleet`` cannot write this entry, or ``""``: a WebSocket target it would misdeclare.

    A fleet entry has no ``websocket:`` block, so a ``ws://`` or ``wss://`` endpoint was written
    as ``provider: rest`` (inferred from its path), and ``provider: websocket`` with no block;
    ``run`` refuses both files (PR #87). The scheme is read as ``run`` reads it, stripped and
    case-folded. Decided 2026-10-11 under the owner's delegation, revisable (OD-37).
    """

    if (provider or "").strip().lower() == "websocket":
        return (
            f"{where}.provider of {quoted(entry_id)} is websocket, whose websocket: block "
            f"declares the wire shape; {advice}"
        )
    scheme = _split(endpoint).scheme.lower()
    if scheme in ("ws", "wss"):
        return (
            f"{where}.endpoint of {quoted(entry_id)} is a {scheme}:// URL, which only a provider "
            f"websocket target dials, with a websocket: block declaring its wire shape; {advice}"
        )
    return ""


def _refuse_websocket(config: FleetConfig, judge_file: Target | None = None) -> bool:
    """Refuse a target or a judge the fleet would write as a file ``run`` refuses (OD-37).

    Returns whether the ``judge:`` block declares a WebSocket judge, which is allowed only with
    a ``--judge`` file: that file is what the run reads (checked by ``load_target`` and held to
    the block by :func:`_check_judge`), so a hand-written WebSocket judge keeps working, as it
    did on 6d5f7ae, and the block is then not written as ``judge.yaml`` (pre-merge audit of
    be3f2e71).
    """

    for index, target in enumerate(config.targets):
        problem = _websocket_problem(
            f"targets.{index}",
            target.id,
            target.endpoint,
            target.provider,
            advice=_WEBSOCKET_BY_HAND,
        )
        if problem:
            raise ValueError(problem)
    judge = config.judge
    if judge is None:
        return False
    problem = _websocket_problem(
        "judge", judge.id, judge.endpoint, judge.provider, advice=_WEBSOCKET_JUDGE_BY_HAND
    )
    if problem and judge_file is None:
        raise ValueError(problem)
    return bool(problem)


def _shown(field: str, value: str | None) -> str:
    """A judge field as an error may quote it: an ``auth_ref`` literal never (it is a key).

    Anything else is quoted up to 300 characters, an endpoint without what precedes its last
    ``@`` (clause A-51).
    """

    if field == "auth_ref" and value is not None:
        return shown_auth_ref(value)
    if field == "endpoint" and value is not None:
        return shown_endpoint(value)
    return quoted(value)


def _rendered(doc: dict[str, object]) -> bytes:
    """A generated file's bytes, measured and written as they are (LF line ends everywhere)."""

    return yaml.safe_dump(doc, sort_keys=False).encode("utf-8")


def _scope_doc(config: FleetConfig) -> dict[str, object]:
    """Build the authorization ``scope.yaml`` document (serialized via safe_dump)."""

    targets = [_scope_entry(e.id, e.endpoint, e.api_key_env) for e in config.targets]
    judge = config.judge
    if judge is not None and judge.id not in {e.id for e in config.targets}:
        targets.append(_scope_entry(judge.id, judge.endpoint, judge.api_key_env))
    return {"version": "1.0", "targets": targets}


def profile_documents(entry: FleetTarget, *, scheme: KeyScheme = "env") -> tuple[bytes, bytes]:
    """The target file and the scope file of one entry, as ``fleet`` writes them (u12 A-137).

    The web console's setup page writes a target profile and its scope profile from a form; it
    builds them here so a profile written there is the one ``fleet`` would write for the same
    entry, every check of :class:`FleetTarget` included. ``scheme`` ``secret`` names the key as
    ``secret://NAME`` in both files (u12 A-145), so a profile shared by a team reads each
    analyst's own key.
    """

    scope: dict[str, object] = {
        "version": "1.0",
        "targets": [_scope_entry(entry.id, entry.endpoint, entry.api_key_env, scheme)],
    }
    return _rendered(_target_doc(entry, scheme)), _rendered(scope)


def _documents(
    config: FleetConfig, *, judge_doc: bool = True
) -> Iterator[tuple[str, dict[str, object]]]:
    """Each file :func:`materialize_fleet` writes, by name, built only when it is reached.

    ``judge_doc`` false leaves out ``judge.yaml``: a WebSocket judge block given with a
    ``--judge`` file would be written as a file ``run`` refuses (OD-37).
    """

    yield "scope.yaml", _scope_doc(config)
    for entry in config.targets:  # the id is charset-validated (a safe file name)
        yield f"target-{entry.id}.yaml", _target_doc(entry)
    if config.judge is not None and judge_doc:
        yield "judge.yaml", _judge_doc(config.judge)


def materialize_fleet(
    config: FleetConfig, out_dir: str | Path, *, judge: Target | None = None
) -> MaterializedFleet:
    """Expand ``config`` into a ``scope.yaml`` + one ``target.yaml`` per target.

    Both ``llm`` and ``mcp`` entries are scannable: an ``mcp`` entry routes to the read-only
    MCP adapter (discovery of the server's advertised tool metadata). ``skipped`` is retained
    for forward-compatibility with kinds that have no adapter yet (none today). A fleet with
    **no** targets raises rather than writing an empty (min_length) scope.

    A judge declared in the fleet file is authorized in the generated scope and written to
    ``judge.yaml``, so the LLM-as-judge is not silently denied. ``judge`` (a ``--judge`` file,
    when one is given) must match that declaration, or this raises (see :func:`_check_judge`).
    """

    out = Path(out_dir)

    # Ids are compared case-folded, on every file system. Each id names a file, and on a
    # case-insensitive one (the macOS and Windows default) `target-Prod.yaml` and
    # `target-prod.yaml` are one file: the second entry overwrote the first, the command
    # listed both and exited 0, and the `dottore run` it printed refused "two target files
    # declare the id 'prod'" (delta audit of PR #76). Refusing everywhere keeps a fleet file's
    # meaning the same wherever it is expanded (A-56, OD-33).
    # Both refusals locate the two entries as validation errors do (`targets.2.id`, counted
    # from 0): the CLI masks an id its redactor reads as high entropy
    # (`Meta-Llama-3-70B-Instruct`), file names included, and the locations survive.
    seen: dict[str, tuple[int, str]] = {}
    for index, target in enumerate(config.targets):
        first = seen.get(target.id.casefold())
        if first is None:
            seen[target.id.casefold()] = (index, target.id)
            continue
        first_index, first_id = first
        shown_first, shown = quoted(first_id), quoted(target.id)
        if first_id == target.id:
            raise ValueError(
                f"duplicate target id {shown} in fleet "
                f"(targets.{first_index}.id and targets.{index}.id)"
            )
        raise ValueError(
            f"the fleet's targets.{first_index}.id {shown_first} and targets.{index}.id {shown} "
            f"differ only by case, so target-{first_id}.yaml and target-{target.id}.yaml are "
            "one file on a case-insensitive file system (the macOS and Windows default); give "
            "each target an id that differs in more than case"
        )

    # A WebSocket target's wire shape is declared by hand: written from a fleet entry, its file
    # was one `run` refuses (OD-37). A WebSocket judge is taken from its --judge file instead.
    judge_by_hand = _refuse_websocket(config, judge)
    _check_judge(config, judge)

    scannable = list(config.targets)
    skipped: list[tuple[str, str]] = []

    if not scannable:  # pragma: no cover - FleetConfig.targets already enforces min_length=1
        raise ValueError("fleet has no targets to scan")

    # Every refusal of this function runs before it writes anything: a refused judge used to
    # leave an empty --out directory, or an older scope.yaml in an existing one (review of PR
    # #32). That includes the size of each file it writes: the scope repeats every endpoint, so
    # a fleet file of 845,022 bytes wrote a scope of 1,355,024 that `run`, `fleet --run` and the
    # printed command then refused at the read cap (pre-commit audit of A-43). Each is measured
    # and dropped before the next, so one rendered file is held at a time: holding them all took
    # 29 MiB for 60 targets sharing one 500 KB anchor and, computed from those sizes, about 3
    # GiB for a fleet file just under the cap (delta audit). The judge file is measured only
    # when it is the judge the printed command reads, not when ``judge`` (a ``--judge`` file)
    # replaces it. An OS error while writing can still leave the directory part written.
    for name, doc in _documents(config, judge_doc=not judge_by_hand):
        if name == "judge.yaml" and judge is not None:
            continue
        size = len(_rendered(doc))
        if size > MAX_FILE_BYTES:
            advice = "split the fleet" if name == "scope.yaml" else "shorten that entry"
            raise ValueError(
                f"the {name} this fleet would write is {size:,} bytes, over the "
                f"{MAX_FILE_BYTES:,}-byte cap a file is read up to; {advice}"
            )

    out.mkdir(parents=True, exist_ok=True)
    for name, doc in _documents(config, judge_doc=not judge_by_hand):
        (out / name).write_bytes(_rendered(doc))
    scope_path = out / "scope.yaml"
    target_paths = [out / f"target-{entry.id}.yaml" for entry in scannable]
    judge_path = out / "judge.yaml" if config.judge is not None and not judge_by_hand else None

    return MaterializedFleet(
        scope_path=scope_path, target_paths=target_paths, skipped=skipped, judge_path=judge_path
    )
