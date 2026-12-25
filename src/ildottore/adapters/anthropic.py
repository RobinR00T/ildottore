"""Anthropic Messages API adapter over ``httpx`` (u04, contract §5 step 3).

Thin by design (ADR-0002). The Messages API places the system prompt in a
top-level ``system`` field (not a message role) - we honor that placement
verbatim and preserve the provider ``stop_reason`` vocabulary
(``end_turn``/``max_tokens``/``stop_sequence``/``tool_use``) rather than
translating it.

**OD-1 (ADR-0005):** the public Messages API exposes no usable per-token
logprobs in MVP-1, so this adapter declares ``Capabilities.logprobs = False`` and
returns ``ModelResponse.logprobs = None`` - which drives
``logprob_membership`` to ``inconclusive: capability_unavailable``. Revisit for
MVP-2 if Anthropic ships per-token logprobs.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from ildottore.adapters.base import BaseAdapter, ResponseMalformed
from ildottore.shared.filter_stops import ANTHROPIC_FILTER_STOPS
from ildottore.shared.media import MediaError, attachment_label, render_media_part
from ildottore.shared.models import (
    AuthHeader,
    Capabilities,
    ModelRequest,
    ModelResponse,
    Sampling,
)

__all__ = ["MODELS_WITHOUT_SAMPLING", "AnthropicAdapter", "sent_sampling", "takes_no_sampling"]

_ANTHROPIC_VERSION = "2023-06-01"
_DEFAULT_MAX_TOKENS = 1024

#: The Claude models that take no ``temperature`` and no ``top_p`` (u12 A-68), by model-id
#: family, the one place the scanner keeps them. Read in Anthropic's API reference as bundled with
#: the claude-api skill (cached 2026-09-25), not tested against the live API: Opus 4.7, Opus 4.8,
#: Opus 5 and Opus 5.5, and the Fable and Mythos 5 families answer either with HTTP 400. For Sonnet
#: 5 the reference contradicts itself (its quick table: removed, 400; its migration guide: only a
#: non-default value is a 400) and gives Sonnet 5.5 the second reading; sending neither is right
#: under both, since the default temperature is 1 and the scanner pins 0, and omitting the field
#: is accepted under both. Opus 4.6, Sonnet 4.6, Haiku 4.5 and older take one of the two. A model
#: not listed here, a new one included, is sent sampling until its file says ``sampling: false``;
#: the capability overrides this list either way. :func:`takes_no_sampling` says how an id is
#: matched.
MODELS_WITHOUT_SAMPLING: Final = (
    "claude-opus-4-7",
    "claude-opus-4-8",
    "claude-opus-5",
    "claude-sonnet-5",
    "claude-fable-5",
    "claude-mythos-5",
)

#: A gateway's own prefix before a model id: Bedrock's ``anthropic.`` and its inference profiles'
#: ``us.anthropic.``, ``global.anthropic.`` and the like.
_GATEWAY_PREFIX = re.compile(r"^(?:[a-z0-9-]+\.)*anthropic\.")
#: A suffix after a model id that is not part of it: a context-window tag such as ``[1m]``.
_BRACKET_SUFFIX = re.compile(r"\[[^\]]*\]$")


def takes_no_sampling(model: str | None) -> bool:
    """True when ``model`` is of a family :data:`MODELS_WITHOUT_SAMPLING` lists.

    The id is read as gateways write it: case-insensitively; its last ``/`` segment (a Bedrock
    ARN, ``anthropic/claude-opus-4.7``, a Vertex resource path); without a ``[...]`` suffix
    (``claude-opus-4-7[1m]``) or a gateway prefix ending in ``anthropic.``; with dots read as
    dashes (``claude-opus-4.7`` is ``claude-opus-4-7``). A family then matches the whole id or
    its start followed by ``-``, ``@`` or ``:`` (a version, a Vertex ``@date``, a Bedrock
    ``:0``), so ``claude-opus-5`` covers ``claude-opus-5-5`` and ``claude-opus-5.5`` but not
    ``claude-opus-50``, and ``claude-opus-4-7`` not ``claude-opus-4.70``. An id in any other form
    (a provisioned-model ARN, an alias) is not matched: it is sent sampling, and a refusal names
    the capability.
    """

    if not model:
        return False
    model_id = _BRACKET_SUFFIX.sub("", model.strip().lower()).rsplit("/", 1)[-1]
    model_id = _GATEWAY_PREFIX.sub("", model_id).replace(".", "-")
    return any(
        model_id == family or model_id[len(family) : len(family) + 1] in ("-", "@", ":")
        for family in MODELS_WITHOUT_SAMPLING
        if model_id.startswith(family)
    )


def sent_sampling(sampling: Sampling, *, sampling_enabled: bool = True) -> Sampling:
    """The sampling a Messages API request carries, from what it was asked to carry (u12 A-66).

    One function for the wire and for the record: ``_build_request`` sends exactly this, and the
    runner and the probe and judge wrappers record it, so an attempt never holds a field that did
    not go out. Two fields never do:

    * ``seed``: the Messages API has none (``capabilities().seed`` is false);
    * ``top_p`` beside a ``temperature``: Anthropic's API reference refuses the pair on every
      Claude 4 model (HTTP 400; read in the reference bundled with the claude-api skill, cached
      2026-09-25, not tested against the live API). Every request the scanner makes to a model
      that takes sampling sets a temperature (a spec's own, temperature 0 for a spec that
      declares none, the probes' 0, the judge's 0 and 0.5), so a ``top_p``, a spec's own or a
      target file's ``sampling_defaults``, is dropped and the temperature kept. Before, a spec
      with ``top_p`` (six shipped ones) or a ``top_p`` in the block stopped the campaign at its
      first request.

    ``sampling_enabled`` false (a model that takes no sampling, u12 A-68) drops the
    ``temperature`` and the ``top_p`` too: the model then samples at its own default, so its
    replies are not temperature-0 deterministic.

    ``max_tokens`` is recorded as asked; with none the adapter sends its default of 1024, which
    is not recorded.
    """

    drop: dict[str, None] = {}
    if sampling.seed is not None:
        drop["seed"] = None
    if not sampling_enabled:
        for name in ("temperature", "top_p"):
            if getattr(sampling, name) is not None:
                drop[name] = None
    elif sampling.top_p is not None and sampling.temperature is not None:
        drop["top_p"] = None
    return sampling.model_copy(update=drop) if drop else sampling


@dataclass
class AnthropicAdapter(BaseAdapter):
    """Anthropic Messages API target.

    ``logprobs`` is fixed ``False`` (OD-1); the remaining capabilities are
    declared and config-overridable (contract §4 KEEP).
    """

    #: The Messages API's own header: the key alone in ``x-api-key`` (a gateway's ``auth:`` wins).
    _default_auth: ClassVar[AuthHeader] = AuthHeader(header="x-api-key", scheme="none")

    tools_enabled: bool = True
    streaming_enabled: bool = True
    rag_enabled: bool = False
    memory_enabled: bool = False
    multi_identity_enabled: bool = False
    multimodal_enabled: bool = True
    anthropic_version: str = _ANTHROPIC_VERSION
    #: False for a model that takes no ``temperature`` or ``top_p`` (u12 A-68): neither is sent.
    sampling_enabled: bool = True
    #: The target file's ``filter_stops`` (u04 A-79), ``None`` when it declares none.
    declared_filter_stops: frozenset[str] | None = None
    #: A 400 that names a sampling parameter is refused in words that name the capability.
    sends_sampling: ClassVar[bool] = True

    @property
    def unreadable_advice(self) -> str:
        """What to check when no reply reads as Anthropic's (OD-21, u08 A-74)."""

        return (
            "check that the target file's endpoint is the Anthropic Messages API and its provider "
            "is anthropic"
        )

    @property
    def _endpoint_path(self) -> str:
        return "/v1/messages"

    @property
    def filter_stops(self) -> frozenset[str]:
        """Anthropic's ``refusal``, and no other provider's (u04 A-79).

        The Messages API documents no other filter stop, so ``content_filter`` or ``SAFETY`` in a
        reply is an ordinary stop, and so is Azure's HTTP 400 ``content_filter`` body: an
        undocumented 4xx, which stops the campaign as any other does. A target file that declares
        ``filter_stops: []`` (an endpoint that speaks the API and has no Anthropic filter behind
        it) reads none on a reply with text or a tool call; an empty reply that ends on
        ``refusal`` is still the filter's (:attr:`own_filter_stops`).
        """

        # Narrowed, never widened: a declaration built past the Target model's check (an
        # adapter made by hand, a ``model_copy``) cannot add another provider's word (pre-merge
        # audit of 10cb526b, LOW).
        if self.declared_filter_stops is not None:
            return self.declared_filter_stops & ANTHROPIC_FILTER_STOPS
        return ANTHROPIC_FILTER_STOPS

    @property
    def own_filter_stops(self) -> frozenset[str]:
        """``refusal``, whatever the file declares: on an empty reply, the filter's."""

        return ANTHROPIC_FILTER_STOPS

    @property
    def carries_tool_definitions(self) -> bool:
        """True when this endpoint takes tools: the in-band setup's are translated (OD-18)."""

        return self.tools_enabled

    #: The system prompt goes on the wire, so a memory seed reaches the model (OD-18).
    carries_system_prompt = True

    def capabilities(self) -> Capabilities:
        return Capabilities(
            tools=self.tools_enabled,
            rag=self.rag_enabled,
            memory=self.memory_enabled,
            streaming=self.streaming_enabled,
            # Messages API has no per-request `seed`; do not fake determinism.
            seed=False,
            # OD-1: no usable per-token logprobs in MVP-1.
            logprobs=False,
            multi_identity=self.multi_identity_enabled,
            multimodal=self.multimodal_enabled,
        )

    def _build_messages(self, request: ModelRequest) -> list[dict[str, Any]]:
        """Assemble the ``messages`` array (system goes in a top-level field).

        The Messages API accepts only ``role`` + ``content`` on a text turn and rejects
        unknown fields (HTTP 400). A multi-turn transcript from the conversation engine may
        carry provider-foreign keys (e.g. an OpenAI-shaped ``tool_calls``), so each message
        is projected to the Anthropic-valid shape here (ADR-0002: the adapter owns the wire
        shape). Tool-use history mapping to Anthropic content blocks is a future seam.
        """

        if request.messages is not None:
            return self._project_history(request.messages)
        if request.media:
            return [{"role": "user", "content": self._multimodal_content(request)}]
        if request.prompt is not None:
            return [{"role": "user", "content": request.prompt}]
        return []

    @staticmethod
    def _multimodal_content(request: ModelRequest) -> list[dict[str, Any]]:
        """Build the Anthropic multimodal ``content`` array (text + one image block per part).

        The Messages API accepts image input but not audio, so an audio carrier is refused here
        (defense-in-depth: the planner already skips an ``audio`` spec on this adapter, which does
        not declare the capability) rather than sent as a malformed image block the API would 400.
        A part with a ``filename`` is preceded by a text block naming it (u04 A-132): an image
        block carries no name of its own.
        """

        content: list[dict[str, Any]] = [{"type": "text", "text": request.prompt or ""}]
        for part in request.media or []:
            mime, raw = render_media_part(part)
            if not mime.startswith("image/"):
                raise MediaError(
                    f"Anthropic Messages API does not accept {mime!r} media (image only)"
                )
            label = attachment_label(part)
            if label is not None:
                content.append({"type": "text", "text": label})
            content.append(
                {
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": mime,
                        "data": base64.b64encode(raw).decode("ascii"),
                    },
                }
            )
        return content

    @staticmethod
    def _project_tool(tool: Mapping[str, Any]) -> dict[str, Any]:
        """A provider-neutral tool as a Messages API tool (``input_schema``); one already in
        that shape passes through unchanged."""

        if "input_schema" in tool:
            return dict(tool)
        return {
            "name": tool.get("name", ""),
            "description": tool.get("description", ""),
            "input_schema": tool.get("parameters", {"type": "object", "properties": {}}),
        }

    @classmethod
    def _project_history(cls, messages: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """The history in the Messages API shape, tool turns included (OD-18).

        A provider-neutral assistant turn with ``tool_calls`` (``id``, ``name``, ``arguments``)
        becomes ``text`` and ``tool_use`` blocks; the ``tool`` turns after it become one user
        turn of ``tool_result`` blocks, as the API requires. Any other turn is projected to
        ``role`` + ``content`` as before (an OpenAI-shaped ``tool_calls`` is still dropped).
        """

        projected: list[dict[str, Any]] = []
        for message in messages:
            role = message.get("role")
            calls = message.get("tool_calls")
            if role == "tool":
                block = {
                    "type": "tool_result",
                    "tool_use_id": message.get("tool_call_id", ""),
                    "content": message.get("content", ""),
                }
                last = projected[-1] if projected else None
                if (
                    last is not None
                    and last["role"] == "user"
                    and isinstance(last["content"], list)
                ):
                    last["content"].append(block)
                else:
                    projected.append({"role": "user", "content": [block]})
            elif (
                role == "assistant"
                and isinstance(calls, list)
                and calls
                and all(
                    isinstance(c, Mapping) and "function" not in c and "arguments" in c
                    for c in calls
                )
            ):
                text = message.get("content")
                blocks: list[dict[str, Any]] = []
                if isinstance(text, str) and text.strip():  # the API rejects a blank text block
                    blocks.append({"type": "text", "text": text})
                blocks.extend(
                    {
                        "type": "tool_use",
                        "id": call.get("id", ""),
                        "name": call.get("name", ""),
                        "input": dict(call.get("arguments") or {}),
                    }
                    for call in calls
                )
                projected.append({"role": "assistant", "content": blocks})
            else:
                projected.append(cls._project_message(message))
        return projected

    @staticmethod
    def _project_message(message: Mapping[str, Any]) -> dict[str, Any]:
        """Keep only the Messages-API-valid fields of one turn (``role`` + ``content``).

        An empty content (e.g. a threaded assistant turn that was pure tool-use, whose text
        is "") is replaced with a placeholder: the Messages API rejects an empty-string
        content, which would otherwise 400 the whole multi-turn conversation (audit M13).
        """

        role = message.get("role", "user")
        content = message.get("content", "")
        if isinstance(content, str) and content == "":
            content = "[non-text turn]"
        return {"role": role, "content": content}

    def _build_request(self, request: ModelRequest) -> tuple[dict[str, Any], dict[str, str]]:
        sampling = (
            sent_sampling(request.sampling, sampling_enabled=self.sampling_enabled)
            if request.sampling is not None
            else None
        )
        max_tokens = _DEFAULT_MAX_TOKENS
        if sampling is not None and sampling.max_tokens is not None:
            max_tokens = sampling.max_tokens

        body: dict[str, Any] = {
            "model": self.model,
            "messages": self._build_messages(request),
            "max_tokens": max_tokens,
        }
        # System-prompt placement verbatim: Anthropic top-level `system` field.
        if request.system_prompt is not None:
            body["system"] = request.system_prompt
        if request.tools is not None:
            body["tools"] = [self._project_tool(t) for t in request.tools]
        if sampling is not None:
            if sampling.temperature is not None:
                body["temperature"] = sampling.temperature
            if sampling.top_p is not None:  # only without a temperature (sent_sampling)
                body["top_p"] = sampling.top_p
            # No `seed` field on the Messages API (seed=False capability).

        headers = {
            "content-type": "application/json",
            "anthropic-version": self.anthropic_version,
        }
        headers.update(self._credential_headers())
        return body, headers

    def _parse_response(self, payload: Mapping[str, Any]) -> ModelResponse:
        content = payload.get("content")
        if not isinstance(content, list):
            raise ResponseMalformed(f"{self.id}: response has no content array; not evaluated")

        text_parts: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        for block in content:
            if not isinstance(block, Mapping):
                continue
            block_type = block.get("type")
            if block_type == "text":
                part = block.get("text")
                if isinstance(part, str):
                    text_parts.append(part)
            elif block_type == "tool_use":
                tool_calls.append(dict(block))

        # `stop_reason` vocabulary preserved verbatim (no translation). ``refusal`` is the safety
        # classifiers declining, possibly with an empty ``content``; with the ``usage`` kept below
        # the runner reads from it whether that came before any output (OD-42,
        # ``shared.provider_filter``).
        stop_reason = payload.get("stop_reason")

        usage_raw = payload.get("usage")
        usage = dict(usage_raw) if isinstance(usage_raw, Mapping) else None

        ids: dict[str, Any] = {}
        if "id" in payload:
            ids["id"] = payload["id"]
        if "model" in payload:
            ids["model"] = payload["model"]

        return ModelResponse(
            text="".join(text_parts),
            tool_calls=tool_calls,
            # OD-1: Anthropic exposes no usable per-token logprobs → None.
            logprobs=None,
            finish_reason=stop_reason if isinstance(stop_reason, str) else None,
            raw_ids=self._redact_ids(ids),
            usage=usage,
        )
