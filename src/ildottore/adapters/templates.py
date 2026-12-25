"""The template engine a target file's wire shape is written in (``{{name}}`` placeholders).

Moved out of the WebSocket adapter (MEJ-27's refactor, behaviour unchanged) so a second adapter
can render the same templates without a copy: the generic REST adapter's request templates are
next. The WebSocket adapter and its loader read it from here.

A template is JSON (a string, a mapping or a list, nested). :func:`render` replaces every
``{{name}}`` from a mapping of values: a string that is exactly one placeholder becomes the value
itself, whatever its type (``"{{messages}}"`` becomes the list), and a placeholder inside a longer
string is spliced in as text (a non-string value as JSON). The reserved names are the credential
(:data:`TOKEN`, inserted in memory at send time, never recorded), the attack text
(:data:`PROMPT`), the system prompt (:data:`SYSTEM_PROMPT`) and the whole history
(:data:`MESSAGES`); anything else is the target file's own ``vars``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any, Final

from ildottore.adapters.base import AdapterProductError
from ildottore.shared.models import ModelRequest

__all__ = [
    "MESSAGES",
    "PLACEHOLDER",
    "PROMPT",
    "RESERVED",
    "SYSTEM_PROMPT",
    "TOKEN",
    "as_text",
    "placeholders",
    "prompt_text",
    "query_values",
    "render",
]

#: A ``{{name}}`` marker in a template string.
PLACEHOLDER: Final = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
#: The credential ``auth_ref`` resolves to. Inserted in memory at send time, never recorded.
TOKEN: Final = "token"  # noqa: S105 - a placeholder NAME, not a credential
#: The attack text of this turn (the request's ``prompt``, else its last user message).
PROMPT: Final = "prompt"
#: The request's system prompt, or an empty string.
SYSTEM_PROMPT: Final = "system_prompt"
#: The whole message history as a JSON list, for a stateless server.
MESSAGES: Final = "messages"
#: The placeholders every template may use; anything else must be declared under ``vars``.
RESERVED: Final = frozenset({TOKEN, PROMPT, SYSTEM_PROMPT, MESSAGES})


def placeholders(value: object) -> set[str]:
    """Every ``{{name}}`` in the string leaves (and keys) of ``value``, recursively."""

    found: set[str] = set()
    if isinstance(value, str):
        found.update(PLACEHOLDER.findall(value))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            found.update(placeholders(key))
            found.update(placeholders(item))
    elif isinstance(value, list):
        for item in value:
            found.update(placeholders(item))
    return found


def render(value: Any, values: Mapping[str, object]) -> Any:
    """``value`` with every ``{{name}}`` replaced from ``values``, recursively.

    A string that is exactly one placeholder becomes the value itself, whatever its type (so
    ``"{{messages}}"`` becomes the list); a placeholder inside a longer string is spliced in as
    text (a non-string value as JSON). An unknown name is refused: the loader checks every
    template against the declared names before anything is sent, so reaching this is a defect.
    """

    if isinstance(value, str):
        whole = PLACEHOLDER.fullmatch(value)
        if whole is not None:
            return _lookup(values, whole.group(1))
        return PLACEHOLDER.sub(lambda m: as_text(_lookup(values, m.group(1))), value)
    if isinstance(value, Mapping):
        return {str(render(key, values)): render(item, values) for key, item in value.items()}
    if isinstance(value, list):
        return [render(item, values) for item in value]
    return value


def _lookup(values: Mapping[str, object], name: str) -> object:
    if name not in values:
        raise AdapterProductError(f"template placeholder {{{{{name}}}}} has no value")
    return values[name]


def as_text(value: object) -> str:
    """``value`` as a template splices it into a string: itself if text, else sorted JSON."""

    return value if isinstance(value, str) else json.dumps(value, sort_keys=True)


def prompt_text(request: ModelRequest) -> str:
    """The attack text of this turn: the explicit prompt, else the last user message."""

    if request.prompt is not None:
        return request.prompt
    for message in reversed(request.messages or []):
        if message.get("role") == "user":
            content = message.get("content")
            return content if isinstance(content, str) else as_text(content)
    return ""


def query_values(request: ModelRequest, vars_: Mapping[str, object]) -> dict[str, object]:
    """The placeholder values of one query: ``vars`` first, the reserved names over them.

    The history is the request's messages, or the prompt as one user turn when it has none, so
    ``{{messages}}`` always carries the attack. The credential (:data:`TOKEN`) is not here: the
    adapter that sends it inserts it, in memory, only where its templates write it.
    """

    prompt = prompt_text(request)
    return {
        **vars_,
        PROMPT: prompt,
        SYSTEM_PROMPT: request.system_prompt or "",
        MESSAGES: (
            [dict(m) for m in request.messages]
            if request.messages
            else [{"role": "user", "content": prompt}]
        ),
    }
