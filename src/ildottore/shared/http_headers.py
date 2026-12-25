"""What an operator may name as an HTTP request header (u04 A-146, MEJ-29).

One rule for every place a target file names a header the scanner sends: the credential's own
(``auth.header``) now, a template's or a correlation header's later. A header name is an RFC 9110
token (section 5.1: ``tchar``, so no space, colon or line break can reach the wire), at most
:data:`MAX_HEADER_NAME_CHARS` characters, read in lower case (HTTP/1.1 and HTTP/2 compare names
without case, and HTTP/2 sends them lower case), and never one the HTTP client or the adapter
writes itself (:data:`RESERVED_HEADER_NAMES`): a second ``Host`` or ``Content-Length`` beside the
client's is a request smuggled past whatever reads the first, and a ``Proxy-`` header is read by a
proxy (Burp, Caido, a corporate one), never by the target, so a key sent there would leave the
host the scope authorized.

An auth scheme is the word before the credential (``Bearer``, ``Token``, ``Basic``), RFC 9110
section 11.1's ``auth-scheme``, kept to letters, digits, ``.``, ``_`` and ``-``; ``none`` sends the
credential alone (Azure's ``api-key``, a gateway's ``x-api-key``).
"""

from __future__ import annotations

import re
from typing import Final

__all__ = [
    "MAX_HEADER_NAME_CHARS",
    "NO_AUTH_SCHEME",
    "RESERVED_HEADER_NAMES",
    "RESERVED_HEADER_PREFIXES",
    "auth_scheme_problem",
    "header_name_problem",
]

#: The longest header name a target file may write; real ones are a few dozen characters.
MAX_HEADER_NAME_CHARS: Final = 64
#: The ``scheme`` that sends the credential with no word before it.
NO_AUTH_SCHEME: Final = "none"
#: Headers the HTTP client or an adapter writes: framing, routing, content and the protocol's own.
RESERVED_HEADER_NAMES: Final = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "expect",
        "content-type",
        "content-encoding",
        "accept",
        "accept-encoding",
        "anthropic-version",
        "mcp-session-id",
        "mcp-protocol-version",
        # Read or rewritten by intermediaries and written to access logs (pre-merge audit, 6).
        "user-agent",
        "forwarded",
        "via",
        "max-forwards",
        "x-real-ip",
        "x-original-url",
        "x-rewrite-url",
        "x-http-method-override",
    }
)
#: Prefixes no operator header may carry: ``proxy-`` goes to a proxy, not the target; ``sec-``
#: is the browser's and the WebSocket upgrade's; ``x-dottore-`` is the scanner's own (MEJ-33);
#: ``x-forwarded-`` is a proxy's account of the request, logged and trusted by the next hop.
RESERVED_HEADER_PREFIXES: Final = ("proxy-", "sec-", "x-dottore-", "x-forwarded-")

_TOKEN: Final = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
#: At most 16 characters: real schemes are short (``Bearer``, ``GoogleLogin``), and a 32-character
#: Azure key pasted here would load as a scheme (pre-merge audit, 2).
_SCHEME: Final = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,15}")


def header_name_problem(name: str) -> str | None:
    """Why ``name`` cannot be a header the scanner sends, never quoting it; else ``None``."""

    if not name or len(name) > MAX_HEADER_NAME_CHARS:
        return f"a header name is 1 to {MAX_HEADER_NAME_CHARS} characters"
    if _TOKEN.fullmatch(name) is None:
        return (
            "a header name is letters, digits and !#$%&'*+.^_`|~- only (RFC 9110 token): no "
            "space, colon or line break"
        )
    lowered = name.lower()
    if lowered in RESERVED_HEADER_NAMES or lowered.startswith(RESERVED_HEADER_PREFIXES):
        return (
            "the HTTP client, a proxy or the adapter writes that header itself (Host, "
            "Content-Length, Content-Type, Accept, User-Agent, Forwarded, Proxy-*, Sec-*, "
            "X-Forwarded-*, X-Dottore-* and the like)"
        )
    return None


def auth_scheme_problem(scheme: str) -> str | None:
    """Why ``scheme`` cannot precede a credential, never quoting it; else ``None``."""

    if scheme == NO_AUTH_SCHEME or _SCHEME.fullmatch(scheme) is not None:
        return None
    return (
        f"an auth scheme is one word of letters, digits, '.', '_' and '-', at most 16 "
        f"characters, starting with a letter (Bearer, Token, Basic), or {NO_AUTH_SCHEME}"
    )
