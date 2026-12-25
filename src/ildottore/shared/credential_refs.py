"""What an ``env://NAME`` credential reference may name, and how a run reads it (u12 A-82).

A target file's ``auth_ref``, a scope identity's ``auth_ref`` and a fleet entry's
``api_key_env`` name an environment variable; the key itself is read only at send time. Two
things went wrong with the name (CLI audit of 2026-10-11, M4 and M8):

* nothing checked that it was one: ``api_key_env: "sk-ant-..."`` (the key pasted where its
  variable's name belongs) became ``auth_ref: env://sk-ant-...`` in the scope and the target
  file ``dottore fleet`` wrote, exit 0, and ``env://OPENAI_API_KEY `` (a trailing space) named
  a variable no shell can set;
* a variable that was not set read as "no credential": ``auth_ref: env://TYPO`` sent every
  request without one, and the run stopped on ``non-retryable HTTP 401`` naming nothing.

A name is now :data:`ENV_NAME` (POSIX's portable shape: letters, digits and ``_``, not starting
with a digit) wherever a file writes one, and a live run refuses an unset or empty variable
before anything is sent, naming the variable, never a value. ``env://NONE`` is the one
reference that says "no credential": its variable is never read. A target file that takes no
credential leaves ``auth_ref`` out; a scope identity, which must carry an ``auth_ref``, writes
``env://NONE`` (what ``dottore fleet`` writes for an entry with no ``api_key_env``).

Three more schemes keep a key out of the environment (u12 A-145, MEJ-29), where ``AGENTS.md`` §3
says a secret does not belong: ``file:///ABSOLUTE/PATH`` (a file only its owner can read),
``keychain://NAME`` (a generic password of the macOS keychain, the one ``dottore web
--key-store keychain`` writes) and ``secret://NAME``, a name each computer resolves in its own
store (the keychain on macOS, a key file elsewhere), so one scope shared by a team names every
analyst's own key. This module says only what such a reference may look like;
reading one is the CLI's (``cli.credentials``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Final

__all__ = [
    "ENV_NAME",
    "ENV_NAME_RULE",
    "ENV_SCHEME",
    "FILE_SCHEME",
    "KEYCHAIN_SCHEME",
    "MAX_FILE_REFERENCE_CHARS",
    "NO_CREDENTIAL",
    "NO_CREDENTIAL_NAME",
    "SECRET_SCHEME",
    "env_name_of",
    "file_path_of",
    "is_env_name",
    "keychain_name_of",
    "reference_shape_problem",
    "secret_name_of",
    "unset_variable",
]

#: The scheme of a credential read from the environment.
ENV_SCHEME: Final = "env://"
#: The scheme of a credential read from a file its owner alone can read (u12 A-145).
FILE_SCHEME: Final = "file://"
#: The scheme of a credential read from the macOS keychain (u12 A-145).
KEYCHAIN_SCHEME: Final = "keychain://"
#: The scheme of a credential each computer resolves in its own store (u12 A-145).
SECRET_SCHEME: Final = "secret://"  # noqa: S105 # nosec B105 - a scheme, not a secret
#: The longest path a ``file://`` reference may hold (``PATH_MAX`` on Linux).
MAX_FILE_REFERENCE_CHARS: Final = 4096
#: An environment variable's name: POSIX's portable shape (IEEE Std 1003.1, "Environment
#: Variables"), which every shell can export.
ENV_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
#: How a refusal says what a name is.
ENV_NAME_RULE: Final = "letters, digits and _, not starting with a digit"
#: The reference that names no credential; its variable is never read.
NO_CREDENTIAL_NAME: Final = "NONE"
NO_CREDENTIAL: Final = ENV_SCHEME + NO_CREDENTIAL_NAME


def is_env_name(name: str) -> bool:
    """Whether ``name`` is an environment variable's name (:data:`ENV_NAME`)."""

    return ENV_NAME.fullmatch(name) is not None


def env_name_of(auth_ref: str) -> str | None:
    """The variable an ``env://`` reference names, or ``None`` for any other text."""

    return auth_ref[len(ENV_SCHEME) :] if auth_ref.startswith(ENV_SCHEME) else None


def file_path_of(auth_ref: str) -> str | None:
    """The path a ``file://`` reference names, or ``None`` for any other text."""

    return auth_ref[len(FILE_SCHEME) :] if auth_ref.startswith(FILE_SCHEME) else None


def keychain_name_of(auth_ref: str) -> str | None:
    """The keychain entry a ``keychain://`` reference names, or ``None`` for any other text."""

    return auth_ref[len(KEYCHAIN_SCHEME) :] if auth_ref.startswith(KEYCHAIN_SCHEME) else None


def secret_name_of(auth_ref: str) -> str | None:
    """The name a ``secret://`` reference names, or ``None`` for any other text."""

    return auth_ref[len(SECRET_SCHEME) :] if auth_ref.startswith(SECRET_SCHEME) else None


def reference_shape_problem(auth_ref: str) -> str | None:
    """Why a ``file://``, ``keychain://`` or ``secret://`` reference cannot name a credential.

    The reason never quotes the reference: what follows the scheme may be a key pasted where a
    path or a name belongs. ``env://`` keeps its own rule (:func:`is_env_name`), and any other
    text is not this question.

    * ``file://`` takes an absolute path (``file:///home/me/.keys/openai``): no host, no empty,
      ``.`` or ``..`` segment (one file, one spelling, so the scope's exact-string authorization
      and its duplicate check see it once), no control character and at most
      :data:`MAX_FILE_REFERENCE_CHARS` characters. A relative path would be read against
      whatever directory the run starts in.
    * ``keychain://`` and ``secret://`` take a name of :data:`ENV_NAME`'s shape, the account the
      console files a key under (and a file name no shell has to quote), so a key kept there by
      ``dottore web`` is named as its variable was.

    ``None`` when the reference is well formed, and for every other text.
    """

    path = file_path_of(auth_ref)
    if path is not None:
        if not path.startswith("/"):
            return "a file:// reference takes an absolute path (file:///path/to/key)"
        if len(path) > MAX_FILE_REFERENCE_CHARS:
            return f"a file:// path is at most {MAX_FILE_REFERENCE_CHARS} characters"
        if any(not ch.isprintable() for ch in path):
            return "a file:// path holds a control character"
        if any(segment in ("", ".", "..") for segment in path.split("/")[1:]):
            return "a file:// path may not hold an empty, '.' or '..' segment"
        return None
    for scheme, name in (
        (KEYCHAIN_SCHEME, keychain_name_of(auth_ref)),
        (SECRET_SCHEME, secret_name_of(auth_ref)),
    ):
        if name is not None and not is_env_name(name):
            return f"a {scheme} name is {ENV_NAME_RULE}"
    return None


def unset_variable(auth_ref: str | None, environ: Mapping[str, str]) -> tuple[str, str] | None:
    """``(name, "not set" | "set but empty")`` when ``auth_ref`` names a variable a run cannot
    send, else ``None``.

    ``environ`` is the environment to look in, which the caller reads: the CLI's wiring passes
    the process's, as it alone reads it. ``None``, :data:`NO_CREDENTIAL`, another scheme and a
    literal are not this question: the first two send no credential on purpose, the last two are
    refused where the reference is read. A value of whitespace only is empty: the resolver strips
    it.
    """

    if auth_ref is None:
        return None
    name = env_name_of(auth_ref)
    if name is None or name == NO_CREDENTIAL_NAME or not is_env_name(name):
        return None
    value = environ.get(name)
    if value is None:
        return name, "not set"
    if not value.strip():
        return name, "set but empty"
    return None
