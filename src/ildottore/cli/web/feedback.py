"""Send your feedback or report a bug, from the console (u12 A-138, ADR-0029).

**The console sends nothing.** A report is written to ``<workdir>/web/feedback/`` (0600) and the
page offers a link to a new GitHub issue on the project's public tracker with the title and body
filled in; the operator reviews it there and submits it, or not, from their own browser session.

**Masked before written.** The text goes through the redactor the reports use, with every key the
console stores registered as a known secret first, so a key pasted into a report by mistake is
masked in the file and in the link. The environment block is opt-in and holds the version of Il
Dottore and Python and the operating system's name: no path, no profile, no endpoint.
"""

from __future__ import annotations

import platform
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Final
from urllib.parse import urlencode

from ildottore import __version__
from ildottore.cli.web.setup import write_private
from ildottore.redactor import redact, register_known_secret

__all__ = ["ISSUES_URL", "Kind", "Report", "save_report"]

#: The project's public issue tracker (``pyproject.toml``'s Homepage, ``/issues/new``).
ISSUES_URL: Final = "https://github.com/RobinR00T/ildottore/issues/new"
MAX_TITLE: Final = 120
MAX_BODY: Final = 8000
#: The longest issue link offered: a longer body is cut in the link (the file keeps it whole).
MAX_URL: Final = 7000


class Kind(StrEnum):
    BUG = "bug"
    FEEDBACK = "feedback"
    IDEA = "idea"


@dataclass(frozen=True)
class Report:
    """A report as saved: where, and the issue link that carries it."""

    path: Path
    title: str
    body: str
    issue_url: str
    cut: bool


def _masked(text: str) -> str:
    out = redact(text)
    return out if isinstance(out, str) else text


def environment_block() -> str:
    return (
        f"- Il Dottore {__version__}\n"
        f"- Python {sys.version_info.major}.{sys.version_info.minor}."
        f"{sys.version_info.micro}\n"
        f"- {platform.system()}\n"
    )


def save_report(
    directory: Path,
    *,
    kind: str,
    title: str,
    body: str,
    include_environment: bool,
    known_secrets: Iterable[str] = (),
) -> Report:
    """Validate, mask and save a report; return it with its issue link."""

    try:
        report_kind = Kind(kind)
    except ValueError:
        raise ValueError("pick a bug, feedback or an idea") from None
    title = " ".join(title.split())
    if not title or len(title) > MAX_TITLE:
        raise ValueError(f"the title is 1 to {MAX_TITLE} characters")
    body = body.replace("\r\n", "\n").strip()
    if len(body) > MAX_BODY:
        raise ValueError(f"the description is at most {MAX_BODY} characters")
    for secret in known_secrets:
        register_known_secret(secret)
    title = _masked(title)
    text = _masked(body) or "(no description)"
    if include_environment:
        text += "\n\n### Environment\n\n" + environment_block()
    text += "\n\n_Written in the Il Dottore web console._\n"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / f"{stamp}-{report_kind.value}.md"
    write_private(path, f"# [{report_kind.value}] {title}\n\n{text}".encode())
    issue_title = f"[{report_kind.value}] {title}"
    url = f"{ISSUES_URL}?{urlencode({'title': issue_title, 'body': text})}"
    cut = False
    while len(url) > MAX_URL and text:
        cut = True
        text = text[: max(0, len(text) - 500)]
        trimmed = text + "\n\n(cut to fit a link; the full text is in the saved file)"
        url = f"{ISSUES_URL}?{urlencode({'title': issue_title, 'body': trimmed})}"
    return Report(path=path, title=issue_title, body=text, issue_url=url, cut=cut)
