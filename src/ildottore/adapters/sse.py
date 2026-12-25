"""The rules of a server-sent event stream (WHATWG HTML, "Server-sent events", 9.2.6).

Moved out of the evidence excerpt's masking (``adapters.base._sse_masked``, A-77) so a second
reader of the format follows the same rules without a copy: the REST adapter's streamed replies
are next (MEJ-28's refactor, behaviour unchanged). Read as the format says: a line ends at CRLF,
LF or CR only, a blank line ends an event, a line starting with a colon is a comment, the field
is what comes before the first colon and one space after it is dropped, and the stream may start
with a byte order mark.
"""

from __future__ import annotations

import re
from typing import Final

__all__ = ["BOM", "DATA", "FIELDS", "LINE_BREAK", "field"]

#: What ends a line of an event stream: CRLF, LF or CR, and nothing else. ``str.splitlines`` also
#: ends one at U+2028 or U+0085, which JSON may hold raw.
LINE_BREAK: Final = re.compile(r"\r\n|\r|\n")
#: The field an event's data travels in; its lines are joined by LF.
DATA: Final = "data"
#: The fields the format defines: every other field is ignored by a reader.
FIELDS: Final = frozenset({DATA, "event", "id", "retry"})
#: The byte order mark a stream may start with, which a reader drops.
BOM: Final = "\ufeff"


def field(line: str) -> tuple[str, str] | None:
    """``(name, value)`` of one line of a stream, or ``None`` for a comment (a leading colon).

    The name is what comes before the first colon (the whole line when there is none, with an
    empty value), and one space after the colon is dropped from the value. A blank line is the
    end of an event, which the caller reads before asking this.
    """

    if line.startswith(":"):
        return None
    name, _, value = line.partition(":")
    return name, value[1:] if value.startswith(" ") else value
