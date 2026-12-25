"""The rules of a server-sent event stream, shared by every reader of the format (MEJ-28's
refactor): WHATWG HTML, "Server-sent events", 9.2.6."""

from __future__ import annotations

import pytest

from ildottore.adapters import sse


@pytest.mark.parametrize(
    ("line", "read"),
    [
        ('data: {"a": 1}', ("data", '{"a": 1}')),
        ("data:no space", ("data", "no space")),
        ("data:  two spaces", ("data", " two spaces")),
        ("data", ("data", "")),
        ("data:", ("data", "")),
        ("event: delta", ("event", "delta")),
        ("id: 7: with a colon", ("id", "7: with a colon")),
        ("x-custom: kept by name", ("x-custom", "kept by name")),
        (": a comment", None),
        (":", None),
    ],
)
def test_a_line_reads_as_the_format_says(line: str, read: tuple[str, str] | None) -> None:
    assert sse.field(line) == read


def test_a_line_ends_at_crlf_lf_or_cr_only() -> None:
    text = "a\r\nb\nc\rd\u2028e\x85f"

    assert sse.LINE_BREAK.split(text) == ["a", "b", "c", "d\u2028e\x85f"]


def test_the_fields_are_the_formats_own() -> None:
    assert {"data", "event", "id", "retry"} == sse.FIELDS
    assert sse.BOM == "\ufeff"
