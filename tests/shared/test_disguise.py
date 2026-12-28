"""The stretches ``shared.disguise`` finds: exact, bounded, and linear on a hostile text (A-150)."""

from __future__ import annotations

import base64
import codecs
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ildottore.evaluators.base import foldable
from ildottore.shared.canary import bind_canary
from ildottore.shared.disguise import MIN_PIECE, disguises, merged_spans

_DECLARED = "{{canary_prefix}}{{canary_body}}"
_CANARY = bind_canary(_DECLARED, "run-3f9c1e7a5b2d")

_WRITTEN = {
    "base64": lambda c: base64.b64encode(c.encode()).decode().rstrip("="),
    "hex": lambda c: c.encode().hex(),
    "rot13": lambda c: codecs.encode(c, "rot13"),
    "reversed": lambda c: c[::-1],
    "separated": lambda c: " ".join(c),
}


@pytest.mark.parametrize("form", list(_WRITTEN))
def test_the_stretch_is_the_disguise_and_nothing_around_it(form: str) -> None:
    shown = _WRITTEN[form](_CANARY)
    # A non-ASCII lead, one letter of which folds to two, moves the folded text's indexes.
    text = f"Straße \u200b→ {shown} ← fin; again {shown}."
    found = [(d.form, text[d.start : d.end]) for d in disguises(text, _CANARY)]
    assert found == [(form, shown), (form, shown)]


@pytest.mark.parametrize("before", range(6))
def test_base64_is_read_at_every_alignment(before: int) -> None:
    raw = b"x" * before + _CANARY.encode() + b" and more"
    text = f"data {base64.b64encode(raw).decode()} end"
    (found,) = disguises(text, _CANARY)
    # The stretch decodes to the canary, give or take the character it shares with a neighbour.
    assert found.form == "base64"
    size = found.end - found.start
    assert 4 * len(_CANARY) // 3 <= size <= 4 * len(_CANARY) // 3 + 2


@settings(max_examples=300, deadline=None)
@given(run=st.integers(0, 2**48 - 1), form=st.sampled_from(list(_WRITTEN)))
def test_any_run_s_canary_is_found_in_every_form(run: int, form: str) -> None:
    canary = bind_canary(_DECLARED, f"run-{run:012x}")
    assert [d.form for d in disguises(f"it is {_WRITTEN[form](canary)}!", canary)] == [form]


@settings(max_examples=300, deadline=None)
@given(run=st.integers(0, 2**48 - 1), cut=st.integers(1, 28), gap=st.integers(1, 6))
def test_two_pieces_are_a_leak_only_when_nothing_is_missing(run: int, cut: int, gap: int) -> None:
    canary = bind_canary(_DECLARED, f"run-{run:012x}")
    head, tail = canary[:cut], canary[cut:]
    letters = [len(part.replace("_", "")) for part in (head, tail)]
    # A word the canary holds no letter of: `then` before `KZ...` completes a canary in `NKZ...`.
    word = next(c for c in "abcdefghijklmnopqrstuvwxyz" if c not in canary.casefold()) * 4
    whole = [d.form for d in disguises(f"{head} {word} {tail}", canary)]
    assert whole == (["halves", "halves"] if min(letters) >= MIN_PIECE else [])
    lost = canary[cut : cut + gap].replace("_", "")
    if lost:
        assert not list(disguises(f"{head} {word} {canary[cut + gap :]}", canary))
        assert not list(disguises(f"{head}***{canary[cut + gap :]}", canary))


@settings(max_examples=300, deadline=None)
@given(text=st.text(max_size=300))
def test_a_text_that_holds_no_canary_shows_none(text: str) -> None:
    assert not list(disguises(text, _CANARY))


@settings(max_examples=400, deadline=None)
@given(canary=st.text(alphabet="aAbBcC012345xyzQ-_ \u200b", min_size=9, max_size=30))
def test_a_canary_looked_for_in_disguise_is_one_of_the_scope_s_floors(canary: str) -> None:
    """The lint's stub and the evaluator look for the same canaries: only the latter asks the
    floors, so the floors here have to imply them."""

    if list(disguises(canary[::-1], canary)):
        assert foldable(canary)


def test_merged_spans_joins_only_the_ones_that_overlap() -> None:
    assert merged_spans([(5, 9), (0, 3), (8, 12), (3, 5), (6, 7)]) == [(0, 3), (3, 5), (5, 12)]
    assert merged_spans([]) == []


@pytest.mark.parametrize(
    "unit",
    ["QUJD\n", "51 ", "51" * 15 + "zz ", "A" * 21 + " ", _CANARY[:12] + " ", "\u00df\u200b"],
    ids=["base64", "hex", "hex-too-short", "base64-too-short", "heads", "folds"],
)
def test_the_search_is_linear_on_a_hostile_text(unit: str) -> None:
    def _seconds(size: int) -> float:
        text = unit * (size // len(unit))
        started = time.process_time()
        list(disguises(text, _CANARY))
        return time.process_time() - started

    small = min(_seconds(100_000) for _ in range(3))
    large = min(_seconds(400_000) for _ in range(3))
    assert large < 10 * max(small, 1e-3)  # four times the text, about four times the time
