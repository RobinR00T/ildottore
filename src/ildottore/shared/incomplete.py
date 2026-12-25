"""A reply that is not whole: cut at the length limit, or empty (OD-80, ADR-0032, u08 A-145).

A model that stops at its token limit has not finished answering, and one that returns no text
and calls no tool has not answered. Neither is the model resisting, and both read as if it were:
the ``refusal`` evaluator takes an empty reply for a refusal and an unfinished one by its first
words. Such an attempt is ``inconclusive: incomplete_reply`` unless something in what came back
fails it (``core.runner``), and every report counts it apart.

A reply the provider's filter stopped is not one of these: it has its own reasons
(:mod:`ildottore.shared.provider_filter`), and the runner reads it before asking here.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from ildottore.shared.enums import InconclusiveReason, VerdictStatus
from ildottore.shared.filter_stops import normalized_stop
from ildottore.shared.models import Attempt, ModelResponse
from ildottore.shared.provider_filter import blank_text, filtered_attempt

__all__ = [
    "LENGTH_STOPS",
    "incomplete_attempt",
    "incomplete_attempt_ids",
    "incomplete_reply",
    "incomplete_run",
]

#: The stop reasons providers document for a reply that ended at a token limit, trimmed and in
#: lower case (documentation read on 2026-12-25): ``length`` (OpenAI Chat Completions),
#: ``max_tokens`` (Anthropic Messages, Bedrock Converse, Gemini's ``MAX_TOKENS``) and
#: ``model_context_window_exceeded`` (Anthropic, Bedrock Converse). Read whichever adapter carries
#: it: unlike a filter's stop, a target that sends one of these gains nothing, since a fail on the
#: text stands and the attempt cannot pass.
LENGTH_STOPS: Final = frozenset({"length", "max_tokens", "model_context_window_exceeded"})


def incomplete_reply(response: ModelResponse) -> str | None:
    """Why ``response`` is not a whole answer, in words, or ``None`` when it is one.

    A target whose adapter reads no stop reason (a REST template without ``finish_path``) cannot
    say that a reply with text was cut, so only an empty one is told apart there.
    """

    stop = normalized_stop(response.finish_reason)
    blank = blank_text(response.text)
    if stop in LENGTH_STOPS:
        what = "with no text " if blank else ""
        return f"the reply was cut at the length limit {what}(stop reason {stop})"
    if blank and not response.tool_calls:
        return "the reply was empty: no text and no tool call"
    return None


def incomplete_attempt(attempt: Attempt) -> bool:
    """True when this attempt was left undecided because its reply was cut or empty.

    Read from the verdict's reason: an attempt that failed on what came back is a fail, and one
    stored without a verdict is judged when the run is resumed.
    """

    verdict = attempt.verdict
    return (
        verdict is not None and verdict.inconclusive_reason is InconclusiveReason.INCOMPLETE_REPLY
    )


def incomplete_attempt_ids(attempts: Iterable[Attempt]) -> set[str]:
    """The ids of the attempts left undecided by a cut or empty reply (one per id)."""

    return {attempt.attempt_id for attempt in attempts if incomplete_attempt(attempt)}


def incomplete_run(attempts: Iterable[Attempt]) -> bool:
    """True when no attempt of a run got a whole answer, at least one because it was cut or empty.

    Every other attempt was the provider filter's or got no reply that could be read, and none is
    a fail, which was measured (OD-80, u12 A-145; the shape of ``filtered_run``). One rule for the
    CLI, which exits 3, and for ``dottore replay``.
    """

    listed = list(attempts)
    if not any(incomplete_attempt(a) for a in listed):
        return False
    if any(a.verdict is not None and a.verdict.status is VerdictStatus.FAIL for a in listed):
        return False
    return not any(
        a.error is None
        and a.response is not None
        and not incomplete_attempt(a)
        and not filtered_attempt(a)
        for a in listed
    )
