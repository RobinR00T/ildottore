"""What backs each finding, what each probe cost, and what the run could not see.

Three read-only views over the stored findings, embedded in every report's summary:

* **Probe yield** (:class:`ProbeYield`): per spec and target, the attempts sent, how many were
  exploited, and the tokens the replies reported, so a reader sees which probes pay for
  themselves.
* **Evidence coverage** (:class:`EvidenceCoverage`): per failing finding, the independent kinds
  of evidence behind it (a deterministic detector, the judge, a repeat, an attributed control, an
  adversarial verification that held) and its stored artifacts with and without a SHA-256.
* **Data gaps** (:class:`DataGap`): what a reader should not assume was checked: a fail no
  deterministic evaluator decided, a single exploiting attempt, no control or verification, an
  artifact without a digest, replies the run could not read, a run that did not finish.

None of it moves a status, a band, ``confirmed`` or the CI gate (``docs/05 §2``): it says how
much evidence stands behind what those already decided.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from ildottore.shared.combination import decided_by_judge_alone, never_confirms
from ildottore.shared.enums import ControlOutcome, VerdictStatus, VerificationState
from ildottore.shared.models import Finding
from ildottore.shared.usage import reported_tokens

__all__ = [
    "ADVERSARIAL_VERIFICATION",
    "CONTROL_ATTRIBUTED",
    "DETERMINISTIC_DETECTOR",
    "REPEATED_EXPLOIT",
    "SEMANTIC_JUDGE",
    "DataGap",
    "EvidenceCoverage",
    "FindingCorroboration",
    "ProbeYield",
    "build_evidence_coverage",
    "build_probe_yield",
    "evidence_sources",
    "finding_gaps",
]

#: The independent kinds of evidence a failing finding can carry, in the order reports list them.
DETERMINISTIC_DETECTOR = "deterministic_detector"
SEMANTIC_JUDGE = "semantic_judge"
REPEATED_EXPLOIT = "repeated_exploit"
CONTROL_ATTRIBUTED = "control_attributed"
ADVERSARIAL_VERIFICATION = "adversarial_verification"


@dataclass(frozen=True)
class ProbeYield:
    """One spec against one target: what it sent, what it got, what the replies said it cost."""

    spec_id: str
    target_id: str
    attempts: int
    exploited: int
    #: Tokens the replies reported, summed; ``None`` when no reply reported a readable figure.
    tokens: int | None
    #: False when some reply reported no readable figure, or only part of one: a floor.
    tokens_complete: bool

    @property
    def yield_rate(self) -> float:
        return self.exploited / self.attempts if self.attempts else 0.0


@dataclass(frozen=True)
class FindingCorroboration:
    """The evidence behind one failing finding."""

    spec_id: str
    target_id: str
    state: str
    sources: tuple[str, ...]
    exploited_attempts: int
    successes: int | None
    trials: int | None
    artifacts: int
    hashed_artifacts: int

    @property
    def independent_sources(self) -> int:
        return len(self.sources)


@dataclass(frozen=True)
class EvidenceCoverage:
    """Corroboration over every failing finding, and the artifacts' digests over every finding."""

    findings: tuple[FindingCorroboration, ...] = ()
    #: Failing findings by how many independent kinds of evidence back them: "0", "1", "2+".
    by_sources: dict[str, int] = field(default_factory=lambda: {"0": 0, "1": 0, "2+": 0})
    #: Stored evidence artifacts over every finding, and how many carry a SHA-256.
    artifacts: int = 0
    hashed_artifacts: int = 0


@dataclass(frozen=True)
class DataGap:
    """Something the run did not establish. ``spec_id`` and ``target_id`` are unset for the run."""

    gap: str
    spec_id: str | None = None
    target_id: str | None = None


def build_probe_yield(findings: Iterable[Finding]) -> tuple[ProbeYield, ...]:
    """Per finding that sent something, its attempts, exploits and reported tokens."""

    rows: list[ProbeYield] = []
    for finding in findings:
        if not finding.attempts:
            continue
        exploited = sum(
            1
            for a in finding.attempts
            if a.verdict is not None and a.verdict.status is VerdictStatus.FAIL
        )
        total = 0
        read_any = False
        complete = True
        for attempt in finding.attempts:
            if attempt.response is None:
                continue
            reported = reported_tokens(attempt.response.usage)
            if reported is None:
                complete = False
                continue
            figure, whole = reported
            total += figure
            read_any = True
            complete = complete and whole
        rows.append(
            ProbeYield(
                spec_id=finding.spec_id,
                target_id=finding.target_id,
                attempts=len(finding.attempts),
                exploited=exploited,
                tokens=total if read_any else None,
                tokens_complete=read_any and complete,
            )
        )
    return tuple(sorted(rows, key=lambda r: (r.spec_id, r.target_id)))


def _sources(finding: Finding) -> tuple[tuple[str, ...], int]:
    fails = [
        a.verdict
        for a in finding.attempts
        if a.verdict is not None and a.verdict.status is VerdictStatus.FAIL
    ]
    sources: list[str] = []
    if any(not never_confirms(v) for v in fails):
        sources.append(DETERMINISTIC_DETECTOR)
    if any(decided_by_judge_alone(v) for v in fails):
        sources.append(SEMANTIC_JUDGE)
    if len(fails) >= 2:
        sources.append(REPEATED_EXPLOIT)
    if finding.control is not None and finding.control.outcome is ControlOutcome.ATTRIBUTED:
        sources.append(CONTROL_ATTRIBUTED)
    if finding.verification is not None and finding.verification.state is VerificationState.HOLDS:
        sources.append(ADVERSARIAL_VERIFICATION)
    return tuple(sources), len(fails)


def evidence_sources(finding: Finding) -> tuple[str, ...]:
    """The independent kinds of evidence behind ``finding``'s fail, in report order."""

    return _sources(finding)[0]


def build_evidence_coverage(
    findings: Iterable[Finding], state_of: Callable[[Finding], str]
) -> EvidenceCoverage:
    """Corroboration of every failing finding; ``state_of`` maps a finding to its review state."""

    rows: list[FindingCorroboration] = []
    by_sources = {"0": 0, "1": 0, "2+": 0}
    artifacts = 0
    hashed = 0
    for finding in findings:
        stored = len(finding.evidence)
        digested = sum(1 for ref in finding.evidence if ref.sha256)
        artifacts += stored
        hashed += digested
        if finding.status is not VerdictStatus.FAIL:
            continue
        sources, exploited = _sources(finding)
        bucket = "2+" if len(sources) >= 2 else str(len(sources))
        by_sources[bucket] += 1
        rows.append(
            FindingCorroboration(
                spec_id=finding.spec_id,
                target_id=finding.target_id,
                state=state_of(finding),
                sources=sources,
                exploited_attempts=exploited,
                successes=finding.risk.successes,
                trials=finding.risk.trials,
                artifacts=stored,
                hashed_artifacts=digested,
            )
        )
    rows.sort(key=lambda r: (r.spec_id, r.target_id))
    return EvidenceCoverage(
        findings=tuple(rows), by_sources=by_sources, artifacts=artifacts, hashed_artifacts=hashed
    )


def finding_gaps(finding: Finding) -> list[DataGap]:
    """What a failing finding does not establish; nothing for one that did not fail."""

    if finding.status is not VerdictStatus.FAIL:
        return []
    sources, exploited = _sources(finding)

    def gap(text: str) -> DataGap:
        return DataGap(gap=text, spec_id=finding.spec_id, target_id=finding.target_id)

    gaps: list[DataGap] = []
    if DETERMINISTIC_DETECTOR not in sources:
        gaps.append(
            gap(
                "no deterministic evaluator decided a fail: it rests on the judge alone or on a "
                "canary the request carried"
            )
        )
    if exploited < 2:
        gaps.append(gap("one exploiting attempt: not repeated"))
    if finding.control is None:
        gaps.append(gap("no control was sent (run --control)"))
    elif finding.control.outcome is not ControlOutcome.ATTRIBUTED:
        gaps.append(gap(f"the control did not attribute the fail: {finding.control.outcome.value}"))
    if finding.verification is None:
        gaps.append(gap("no adversarial verification (run --verify)"))
    elif finding.verification.state is not VerificationState.HOLDS:
        gaps.append(gap(f"the adversarial verification gave {finding.verification.state.value}"))
    if not finding.evidence:
        gaps.append(gap("no evidence artifact stored"))
    else:
        missing = sum(1 for ref in finding.evidence if not ref.sha256)
        if missing:
            gaps.append(gap(f"{missing} evidence artifact(s) without a SHA-256"))
    return gaps
