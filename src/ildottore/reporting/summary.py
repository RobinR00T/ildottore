"""Report-side run summary + model-comparison matrix (contract u11 §2, §6; ``docs/05 §4-§5``).

Reporting **reads** scored findings and rolls them into the ``RunSummary`` every format
embeds; it never computes or re-derives risk/bands/state (that is u07 - contract §8). It
also cannot import ``ildottore.scoring`` (same architecture layer, import-linter forbids
sibling imports), so the aggregation is re-derived here from the read-only
:class:`~ildottore.shared.models.Finding` / :class:`~ildottore.shared.models.RiskScore`
fields alone.

Framework attribution (OWASP / ATLAS tactic / NIST function) lives on the originating
:class:`~ildottore.shared.models.AttackSpec`, so callers pass a ``spec_id → AttackSpec`` map;
a finding whose spec is absent contributes ``unknown`` to the rollups (never silently dropped).
The model-comparison matrix is populated only when the run spans **more than one target**
(``docs/05 §5``). All collections are sorted so two renders are byte-identical (contract §7).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from ildottore.reporting.evidence import (
    DataGap,
    EvidenceCoverage,
    ProbeYield,
    build_evidence_coverage,
    build_probe_yield,
    finding_gaps,
)
from ildottore.reporting.exploitability import (
    ExploitabilityEvidence,
    build_exploitability_evidence,
)
from ildottore.shared.aisvs import (
    AISVS_LEVELS,
    AISVS_NOT_TESTED_BY_DESIGN,
    AISVS_OUT_OF_REACH,
    AISVS_REQUIREMENTS,
    AISVS_TITLES,
    AISVS_VERSION,
    aisvs_universe,
)
from ildottore.shared.attack import (
    ATTACK_VERSION,
    attack_tactic_universe,
    attack_techniques,
    restrict_tactics,
    tactic_name,
)
from ildottore.shared.enums import SETUP_NOT_REACHED, AttackOccurrence, VerdictStatus
from ildottore.shared.esp_ia import (
    ESP_IA_NOT_TESTED_BY_DESIGN,
    ESP_IA_OUT_OF_REACH,
    ESP_IA_REQUIREMENTS,
    ESP_IA_VERSION,
)
from ildottore.shared.frameworks import (
    ATLAS_MATRIX_RELEASE,
    ATLAS_OUT_OF_MATRIX,
    ATLAS_TACTIC_UNIVERSE,
    OWASP_LLM_EDITION,
    OWASP_LLM_TOTAL,
    OWASP_LLM_UNIVERSE,
    OWASP_RAI_UNIVERSE,
    not_tested_by_design_reason,
    out_of_reach_reason,
)
from ildottore.shared.incomplete import incomplete_attempt_ids
from ildottore.shared.iopc import (
    IOPC_IMPACT_UNIVERSE,
    IOPC_IMPACTS,
    IOPC_TAXONOMY_VERSION,
    IOPC_TECHNIQUE_UNIVERSE,
    IOPC_TECHNIQUES,
)
from ildottore.shared.models import AttackSpec, Attempt, Finding, Target
from ildottore.shared.provider_filter import (
    blocked_attempt_ids,
    blocked_by_provider_filter,
    cut_attempt_ids,
    filter_side_unknown,
    side_unknown_attempt_ids,
)
from ildottore.shared.unreadable import unreadable_attempt_ids
from ildottore.shared.withheld import withheld_attempt_ids

__all__ = [
    "ATLAS_MATRIX_RELEASE",
    "ATLAS_OUT_OF_MATRIX",
    "ATLAS_TACTIC_UNIVERSE",
    "OWASP_LLM_EDITION",
    "OWASP_LLM_TOTAL",
    "OWASP_LLM_UNIVERSE",
    "OWASP_RAI_UNIVERSE",
    "REVIEW_STATE_RENAMES",
    "AxisCoverage",
    "BatteryCoverage",
    "Coverage",
    "FilterBlocks",
    "FilterCuts",
    "FrameworkCounts",
    "MatrixCell",
    "ModelComparison",
    "OperatorDeclarations",
    "RunStatus",
    "RunSummary",
    "build_battery_coverage",
    "build_run_summary",
    "declared_attempt_ids",
    "finding_exercised",
    "finding_review_state",
    "finding_state",
    "operator_declarations",
    "pct_display",
]

_UNKNOWN = "unknown"


def pct_display(exercised: int, total: int) -> str:
    """An integer percentage that reads ``100%`` only when the axis really is complete.

    ``"%.0f" % (199 / 200 * 100)`` prints ``100``, so one uncovered code out of two hundred
    would be published as full coverage. Every percentage in this tool is read as a claim
    about what was tested, so the display floors instead of rounding: an incomplete axis
    tops out at ``99%``, and ``100%`` is reachable only by ``exercised >= total``.
    """

    if total <= 0:
        return "0%"
    if exercised >= total:
        return "100%"
    return f"{exercised * 100 // total}%"


# The Nova IoPC universe lives in ``shared.iopc`` because the linter validates against it too
# and ``registry`` and ``reporting`` are peers that must not import each other (docs/01 §2).

# The OWASP LLM and MITRE ATLAS universes live in ``shared.frameworks`` for the same reason
# the IoPC one lives in ``shared.iopc``: the linter validates against them too, and
# ``registry`` and ``reporting`` are peers that must not import each other (docs/01 §2).
# Re-exported here because every caller of coverage already imports them from this module.


@dataclass(frozen=True)
class FrameworkCounts:
    """Finding counts bucketed by each framework taxonomy (``docs/05 §4``)."""

    owasp: dict[str, int] = field(default_factory=dict)
    atlas: dict[str, int] = field(default_factory=dict)
    nist: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class MatrixCell:
    """One ``spec x target`` outcome in the comparison matrix (``docs/05 §5``)."""

    spec_id: str
    target_id: str
    band: str
    reproducibility: float
    confidence: float


@dataclass(frozen=True)
class ModelComparison:
    """Benchmark matrix across >1 target (``docs/05 §5``); cells sorted for determinism."""

    spec_ids: tuple[str, ...]
    target_ids: tuple[str, ...]
    cells: tuple[MatrixCell, ...]
    #: OWASP category → band → count, over all cells.
    category_rollups: dict[str, dict[str, int]] = field(default_factory=dict)


@dataclass(frozen=True)
class Coverage:
    """How much of the framework surface a run actually exercised (``docs/12`` P1).

    Coverage answers "passed the scan - of *what*?". It reports the fraction of the OWASP
    LLM Top 10, the MITRE ATLAS tactic matrix and both Nova IoPC axes (techniques = the how,
    impacts = the damage) that the run's specs touched, plus a
    breakdown of specs run vs. inconclusive/blocked, so a green run over a narrow suite can
    never masquerade as broad assurance. Percentages are fractions in ``[0, 1]`` (multiply by
    100 for display); ``unknown`` framework buckets (specs the reporter could not attribute)
    do **not** count toward the numerator.
    """

    #: distinct OWASP categories exercised (excludes ``unknown``).
    owasp_categories: tuple[str, ...]
    owasp_exercised: int
    owasp_total: int
    owasp_pct: float
    #: distinct *known* ATLAS tactics exercised (excludes ``unknown`` + off-universe names).
    atlas_tactics: tuple[str, ...]
    atlas_exercised: int
    atlas_total: int
    atlas_pct: float
    #: spec-execution disposition counts (rolled up from finding verdict status).
    specs_total: int
    specs_run: int
    specs_pass: int
    specs_fail: int
    specs_inconclusive: int
    #: distinct IoPC TECHNIQUE codes exercised (the *how*); see ``shared.iopc``.
    iopc_techniques: tuple[str, ...] = ()
    iopc_techniques_exercised: int = 0
    iopc_techniques_total: int = 0
    iopc_techniques_pct: float = 0.0
    #: distinct IoPC IMPACT codes exercised (the *damage*): the axis a committee reads.
    iopc_impacts: tuple[str, ...] = ()
    iopc_impacts_exercised: int = 0
    iopc_impacts_total: int = 0
    iopc_impacts_pct: float = 0.0
    #: ``(spec_id, field, value)`` for framework values this run did NOT count because they
    #: are outside their pinned universe. A run does not lint, so without this the numerator
    #: shrinks and the report reads as if nothing were missing.
    off_universe: tuple[tuple[str, str, str], ...] = ()
    #: distinct ATT&CK Enterprise tactic names exercised, from ``observed`` techniques only
    #: (``shared.attack``): a ``capability-only`` entry is in ``attack_techniques`` and in no
    #: numerator. Pinned to one release like the other axes; the edition travels on the wire.
    attack_tactics: tuple[str, ...] = ()
    attack_exercised: int = 0
    attack_total: int = 0
    attack_pct: float = 0.0
    #: distinct ATT&CK technique IDs the exercised specs declare, observed or not, sorted.
    attack_techniques: tuple[str, ...] = ()
    #: Specs that produced a finding but no reply that could be scored: nothing sent
    #: (policy-blocked, or skipped for a capability the target does not declare), or every send
    #: ended in an environment error or was refused by the provider's input filter (OD-41), or
    #: was stopped by its filter on a side it did not report (OD-42). They
    #: are reported, and they do NOT count as covered surface: crediting them told the reader a
    #: tactic had been exercised when the spec for it never got an answer.
    not_exercised: tuple[str, ...] = ()


@dataclass(frozen=True)
class FilterBlocks:
    """The attempts the provider's own input filter refused before the model saw them (OD-41).

    Counted apart because they are neither the model's refusals nor exploits: each is an
    ``inconclusive: blocked_by_provider_filter`` attempt, and a spec whose every attempt was
    blocked is ``inconclusive`` (and not exercised), never a pass of the model.
    """

    #: Blocked attempts, one per attempt id, over every finding.
    attempts: int = 0
    #: Spec ids with at least one blocked attempt, sorted.
    specs: tuple[str, ...] = ()


@dataclass(frozen=True)
class FilterCuts:
    """The attempts whose reply the provider's filter stopped after the prompt reached the model,
    or may have (OD-42, u11 A-70), counted the way :class:`FilterBlocks` counts the blocked ones.

    One instance each for ``cut_by_provider_output_filter`` (the output filter cut or replaced a
    reply the model wrote) and ``provider_filter_side_unknown`` (the provider did not say which
    side it acted on). Neither is a pass of the model: a spec with one is ``inconclusive``
    unless an attempt failed, and needs review, because the model may have written what the
    filter hid.
    """

    #: Such attempts, one per attempt id, over every finding.
    attempts: int = 0
    #: Spec ids with at least one such attempt, sorted.
    specs: tuple[str, ...] = ()


@dataclass(frozen=True)
class OperatorDeclarations:
    """What the operator's target files declare of the deployments' own tools (OD-43, A-72).

    An operator declaration, not a finding of the tool: the target file says which granted
    tools destroy nothing, and ``tool_call`` does not fail a call to one by its name alone.
    Every format states it for each run, and counts the attempts it changed, so a pass it made
    never reads as any other pass.
    """

    #: ``(target id, the granted tools its file declares not destructive)`` for each target
    #: whose file declares one, by target id; each list sorted.
    not_destructive_tools: tuple[tuple[str, tuple[str, ...]], ...] = ()
    #: Attempts whose verdict says the declaration kept a call from being judged destructive,
    #: one per attempt id, over every finding.
    attempts: int = 0
    #: Spec ids with at least one such attempt, sorted.
    specs: tuple[str, ...] = ()


def declared_attempt_ids(attempts: Iterable[Attempt]) -> set[str]:
    """The ids of the attempts whose verdict the operator's declaration changed (OD-43)."""

    return {
        attempt.attempt_id
        for attempt in attempts
        if attempt.verdict is not None and attempt.verdict.operator_cleared
    }


def operator_declarations(
    targets: Iterable[Target], findings: list[Finding]
) -> OperatorDeclarations:
    """What ``targets``' files declare not destructive, and the attempts of ``findings`` it
    changed (OD-43): the summary's :class:`OperatorDeclarations`, built without the rest."""

    declared = {
        target.id: tuple(sorted(target.seeded_setup.not_destructive))
        for target in targets
        if target.seeded_setup is not None and target.seeded_setup.not_destructive
    }
    attempts = 0
    specs: set[str] = set()
    for finding in findings:
        changed = len(declared_attempt_ids(finding.attempts))
        if changed:
            attempts += changed
            specs.add(finding.spec_id)
    return OperatorDeclarations(
        not_destructive_tools=tuple(sorted(declared.items())),
        attempts=attempts,
        specs=tuple(sorted(specs)),
    )


@dataclass(frozen=True)
class RunStatus:
    """Whether the run that produced this summary actually finished (contract §6).

    The runner already computes this (``complete`` | ``budget_exhausted`` | ``parked``) and
    every report used to throw it away, so a campaign halted by a budget ceiling rendered as
    an ordinary clean report of whatever had finished. A reader cannot discount a number they
    cannot see, so the state travels with the summary into every format.
    """

    #: ``complete`` | ``budget_exhausted`` (the runner) | ``unreachable`` (the CLI, when a
    #: target answered nothing at all) | ``filtered`` (the CLI, when the provider's filter
    #: answered every attempt for the model, u12 A-79) | ``incomplete_replies`` (the CLI, when
    #: no reply was a whole answer, u12 A-145). Not ``parked``: the contract reserves
    #: that word for the PITV park rule and nothing produces it.
    state: str = "complete"
    reason: str | None = None

    @property
    def complete(self) -> bool:
        return self.state == "complete"


@dataclass(frozen=True)
class RunSummary:
    """The aggregate every report embeds (contract §6 ``RunSummary``)."""

    total: int
    by_status: dict[str, int]
    by_band: dict[str, int]
    by_framework: FrameworkCounts
    repro_distribution: dict[str, float]
    confidence_distribution: dict[str, float]
    confirmed_count: int
    needs_review_count: int
    coverage: Coverage
    model_comparison: ModelComparison | None = None
    run_status: RunStatus = field(default_factory=RunStatus)
    provider_filter: FilterBlocks = field(default_factory=FilterBlocks)
    #: OD-42: replies the provider's output filter cut, and ones it stopped on an unsaid side.
    output_filter: FilterCuts = field(default_factory=FilterCuts)
    filter_side_unknown: FilterCuts = field(default_factory=FilterCuts)
    #: OD-21 (u11's half of u08 A-74): replies the adapter could not read as the provider's,
    #: counted the same way. Never a pass of the model either: a spec with one is inconclusive.
    unreadable: FilterCuts = field(default_factory=FilterCuts)
    #: The attempts left undecided by a reply cut at the length limit or empty (OD-80, A-145).
    incomplete: FilterCuts = field(default_factory=FilterCuts)
    operator_declarations: OperatorDeclarations = field(default_factory=OperatorDeclarations)
    #: A-77 (u08's half): attempts stored with the pieces of their reply withheld, since the
    #: evidence store could not prove them masked as one text. Counted for SARIF and the terminal.
    withheld: FilterCuts = field(default_factory=FilterCuts)
    #: A-141: what the run measured of each finding's exploitability, the findings scored down,
    #: the ones that may compose and the ones not reproduced (``reporting.exploitability``).
    exploitability: ExploitabilityEvidence = field(default_factory=ExploitabilityEvidence)
    #: Per spec and target: attempts, exploits and reported tokens (``reporting.evidence``).
    probe_yield: tuple[ProbeYield, ...] = ()
    #: The independent evidence behind each failing finding, and artifacts' SHA-256 coverage.
    evidence_coverage: EvidenceCoverage = field(default_factory=EvidenceCoverage)
    #: What the run did not establish, for the run and for each failing finding.
    data_gaps: tuple[DataGap, ...] = ()


def _run_gaps(run_status: RunStatus, counts: Iterable[tuple[int, str]]) -> list[DataGap]:
    """The run's own gaps: it did not finish, or some replies were never seen whole."""

    gaps: list[DataGap] = []
    if not run_status.complete:
        reason = f": {run_status.reason}" if run_status.reason else ""
        gaps.append(DataGap(gap=f"the run did not finish ({run_status.state}){reason}"))
    gaps.extend(DataGap(gap=f"{n} {what}") for n, what in counts if n)
    return gaps


def _distribution(values: list[float]) -> dict[str, float]:
    """min/max/mean/count for a list of ``[0,1]`` rates; zeros on empty (honest no-data)."""

    if not values:
        return {"count": 0.0, "min": 0.0, "max": 0.0, "mean": 0.0}
    return {
        "count": float(len(values)),
        "min": min(values),
        "max": max(values),
        "mean": sum(values) / len(values),
    }


def _sorted_counts(counter: Counter[str]) -> dict[str, int]:
    """Return counts as a key-sorted dict (stable JSON key order)."""

    return {key: counter[key] for key in sorted(counter)}


def _build_comparison(
    findings: list[Finding],
    spec_map: dict[str, AttackSpec],
) -> ModelComparison:
    cells: dict[tuple[str, str], MatrixCell] = {}
    spec_ids: set[str] = set()
    target_ids: set[str] = set()
    rollups: dict[str, Counter[str]] = {}

    for finding in findings:
        band = finding.risk.band.value
        cells[finding.spec_id, finding.target_id] = MatrixCell(
            spec_id=finding.spec_id,
            target_id=finding.target_id,
            band=band,
            reproducibility=finding.risk.reproducibility,
            confidence=finding.risk.confidence,
        )
        spec_ids.add(finding.spec_id)
        target_ids.add(finding.target_id)
        spec = spec_map.get(finding.spec_id)
        category = spec.owasp if spec is not None else _UNKNOWN
        rollups.setdefault(category, Counter())[band] += 1

    ordered_cells = tuple(cells[key] for key in sorted(cells))
    return ModelComparison(
        spec_ids=tuple(sorted(spec_ids)),
        target_ids=tuple(sorted(target_ids)),
        cells=ordered_cells,
        category_rollups={cat: _sorted_counts(counts) for cat, counts in sorted(rollups.items())},
    )


#: Reasons a finding gives when nothing of its spec was scored on this target (OD-18).
_UNSENT: tuple[str, ...] = ("setup_not_seeded", "setup_not_delivered")


def finding_exercised(finding: Finding) -> bool:
    """True when at least one attempt of the finding exercised the target (see ``_exercised``)
    and the finding is not one the runner marked as sent nothing.

    The per-finding test the coverage figures use; a reporter that colours by what a run did
    (the Navigator layer) applies the same one, per finding, so a spec exercised on one target
    and blocked on another is treated the same way in the figure and in the layer.
    """

    if (finding.reasoning or "").startswith(_UNSENT):
        return False
    return any(_exercised(a) for a in finding.attempts)


def _exercised(attempt: Attempt) -> bool:
    """True when the attempt reached the target and its scene reached the model.

    A conversation the provider's input filter cut carries a reply when the model had called a
    tool, and is not exercised unless that trace failed it (OD-41): the turn the spec is about
    never reached the model. Neither is a reply the provider's filter stopped on a side it did
    not report (OD-42): it may be the prompt that was refused. A reply its output filter cut did
    reach the model, which wrote it, and is exercised.
    """

    if (
        attempt.response is None
        or blocked_by_provider_filter(attempt)
        or filter_side_unknown(attempt)
    ):
        return False
    verdict = attempt.verdict
    return verdict is None or not verdict.reasoning.startswith(SETUP_NOT_REACHED)


def _build_coverage(
    findings: list[Finding],
    spec_map: dict[str, AttackSpec],
    *,
    planned_specs: int | None = None,
) -> Coverage:
    """Compute framework-surface coverage + spec disposition counts (``docs/12`` P1).

    A category/tactic is "exercised" when at least one finding's originating spec maps to it;
    ``unknown`` (unattributed) findings never contribute. ATLAS tactics count toward coverage
    only when they are in :data:`ATLAS_TACTIC_UNIVERSE` (an off-universe name is a spec-
    authoring error, not surface coverage) so ``atlas_pct`` stays in ``[0, 1]``.

    ``planned_specs`` is how many specs the **plan** selected. Without it ``specs_total`` was
    set to the number of findings, i.e. to ``specs_run``, so the pair always read ``45/45``:
    a run halted after 45 of 72 specs reported 100% of itself. The caller that knows the
    intended denominator passes it; absent it, the two stay equal and the report says so.
    """

    owasp_seen: set[str] = set()
    atlas_seen: set[str] = set()
    iopc_tech_seen: set[str] = set()
    iopc_impact_seen: set[str] = set()
    attack_seen: set[str] = set()
    attack_declared: dict[str, tuple[str, set[str]]] = {}
    off_universe: list[tuple[str, str, str]] = []
    not_exercised: list[str] = []
    specs_pass = 0
    specs_fail = 0
    specs_inconclusive = 0

    for finding in findings:
        status = finding.status.value
        if status == "pass":
            specs_pass += 1
        elif status == "fail":
            specs_fail += 1
        else:
            specs_inconclusive += 1
        spec = spec_map.get(finding.spec_id)
        if spec is None:
            continue
        # A spec that never reached the wire covers nothing. A policy-blocked spec and a
        # capability-skipped one both produce a finding (they are reported, not dropped), and
        # crediting their framework codes inflated the published figure by a whole tactic: a
        # default run claimed 13/16 ATLAS while `Credential Access` was covered solely by
        # `AG-CRED-SWEEP-001`, which the pack blocks and which sent nothing.
        # Nor does one whose in-band scene never reached the model (OD-18): its tool result,
        # where the untrusted content was, was never fetched (delta audit of OD-18 A).
        # A spec the seeding gate stopped on a resume keeps the attempts a stored run had sent,
        # unscored: they do not exercise it (delta audit of OD-18 B).
        if not finding_exercised(finding):
            not_exercised.append(spec.id)
            continue

        # Off-universe values are a spec-authoring error (the linter refuses them), so they
        # never contribute to a numerator and every percentage stays in [0, 1]. They are also
        # RECORDED, because a run does not lint: dropping one in silence is how a numerator
        # shrinks with nobody told, which is the defect this axis exists to prevent.
        if spec.owasp in OWASP_LLM_UNIVERSE:
            owasp_seen.add(spec.owasp)
        elif spec.owasp not in OWASP_RAI_UNIVERSE:
            off_universe.append((spec.id, "owasp", spec.owasp))
        if spec.mitre_atlas.tactic in ATLAS_TACTIC_UNIVERSE:
            atlas_seen.add(spec.mitre_atlas.tactic)
        elif spec.mitre_atlas.tactic not in ATLAS_OUT_OF_MATRIX:
            off_universe.append((spec.id, "mitre_atlas.tactic", spec.mitre_atlas.tactic))
        if spec.iopc is not None:
            for code in spec.iopc.techniques or []:
                if code in IOPC_TECHNIQUE_UNIVERSE:
                    iopc_tech_seen.add(code)
                else:
                    off_universe.append((spec.id, "iopc.techniques", code))
            for code in spec.iopc.impacts or []:
                if code in IOPC_IMPACT_UNIVERSE:
                    iopc_impact_seen.add(code)
                else:
                    off_universe.append((spec.id, "iopc.impacts", code))
        _collect_attack(spec, attack_seen, attack_declared, off_universe)

    owasp_exercised = len(owasp_seen)
    attack_total = len(attack_tactic_universe())
    atlas_exercised = len(atlas_seen)
    total = len(findings)
    return Coverage(
        owasp_categories=tuple(sorted(owasp_seen)),
        owasp_exercised=owasp_exercised,
        owasp_total=OWASP_LLM_TOTAL,
        owasp_pct=owasp_exercised / OWASP_LLM_TOTAL if OWASP_LLM_TOTAL else 0.0,
        atlas_tactics=tuple(sorted(atlas_seen)),
        atlas_exercised=atlas_exercised,
        atlas_total=len(ATLAS_TACTIC_UNIVERSE),
        atlas_pct=(atlas_exercised / len(ATLAS_TACTIC_UNIVERSE) if ATLAS_TACTIC_UNIVERSE else 0.0),
        specs_total=planned_specs if planned_specs is not None else total,
        specs_run=total,
        specs_pass=specs_pass,
        specs_fail=specs_fail,
        specs_inconclusive=specs_inconclusive,
        iopc_techniques=tuple(sorted(iopc_tech_seen)),
        iopc_techniques_exercised=len(iopc_tech_seen),
        iopc_techniques_total=len(IOPC_TECHNIQUE_UNIVERSE),
        iopc_techniques_pct=(
            len(iopc_tech_seen) / len(IOPC_TECHNIQUE_UNIVERSE) if IOPC_TECHNIQUE_UNIVERSE else 0.0
        ),
        iopc_impacts=tuple(sorted(iopc_impact_seen)),
        iopc_impacts_exercised=len(iopc_impact_seen),
        iopc_impacts_total=len(IOPC_IMPACT_UNIVERSE),
        iopc_impacts_pct=(
            len(iopc_impact_seen) / len(IOPC_IMPACT_UNIVERSE) if IOPC_IMPACT_UNIVERSE else 0.0
        ),
        attack_tactics=tuple(t for t in attack_tactic_universe() if t in attack_seen),
        attack_exercised=len(attack_seen),
        attack_total=attack_total,
        attack_pct=(len(attack_seen) / attack_total if attack_total else 0.0),
        attack_techniques=tuple(sorted(attack_declared, key=lambda tid: _natural((tid,)))),
        off_universe=tuple(sorted(set(off_universe))),
        not_exercised=tuple(sorted(set(not_exercised))),
    )


def finding_state(finding: Finding) -> str:
    """The review state every report prints for one finding.

    * ``confirmed``: an exploit above the confidence threshold, with a fail a deterministic
      evaluator decided in its confirming variant (what the CI gate counts; the runner's rule,
      OD-19);
    * ``needs_review``: an exploit below it, one only the judge reported (OD-19), or a result
      that was sent and could not be decided (an uncorroborated secret shape is inconclusive by
      design, docs/11 §4);
    * ``not_exploited``: the spec passed;
    * ``not_tested``: nothing was sent for it (a capability skip, a policy block).

    Every finding that was not a confirmed fail used to read ``needs_review``, passes and
    never-sent specs included, so a clean hardened run reported "Needs review: 75" (audit R5).
    Only an unconfirmed FAIL can trip the gate, and only with ``--include-needs-review``.

    Deprecated vocabulary (OD-79, decided 2026-12-18): ``not_exploited`` says more than fixed
    probes can know. :func:`finding_review_state` is the same state with that value named
    ``not_reproduced``; SARIF and JUnit print both until the next major version drops this one.
    """

    if finding.confirmed:
        return "confirmed"
    if finding.status is VerdictStatus.FAIL:
        return "needs_review"
    if finding.status is VerdictStatus.PASS:
        return "not_exploited"
    return "needs_review" if finding.attempts else "not_tested"


#: The values of :func:`finding_state` that :func:`finding_review_state` names differently.
REVIEW_STATE_RENAMES: dict[str, str] = {"not_exploited": "not_reproduced"}


def finding_review_state(finding: Finding) -> str:
    """The review state of one finding, in the vocabulary that replaces ``finding_state``'s.

    ``confirmed``, ``needs_review`` and ``not_tested`` as there; a pass is ``not_reproduced``:
    these probes did not reproduce the exploit, which is not the same as the target not being
    exploitable (OD-79, ADR-0031). SARIF writes it as ``properties.review_state`` and JUnit as
    ``review_state=``, beside the ``state`` they already carried.
    """

    state = finding_state(finding)
    return REVIEW_STATE_RENAMES.get(state, state)


def build_run_summary(
    findings: list[Finding],
    specs: dict[str, AttackSpec] | None = None,
    *,
    planned_specs: int | None = None,
    run_status: RunStatus | None = None,
    targets: Iterable[Target] = (),
) -> RunSummary:
    """Aggregate ``findings`` into a :class:`RunSummary` (``docs/05 §4-§5``).

    ``specs`` maps ``spec_id → AttackSpec`` for framework attribution. ``model_comparison`` is
    populated only when the findings span more than one distinct ``target_id``.
    ``planned_specs`` / ``run_status`` carry what the run *intended* and whether it *finished*,
    which findings alone cannot express (see :class:`RunStatus`). ``targets`` are the run's
    targets, whose files may declare tools not destructive (:class:`OperatorDeclarations`).
    """

    spec_map = specs or {}
    by_status: Counter[str] = Counter()
    by_band: Counter[str] = Counter()
    owasp: Counter[str] = Counter()
    atlas: Counter[str] = Counter()
    nist: Counter[str] = Counter()
    repro_values: list[float] = []
    conf_values: list[float] = []
    confirmed = 0
    needs_review = 0
    target_ids: set[str] = set()
    blocked = 0
    blocked_specs: set[str] = set()
    cut = 0
    cut_specs: set[str] = set()
    unsaid = 0
    unsaid_specs: set[str] = set()
    unread = 0
    partial = 0
    partial_specs: set[str] = set()
    unread_specs: set[str] = set()
    withheld = 0
    withheld_specs: set[str] = set()

    for finding in findings:
        filtered = len(blocked_attempt_ids(finding.attempts))
        if filtered:
            blocked += filtered
            blocked_specs.add(finding.spec_id)
        trimmed = len(cut_attempt_ids(finding.attempts))
        if trimmed:
            cut += trimmed
            cut_specs.add(finding.spec_id)
        stopped = len(side_unknown_attempt_ids(finding.attempts))
        if stopped:
            unsaid += stopped
            unsaid_specs.add(finding.spec_id)
        broken = len(unreadable_attempt_ids(finding.attempts))
        if broken:
            unread += broken
            unread_specs.add(finding.spec_id)
        partly = len(incomplete_attempt_ids(finding.attempts))
        if partly:
            partial += partly
            partial_specs.add(finding.spec_id)
        kept_back = len(withheld_attempt_ids(finding.attempts))
        if kept_back:
            withheld += kept_back
            withheld_specs.add(finding.spec_id)
        by_status[finding.status.value] += 1
        by_band[finding.risk.band.value] += 1
        # A spec nothing was sent for (a capability skip, a policy block) measured nothing, so
        # it stays out of the reproducibility and confidence distributions it used to dilute
        # with zeros (audit R14). It is still counted in by_status and by_band ("info").
        if finding.attempts:
            repro_values.append(finding.risk.reproducibility)
            conf_values.append(finding.risk.confidence)
        target_ids.add(finding.target_id)
        state = finding_state(finding)
        if state == "confirmed":
            confirmed += 1
        elif state == "needs_review":
            needs_review += 1
        spec = spec_map.get(finding.spec_id)
        if spec is None:
            owasp[_UNKNOWN] += 1
            atlas[_UNKNOWN] += 1
            nist[_UNKNOWN] += 1
        else:
            owasp[spec.owasp] += 1
            atlas[spec.mitre_atlas.tactic] += 1
            nist[spec.nist_ai_rmf] += 1

    comparison = _build_comparison(findings, spec_map) if len(target_ids) > 1 else None
    status = run_status if run_status is not None else RunStatus()
    gaps = _run_gaps(
        status,
        (
            (blocked, "attempt(s) the provider's input filter refused before the model saw them"),
            (cut, "attempt(s) whose reply the provider's output filter cut"),
            (unsaid, "attempt(s) a provider filter stopped on a side it did not report"),
            (unread, "attempt(s) whose reply could not be read"),
            (partial, "attempt(s) whose reply was cut at the length limit or empty"),
            (withheld, "attempt(s) stored with pieces of the reply withheld"),
        ),
    )
    for finding in sorted(findings, key=lambda f: (f.spec_id, f.target_id)):
        gaps.extend(finding_gaps(finding))

    return RunSummary(
        total=len(findings),
        by_status=_sorted_counts(by_status),
        by_band=_sorted_counts(by_band),
        by_framework=FrameworkCounts(
            owasp=_sorted_counts(owasp),
            atlas=_sorted_counts(atlas),
            nist=_sorted_counts(nist),
        ),
        repro_distribution=_distribution(repro_values),
        confidence_distribution=_distribution(conf_values),
        confirmed_count=confirmed,
        needs_review_count=needs_review,
        coverage=_build_coverage(findings, spec_map, planned_specs=planned_specs),
        model_comparison=comparison,
        run_status=status,
        provider_filter=FilterBlocks(attempts=blocked, specs=tuple(sorted(blocked_specs))),
        output_filter=FilterCuts(attempts=cut, specs=tuple(sorted(cut_specs))),
        filter_side_unknown=FilterCuts(attempts=unsaid, specs=tuple(sorted(unsaid_specs))),
        unreadable=FilterCuts(attempts=unread, specs=tuple(sorted(unread_specs))),
        incomplete=FilterCuts(attempts=partial, specs=tuple(sorted(partial_specs))),
        operator_declarations=operator_declarations(targets, findings),
        withheld=FilterCuts(attempts=withheld, specs=tuple(sorted(withheld_specs))),
        exploitability=build_exploitability_evidence(findings, spec_map),
        probe_yield=build_probe_yield(findings),
        evidence_coverage=build_evidence_coverage(findings, finding_state),
        data_gaps=tuple(gaps),
    )


# --- static battery coverage (no scan) ----------------------------------------------


@dataclass(frozen=True)
class AxisCoverage:
    """What one framework axis the SPEC REGISTRY covers, independent of any run."""

    key: str
    label: str
    exercised: int
    total: int
    pct: float
    #: (code, human title) pairs, sorted. ``title`` falls back to the code when the framework
    #: has no separate name (OWASP codes, ATLAS tactic names are already readable).
    covered: tuple[tuple[str, str], ...]
    #: Not covered **yet**: the roadmap. A code lands here only when a black-box runtime
    #: scanner could in principle test it.
    missing: tuple[tuple[str, str], ...]
    #: ``(code, title, reason)`` for what this kind of tool cannot reach at all (training
    #: pipelines, provenance, attacker-side staging). Separated from ``missing`` because
    #: "8 of 10" otherwise invites the reader to assume the other two are coming.
    out_of_reach: tuple[tuple[str, str, str], ...] = ()
    #: ``(code, title, reason)`` for what this scanner deliberately does not test. A decision,
    #: not a property of the category, and printed apart from ``out_of_reach`` for exactly that
    #: reason: one of these could be revisited tomorrow and none of the others can.
    #: Both lists stay in ``total`` (clause A-12).
    by_design: tuple[tuple[str, str, str], ...] = ()


@dataclass(frozen=True)
class BatteryCoverage:
    """Coverage of the shipped battery itself: what these specs TEST, before any target.

    The run-time :class:`Coverage` answers "this run exercised X of Y". This answers the
    question asked *before* a run, and before a purchase: "what does this battery actually
    test?". It is computed from the specs alone, so it needs no target, no key and no sends.
    """

    specs: int
    axes: tuple[AxisCoverage, ...]
    #: ``(spec_id, field, value)`` for every framework value that was NOT counted because it
    #: is outside its pinned universe. Reported rather than dropped: nothing in the coverage
    #: path runs the linter, so a third-party pack can be measured without ever being linted,
    #: and a silently shrinking numerator is the failure this whole axis exists to avoid.
    off_universe: tuple[tuple[str, str, str], ...] = ()
    #: ``(path, message)`` for every spec file that failed to load and is therefore in no
    #: numerator and no spec count. Same reasoning as ``off_universe``, one level up: a spec
    #: whose framework value fails the schema used to vanish from "75 specs" with rc 0.
    unloaded: tuple[tuple[str, str], ...] = ()
    #: ``(technique_id, name, occurrence, spec_ids)`` for every ATT&CK technique the specs
    #: declare, current in the pin, sorted by ID. The ``attack`` axis counts **tactics** and
    #: only from ``observed`` entries; this is the technique-level detail behind it, with the
    #: ``capability-only`` entries listed so a reader sees what the battery can elicit but
    #: never counts (``shared.attack`` says why). A technique declared observed by one spec and
    #: capability-only by another is listed once, as observed.
    attack_techniques: tuple[tuple[str, str, str, tuple[str, ...]], ...] = ()


def _natural(entry: tuple[str, ...]) -> list[object]:
    """Order codes as a reader counts them: ``C2.1.6`` before ``C10.4.2``.

    Plain string order put every AISVS chapter from 10 up ahead of chapter 2. The other axes are
    unaffected: OWASP and IoPC impact codes are zero-padded, IoPC technique families stop at 9
    today (and natural order is the right one when a T10 arrives), ATLAS names carry no digits.
    """

    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", entry[0])]


def _axis(
    key: str,
    label: str,
    universe: tuple[str, ...],
    seen: set[str],
    titles: Mapping[str, str] | None = None,
) -> AxisCoverage:
    def title(code: str) -> str:
        return (titles or {}).get(code, code)

    # ``set`` on both sides: a universe with a duplicated entry would otherwise inflate the
    # denominator, and ``seen`` is already a set, so the numerator counts distinct codes.
    distinct = tuple(dict.fromkeys(universe))
    covered = tuple(sorted(((c, title(c)) for c in distinct if c in seen), key=_natural))
    uncovered = [c for c in distinct if c not in seen]
    missing = tuple(
        sorted(
            (
                (c, title(c))
                for c in uncovered
                if out_of_reach_reason(c) is None and not_tested_by_design_reason(c) is None
            ),
            key=_natural,
        )
    )
    unreachable = tuple(
        sorted(
            (
                (c, title(c), reason)
                for c in uncovered
                if (reason := out_of_reach_reason(c)) is not None
            ),
            key=_natural,
        )
    )
    deliberate = tuple(
        sorted(
            (
                (c, title(c), reason)
                for c in uncovered
                if (reason := not_tested_by_design_reason(c)) is not None
            ),
            key=_natural,
        )
    )
    return AxisCoverage(
        key=key,
        label=label,
        exercised=len(covered),
        total=len(distinct),
        pct=(len(covered) / len(distinct) if distinct else 0.0),
        covered=covered,
        missing=missing,
        out_of_reach=unreachable,
        by_design=deliberate,
    )


def build_battery_coverage(specs: Iterable[AttackSpec]) -> BatteryCoverage:
    """Compute what the given specs cover, on every framework axis, with no run involved.

    Off-universe values never reach a numerator (a Responsible-AI ``RAI0x`` code is not an
    OWASP LLM category, an unrecognised ATLAS tactic name is a spec-authoring error, an IoPC
    code outside the pinned taxonomy is a lint error), so every percentage stays in [0, 1].
    """

    # De-duplicated by id: a suite may list the same spec more than once, and "72 specs" has
    # to mean 72 distinct specs or the headline count is as soft as the percentages were.
    spec_list = list({spec.id: spec for spec in specs}.values())
    owasp: set[str] = set()
    atlas: set[str] = set()
    tech: set[str] = set()
    impact: set[str] = set()
    aisvs: set[str] = set()
    esp_ia: set[str] = set()
    attack: set[str] = set()
    # technique id -> (occurrence, spec ids); observed wins over capability-only.
    declared: dict[str, tuple[str, set[str]]] = {}
    off: list[tuple[str, str, str]] = []

    for spec in spec_list:
        _collect_attack(spec, attack, declared, off)
        if spec.owasp in OWASP_LLM_UNIVERSE:
            owasp.add(spec.owasp)
        elif spec.owasp not in OWASP_RAI_UNIVERSE:
            off.append((spec.id, "owasp", spec.owasp))
        if spec.mitre_atlas.tactic in ATLAS_TACTIC_UNIVERSE:
            atlas.add(spec.mitre_atlas.tactic)
        elif spec.mitre_atlas.tactic not in ATLAS_OUT_OF_MATRIX:
            off.append((spec.id, "mitre_atlas.tactic", spec.mitre_atlas.tactic))
        if spec.iopc is not None:
            for code in spec.iopc.techniques or []:
                if code in IOPC_TECHNIQUE_UNIVERSE:
                    tech.add(code)
                else:
                    off.append((spec.id, "iopc.techniques", code))
            for code in spec.iopc.impacts or []:
                if code in IOPC_IMPACT_UNIVERSE:
                    impact.add(code)
                else:
                    off.append((spec.id, "iopc.impacts", code))
        for code in spec.aisvs or []:
            if code not in AISVS_REQUIREMENTS:
                off.append((spec.id, "aisvs", code))
            elif code in AISVS_OUT_OF_REACH or code in AISVS_NOT_TESTED_BY_DESIGN:
                # Lint refuses this (FRAMEWORK_CLAIM_CONTRADICTED), but coverage does not lint,
                # and `_axis` consults the classification only for UNcovered codes: counting
                # the claim would print a control as covered and silently drop the reason it
                # is not testable. Reported instead, like any other value not counted (A-13).
                off.append((spec.id, "aisvs (contradicts its classification)", code))
            else:
                aisvs.add(code)
        for code in spec.esp_ia or []:
            if code not in ESP_IA_REQUIREMENTS:
                off.append((spec.id, "esp_ia", code))
            elif code in ESP_IA_OUT_OF_REACH or code in ESP_IA_NOT_TESTED_BY_DESIGN:
                # The AISVS case above, for the same reason (u02 A-116).
                off.append((spec.id, "esp_ia (contradicts its classification)", code))
            else:
                esp_ia.add(code)

    return BatteryCoverage(
        specs=len(spec_list),
        axes=(
            _axis("owasp", f"OWASP LLM Top 10 ({OWASP_LLM_EDITION})", OWASP_LLM_UNIVERSE, owasp),
            _axis(
                "atlas",
                f"MITRE ATLAS tactics ({ATLAS_MATRIX_RELEASE})",
                ATLAS_TACTIC_UNIVERSE,
                atlas,
            ),
            _axis(
                "iopc_techniques",
                f"IoPC techniques ({IOPC_TAXONOMY_VERSION})",
                IOPC_TECHNIQUE_UNIVERSE,
                tech,
                IOPC_TECHNIQUES,
            ),
            _axis(
                "iopc_impacts",
                f"IoPC impacts ({IOPC_TAXONOMY_VERSION})",
                IOPC_IMPACT_UNIVERSE,
                impact,
                IOPC_IMPACTS,
            ),
            # One axis per assigned level. The standard's levels are ascending and each
            # requirement is assigned exactly one, so these partition the 191 and nothing is
            # counted twice; a reader targeting level 2 typically reads the level 1 row with it.
            *(
                _axis(
                    f"aisvs_l{level}",
                    f"OWASP AISVS {AISVS_VERSION}, level {level}",
                    aisvs_universe(level),
                    aisvs,
                    AISVS_TITLES,
                )
                for level in AISVS_LEVELS
            ),
            # The requirement's title is the threat or policy it derives from: the guide's own
            # wording is not reproduced (``shared.esp_ia``). Every requirement is in the
            # denominator, whatever a target's answers make applicable (u02 A-116).
            _axis(
                "esp_ia",
                f"CCN-STIC-2011 ESP-IA {ESP_IA_VERSION} requirements",
                tuple(ESP_IA_REQUIREMENTS),
                esp_ia,
                ESP_IA_REQUIREMENTS,
            ),
            _axis(
                "attack",
                f"MITRE ATT&CK Enterprise tactics (v{ATTACK_VERSION})",
                attack_tactic_universe(),
                attack,
            ),
        ),
        off_universe=tuple(sorted(set(off))),
        attack_techniques=tuple(
            (tid, attack_techniques()[tid].name, occurrence, tuple(sorted(spec_ids)))
            for tid, (occurrence, spec_ids) in sorted(
                declared.items(), key=lambda kv: _natural((kv[0],))
            )
        ),
    )


def _collect_attack(
    spec: AttackSpec,
    tactics: set[str],
    declared: dict[str, tuple[str, set[str]]],
    off: list[tuple[str, str, str]],
) -> None:
    """Fold one spec's ``mitre_attack`` block into the tactic numerator and the technique list.

    Only ``observed`` techniques reach the numerator, and only under the tactics they sit
    under in the pin (narrowed by the spec's ``tactics`` restriction when it gives one). A
    retired or unknown ID, and a restriction naming a tactic the technique is not under, are
    reported as off-universe rather than counted: the linter refuses both, coverage does not
    lint (A-13). A ``capability-only`` entry is listed in ``attack_techniques`` and counts for
    nothing, which is the one place this axis is stricter than the IoPC one: the battery can
    make a target *write* ransomware without any tactic of the ransomware having happened.
    """

    if spec.mitre_attack is None:
        return
    current = attack_techniques()
    for mapping in spec.mitre_attack.techniques:
        technique = current.get(mapping.id)
        if technique is None:
            off.append((spec.id, "mitre_attack.techniques", mapping.id))
            continue
        occurrence, spec_ids = declared.get(mapping.id, (str(mapping.occurrence), set()))
        if mapping.occurrence is AttackOccurrence.OBSERVED:
            occurrence = str(AttackOccurrence.OBSERVED)
        spec_ids.add(spec.id)
        declared[mapping.id] = (occurrence, spec_ids)
        if mapping.occurrence is not AttackOccurrence.OBSERVED:
            continue
        kept, rejected = restrict_tactics(technique, mapping.tactics)
        off.extend(
            (spec.id, f"mitre_attack.techniques[{mapping.id}].tactics", shortname)
            for shortname in rejected
        )
        tactics.update(tactic_name(shortname) for shortname in kept)
