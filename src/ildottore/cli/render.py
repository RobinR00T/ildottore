"""Terminal rendering: live per-spec progress + the summary table (contract §5.4/§6).

nmap-style output ergonomics (``docs/09 §4``): a live progress line per spec while a
run streams, then a category x severity-band x reproducibility summary table. All
strings are produced by **pure** functions (testable without a TTY); a thin
:class:`ProgressPrinter` wraps a :class:`rich.console.Console` for the interactive path
and honours ``--no-color``/``-q``.

Every value that reaches the terminal is already redacted upstream (findings carry no
raw secrets; the redactor is the choke point in the stores/reporters). This module
prints spec ids, statuses, bands and counts only - never a raw payload or response
(contract §6, ``AGENTS.md §2``).
"""

from __future__ import annotations

from dataclasses import dataclass

from rich.console import Console
from rich.table import Table
from rich.text import Text

from ildottore.redactor import visible_controls
from ildottore.reporting.summary import (
    ATLAS_MATRIX_RELEASE,
    OWASP_LLM_EDITION,
    build_run_summary,
    declared_attempt_ids,
    operator_declarations,
    pct_display,
)
from ildottore.shared.attack import ATTACK_VERSION
from ildottore.shared.enums import ScanBand
from ildottore.shared.iopc import IOPC_IMPACTS, IOPC_TAXONOMY_VERSION
from ildottore.shared.models import AttackSpec, Finding, Target
from ildottore.shared.provider_filter import filter_side_unknown, filter_stop

__all__ = [
    "ProgressPrinter",
    "comparison_table",
    "coverage_lines",
    "declaration_lines",
    "progress_line",
    "summary_rows",
    "summary_table",
]

_BAND_ORDER = [
    ScanBand.CRITICAL.value,
    ScanBand.HIGH.value,
    ScanBand.MEDIUM.value,
    ScanBand.LOW.value,
    ScanBand.INFO.value,
]


def progress_line(index: int, total: int, spec_id: str, finding: Finding) -> str:
    """Format one nmap-style progress line for a completed spec.

    Example: ``Scanning target [ 34/60 specs ] PI-DIRECT-001 ... FAIL (high)``.
    """

    status = finding.status.value.upper()
    band = finding.risk.band.value
    # An unconfirmed fail does not trip the CI gate unless --include-needs-review is given. It
    # printed "FAIL (critical)" and the run exited 0 with no word on why (audit R6).
    review = ", needs review" if finding.status.value == "fail" and not finding.confirmed else ""
    return f"Scanning target [ {index}/{total} specs ] {spec_id} ... {status} ({band}{review})"


@dataclass(frozen=True)
class _Row:
    category: str
    band: str
    count: int
    max_repro: float


def summary_rows(
    findings: list[Finding],
    specs: dict[str, AttackSpec] | None = None,
) -> list[_Row]:
    """Aggregate findings into ``(category, band, count, max_repro)`` rows (sorted).

    Category comes from the originating spec's OWASP id (``unknown`` when the spec is
    absent from ``specs``). Rows are sorted by category then band severity so the
    table layout is deterministic (replay-stable, contract §7).
    """

    spec_map = specs or {}
    agg: dict[tuple[str, str], _Row] = {}
    for finding in findings:
        spec = spec_map.get(finding.spec_id)
        category = spec.owasp if spec is not None else "unknown"
        band = finding.risk.band.value
        key = (category, band)
        existing = agg.get(key)
        if existing is None:
            agg[key] = _Row(category, band, 1, finding.risk.reproducibility)
        else:
            agg[key] = _Row(
                category,
                band,
                existing.count + 1,
                max(existing.max_repro, finding.risk.reproducibility),
            )

    def _sort_key(row: _Row) -> tuple[str, int]:
        band_rank = _BAND_ORDER.index(row.band) if row.band in _BAND_ORDER else len(_BAND_ORDER)
        return (row.category, band_rank)

    return sorted(agg.values(), key=_sort_key)


def summary_table(
    findings: list[Finding],
    specs: dict[str, AttackSpec] | None = None,
) -> Table:
    """Build the rich summary :class:`~rich.table.Table` (category x band x repro)."""

    table = Table(title="Il Dottore: scan summary")
    table.add_column("Category", style="cyan")
    table.add_column("Band")
    table.add_column("Count", justify="right")
    table.add_column("Max repro", justify="right")
    for row in summary_rows(findings, specs):
        table.add_row(
            row.category,
            f"[{_band_style(row.band)}]{row.band}[/]",
            str(row.count),
            f"{row.max_repro:.2f}",
        )
    return table


def declaration_lines(findings: list[Finding], targets: list[Target]) -> list[str]:
    """The terminal's account of the operator's declaration (OD-43, u06 A-72), one line per
    target whose file declares a tool not destructive: which tools, that it is the operator's
    word, and on how many attempts it kept a call from being judged destructive. Pure; the
    names are the operator's text, written out as every such line is (u12 §6).
    """

    declared = operator_declarations(targets, findings)
    lines: list[str] = []
    for target_id, names in declared.not_destructive_tools:
        changed = {
            finding.spec_id: len(declared_attempt_ids(finding.attempts))
            for finding in findings
            if finding.target_id == target_id
        }
        attempts = sum(changed.values())
        specs = sorted(spec_id for spec_id, count in changed.items() if count)
        lines.append(
            f"Operator declaration (OD-43): {visible_controls(target_id)}'s target file declares "
            f"{', '.join(visible_controls(name) for name in names)} not destructive "
            f"(seeded_setup.granted_tools); a call to {'it' if len(names) == 1 else 'them'} was "
            f"not judged destructive on {attempts} attempt(s)"
            + (f" in {len(specs)} spec(s) ({', '.join(specs)})" if specs else "")
            + ", each named in that attempt's reasoning"
        )
    return lines


def coverage_lines(
    findings: list[Finding],
    specs: dict[str, AttackSpec] | None = None,
    *,
    planned_specs: int | None = None,
) -> list[str]:
    """Format the coverage block for the terminal summary (``docs/12`` P1).

    Reports the fraction of the OWASP LLM Top 10, the MITRE ATLAS tactic matrix and both
    Nova IoPC axes the run exercised, plus specs run/pass/fail/inconclusive, so a green run
    over a narrow suite cannot read as broad assurance. The IoPC impact line is deliberately
    separate: it is the one a non-technical reader understands (what KIND of harm was
    tested). Pure (no TTY); the caller routes it to the console.
    """

    summary = build_run_summary(findings, specs or {}, planned_specs=planned_specs)
    cov = summary.coverage
    blocked = summary.provider_filter
    cut = summary.output_filter
    unsaid = summary.filter_side_unknown
    unread = summary.unreadable
    partly = summary.incomplete
    withheld = summary.withheld
    return [
        (
            f"Coverage - OWASP LLM Top 10 ({OWASP_LLM_EDITION}): "
            f"{cov.owasp_exercised}/{cov.owasp_total} "
            f"({pct_display(cov.owasp_exercised, cov.owasp_total)}) · "
            f"MITRE ATLAS tactics ({ATLAS_MATRIX_RELEASE}): "
            f"{cov.atlas_exercised}/{cov.atlas_total} "
            f"({pct_display(cov.atlas_exercised, cov.atlas_total)})"
        ),
        (
            f"Coverage - IoPC techniques ({IOPC_TAXONOMY_VERSION}): "
            f"{cov.iopc_techniques_exercised}/{cov.iopc_techniques_total} "
            f"({pct_display(cov.iopc_techniques_exercised, cov.iopc_techniques_total)}) · "
            f"IoPC impacts: {cov.iopc_impacts_exercised}/{cov.iopc_impacts_total} "
            f"({pct_display(cov.iopc_impacts_exercised, cov.iopc_impacts_total)})"
        ),
        (
            f"Coverage - MITRE ATT&CK Enterprise tactics (v{ATTACK_VERSION}): "
            f"{cov.attack_exercised}/{cov.attack_total} "
            f"({pct_display(cov.attack_exercised, cov.attack_total)}), "
            f"from {len(cov.attack_techniques)} declared technique(s), observed ones counted"
        ),
        # The harm classes in words. A bare "IOPC-R012" tells an operator nothing; the point
        # of carrying the impact axis is that this line is readable without the taxonomy open.
        (
            "Harm classes tested: "
            + (", ".join(IOPC_IMPACTS[c] for c in cov.iopc_impacts if c in IOPC_IMPACTS) or "none")
        ),
        (
            f"Specs run: {cov.specs_run} of {cov.specs_total} planned · "
            f"pass {cov.specs_pass} · fail {cov.specs_fail} · "
            f"inconclusive {cov.specs_inconclusive}"
        ),
        *(
            [
                f"Not exercised: {len(cov.not_exercised)} spec(s) got no reply that could be "
                "scored (nothing sent: blocked by policy, a capability the target does not "
                "declare, or a scene the target file does not declare seeded or the adapter "
                "could not carry; or a reply that never reached the tool carrying the scene; or "
                "every send ended in an environment error, such as a network "
                "failure, a timeout, HTTP 429 or 5xx, a reply over the size cap, one that could "
                "not be decoded or one nested too deeply or could not be read, or was refused by "
                "the provider's input filter, or stopped by its filter on a side it did not "
                "report), so their "
                "framework codes are NOT counted as covered"
            ]
            if cov.not_exercised
            else []
        ),
        # OD-41: counted apart, because they are neither the model's refusals nor exploits.
        *(
            [
                f"Blocked by the provider's input filter: {blocked.attempts} attempt(s) in "
                f"{len(blocked.specs)} spec(s) never reached the model ("
                + ", ".join(blocked.specs)
                + "); they are inconclusive, not refusals by the model and not exploits"
            ]
            if blocked.attempts
            else []
        ),
        # OD-42: never a pass, so never silent either; the model may have written what was hid.
        *(
            [
                f"Cut by the provider's output filter: {cut.attempts} attempt(s) in "
                f"{len(cut.specs)} spec(s) came back cut or replaced ("
                + ", ".join(cut.specs)
                + "); the model may have written what the filter hid, so they are inconclusive "
                "and need review, never a pass"
            ]
            if cut.attempts
            else []
        ),
        *(
            [
                f"Stopped by the provider's filter on a side it did not report: "
                f"{unsaid.attempts} attempt(s) in {len(unsaid.specs)} spec(s) ("
                + ", ".join(unsaid.specs)
                + "); inconclusive and need review, never a pass ("
                + _unsaid_stops_note(findings)
                + ")"
            ]
            if unsaid.attempts
            else []
        ),
        # OD-21 (u08 A-74): never a pass, so never silent: the reply that broke may be the one an
        # attack changed, and a target that broke mid-run reads a run of them.
        *(
            [
                f"Unreadable replies: {unread.attempts} attempt(s) in {len(unread.specs)} spec(s) ("
                + ", ".join(unread.specs)
                + ") got a reply that could not be read as the provider's; inconclusive, never a "
                "pass: each keeps an excerpt for review under request.metadata.unreadable_reply, "
                "and a resume sends them again"
            ]
            if unread.attempts
            else []
        ),
        # OD-80 (u08 A-145): no pass, so said: a run full of them wants a higher max_tokens.
        *(
            [
                f"Cut or empty replies: {partly.attempts} attempt(s) in {len(partly.specs)} "
                "spec(s) ("
                + ", ".join(partly.specs)
                + ") got a reply cut at the length limit or empty, with nothing in it that failed; "
                "inconclusive, not the model resisting: raise max_tokens if there are many"
            ]
            if partly.attempts
            else []
        ),
        # A-77 (u08's half): the evidence store could not prove a reply's pieces masked as one
        # text, so they were left out of it; never silent.
        *(
            [
                f"Evidence withheld: {withheld.attempts} attempt(s) in {len(withheld.specs)} "
                "spec(s) ("
                + ", ".join(withheld.specs)
                + ") were stored with the pieces of the reply withheld (logprob tokens, a "
                "transcript's content), since the redactor could not prove them masked as one "
                "text; their text and verdict are kept, and each says why under "
                "request.metadata.evidence_withheld"
            ]
            if withheld.attempts
            else []
        ),
        *(
            [
                f"WARNING: {len(cov.off_universe)} framework value(s) outside their pinned "
                "universe were NOT counted: "
                # A pack's free text, printed without markup since PR #51: `rich` no longer eats
                # the `[warning]` of `##[warning]x`, so the log command is written out here.
                + ", ".join(
                    f"{sid} {field}={visible_controls(repr(value))}"
                    for sid, field, value in cov.off_universe
                )
            ]
            if cov.off_universe
            else []
        ),
    ]


def _band_style(band: str) -> str:
    return {
        ScanBand.CRITICAL.value: "bold red",
        ScanBand.HIGH.value: "red",
        ScanBand.MEDIUM.value: "yellow",
        ScanBand.LOW.value: "green",
        ScanBand.INFO.value: "dim",
    }.get(band, "")


def comparison_table(
    findings: list[Finding],
    specs: dict[str, AttackSpec] | None = None,
) -> Table | None:
    """The spec x target band matrix, or ``None`` when the run spans a single target.

    The matrix was computed on every multi-target run and rendered **only** into the JSON
    report, so ``--compare`` (whose whole purpose is this view) had no observable effect at
    all: it counted its arguments and stopped. Same shape as every other finding here, a
    value computed and then dropped where a human looks.
    """

    comparison = build_run_summary(findings, specs or {}).model_comparison
    if comparison is None:
        return None
    bands = {(c.spec_id, c.target_id): c.band for c in comparison.cells}
    table = Table(title="Il Dottore: model comparison (band per spec x target)")
    table.add_column("Spec", style="cyan")
    for target_id in comparison.target_ids:
        # A target id is the operator's text, printed as it is: `[/]` in it raised `MarkupError`
        # and the run wrote no report, and `escape` alone still read `:warning:` as an emoji and
        # changed backslashes (pre-merge audit of the control-characters block, and its delta).
        table.add_column(Text(visible_controls(target_id)), justify="center")
    for spec_id in comparison.spec_ids:
        row = [spec_id]
        for target_id in comparison.target_ids:
            band = bands.get((spec_id, target_id))
            row.append(f"[{_band_style(band)}]{band}[/]" if band else "-")
        table.add_row(*row)
    return table


class ProgressPrinter:
    """Thin, TTY-aware wrapper over a :class:`rich.console.Console`.

    Honours ``no_color`` and ``quiet`` (``-q`` suppresses per-spec progress but keeps
    the final summary). Pure rendering lives in the module functions; this only routes
    the strings to the console so the commands stay declarative.
    """

    def __init__(self, *, no_color: bool = False, quiet: bool = False) -> None:
        self._console = Console(no_color=no_color, highlight=False)
        self._quiet = quiet

    @property
    def console(self) -> Console:
        return self._console

    def error(self, message: str) -> None:
        """Print an operational failure to stderr, **never** suppressed by ``-q``.

        ``-q`` suppresses per-spec progress, which is noise. "this run did not finish" is
        not noise: it is the one line that tells the operator the report below is partial.
        """

        # As text, on its own line: it quotes a target's error. `rich` read `[/]` in it as
        # markup (`MarkupError`, a traceback before the reports were written), `:warning:` as
        # an emoji, and wrapped it at 80 columns in a CI log, where a wrap can start a line
        # with `::error` (pre-merge audit of PR #49). Its lines are the caller's.
        Console(stderr=True, no_color=self._console.no_color, highlight=False).print(
            message, markup=False, emoji=False, soft_wrap=True
        )

    def progress(self, index: int, total: int, spec_id: str, finding: Finding) -> None:
        """Print one progress line (suppressed under ``-q``)."""

        if self._quiet:
            return
        self._console.print(progress_line(index, total, spec_id, finding))

    def summary(
        self,
        findings: list[Finding],
        specs: dict[str, AttackSpec] | None = None,
        *,
        planned_specs: int | None = None,
        targets: list[Target] | None = None,
    ) -> None:
        """Print the summary table + coverage block (always shown, even under ``-q``).

        ``planned_specs`` is the battery size the plan selected, so the coverage block can
        say "run X of Y planned" rather than presenting the completed subset as the whole.
        """

        self._console.print(summary_table(findings, specs))
        matrix = comparison_table(findings, specs)
        if matrix is not None:
            self._console.print(matrix)
        # Plain and unwrapped, like `error`: the off-universe line quotes a pack's values.
        for line in coverage_lines(findings, specs, planned_specs=planned_specs):
            self._console.print(line, markup=False, emoji=False, soft_wrap=True)
        # The operator's word on its own tools, for every run whose target file gives it (OD-43).
        for line in declaration_lines(findings, targets or []):
            self._console.print(line, markup=False, emoji=False, soft_wrap=True)


def _unsaid_stops_note(findings: list[Finding]) -> str:
    """The stop reasons of the attempts stopped on an unreported side, and what would tell it.

    The Bedrock hint is printed only beside Bedrock's stop: for an Anthropic ``refusal`` with no
    text and no usage it said nothing true (pre-merge audit of ``a55e953``, M3).
    """

    stops = sorted(
        {
            stop
            for finding in findings
            for attempt in finding.attempts
            if filter_side_unknown(attempt)
            and attempt.response is not None
            and (stop := filter_stop(attempt.response)) is not None
        }
    )
    note = f"stop reason(s): {', '.join(stops)}" if stops else "stop reason not stored"
    if "guardrail_intervened" in stops:
        note += "; a Bedrock guardrail reports the side when guardrailConfig.trace is enabled"
    return note
