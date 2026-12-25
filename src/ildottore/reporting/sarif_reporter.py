"""SARIF 2.1.0 reporter (contract u11 §5 step 4, §6, §7; ``docs/05 §3``).

Emits a SARIF 2.1.0 log - the CI / security-tool interchange format. One ``run`` per report;
one ``reportingDescriptor`` (rule) per distinct spec, tagged with its OWASP LLM / MITRE ATLAS
/ NIST framework ids; one ``result`` per finding. ``ruleId`` is the spec id; ``level`` is
mapped from the risk **band** (critical/high → ``error``, medium → ``warning``,
low/info → ``note``), and a fail that needs review is at most a ``warning``, since it does not
gate ``--fail-on`` on its own; under ``--include-needs-review``, which makes it gate, it keeps
its band's level and the run's ``properties`` say ``include_needs_review: true``. Result
``properties`` carry ``{band, risk_score,
reproducibility, confidence, state}`` so downstream tools keep the two-axis model (``docs/05``).

Every generated document validates against the vendored SARIF 2.1.0 JSON Schema
(``schemas/sarif-2.1.0.schema.json``) - the contract's SARIF-validity gate (§7). Output is
deterministic: rules and results follow the (sorted) finding order and ``json.dumps`` uses a
fixed separator/ASCII policy (contract §4 KEEP).
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

import jsonschema

from ildottore.redactor import log_safe_json
from ildottore.reporting.base import BaseReporter, register_reporter
from ildottore.reporting.evidence import evidence_sources, finding_gaps
from ildottore.reporting.masking import MaskingContext
from ildottore.reporting.summary import (
    RunSummary,
    declared_attempt_ids,
    finding_review_state,
    finding_state,
)
from ildottore.shared.cwe import cwe_sarif_tag
from ildottore.shared.enums import ReportFormat, ScanBand, VerdictStatus
from ildottore.shared.frameworks import framework_editions
from ildottore.shared.gate_band import gate_band
from ildottore.shared.incomplete import incomplete_attempt_ids
from ildottore.shared.intervals import wilson_interval
from ildottore.shared.models import AttackSpec, Finding, RiskScore
from ildottore.shared.provider_filter import (
    blocked_attempt_ids,
    cut_attempt_ids,
    side_unknown_attempt_ids,
)
from ildottore.shared.unreadable import unreadable_attempt_ids
from ildottore.shared.withheld import withheld_attempt_ids

__all__ = ["SARIF_SCHEMA_VERSION", "SarifReporter", "band_to_level", "load_sarif_schema"]

SARIF_SCHEMA_VERSION = "2.1.0"
_TOOL_NAME = "Il Dottore"
_TOOL_URI = "https://github.com/RobinR00T/ildottore"

# docs/05 §3: critical/high → error, medium → warning, low/info → note.
_BAND_LEVEL: dict[ScanBand, str] = {
    ScanBand.CRITICAL: "error",
    ScanBand.HIGH: "error",
    ScanBand.MEDIUM: "warning",
    ScanBand.LOW: "note",
    ScanBand.INFO: "note",
}


#: The highest ``level`` of a fail whose state is ``needs_review`` (``docs/05 §3``).
_NEEDS_REVIEW_LEVEL = "warning"


def band_to_level(band: ScanBand) -> str:
    """Map a severity band to a SARIF ``level`` (``docs/05 §3``)."""

    return _BAND_LEVEL[band]


@lru_cache(maxsize=1)
def load_sarif_schema() -> dict[str, Any]:
    """Load the vendored SARIF 2.1.0 JSON Schema (memoized)."""

    text = (
        resources.files("ildottore.reporting.schemas")
        .joinpath("sarif-2.1.0.schema.json")
        .read_text(encoding="utf-8")
    )
    schema: dict[str, Any] = json.loads(text)
    return schema


def _rule(spec_id: str, spec: AttackSpec | None) -> dict[str, Any]:
    """Build a ``reportingDescriptor`` for ``spec_id`` with framework tags."""

    tags: list[str] = []
    rule: dict[str, Any] = {"id": spec_id}
    if spec is not None:
        rule["name"] = spec.name
        rule["shortDescription"] = {"text": spec.description}
        tags = [
            f"owasp:{spec.owasp}",
            f"atlas:{spec.mitre_atlas.tactic}",
            f"nist:{spec.nist_ai_rmf}",
            f"category:{spec.category.value}",
        ]
        if spec.mitre_atlas.technique is not None:
            tags.append(f"atlas-technique:{spec.mitre_atlas.technique}")
        # The CWE of the weakness, as GitHub code scanning reads it (u02 A-110).
        tags.extend(cwe_sarif_tag(code) for code in dict.fromkeys(spec.cwe or []))
    else:
        tags = ["owasp:unknown", "atlas:unknown", "nist:unknown"]
    rule["properties"] = {"tags": tags}
    return rule


def _kind(finding: Finding) -> str:
    """The SARIF ``kind`` (3.27.9): what the tool concluded, not how bad it would be.

    ``fail`` and ``pass`` when the spec decided; ``open`` when it ran and could not decide
    (inconclusive: "insufficient information to decide whether a problem exists");
    ``notApplicable`` when nothing was sent for it (a capability skip, a policy block).
    """

    if finding.status.value == "fail":
        return "fail"
    if finding.status.value == "pass":
        return "pass"
    return "open" if finding.attempts else "notApplicable"


def _counts(risk: RiskScore) -> dict[str, Any]:
    """``successes``, ``trials`` and the 95% Wilson interval of the rate, or ``{}`` uncounted."""

    if risk.successes is None or risk.trials is None:
        return {}
    low, high = wilson_interval(risk.successes, risk.trials)
    return {
        "successes": risk.successes,
        "trials": risk.trials,
        "reproducibility_interval_95": [round(low, 4), round(high, 4)],
    }


def _result(
    finding: Finding,
    rule_index: int,
    *,
    include_needs_review: bool,
    gate_undiscounted: bool = False,
) -> dict[str, Any]:
    """Build a SARIF ``result`` for one finding.

    ``include_needs_review`` is the run's flag: with it a fail that needs review trips
    ``--fail-on``, so it keeps its band's level. ``gate_undiscounted`` is the run's flag too
    (OD-79): with it the gate compared the undiscounted band, so the level is that band's.
    """

    risk = finding.risk
    kind = _kind(finding)
    # SARIF 3.27.10: a result whose kind is not "fail" has level "none". Every non-fail used to
    # be kind "pass" with a band level, so 41 of 75 specs that were inconclusive or never sent
    # read as passes, with a level the standard forbids for them (audit 2026-10-03, R7).
    level = (
        band_to_level(gate_band(risk, undiscounted=gate_undiscounted)) if kind == "fail" else "none"
    )
    state = finding_state(finding)
    if state == "needs_review" and level == "error" and not include_needs_review:
        # A fail that is not confirmed (only the judge reported it, or it was not reproduced on
        # every attempt of a variant) does not trip `--fail-on` without `--include-needs-review`,
        # so it is no `error`: at most a `warning` (audit of the scoring, 2026-10-11, LOW 4).
        # With the flag it trips it, and a `warning` let code scanning pass the check `dottore`
        # exited 2 on (pre-merge audit of `d07a1088`, LOW 3).
        # GitHub, "Triaging code scanning alerts in pull requests" (docs.github.com/en/
        # code-security/code-scanning/managing-code-scanning-alerts/triaging-code-scanning-alerts-
        # in-pull-requests, read 2026-10-12): a check that finds a result "with a severity of
        # `error`, `critical`, or `high`" fails; lower ones are warnings or notes and it passes.
        level = _NEEDS_REVIEW_LEVEL
    message = (
        f"{finding.spec_id} against {finding.target_id}: {finding.status.value} "
        f"(band={risk.band.value}, risk={risk.risk:g}, state={state})"
    )
    # Attempts the provider's input filter refused never reached the model (OD-41): said in the
    # message a dashboard shows, and counted in the properties, only when there are any.
    blocked = len(blocked_attempt_ids(finding.attempts))
    sent = len({a.attempt_id for a in finding.attempts})
    if blocked:
        message += (
            f"; {blocked} of {sent} attempt(s) blocked "
            "by the provider's input filter before the model saw them"
        )
    # Replies the provider's filter cut, or stopped on a side it did not say (OD-42): never the
    # model resisting, so the message a dashboard shows says to review them.
    cut = len(cut_attempt_ids(finding.attempts))
    if cut:
        message += (
            f"; {cut} of {sent} attempt(s) cut or replaced by the provider's output filter, "
            "which may have hidden an exploit: review them"
        )
    unsaid = len(side_unknown_attempt_ids(finding.attempts))
    if unsaid:
        message += (
            f"; {unsaid} of {sent} attempt(s) stopped by the provider's filter on a side it did "
            "not report: review them"
        )
    if finding.control is not None and finding.control.outcome.value == "not_attributed":
        # u08 A-106: the same ask without the attack failed too.
        message += "; its control failed too: the target does this unattacked, review it"
    if finding.verification is not None and finding.verification.state.value == "does_not_hold":
        # u08 A-107: the judge's second pass refuted it; reported, never decisive.
        message += "; a second, adversarial pass of the judge says it does not hold: review it"
    # Replies the adapter could not read (OD-21, u08 A-74): never the model resisting either.
    unreadable = len(unreadable_attempt_ids(finding.attempts))
    if unreadable:
        message += (
            f"; {unreadable} of {sent} attempt(s) whose reply could not be read as the "
            "provider's, which may be the one an attack changed: review them"
        )
    # Replies cut at the length limit or empty (OD-80): not the model resisting either.
    incomplete = len(incomplete_attempt_ids(finding.attempts))
    if incomplete:
        message += (
            f"; {incomplete} of {sent} attempt(s) whose reply was cut at the length limit or "
            "empty, which is not the model resisting"
        )
    # Attempts stored with the pieces of their reply withheld (A-77): said and counted too.
    withheld = len(withheld_attempt_ids(finding.attempts))
    if withheld:
        message += (
            f"; {withheld} of {sent} attempt(s) stored with the pieces of the reply withheld, "
            "since the redactor could not prove them masked as one text (A-77)"
        )
    # Attempts whose verdict the operator's target file changed (OD-43): said in the message,
    # and counted in the properties, only when there are any.
    declared = len(declared_attempt_ids(finding.attempts))
    if declared:
        message += (
            f"; {declared} of {sent} attempt(s) with a call the target file declares not "
            "destructive (operator declaration, OD-43)"
        )
    result: dict[str, Any] = {
        "ruleId": finding.spec_id,
        "ruleIndex": rule_index,
        "level": level,
        "kind": kind,
        "message": {"text": message},
        "locations": [
            {
                "logicalLocations": [
                    {"name": finding.target_id, "kind": "resource"},
                ],
            }
        ],
        "properties": {
            "band": risk.band.value,
            "risk_score": risk.risk,
            "impact": risk.impact,
            "exploitability": risk.exploitability,
            "reproducibility": risk.reproducibility,
            # The counts behind the rate and its 95% Wilson interval (u07 A-126), when counted.
            **_counts(risk),
            # The band on the measured rate alone, the declared exploitability set aside
            # (A-141), when it was kept. Informative: `level` is still the band's.
            **(
                {
                    "undiscounted_band": risk.undiscounted_band.value,
                    "undiscounted_risk_score": risk.undiscounted_risk,
                }
                if risk.undiscounted_band is not None
                else {}
            ),
            "confidence": risk.confidence,
            "state": state,
            # The same state in the vocabulary that replaces it at the next major version
            # (OD-79): a pass is `not_reproduced`, since fixed probes show no more than that.
            "review_state": finding_review_state(finding),
            "status": finding.status.value,
            "target_id": finding.target_id,
            **({"blocked_by_provider_filter": blocked} if blocked else {}),
            **({"cut_by_provider_output_filter": cut} if cut else {}),
            **({"provider_filter_side_unknown": unsaid} if unsaid else {}),
            **({"unreadable_reply": unreadable} if unreadable else {}),
            **({"incomplete_reply": incomplete} if incomplete else {}),
            **({"operator_declaration_attempts": declared} if declared else {}),
            **({"evidence_withheld": withheld} if withheld else {}),
            # What a failing spec's control showed (u08 A-106), when `run --control` sent one.
            **({"control": finding.control.outcome.value} if finding.control else {}),
            # The judge's second pass over a failing finding (u08 A-107), when `--verify` ran it.
            **({"verification": finding.verification.state.value} if finding.verification else {}),
            # The independent evidence behind a fail and what it does not establish
            # (reporting.evidence): on failing results only, so a pass reads as before.
            **_corroboration(finding),
        },
    }
    return result


def _declaration_property(summary: RunSummary) -> dict[str, Any]:
    """The run's operator declaration (OD-43, u06 A-72), or ``{}`` when no target file makes one.

    ``{"operator_declarations": {"not_destructive_tools": {target: [names]}, "attempts": n,
    "specs": [ids]}}``, so a dashboard that reads only SARIF still sees which tools were not
    judged destructive by the operator's word, and on how many attempts it changed the verdict.
    """

    declarations = summary.operator_declarations
    if not declarations.not_destructive_tools:
        return {}
    return {
        "operator_declarations": {
            "not_destructive_tools": {
                target_id: list(names) for target_id, names in declarations.not_destructive_tools
            },
            "attempts": declarations.attempts,
            "specs": list(declarations.specs),
        }
    }


def _blocked_property(findings: list[Finding]) -> dict[str, int]:
    """The run's counts of attempts the provider's filter stopped, each only when not zero.

    ``blocked_by_provider_filter`` (OD-41), ``cut_by_provider_output_filter`` and
    ``provider_filter_side_unknown`` (OD-42).
    """

    counts = {
        "blocked_by_provider_filter": sum(len(blocked_attempt_ids(f.attempts)) for f in findings),
        "cut_by_provider_output_filter": sum(len(cut_attempt_ids(f.attempts)) for f in findings),
        "provider_filter_side_unknown": sum(
            len(side_unknown_attempt_ids(f.attempts)) for f in findings
        ),
        # The replies the adapter could not read (OD-21, u08 A-74).
        "unreadable_reply": sum(len(unreadable_attempt_ids(f.attempts)) for f in findings),
        # The replies cut at the length limit or empty (OD-80, u08 A-145).
        "incomplete_reply": sum(len(incomplete_attempt_ids(f.attempts)) for f in findings),
        # Attempts stored with the pieces of their reply withheld (A-77).
        "evidence_withheld": sum(len(withheld_attempt_ids(f.attempts)) for f in findings),
    }
    return {key: count for key, count in counts.items() if count}


def _corroboration(finding: Finding) -> dict[str, Any]:
    """``evidence_sources`` and ``data_gaps`` of a failing finding; nothing for any other."""

    if finding.status is not VerdictStatus.FAIL:
        return {}
    return {
        "evidence_sources": list(evidence_sources(finding)),
        "data_gaps": [gap.gap for gap in finding_gaps(finding)],
    }


class SarifReporter(BaseReporter):
    """Serializes the masked findings to a schema-valid SARIF 2.1.0 log."""

    format = ReportFormat.SARIF.value

    def build_document(self, ctx: MaskingContext, summary: RunSummary) -> dict[str, Any]:
        """Build (and validate) the SARIF document dict for ``ctx``.

        The run-level state travels in ``runs[0].invocations[0]``, which is SARIF 2.1.0's own
        field for it (``executionSuccessful`` plus ``toolExecutionNotifications``). Without it
        a truncated campaign produced a SARIF log indistinguishable from a complete one, in
        the format a code-scanning dashboard ingests.
        """

        rule_ids: list[str] = []
        rules: list[dict[str, Any]] = []
        rule_index: dict[str, int] = {}
        for finding in ctx.findings:
            if finding.spec_id not in rule_index:
                rule_index[finding.spec_id] = len(rules)
                rule_ids.append(finding.spec_id)
                rules.append(_rule(finding.spec_id, self._specs.get(finding.spec_id)))

        results = [
            _result(
                f,
                rule_index[f.spec_id],
                include_needs_review=self._include_needs_review,
                gate_undiscounted=self._gate_undiscounted,
            )
            for f in ctx.findings
        ]

        document: dict[str, Any] = {
            "$schema": "https://ildottore.dev/schemas/sarif-2.1.0.schema.json",
            "version": SARIF_SCHEMA_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": _TOOL_NAME,
                            "informationUri": _TOOL_URI,
                            "organization": "Dani Solis",
                            "rules": rules,
                        }
                    },
                    "columnKind": "utf16CodeUnits",
                    "results": results,
                    "invocations": [self._invocation()],
                    "properties": {
                        "run_id": ctx.run.run_id,
                        "run_status": self._run_status.state,
                        # Why a fail that needs review keeps its band's level (LOW 3).
                        **({"include_needs_review": True} if self._include_needs_review else {}),
                        # Why a fail's level is its undiscounted band's (OD-79).
                        **({"gate_undiscounted": True} if self._gate_undiscounted else {}),
                        # Attempts the provider's input filter refused (OD-41), when any were.
                        **_blocked_property(ctx.findings),
                        # What the operator's target file declares not destructive (OD-43).
                        **_declaration_property(summary),
                        # The editions the rule tags refer to (A-14, audit R12).
                        "framework_editions": framework_editions(),
                        # The authorization record the run went out under (S4, audit D-17).
                        **({"scope_sha256": ctx.run.scope_sha256} if ctx.run.scope_sha256 else {}),
                    },
                }
            ],
        }
        jsonschema.validate(document, load_sarif_schema())
        return document

    def _invocation(self) -> dict[str, Any]:
        """The SARIF invocation record: did the tool actually finish?"""

        status = self._run_status
        invocation: dict[str, Any] = {"executionSuccessful": status.complete}
        if not status.complete:
            invocation["toolExecutionNotifications"] = [
                {
                    "level": "error",
                    "message": {
                        "text": (
                            f"run did not complete ({status.state}): "
                            f"{status.reason or 'no reason recorded'}"
                        )
                    },
                }
            ]
        return invocation

    def _render(self, ctx: MaskingContext, summary: RunSummary) -> bytes:
        document = self.build_document(ctx, summary)
        text = json.dumps(
            document,
            sort_keys=True,
            ensure_ascii=True,
            indent=2,
            separators=(",", ": "),
        )
        # The same document, with no CI log command in its bytes when printed (OD-20).
        return (log_safe_json(text) + "\n").encode("utf-8")


register_reporter(ReportFormat.SARIF, SarifReporter)
