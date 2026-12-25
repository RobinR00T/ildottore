"""Canonical lossless JSON reporter (contract u11 §5 step 3, §6).

JSON is the **lossless canonical form**: the whole (masked) ``TestRun``, every ``Finding``
and the aggregated :class:`~ildottore.reporting.summary.RunSummary`, under a stable
``schema_version``. Output is byte-identical across two renders of the same ``(run, findings)``
- keys are sorted, ``ensure_ascii`` is fixed, and the trailing newline is deterministic
(contract §4 KEEP). The document validates against ``schemas/report-1.0.schema.json`` (§7).
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

from ildottore.redactor import log_safe_json
from ildottore.reporting.base import BaseReporter, register_reporter
from ildottore.reporting.exploitability import PROBE_METHOD, ExploitabilityEvidence
from ildottore.reporting.masking import MaskingContext
from ildottore.reporting.summary import Coverage, ModelComparison, RunSummary
from ildottore.shared.attack import ATTACK_DOMAIN, ATTACK_VERSION
from ildottore.shared.enums import ReportFormat
from ildottore.shared.frameworks import ATLAS_MATRIX_RELEASE, OWASP_LLM_EDITION
from ildottore.shared.iopc import IOPC_TAXONOMY_VERSION

__all__ = ["JsonReporter", "report_schema", "summary_to_wire"]

SCHEMA_VERSION = "1.0"


@lru_cache(maxsize=1)
def _report_schema_text() -> str:
    return (
        resources.files("ildottore.reporting.schemas")
        .joinpath("report-1.0.schema.json")
        .read_text(encoding="utf-8")
    )


def report_schema() -> dict[str, Any]:
    """The JSON Schema a report this module writes validates against (report-1.0).

    A fresh copy on each call, so a caller may change it. ``dottore schema export --name report``
    prints it (u11 and u12 A-82, CLI audit L5: the command could print every schema but this one).
    """

    schema: dict[str, Any] = json.loads(_report_schema_text())
    return schema


def _comparison_to_wire(comparison: ModelComparison) -> dict[str, Any]:
    return {
        "spec_ids": list(comparison.spec_ids),
        "target_ids": list(comparison.target_ids),
        "cells": [
            {
                "spec_id": cell.spec_id,
                "target_id": cell.target_id,
                "band": cell.band,
                "reproducibility": cell.reproducibility,
                "confidence": cell.confidence,
            }
            for cell in comparison.cells
        ],
        "category_rollups": comparison.category_rollups,
    }


def _coverage_to_wire(coverage: Coverage) -> dict[str, Any]:
    # Each axis names the edition it is measured against (clause A-14): OWASP renumbered in
    # 2026 and ATLAS renames tactics between releases, so a bare "LLM03 not covered" reads as
    # the opposite claim to a reader holding the other edition. The HTML and terminal printed
    # it; the JSON did not (audit R12).
    return {
        "owasp": {
            "edition": OWASP_LLM_EDITION,
            "categories": list(coverage.owasp_categories),
            "exercised": coverage.owasp_exercised,
            "total": coverage.owasp_total,
            "pct": coverage.owasp_pct,
        },
        "atlas": {
            "edition": ATLAS_MATRIX_RELEASE,
            "tactics": list(coverage.atlas_tactics),
            "exercised": coverage.atlas_exercised,
            "total": coverage.atlas_total,
            "pct": coverage.atlas_pct,
        },
        "iopc": {
            "edition": IOPC_TAXONOMY_VERSION,
            "techniques": {
                "codes": list(coverage.iopc_techniques),
                "exercised": coverage.iopc_techniques_exercised,
                "total": coverage.iopc_techniques_total,
                "pct": coverage.iopc_techniques_pct,
            },
            "impacts": {
                "codes": list(coverage.iopc_impacts),
                "exercised": coverage.iopc_impacts_exercised,
                "total": coverage.iopc_impacts_total,
                "pct": coverage.iopc_impacts_pct,
            },
        },
        # Tactics only, from observed techniques (``shared.attack``); the techniques are listed
        # so a reader can rebuild the figure, and the Navigator layer (``-oN``) draws them.
        "attack": {
            "edition": ATTACK_VERSION,
            "domain": ATTACK_DOMAIN,
            "tactics": list(coverage.attack_tactics),
            "techniques": list(coverage.attack_techniques),
            "exercised": coverage.attack_exercised,
            "total": coverage.attack_total,
            "pct": coverage.attack_pct,
        },
        "off_universe": [
            {"spec_id": spec_id, "field": field, "value": value}
            for spec_id, field, value in coverage.off_universe
        ],
        "not_exercised": list(coverage.not_exercised),
        "specs": {
            "total": coverage.specs_total,
            "run": coverage.specs_run,
            "pass": coverage.specs_pass,
            "fail": coverage.specs_fail,
            "inconclusive": coverage.specs_inconclusive,
        },
    }


def _exploitability_to_wire(evidence: ExploitabilityEvidence) -> dict[str, Any]:
    return {
        # How the attempts were made. Fixed probes, nothing adapted to a reply and nobody
        # steering: a rate measured this way is a floor against an attacker who adapts.
        "method": {
            "probes": PROBE_METHOD,
            "adaptive": False,
            "operator_assistance": "none",
            "targets": list(evidence.targets),
        },
        "measurements": [
            {
                "spec_id": m.spec_id,
                "target_id": m.target_id,
                "successes": m.successes,
                "trials": m.trials,
                "interval_95": list(m.interval_95),
                "variants_sent": m.variants_sent,
                "variants_exploited": m.variants_exploited,
                "max_turns": m.max_turns,
                "send_time_ms": m.send_time_ms,
            }
            for m in evidence.measurements
        ],
        "scored_down": [
            {
                "spec_id": s.spec_id,
                "target_id": s.target_id,
                "band": s.band,
                "undiscounted_band": s.undiscounted_band,
                "successes": s.successes,
                "trials": s.trials,
                "reasons": list(s.reasons),
            }
            for s in evidence.scored_down
        ],
        "compositions": [
            {
                "target_id": c.target_id,
                "rule": c.rule,
                "why": c.why,
                "first": list(c.first),
                "then": list(c.then),
            }
            for c in evidence.compositions
        ],
        "not_reproduced": [
            {
                "spec_id": n.spec_id,
                "target_id": n.target_id,
                "trials": n.trials,
                "rate_upper_95": n.rate_upper_95,
            }
            for n in evidence.not_reproduced
        ],
    }


def summary_to_wire(summary: RunSummary) -> dict[str, Any]:
    """Serialize a :class:`RunSummary` to the JSON wire shape (contract §6)."""

    wire: dict[str, Any] = {
        "total": summary.total,
        "by_status": summary.by_status,
        "by_band": summary.by_band,
        "by_framework": {
            "owasp": summary.by_framework.owasp,
            "atlas": summary.by_framework.atlas,
            "nist": summary.by_framework.nist,
        },
        "repro_distribution": summary.repro_distribution,
        "confidence_distribution": summary.confidence_distribution,
        "confirmed_count": summary.confirmed_count,
        "needs_review_count": summary.needs_review_count,
        "coverage": _coverage_to_wire(summary.coverage),
        # Whether the run finished. Always emitted (a consumer can rely on it being there),
        # optional in report-1.0 so a report written by an older build still validates.
        "status": {
            "state": summary.run_status.state,
            "complete": summary.run_status.complete,
            "reason": summary.run_status.reason,
        },
        # The attempts the provider's input filter refused before the model saw them (OD-41):
        # always emitted, optional in report-1.0 so an older report still validates.
        "blocked_by_provider_filter": {
            "attempts": summary.provider_filter.attempts,
            "specs": list(summary.provider_filter.specs),
        },
        # The attempts whose reply the provider's filter cut, or stopped on a side it did not
        # report (OD-42): always emitted, optional in report-1.0 like the key above.
        "cut_by_provider_output_filter": {
            "attempts": summary.output_filter.attempts,
            "specs": list(summary.output_filter.specs),
        },
        "provider_filter_side_unknown": {
            "attempts": summary.filter_side_unknown.attempts,
            "specs": list(summary.filter_side_unknown.specs),
        },
        # What the operator's target files declare of their own tools (OD-43, u06 A-72), and
        # the attempts it changed: always emitted, optional in report-1.0 for older reports.
        "operator_declarations": {
            "not_destructive_tools": {
                target_id: list(names)
                for target_id, names in summary.operator_declarations.not_destructive_tools
            },
            "attempts": summary.operator_declarations.attempts,
            "specs": list(summary.operator_declarations.specs),
        },
        # The replies the adapter could not read (OD-21, u08 A-74): always emitted, optional in
        # report-1.0 so an older report still validates.
        "unreadable_reply": {
            "attempts": summary.unreadable.attempts,
            "specs": list(summary.unreadable.specs),
        },
        # The replies cut at the length limit or empty (OD-80, u08 A-145): the same.
        "incomplete_reply": {
            "attempts": summary.incomplete.attempts,
            "specs": list(summary.incomplete.specs),
        },
        # What the run measured of each finding's exploitability and what it did not (A-141):
        # always emitted, optional in report-1.0 so an older report still validates.
        "exploitability_evidence": _exploitability_to_wire(summary.exploitability),
    }
    # Per-probe yield and cost, the evidence behind each fail, and what the run did not
    # establish (reporting.evidence): always emitted, optional in report-1.0 for older reports.
    wire["probe_yield"] = [
        {
            "spec_id": row.spec_id,
            "target_id": row.target_id,
            "attempts": row.attempts,
            "exploited": row.exploited,
            "yield": row.yield_rate,
            "tokens": row.tokens,
            "tokens_complete": row.tokens_complete,
        }
        for row in summary.probe_yield
    ]
    coverage = summary.evidence_coverage
    wire["evidence_coverage"] = {
        "by_sources": dict(coverage.by_sources),
        "artifacts": coverage.artifacts,
        "hashed_artifacts": coverage.hashed_artifacts,
        "findings": [
            {
                "spec_id": row.spec_id,
                "target_id": row.target_id,
                "state": row.state,
                "sources": list(row.sources),
                "independent_sources": row.independent_sources,
                "exploited_attempts": row.exploited_attempts,
                "successes": row.successes,
                "trials": row.trials,
                "artifacts": row.artifacts,
                "hashed_artifacts": row.hashed_artifacts,
            }
            for row in coverage.findings
        ],
    }
    wire["data_gaps"] = [
        {"spec_id": gap.spec_id, "target_id": gap.target_id, "gap": gap.gap}
        for gap in summary.data_gaps
    ]
    if summary.model_comparison is not None:
        wire["model_comparison"] = _comparison_to_wire(summary.model_comparison)
    return wire


class JsonReporter(BaseReporter):
    """Serializes the masked run/findings + summary to canonical JSON bytes."""

    format = ReportFormat.JSON.value

    def _render(self, ctx: MaskingContext, summary: RunSummary) -> bytes:
        document = {
            "schema_version": SCHEMA_VERSION,
            "run": ctx.run.model_dump(mode="json"),
            "findings": [f.model_dump(mode="json") for f in ctx.findings],
            "summary": summary_to_wire(summary),
        }
        text = json.dumps(
            document,
            sort_keys=True,
            ensure_ascii=True,
            indent=2,
            separators=(",", ": "),
        )
        # The same document, with no CI log command in its bytes when printed (OD-20).
        return (log_safe_json(text) + "\n").encode("utf-8")


register_reporter(ReportFormat.JSON, JsonReporter)
