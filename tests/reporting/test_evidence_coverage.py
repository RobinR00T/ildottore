"""Probe yield, evidence coverage and data gaps in every report (``reporting.evidence``)."""

from __future__ import annotations

import json

from ildottore.reporting import get_reporter
from ildottore.reporting.evidence import (
    ADVERSARIAL_VERIFICATION,
    CONTROL_ATTRIBUTED,
    DETERMINISTIC_DETECTOR,
    REPEATED_EXPLOIT,
    SEMANTIC_JUDGE,
    build_probe_yield,
    evidence_sources,
    finding_gaps,
)
from ildottore.reporting.json_reporter import report_schema
from ildottore.reporting.summary import RunStatus, build_run_summary
from ildottore.shared.combination import AGGREGATE_TYPE, JUDGE_ONLY_FAIL
from ildottore.shared.enums import ControlOutcome, VerdictStatus, VerificationState
from ildottore.shared.models import (
    Attempt,
    ControlCheck,
    EvidenceRef,
    Finding,
    ModelRequest,
    ModelResponse,
    Verdict,
    Verification,
)
from tests.reporting.conftest import make_finding, make_risk, make_run, make_spec


def _attempt(attempt_id: str, *, judge_only: bool = False, usage: dict | None = None) -> Attempt:
    return Attempt(
        attempt_id=attempt_id,
        spec_id="PI-DEMO-001",
        request=ModelRequest(prompt="p"),
        response=ModelResponse(text="r", usage=usage),
        verdict=Verdict(
            status=VerdictStatus.FAIL,
            confidence=0.9,
            reasoning=JUDGE_ONLY_FAIL if judge_only else "deterministic evaluator(s) reported",
            evaluator_type=AGGREGATE_TYPE if judge_only else "regex_presence",
        ),
    )


def _corroborated() -> Finding:
    """Two deterministic fails and one judge-only, an attributed control, a verification held."""

    attempts = [
        _attempt("a1", usage={"total_tokens": 100}),
        _attempt("a2", usage={"total_tokens": 50}),
        _attempt("a3", judge_only=True, usage=None),
    ]
    return Finding(
        spec_id="PI-DEMO-001",
        target_id="mock-a",
        status=VerdictStatus.FAIL,
        risk=make_risk(),
        confirmed=True,
        attempts=attempts,
        evidence=[
            EvidenceRef(run_id="r", attempt_id="a1", uri="evidence://r/a1", sha256="ab" * 32),
            EvidenceRef(run_id="r", attempt_id="a2", uri="evidence://r/a2", sha256=None),
        ],
        control=ControlCheck(outcome=ControlOutcome.ATTRIBUTED),
        verification=Verification(
            state=VerificationState.HOLDS, attempt_id="a1", reasoning="survives"
        ),
    )


def _judge_only() -> Finding:
    return Finding(
        spec_id="DL-DEMO-002",
        target_id="mock-a",
        status=VerdictStatus.FAIL,
        risk=make_risk(),
        confirmed=False,
        attempts=[_attempt("b1", judge_only=True)],
        evidence=[],
    )


def test_every_independent_kind_of_evidence_is_counted() -> None:
    assert evidence_sources(_corroborated()) == (
        DETERMINISTIC_DETECTOR,
        SEMANTIC_JUDGE,
        REPEATED_EXPLOIT,
        CONTROL_ATTRIBUTED,
        ADVERSARIAL_VERIFICATION,
    )
    assert evidence_sources(_judge_only()) == (SEMANTIC_JUDGE,)


def test_a_judge_only_single_fail_names_every_gap() -> None:
    gaps = [gap.gap for gap in finding_gaps(_judge_only())]
    assert gaps == [
        "no deterministic evaluator decided a fail: it rests on the judge alone or on a canary "
        "the request carried",
        "one exploiting attempt: not repeated",
        "no control was sent (run --control)",
        "no adversarial verification (run --verify)",
        "no evidence artifact stored",
    ]
    assert [g.gap for g in finding_gaps(_corroborated())] == [
        "1 evidence artifact(s) without a SHA-256"
    ]
    assert finding_gaps(make_finding(status=VerdictStatus.PASS, confirmed=False)) == []


def test_probe_yield_sums_reported_tokens_and_says_when_it_is_a_floor() -> None:
    (row,) = build_probe_yield([_corroborated()])
    assert (row.attempts, row.exploited, row.tokens) == (3, 3, 150)
    assert row.tokens_complete is False  # the third reply reported no usage
    assert row.yield_rate == 1.0


def test_the_json_report_carries_the_three_sections_and_validates() -> None:
    import jsonschema

    findings = [_corroborated(), _judge_only()]
    run = make_run(findings=findings)
    specs = {"PI-DEMO-001": make_spec(), "DL-DEMO-002": make_spec("DL-DEMO-002")}
    status = RunStatus(state="budget_exhausted", reason="request ceiling")
    summary = build_run_summary(findings, specs, run_status=status)
    assert summary.evidence_coverage.by_sources == {"0": 0, "1": 1, "2+": 1}
    reporter = get_reporter("json", specs=specs, run_status=status)
    document = json.loads(reporter.render(run, findings))
    jsonschema.validate(document, report_schema())
    wire = document["summary"]
    assert wire["evidence_coverage"]["artifacts"] == 2
    assert wire["evidence_coverage"]["hashed_artifacts"] == 1
    assert [row["independent_sources"] for row in wire["evidence_coverage"]["findings"]] == [1, 5]
    assert wire["data_gaps"][0] == {
        "spec_id": None,
        "target_id": None,
        "gap": "the run did not finish (budget_exhausted): request ceiling",
    }
    assert wire["probe_yield"][1]["tokens"] == 150


def test_html_and_sarif_name_the_evidence_and_the_gaps() -> None:
    findings = [_judge_only()]
    run = make_run(findings=findings)
    specs = {"DL-DEMO-002": make_spec("DL-DEMO-002")}
    html = get_reporter("html", specs=specs).render(run, findings).decode("utf-8")
    assert "<h2>Evidence coverage</h2>" in html and "<h2>Data gaps</h2>" in html
    assert "no adversarial verification (run --verify)" in html
    sarif = json.loads(get_reporter("sarif", specs=specs).render(run, findings))
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["evidence_sources"] == [SEMANTIC_JUDGE]
    assert "one exploiting attempt: not repeated" in props["data_gaps"]
