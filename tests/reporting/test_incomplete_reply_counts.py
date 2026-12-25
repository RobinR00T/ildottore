"""Replies cut at the length limit or empty are counted in every report (OD-80, u08 A-145)."""

from __future__ import annotations

import json
from typing import Any
from xml.etree import ElementTree as ET  # nosec B405 - the test parses its own report

import jsonschema

from ildottore.cli.render import coverage_lines
from ildottore.reporting.html_reporter import HtmlReporter
from ildottore.reporting.json_reporter import JsonReporter
from ildottore.reporting.junit_reporter import JunitReporter
from ildottore.reporting.sarif_reporter import SarifReporter, load_sarif_schema
from ildottore.shared.enums import InconclusiveReason, VerdictStatus
from ildottore.shared.models import Finding
from tests.reporting.conftest import make_finding, make_run
from tests.reporting.test_provider_filter_cut_counts import _attempt

_WHY = InconclusiveReason.INCOMPLETE_REPLY


def _findings() -> list[Finding]:
    attempts = [_attempt(i, "I-1", _WHY, "length") for i in range(2)]
    stuck = make_finding(spec_id="I-1", status=VerdictStatus.INCONCLUSIVE, confirmed=False)
    held = make_finding(spec_id="P-1", status=VerdictStatus.PASS, confirmed=False)
    return [
        stuck.model_copy(update={"attempts": attempts}),
        held.model_copy(update={"attempts": [_attempt(0, "P-1", _WHY, "length")]}),
    ]


def test_every_format_counts_them_and_a_passing_spec_is_not_silent() -> None:
    run = make_run(findings=_findings())
    findings = list(run.findings)

    summary = json.loads(JsonReporter().render(run, findings))["summary"]
    assert summary["incomplete_reply"] == {"attempts": 3, "specs": ["I-1", "P-1"]}

    doc: dict[str, Any] = json.loads(SarifReporter().render(run, findings))
    jsonschema.validate(doc, load_sarif_schema())
    assert doc["runs"][0]["properties"]["incomplete_reply"] == 3
    results = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
    assert results["I-1"]["properties"]["incomplete_reply"] == 2

    junit = JunitReporter().render(run, findings)
    cases = {c.get("name"): c for c in ET.fromstring(junit).iter("testcase")}  # noqa: S314
    skipped = cases["I-1"].find("skipped")
    assert skipped is not None and "incomplete_reply=2" in (skipped.get("message") or "")
    assert b"incomplete_reply=1" in ET.tostring(cases["P-1"])

    assert "Cut or empty replies" in str(HtmlReporter().render(run, findings))
    assert any("Cut or empty replies: 3 attempt(s)" in x for x in coverage_lines(findings))
