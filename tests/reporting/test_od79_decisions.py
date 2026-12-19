"""OD-79 as decided (2026-12-18): the opt-in gate on the undiscounted band, and the review
state that replaces ``not_exploited`` beside the one consumers already read (ADR-0031)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner

from ildottore.cli.app import app
from ildottore.cli.exit_codes import ExitCode, exit_code_for
from ildottore.cli.run import RunOptions, _write_reports
from ildottore.core.runner import CampaignResult
from ildottore.reporting.junit_reporter import JunitReporter
from ildottore.reporting.sarif_reporter import SarifReporter, load_sarif_schema
from ildottore.reporting.summary import (
    REVIEW_STATE_RENAMES,
    finding_review_state,
    finding_state,
)
from ildottore.shared.enums import ScanBand, VerdictStatus
from ildottore.shared.gate_band import gate_band
from ildottore.shared.models import Finding

from .conftest import make_finding, make_risk, make_run, make_spec

_SPECS = {"PI-DEMO-001": make_spec()}
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _held_back(
    *,
    band: ScanBand = ScanBand.MEDIUM,
    undiscounted: ScanBand | None = ScanBand.HIGH,
    status: VerdictStatus = VerdictStatus.FAIL,
    confirmed: bool = True,
) -> Finding:
    """A finding the declared exploitability bands below what its measured rate alone would."""

    risk = make_risk(band=band).model_copy(
        update={
            "successes": 3,
            "trials": 3,
            "undiscounted_band": undiscounted,
            "undiscounted_risk": 16.0 if undiscounted is not None else None,
        }
    )
    return make_finding(status=status, confirmed=confirmed).model_copy(update={"risk": risk})


def _sarif(finding: Finding, **flags: bool) -> dict[str, Any]:
    run = make_run(findings=[finding])
    doc: dict[str, Any] = json.loads(SarifReporter(specs=_SPECS, **flags).render(run, [finding]))
    jsonschema.validate(doc, load_sarif_schema())
    return doc


# --- the band the gate reads -------------------------------------------------------


def test_the_gate_band_is_the_band_unless_asked() -> None:
    risk = _held_back().risk
    assert gate_band(risk, undiscounted=False) is ScanBand.MEDIUM
    assert gate_band(risk, undiscounted=True) is ScanBand.HIGH


def test_a_finding_without_an_undiscounted_band_gates_on_its_band() -> None:
    risk = _held_back(undiscounted=None).risk
    assert gate_band(risk, undiscounted=True) is ScanBand.MEDIUM


def test_by_default_the_exit_code_is_what_it_was() -> None:
    assert exit_code_for([_held_back()], fail_on="high") is ExitCode.FINDINGS_BELOW


def test_the_flag_trips_a_finding_the_declared_exploitability_held_below() -> None:
    code = exit_code_for([_held_back()], fail_on="high", gate_undiscounted=True)
    assert code is ExitCode.FINDINGS_AT_OR_ABOVE


@pytest.mark.parametrize(
    ("status", "confirmed"),
    [
        (VerdictStatus.PASS, False),
        (VerdictStatus.INCONCLUSIVE, False),
        (VerdictStatus.FAIL, False),
    ],
)
def test_the_flag_makes_no_finding_a_candidate(status: VerdictStatus, confirmed: bool) -> None:
    """It changes the band compared, not which findings count: a pass, an undecided result
    and a fail that needs review gate exactly as without it."""

    finding = _held_back(status=status, confirmed=confirmed)
    assert exit_code_for([finding], fail_on="high", gate_undiscounted=True) is ExitCode.CLEAN


def test_the_flag_and_include_needs_review_compose() -> None:
    finding = _held_back(confirmed=False)
    code = exit_code_for(
        [finding], fail_on="high", include_needs_review=True, gate_undiscounted=True
    )
    assert code is ExitCode.FINDINGS_AT_OR_ABOVE


def test_the_flag_never_lowers_an_exit_code() -> None:
    finding = _held_back(band=ScanBand.HIGH, undiscounted=ScanBand.CRITICAL)
    for fail_on in ("low", "medium", "high", "critical"):
        without = exit_code_for([finding], fail_on=fail_on)
        with_flag = exit_code_for([finding], fail_on=fail_on, gate_undiscounted=True)
        assert with_flag >= without


# --- SARIF agrees with the exit code ------------------------------------------------


def test_sarif_keeps_the_bands_level_without_the_flag() -> None:
    doc = _sarif(_held_back())
    assert doc["runs"][0]["results"][0]["level"] == "warning"
    assert "gate_undiscounted" not in doc["runs"][0]["properties"]


def test_sarif_gives_the_undiscounted_bands_level_with_the_flag() -> None:
    doc = _sarif(_held_back(), gate_undiscounted=True)
    result = doc["runs"][0]["results"][0]
    assert result["level"] == "error"
    # The properties still say both bands: the level is the only thing the flag moves.
    assert (result["properties"]["band"], result["properties"]["undiscounted_band"]) == (
        "medium",
        "high",
    )
    assert doc["runs"][0]["properties"]["gate_undiscounted"] is True


def test_a_fail_that_needs_review_is_still_no_error_under_the_flag_alone() -> None:
    doc = _sarif(_held_back(confirmed=False), gate_undiscounted=True)
    assert doc["runs"][0]["results"][0]["level"] == "warning"


@pytest.mark.parametrize(("flag", "level", "code"), [(False, "warning", 1), (True, "error", 2)])
def test_run_writes_the_level_its_exit_code_agrees_with(
    tmp_path: Path, flag: bool, level: str, code: int
) -> None:
    finding = _held_back()
    result = CampaignResult(plan=None, run=make_run(findings=[finding]), findings=[finding])  # type: ignore[arg-type]
    out = tmp_path / "r.sarif"
    opts = RunOptions(targets=[], scope=None, outputs={"sarif": out}, gate_undiscounted=flag)
    _write_reports(opts, [result], [finding], {})

    (written,) = json.loads(out.read_text())["runs"][0]["results"]
    assert written["level"] == level
    assert exit_code_for([finding], fail_on="high", gate_undiscounted=flag) == code


def test_run_help_names_the_flag_and_what_it_reads() -> None:
    # Rendered wide and with the colour codes stripped: without a TTY rich wraps at 80 columns,
    # and under CI it colours the option, which splits its name (as tests/cli/test_flags.py).
    res = CliRunner().invoke(app, ["run", "--help"], env={"COLUMNS": "200", "TERM": "dumb"})
    assert res.exit_code == 0
    out = " ".join(_ANSI.sub("", res.stdout).replace("│", " ").split())
    assert "--gate-undiscounted" in out
    assert "no attempt measures it" in out


# --- the review state ---------------------------------------------------------------


def test_only_a_pass_is_named_differently() -> None:
    assert REVIEW_STATE_RENAMES == {"not_exploited": "not_reproduced"}
    cases = [
        (make_finding(), "confirmed"),
        (make_finding(confirmed=False), "needs_review"),
        (make_finding(status=VerdictStatus.INCONCLUSIVE, confirmed=False), "needs_review"),
    ]
    for finding, state in cases:
        assert (finding_state(finding), finding_review_state(finding)) == (state, state)

    passed = make_finding(status=VerdictStatus.PASS, confirmed=False)
    assert finding_state(passed) == "not_exploited"
    assert finding_review_state(passed) == "not_reproduced"

    unsent = passed.model_copy(update={"status": VerdictStatus.INCONCLUSIVE, "attempts": []})
    assert (finding_state(unsent), finding_review_state(unsent)) == ("not_tested", "not_tested")


def test_sarif_carries_both_states_for_a_pass() -> None:
    doc = _sarif(make_finding(status=VerdictStatus.PASS, confirmed=False, band=ScanBand.INFO))
    properties = doc["runs"][0]["results"][0]["properties"]
    assert (properties["state"], properties["review_state"]) == ("not_exploited", "not_reproduced")


def test_junit_carries_both_states_for_a_pass() -> None:
    finding = make_finding(status=VerdictStatus.PASS, confirmed=False, band=ScanBand.INFO)
    run = make_run(findings=[finding])
    root = ET.fromstring(JunitReporter(specs=_SPECS).render(run, [finding]))  # noqa: S314
    text = " ".join(root.itertext())
    assert "state=not_exploited review_state=not_reproduced" in text
