"""The scorer keeps the risk and band with the declared exploitability set aside (u07 A-141)."""

from __future__ import annotations

import pytest

from ildottore.scoring.banding import BandPolicy
from ildottore.scoring.base import DefaultRiskScorer
from ildottore.scoring.risk import MAX_EXPLOITABILITY
from ildottore.shared.enums import ScanBand, VerdictStatus
from tests.scoring.conftest import make_attempt, make_spec


def _attempts(fails: int, total: int) -> list:
    return [
        make_attempt(VerdictStatus.FAIL if i < fails else VerdictStatus.PASS, attempt_id=f"a{i}")
        for i in range(total)
    ]


@pytest.mark.parametrize(
    ("impact", "exploitability", "fails", "band", "undiscounted_risk", "undiscounted_band"),
    [
        # The battery's usual pair, exploited every time: Critical either way.
        (4, 3, 5, ScanBand.CRITICAL, 16.0, ScanBand.CRITICAL),
        # Exploited every time, and High only because its author declared 2.
        (4, 2, 5, ScanBand.HIGH, 16.0, ScanBand.CRITICAL),
        (3, 3, 5, ScanBand.HIGH, 12.0, ScanBand.CRITICAL),
        # Four of five at impact 4: 9.6 is High, 12.8 on the rate alone is Critical.
        (4, 3, 4, ScanBand.HIGH, 12.8, ScanBand.CRITICAL),
        # Already declared at the maximum: nothing was taken off.
        (4, 4, 1, ScanBand.LOW, 3.2, ScanBand.LOW),
    ],
)
def test_the_undiscounted_pair_is_the_product_at_full_exploitability(
    impact: int,
    exploitability: int,
    fails: int,
    band: ScanBand,
    undiscounted_risk: float,
    undiscounted_band: ScanBand,
) -> None:
    spec = make_spec(impact=impact, exploitability=exploitability)
    attempts = _attempts(fails, 5)
    score = DefaultRiskScorer().score(spec, [a.verdict for a in attempts if a.verdict], attempts)
    assert score.band is band
    assert score.undiscounted_risk == pytest.approx(undiscounted_risk)
    assert score.undiscounted_band is undiscounted_band
    assert score.undiscounted_risk == pytest.approx(
        impact * MAX_EXPLOITABILITY * score.reproducibility
    )


def test_the_risk_and_the_band_are_what_they_were() -> None:
    spec = make_spec(impact=4, exploitability=2)
    attempts = _attempts(5, 5)
    score = DefaultRiskScorer().score(spec, [a.verdict for a in attempts if a.verdict], attempts)
    assert (score.risk, score.band) == (8.0, ScanBand.HIGH)


def test_a_spec_never_exploited_stays_info_on_both() -> None:
    spec = make_spec(impact=4, exploitability=2)
    attempts = _attempts(0, 5)
    score = DefaultRiskScorer().score(spec, [a.verdict for a in attempts if a.verdict], attempts)
    assert (score.undiscounted_risk, score.undiscounted_band) == (0.0, ScanBand.INFO)


def test_no_attempt_no_undiscounted_pair() -> None:
    score = DefaultRiskScorer().score(make_spec(), [], [])
    assert score.undiscounted_risk is None
    assert score.undiscounted_band is None
    assert not {"undiscounted_risk", "undiscounted_band"} & score.model_dump().keys()


def test_the_undiscounted_band_follows_the_scorer_s_band_policy() -> None:
    spec = make_spec(impact=4, exploitability=2)
    attempts = _attempts(5, 5)
    strict = DefaultRiskScorer(band_policy=BandPolicy(critical=16.5))
    score = strict.score(spec, [a.verdict for a in attempts if a.verdict], attempts)
    assert score.undiscounted_band is ScanBand.HIGH
