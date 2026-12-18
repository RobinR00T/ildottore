"""The band the CI gate reads for one finding (OD-79, ADR-0031).

``RiskScore.band`` is banded on ``impact * exploitability * reproducibility``, and the
exploitability is the spec author's estimate: no attempt measures it. A-141 keeps, beside it,
``RiskScore.undiscounted_band``: the band with that factor at its maximum.

By default ``--fail-on`` and the SARIF ``level`` read ``band``. With ``--gate-undiscounted``
they read ``undiscounted_band`` where a finding has one (it is set exactly when the attempts
were counted, and is never below ``band``), and ``band`` where it does not. The exit code and
the SARIF reporter both call :func:`gate_band`, so code scanning and ``dottore`` agree.
"""

from __future__ import annotations

from ildottore.shared.enums import ScanBand
from ildottore.shared.models import RiskScore

__all__ = ["gate_band"]


def gate_band(risk: RiskScore, *, undiscounted: bool) -> ScanBand:
    """The band a gate compares to ``--fail-on``: ``band``, or the undiscounted one if asked."""

    if undiscounted and risk.undiscounted_band is not None:
        return risk.undiscounted_band
    return risk.band
