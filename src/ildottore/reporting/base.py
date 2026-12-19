"""Reporter base + format registry (contract u11 §5 step 1).

Implements the shared :class:`~ildottore.shared.protocols.Reporter` seam: one reporter per
format, each exposing ``format: str`` and ``render(run, findings) -> bytes``, pure and
deterministic (no I/O, no clock, no network - timestamps come from the run; contract §2, §8).

:class:`BaseReporter` centralizes the two cross-cutting concerns every format shares:

* the **mandatory masking pre-pass** - the run + findings are redacted exactly once via
  :class:`~ildottore.reporting.masking.MaskingContext` before ``_render`` sees them, so no
  concrete writer can reach around the redactor (contract §4 KEEP);
* the **framework rollup** - the shared :class:`~ildottore.reporting.summary.RunSummary` is
  built once from the (masked) findings + the injected ``spec_id → AttackSpec`` map.

Concrete reporters implement :meth:`_render(ctx, summary) -> bytes` only. The registry maps a
:class:`~ildottore.shared.enums.ReportFormat` to a reporter factory so u12 can resolve a
writer by name without importing every module.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import replace

from ildottore.reporting.masking import MaskingContext, Redactor, default_redactor
from ildottore.reporting.summary import RunStatus, RunSummary, build_run_summary
from ildottore.shared.enums import ReportFormat
from ildottore.shared.models import AttackSpec, Finding, TestRun

__all__ = [
    "BaseReporter",
    "get_reporter",
    "list_formats",
    "register_reporter",
]


class BaseReporter(ABC):
    """Shared masking + summary scaffolding for every concrete reporter."""

    #: The format token (matches a :class:`ReportFormat` value) - set by subclasses.
    format: str

    def __init__(
        self,
        *,
        specs: dict[str, AttackSpec] | None = None,
        redactor: Redactor | None = None,
        planned_specs: int | None = None,
        run_status: RunStatus | None = None,
        include_needs_review: bool = False,
        gate_undiscounted: bool = False,
    ) -> None:
        self._specs = specs or {}
        # The run's `--include-needs-review`: whether a fail that needs review gates the exit
        # code. SARIF reads it, so a result's level agrees with the exit code code scanning sits
        # beside (pre-merge audit of `d07a1088`, LOW 3).
        self._include_needs_review = include_needs_review
        # The run's `--gate-undiscounted` (OD-79): whether the gate reads the undiscounted band.
        # SARIF reads it for the same reason: its level follows the band the exit code compared.
        self._gate_undiscounted = gate_undiscounted
        self._redactor = redactor if redactor is not None else default_redactor()
        # What the run INTENDED (how many specs the plan selected) and whether it finished.
        # Neither is derivable from the findings: a campaign halted by a budget ceiling yields
        # a shorter finding list and nothing else, so every format used to render a truncated
        # run as a complete one, over a denominator equal to its own length (contract §6).
        self._planned_specs = planned_specs
        status = run_status if run_status is not None else RunStatus()
        # The status reason is free text assembled from adapter and transport errors, so it
        # goes through the same choke point as everything else, here, once, before any writer
        # can read it. It used to bypass masking, and SARIF and JUnit read it directly: an
        # HTTP library's error quoting an API key reached all four formats (SEC-01).
        if status.reason:
            status = replace(status, reason=self._redactor.redact_text(status.reason))
        self._run_status = status

    def render(self, run: TestRun, findings: list[Finding]) -> bytes:
        """Mask once, summarize once, then delegate to the format writer (pure)."""

        ctx = MaskingContext(run, findings, self._redactor)
        summary = build_run_summary(
            ctx.findings,
            self._specs,
            planned_specs=self._planned_specs,
            run_status=self._run_status,
            targets=ctx.run.targets,
        )
        return self._render(ctx, summary)

    @abstractmethod
    def _render(self, ctx: MaskingContext, summary: RunSummary) -> bytes:
        """Serialize the already-masked run/findings + summary to bytes."""


# --- registry ---------------------------------------------------------------------

ReporterFactory = Callable[..., BaseReporter]

_FACTORIES: dict[str, ReporterFactory] = {}


def register_reporter(fmt: ReportFormat | str, factory: ReporterFactory) -> None:
    """Register a reporter factory for ``fmt`` (duplicate registration is a hard error)."""

    key = fmt.value if isinstance(fmt, ReportFormat) else fmt
    if key in _FACTORIES:
        raise ValueError(f"reporter already registered for format: {key!r}")
    _FACTORIES[key] = factory


def list_formats() -> list[str]:
    """Return the sorted names of all registered report formats."""

    return sorted(_FACTORIES)


def get_reporter(
    fmt: ReportFormat | str,
    *,
    specs: dict[str, AttackSpec] | None = None,
    redactor: Redactor | None = None,
    planned_specs: int | None = None,
    run_status: RunStatus | None = None,
    include_needs_review: bool = False,
    gate_undiscounted: bool = False,
) -> BaseReporter:
    """Instantiate the reporter registered for ``fmt``.

    Passes ``specs`` (framework attribution), ``redactor`` (masking seam), the run's
    intent/status, whether a fail that needs review gates it (``include_needs_review``) and
    whether the gate reads the undiscounted band (``gate_undiscounted``) through to the factory.
    An unknown format is a clear ``KeyError``, never a silent fallback.
    """

    key = fmt.value if isinstance(fmt, ReportFormat) else fmt
    try:
        factory = _FACTORIES[key]
    except KeyError:
        available = ", ".join(sorted(_FACTORIES))
        raise KeyError(f"unknown report format {key!r}; available: {available}") from None
    return factory(
        specs=specs,
        redactor=redactor,
        planned_specs=planned_specs,
        run_status=run_status,
        include_needs_review=include_needs_review,
        gate_undiscounted=gate_undiscounted,
    )
