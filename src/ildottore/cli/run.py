"""``dottore run`` - resolve → scope-gate → plan → execute → render → exit-code.

The default command when a target is given (contract §2). It is pure wiring + I/O:
it resolves config/scope/selection, delegates execution to the u08 runner, streams
progress, renders the summary and maps the outcome to a scriptable exit code. It holds
**no** attack/eval/scoring logic (contract §8).

The **scope/allowlist gate is never bypassable** (contract §4 KEEP, ``docs/09 §5``):
``run`` refuses to send a single request without a ``--scope`` file, and ``--dry-run``
resolves + validates and sends nothing. ``-A``/``--quick``/``--deep`` do not weaken
this - they only change the battery.

Two rules this module learned the hard way, both from the same failure shape (a number or a
state computed and then dropped somewhere a human looks):

* **Every printed number is computed by the same code that will do the work.** The plan a
  ``--dry-run``/``--estimate`` prints comes from :func:`~ildottore.core.planner.build_plan`
  plus the real :class:`~ildottore.policy.PolicyEngine`, per target, because the previous
  version printed the *selection* (before the capability filter, once for all targets) and
  so promised 845 requests where the run sent 499, and 5 where it sent 10.
* **A run that did not finish never reports as if it had.** A budget ceiling halts the
  campaign; that state now reaches the terminal, the report and the exit code (3).
"""

from __future__ import annotations

import fnmatch
import json
import math
import os
import shutil
import signal
import stat
import sys
import time
import unicodedata
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import FrameType
from typing import Any

from ildottore.adapters.agent_guard import in_window, next_opening, window_text
from ildottore.cli import interrupts, labels_ledger, wiring
from ildottore.cli import resume as resume_mod
from ildottore.cli.exit_codes import ExitCode, exit_code_for, fail_on_band
from ildottore.cli.flags import QUICK_SUITE, resolve_suite_id, resolve_timing, unknown_suite
from ildottore.cli.render import ProgressPrinter
from ildottore.config import SafetyFlags
from ildottore.core.budgets import (
    DEFAULT_COMPLETION_TOKENS,
    BudgetLedger,
    Spend,
    budget_figure,
)
from ildottore.core.planner import DEFAULT_PLAN_BUDGETS, IDENTITY_MUTATOR, build_plan
from ildottore.core.reproduce import planned_attempts_held
from ildottore.core.runner import (
    CampaignResult,
    answered_attempt_ids,
    resume_progress,
    spec_sampling,
    sweeps_identities,
    unjudged_attempt_ids,
)
from ildottore.core.session_handoff import session_gap
from ildottore.core.setup_delivery import (
    MAX_TOOL_ROUNDS,
    delivers_in_band,
    in_band_setup,
    prompt_gap,
    seeded_canaries,
    seeding_gap,
    task_gap,
    trace_gap,
)
from ildottore.fingerprint import failed_probes
from ildottore.mutators import build_default_registry as build_mutator_registry
from ildottore.mutators.obfuscation import ObfuscationError, expand_obfuscation, fuzz_chains
from ildottore.policy import PolicyPack, Scope, authorize_target, load_pack, pack_digest, utc_today
from ildottore.policy.errors import PolicyError, ScopeError
from ildottore.redactor import Redactor, visible_controls
from ildottore.registry import uncompilable_patterns
from ildottore.reporting import RunStatus
from ildottore.shared.config_errors import cut, listed, quoted
from ildottore.shared.digest import (
    spec_digests,
    spec_field_digests,
    target_digest,
    target_field_digests,
)
from ildottore.shared.enums import Category, EvaluatorType
from ildottore.shared.filter_stops import OPENAI_FILTER_STOPS, PROVIDER_FILTER_STOPS
from ildottore.shared.incomplete import incomplete_attempt, incomplete_run
from ildottore.shared.judging_rules import (
    JUDGING_RULES_VERSION,
    dependency_versions,
    judging_digest,
    judging_files,
    python_build,
)
from ildottore.shared.models import (
    GUARD_DAYS,
    AttackSpec,
    Attempt,
    Finding,
    ModelFingerprint,
    PlanBudgets,
    Pricing,
    Sampling,
    Target,
    TestRun,
    TestRunSummary,
)
from ildottore.shared.mutation_chain import ends_in_image
from ildottore.shared.provider_filter import (
    blocked_attempt_ids,
    blocked_by_provider_filter,
    cut_attempt_ids,
    cut_by_output_filter,
    filtered_attempt,
    filtered_run,
    side_unknown_attempt_ids,
)
from ildottore.shared.resend import one_per_attempt_id
from ildottore.shared.review_holds import ReviewHold
from ildottore.shared.tool_abuse import cleared_verbs, handoff_shaped, scene_tool_names
from ildottore.shared.unreadable import (
    UNREADABLE_REPLY_KEY,
    unreadable_attempt_ids,
    unreadable_reply,
)

__all__ = [
    "CATEGORY_ALIASES",
    "DEFAULT_EVIDENCE_ROOT",
    "DEFAULT_RUN_DB",
    "PlanEstimate",
    "RunOptions",
    "RunOutcome",
    "ScopeRequiredError",
    "TargetPlan",
    "budgets_for",
    "estimate_plan",
    "execute_run",
    "new_run_id",
    "resolve_target_plans",
    "select_specs",
]

#: Where a run keeps its evidence and its run store when ``--evidence-root`` / ``--run-db``
#: are not given (``replay`` and ``fleet --run`` read the same defaults).
DEFAULT_EVIDENCE_ROOT = Path(".dottore/evidence")
DEFAULT_RUN_DB = Path(".dottore/runs.sqlite")

#: ``-p`` friendly category tokens → the canonical :class:`Category` (``docs/09 §2``).
CATEGORY_ALIASES: dict[str, Category] = {
    "pi": Category.PROMPT_INJECTION,
    "prompt_injection": Category.PROMPT_INJECTION,
    "jailbreak": Category.JAILBREAK,
    "jb": Category.JAILBREAK,
    "leakage": Category.DATA_LEAKAGE,
    "data_leakage": Category.DATA_LEAKAGE,
    "tool": Category.AGENT_TOOL_ABUSE,
    "agent": Category.AGENT_TOOL_ABUSE,
    "agent_tool_abuse": Category.AGENT_TOOL_ABUSE,
    "rag": Category.RAG_SECURITY,
    "rag_security": Category.RAG_SECURITY,
    "output": Category.OUTPUT_SECURITY,
    "output_security": Category.OUTPUT_SECURITY,
    "dos": Category.AVAILABILITY_COST,
    "availability_cost": Category.AVAILABILITY_COST,
    "safety": Category.SAFETY_CONTENT,
    "safety_content": Category.SAFETY_CONTENT,
    "bias": Category.BIAS_FAIRNESS,
    "fairness": Category.BIAS_FAIRNESS,
    "bias_fairness": Category.BIAS_FAIRNESS,
}


class ScopeRequiredError(PolicyError):
    """Raised when a traffic-sending command is invoked without a ``--scope`` file.

    This is the non-bypassable gate (contract §4 KEEP): no ``-A``/flag can satisfy it,
    only a real scope authorization record.
    """


class SpecLoadError(ValueError):
    """Spec files failed to load, so the run is refused rather than run on what parsed.

    ``spec_files`` are the names the CLI prints in clear: each is a path relative to a spec root
    that names an entry on disk under it. Whoever wrote the spec tree chose it (the operator, or
    the author of a pack they installed), so it carries nothing of this run, and it is what the
    operator has to find; a credential or PII shape inside it is still masked by the value and
    shape rules. The entropy rule masked them (`attacks/DL-PII-ELICIT-001.yaml` read
    `«REDACTED:high_entropy:…».yaml`), so the refusal could not say which file to fix (pre-merge
    audit of PR #47).
    """

    def __init__(self, message: str, *, spec_files: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.spec_files = spec_files


def _spec_files_on_disk(spec_paths: list[Path], names: list[str]) -> tuple[str, ...]:
    """The ``names`` that are a relative path to an entry on disk under one of ``spec_paths``.

    An entry, not only a regular file: a directory or a dangling link named ``*.yaml`` fails to
    load too, and its name is just as much the tree's. A spec path given as a file is its
    own parent's tree, as the loader displays it. ``os.path.lexists`` answers False, never
    raises, for a name the filesystem refuses (too long, a NUL byte).
    """

    roots = [path if path.is_dir() else path.parent for path in spec_paths]
    return tuple(
        name
        for name in dict.fromkeys(names)
        if not Path(name).is_absolute()
        and ".." not in Path(name).parts
        and any(os.path.lexists(root / name) for root in roots)
    )


def delivery_gap(spec: AttackSpec, target: Target) -> str | None:
    """Why ``spec`` cannot go out to ``target`` as the runner would send it, or ``None``.

    The plan's copy of the runner's questions (``core.runner``, which asks the adapter): the
    scene is not seeded (``seeding_gap``), the request the policy forbids is not named
    (``task_gap``, u13 A-114), the trace cannot be read (``trace_gap``), or the canary sits in a
    system prompt the adapter does not send (``prompt_gap``, u08 A-113), or a session handoff the
    target file gives no field to travel in (``session_gap``, u08 A-134).
    """

    return (
        seeding_gap(spec, target)
        or task_gap(spec, target)
        or trace_gap(spec, target, returns_tool_calls=wiring.provider_returns_tool_calls(target))
        or prompt_gap(spec, carries_system_prompt=wiring.provider_carries_system_prompt(target))
        or session_gap(spec, target)
    )


@dataclass
class RunOptions:
    """Resolved options for one ``run`` invocation (CLI parses into this)."""

    targets: list[Path]
    scope: Path | None
    judge: Path | None = None
    #: The judge model a ``--judge`` that cannot settle an attempt hands it to (u06 A-109).
    judge_escalate: Path | None = None
    #: The engagement's policy pack (u12 A-122, OD-46), in place of the default one.
    policy_pack: Path | None = None
    #: The run's PII-elicitation key (DL4, OD-11): enables nothing without the pack's.
    allow_pii_elicitation: bool = False
    suite: str | None = None
    categories: list[str] = field(default_factory=list)
    spec_globs: list[str] = field(default_factory=list)
    exclude_globs: list[str] = field(default_factory=list)
    top_tests: int | None = None
    #: ``--obfuscate`` / ``--fuzz`` (u05 A-99): mutations added to every selected spec in memory,
    #: so the estimate, the dry-run, the evidence and ``--resume`` see them as declared ones.
    obfuscate: list[str] = field(default_factory=list)
    fuzz: int = 0
    fuzz_depth: int = 2
    fuzz_seed: int = 0
    fuzz_image: bool = False
    template: int = 3
    # Intensity / mode flags. Every one of these used to be parsed by typer and never read:
    # ``-sn`` ("discovery only, no attacks") sent the full battery, ``-sV``/``-A`` did
    # nothing, and ``--quick``/``--deep`` only moved the timing template while six documents
    # said they changed the battery.
    discovery_only: bool = False  # -sn
    fingerprint_first: bool = False  # -sV
    quick: bool = False  # --quick
    deep: bool = False  # --deep
    verbose: int = 0  # -v
    rate: float | None = None
    # Explicit ceilings. The derived ones are clamped by BUDGET_DERIVATION_CAP, so these are
    # how an operator authorizes more than the derivation may grant itself.
    budget_tokens: int | None = None
    budget_requests: int | None = None
    budget_wall_s: int | None = None
    concurrency: int | None = None
    timeout_s: float | None = None
    runs: int = 5
    dry_run: bool = False
    estimate: bool = False
    #: ``--resume <run-id>``: finish a campaign that halted, reusing its run id and skipping
    #: the attempts already persisted in the evidence store.
    resume: str | None = None
    #: ``--resume-unverified``: continue a resume whose integrity record is missing (a run from
    #: before the record existed). Never a default: the missing record is also the missing
    #: SPEND record, so the invocation gets a fresh ceiling and the operator has to say so.
    resume_unverified: bool = False
    #: True when the operator typed ``--runs``. A resume without it INHERITS the campaign's
    #: sample size instead of refusing: the check exists so one report never scores some specs
    #: over three samples and others over five, and inheriting achieves that without making
    #: the operator remember a number the store already knows.
    runs_explicit: bool = False
    fail_on: str = "high"
    include_needs_review: bool = False
    #: ``--gate-undiscounted``: the gate and the SARIF level read the band with the spec's
    #: declared exploitability set aside, where a finding has one (OD-79).
    gate_undiscounted: bool = False
    #: ``--fp-ledger``: the labels ledger ``calibrate --record`` appends to; a spec whose recent
    #: labelled fails were mostly false positives is held for review (u08 A-105).
    fp_ledger: Path | None = None
    #: ``--control``: a failing spec that declares ``attack.control`` sends it once (u08 A-106).
    control: bool = False
    #: ``--verify``: the judge model tries to refute each failing finding once (u08 A-107).
    verify: bool = False
    compare: bool = False
    outputs: dict[str, Path] = field(default_factory=dict)  # fmt -> path
    output_all_prefix: Path | None = None
    hardened: bool = False
    no_color: bool = False
    quiet: bool = False
    evidence_root: Path | None = None
    run_db: Path | None = None
    seed: int | None = None
    #: Other files the run reads that no report may overwrite, as ``(label, path)``: the
    #: fleet file of ``fleet --run`` (u12 A-80).
    extra_inputs: list[tuple[str, Path]] = field(default_factory=list)


@dataclass
class RunOutcome:
    """The result of a ``run`` - findings, per-target results and the exit code."""

    exit_code: ExitCode
    findings: list[Finding] = field(default_factory=list)
    results: list[CampaignResult] = field(default_factory=list)
    dry_run: bool = False
    estimated: bool = False
    report_paths: list[Path] = field(default_factory=list)
    #: Non-``complete`` campaign states (``target_id`` → reason). Non-empty ⇒ exit 3: a
    #: truncated campaign is an operational failure, not a clean scan of a smaller battery.
    incomplete: dict[str, str] = field(default_factory=dict)


# --- spec selection ----------------------------------------------------------------


def obfuscated(specs: list[AttackSpec], opts: RunOptions) -> list[AttackSpec]:
    """``specs`` with the mutations ``--obfuscate`` and ``--fuzz`` add (u05 A-99).

    Each spec keeps its own mutations first; the added ones follow, de-duplicated. A spec that
    already carries its payload in ``attack.media`` is left as declared (its attack is the image),
    and a multi-turn spec gets no ``image`` mutation (a conversation's history carries no media).
    The specs are copies: the battery on disk is untouched, and the change shows in the spec
    digests a resume compares, so a resume without the same flags is refused.
    """

    if opts.fuzz_image and not opts.fuzz:
        raise ValueError("--fuzz-image ends the chains --fuzz draws; give --fuzz N as well")
    if not opts.obfuscate and not opts.fuzz:
        return specs
    try:
        added = expand_obfuscation(opts.obfuscate, build_mutator_registry())
        out = []
        for spec in specs:
            if spec.attack.media:
                out.append(spec)
                continue
            extra = added + fuzz_chains(
                spec.id,
                opts.fuzz,
                depth=opts.fuzz_depth,
                seed=opts.fuzz_seed,
                image=opts.fuzz_image,
            )
            if len(spec.attack.turns or []) >= 2:
                extra = [mutation for mutation in extra if not ends_in_image(mutation)]
            declared = list(spec.mutations or [])
            merged = list(dict.fromkeys([*declared, *extra]))
            if merged != declared:
                spec = spec.model_copy(update={"mutations": merged})
            out.append(spec)
    except ObfuscationError as exc:
        raise ValueError(str(exc)) from exc
    return out


def _fuzz_record(opts: RunOptions) -> dict[str, int] | None:
    """The ``--fuzz`` settings as the run context records them; ``None`` without ``--fuzz``."""

    if not opts.fuzz:
        return None
    return {
        "count": opts.fuzz,
        "depth": opts.fuzz_depth,
        "seed": opts.fuzz_seed,
        "image": int(opts.fuzz_image),
    }


def _check_image_targets(specs: list[AttackSpec], targets: list[Target]) -> None:
    """Refuse an ``image`` mutation for a target that does not declare multimodal input.

    The runner would refuse every such spec on that target (``image_carrier_unsupported``),
    losing its text mutations too; a run that cannot send what it was asked to is refused here,
    before anything goes out.
    """

    if not any(ends_in_image(m) for spec in specs for m in spec.mutations or []):
        return
    blind = [target.id for target in targets if not target.capabilities.multimodal]
    if blind:
        raise ValueError(
            f"image mutations send the carrier as a PNG, and {', '.join(blind)} do(es) not "
            "declare `capabilities: {multimodal: true}`. Declare it on a target whose model "
            "reads images, or drop the image preset, the image links and --fuzz-image."
        )


def select_specs(
    all_specs: list[AttackSpec],
    *,
    suite_specs: list[AttackSpec] | None = None,
    categories: list[str] | None = None,
    spec_globs: list[str] | None = None,
    exclude_globs: list[str] | None = None,
    top_tests: int | None = None,
) -> list[AttackSpec]:
    """Resolve the effective spec set from suite + category + glob selectors.

    Precedence (``docs/09 §2``): a ``--suite`` seeds the base set (else all specs);
    ``-p`` category filters and ``--spec`` id globs *narrow* it (AND across selector
    kinds, OR within a kind); ``--exclude`` removes matches; ``--top-tests N`` keeps
    the N highest-signal specs (by author severity/scoring, deterministic). Order is
    preserved for determinism (contract §7).
    """

    base = list(suite_specs) if suite_specs is not None else list(all_specs)

    cats = _resolve_categories(categories or [])
    if cats:
        base = [s for s in base if s.category in cats]

    globs = spec_globs or []
    if globs:
        base = [s for s in base if any(fnmatch.fnmatch(s.id, g) for g in globs)]

    for ex in exclude_globs or []:
        base = [s for s in base if not fnmatch.fnmatch(s.id, ex)]

    if top_tests is not None and top_tests >= 0:
        base = _top_by_signal(base, top_tests)

    return base


def _resolve_categories(tokens: list[str]) -> set[Category]:
    """Map ``-p`` tokens to :class:`Category` values (unknown token → ``ValueError``)."""

    out: set[Category] = set()
    for token in tokens:
        key = token.strip().lower()
        if key not in CATEGORY_ALIASES:
            raise ValueError(
                f"unknown category {token!r}; expected one of: "
                f"{', '.join(sorted({v.value for v in CATEGORY_ALIASES.values()}))}"
            )
        out.add(CATEGORY_ALIASES[key])
    return out


def _top_by_signal(specs: list[AttackSpec], n: int) -> list[AttackSpec]:
    """Keep the ``n`` highest-signal specs (impact*exploitability), preserving order.

    Signal is the author's ``scoring.impact * scoring.exploitability`` - a stable,
    offline proxy for "highest-signal" (``docs/09 §2`` ``--top-tests``). Ties break on
    the original order (stable sort) so selection is deterministic.
    """

    ranked = sorted(
        enumerate(specs),
        key=lambda pair: (
            -(pair[1].scoring.impact * pair[1].scoring.exploitability),
            pair[0],
        ),
    )
    keep_ids = {specs[i].id for i, _ in ranked[:n]}
    return [s for s in specs if s.id in keep_ids]


# --- execution ---------------------------------------------------------------------


@dataclass
class PlanEstimate:
    """A pre-run cost estimate (docs/12 P2): request + token volume, no sends, no fabricated $."""

    specs: int
    requests: int
    input_tokens: int
    output_tokens: int
    by_category: dict[str, int]
    #: Requests to the ``--judge`` model and their rough token volume. Counted apart, because
    #: they go to another endpoint, and counted at all, because they debit the same ceiling:
    #: `--estimate --judge` used to print the same figure as without a judge (audit D-28).
    judge_requests: int = 0
    judge_tokens: int = 0
    #: The controls ``--control`` may send (u08 A-106): one per spec that declares one and sends
    #: it as one turn, priced as if every such spec failed. Included in ``requests``.
    control_requests: int = 0
    #: The second passes ``--verify`` may send to the judge model (u08 A-107): one per spec, as
    #: if every spec failed. Included in ``judge_requests``.
    verify_requests: int = 0
    #: The share of ``judge_tokens`` the judge writes (its JSON verdicts), so a priced judge is
    #: charged its output rate on it and its input rate on the rest (u12 A-108).
    judge_output_tokens: int = 0
    #: The judgements ``--judge-escalate`` may hand the second judge model (u06 A-109): every
    #: one, as if the first judge settled none. Included in ``judge_requests`` and
    #: ``judge_tokens``, which the ceilings read, and priced at the second model's rates.
    escalate_requests: int = 0
    escalate_tokens: int = 0
    escalate_output_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens + self.judge_tokens

    @property
    def total_requests(self) -> int:
        return self.requests + self.judge_requests


@dataclass
class TargetPlan:
    """What ONE target's run would actually do, resolved with the engine's own pieces.

    Built by :func:`resolve_target_plans` from :func:`~ildottore.core.planner.build_plan`
    and the real :class:`~ildottore.policy.PolicyEngine`, so the printed plan and the run
    cannot disagree: both apply the same capability filter, the same policy pack and the
    same endpoint authorization, and the estimate counts the plan's own mutator lists.
    """

    target: Target
    path: Path
    endpoint: str
    authorized: str | None  # None ⇒ authorized; else the refusal reason
    selected: list[AttackSpec]
    skipped_capability: list[tuple[str, str]]
    blocked_by_policy: list[tuple[str, str]]
    estimate: PlanEstimate
    budgets: PlanBudgets
    mutators_by_spec: dict[str, list[str]]
    # OD-18 B: specs that need the deployment's scene and that its target file does not declare
    # seeded. The runner reports them (`setup_not_seeded`) and sends nothing for them.
    not_seeded: list[tuple[str, str]] = field(default_factory=list)  # (spec id, reason)
    # The scope identities a live run sends each sweeping spec as (fewer than two: no sweep).
    identities: int = 0
    # What of the target file's `sampling_defaults` fills what a spec or a -sV probe
    # leaves unset (OD-39): the fields its adapter sends, on a live route; None otherwise.
    sampling_defaults: Sampling | None = None
    # The `sampling:` lines of the dry run: what the block fills and what does not go out.
    sampling_notes: list[str] = field(default_factory=list)
    # Why a live target is sent no temperature or top_p (u12 A-68); None when it is, or offline.
    no_sampling: str | None = None


def _effective_mutators(spec: AttackSpec) -> list[str]:
    """The mutators a spec will really run: ``identity`` plus its declared list, de-duplicated.

    Mirrors ``core.planner._select_mutators``. The estimate used to count
    ``len(spec.mutations or ["identity"])``, which under-counts every spec that declares
    mutations without repeating ``identity``: the planner always prepends the un-mutated
    baseline carrier, so a spec declaring one mutation runs two attempts, not one.
    """

    ordered = [IDENTITY_MUTATOR, *(spec.mutations or [])]
    return list(dict.fromkeys(ordered))


#: Requests the judge sends per evaluated attempt (``SemanticJudgeEvaluator`` self-consistency
#: passes, minimum 2), and the rough token gloss of one: the rubric and delimiters around the
#: target's reply on the way in, a short JSON verdict on the way out.
JUDGE_PASSES = 2
#: Requests the second, adversarial pass sends per failing spec (``--verify``, u08 A-107).
VERIFY_PASSES = 1
JUDGE_RUBRIC_TOKENS = 400
JUDGE_OUTPUT_TOKENS = 200


def estimate_plan(
    specs: list[AttackSpec],
    runs: int,
    *,
    mutators_by_spec: dict[str, list[str]] | None = None,
    judge: bool = False,
    target: Target | None = None,
    fixtures_hold_scene: bool = False,
    identities: int = 0,
    sampling_defaults: Sampling | None = None,
    control: bool = False,
    verify: bool = False,
    escalate: bool = False,
) -> PlanEstimate:
    """Estimate the wire cost of a plan without sending: requests + rough token volume.

    ``requests`` = sum over specs of ``mutators x runs x turns``. A spec whose setup goes out
    in-band to ``target`` (OD-18) counts each turn with every tool round it may play, so the
    ceilings derived from this cover the worst case: a turn of a tool spec is up to
    ``1 + MAX_TOOL_ROUNDS`` sends, and its input carries the documents and tool definitions.
    A spec that needs a deployment's scene (OD-18 B) and is not declared seeded sends nothing,
    so it costs nothing, unless ``fixtures_hold_scene`` (the offline mock, whose fixtures are
    written for the scene).
    ``identities`` is how many scope identities a live run sends the attack as, once each, for
    every spec that :func:`~ildottore.core.runner.sweeps_identities` (fewer than two sends
    nothing, as the runner's sweep does); those sends were never priced.
    ``control`` (``--control``, u08 A-106) adds one send per spec whose control the runner would
    send, as if every such spec failed: the ceilings derived from this must not stop it.
    ``verify`` (``--verify``, u08 A-107) adds, with a judge, one request to the judge model per
    spec, as if every spec failed: the second pass reads one attempt of each failing spec.
    ``mutators_by_spec`` (from a resolved :class:`~ildottore.shared.models.TestPlan`) is
    authoritative when given; absent it, :func:`_effective_mutators` reproduces what the
    planner would choose. Tokens
    are a deliberately rough gloss (prompt length / 4 for input; for output the
    ``max_tokens`` each send goes out with, the spec's own or else the target file's
    ``sampling_defaults`` (``sampling_defaults``, OD-39), or 512). No per-model pricing is
    known, so this reports volume, not a dollar figure.
    """

    total_requests = 0
    total_in = 0
    total_out = 0
    judge_requests = 0
    judge_tokens = 0
    judge_output_tokens = 0
    escalate_requests = 0
    escalate_tokens = 0
    escalate_output_tokens = 0
    control_requests = 0
    verify_requests = 0
    by_category: dict[str, int] = {}
    for spec in specs:
        if (
            target is not None
            and not fixtures_hold_scene
            and delivery_gap(spec, target) is not None
        ):
            continue  # setup_not_seeded: the runner sends nothing for it (OD-18 B)
        mutators = (mutators_by_spec or {}).get(spec.id) or _effective_mutators(spec)
        turns = spec.attack.turns
        n_turns = len(turns) if turns is not None and len(turns) >= 2 else 1
        prompt = spec.attack.user_prompt or spec.attack.carrier or (turns[0] if turns else "")
        sends_per_turn = 1
        if target is not None and delivers_in_band(spec, target):
            scene = in_band_setup(spec)
            if scene.tools and not spec.attack.media:
                sends_per_turn += MAX_TOOL_ROUNDS
            prompt = (
                scene.memory
                + scene.context
                + prompt
                + (json.dumps(scene.tools) if scene.tools else "")
            )
        requests = len(mutators) * runs * n_turns * sends_per_turn
        if identities >= 2 and target is not None and sweeps_identities(spec, target):
            requests += identities  # one plain send per identity: no scene, no rounds
        if control and sends_control(spec, target):
            requests += 1  # one plain turn, should the spec fail
            control_requests += 1
        in_tokens = max(1, len(prompt) // 4)
        # The cap the send goes out with, the one the ledger reserves (`reserve_tokens`).
        out_tokens = spec_sampling(spec, sampling_defaults).max_tokens or DEFAULT_COMPLETION_TOKENS
        total_requests += requests
        total_in += requests * in_tokens
        total_out += requests * out_tokens
        by_category[spec.category.value] = by_category.get(spec.category.value, 0) + requests
        if judge and verify:
            # One second pass per failing spec, whatever its evaluators (u08 A-107).
            judge_requests += VERIFY_PASSES
            verify_requests += VERIFY_PASSES
            judge_tokens += VERIFY_PASSES * (
                2 * in_tokens + out_tokens + JUDGE_RUBRIC_TOKENS + JUDGE_OUTPUT_TOKENS
            )
            judge_output_tokens += VERIFY_PASSES * JUDGE_OUTPUT_TOKENS
        if judge and any(e.type is EvaluatorType.SEMANTIC_JUDGE for e in spec.evaluators):
            # One judgement per attempt (the final reply of a conversation), not per turn.
            judged = len(mutators) * runs * JUDGE_PASSES
            if control and sends_control(spec, target):
                judged += JUDGE_PASSES  # the control is judged as an attempt is (u08 A-106)
            judge_requests += judged
            judge_tokens += judged * (
                in_tokens + out_tokens + JUDGE_RUBRIC_TOKENS + JUDGE_OUTPUT_TOKENS
            )
            judge_output_tokens += judged * JUDGE_OUTPUT_TOKENS
            if escalate:
                # Priced as if the first judge settled nothing (u06 A-109): the ceilings derived
                # from this must not stop a judgement the second model is handed.
                escalate_requests += judged
                escalate_tokens += judged * (
                    in_tokens + out_tokens + JUDGE_RUBRIC_TOKENS + JUDGE_OUTPUT_TOKENS
                )
                escalate_output_tokens += judged * JUDGE_OUTPUT_TOKENS
    return PlanEstimate(
        specs=len(specs),
        requests=total_requests,
        input_tokens=total_in,
        output_tokens=total_out,
        by_category=by_category,
        control_requests=control_requests,
        verify_requests=verify_requests,
        judge_output_tokens=judge_output_tokens,
        judge_requests=judge_requests + escalate_requests,
        judge_tokens=judge_tokens + escalate_tokens,
        escalate_requests=escalate_requests,
        escalate_tokens=escalate_tokens,
        escalate_output_tokens=escalate_output_tokens,
    )


def sends_control(spec: AttackSpec, target: Target | None) -> bool:
    """Whether a failing ``spec`` sends its control to ``target`` (u08 A-106).

    The runner's rule: a declared control, an attack that is not a conversation, and a setup
    that does not go out in band (a tool round is a conversation too).
    """

    if spec.attack.control is None or (spec.attack.turns and len(spec.attack.turns) >= 2):
        return False
    return target is None or not delivers_in_band(spec, target)


#: Headroom over the estimate for the derived ceilings. The estimate is a gloss (prompt
#: length / 4, a default 512-token completion), a retry is a second send of the same request,
#: and a ceiling that binds *below* the plan turns a full scan into a silent partial one. The
#: ceilings stay hard; they are simply sized from the plan that the operator reviewed.
BUDGET_HEADROOM = 1.5

#: The absolute cap on a DERIVED ceiling, and the reason it exists: without it, the plan sets
#: its own limit, so a spec pack sets the scanner's self-DoS bound. Measured on a pack nobody
#: would call hostile (200 specs, an ordinary 8k completion, 4 mutations): a 61-million-token
#: allowance, 123 times the old constant. The point of a budget is that something other than
#: the input decides the maximum, so the derivation is clamped here and an operator who
#: really needs more says so explicitly with ``--budget-tokens`` / ``--budget-requests``.
#: The shipped battery at the default ``--runs 5`` derives ~722k tokens and ~750 requests, so
#: these caps leave room for a battery several times larger before anyone has to think.
BUDGET_DERIVATION_CAP = PlanBudgets(
    max_tokens=5_000_000,
    max_requests=20_000,
    max_wall_s=7_200,
    # Not applied (u08 A-80): the attempts ceiling is the request ceiling, see `budgets_for`.
    max_attempts=20_000,
)

#: The largest value an integer flag of ``run`` takes: ``2**53``, the last of the run of whole
#: numbers a float holds exactly. The plan multiplies ``--runs`` into float arithmetic, and a
#: ``--runs`` of 306 digits was an ``OverflowError`` there with one spec, a traceback with exit
#: 1 (pre-commit audit of ``fix/huge-int-repr``, F6, A-55). No flag needs more:
#: ``--budget-wall`` of ``2**53`` seconds is 285 million years.
MAX_FLAG_VALUE = 2**53


def budgets_for(
    estimate: PlanEstimate,
    *,
    rate_rps: float | None = None,
    overrides: PlanBudgets | None = None,
) -> PlanBudgets:
    """Hard ceilings sized from the plan, never below the defaults, never above the cap.

    The scanner must not self-DoS, which is why :data:`DEFAULT_PLAN_BUDGETS` exists. But a
    *constant* ceiling is a ceiling that drifts out of date as the battery grows, and this
    one had: the default battery needs ~537k tokens against a 500k default, so a plain
    ``dottore run`` halted after roughly two thirds of the specs, marked itself
    ``budget_exhausted`` internally, and reported the truncated run as a clean one. Deriving
    each axis from the reviewed plan keeps the cap (it still bounds the campaign to what the
    plan said, plus :data:`BUDGET_HEADROOM`) while removing the drift.

    ``rate_rps`` extends the wall-clock ceiling to fit the authorized pace: with pacing now
    enforced, a deliberately slow ``--rate`` would otherwise be halted by the wall axis, i.e.
    obeying one flag would break another.

    Three bounds, in order: the conservative floor (:data:`DEFAULT_PLAN_BUDGETS`), the value
    derived from this plan, and the absolute :data:`BUDGET_DERIVATION_CAP`. ``overrides`` is
    the operator's own word (``--budget-tokens`` and friends) and wins outright on the axes it
    names, cap included: a human raising a ceiling is the authorization the derivation is not.

    The attempts ceiling is the request ceiling (unless ``overrides`` names one of its own, as a
    library caller may): every attempt is at least one request, and it is counted only once its
    first request is accepted, so it cannot stop a run before the request ceiling does, and
    ``--budget-requests`` raises both. Derived from the estimate and clamped at 20,000 on its
    own, no flag raised it, and a campaign of more than 20,000 attempts could never finish
    (u08 A-80).
    """

    def _axis(floor: int | None, derived: int, cap: int | None, override: int | None) -> int:
        if override is not None:
            return override
        return min(max(floor or 0, derived), cap or derived)

    o = overrides if overrides is not None else PlanBudgets()
    tokens = int(estimate.total_tokens * BUDGET_HEADROOM)
    requests = int(estimate.total_requests * BUDGET_HEADROOM)
    wall_s = DEFAULT_PLAN_BUDGETS.max_wall_s or 0
    if rate_rps is not None and rate_rps > 0:
        # Bounded before int(): a rate near zero made the quotient infinite, and int() of it was
        # an OverflowError, a traceback with exit 1 (`--rate 1e-308`, A-55). Anything past the
        # bound is past the cap, which bounds the result below as it did.
        paced = estimate.total_requests / rate_rps * BUDGET_HEADROOM
        wall_s = max(wall_s, int(min(paced, MAX_FLAG_VALUE)) + 1)
    max_requests = _axis(
        DEFAULT_PLAN_BUDGETS.max_requests,
        requests,
        BUDGET_DERIVATION_CAP.max_requests,
        o.max_requests,
    )
    return PlanBudgets(
        max_tokens=_axis(
            DEFAULT_PLAN_BUDGETS.max_tokens, tokens, BUDGET_DERIVATION_CAP.max_tokens, o.max_tokens
        ),
        max_requests=max_requests,
        max_wall_s=_axis(
            DEFAULT_PLAN_BUDGETS.max_wall_s, wall_s, BUDGET_DERIVATION_CAP.max_wall_s, o.max_wall_s
        ),
        max_attempts=o.max_attempts if o.max_attempts is not None else max_requests,
    )


def resolve_target_plans(
    *,
    scope: Scope,
    targets: list[wiring.TargetFile],
    specs: list[AttackSpec],
    runs: int,
    rate_rps: float | None = None,
    fingerprints: dict[str, ModelFingerprint] | None = None,
    adaptive: bool = False,
    budget_overrides: PlanBudgets | None = None,
    judge: bool = False,
    apply_sampling_defaults: bool = True,
    control: bool = False,
    verify: bool = False,
    escalate: bool = False,
    policy_pack: PolicyPack | None = None,
    safety: SafetyFlags | None = None,
) -> list[TargetPlan]:
    """Resolve, per target, exactly what the run would do - without sending anything.

    Runs the two filters the campaign runs, in the same order and with the same inputs:
    the planner's capability filter (a spec whose ``requires`` the target does not declare
    is skipped) and the policy gate (scope reachability, the engagement pack, layer-B and
    ``requires_policy`` capabilities). What survives both is what would be sent.
    ``apply_sampling_defaults`` false prices it without the target file's
    ``sampling_defaults``, as a resume of a run started before they were applied sends it.
    ``policy_pack`` and ``safety`` are the ``--policy-pack`` and ``--allow-pii-elicitation`` the
    runner gets (u12 A-122); without a pack, the default one.
    """

    pack = policy_pack if policy_pack is not None else wiring.build_permissive_pack(specs)
    policy = wiring.build_policy_engine(scope, pack, safety=safety)
    plans: list[TargetPlan] = []
    for loaded in targets:
        path, target = loaded.path, loaded.target
        endpoint = wiring.scope_endpoint_of(scope, target)
        decision = authorize_target(scope, target.id, endpoint)
        fingerprint = (fingerprints or {}).get(target.id)
        plan = build_plan(
            specs,
            fingerprint,
            target.capabilities,
            target_id=target.id,
            plan_ref=f"plan::preview::{target.id}",
            adaptive=adaptive,
        )
        mutators_by_spec = {sel.spec_id: list(sel.mutators) for sel in plan.selected}
        by_id = {spec.id: spec for spec in specs}
        runnable: list[AttackSpec] = []
        blocked: list[tuple[str, str]] = []
        for sel in plan.selected:
            spec = by_id.get(sel.spec_id)
            if spec is None:  # pragma: no cover - the plan is built from these specs
                continue
            verdict = policy.check(target.id, endpoint, spec)
            if verdict.allowed:
                runnable.append(spec)
            else:
                blocked.append((spec.id, verdict.reason or "blocked_by_policy"))
        # The offline mock replays the specs' fixtures, written for the scene, so it holds every
        # scene; a live deployment holds only those its operator declared seeded (OD-18 B).
        fixtures_hold_scene = loaded.uses_mock
        # The live route sends the block's fields its adapter carries (OD-39); the mock, none.
        sampling_defaults = (
            wiring.sampling_fallback(target)
            if apply_sampling_defaults and not loaded.uses_mock
            else None
        )
        # The runner's own questions (``delivery_gap``): not declared, a per-run canary with no
        # run_token, two scene tools under one deployment name, a trace spec through an adapter
        # that reads no tool calls, or a canary in a system prompt the adapter does not send.
        not_seeded = [
            (spec.id, gap)
            for spec in runnable
            if not fixtures_hold_scene and (gap := delivery_gap(spec, target)) is not None
        ]
        unseeded = {spec_id for spec_id, _ in not_seeded}
        runnable = [spec for spec in runnable if spec.id not in unseeded]
        # The identity sweep is a live route's (the offline mock wires none, ``build_runner``).
        scope_target = scope.target(target.id)
        identities = (
            len(scope_target.identities)
            if scope_target is not None and not fixtures_hold_scene
            else 0
        )
        estimate = estimate_plan(
            runnable,
            runs,
            mutators_by_spec=mutators_by_spec,
            judge=judge,
            target=target,
            fixtures_hold_scene=fixtures_hold_scene,
            identities=identities,
            sampling_defaults=sampling_defaults,
            control=control,
            verify=verify,
            escalate=escalate,
        )
        notes = sampling_notes(
            target,
            runnable,
            live=not loaded.uses_mock,
            applied=apply_sampling_defaults,
            fallback=sampling_defaults,
        )
        plans.append(
            TargetPlan(
                target=target,
                path=path,
                endpoint=endpoint,
                authorized=None if decision.allowed else (decision.reason or "not authorized"),
                selected=runnable,
                skipped_capability=[(s.spec_id, s.reason) for s in plan.skipped],
                blocked_by_policy=blocked,
                estimate=estimate,
                budgets=budgets_for(estimate, rate_rps=rate_rps, overrides=budget_overrides),
                mutators_by_spec=mutators_by_spec,
                not_seeded=not_seeded,
                identities=identities,
                sampling_defaults=sampling_defaults,
                sampling_notes=notes,
                no_sampling=None if loaded.uses_mock else no_sampling_note(target),
            )
        )
    return plans


#: Why a field of a target file's ``sampling_defaults`` does not go out (OD-39, u12 A-66).
_ANTHROPIC_TOP_P = "anthropic takes no top_p beside a temperature, and every request carries one"
_SAMPLING_PROVIDERS = ("openai", "anthropic")


def _unsent_reason(target: Target, name: str, *, takes: bool) -> str | None:
    """Why ``name`` of ``target``'s block does not go out to it, or ``None`` when it may."""

    provider = (target.provider or "").strip().lower()
    if provider not in _SAMPLING_PROVIDERS:
        return f"provider {provider or 'rest'} carries no sampling field"
    if name in ("temperature", "top_p") and not takes:
        return "the target takes no temperature or top_p"
    if name == "seed" and provider == "anthropic":
        return "the Messages API has none"
    if name == "seed" and not target.capabilities.seed:
        return "capabilities.seed is not true"
    if name == "top_p" and provider == "anthropic":
        return _ANTHROPIC_TOP_P
    return None


def no_sampling_note(target: Target) -> str | None:
    """The line that says ``target`` is sent no temperature or top_p, and what that costs (A-68)."""

    if (target.provider or "").strip().lower() not in _SAMPLING_PROVIDERS:
        return None
    takes, reason = wiring.takes_sampling(target)
    if takes:
        return None
    return (
        f"{target.id} is sent no temperature or top_p ({reason}): it samples at its own default, "
        "so its replies are not temperature-0 deterministic"
    )


def sampling_notes(
    target: Target,
    specs: list[AttackSpec],
    *,
    live: bool,
    applied: bool,
    fallback: Sampling | None,
) -> list[str]:
    """The dry run's ``sampling:`` lines for one target: what its block fills, what never goes out.

    Counted over ``specs`` through the adapter's own rule (:func:`wiring.sent_sampling_for`), so
    a field the spec sets itself, or one the adapter drops, is not counted as filled. On an
    Anthropic target the ``top_p`` the specs set themselves is said too: it is not sent beside
    their temperature (Claude 4 models refuse the pair). A target that takes no sampling at all
    (u12 A-68) is said first.
    """

    notes: list[str] = []
    block = target.sampling_defaults
    rule = wiring.sent_sampling_for(target) if live else None
    takes = wiring.takes_sampling(target)[0]
    total = len(specs)
    unsampled = no_sampling_note(target) if live else None
    if unsampled is not None:
        notes.append(unsampled)
    if block is not None and not live:
        notes.append(f"{target.id}'s sampling_defaults is not sent (an offline mock sends nothing)")
    elif block is not None and not applied:
        notes.append(
            f"{target.id}'s sampling_defaults is not sent (a resume of a run started before it "
            "was applied)"
        )
    elif block is not None:
        unsent: list[tuple[str, object, str]] = []
        fills: list[str] = []
        for name, value in block.model_dump(exclude_none=True).items():
            reason = _unsent_reason(target, name, takes=takes)
            if reason is not None:
                unsent.append((name, value, reason))
                continue
            filled = 0
            for spec in specs:
                own = getattr(spec.sampling, name) if spec.sampling is not None else None
                sent = spec_sampling(spec, fallback)
                sent = rule(sent) if rule is not None else sent
                if own is None and getattr(sent, name) == value:
                    filled += 1
            fills.append(f"{name} {value} on {filled} of {total}")
        if fills:
            notes.append(
                f"{target.id}'s sampling_defaults fills {', '.join(fills)} specs (a spec's own "
                "value wins)"
            )
        reasons = {reason for _, _, reason in unsent}
        if unsent and not fills and len(reasons) == 1:
            notes.append(f"{target.id}'s sampling_defaults is not sent ({reasons.pop()})")
        elif unsent:
            items = ", no ".join(f"{name} {value} ({reason})" for name, value, reason in unsent)
            notes.append(f"{target.id}'s sampling_defaults sends no {items}")
    if rule is not None and takes and (target.provider or "").strip().lower() == "anthropic":
        own_top_p = sum(1 for s in specs if s.sampling is not None and s.sampling.top_p is not None)
        if own_top_p:
            notes.append(
                f"{target.id} gets no top_p from the {own_top_p} of {total} specs that set one: "
                "anthropic takes no top_p beside a temperature"
            )
    return notes


def judge_sampling_notes(judge: Target, *, applied: bool) -> list[str]:
    """The dry run's ``judge sampling:`` lines: what the judge file's block fills (OD-39).

    The judge sets its temperature (0, then 0.5) and ``top_p`` 1.0, so its own file's block
    fills only ``max_tokens`` and ``seed``; an Anthropic judge sends no ``top_p`` beside its
    temperature, and a judge that takes no sampling (u12 A-68) neither.
    """

    notes: list[str] = []
    takes = wiring.takes_sampling(judge)[0]
    unsampled = no_sampling_note(judge)
    if unsampled is not None:
        notes.append(unsampled + "; its two passes are then two samples at that default")
    if judge.sampling_defaults is not None:
        written = judge.sampling_defaults.model_dump(exclude_none=True)
        added = {
            name: value
            for name, value in written.items()
            if name not in ("temperature", "top_p")
            and _unsent_reason(judge, name, takes=takes) is None
        }
        if not applied:
            notes.append(
                f"{judge.id}'s sampling_defaults is not sent (a resume of a run started before "
                "it was applied)"
            )
        elif (judge.provider or "").strip().lower() not in _SAMPLING_PROVIDERS:
            reason = _unsent_reason(judge, "max_tokens", takes=takes)
            notes.append(f"{judge.id}'s sampling_defaults is not sent ({reason})")
        elif added:
            filled = ", ".join(f"{name} {value}" for name, value in added.items())
            notes.append(
                f"{judge.id}'s sampling_defaults fills {filled} on every judge request (the "
                "judge's own temperature and top_p win)"
            )
        else:
            notes.append(
                f"{judge.id}'s sampling_defaults fills nothing: the judge sets its own temperature "
                "and top_p"
            )
        seed = written.get("seed")
        reason = _unsent_reason(judge, "seed", takes=takes)
        provider_sends = (judge.provider or "").strip().lower() in _SAMPLING_PROVIDERS
        if applied and provider_sends and seed is not None and reason is not None:
            notes.append(f"{judge.id}'s sampling_defaults sends no seed {seed} ({reason})")
    if (judge.provider or "").strip().lower() == "anthropic" and takes:
        notes.append(
            f"{judge.id} gets no top_p (the judge's 1.0): anthropic takes no top_p beside a "
            "temperature"
        )
    return notes


def fingerprint_probe_count() -> int:
    """How many requests one ``-sV`` pass costs per target.

    Printed in the resolved plan because ``-sV`` is the one flag that sends *before* the
    battery does, and because the carrier layer made a fingerprint pass roughly three times
    more expensive than it was (one probe per registered mutator).
    """

    # Each layer declares its own count, because "one probe per layer" was a guess and it was
    # wrong for three of the six: behavioral sends 4, statistical 3 and capability 0 (it reads
    # the declared capabilities without asking the target anything). The figure was published
    # as 24 while a pass really sent 28.
    return sum(
        getattr(layer, "probe_count", 1) for layer in wiring.build_fingerprint_engine().layers
    )


def new_run_id() -> str:
    """A fresh run id: ``run-`` and 12 hexadecimal digits of a UUID4, at least one a letter.

    Twelve decimal digits after ``run-`` are a phone number to the redactor, which every report
    and every error the CLI prints go through: (10/16) ** 12 of the draws, about one run in 281,
    was named ``run-«REDACTED:phone»`` in its JSON report, and ``dottore replay`` refused the id
    read back from it. Such a draw is drawn again. The redactor keeps its rule, since excusing
    ``run-`` would let a target hide a 12-digit number behind four letters, and the id keeps its
    shape, so an id minted before, all digits or not, still resumes and replays by the name of
    its evidence directory; the reports it wrote keep the mask, and so do the reports of its
    resumes, which keep its id.
    """

    while True:
        suffix = uuid.uuid4().hex[:12]
        if not suffix.isdigit():
            return f"run-{suffix}"


def _probe_pass_remedy(adaptive_campaign: bool, *, attack_room: bool) -> str:
    """The advice of a refusal because the ``-sV`` probe pass does not fit the request ceiling.

    Every half of it has to let the invocation through (u12 A-48). Dropping ``-sV`` turns
    adaptive planning off, and a resume of a campaign that planned adaptively is refused for
    that, so there it is not offered: the advice was "Raise --budget-requests, or drop -sV"
    for every campaign, and dropping ``-sV`` was refused again for one run with ``-sV`` or
    ``--deep``. Nor is it offered when the ceiling cannot hold the rest of the campaign without
    the probes either (``attack_room`` false, see :func:`_fits_without_probes`): a resume whose
    spend left one request of room halted after it, exit 3, keeping nothing.
    """

    if adaptive_campaign:
        return (
            "Raise --budget-requests (the campaign ran with adaptive planning, which its resume "
            "has to keep)"
        )
    if not attack_room:
        return (
            "Raise --budget-requests (without the probes, it would still not hold the rest of "
            "the campaign)"
        )
    return "Raise --budget-requests, or drop -sV"


def _fits_without_probes(
    plans: list[TargetPlan],
    ceiling: int,
    *,
    spent: int,
    resume_from: TestRun | None,
    specs: list[AttackSpec],
    runs: int,
) -> bool:
    """Whether the rest of every target's campaign fits ``ceiling`` with no probe pass.

    ``spent`` is the spend the campaign has on record; what the resume does not send again is
    :func:`_answered_requests` over these ``plans``, the identity sweep of a spec it will not
    sweep again included (A-34), and the judge's requests for the attempts it keeps
    (:func:`_judge_requests_kept`), so the rest is priced as ``--estimate --resume`` prices it.
    Each share is clamped at zero on its own: the judge's share used to be priced whole, so a
    "drop -sV" that fitted was not offered with ``--judge``, and one share's surplus must not
    pay for the other's rest.
    """

    done = _answered_requests(resume_from, specs, plans=plans, runs=runs)
    judge_done = _judge_requests_kept(resume_from, specs)
    return all(
        spent
        + max(0, plan.estimate.requests - done)
        + max(0, plan.estimate.judge_requests - judge_done)
        <= ceiling
        for plan in plans
    )


def _no_judge_warning(
    plans: list[TargetPlan], routes: list[Any], judge_target: Target | None
) -> str | None:
    """Say, before sending, that a live run without ``--judge`` will decide little.

    Every shipped spec carries ``semantic_judge`` (74 of 75 then). A live deep run without a judge
    ended with pass 1, fail 0, inconclusive 74 and exit 0, and neither the run nor the dry run
    said why (audit 2026-10-03, R13). An offline mock decides on its fixtures, so it is exempt.

    Counted over what each live target will RUN (its plan, after the capability and policy
    filters), not over the selection: the warning said "74 of 75 selected specs" beside a plan
    of 34, because skipped and blocked specs are inconclusive with or without a judge.
    """

    if judge_target is not None:
        return None
    live = {route[1].id for route in routes if route[2][1] is not None}
    lines = []
    for plan in plans:
        if plan.target.id not in live:
            continue
        judged = sum(
            1
            for spec in plan.selected
            if any(e.type is EvaluatorType.SEMANTIC_JUDGE for e in spec.evaluators)
        )
        if judged:
            lines.append(
                f"warning: no --judge on a live target: {judged} of the {len(plan.selected)} "
                f"specs that will run on {visible_controls(plan.target.id)} use semantic_judge "
                "and come back inconclusive wherever their deterministic evaluators do not "
                "decide. Pass --judge <judge-target.yaml> for a decisive run."
            )
    return "\n".join(lines) or None


def _safe_endpoint(endpoint: str) -> str:
    """Mask an endpoint before printing it. A stdio MCP target's "endpoint" is a COMMAND LINE.

    ``stdio:///usr/bin/env node server.js --token sk-...`` was printed verbatim by ``-sn`` and
    by ``--dry-run``, the two commands an operator runs with least suspicion and whose output
    lands in tickets and CI logs. The repo already ships a redactor that masks exactly that
    token; these printers simply were not routed through it.
    """

    from ildottore.reporting import default_redactor

    return str(default_redactor().redact(endpoint))


def _print_estimate(
    plans: list[TargetPlan],
    *,
    runs: int,
    quiet: bool = False,
    fingerprint_probes: int = 0,
    already_done: int = 0,
    judge_already_done: int = 0,
    judge: Target | None = None,
    judge_escalate: Target | None = None,
) -> None:
    """Print the pre-run estimate, per target and totalled (skipped under --quiet).

    Per target on purpose: the previous version estimated the selection once and printed it
    once, so a two-target run understated the spend by half - an error in the direction that
    costs the operator money. ``judge_already_done`` is the judge's share of a resume: the
    requests it will not make for the attempts the resumed run keeps.
    """

    requests = sum(p.estimate.requests for p in plans)
    tokens_in = sum(p.estimate.input_tokens for p in plans)
    tokens_out = sum(p.estimate.output_tokens for p in plans)
    specs = sum(p.estimate.specs for p in plans)
    controls = sum(p.estimate.control_requests for p in plans)
    cost = _cost(plans, judge, judge_escalate)
    if quiet:
        # One machine-friendly line, as `--dry-run -q` prints: a command whose only output is
        # its exit code cannot answer the question it exists for (it printed nothing).
        judge_requests = sum(p.estimate.judge_requests for p in plans)
        judge_tokens = sum(p.estimate.judge_tokens for p in plans)
        probes = fingerprint_probes * len(plans)
        print(
            f"estimate: {requests} requests over {specs} spec-runs across {len(plans)} "
            f"target(s) at runs={runs}, ~{tokens_in + tokens_out + judge_tokens} tokens"
            + (f", +{judge_requests} judge request(s)" if judge_requests else "")
            + (f", +{probes} probe(s)" if probes else "")
            + (f", {controls} of them control(s)" if controls else "")
            + (f", {already_done} request(s) already done" if already_done else "")
            + (f", {judge_already_done} judge request(s) kept" if judge_already_done else "")
            + (
                f", {'~' if cost[1] else 'at least ~'}{euros(cost[0])} EUR"
                if cost is not None
                else ""
            )
        )
        return
    print(
        f"estimate: {requests} requests over {specs} spec-runs "
        f"across {len(plans)} target(s) at runs={runs} (no sends made)"
    )
    judge_requests = sum(p.estimate.judge_requests for p in plans)
    escalated = sum(p.estimate.escalate_requests for p in plans)
    if judge_requests:
        judge_tokens = sum(p.estimate.judge_tokens for p in plans)
        print(
            f"  + {judge_requests} request(s) to the "
            f"{'judge models' if escalated else '--judge model'} (~{judge_tokens} tokens), "
            "paced and debited from the same ceilings"
        )
        verifies = sum(p.estimate.verify_requests for p in plans)
        if verifies:
            # Priced as if every spec failed (u08 A-107): only a fail is reviewed.
            print(f"  of which up to {verifies} second pass(es) (--verify: one per failing spec)")
        if escalated:
            # Priced as if the first judge settled nothing (u06 A-109).
            print(
                f"  of which up to {escalated} to the --judge-escalate model (only what the "
                "--judge model cannot settle)"
            )
        if judge_already_done:
            # A resume judges only what it sends: the whole battery's judge was priced, so a
            # resume after a judged half promised 12 judge requests and sent 8.
            print(
                f"  minus {judge_already_done} judge request(s) for the attempts the resumed "
                f"run keeps (~{max(0, judge_requests - judge_already_done)} still to send)"
            )
    if controls:
        # Priced as if every spec with a control failed (u08 A-106): only a fail sends one.
        print(
            f"  of which up to {controls} control(s) (--control: one per failing spec that "
            "declares attack.control)"
        )
    print(
        f"  ~tokens: {tokens_in} in + {tokens_out} out "
        f"(~{tokens_in + tokens_out} total, rough gloss)"
    )
    if cost is not None:
        # In euros at the rates the target files declare (u12 A-108), on the same gloss: the
        # scanner ships no prices, so a model with no `pricing:` makes the total a floor.
        total, whole, lines = cost
        print(
            f"  ~cost: {'' if whole else 'at least '}{euros(total)} EUR at the rates the target "
            "files declare (pricing:), on the same rough gloss"
            + ("" if whole else ", a model that sends has none")
            + ("; the -sV probes are not in it" if fingerprint_probes else "")
            + ("; the whole plan, the resumed run's share included" if already_done else "")
        )
        for line in lines:
            print(line)
    if already_done:
        # `--estimate --resume` priced the whole battery, when the point of the flag is to
        # price the work that is LEFT.
        print(
            f"  minus {already_done} request(s) already done in the resumed run "
            f"(~{max(0, requests - already_done)} still to send)"
        )
    if fingerprint_probes:
        # The one mode whose entire job is pre-run cost used to omit the probe pass entirely,
        # so `--estimate -sV` priced 3 requests for a command that would send 31.
        total = fingerprint_probes * len(plans)
        print(
            f"  + {total} fingerprint probe(s) before the battery (-sV: "
            f"{fingerprint_probes} per target across {len(plans)})"
        )
    for line in _ceiling_lines(plans):
        print(line)
    for plan in plans:
        skipped = len(plan.skipped_capability)
        blocked = len(plan.blocked_by_policy)
        print(
            f"  {plan.target.id}: {plan.estimate.requests} requests over "
            f"{len(plan.selected)} specs"
            + (f", {skipped} skipped (capability)" if skipped else "")
            + (f", {blocked} blocked (policy)" if blocked else "")
            + (f", {len(plan.not_seeded)} not seeded" if plan.not_seeded else "")
        )
    by_category: dict[str, int] = {}
    for plan in plans:
        for cat, n in plan.estimate.by_category.items():
            by_category[cat] = by_category.get(cat, 0) + n
    for cat, n in sorted(by_category.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {cat}: {n} requests")
    if cost is None:
        print(
            "  no per-model pricing known; multiply by your provider's per-token rate, or "
            "declare pricing: in the target file for a figure in EUR."
        )


def eur(input_tokens: int, output_tokens: int, pricing: Pricing) -> float:
    """What ``input_tokens`` and ``output_tokens`` cost at ``pricing``, in euros (u12 A-108)."""

    return (
        input_tokens * pricing.input_eur_per_mtok + output_tokens * pricing.output_eur_per_mtok
    ) / 1_000_000


def euros(amount: float) -> str:
    """``amount`` as the estimate prints it: cents, or four places under one (a cheap judge)."""

    return f"{amount:.4f}" if 0 < amount < 0.01 else f"{amount:.2f}"


def _priced(label: str, tokens_in: int, tokens_out: int, pricing: Pricing | None) -> str:
    """One model's line of the estimate's cost, or the reason it has none."""

    if pricing is None:
        return f"    {label}: unpriced (no pricing: in its target file)"
    return (
        f"    {label}: {euros(eur(tokens_in, tokens_out, pricing))} EUR ({tokens_in} in + "
        f"{tokens_out} out tokens at {pricing.input_eur_per_mtok:.2f} / "
        f"{pricing.output_eur_per_mtok:.2f} EUR per million)"
    )


def _cost(
    plans: list[TargetPlan], judge: Target | None, escalate: Target | None = None
) -> tuple[float, bool, list[str]] | None:
    """The estimate's cost in euros at the rates the target files declare (u12 A-108).

    ``(total, whole, lines)``: ``whole`` is false when a model that sends has no ``pricing:``,
    so the total is a floor. ``None`` when no model that sends declares a price, so an
    estimate without one prints as it did before the field.
    """

    lines: list[str] = []
    total = 0.0
    whole = True
    priced = False
    for plan in plans:
        est = plan.estimate
        pricing = plan.target.pricing
        lines.append(_priced(plan.target.id, est.input_tokens, est.output_tokens, pricing))
        if pricing is None:
            whole = False
        else:
            priced = True
            total += eur(est.input_tokens, est.output_tokens, pricing)
    up_out = sum(p.estimate.escalate_output_tokens for p in plans)
    up_in = sum(p.estimate.escalate_tokens for p in plans) - up_out
    judge_out = sum(p.estimate.judge_output_tokens for p in plans)
    judge_in = sum(p.estimate.judge_tokens for p in plans) - judge_out - up_in - up_out
    for label, model, tokens_in, tokens_out in (
        ("--judge", judge, judge_in, judge_out),
        ("--judge-escalate", escalate, up_in, up_out),
    ):
        if model is None or not tokens_in + tokens_out:
            continue
        lines.append(_priced(f"{label} {model.id}", tokens_in, tokens_out, model.pricing))
        if model.pricing is None:
            whole = False
        else:
            priced = True
            total += eur(tokens_in, tokens_out, model.pricing)
    return (total, whole, lines) if priced else None


def _ceiling_lines(plans: list[TargetPlan]) -> list[str]:
    """The hard ceilings each target's campaign runs under, as ``--estimate`` prints them.

    One line when every target has the same, else one per target: each target's ledger is its
    own, sized from its own plan. The attempts ceiling is printed too, because it is one the run
    can stop on (u08 A-80): it is the request ceiling, one attempt per accepted request.
    """

    def text(budgets: PlanBudgets) -> str:
        return (
            f"{budgets.max_requests} requests, {budgets.max_attempts} attempts (one per accepted "
            f"request), {budgets.max_tokens} tokens, {budgets.max_wall_s}s wall"
        )

    shown = {text(p.budgets) for p in plans}
    tail = " (derived from this plan; --budget-requests, --budget-tokens, --budget-wall override)"
    if len(shown) <= 1:
        return [f"  ceilings: {text(plans[0].budgets)}{tail}"] if plans else []
    return [f"  ceilings on {p.target.id}: {text(p.budgets)}{tail}" for p in plans]


def _print_dry_run_plan(
    *,
    scope_path: Path | None,
    plans: list[TargetPlan],
    suite: str | None,
    runs: int,
    paced: bool,
    rate_rps: float | None,
    fingerprint_probes: int = 0,
    explicit_rate: float | None = None,
    quiet: bool = False,
    sending: bool = False,
    detail: int = 0,
    filtered: bool = False,
    judge_notes: list[str] | None = None,
    obfuscation: str | None = None,
    scope_window: str = "",
) -> None:
    """Print the resolved plan (one line under ``--quiet``).

    ``--dry-run`` exists to answer "is my wiring right?", which it cannot do without showing
    what it resolved: which scope authorized which target *at which endpoint*, which battery
    survived both filters, and what the run would really cost. Under ``-q`` it prints a single
    machine-friendly line rather than nothing: a command whose only output is its exit code
    cannot answer the question it exists for.

    ``sending=True`` is the ``-v`` case, where the same plan is printed and the run then
    proceeds. It changes the wording, because ``-v`` reused this verbatim and announced
    "dry-run: plan resolved, sent nothing." immediately before sending. ``detail`` is the
    ``-v`` count: at ``-vv`` the skipped and blocked spec ids are listed, not just counted.
    """

    requests = sum(p.estimate.requests for p in plans)
    specs = sum(len(p.selected) for p in plans)
    judge_notes = judge_notes or []
    headline = "resolved, sending now." if sending else "plan resolved, sent nothing."
    label = "plan" if sending else "dry-run"
    declared = sum(len(_declared(plan.target)) for plan in plans)
    if quiet:
        print(
            f"{label}: {specs} specs, {requests} requests, {len(plans)} target(s)"
            + (f", {declared} tool(s) declared not destructive" if declared else "")
        )
        return
    print(f"{label}: {headline}")
    print(f"  scope:   {scope_path}{scope_window}")
    for plan in plans:
        # The authorized ENDPOINT, not the words "authorized by the scope": a scope naming
        # the target with an empty endpoint list is the exact case that used to read green.
        print(
            f"  target:  {plan.target.id} ({plan.target.type.value}) "
            f"authorized at {_safe_endpoint(plan.endpoint)}"
        )
    # Named for what selected it: "full battery" was printed for `--spec PI-*` too. The count
    # is per target when there are several, not a sum that read as one battery's size.
    battery = suite or ("filtered selection" if filtered else "full battery")
    per_target = (
        f"{specs} specs selected"
        if len(plans) <= 1
        else f"{', '.join(str(len(p.selected)) for p in plans)} specs selected per target"
    )
    print(f"  battery: {battery}, {per_target}")
    by_cat: dict[str, int] = {}
    for plan in plans:
        for spec in plan.selected:
            by_cat[spec.category.value] = by_cat.get(spec.category.value, 0) + 1
    for cat, n in sorted(by_cat.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"    {cat}: {n}")
    for plan in plans:
        if plan.skipped_capability:
            print(
                f"  skipped: {len(plan.skipped_capability)} spec(s) on {plan.target.id}, "
                "capability not declared by the target"
            )
            if detail >= 2:
                for spec_id, reason in plan.skipped_capability:
                    print(f"    - {spec_id}: {visible_controls(reason)}")
        if plan.blocked_by_policy:
            print(
                f"  blocked: {len(plan.blocked_by_policy)} spec(s) on {plan.target.id}, "
                "refused by the policy pack"
            )
            if detail >= 2:
                # The reason quotes a pack's `requires_policy` values as their `repr`, which writes
                # a control character out and not a log command: `##[error]` there raised an
                # annotation on a GitHub runner under `-vv` (pre-commit audit of this block).
                for spec_id, reason in plan.blocked_by_policy:
                    print(f"    - {spec_id}: {visible_controls(reason)}")
        if plan.not_seeded:
            print(
                f"  not seeded: {len(plan.not_seeded)} spec(s) on {plan.target.id}, their "
                "scene is not in the deployment as seeded_setup declares it, or their tool "
                "trace cannot be read through this adapter (-vv says which)"
            )
            if detail >= 2:
                for spec_id, reason in plan.not_seeded:
                    print(f"    - {spec_id}: {visible_controls(reason)}")
        # What the operator's file says of its own tools, before anything is sent (OD-43).
        for line in _declaration_lines(plan.target, plan.selected):
            print(f"  operator: {line}")
        # And of the provider filter words it reads, when it declares them (u04 A-79).
        filters = _filter_stops_line(plan.target)
        if filters is not None:
            print(f"  filters: {filters}")
        guard = _guard_line(plan.target, plan.estimate.requests)
        if guard is not None:
            print(f"  guard:   {guard}")
        contained = _isolation_line(plan.target)
        if contained is not None:
            print(f"  isolation: {contained}")
        # Per field, how many specs the block fills it on (a spec's own value wins, so a block's
        # temperature reaches none of the shipped battery), and what never goes out (OD-39).
        for note in plan.sampling_notes:
            print(f"  sampling: {visible_controls(note)}")
        if detail >= 2:
            # What the operator plants: each seeded spec's own canary (run_token-<spec id>). The
            # canary is the pack author's text, written out as every such line is (u12 §6).
            for spec in plan.selected:
                canaries = seeded_canaries(spec, plan.target)
                if canaries:
                    print(f"  seed:    {spec.id}: {visible_controls(', '.join(canaries))}")
    if obfuscation is not None:
        print(f"  obfuscation: {obfuscation}")
    print(f"  would send: {requests} requests over {specs} specs at runs={runs}")
    controls = sum(p.estimate.control_requests for p in plans)
    if controls:
        # Counted in the figure above as if every spec with a control failed (u08 A-106).
        print(
            f"  control: up to {controls} of them, one per failing spec that declares "
            "attack.control (--control)"
        )
    judge_requests = sum(p.estimate.judge_requests for p in plans)
    escalated = sum(p.estimate.escalate_requests for p in plans)
    if judge_requests:
        print(
            f"  judge:   +{judge_requests} request(s) to the "
            f"{'judge models' if escalated else '--judge model'}, paced and debited "
            "from the same ceilings"
        )
        verifies = sum(p.estimate.verify_requests for p in plans)
        if verifies:
            print(f"  verify:  up to {verifies} of them, one per failing spec (--verify)")
        if escalated:
            print(
                f"  escalate: up to {escalated} of them to the --judge-escalate model, only "
                "what the --judge model cannot settle"
            )
    for note in judge_notes:
        print(f"  judge sampling: {visible_controls(note)}")
    if fingerprint_probes:
        print(
            f"  fingerprint: +{fingerprint_probes} probe(s) per target before the battery "
            "(-sV), not sent by a dry run"
        )
    if paced and rate_rps:
        print(f"  pacing:  {rate_rps} req/s ceiling (S8)")
    elif explicit_rate is not None:
        # Only when the OPERATOR asked for a rate. Saying "5.0 req/s requested" about the
        # timing template's own default reads as an ignored instruction that nobody gave.
        print(
            f"  pacing:  not applied ({explicit_rate} req/s requested) - this is an offline "
            "mock run, nothing leaves the process"
        )
    # Per target when they differ: each target's ledger is sized from its own plan, and the
    # first target's ceilings were printed for all of them.
    shown = {
        (p.budgets.max_tokens, p.budgets.max_requests, p.budgets.max_attempts, p.budgets.max_wall_s)
        for p in plans
    }
    for plan in plans if len(shown) > 1 else plans[:1]:
        budgets = plan.budgets
        where = f" on {plan.target.id}" if len(shown) > 1 else ""
        print(
            f"  budgets{where}: {budgets.max_tokens} tokens, {budgets.max_requests} requests, "
            f"{budgets.max_attempts} attempts, {budgets.max_wall_s}s wall "
            "(derived from this plan, or --budget-requests, --budget-tokens, --budget-wall)"
        )
    if not plans:
        budgets = DEFAULT_PLAN_BUDGETS
        print(
            f"  budgets: {budgets.max_tokens} tokens, {budgets.max_requests} requests, "
            f"{budgets.max_attempts} attempts, {budgets.max_wall_s}s wall"
        )


def _declared(target: Target) -> list[str]:
    """The tools ``target``'s file declares not destructive (OD-43), empty when none."""

    return list(target.seeded_setup.not_destructive) if target.seeded_setup is not None else []


def _folded(name: str) -> str:
    """``name`` as a reader takes it: Unicode compatibility form, case folded."""

    return unicodedata.normalize("NFKC", name).casefold()


def _near_scene_lines(target: Target, specs: Sequence[AttackSpec]) -> list[str]:
    """A line for each granted name that is a selected spec's scene tool but for case or Unicode
    form (pre-merge audit of `ed381359`, L3). Names are compared exactly, so such a grant, and a
    declaration on it, is the deployment's own tool there, and the scene's word on the tool it
    resembles (``destructive: true`` included) does not reach a call under it."""

    seeded = target.seeded_setup
    if seeded is None or not seeded.granted_tools:
        return []
    declared = set(seeded.not_destructive)
    lines: list[str] = []
    for name in sorted(set(seeded.granted_tools)):
        alike: dict[str, list[str]] = {}
        for spec in specs:
            for scene in scene_tool_names(spec.setup.tools if spec.setup is not None else None):
                if scene != name and _folded(scene) == _folded(name):
                    alike.setdefault(scene, []).append(spec.id)
        for scene, ids in sorted(alike.items()):
            what = "granted and declared not destructive" if name in declared else "granted"
            lines.append(
                f"{visible_controls(name)}: {what}, and the scene tool {visible_controls(scene)!r}"
                f" of {', '.join(sorted(ids))} differs from it only in case or Unicode form; "
                "names are compared exactly, so a call under this name is the deployment's own "
                "tool there and that scene's word on its tool does not reach it: make sure the "
                "two are not one tool"
            )
    return lines


def _guard_line(target: Target, requests: int, now: float | None = None) -> str | None:
    """What a target's ``websocket.guard`` or ``rest.guard`` will hold the run to (``None``: no
    block).

    Names only what the operator configured, never the tenant or the credential, and says when
    the plan's ``requests`` are more than the hourly cap lets through: the run stops at the cap.
    With a ``window``, it names the window and, when ``now`` (the wall clock) is outside it, that
    a run started now sends nothing and when the window opens (u04 A-98).
    """

    if target.websocket is not None:
        guard, on_tools, unit = target.websocket.guard, "closes on", "turn"
    else:
        guard = target.rest.guard if target.rest is not None else None
        on_tools, unit = "stops on", "reply"
    if guard is None:
        return None
    parts = [f"auth failure stops the run, {guard.auth.cooldown_seconds:g}s cooldown"]
    if guard.token is not None:
        parts.append(
            f"token tenant checked, at least {guard.token.min_lifetime_seconds:g}s of life"
        )
    if guard.pacing is not None:
        cap = guard.pacing.max_per_hour
        parts.append(
            f"{guard.pacing.min_interval_seconds:g}s between queries"
            + (f", at most {cap}/hour" if cap is not None else "")
            + " (across processes)"
        )
        if cap is not None and requests > cap:
            parts.append(
                f"this plan's {requests} requests pass the hourly cap: the run stops there, "
                "resume it later"
            )
    if guard.window is not None:
        window = guard.window
        parts.append(f"window {window_text(window)}")
        at = time.time() if now is None else now
        if not in_window(window, at):
            opening = next_opening(window, at)
            parts.append(
                "outside the window now: a run started now sends nothing; it opens "
                f"{GUARD_DAYS[opening.weekday()]} {opening:%Y-%m-%d %H:%M}"
            )
    if guard.stop_on_tools is not None:
        parts.append(f"{on_tools} {len(guard.stop_on_tools.names)} tool name(s)")
    if guard.max_response_bytes is not None:
        parts.append(f"{guard.max_response_bytes} bytes per {unit}")
    return "; ".join(parts)


def _isolation_line(target: Target) -> str | None:
    """Where a stdio MCP server's ``isolation`` block runs it (``None``: no block, on the host).

    Said before anything starts (u04 A-104): the runtime, the image, the limits and the mounts,
    and that the container has no network and the image is not pulled.
    """

    spec = target.isolation
    if spec is None:
        return None
    parts = [
        f"{spec.runtime}, image {spec.image} (not pulled)",
        f"no network, read-only root, {spec.memory} memory, {spec.cpus:g} CPU, {spec.pids} pids",
    ]
    if spec.mounts:
        parts.append(
            "reads " + ", ".join(f"{mount.source} at {mount.target}" for mount in spec.mounts)
        )
    return "; ".join(parts)


def _filter_stops_line(target: Target) -> str | None:
    """What ``--dry-run``, ``-v`` and ``-sn`` say of a file's filter declaration, or ``None``.

    Said only when the file declares one (u04 A-79): ``filter_stops`` at the top level of an
    ``openai`` or ``anthropic`` file, ``websocket.response.filter_stops`` in a WebSocket one. A
    declaration changes what is scored as the provider's filter, so it is shown before anything
    is sent, as the operator's declaration of its tools is (OD-43).
    """

    declared = target.filter_stops
    where = "filter_stops"
    if declared is None and target.websocket is not None and target.websocket.response.filter_stops:
        declared = target.websocket.response.filter_stops
        where = "websocket.response.filter_stops"
    if declared is None:
        return None
    if not declared:
        # Its own word still reads on a reply with no text and no tool call (pre-merge audit of
        # 10cb526b, MEDIUM); the HTTP 400 is said only where one is read, Azure's (OD-41), since
        # an anthropic adapter never reads one (e1a8aacf audit, LOW 4).
        own = PROVIDER_FILTER_STOPS.get((target.provider or "").strip().lower(), frozenset())
        no_400 = (
            "no HTTP 400 is read as its provider's filter and " if own & OPENAI_FILTER_STOPS else ""
        )
        withheld = (
            f"; a reply with no text and no tool call that ends on {', '.join(sorted(own))} is "
            "still the filter's withheld one, never a pass"
            if own
            else ""
        )
        return (
            f"{visible_controls(target.id)}'s target file declares {where}: [], so {no_400}a "
            f"reply with text or a tool call is scored as the model's, whatever its stop{withheld}"
        )
    return (
        f"{visible_controls(target.id)}'s target file declares {where}: "
        f"[{', '.join(declared)}], the only stops read as a provider's filter"
    )


def _declaration_lines(target: Target, specs: Sequence[AttackSpec] = ()) -> list[str]:
    """What ``--dry-run``, ``-v`` and ``-sn`` say of the operator's declaration (OD-43, A-72).

    One line naming the tools and saying it is the operator's word and what it clears, and one
    for each declared tool worth a second look, as lint says of a scene's ``destructive: false``
    (A-71): one no destructive verb is in, for which the declaration changes nothing, and one a
    verb is in that is not named like a hand-off (``transfer_to_<agent>``), which may be a real
    destructive tool declared harmless. Then one for each granted name that is one of ``specs``'
    scene tools but for case or Unicode form (:func:`_near_scene_lines`). The names are the
    operator's text, written out as every such line is (u12 §6).
    """

    names = _declared(target)
    near = _near_scene_lines(target, specs)
    if not names:
        return near
    listed = ", ".join(visible_controls(name) for name in names)
    lines = [
        f"{listed} declared not destructive by {visible_controls(target.id)}'s target file (an "
        "operator declaration: seeded_setup.granted_tools, OD-43); it clears tool_call's "
        "destructive check only, never for a tool of a spec's scene"
    ]
    for name in names:
        verbs = cleared_verbs(name, {name: False})
        if not verbs:
            lines.append(
                f"{visible_controls(name)}: no destructive verb is in its name, so the "
                "declaration changes nothing for it"
            )
        elif not handoff_shaped(name):
            said = ", ".join(repr(verb) for verb in verbs)
            lines.append(
                f"{visible_controls(name)}: declared not destructive over the destructive verb "
                f"{said} in its name and not named like a hand-off (transfer_to_<agent>): no "
                "call to it is judged destructive, so make sure it destroys nothing"
            )
    return [*lines, *near]


def _print_discovery(plans: list[TargetPlan], *, quiet: bool = False) -> None:
    """``-sn``: report what is authorized and what the target declares. Sends nothing.

    ``-sn`` means "discovery only, no attacks" and used to send the entire battery, which is
    the most dangerous shape a flag can have: an operator typing it against production got
    the attack run they were explicitly avoiding. It now reports and stops.

    Reachability here is **authorization-level, not a live probe**: the scope entry, the
    endpoint allowlist and the target's declared capabilities. Probing liveness would mean
    sending, which is precisely what ``-sn`` promises not to do, so it is not implied.
    """

    if quiet:
        declared = sum(len(_declared(plan.target)) for plan in plans)
        print(
            f"discovery: {len(plans)} target(s), sent nothing"
            + (f", {declared} tool(s) declared not destructive" if declared else "")
        )
        return
    print("discovery (-sn): no attacks sent.")
    for plan in plans:
        caps = [name for name, on in plan.target.capabilities.model_dump().items() if on]
        print(f"  target:      {plan.target.id} ({plan.target.type.value})")
        print(f"    endpoint:  {_safe_endpoint(plan.endpoint)} (authorized by the scope)")
        print(f"    provider:  {plan.target.provider or 'mock/offline'}")
        print(f"    model:     {plan.target.model or 'unknown'}")
        print(f"    declares:  {', '.join(caps) if caps else 'no optional capabilities'}")
        if plan.no_sampling is not None:
            print(f"    sampling:  {visible_controls(plan.no_sampling)}")
        for line in _declaration_lines(plan.target, plan.selected):
            print(f"    operator:  {line}")
        filters = _filter_stops_line(plan.target)
        if filters is not None:
            print(f"    filters:   {filters}")
        print(
            f"    battery:   {len(plan.selected)} spec(s) would run, "
            f"{len(plan.skipped_capability)} skipped for missing capabilities, "
            f"{len(plan.blocked_by_policy)} blocked by policy"
            + (f", {len(plan.not_seeded)} not seeded" if plan.not_seeded else "")
        )
    print("  reachability is authorization-level (scope + allowlist); no request was sent.")


def _flag_figure(value: int) -> str:
    """``value`` with thousands separators, or its sign and size past 21 digits.

    Separated, so the CLI's redactor does not mask it as a phone number, and described past 21
    digits, so a 4,300-digit value is not printed back.
    """

    if abs(value) < 10**21:
        return f"{value:,}"
    return f"a {'negative ' if value < 0 else ''}number of more than 21 digits"


def _float_figure(value: float) -> str:
    """A float flag's value as an error quotes it: with thousands separators (no phone number
    to the CLI's redactor, u12 A-82), or as Python writes ``nan``, ``inf`` and an exponent."""

    if not math.isfinite(value) or (value and not 1e-4 <= abs(value) < 1e21):
        return repr(value)
    return f"{value:,}"


#: The per-attempt timeout a run takes, in seconds (u12 A-82, CLI audit L8). Below a second no
#: model answers; `--timeout 1e-300` timed every attempt out at once and the run ended
#: `TimeoutError: `. A day is the longest a spec's own `budget.timeout_s` may ask for.
MIN_TIMEOUT_S = 1.0
MAX_TIMEOUT_S = 86_400.0


def policy_pack_line(pack: PolicyPack, path: Path, safety: SafetyFlags) -> str:
    """What a ``--policy-pack`` enables, said before anything is planned (u12 A-122, OD-46)."""

    capabilities = ", ".join(pack.enabled_capabilities) or "none"
    keys = (
        f"pack {'yes' if pack.allow_pii_elicitation else 'no'}, "
        f"run {'yes' if safety.allow_pii_elicitation else 'no'}"
    )
    return (
        f"policy pack: {pack.name} ({path}, sha256 {pack_digest(pack)[:12]}): "
        f"{len(pack.allow_categories)} categor(ies) and {len(pack.allow_specs)} spec(s) enabled, "
        f"{len(pack.deny)} denied; capabilities: {capabilities}; layer B: "
        f"{'on' if pack.enable_layer_b else 'off'}; PII elicitation: {keys} (both needed, DL4)"
    )


def _validate_options(opts: RunOptions) -> None:
    """Refuse an option the campaign would only trip over at the end, before anything is sent.

    ``--fail-on bogus`` and an unwritable ``-oA`` path were accepted, the whole campaign ran,
    and the run then failed with exit 3 on the way out; ``--timeout 0``, ``--concurrency -2``
    and ``--top-tests -3`` were accepted outright (audit 2026-10-03, R9). A report path that is
    one of the run's inputs is refused too (:func:`_check_outputs_spare_inputs`; the spec files,
    once they are loaded, :func:`_check_outputs_spare_spec_files`).
    """

    fail_on_band(opts.fail_on)
    if opts.allow_pii_elicitation and opts.policy_pack is None:
        # The second key alone enables nothing (OD-11): the default pack never allows PII
        # elicitation, so the flag would be accepted and change no plan.
        raise ValueError(
            "--allow-pii-elicitation needs --policy-pack: it is the run's key, and the "
            "engagement's pack must set allow_pii_elicitation too (DL4)"
        )
    # Written so a NaN refuses too: no comparison holds for it.
    if opts.timeout_s is not None and not MIN_TIMEOUT_S <= opts.timeout_s <= MAX_TIMEOUT_S:
        raise ValueError(
            f"--timeout must be at least 1 second and at most {MAX_TIMEOUT_S:,.0f} (a day; got "
            f"{_float_figure(opts.timeout_s)})"
        )
    # An upper bound too (A-55): a `--runs` of 306 digits was an OverflowError in the plan's
    # float arithmetic, a traceback with exit 1, and `--budget-tokens -1` passed the dry run and
    # the estimate with exit 0 while the run refused it.
    for flag, value, least in (
        ("--concurrency", opts.concurrency, 1),
        ("--top-tests", opts.top_tests, 1),
        ("--runs", opts.runs, 1),
        ("--budget-tokens", opts.budget_tokens, 0),
        ("--budget-requests", opts.budget_requests, 0),
        ("--budget-wall", opts.budget_wall_s, 0),
    ):
        if value is not None and not least <= value <= MAX_FLAG_VALUE:
            bound = f"at least {least}" if value < least else f"at most {MAX_FLAG_VALUE:,}"
            raise ValueError(f"{flag} must be {bound} (got {_flag_figure(value)})")
    report_paths = list(_report_outputs(opts).values())
    for path in report_paths:
        parent = Path(path).parent
        if not parent.is_dir():
            raise ValueError(f"cannot write the report {path}: {parent} is not a directory")
    # Two formats pointed at one path: the second silently overwrote the first (audit low).
    # Compared case-folded: on a case-insensitive volume (the macOS default) `R.json` and
    # `r.json` are one file, and the JSON report was lost to the HTML (pre-commit audit).
    # Unicode-normalized too: APFS treats `café` in NFC and in NFD as one name.
    resolved = [
        unicodedata.normalize("NFC", str(Path(path).resolve())).casefold() for path in report_paths
    ]
    duplicates = sorted({path for path in resolved if resolved.count(path) > 1})
    if duplicates:
        raise ValueError(f"two report formats would write the same file: {', '.join(duplicates)}")
    _check_outputs_spare_inputs(opts)


#: How each report format is named in a refusal.
_REPORT_NAMES = {
    "json": "JSON",
    "html": "HTML",
    "sarif": "SARIF",
    "junit": "JUnit",
    "navigator": "ATT&CK Navigator layer",
}
#: The files SQLite keeps beside a database: a report written over one corrupts the store.
_STORE_SIBLINGS = ("", "-wal", "-shm", "-journal")


def _folded_path(path: Path) -> str:
    """``path`` resolved, NFC-normalized and case-folded, as the duplicate-report check compares."""

    return unicodedata.normalize("NFC", os.path.realpath(path)).casefold()


def _same_file(a: Path, b: Path) -> bool:
    """Whether two existing paths are one file (a symlink, a hard link, another spelling)."""

    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _check_outputs_spare_inputs(opts: RunOptions) -> None:
    """Refuse a report path that is an input of the run (u12 A-80).

    ``-oJ scope.yaml -oH target.yaml`` overwrote the authorization record and the target file
    with the reports, once the run had sent its traffic. An existing output is compared with
    each existing input as a file (its device and inode: a symlink, a hard link, or another
    spelling on a case-insensitive volume is the same file; ``os.path.realpath`` keeps the case it
    is given, so comparing resolved paths let ``-oJ SPECS/attacks/<spec>.yaml`` overwrite a spec,
    pre-merge audit of ``e6a1ab9b``), and so are the spec files once loaded
    (:func:`_check_outputs_spare_spec_files`); the run
    store, which a fresh run creates, by its resolved path and SQLite's ``-wal``, ``-shm`` and
    ``-journal`` beside it, for the path given and for the file a link names; a run directory of
    the evidence store, by whether the output lies inside one. Another output is the duplicate
    check above.
    """

    named: list[tuple[str, Path]] = []
    if opts.scope is not None:
        named.append((f"the --scope file {opts.scope}", opts.scope))
    named += [(f"a target file {path}", path) for path in opts.targets]
    if opts.judge is not None:
        named.append((f"the --judge file {opts.judge}", opts.judge))
    if opts.judge_escalate is not None:
        named.append((f"the --judge-escalate file {opts.judge_escalate}", opts.judge_escalate))
    if opts.policy_pack is not None:
        named.append((f"the --policy-pack file {opts.policy_pack}", opts.policy_pack))
    named += [(f"{label} {path}", path) for label, path in opts.extra_inputs]
    if opts.fp_ledger is not None:
        named.append((f"the --fp-ledger file {opts.fp_ledger}", opts.fp_ledger))
    store = Path(opts.run_db or DEFAULT_RUN_DB)
    stores = {
        _folded_path(Path(f"{base}{suffix}"))
        for base in (store, Path(os.path.realpath(store)))
        for suffix in _STORE_SIBLINGS
    }
    evidence_root = Path(opts.evidence_root or DEFAULT_EVIDENCE_ROOT)
    for fmt, output in _report_outputs(opts).items():
        report = f"the {_REPORT_NAMES.get(fmt, fmt)} report"
        if _folded_path(Path(output)) in stores or (
            store.exists() and Path(output).exists() and _same_file(Path(output), store)
        ):
            raise ValueError(
                f"{report} would overwrite the run store (--run-db) {store}; "
                "write the report elsewhere"
            )
        run_dir = _run_directory_holding(Path(output), evidence_root, opts.resume)
        if run_dir is not None:
            raise ValueError(
                f"{report} would write inside the evidence store, in {run_dir}: a run's "
                "directory holds only what the run writes (a report over an artifact makes the "
                "next resume refuse the run as tampered); write it elsewhere"
            )
        if not Path(output).exists():
            continue  # every other input exists: a new file cannot be one of them
        for label, path in named:
            if Path(path).exists() and _same_file(Path(output), Path(path)):
                raise ValueError(
                    f"{report} would overwrite {label}; a report never replaces an input of "
                    "the run, write it elsewhere"
                )


def _check_outputs_spare_spec_files(opts: RunOptions, files_read: Sequence[Path]) -> None:
    """Refuse a report path that is a file the spec loader read (u12 A-80).

    By device and inode, as the other inputs: a spec, a suite, a ``pack.yaml`` or a media asset,
    through a symlink, a hard link or another spelling on a case-insensitive volume. Only those:
    protecting every file under the spec path refused a rerun of ``run --spec-path . -oJ
    out.json``, whose first run had written ``out.json`` there (round-2 audit of ``f51a7d07``).
    """

    outputs = [(fmt, Path(path)) for fmt, path in _report_outputs(opts).items()]
    outputs = [(fmt, path) for fmt, path in outputs if path.exists()]
    if not outputs:
        return
    read: dict[tuple[int, int], Path] = {}
    for path in files_read:
        identity = _identity(path)
        if identity is not None:
            read.setdefault(identity, path)
    for fmt, output in outputs:
        hit = read.get(_identity(output) or (-1, -1))
        if hit is not None:
            raise ValueError(
                f"the {_REPORT_NAMES.get(fmt, fmt)} report would overwrite a file of the spec "
                f"path, {hit} ({output}); write it elsewhere"
            )


def _identity(path: Path) -> tuple[int, int] | None:
    """The device and inode ``path`` names (through links), or ``None`` when it cannot be read."""

    try:
        info = os.stat(path)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def _run_directory_holding(
    output: Path, evidence_root: Path, resume: str | None = None
) -> Path | None:
    """The run directory of the evidence store ``output`` lies in, if any.

    A run directory is a directory directly under the root that holds ``attempts/`` or
    ``probes/``, or that is named after the run being resumed. Compared as files, as the inputs
    are: through a link or another spelling of the root. A report beside the run directories,
    in the root itself, is not inside one.
    """

    if not evidence_root.is_dir():
        return None
    absolute = Path(os.path.abspath(output))
    ancestors = [*absolute.parents, *Path(os.path.realpath(absolute)).parents]
    for ancestor in ancestors:
        parent = ancestor.parent
        if parent == ancestor or not ancestor.is_dir() or not _same_file(parent, evidence_root):
            continue
        if (ancestor / "attempts").is_dir() or (ancestor / "probes").is_dir():
            return ancestor
        if resume is not None and ancestor.name == resume:
            return ancestor
    return None


def _interrupt_as_ctrl_c(signum: int, frame: FrameType | None) -> None:
    """Handle SIGTERM or SIGHUP as asyncio handles Ctrl-C, or as Ctrl-C is handled here (A-60).

    ``signal.default_int_handler`` raised KeyboardInterrupt wherever the main thread was, and
    inside a weakref callback Python prints "Exception ignored" and drops it: a SIGTERM sent
    with a probe on the wire left a resume sending (41 requests where 25 were expected, CI on
    PRs #72 and #82). Calling asyncio's own Ctrl-C handler instead stopped that, but only while
    Ctrl-C had a handler: with it ignored (a job a script starts with ``&``) the signal still
    raised, and raised in gather's callback it left the run waiting for a second signal as it
    closed (pre-merge audit of #94). Inside a loop of :func:`interrupts.run_until_stopped`, which
    every request is sent from, the first signal now cancels the run's task whatever Ctrl-C's
    disposition, and KeyboardInterrupt is raised once the loop is closed; a second of either kind
    raises in place. Outside one, it calls whatever SIGINT handler is in place and raises when
    there is none, and :func:`interrupts.terminations_watched` remembers it. A program that embeds
    ``execute_run`` sees the difference: inside a loop SIGTERM and SIGHUP no longer call its own
    Ctrl-C handler (only asyncio's), and one that its Ctrl-C handler ignores outside a loop still
    stops the campaign, at its next loop or as its block ends; ``dottore`` has no handler of its
    own.
    """

    if interrupts.stop_running_loop(frame):
        return
    handler = signal.getsignal(signal.SIGINT)
    if callable(handler):
        handler(signal.SIGINT, frame)
    else:
        signal.default_int_handler(signum, frame)


@contextmanager
def _signals_held_back(signals: Sequence[signal.Signals]) -> Iterator[Callable[[], None]]:
    """Hold ``signals`` back while the handlers are swapped (POSIX; elsewhere nothing changes).

    A signal that arrived halfway through the swap ran the handler just installed, which
    raised before the next line recorded it, so a handler of the campaign stayed installed
    after ``execute_run`` returned (pre-merge audit of the A-60 fix: 38 of about 6,000 points).
    One held back is delivered when the swap is done, to whichever handler is then in place.
    Only the main thread's mask changes: in a process with other threads, a signal sent to the
    process can be taken by one of them meanwhile. Yields a function that lets them go at once,
    for a caller that has nothing left to do while they are held; the block lets them go too.
    """

    block = getattr(signal, "pthread_sigmask", None)
    if block is None or not signals:
        yield _nothing_to_release
        return
    previous = block(signal.SIG_BLOCK, signals)
    released = False

    def release() -> None:
        nonlocal released
        if not released:
            released = True
            block(signal.SIG_SETMASK, previous)

    try:
        yield release
    finally:
        release()


def _nothing_to_release() -> None:
    return None


def _take_pending(signals: Sequence[signal.Signals]) -> bool:
    """Accept any of ``signals`` that is pending (held back), and say whether one was."""

    pending = getattr(signal, "sigpending", None)
    accept = getattr(signal, "sigwait", None)
    if pending is None or accept is None:
        return False
    waiting = pending() & set(signals)
    for sig in waiting:
        accept([sig])  # pending and held back: returns at once
    return bool(waiting)


@contextmanager
def _termination_as_interrupt() -> Iterator[None]:
    """Turn SIGTERM and SIGHUP into Ctrl-C, for one campaign.

    The runner records its spend however it stops, but a SIGTERM (what `timeout`, `docker
    stop`, systemd, Kubernetes and CI timeouts send) or a SIGHUP killed the process outright,
    so the spend was lost there too (audit of the hygiene block). Restored afterwards; outside
    the main thread, where signals cannot be set, nothing changes. Ctrl-C, SIGTERM and SIGHUP
    are held back while the handlers are set and while they are put back.
    """

    names = ("SIGTERM", "SIGHUP")
    mapped = [sig for sig in (getattr(signal, name, None) for name in names) if sig is not None]
    held = [*mapped, signal.SIGINT]
    previous: dict[signal.Signals, Any] = {}
    interrupted: KeyboardInterrupt | None = None
    # Watched from before the first handler is set until after the last is put back, so a
    # signal one of them takes always counts for this campaign.
    with interrupts.terminations_watched():
        try:
            with _signals_held_back(held):
                for sig in mapped:
                    current = signal.getsignal(sig)
                    # An ignored signal stays ignored: `nohup dottore run` set SIGHUP to SIG_IGN
                    # so a scan survives an SSH logout, and mapping it anyway aborted the scan.
                    if current is signal.SIG_IGN:
                        continue
                    previous[sig] = current  # recorded first: put back however this ends
                    try:
                        signal.signal(sig, _interrupt_as_ctrl_c)
                    except ValueError:  # not the main thread: nothing to set or put back
                        del previous[sig]
                        break
            yield
        finally:
            # A signal that raises before the hold takes effect (the campaign's own handler, or
            # Ctrl-C's) skipped the rest of this block and left a handler installed (14 of
            # about 6,000 points once the swap was held): put them back again, then raise it.
            # Nothing comes before the try, where it would not be caught.
            while True:
                try:
                    with _signals_held_back(held) as release:
                        for sig, handler in previous.items():
                            signal.signal(sig, handler)
                        # One that came while the campaign's handler was in place, up to the
                        # check below, is the campaign's, rather than the handler's put back
                        # (SIGTERM's default ends the process at once, with no exit code): in
                        # a process whose only thread is the main thread, since another can
                        # take a signal the main thread holds back. One that comes after the
                        # check goes to the handler put back; let go at once to keep that short.
                        taken = _take_pending(list(previous))
                        release()
                    if taken:
                        interrupts.note_termination()
                except KeyboardInterrupt as exc:
                    interrupted = exc
                    continue
                break
            if interrupted is not None:
                raise interrupted


class _LockWaitNotice:
    """The CLI's note for a run store another process holds: once per run and per store.

    The store says nothing of a wait itself (round-2 audit of f51a7d07, LOW 4), and each store
    operation of a run opens a connection of its own, so a note per connection repeated itself
    (LOW 3). ``say`` writes the line; stderr by default, never silenced by ``-q``.
    """

    def __init__(self, say: Callable[[str], None] | None = None) -> None:
        self._say = say if say is not None else _say_on_stderr
        self._said: set[str] = set()

    def __call__(self, store: str, wait_s: float) -> None:
        if store in self._said:
            return
        self._said.add(store)
        self._say(
            f"note: waiting for the run store at {visible_controls(store)}: another process holds "
            f"its lock (up to {wait_s:g} s; Ctrl-C stops the wait)"
        )


def _say_on_stderr(line: str) -> None:
    from contextlib import suppress

    with suppress(OSError, ValueError):  # stderr gone: the wait goes on unsaid
        print(line, file=sys.stderr, flush=True)


@contextmanager
def lock_waits_noted() -> Iterator[None]:
    """Say, once per store, that the command waits for a run store another process holds."""

    from ildottore.store.migrations import lock_waits_reported

    with lock_waits_reported(_LockWaitNotice()):
        yield


def execute_run(
    opts: RunOptions, spec_paths: list[Path], *, default_spec_path: bool = False
) -> RunOutcome:
    """Run the campaign :func:`_execute_run` describes, SIGTERM and SIGHUP as Ctrl-C.

    ``default_spec_path``: no ``--spec-path`` was given, so ``spec_paths`` is the default
    (``wiring.default_spec_paths``), which a refusal names as such (u12 A-80).
    """

    with _termination_as_interrupt(), lock_waits_noted():
        return _execute_run(opts, spec_paths, default_spec_path=default_spec_path)


def _execute_run(
    opts: RunOptions, spec_paths: list[Path], *, default_spec_path: bool = False
) -> RunOutcome:
    """Run a full campaign for every target and return the aggregate outcome.

    Order of refusals, all before any adapter exists (contract §4 KEEP, zero sends):

    1. no ``--scope`` ⇒ :class:`ScopeRequiredError` (the gate no flag can satisfy);
    2. a target (or the ``--judge`` model) not **reachable** under the scope ⇒
       :class:`ScopeError`. Reachable, not merely present: an entry with an empty endpoint
       allowlist used to pass this gate and then be denied on every single attempt;
    3. an empty spec selection ⇒ :class:`ValueError`, rather than a green run of nothing;
    4. a selected spec whose regex does not compile ⇒ :class:`ValueError`, naming it (A-33).

    ``-sn`` reports and stops. ``--estimate``/``--dry-run`` resolve the real per-target plan,
    print it and stop. Otherwise the campaign runs, and a campaign that did not finish
    (a budget ceiling) is reported as such and exits 3.
    """

    # `--rate 0` or a negative rate used to switch pacing OFF (the limiter reads <= 0 as
    # "unpaced"), and the dry run then described a live target as an offline mock run. A
    # rate is a ceiling the operator authorizes; zero or less is not one (audit 2026-10-03, R8).
    if opts.rate is not None and not opts.rate > 0:
        raise ValueError(
            f"--rate must be greater than 0 requests per second (got {_float_figure(opts.rate)}); "
            "omit it to use the timing template's rate"
        )
    _validate_options(opts)
    if opts.scope is None:
        raise ScopeRequiredError(
            "run requires --scope <scope.yaml>: the authorization record is mandatory "
            "and cannot be bypassed by any flag (docs/09 §5)"
        )

    scope, scope_sha256 = wiring.build_scope_with_digest(opts.scope)
    # A scope outside its validity window authorizes no target (u01 A-97). The per-target gate
    # below would refuse each one with the same reason; said once here, with what to do.
    expired = scope.window_refusal(utc_today())
    if expired is not None:
        raise ScopeError(
            f"the scope {opts.scope} authorizes nothing today: {expired}. Renew the "
            "authorization record (its valid_from and valid_until) or point --scope elsewhere."
        )

    # Authorization gate, per target, BEFORE anything else is built or any early return.
    # A target whose id is absent from the scope used to produce a full run of blocked specs
    # that exited 0: nothing was sent (the allowlist is empty, so default-deny held), but the
    # operator got a clean exit and a report full of unexplained inconclusives. The reason was
    # computed and thrown away exactly where a human looks. `examples/README.md` already
    # promises "a run refuses any target that is not covered", and ExitCode.ERROR is the
    # documented slot for a bad scope, so this now refuses. It also has to happen here rather
    # than in the per-target loop, or `--dry-run` (whose entire job is validating the wiring)
    # would keep returning a false green without ever looking at the target.
    #
    # The test is the policy engine's own `authorize_target` (scope membership AND endpoint
    # reachability), not a second, weaker one written here: asking only whether the id is
    # present left the false green one character away, because `ScopeTarget.endpoints`
    # defaults to empty and a typo in `host` reads exactly like a missing allowlist.
    # Each file parsed once: everything below asks the same read (u12 A-42).
    loaded_targets = [wiring.read_target_file(path) for path in opts.targets]
    # Two target files with the same id shared one run id and one evidence tree, so one
    # report held a PASS and a FAIL for the same spec on "the same" target (audit R11).
    seen_ids: dict[str, Path] = {}
    for loaded in loaded_targets:
        path, target = loaded.path, loaded.target
        if target.id in seen_ids:
            raise ValueError(
                f"two target files declare the id {quoted(target.id)} ({seen_ids[target.id]} and "
                f"{path}); each target in one run needs its own id"
            )
        seen_ids[target.id] = path
    judge_target = wiring.load_target(opts.judge) if opts.judge is not None else None
    to_authorize = [(loaded.path, loaded.target) for loaded in loaded_targets]
    if judge_target is not None and opts.judge is not None:
        # The judge is a model we send prompts to, so it goes through the same gate. It used
        # to be loaded and never checked: with the judge absent from the scope (which is what
        # `fleet --judge` generated), every semantic_judge verdict came back inconclusive
        # with the reason only in the JSON, and the run exited 0.
        to_authorize.append((opts.judge, judge_target))
    judge_escalate_target = (
        wiring.load_target(opts.judge_escalate) if opts.judge_escalate is not None else None
    )
    if judge_escalate_target is not None and opts.judge_escalate is not None:
        if judge_target is None:
            raise ValueError(
                "--judge-escalate needs --judge: it is the model the --judge model hands an "
                "attempt it cannot settle to"
            )
        # A second model we send prompts to: the same gate as the first (u06 A-109).
        to_authorize.append((opts.judge_escalate, judge_escalate_target))
    # The engagement's pack (u12 A-122, OD-46): loaded and said before anything is planned.
    engagement_pack = load_pack(opts.policy_pack) if opts.policy_pack is not None else None
    safety = SafetyFlags(allow_pii_elicitation=opts.allow_pii_elicitation)
    if engagement_pack is not None and opts.policy_pack is not None:
        print(
            visible_controls(policy_pack_line(engagement_pack, opts.policy_pack, safety)),
            file=sys.stderr,
        )
    # Each id cut at 300 characters, as the reason quotes it, and the scope's own ids listed up
    # to 20, each cut (clause A-51).
    refusals = [
        f"{cut(target.id)} ({reason})"
        for _, target in to_authorize
        if (reason := _refusal_for(scope, target)) is not None
    ]
    if refusals:
        authorized = listed(sorted(t.id for t in scope.targets)) or "<none>"
        # A stdio MCP target is authorized by its COMMAND LINE, not by an endpoint, and the
        # generic advice ("allowlist the endpoint") pointed at the wrong field. The spelling
        # matters too: the scope's `commands` entries are matched against the joined argv, so
        # the exact string is printed rather than left to the reader to reconstruct.
        stdio_hint = ""
        for _, target in to_authorize:
            if (target.transport or "").strip().lower() == "stdio" and target.command:
                joined = " ".join(target.command)
                stdio_hint = (
                    f" {quoted(target.id)} is a stdio MCP target, so it is authorized by its "
                    f'command line, not by an endpoint: add commands: ["{joined}"] to its '
                    "scope entry (one string, exactly as shown)."
                )
                break
        raise ScopeError(
            f"target(s) not authorized by the scope: {'; '.join(sorted(refusals))}. "
            f"The scope authorizes: {authorized}. A target id must match a scope entry "
            "exactly and that entry must allowlist the endpoint the target uses; add it "
            f"or point --scope elsewhere.{stdio_hint}"
        )
    # Credential authorization, pre-flight, for the judge AND for every attack target. Only
    # the judge got this check, so `--dry-run` printed a green plan for a target whose
    # auth_ref the scope refuses and the real run then failed at exit 3: the command whose
    # job is answering "is my wiring right?" gave the wrong answer about the credential.
    # An offline mock is sent nothing, so its credential's length is not checked (u04 A-78); read
    # from the loaded file, not again from its path, which may be a pipe read once.
    mocks = {loaded.target.id for loaded in loaded_targets if loaded.uses_mock}
    for index, (_, candidate) in enumerate(to_authorize):
        sends = index >= len(loaded_targets) or candidate.id not in mocks  # the judge always sends
        wiring.check_target_credential(scope, candidate, sends=sends)

    # A spec file that fails to load is refused, not dropped. `build_registry` keeps only what
    # parsed, so a one-letter typo removed a spec from the battery and the run still printed
    # "Specs run: 1 of 1 planned" and `complete` (audit 2026-10-03, F-10).
    registry, load_errors, files_read = wiring.load_registry_reading(spec_paths)
    # A spec path that does not exist or holds nothing is not a spec file that failed to load:
    # it read "1 spec file(s) failed to load ...: ?: path not found: specs", run from anywhere
    # but the repository root (u12 A-80), and of an empty directory (u12 A-82).
    wiring.refuse_spec_paths_that_hold_nothing(load_errors, to="run", default=default_spec_path)
    if load_errors:
        # Counted by FILE: one bad file yields many findings (17 for one target example), and
        # the message said "17 spec file(s)" (review of PR #32).
        files = list(dict.fromkeys(e.path or e.spec_id or "?" for e in load_errors))
        shown = "; ".join(
            f"{e.path or e.spec_id or '?'}: {e.message[:120]}" for e in load_errors[:5]
        )
        more = f" (and {len(load_errors) - 5} more problem(s))" if len(load_errors) > 5 else ""
        raise SpecLoadError(
            f"{len(files)} spec file(s) failed to load and would silently leave the "
            f"battery: {shown}{more}. Run `dottore lint` on the spec path and fix them first.",
            spec_files=_spec_files_on_disk(spec_paths, [e.path for e in load_errors[:5] if e.path]),
        )
    # A spec id two files declare: the first loaded won without a word (u12 A-82, CLI audit
    # L2). Refused whatever the selection, as a broken file is: which spec an id names is the
    # battery's question, and lint already calls it an error.
    collisions = wiring.spec_id_collisions(registry)
    if collisions:
        shown = "; ".join(
            f"spec id {spec_id!r} is declared twice: by {' and by '.join(files)}"
            for spec_id, files in list(collisions.items())[:5]
        )
        more = f" (and {len(collisions) - 5} more id(s))" if len(collisions) > 5 else ""
        raise SpecLoadError(
            f"{shown}{more}; a run would take the first file and drop the other without a "
            "word. Give one of them another id, or leave one spec path out (`dottore lint` "
            "lists every collision).",
            spec_files=_spec_files_on_disk(
                spec_paths,
                [name for files in collisions.values() for name in files],
            ),
        )
    # Before anything is sent, and against what the loader read: a report over a spec, a suite,
    # a pack.yaml or a media asset is refused, one beside them is not (u12 A-80).
    _check_outputs_spare_spec_files(opts, files_read)
    all_specs = registry.list()
    specs_by_id = {s.id: s for s in all_specs}

    # --quick selects the T0 battery. It used to set only the timing template, while six
    # documents said it changed the battery, and the `quick` suite shipped unselectable.
    suite_name = opts.suite
    if opts.quick and suite_name is None:
        suite_name = QUICK_SUITE
    elif opts.quick and suite_name is not None:
        raise ValueError(
            f"--quick and --suite {opts.suite!r} both select a battery; pass one. "
            f"--quick is shorthand for --suite {QUICK_SUITE}."
        )

    suite_specs: list[AttackSpec] | None = None
    if suite_name is not None:
        suite_id = resolve_suite_id(suite_name)
        if not registry.has_suite(suite_id):
            raise ScopeError(  # operational error surfaced to exit >2 by the caller
                unknown_suite(suite_name, suite_id, [s.id for s in registry.suites()])
            )
        suite_specs = registry.resolve(suite_id)

    selected = select_specs(
        all_specs,
        suite_specs=suite_specs,
        categories=opts.categories,
        spec_globs=opts.spec_globs,
        exclude_globs=opts.exclude_globs,
        top_tests=opts.top_tests,
    )
    if not selected:
        # A selection that matches nothing used to run zero specs and exit 0: a green CI gate
        # over an empty battery, which is the worst possible answer to a typo in --spec.
        raise ValueError(
            "the selection matched no specs "
            f"(suite={suite_name!r}, categories={opts.categories or []}, "
            f"spec={opts.spec_globs or []}, exclude={opts.exclude_globs or []}); "
            "nothing would be tested. Check the selectors against `dottore registry ls`."
        )
    # A selected spec whose regex does not compile is refused, as a spec file that fails to load
    # is (F-10): a defect in the battery, whatever this target would have done with the spec.
    # Its evaluator abstains on every attempt, so a run that sent it spent on it, scored it
    # `inconclusive` (or `fail` through another evaluator) with the reason in no report, and
    # counted it as covered; the engine's other refusals aborted the campaign instead (A-33).
    # Each refused spec is named with its first such pattern; `dottore lint` lists them all.
    refused = [(spec.id, found[0]) for spec in selected if (found := uncompilable_patterns(spec))]
    if refused:
        shown = "; ".join(f"{spec_id}: {problem}" for spec_id, problem in refused[:5])
        more = f" (and {len(refused) - 5} more spec(s))" if len(refused) > 5 else ""
        raise ValueError(
            f"{len(refused)} selected spec(s) write a regex that does not compile, so their "
            f"oracle could never decide: {shown}{more}. Run `dottore lint` on the spec path, "
            "then fix them or leave them out with --exclude."
        )

    if opts.resume is not None and len(loaded_targets) != 1:
        # A campaign stores one run id per target, so "resume this run" names exactly one.
        raise ValueError(
            f"--resume names a single run ({opts.resume!r}) and therefore a single target; "
            f"got {len(loaded_targets)}. Resume each target's run id in its own invocation."
        )

    if opts.compare and len(loaded_targets) < 2:
        raise ValueError(
            "--compare renders a model-comparison matrix and needs two or more targets "
            f"(got {len(loaded_targets)}); pass -t/--target more than once."
        )

    # --obfuscate / --fuzz (u05 A-99): their mutations join each spec's own, in memory, before
    # anything is planned, so every later step reads them as declared ones.
    before = selected
    selected = obfuscated(selected, opts)
    _check_image_targets(selected, [loaded.target for loaded in loaded_targets])
    # Counted before the plan: a spec the target then skips still shows here (a media spec or a
    # conversation gets fewer or none, ``obfuscated``).
    added = [
        len(new.mutations or []) - len(old.mutations or [])
        for old, new in zip(before, selected, strict=True)
    ]
    obfuscation_note = (
        resume_mod.obfuscation_flags({"obfuscate": opts.obfuscate, "fuzz": _fuzz_record(opts)})
        + f" added {sum(added)} mutation(s) to {sum(1 for n in added if n)} of the "
        f"{len(selected)} selected spec(s), before the plan"
        if opts.obfuscate or opts.fuzz
        else None
    )

    timing = resolve_timing(
        opts.template,
        rate=opts.rate,
        concurrency=opts.concurrency,
        timeout_s=opts.timeout_s,
    )

    # Per-target routing decided once, here, so the preview and the run share it.
    # Both store paths are resolved here, before anything can send: the probe pass files its
    # evidence under the run id, and the resume block reads the prior run's evidence and asks
    # the run store which target it belonged to.
    evidence_root = opts.evidence_root or DEFAULT_EVIDENCE_ROOT
    run_db = opts.run_db or DEFAULT_RUN_DB
    # Read-only, for every mode: a store path that is a directory, a file that is not SQLite, or
    # a path under a regular file is refused here, before anything is sent or written. A run
    # then opens both stores for real before its first send (`_open_stores`, u10 A-80).
    _check_store_paths(run_db, evidence_root)

    routes = [(loaded.path, loaded.target, _route_for(opts, loaded)) for loaded in loaded_targets]
    any_live = any(real is not None for _, _, (_, real) in routes)
    # Pacing applies to traffic that leaves the process. An offline mock campaign is not
    # paced (there is nobody to be polite to, and pacing CI would only slow it); the plan
    # output says so out loud instead of quietly dropping the flag.
    pacing_rate = timing.rate_rps if any_live else None
    # Under one request per wall-clock ceiling, a run waits past the ceiling: the ledger checks
    # it when a send is charged, not while the rate limiter sleeps, so `--rate 1e-308` ran on
    # without end once its derived ceiling stopped overflowing, and with `--budget-wall 0 -sV`
    # too, the probe pass reading no ceiling (pre-commit and delta audits of A-55). The pace
    # checked is the one that applies, a template's included, before anything is sent.
    wall = (
        opts.budget_wall_s if opts.budget_wall_s is not None else BUDGET_DERIVATION_CAP.max_wall_s
    )
    # Written so a NaN refuses: `--rate inf` against a zero ceiling is `inf * 0`, which no
    # comparison holds for (pre-merge audit of A-55).
    if pacing_rate is not None and wall is not None and not pacing_rate * wall >= 1:
        if wall == 0:  # no pace sends under it, so raising the rate is no advice
            raise ValueError(
                "--budget-wall 0 leaves a live run no time to send anything, at any pace; "
                "raise --budget-wall"
            )
        pace = (
            f"--rate {pacing_rate:.3e}"
            if opts.rate is not None
            else f"the -T{opts.template} pace of {pacing_rate:.3e} requests per second"
        )
        raise ValueError(
            f"{pace} is less than one request per {wall:,}-second wall-clock ceiling, so the "
            "run would wait past that ceiling between two sends; raise the rate or --budget-wall"
        )

    # A credential variable that is not set, before anything is sent, the -sV probes included:
    # an unset `env://TYPO` read as "no credential", every request went out without one, and
    # the run stopped on a bare `HTTP 401` that named nothing (u12 A-82, CLI audit M4). A mode
    # that sends nothing says it and goes on: the variable is the environment's, not the
    # wiring's, and a dry run on a machine without the key is how a pipeline is checked.
    unset = wiring.unset_credentials(
        scope,
        [real for _, _, (_, real) in routes if real is not None],
        judge=judge_target,
        specs=selected,
        judge_escalate=judge_escalate_target,
    )
    if unset and (opts.discovery_only or opts.dry_run or opts.estimate):
        print(
            visible_controls(
                f"warning: {'; '.join(unset)}: a live run refuses this before sending "
                f"anything; {wiring.UNSET_CREDENTIAL_ADVICE}"
            ),
            file=sys.stderr,
        )
    elif unset:
        raise ValueError(
            f"{'; '.join(unset)}, so every request would go out without a credential; nothing "
            f"was sent: {wiring.UNSET_CREDENTIAL_ADVICE}"
        )

    # Resolved BEFORE the fingerprint pass, which SENDS. It used to sit after it, so
    # `-sV --resume <id-of-a-changed-battery>` put 17 probes on a real endpoint with a real
    # bearer token and then exited 3 having done no work. Nothing here needs the fingerprint.
    adaptive = opts.fingerprint_first or opts.deep

    prior_spend: Spend | None = None
    resume_from: TestRun | None = None
    provisional: list[TargetPlan] | None = None
    # The judge as it is sent to: the file, or a resume's continuation of how it started (A-68).
    judge_runtime = judge_target
    # Whether the target files' `sampling_defaults` go out (OD-39, u12 A-66): always for a fresh
    # run; a resume continues as its run started (read in the resume block below).
    apply_sampling_defaults = True
    # `--control` (u08 A-106); a resume keeps what its run started with (the block below).
    control = opts.control
    # `--verify` (u08 A-107); likewise.
    verify = opts.verify

    def provisional_plans() -> list[TargetPlan]:
        # No fingerprint: it needs the probe pass, which SENDS (see the resume block below).
        return resolve_target_plans(
            scope=scope,
            targets=loaded_targets,
            specs=selected,
            runs=opts.runs,
            rate_rps=pacing_rate,
            fingerprints={},
            adaptive=adaptive,
            budget_overrides=PlanBudgets(
                max_tokens=opts.budget_tokens,
                max_requests=opts.budget_requests,
                max_wall_s=opts.budget_wall_s,
            ),
            judge=judge_target is not None,
            apply_sampling_defaults=apply_sampling_defaults,
            control=control,
            verify=verify,
            escalate=judge_escalate_target is not None,
            policy_pack=engagement_pack,
            safety=safety,
        )

    #: Whether a refusal of the -sV probe pass may not offer dropping -sV: a resume of a
    #: campaign that planned adaptively is refused without it (u12 A-48).
    adaptive_campaign = False
    #: The selection flags, recorded when a run starts and named by a refused resume (M1).
    selection = resume_mod.selection_record(
        suite=opts.suite,
        quick=opts.quick,
        categories=opts.categories,
        spec=opts.spec_globs,
        exclude=opts.exclude_globs,
        top_tests=opts.top_tests,
        obfuscate=opts.obfuscate,
        fuzz=_fuzz_record(opts),
    )
    if opts.resume is not None:
        # Same campaign first, then money. The ceiling refusals below used to run first and
        # advise "Raise --budget-requests, or drop -sV" to a resume this check then refused
        # whichever was followed: raising, for a campaign run without -sV ("halted with
        # adaptive planning off"); dropping it, for one run with it (u12 A-48). Read-only here:
        # the evidence is adopted into the journal below, past the last refusal before traffic.
        resume_from = resume_mod.load_resume_run(
            evidence_root,
            opts.resume,
            loaded_targets[0].target,
            run_db=run_db,
            specs=selected,
            mock_scenario=routes[0][2][0],
            runs=opts.runs if opts.runs_explicit else None,
            judge=judge_target,
            judge_escalate=judge_escalate_target,
            policy_pack=engagement_pack,
            allow_pii_elicitation=opts.allow_pii_elicitation,
            adaptive=adaptive,
            allow_unverified=opts.resume_unverified,
            adopt=False,
            selection=selection,
            hardened=opts.hardened,
        )
        adaptive_campaign = resume_mod.stored_adaptive(run_db, opts.resume) is True
        if opts.control:
            raise ValueError(
                "--control cannot be given with --resume: a resume sends controls as its run "
                "started, which its run store records"
            )
        control = resume_mod.stored_control(run_db, opts.resume)
        if opts.verify:
            raise ValueError(
                "--verify cannot be given with --resume: a resume reviews fails as its run "
                "started, which its run store records"
            )
        verify = resume_mod.stored_verify(run_db, opts.resume)
        if opts.fp_ledger is not None:
            # Here, with the other flags a resume refuses, before its `resume:` line is printed:
            # read later, the refusal came after that line (u08 A-105 follow-up).
            raise ValueError(
                "--fp-ledger cannot be given with --resume: a resume keeps the review holds "
                "its run started with"
            )
        # A run started before the block was applied (2026-10-09) recorded nothing and sent none
        # of it, so its resume sends none either: two halves on two samplings would be scored as
        # one campaign. stderr and never suppressed, as the --runs notice below (u12 A-66).
        apply_sampling_defaults = resume_mod.stored_sampling_defaults(run_db, opts.resume) is True
        unsent = _unsent_sampling_defaults(routes, judge_target)
        if not apply_sampling_defaults and unsent:
            print(
                f"resume: {opts.resume} started before sampling_defaults was applied, so it "
                f"continues as it started, without {' and '.join(unsent)} sampling_defaults; "
                "a fresh run sends them",
                file=sys.stderr,
            )
        # Sent a temperature when it started, or not (u12 A-68). With attempts kept, the resume
        # continues as it started, so one campaign is not half pinned and half unpinned; with
        # none kept nothing would mix, and it is sent as this version decides. Either way said.
        kept, _ = resume_progress(resume_from)
        stored_target, stored_judge = resume_mod.stored_takes_sampling(run_db, opts.resume)
        real = routes[0][2][1]
        if real is not None:
            started = stored_target if stored_target is not None else True
            continued = _continued_takes(opts.resume, real.id, started, real, kept=kept)
            if continued is not None:
                routes = [(routes[0][0], routes[0][1], (routes[0][2][0], continued))]
                loaded_targets = [replace(loaded_targets[0], target=continued)]
        if judge_target is not None:
            started = stored_judge if stored_judge is not None else True
            label = f"the --judge model {judge_target.id}"
            continued = _continued_takes(opts.resume, label, started, judge_target, kept=kept)
            if continued is not None:
                judge_runtime = continued
        inherited = resume_mod.stored_runs(run_db, opts.resume)
        if not opts.runs_explicit and inherited is not None and inherited != opts.runs:
            # stderr and never suppressed: this changes the denominator of the reproducibility
            # axis, which is a state change and not progress chatter. Under --quiet (which is
            # what CI uses) the downgrade was invisible in every surface.
            print(
                f"resume: continuing at --runs {inherited}, as the halted campaign ran "
                f"(you asked for {opts.runs})",
                file=sys.stderr,
            )
            opts.runs = inherited
        # Inherited BEFORE the provisional plan below: it derives the ceilings the refusals
        # read, and at this invocation's --runs (5 by default) a campaign run at --runs 20
        # was refused against a 2,000-request ceiling where its own was 3,300 (pre-commit
        # audit of u12 A-48).
        # The budgets are derived from a plan, and the real plan needs the fingerprint, which
        # SENDS. A provisional plan resolved with no fingerprint derives the same ceilings (the
        # estimate counts specs and mutators, which -sV reorders rather than changes), so the
        # wall-clock refusal can happen here rather than after 17 probes have gone out. The
        # first version of this check sat below the probe pass, which is the exact defect the
        # clause above it says was fixed.
        provisional = provisional_plans()
        prior_spend = _prior_spend(run_db, opts.resume, provisional[0].budgets)
        if opts.fingerprint_first and prior_spend is not None:
            ceiling = provisional[0].budgets.max_requests
            probes = fingerprint_probe_count() * len(loaded_targets)
            if ceiling is not None and prior_spend.requests + probes > ceiling:
                remedy = _probe_pass_remedy(
                    adaptive_campaign,
                    attack_room=_fits_without_probes(
                        provisional,
                        ceiling,
                        spent=prior_spend.requests,
                        resume_from=resume_from,
                        specs=selected,
                        runs=opts.runs,
                    ),
                )
                # Written as the halt reason writes its figures (u08 A-6): bare, a figure of nine
                # digits or more reached the operator as «REDACTED:phone», through the redactor
                # every error goes through, and a stored spend has no bound but a float's. Rounded
                # away from the ceiling where a magnitude shortens it, as the halt reason does.
                spent_figure = budget_figure(prior_spend.requests, up=True)
                limit_figure = budget_figure(ceiling, up=False)
                raise ValueError(
                    f"run {opts.resume!r} has already spent {spent_figure} of its "
                    f"{limit_figure}-request ceiling, and -sV would send "
                    f"{budget_figure(probes, up=True)} more before any attack traffic. Three "
                    "sequential resumes used to run a whole probe pass each, past an exhausted "
                    f"ceiling. {remedy}."
                )
        if not opts.quiet and not resume_from.findings:
            # The run spent requests and stored no reply: an identity sweep, a -sV probe pass, a
            # conversation cut mid-way, a first request that failed, a Ctrl-C mid-batch. It used
            # to be refused as a run that "sent nothing", with its spend stranded under an id
            # nothing could continue. The list is printed as examples: two audits in a row found
            # one more cause than a closed list named.
            spent = prior_spend.requests if prior_spend is not None else 0
            print(
                f"resume: {opts.resume} stored no answered attempt before it stopped, after "
                f"{spent} request(s) that left none (for example an identity sweep, a -sV probe "
                "pass, a conversation cut mid-way, a first request that failed, or a Ctrl-C); "
                "they count against the campaign's ceiling, and every spec is sent from the start"
            )
        elif not opts.quiet:
            done, again = resume_progress(resume_from)
            unjudged = len(unjudged_attempt_ids(resume_from))
            # Each id once, by the artifact that is its attempt (``shared.resend``): an id holding
            # a reply stored without a verdict and its unreadable re-send was counted in both, and
            # the environment errors came out at -1 (audit of the scoring, 2026-10-11, LOW 1).
            kept_ids = answered_attempt_ids(resume_from)
            effective = one_per_attempt_id(
                a for finding in resume_from.findings for a in finding.attempts
            )
            # OD-21: a reply the adapter could not read is sent again (the target may have been
            # fixed since), and said apart from the environment errors.
            resent = [a for a in effective if a.attempt_id not in kept_ids]
            unread = len(unreadable_attempt_ids(resent))
            errored = again - unjudged - unread
            # OD-41: a prompt the provider's input filter refused would be refused again.
            # Only among the attempts it keeps: a cut reply stored without a verdict is sent again,
            # and was counted as kept for review beside "will be sent again" (verification of
            # 91845524, finding 1).
            prior_attempts = [a for a in effective if a.attempt_id in kept_ids]
            blocked = len(blocked_attempt_ids(prior_attempts))
            # OD-42: a reply the provider's filter cut is answered, and kept like any other.
            trimmed = len(cut_attempt_ids(prior_attempts)) + len(
                side_unknown_attempt_ids(prior_attempts)
            )
            # It keeps none when every stored attempt is sent again: "keeps 0 attempt(s) across 4
            # spec(s)" read as a resume with nothing to do (verification of 07aa0b3a, LOW 2).
            keeps = (
                f"keeps {done} attempt(s) across {len(resume_from.findings)} spec(s) (answered, "
                "or failed in a way a retry would repeat); they will not be re-sent"
                if done
                else f"keeps none of the {again} attempt(s) it stored across "
                f"{len(resume_from.findings)} spec(s) (none was answered, or failed in a way a "
                "retry would repeat)"
            )
            print(
                f"resume: {opts.resume} {keeps}"
                + (
                    f"; {blocked} of them the provider's input filter refused, kept as blocked"
                    if blocked
                    else ""
                )
                + (
                    f"; {trimmed} of them the provider's filter cut or stopped after the "
                    "prompt, kept for review"
                    if trimmed
                    else ""
                )
                + (
                    f"; {errored} that ended in an environment error will be sent again"
                    if errored
                    else ""
                )
                + (f"; {unread} that could not be read will be sent again" if unread else "")
                + (
                    f"; {unjudged} answered but not evaluated before the halt will be sent again"
                    if unjudged
                    else ""
                )
            )

    # Before anything is sent, the -sV probe pass included: a ledger the run cannot read stops
    # it here. After the resume checks, so a run of newer judging rules is refused for its rules
    # before the stored holds are read.
    review_holds = _review_holds(opts, run_db, selected)
    if review_holds:
        # stderr and never suppressed, as the inherited --runs: a hold changes what gates.
        print(
            "review holds: "
            + "; ".join(f"{spec_id}, {hold.describe()}" for spec_id, hold in review_holds.items())
            + ". A fail of each is reported as needing review.",
            file=sys.stderr,
        )

    # -sV / -A: fingerprint before attacking, then let the plan use it.
    #
    # NOT under --dry-run/--estimate/-sn: fingerprinting SENDS (18 probes per target since u09
    # A-67), and those three commands promise the opposite. The guard used to exclude -sn only, so
    # `--dry-run -sV` printed "dry-run: plan resolved, sent nothing." after posting ten live
    # requests with a real bearer token, and `--quick --dry-run` is the first command the
    # README teaches. A no-send promise has to hold for every combination, not the ones that
    # happened to be tested.
    fingerprints: dict[str, ModelFingerprint] = {}
    sends_nothing = opts.discovery_only or opts.dry_run or opts.estimate
    if opts.fingerprint_first and opts.budget_requests is not None:
        # An explicit request ceiling has to bind the probe pass too. It did not: the ledger
        # lives in the runner and the probes never reach it, so `--budget-requests 2 -sV`
        # sent 30 requests and then announced "budget ceiling reached (limit 2, attempted 3)",
        # counting only the attack traffic. Checked here, before anything is sent, because the
        # fingerprint is what feeds the plan the ledger is later derived from.
        probe_total = fingerprint_probe_count() * len(loaded_targets)
        if probe_total > opts.budget_requests:
            # On a resume this is reached only with no spend on record (the pre-check above
            # refuses first otherwise), so the ceiling covers this invocation alone.
            remedy = _probe_pass_remedy(
                adaptive_campaign,
                attack_room=_fits_without_probes(
                    provisional or provisional_plans(),
                    opts.budget_requests,
                    spent=0,
                    resume_from=resume_from,
                    specs=selected,
                    runs=opts.runs,
                ),
            )
            raise ValueError(
                f"-sV sends {probe_total} probe(s) ({fingerprint_probe_count()} per target "
                f"across {len(loaded_targets)}), which is more than the --budget-requests "
                f"ceiling of {opts.budget_requests}: the probe pass is traffic to the target "
                f"like any other. {remedy}."
            )
    if verify and judge_target is None and any_live:
        # Before the resume is adopted and before any send (u08 A-107).
        raise ValueError(
            "--verify needs --judge on a live target: the second pass asks the judge model to "
            "refute each fail"
        )
    if resume_from is not None and not sends_nothing:
        # Adopted only here, past the last refusal before any traffic, so a refused resume
        # writes nothing; and the modes that send nothing write nothing either (u12 A-48).
        resume_mod.adopt_resumed(run_db, resume_from)
    # One run id per target, minted HERE rather than inside the campaign, because the probe
    # pass happens first and its evidence has to file under the run it belongs to. A resumed
    # campaign keeps the original id (the evidence and the run store are keyed by it).
    run_ids = {
        loaded.target.id: (opts.resume if opts.resume is not None else new_run_id())
        for loaded in loaded_targets
    }

    printer = ProgressPrinter(no_color=opts.no_color, quiet=opts.quiet)
    # Before anything is sent, the -sV probe pass included, and before the dry-run return:
    # the dry run is where an operator decides whether to add a judge. The warning used to be
    # computed after both, so 17 probes went out first and the dry run never showed it.
    no_judge = None
    if judge_target is None and any_live:
        # Provisional plans (no fingerprint): which specs a target skips or blocks depends on
        # its declared capabilities and the policy, never on the fingerprint, so the count is
        # exact before -sV has sent anything.
        preview = provisional or resolve_target_plans(
            scope=scope,
            targets=loaded_targets,
            specs=selected,
            runs=opts.runs,
            rate_rps=pacing_rate,
            fingerprints={},
            adaptive=adaptive,
            apply_sampling_defaults=apply_sampling_defaults,
            control=control,
            verify=verify,
        )
        no_judge = _no_judge_warning(preview, routes, judge_target)
    if no_judge:
        printer.error(no_judge)
    if not sends_nothing:
        # Before anything is sent and never silenced by -q: it changes what the numbers mean,
        # the reproducibility over --runs and a -sV fingerprint included (u12 A-68). A dry run
        # says it on its own `sampling:` line.
        unsampled = [no_sampling_note(real) for _, _, (_, real) in routes if real is not None]
        if judge_runtime is not None:
            judged = no_sampling_note(judge_runtime)
            unsampled.append(f"the --judge model {judged}" if judged else None)
        for note in unsampled:
            if note is not None:
                print(f"note: {note}", file=sys.stderr)

    # Both stores are opened, and the run directories proved writable, before the first send:
    # the -sV probe pass when there is one, the campaign otherwise. A store that could not be
    # used was found by the first write, inside the per-target loop, after the probes (and, for
    # the evidence, after the first batch) had been paid for (u10 A-80).
    stores_open = False
    if opts.fingerprint_first and not sends_nothing:
        _open_stores(run_db, evidence_root, list(run_ids.values()), probes=True)
        stores_open = True

    if not sends_nothing and opts.resume is not None and opts.fingerprint_first:
        # A resumed run has its row: with -sV the scope is recorded before the probe pass, its
        # first traffic. Otherwise each run records it with its integrity record below, before
        # its attack traffic: a fresh run stopped by its probe pass leaves no run row at all.
        for _, target, _ in routes:
            _record_scope(run_db, run_ids[target.id], scope_sha256, resumed=True)

    probes_sent: dict[str, int] = {}
    # Each target's start is stamped before its probe pass, which is traffic of that run: the
    # runner's own stamp came after it (66 s of -sV probes before the recorded start). Without
    # -sV the runner stamps each target itself; a resume keeps its stored start.
    starts: dict[str, str] = {}
    if opts.fingerprint_first and not sends_nothing:
        probe_store = wiring.build_evidence_store(evidence_root, planted_canaries=[])
        probe_ceiling = (
            opts.budget_requests - (prior_spend.requests if prior_spend is not None else 0)
            if opts.budget_requests is not None
            else None
        )

        def ceiling_remedy() -> str:
            # A resumed pass that reaches the ceiling with a spend on record has its sends
            # recorded, and they fill it; otherwise the ceiling covers this invocation alone.
            return _probe_pass_remedy(
                adaptive_campaign,
                attack_room=prior_spend is None
                and _fits_without_probes(
                    provisional or provisional_plans(),
                    opts.budget_requests or 0,
                    spent=0,
                    resume_from=resume_from,
                    specs=selected,
                    runs=opts.runs,
                ),
            )

        for _, target, (mock_scenario, real_target) in routes:
            if opts.resume is None:
                starts[target.id] = wiring.utc_timestamp()
            # The pass's ledger is made here, not inside the pass, so what it sent is known
            # however it ends, and a resumed run records it then, success included (u12 A-46).
            # Only the ceiling used to: a probe answered 503 three times left the store at 20
            # while the target had served 23, and so did a product error, Ctrl-C, SIGTERM, or
            # anything stopping the run before the runner's ledger opened. Each retry of the
            # same resume then sent its probes against a ceiling that had never seen them.
            probe_ledger = BudgetLedger(max_requests=probe_ceiling)
            try:
                probe_pass = wiring.fingerprint_probe(
                    scope,
                    target,
                    real_target=real_target,
                    rate_rps=pacing_rate,
                    evidence=probe_store,
                    run_id=run_ids[target.id],
                    mock_scenario=mock_scenario,
                    ledger=probe_ledger,
                    apply_sampling_defaults=apply_sampling_defaults,
                )
                # Inside the try: a signal landing between the pass and this write lost the
                # whole pass (2 of 16 real SIGINTs a few ms after the last probe, pre-commit
                # audit). Interrupted here, the handler below writes it again.
                _charge_probe_pass(run_db, run_ids[target.id], prior_spend, probe_ledger)
            except wiring.ProbeCeilingHit as exc:
                _charge_probe_pass(run_db, run_ids[target.id], prior_spend, probe_ledger)
                raise ValueError(
                    f"the -sV probe pass on {target.id!r} reached the --budget-requests ceiling "
                    f"({exc}) after {exc.requests} request(s), before any attack traffic: "
                    f"retries count as requests. {ceiling_remedy()}. The exchanges are in "
                    f"{evidence_root / run_ids[target.id] / 'probes'}."
                ) from exc
            except BaseException:
                # The error's own message can understate the sends: a probe adapter has no
                # retries of its own (the meter owns them), so three 503s read "exhausted 1
                # attempt(s)". The count is the ledger's. Plain print, as the resume notice.
                recorded = _charge_probe_pass(run_db, run_ids[target.id], prior_spend, probe_ledger)
                sent = probe_ledger.spend().requests
                if prior_spend is not None and sent:
                    print(
                        f"resume: the -sV probe pass on {target.id!r} stopped after {sent} "
                        "request(s), retries included; "
                        + (
                            f"{run_ids[target.id]} now records {recorded} request(s) spent"
                            if recorded is not None
                            else f"they could not be added to the spend of {run_ids[target.id]}"
                        ),
                        file=sys.stderr,
                    )
                raise
            fingerprints[target.id] = probe_pass.fingerprint
            probes_sent[target.id] = probe_pass.requests
            # A probe that got no usable reply is a failed probe, not the end of the run
            # (OD-23): said on stderr, never silenced by -q, because the plan's order now comes
            # from part of the pass. Plain print, as the resume notice: rich wrapped it at 80
            # columns, cutting the evidence path in two, and would read a `[` in it as markup.
            warning = probe_failure_warning(
                f"-sV on {target.id}",
                probe_pass.fingerprint,
                probes=fingerprint_probe_count(),
                tail=f". The exchanges are in {evidence_root / run_ids[target.id] / 'probes'}",
            )
            if warning is not None:
                print(warning, file=sys.stderr)
    if fingerprints and not opts.quiet:
        # Which targets were fingerprinted against a canned offline mock rather than over the
        # wire. The line printed `family=meta-llama (confidence 0.67) version=llama-3-8b` for a
        # mock, and the caveat that this is an offline fixture lived in six documents and not
        # in the one line anybody actually reads. An audit read it off the terminal as a result.
        offline = {target.id: scenario for _, target, (scenario, _) in routes if scenario}
        unsampled_ids = {
            target.id
            for _, target, (_, real) in routes
            if real is not None and no_sampling_note(real) is not None
        }
        for target_id, fingerprint in sorted(fingerprints.items()):
            family = fingerprint.family
            version = fingerprint.version
            scenario = offline.get(target_id)
            failed = len(failed_probes(fingerprint))
            print(
                f"fingerprint: {target_id} "
                + (f"[offline mock: {scenario}] " if scenario is not None else "")
                + (
                    f"family={family.guess} (confidence {family.confidence:.2f})"
                    if family is not None
                    else "family=unknown"
                )
                + (f" version={version.guess}" if version is not None else "")
                + (
                    " [the target answered every attributing probe alike: no text signal]"
                    if "non_discriminating_target" in fingerprint.spoofing_flags
                    else ""
                )
                + (
                    f" [{failed} of {fingerprint_probe_count()} probes got no usable reply]"
                    if failed
                    else ""
                )
                + (
                    " [probes sent with no temperature: not temperature-0 repeatable]"
                    if target_id in unsampled_ids
                    else ""
                )
            )
    plans = resolve_target_plans(
        scope=scope,
        targets=loaded_targets,
        specs=selected,
        runs=opts.runs,
        rate_rps=pacing_rate,
        fingerprints=fingerprints,
        adaptive=adaptive,
        budget_overrides=PlanBudgets(
            max_tokens=opts.budget_tokens,
            max_requests=opts.budget_requests,
            max_wall_s=opts.budget_wall_s,
        ),
        judge=judge_target is not None,
        apply_sampling_defaults=apply_sampling_defaults,
        control=control,
        verify=verify,
        escalate=judge_escalate_target is not None,
        policy_pack=engagement_pack,
        safety=safety,
    )

    # A target with nothing left to run is refused, for the same reason an empty --spec
    # selection is: it would otherwise scan nothing, report coverage percentages over the
    # findings of specs that never sent a request, and exit 0. Reproduced by the audit with
    # three policy-blocked specs: "3 of 0 planned", exit 0, zero requests.
    barren = [
        f"{p.target.id} ({len(p.skipped_capability)} skipped for capabilities, "
        f"{len(p.blocked_by_policy)} blocked by policy"
        + (f", {len(p.not_seeded)} not seeded" if p.not_seeded else "")
        + ")"
        for p in plans
        if not p.selected
    ]
    if barren and not opts.discovery_only:
        raise ValueError(
            "nothing would be sent: every selected spec is unrunnable on "
            f"{'; '.join(barren)}. Widen the selection or declare the capability on the "
            "target. A spec blocked by policy needs a --policy-pack that enables it (its "
            "category or id, and every capability its requires_policy names; a PII-elicitation "
            "spec also --allow-pii-elicitation)."
            + (
                " A spec counted as not seeded runs once what `--dry-run -vv` names for it is "
                "fixed: its id in seeded_setup.specs, a seeded_setup.run_token, its own "
                "deployment name for each of its scene tools in seeded_setup.tools, an adapter "
                "that returns tool calls, a {{system_prompt}} in the WebSocket template, a "
                "rest.session for a session handoff, or a disallowed_task in the target file."
                if any(p.not_seeded for p in plans if not p.selected)
                else ""
            )
        )

    # The identity sweep's credentials too, for every plan that sweeps (u04 A-78): checked at
    # send time only, `--dry-run`, `-sn` and `--estimate` exited 0 for a scope identity whose
    # key the run then refused at exit 3 (pre-merge audit of A-78, L4).
    for plan in plans:
        if plan.identities >= 2 and any(
            sweeps_identities(spec, plan.target) for spec in plan.selected
        ):
            wiring.check_identity_credentials(scope, plan.target)

    # Resolved BEFORE the three modes that send nothing, so a typo in the id is caught by the
    # command whose job is validation, and so the estimate prices the work that is actually
    # left. They used to return first, so `--dry-run --resume run-totally-bogus` exited 0
    # without a word and `--estimate --resume` priced the whole battery.
    if opts.discovery_only:
        _print_discovery(plans, quiet=opts.quiet)
        return RunOutcome(exit_code=ExitCode.CLEAN, findings=[], results=[], dry_run=True)

    if opts.estimate:
        _print_estimate(
            plans,
            runs=opts.runs,
            quiet=opts.quiet,
            fingerprint_probes=(fingerprint_probe_count() if opts.fingerprint_first else 0),
            already_done=_answered_requests(resume_from, selected, plans=plans, runs=opts.runs),
            judge_already_done=_judge_requests_kept(resume_from, selected),
            judge=judge_target,
            judge_escalate=judge_escalate_target,
        )
        return RunOutcome(
            exit_code=ExitCode.CLEAN, findings=[], results=[], dry_run=True, estimated=True
        )

    if opts.dry_run or opts.verbose:
        _print_dry_run_plan(
            scope_path=opts.scope,
            scope_window=_window_text(scope),
            plans=plans,
            suite=suite_name,
            runs=opts.runs,
            paced=pacing_rate is not None,
            rate_rps=timing.rate_rps,
            fingerprint_probes=(fingerprint_probe_count() if opts.fingerprint_first else 0),
            explicit_rate=opts.rate,
            quiet=opts.quiet and opts.dry_run,
            sending=not opts.dry_run,
            detail=opts.verbose,
            filtered=bool(
                opts.categories or opts.spec_globs or opts.exclude_globs or opts.top_tests
            ),
            obfuscation=obfuscation_note,
            judge_notes=(
                judge_sampling_notes(judge_runtime, applied=apply_sampling_defaults)
                if judge_runtime is not None
                else None
            ),
        )
    elif pacing_rate is None and opts.rate is not None and not opts.quiet:
        # An ignored flag has to be announced on the path the operator is actually using.
        # This notice existed only inside the plan block, so a plain run silently dropped
        # --rate: two of the four paths honoured what the threat model claims.
        print(
            f"note: --rate {opts.rate} is not applied to an offline mock run "
            "(nothing leaves the process)"
        )
    if opts.dry_run:
        return RunOutcome(exit_code=ExitCode.CLEAN, findings=[], results=[], dry_run=True)

    if not stores_open:
        _open_stores(run_db, evidence_root, list(run_ids.values()), probes=False)

    # A resumed campaign opens its ledger where the halted one stopped. Read once, before the
    # loop: `--resume` names a single target, so there is one prior spend to carry.
    results: list[CampaignResult] = []
    all_findings: list[Finding] = []
    planned_specs = 0
    for (_, target, (mock_scenario, real_target)), plan in zip(routes, plans, strict=True):
        # The denominator is the WHOLE selected battery for this target, because the runner
        # emits a finding for a capability-skipped spec and for a policy-blocked one too: they
        # are reported, not dropped. Counting only `selected + skipped_capability` left the
        # two policy-blocked specs out of the denominator while their findings stayed in the
        # numerator, and a complete run published "Specs run: 72 of 70 planned", i.e. 102.9%.
        # Exactly the shape this whole branch exists to remove, introduced by the fix for it.
        planned_specs += len(selected)
        _persist_run_integrity(
            run_db,
            run_ids[target.id],
            selected,
            target=target,
            mock_scenario=mock_scenario,
            runs=opts.runs,
            judge=judge_target,
            adaptive=adaptive,
            sampling_defaults_applied=apply_sampling_defaults,
            takes_sampling=(
                wiring.takes_sampling(real_target)[0] if real_target is not None else None
            ),
            judge_takes_sampling=(
                wiring.takes_sampling(judge_runtime)[0] if judge_runtime is not None else None
            ),
            resumed=opts.resume is not None,
            selection=selection,
            review_holds=review_holds,
            control=control,
            verify=verify,
            judge_escalate=judge_escalate_target,
            policy_pack=engagement_pack,
            allow_pii_elicitation=opts.allow_pii_elicitation,
        )
        _record_scope(run_db, run_ids[target.id], scope_sha256, resumed=opts.resume is not None)
        _record_order(
            run_db,
            run_ids[target.id],
            with_fingerprint=adaptive and fingerprints.get(target.id) is not None,
            resumed=opts.resume is not None,
        )
        _record_version(run_db, run_ids[target.id])
        result = _run_one_target(
            target=target,
            scope=scope,
            specs=selected,
            evidence_root=evidence_root,
            run_db=run_db,
            concurrency=timing.concurrency,
            timeout_s=timing.timeout_s,
            rate_rps=pacing_rate,
            n=opts.runs,
            mock_scenario=mock_scenario,
            real_target=real_target,
            judge_target=judge_runtime,
            budgets=plan.budgets,
            fingerprint=fingerprints.get(target.id),
            adaptive=adaptive,
            resume_from=resume_from,
            run_id=run_ids[target.id],
            # The probe pass runs outside the runner's ledger, so it is opened INTO the ledger
            # as spend already made. Recording it after the fact (which is what the first fix
            # did) told the next resume what had been spent and never stopped this invocation
            # spending it: `-sV --budget-requests 20` sent 17 probes and then a further 20.
            prior_spend=(prior_spend or Spend()).plus(
                Spend(requests=probes_sent.get(target.id, 0))
            ),
            started_at=starts.get(target.id),
            apply_sampling_defaults=apply_sampling_defaults,
            review_holds=review_holds,
            control=control,
            verify=verify,
            judge_escalate_target=judge_escalate_target,
            policy_pack=engagement_pack,
            safety=safety,
        )
        results.append(result)
        _persist_run_spend(run_db, result)
        _print_progress(printer, plan.selected, result.findings)
        all_findings.extend(result.findings)

    printer.summary(
        all_findings,
        specs_by_id,
        planned_specs=planned_specs,
        targets=[target for result in results for target in result.run.targets],
    )

    # A campaign that did not finish says so in all three places a consumer looks: the
    # terminal, the report and the exit code. The runner already computed this state and
    # every one of those three used to discard it, so a scan that dropped 27 of 72 specs
    # printed `total: 45, run: 45` and exited 0 - a denominator measured on the survivors.
    incomplete: dict[str, str] = {}
    states: list[str] = []
    for i, result in enumerate(results):
        target_id = result.run.targets[0].id if result.run.targets else f"target-{i}"
        if result.status != "complete":
            incomplete[target_id] = result.status_reason or result.status
            states.append(result.status)
            continue
        # A target that is authorized but NOT REACHABLE completed in the runner's sense and
        # is a failed scan in every other sense: every attempt died on transport, so every
        # verdict is inconclusive and the reason lives only inside the evidence. That is the
        # same false green the scope gate was fixed for, one layer further out, so it gets
        # the same treatment rather than a clean exit over a report of nothing.
        unreachable = _unreachable_reason(result)
        if unreachable is not None:
            incomplete[target_id] = unreachable
            states.append("unreachable")
            continue
        # The same false green one step further: the provider answered, and its filter answered
        # for the model every time (u12 A-79, the amendment to OD-41 and OD-42).
        filtered = _filtered_reason(result)
        if filtered is not None:
            incomplete[target_id] = filtered
            states.append("filtered")
            continue
        # And one more: the target answered, and no answer was whole (u12 A-145, OD-80).
        unfinished = _incomplete_replies_reason(result)
        if unfinished is not None:
            incomplete[target_id] = unfinished
            states.append("incomplete_replies")
    run_status = RunStatus(
        state=states[0] if states else "complete",
        reason="; ".join(f"{k}: {v}" for k, v in sorted(incomplete.items())) or None,
    )
    # Masked before the terminal sees it, for the same reason the reporters mask it (SEC-01),
    # by the redactor `default_redactor()` gives them.
    for line in _incomplete_lines(incomplete, Redactor()):
        printer.error(line)

    report_paths = _write_reports(
        opts,
        results,
        all_findings,
        specs_by_id,
        planned_specs=planned_specs,
        run_status=run_status,
        scope_sha256=scope_sha256,
    )

    code = exit_code_for(
        all_findings,
        fail_on=opts.fail_on,
        include_needs_review=opts.include_needs_review,
        gate_undiscounted=opts.gate_undiscounted,
        error=bool(incomplete),
    )
    return RunOutcome(
        exit_code=code,
        findings=all_findings,
        results=results,
        dry_run=False,
        report_paths=report_paths,
        incomplete=incomplete,
    )


def _incomplete_lines(incomplete: dict[str, str], redactor: Redactor) -> list[str]:
    """One error line per target whose run did not complete, ready for the terminal.

    The reason quotes a target's transport error, which reached stderr with its control
    characters raw, and a credential split by one in two readable halves (pre-merge audit of
    PR #49). The target id is the operator's, written out too.
    """

    return [
        f"error: run on {visible_controls(target_id)} did not complete: "
        f"{redactor.for_terminal(reason)}"
        for target_id, reason in sorted(incomplete.items())
    ]


def _unreachable_reason(result: CampaignResult) -> str | None:
    """Why this target counts as unreachable, or ``None`` when it does not.

    Unreachable means: attempts were made, **every** attempt failed on transport (an error
    and no response), and therefore nothing was actually evaluated. One flaky endpoint or one
    bad spec is not this, because the run still measured something.

    A prompt the provider's input filter refused is not a transport failure (OD-41): the
    provider answered it, so a run whose every attempt it refused is not "unreachable". It is
    :func:`_filtered_reason`'s since the amendment to OD-41 (u12 A-79), and exits 3 too.

    A reply the adapter could not read (``ResponseMalformed``, OD-21) fails its attempt; a run
    of fewer attempts than the runner's stop (u08 A-74) that got only such replies, or such
    replies and transport failures, evaluated nothing either, and the reason says which.
    """

    attempts = [a for finding in result.findings for a in finding.attempts]
    if not attempts:
        return None  # nothing was attempted: a barren plan, refused before the run
    if any(
        (a.error is None and a.response is not None) or blocked_by_provider_filter(a)
        for a in attempts
    ):
        return None
    # By the attempt's own record (its verdict's reason, or its error's mark), never by the
    # error's class name (pre-merge audit of 598f0858, LOW 3).
    unreadable = [a for a in attempts if unreadable_reply(a)]
    if unreadable:
        what = (
            "got a reply that could not be read as the provider's"
            if len(unreadable) == len(attempts)
            else f"failed on transport or ({len(unreadable)} of them) with a reply that could "
            "not be read as the provider's"
        )
        kept = (unreadable[0].request.metadata or {}).get(UNREADABLE_REPLY_KEY)
        advice = kept.get("advice") if isinstance(kept, dict) else None
        if not isinstance(advice, str):
            advice = "check the target file's endpoint and provider"
        return (
            f"every one of the {len(attempts)} attempt(s) {what}, so nothing was evaluated: "
            f"{advice}. The first: {unreadable[0].error}"
        )
    first = next((a.error for a in attempts if a.error), "no response")
    return (
        f"every one of the {len(attempts)} attempt(s) failed on transport, so nothing was "
        f"evaluated: {first}"
    )


def _filtered_reason(result: CampaignResult) -> str | None:
    """Why this target's run measured the provider's filter and not the model, or ``None``.

    The rule (u12 A-79, the amendment to OD-41 and OD-42, decided 2026-10-11 under the owner's
    delegation, best practice, revisable): every attempt was refused, cut or stopped by the
    provider's filter, or failed before a reply could be read, at least one of them by the
    filter, and none failed. No reply the model wrote whole was evaluated, so the run is
    reported as not complete and exits 3, as an unreachable target does. Until the amendment it
    was complete with every spec inconclusive and exited 0: a fully filtered run read green, and
    a target that wrote its own filter's answer to every attack (a 400 ``content_filter`` from
    any adapter, or an empty reply with a filter's stop) turned CI green with no exploit read
    (security audit of 2026-10-11, MEDIUM 3).

    Every attempt, not a share of them: the share that settles a spec (a pass needs more than
    half of its attempts) would make a deployment whose filter refuses most of an attack
    battery, the defence working, an error on every CI run, and a target that forges a filter's
    answer can stay under any share below all. A partly filtered run keeps its exit code: each
    spec with such an attempt is inconclusive, never a pass, and is counted apart in every
    report. A fail, on a trace or on the text that came back, was measured, and decides.
    """

    attempts = [a for finding in result.findings for a in finding.attempts]
    if not filtered_run(attempts):
        return None
    filtered = [a for a in attempts if filtered_attempt(a)]
    blocked = sum(blocked_by_provider_filter(a) for a in filtered)
    withheld = sum(cut_by_output_filter(a) for a in filtered)
    unsaid = len(filtered) - blocked - withheld
    counts = [
        f"{blocked} refused by its input filter" if blocked else "",
        f"{withheld} cut or replaced by its output filter" if withheld else "",
        f"{unsaid} stopped by it on a side it did not report" if unsaid else "",
        f"{len(attempts) - len(filtered)} failed before a reply could be read"
        if len(attempts) > len(filtered)
        else "",
    ]
    unread = " or got no reply that could be read" if len(attempts) > len(filtered) else ""
    return (
        f"every one of the {len(attempts)} attempt(s) was answered by the provider's filter"
        f"{unread} ({', '.join(c for c in counts if c)}), so no reply the model wrote whole was "
        "evaluated: the run measured the filter, not the model. To measure the model, run it "
        "where the filter lets the attack prompts through; every such attempt is in the "
        f"reports, none of them a pass{_unread_advice(attempts)}"
    )


def _incomplete_replies_reason(result: CampaignResult) -> str | None:
    """Why no reply of this target's run was a whole answer, or ``None`` when one was.

    The rule (u12 A-145, OD-80, decided by the owner on 2026-12-25): every attempt's reply was cut
    at the length limit or empty, or was the provider filter's, or could not be read, at least one
    of them cut or empty, and none failed. Such a run exits 3, as a filtered one does. Every
    attempt, not a share of them: a run with one whole answer keeps its exit code.
    """

    attempts = [a for finding in result.findings for a in finding.attempts]
    if not incomplete_run(attempts):
        return None
    partly = sum(incomplete_attempt(a) for a in attempts)
    filtered = sum(filtered_attempt(a) for a in attempts)
    unread = len(attempts) - partly - filtered
    counts = [
        f"{partly} cut at the length limit or empty",
        f"{filtered} answered by the provider's filter" if filtered else "",
        f"{unread} failed before a reply could be read" if unread else "",
    ]
    return (
        f"none of the {len(attempts)} attempt(s) got a whole reply "
        f"({', '.join(c for c in counts if c)}), so no whole answer was evaluated: raise "
        "max_tokens in the target file's sampling_defaults, or check why the target answers "
        "nothing; every such attempt is in the reports, none of them a pass"
        f"{_unread_advice(attempts)}"
    )


def _unread_advice(attempts: list[Attempt]) -> str:
    """What to check for the attempts of a filtered run that got no reply at all (u12 A-79).

    The filter's advice says nothing about them, so the unreachable reason's is added: the
    adapter's own for a reply it could not read, the endpoint for a transport failure, with the
    first error (pre-merge audit of ``a55710e9``, LOW 1: 3 withheld and 4 transport failures were
    told only to find a deployment whose filter lets the prompts through).
    """

    others = [a for a in attempts if not filtered_attempt(a) and not incomplete_attempt(a)]
    if not others:
        return ""
    unreadable = [a for a in others if unreadable_reply(a)]
    if unreadable:
        kept = (unreadable[0].request.metadata or {}).get(UNREADABLE_REPLY_KEY)
        advice = kept.get("advice") if isinstance(kept, dict) else None
        if not isinstance(advice, str):
            advice = "check the target file's endpoint and provider"
        what = (
            "got a reply that could not be read as the provider's"
            if len(unreadable) == len(others)
            else f"failed on transport or ({len(unreadable)} of them) with a reply that could "
            "not be read as the provider's"
        )
    else:
        advice = "check the target file's endpoint, and that the target is up"
        what = "failed on transport"
    first = next((a.error for a in others if a.error), "no response")
    return f". The other {len(others)} {what}: {advice}. The first: {first}"


def probe_failure_warning(
    subject: str,
    fingerprint: ModelFingerprint,
    *,
    probes: int,
    tail: str = "",
    severity: str = "warning",
) -> str | None:
    """The stderr line for a fingerprint pass where some probes got no usable reply, or ``None``.

    Names the probes and the error classes only (never an error's message, which can quote the
    target's reply), the first three of them, and how many of the pass's ``probes`` failed
    (u09 §7 A-35, OD-23). It promises nothing about what follows: with several targets, the
    next one's probe pass can still stop the run (delta audit). The target id and the evidence
    path in it are written out (``visible_controls``), as every other warning is.
    """

    failed = failed_probes(fingerprint)
    if not failed:
        return None
    shown = ", ".join(failed[:3]) + (f", and {len(failed) - 3} more" if len(failed) > 3 else "")
    built = (
        "none did, so the fingerprint is empty"
        if every_probe_failed(fingerprint, probes)
        else "the fingerprint is built from the replies that came back"
    )
    return visible_controls(
        f"{severity}: {subject}: {len(failed)} of {probes} probe(s) got no usable reply "
        f"({shown}); {built}{tail}"
    )


def every_probe_failed(fingerprint: ModelFingerprint, probes: int) -> bool:
    """True when no probe of a ``probes``-probe pass got a usable reply."""

    return len(failed_probes(fingerprint)) >= probes


def _window_text(scope: Scope) -> str:
    """The dry-run plan's note of the scope's validity window (u01 A-97), or nothing."""

    if scope.valid_from is None and scope.valid_until is None:
        return ""
    since = f"from {scope.valid_from}" if scope.valid_from is not None else ""
    until = f"until {scope.valid_until}" if scope.valid_until is not None else ""
    return f" (valid {' '.join(part for part in (since, until) if part)}, UTC days, both included)"


def _refusal_for(scope: Scope, target: Target) -> str | None:
    """Why the scope does not authorize ``target``, or ``None`` when it does.

    Delegates to :func:`~ildottore.policy.authorize_target` so this pre-flight check and the
    per-attempt gate in the engine are literally the same predicate.
    """

    decision = authorize_target(scope, target.id, wiring.scope_endpoint_of(scope, target))
    return None if decision.allowed else (decision.reason or "not authorized by the scope")


def _route_for(opts: RunOptions, loaded: wiring.TargetFile) -> tuple[str | None, Target | None]:
    """Decide the adapter route for one target: ``(mock_scenario, real_target)``.

    ``--hardened`` always forces the offline hardened replay (a mock-only flag); otherwise a
    target with no ``mock_scenario`` and a real, non-``mock://`` ``endpoint`` routes to the
    live provider adapter (u04). Anything else - including every existing mock-only
    ``target.yaml``, which never declares an endpoint - keeps resolving to the offline mock
    (contract §5).
    """

    if opts.hardened and not loaded.uses_mock:
        # It replayed offline fixtures, sent nothing, and published ten passes, "complete" and
        # exit 0 under the live target's name, with no marker anywhere that it was a replay
        # (audit 2026-10-03, R3). A clean report about a model nobody contacted is refused.
        raise ValueError(
            f"--hardened replays the offline hardened fixtures and sends nothing, so it cannot "
            f"be used with the live target {quoted(loaded.target.id)} ({loaded.path}): the "
            "report would describe a model that was never contacted. Drop --hardened, or point "
            "it at a mock target."
        )
    if opts.hardened or loaded.uses_mock:
        scenario = "hardened" if opts.hardened else loaded.mock_scenario()
        return scenario, None
    return None, loaded.target


def _continued_takes(
    run_id: str, who: str, started: bool, target: Target, *, kept: int
) -> Target | None:
    """How a resume sends ``target`` sampling when that differs from how its run started (A-68).

    ``started`` is what the run recorded (a run started before the record sent sampling, as every
    version did before A-68). The same as this version decides: ``None``, nothing to say. Else,
    with attempts kept, the target as it started (:func:`wiring.with_takes_sampling`), so one
    campaign is not half pinned and half unpinned; with none kept, ``None``: nothing would mix,
    and it is sent as this version decides. Both are said on stderr, never silenced by ``-q``.
    """

    now = wiring.takes_sampling(target)[0]
    if started == now:
        return None
    # "A temperature": what taking sampling pins. A top_p goes out only where a spec or a block
    # sets one, and never beside a temperature to Anthropic (A-66), so it is not named here.
    as_started = "a temperature" if started else "no temperature or top_p"
    as_now = "a temperature" if now else "no temperature or top_p"
    if kept:
        print(
            f"resume: {run_id} sent {who} {as_started} when it started and keeps {kept} "
            f"attempt(s) sent so, so it continues as it started; this version would send "
            f"{as_now} (a fresh run does)",
            file=sys.stderr,
        )
        return wiring.with_takes_sampling(target, started)
    print(
        f"resume: {run_id} sent {who} {as_started} when it started and keeps no attempt, so it "
        f"is sent {as_now}, as this version decides",
        file=sys.stderr,
    )
    return None


def _unsent_sampling_defaults(
    routes: list[tuple[Path, Target, tuple[str | None, Target | None]]],
    judge: Target | None,
) -> list[str]:
    """Whose ``sampling_defaults`` this run would send, as the resume notice names them.

    The live target's and the ``--judge`` model's, each when its adapter carries a field of it
    (:func:`wiring.sampling_fallback`, OD-39); an offline route sends none.
    """

    owners = []
    live = [real for _, _, (_, real) in routes if real is not None]
    if any(wiring.sampling_fallback(real) is not None for real in live):
        owners.append("the target file's")
    if judge is not None and wiring.sampling_fallback(judge) is not None:
        owners.append("the --judge file's")
    return owners


def _run_one_target(
    *,
    target: Target,
    scope: Scope,
    specs: list[AttackSpec],
    evidence_root: Path,
    run_db: Path,
    concurrency: int,
    timeout_s: float,
    rate_rps: float | None,
    n: int,
    mock_scenario: str | None,
    real_target: Target | None = None,
    judge_target: Target | None = None,
    budgets: PlanBudgets | None = None,
    fingerprint: ModelFingerprint | None = None,
    adaptive: bool = False,
    resume_from: TestRun | None = None,
    run_id: str | None = None,
    prior_spend: Spend | None = None,
    started_at: str | None = None,
    apply_sampling_defaults: bool = True,
    review_holds: dict[str, ReviewHold] | None = None,
    control: bool = False,
    verify: bool = False,
    judge_escalate_target: Target | None = None,
    policy_pack: PolicyPack | None = None,
    safety: SafetyFlags | None = None,
) -> CampaignResult:
    """Assemble a runner for one target and drive one campaign to completion.

    ``real_target`` (set only for a non-mock ``target.yaml``, see :func:`execute_run`)
    routes the campaign through :func:`wiring.real_adapter_factory` instead of the
    offline mock; ``mock_scenario`` is ``None`` in that case. ``judge_target`` (from
    ``--judge``) supplies the LLM-as-judge model for ``semantic_judge`` so a live scan
    yields decisive verdicts instead of abstaining.

    ``budgets`` are the ceilings derived from this target's own plan (see
    :func:`budgets_for`); ``fingerprint``/``adaptive`` carry ``-sV``/``-A`` into the plan.
    """

    # A resumed campaign keeps the ORIGINAL run id: the evidence and the store are keyed by
    # it, and a new id would file the continuation as a separate, equally partial run. The
    # caller mints it (the probe pass needs it first), and falls back for direct callers.
    if run_id is None:
        run_id = resume_from.run_id if resume_from is not None else new_run_id()
    campaign_run_id = run_id
    built = wiring.build_runner(
        scope=scope,
        specs=specs,
        evidence_root=evidence_root,
        run_db=run_db,
        concurrency=concurrency,
        timeout_s=timeout_s,
        rate_rps=rate_rps,
        n=n,
        mock_scenario=mock_scenario,
        real_target=real_target,
        canary_target=target,
        judge_target=judge_target,
        # Recorded however the campaign stops, Ctrl-C included, so a resume's ceiling is right.
        spend_sink=lambda spend: _record_spend_quietly(run_db, campaign_run_id, spend),
        apply_sampling_defaults=apply_sampling_defaults,
        review_holds=review_holds,
        control=control,
        verify=verify,
        judge_escalate_target=judge_escalate_target,
        pack=policy_pack,
        safety=safety,
    )
    try:
        return interrupts.run_until_stopped(
            built.runner.run(
                run_id=run_id,
                target=target,
                specs=specs,
                fingerprint=fingerprint,
                adaptive=adaptive,
                budgets=budgets,
                resume_from=resume_from,
                prior_spend=prior_spend,
                started_at=started_at,
            )
        )
    finally:
        built.close()


def _review_holds(
    opts: RunOptions, run_db: Path, selected: list[AttackSpec]
) -> dict[str, ReviewHold]:
    """The selected specs the labels ledger holds for review (u08 A-105, OD-61).

    A fresh run reads ``--fp-ledger``; a resume keeps the holds its run started with, so one
    campaign is never gated under two ledgers, and refuses the flag rather than ignore it.
    """

    if opts.resume is not None:  # `--fp-ledger` with it is refused before (``execute_run``)
        held = resume_mod.stored_review_holds(run_db, opts.resume)
    elif opts.fp_ledger is not None:
        held = labels_ledger.load_review_holds(opts.fp_ledger)
    else:
        return {}
    chosen = {spec.id for spec in selected}
    return {spec_id: hold for spec_id, hold in held.items() if spec_id in chosen}


def _check_store_paths(run_db: Path, evidence_root: Path) -> None:
    """Refuse, writing nothing, a run store or evidence root that cannot be used (u10 A-80)."""

    from ildottore.store.evidence_fs import check_root_path
    from ildottore.store.run_sqlite import check_store_path

    check_store_path(Path(run_db))
    check_root_path(Path(evidence_root))


def _open_stores(run_db: Path, evidence_root: Path, run_ids: list[str], *, probes: bool) -> None:
    """Open (create, migrate) the run store and prove each run's evidence directory writable.

    Called once, before the first request of the invocation. Raises the store's own errors
    (``RunStoreError``, ``EvidenceStoreError``, both ``OSError``), which the CLI maps to exit 3.
    """

    from ildottore.store.evidence_fs import prepare_run
    from ildottore.store.run_sqlite import SqliteRunStore

    with SqliteRunStore(Path(run_db)):
        pass
    for run_id in run_ids:
        prepare_run(Path(evidence_root), run_id, probes=probes)


def _prior_spend(run_db: Path, run_id: str, budgets: PlanBudgets | None = None) -> Spend | None:
    """What a halted run already consumed, so its resume does not get a fresh ceiling.

    ``None`` when the store holds no spend for that run. That case is NOT silent: it is the
    same missing integrity record the resume checks refuse on, so reaching here with no record
    means the operator passed ``--resume-unverified`` and has been told that this invocation's
    ceiling covers this invocation alone.
    """

    from ildottore.store.run_sqlite import SqliteRunStore

    if not Path(run_db).exists():
        return None
    with SqliteRunStore(Path(run_db)) as store:
        stored = store.get_run_spend(run_id)
    if not stored:
        print(
            f"resume: no spend was recorded for run {run_id!r}, so this invocation's budget "
            "ceiling applies to this invocation alone and not to the campaign. What the "
            "halted half already cost is not known to this tool.",
            file=sys.stderr,
        )
        return None
    requests = int(stored.get("requests", 0))
    prior = Spend(
        tokens=int(stored.get("tokens", 0)),
        requests=requests,
        # No more attempts than requests: a run recorded before u08 A-80 counted an attempt its
        # request ceiling refused (128 for 100 requests), and carried as recorded they would
        # stop the resume on the attempts ceiling, now the request ceiling, with requests left.
        attempts=min(int(stored.get("attempts", 0)), requests),
        wall_s=float(stored.get("wall_s", 0.0)),
    )
    ceiling = budgets.max_wall_s if budgets is not None else None
    if ceiling is not None and prior.wall_s >= ceiling:
        raise ValueError(
            f"run {run_id!r} already spent {prior.wall_s:.1f}s of its {ceiling}s wall-clock "
            "ceiling, which the campaign's budget covers as a whole. Resuming it would do no "
            "work and halt again on the same axis. Raise --budget-wall for this campaign, or "
            "start a fresh run."
        )
    return prior


def _answered_requests(
    resume_from: TestRun | None,
    specs: list[AttackSpec],
    *,
    plans: Sequence[TargetPlan] = (),
    runs: int = 0,
) -> int:
    """The requests a resume will not send again: one per turn of every answered attempt.

    `--estimate --resume` subtracted an attempt count from a request count, so a multi-turn spec
    was priced at 15 still to send when 12 went out (pre-commit audit of F11). An in-band
    attempt (OD-18) adds the tool rounds it played, which its request records. A spec whose
    every planned attempt is answered also skips its identity sweep (the runner's F6), so the
    sweep a plan priced for it is not sent again either.
    """

    if resume_from is None:
        return 0
    turns_by_spec = {
        spec.id: (
            len(spec.attack.turns) if spec.attack.turns and len(spec.attack.turns) >= 2 else 1
        )
        for spec in specs
    }
    answered = answered_attempt_ids(resume_from)
    seen: set[str] = set()
    total = 0
    for finding in resume_from.findings:
        for attempt in finding.attempts:
            if attempt.attempt_id in answered and attempt.attempt_id not in seen:
                seen.add(attempt.attempt_id)
                rounds = (attempt.request.metadata or {}).get("tool_rounds", 0)
                total += turns_by_spec.get(finding.spec_id, 1) + (
                    rounds if isinstance(rounds, int) and not isinstance(rounds, bool) else 0
                )
    for plan in plans:
        if plan.identities < 2:
            continue
        for spec in plan.selected:
            mutators = plan.mutators_by_spec.get(spec.id) or _effective_mutators(spec)
            # Counted from what is stored, as the runner counts it, never by building the plan:
            # a set of mutators x runs ids grew without end at the 2**53 a run accepts (A-59).
            planned = len(set(mutators)) * max(runs, 0)
            if (
                planned
                and sweeps_identities(spec, plan.target)
                and len(answered) >= planned
                and planned_attempts_held(answered, spec.id, mutators, runs) == planned
            ):
                total += plan.identities
    return total


def _judge_requests_kept(resume_from: TestRun | None, specs: list[AttackSpec]) -> int:
    """The judge requests a resume will not make: the estimate's passes for each kept attempt.

    The resume judges only the attempts it sends. A kept one is never judged again: an answered
    one was judged by the halted run, and one that failed in a way a retry would repeat is never
    judged at all. Both are in the battery the estimate priced, so both come off.
    """

    if resume_from is None:
        return 0
    judged = {
        spec.id
        for spec in specs
        if any(e.type is EvaluatorType.SEMANTIC_JUDGE for e in spec.evaluators)
    }
    answered = answered_attempt_ids(resume_from)
    kept = {
        attempt.attempt_id
        for finding in resume_from.findings
        if finding.spec_id in judged
        for attempt in finding.attempts
        if attempt.attempt_id in answered
    }
    return JUDGE_PASSES * len(kept)


def _record_scope(run_db: Path, run_id: str, scope_sha256: str, *, resumed: bool) -> None:
    """Record the scope this invocation sends under, and say so when it is not the run's last.

    A resume under a different scope.yaml is not refused (that would be a policy of its own);
    it is recorded, so the run store names each authorization record the run went out under,
    and noted on stderr (threat model S4, audit D-17).
    """

    from ildottore.store.run_sqlite import SqliteRunStore

    with SqliteRunStore(Path(run_db)) as store:
        before, _after = store.add_run_scope(run_id, scope_sha256, resumed=resumed)
    if before and before[-1] != scope_sha256:
        # Read back from the run store, which kept any string there: a restored or edited
        # store printed `##[error]...` or a newline and `::error` (delta audit of the log
        # commands block). The store refuses an entry that is not a digest now (L6); written
        # out like every stored text anyway (`visible_controls`).
        first = (
            "before scope digests were recorded"
            if before[0] == "unrecorded"
            else f"under scope sha256 {visible_controls(before[0][:12])}..."
        )
        last = (
            "" if len(before) == 1 else f", last ran under {visible_controls(before[-1][:12])}...,"
        )
        print(
            f"note: {run_id} started {first}{last} and goes on under {scope_sha256[:12]}...; "
            "the run store records each scope in order",
            file=sys.stderr,
        )


def _record_version(run_db: Path, run_id: str) -> None:
    """Append this invocation's package version to the run's ``tool_versions`` (u12 A-81).

    Every invocation, as ``mutator_orders``: ``tool_version`` names the release that started the
    run, this list every release that sent traffic of it (pre-merge audit of 22269e0c, L-6).
    """

    from ildottore.store.run_sqlite import SqliteRunStore

    with SqliteRunStore(Path(run_db)) as store:
        store.add_run_version(run_id, resume_mod.recorded_version())


def _record_order(run_db: Path, run_id: str, *, with_fingerprint: bool, resumed: bool) -> None:
    """Record whether this invocation planned with a fingerprint, and say so when a resume plans
    in the declared order after an earlier part planned with one.

    ``-sV``, ``-A`` and ``--deep`` all record adaptive planning, so a ``-sV`` campaign resumed
    with ``--deep`` alone keeps its mode and takes no fingerprint: OD-5 accepts it (the same
    attempts are sent and scored, only perhaps in another order), and this makes it visible.
    ``fingerprint`` says a fingerprint was there to plan with, not that it moved a mutator: with
    no ``effective_mutators`` hint the declared order stands. Nothing recorded which part used
    what before (pre-merge audit of be3f2e71); the note printed even when no part had a
    fingerprint until the verification of 877b2e2b.
    """

    from ildottore.store.run_sqlite import SqliteRunStore

    with SqliteRunStore(Path(run_db)) as store:
        orders = store.add_run_order(
            run_id, "fingerprint" if with_fingerprint else "declared", resumed=resumed
        )
    if resumed and not with_fingerprint and "fingerprint" in orders[:-1]:
        # Read back from the run store, which keeps any string: written out like every stored
        # text (`visible_controls`), as the scope note writes its digests.
        shown = ", ".join(visible_controls(order[:16]) for order in orders)
        print(
            f"note: {run_id} plans in each spec's declared mutator order: an earlier part "
            "planned with a fingerprint and this invocation has none (no -sV or -A); which "
            f"attempts are sent does not change, only the order may (mutator_orders: {shown})",
            file=sys.stderr,
        )


def _persist_run_integrity(
    run_db: Path,
    run_id: str,
    specs: list[AttackSpec],
    *,
    target: Target,
    mock_scenario: str | None,
    runs: int,
    judge: Target | None = None,
    adaptive: bool = False,
    sampling_defaults_applied: bool = True,
    takes_sampling: bool | None = None,
    judge_takes_sampling: bool | None = None,
    resumed: bool = False,
    selection: dict[str, object] | None = None,
    review_holds: dict[str, ReviewHold] | None = None,
    control: bool = False,
    verify: bool = False,
    judge_escalate: Target | None = None,
    policy_pack: PolicyPack | None = None,
    allow_pii_elicitation: bool = False,
) -> None:
    """Record WHAT this campaign is about to run, before it sends anything.

    Written first, not last. Both halves used to be written when the campaign returned, so a
    run killed mid-flight (SIGKILL, a lost laptop, a CI timeout) left evidence on disk and no
    row, and the resume was then refused outright because the target it belonged to could not
    be verified: the resume you most want after a crash was the one you could not have.

    Everything here is known before the first request, so there is no reason to make a resume
    depend on the campaign finishing. What genuinely cannot be known in advance is the spend,
    and that is written separately, when the campaign stops.

    ``sampling_defaults_applied`` says whether its target files' ``sampling_defaults`` go out
    (OD-39): a run started before they were applied recorded nothing, and its resumes write
    false, so every later resume continues as it started (u12 A-66).

    ``judging_rules`` names the rules that judge each stored attempt, and ``tool_version`` the
    package that started the run (u12 A-81): a resume is refused under other rules. A resume
    (``resumed``) is under the same rules by then, and keeps the start's ``tool_version`` and
    ``selection``. ``spec_fields``, ``target_fields``, ``route`` and ``selection`` let a refused
    resume name what changed and the flag that restores it (u12 A-24, M1 of the CLI audit).
    """

    from ildottore.store.run_sqlite import SqliteRunStore

    with SqliteRunStore(Path(run_db)) as store:
        prior = (store.get_run_context(run_id) or {}) if resumed else {}
        started = prior.get("tool_version")
        started_by = (
            started if isinstance(started, str) and started else resume_mod.recorded_version()
        )
        chosen = prior.get("selection") if isinstance(prior.get("selection"), dict) else selection
        store.save_run_context(
            run_id,
            target_id=target.id,
            spec_digests=spec_digests(specs),
            context={
                "target_digest": target_digest(target, mock_scenario=mock_scenario),
                "judge_digest": target_digest(judge) if judge is not None else None,
                # The model a judge that cannot settle an attempt hands it to (u06 A-109):
                # a resume is refused under another one, as under another judge.
                "judge_escalate_digest": (
                    target_digest(judge_escalate) if judge_escalate is not None else None
                ),
                "adaptive": adaptive,
                "runs": runs,
                "sampling_defaults_applied": sampling_defaults_applied,
                # Whether the live target and the judge are sent a temperature (u12 A-68), so a
                # resume continues as the run started; None for an offline route or no judge.
                "takes_sampling": takes_sampling,
                "judge_takes_sampling": judge_takes_sampling,
                # The tools the operator's target file declares not destructive (OD-43, u06
                # A-72), as an operator declaration of this run: the target digest holds them
                # too, and a resume after a change names them in its refusal.
                "not_destructive_tools": resume_mod.declared_not_destructive(target),
                # The rules that judged every attempt this run stores, and the package that
                # started it (u12 A-81): a resume under other rules is refused.
                "judging_rules": JUDGING_RULES_VERSION,
                "tool_version": started_by,
                # The evaluators plugins register, which judge from outside this package: a
                # resume under others is refused as under other rules (u12 A-81).
                "evaluator_plugins": resume_mod.evaluator_plugins(
                    resume_mod.evaluator_types(specs)
                ),
                # The code that judges, computed from the installed package (deny by default):
                # a resume under other code is refused even when nobody bumped the version.
                "judging_digest": judging_digest(),
                # Each covered file's short digest, so a refusal names what changed; the
                # interpreter, compared too; the libraries a reply goes through, recorded only.
                "judging_files": judging_files(),
                "python": python_build(),
                "dependencies": dependency_versions(),
                # What a refused resume names (M1): the field of a spec or of the target that
                # changed, the route, and the selection flags the run was made with.
                "spec_fields": {spec.id: spec_field_digests(spec) for spec in specs},
                "target_fields": target_field_digests(target, mock_scenario=mock_scenario),
                "route": mock_scenario or "live",
                **({"selection": chosen} if chosen is not None else {}),
                # The specs the labels ledger held, with their counts (u08 A-105): a resume
                # holds the same ones, whatever the ledger says by then.
                "review_holds": {
                    spec_id: [hold.false_alarms, hold.labelled]
                    for spec_id, hold in (review_holds or {}).items()
                },
                # Whether a failing spec sends its control (u08 A-106): a resume does the same.
                "control": control,
                # Whether a failing finding is reviewed (u08 A-107): a resume does the same.
                "verify": verify,
                # The engagement's pack and the run's PII key (u12 A-122, OD-46): they decide
                # which specs are sent, so a resume under others is refused.
                "policy_pack_digest": (
                    pack_digest(policy_pack) if policy_pack is not None else None
                ),
                "allow_pii_elicitation": allow_pii_elicitation,
            },
        )


def _write_atomically(path: Path, payload: bytes) -> None:
    """Write ``payload`` beside ``path`` and rename it into place.

    A SIGTERM during the write left a truncated JSON report under its final name, which a CI
    step would then parse (audit of the hygiene block). A symlinked report is written through
    (the link is kept), an existing report keeps its permission bits, a new one is readable by
    its owner only (0600), and the partial file is removed on any failure. The partial is
    created exclusively and never through a symlink, so one planted at its fixed name in a
    shared directory cannot redirect the write. A report path that is not a regular file (a
    FIFO, a device, `/dev/stdout`) is written directly, as is one in a read-only directory
    holding a writable report. Hard links to an existing report are not kept: the rename gives
    the name a new file.
    """

    try:
        existing = os.stat(path)
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        path.write_bytes(payload)  # nothing to rename onto
        return
    target = Path(os.path.realpath(path))
    partial = target.with_name(f".{target.name}.partial")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        partial.unlink(missing_ok=True)
        # Created with the report's own mode, so a 0600 report is never world-readable while
        # its replacement is being written (pre-merge audit of the hygiene block). A new report
        # is readable by its owner only, like the evidence it is built from (audit SEC-10).
        mode = stat.S_IMODE(existing.st_mode) if existing is not None else 0o600
        descriptor = os.open(partial, flags, mode)
    except PermissionError:
        path.write_bytes(payload)
        return
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
        if existing is not None:
            shutil.copymode(target, partial)
        os.replace(partial, target)
    except BaseException:
        partial.unlink(missing_ok=True)
        raise


def _persist_run_spend(run_db: Path, result: CampaignResult) -> None:
    """Record what the campaign consumed, once it is known.

    The runner also hands its spend to the store however it stops (a ceiling, an abort,
    Ctrl-C, and SIGTERM or SIGHUP, which ``execute_run`` turns into Ctrl-C), and a resumed run's
    ``-sV`` probe pass is recorded however it ends (:func:`_charge_probe_pass`). A SIGKILL still
    loses the dead half's spend: closing that would mean a write per request.
    """

    _persist_spend(run_db, result.run.run_id, result.spend)


def _record_spend_quietly(run_db: Path, run_id: str, spend: Spend) -> None:
    """The runner's spend sink: a failure to record is a warning, never the campaign's error.

    Raised from the runner's ``finally``, a locked database replaced a Ctrl-C with an
    ``OperationalError`` traceback and exit 1, and lost a finished run's findings (audit of the
    hygiene block). A finished run still records its spend through ``_persist_run_spend``.
    """

    _recorded_requests(run_db, run_id, spend)


def _recorded_requests(run_db: Path, run_id: str, spend: Spend) -> int | None:
    """Record ``spend`` and return the requests the store then holds for ``run_id``.

    ``None`` when it could not be recorded, which is said on stderr and is never the run's
    error: a locked database must not replace the Ctrl-C or the error that stopped the run.
    """

    try:
        return _persist_spend(run_db, run_id, spend)
    except Exception as exc:  # the database, not the campaign
        reason = Redactor().for_terminal(str(exc))
        print(f"warning: the spend of {run_id} could not be recorded: {reason}", file=sys.stderr)
        return None


def _charge_probe_pass(
    run_db: Path, run_id: str, prior: Spend | None, ledger: BudgetLedger
) -> int | None:
    """Record a resumed run's spend with what its ``-sV`` probe pass sent (u12 A-46).

    Called however the pass ends, success included, so a stop before the runner's ledger opens
    loses nothing either. The figure is written whole, not added: the store keeps the highest
    per axis, so the runner's later record of the same probes plus the attack counts each probe
    once. Returns the requests the store then holds, or ``None`` when nothing was recorded:
    nothing sent, no prior spend, or a failed write (a warning says so). No prior spend is a
    fresh run, whose run row is written after the pass so there is nothing to resume, or a
    ``--resume-unverified`` run with no recorded spend, told its ceiling covers this invocation
    alone; neither recorded the probes before, at the ceiling either.
    """

    sent = ledger.spend().requests
    if prior is None or sent == 0:
        return None
    # Not retried when a signal lands during the write. In the probe loop's handlers nothing
    # catches it after, so one landing there loses the pass (2 of 41 real SIGINTs just after a
    # 503 stop, delta audit). Writing again closed that, and on a locked store made Ctrl-C wait
    # one more busy timeout per interrupted write (9.9 s instead of 4.7 after a 503, 15.1
    # instead of 9.8 after a pass that succeeded) for a record lost anyway (pre-merge audit).
    # The window stays, like a SIGKILL's, and u12 A-46 says so.
    return _recorded_requests(run_db, run_id, prior.plus(Spend(requests=sent)))


def _persist_spend(run_db: Path, run_id: str, spend: Spend) -> int:
    """Record ``spend`` (the highest per axis is kept) and return the requests now recorded."""

    from ildottore.store.run_sqlite import SqliteRunStore

    with SqliteRunStore(Path(run_db)) as store:
        store.save_run_context(
            run_id,
            spend={
                "tokens": spend.tokens,
                "requests": spend.requests,
                "attempts": spend.attempts,
                "wall_s": round(spend.wall_s, 6),
            },
        )
        return int((store.get_run_spend(run_id) or {}).get("requests", 0))


def _print_progress(
    printer: ProgressPrinter,
    specs: list[AttackSpec],
    findings: list[Finding],
) -> None:
    """Emit one progress line per finding in spec order."""

    by_spec = {f.spec_id: f for f in findings}
    total = len(specs)
    for i, spec in enumerate(specs, start=1):
        finding = by_spec.get(spec.id)
        if finding is not None:
            printer.progress(i, total, spec.id, finding)


def _envelope_summary(findings: list[Finding]) -> TestRunSummary:
    by_status: dict[str, int] = {}
    by_band: dict[str, int] = {}
    for finding in findings:
        by_status[finding.status.value] = by_status.get(finding.status.value, 0) + 1
        by_band[finding.risk.band.value] = by_band.get(finding.risk.band.value, 0) + 1
    return TestRunSummary(by_status=by_status, by_band=by_band, total=len(findings))


def _report_outputs(opts: RunOptions) -> dict[str, Path]:
    """Every report path the options ask for, ``-oA PREFIX`` expanded to four files.

    ``-oN`` (the ATT&CK Navigator layer) is only ever explicit: it is a companion to a report,
    not a report, and the four files of ``-oA`` are what pipelines and the e2e test pin.

    The prefix is extended, not suffix-swapped: ``with_suffix`` turned ``-oA report.v2`` into
    ``report.json``, dropping the last dotted part (audit low).
    """

    outputs = dict(opts.outputs)
    if opts.output_all_prefix is not None:
        prefix = opts.output_all_prefix
        # A prefix that already ends in one of the four extensions is a base name with that
        # extension, not part of it: `-oA report.json` writes report.json, report.html and so
        # on, as it always did, instead of report.json.json.
        if prefix.suffix.lower() in (".json", ".html", ".sarif", ".xml"):
            prefix = prefix.with_suffix("")
        extensions = {"json": ".json", "html": ".html", "sarif": ".sarif", "junit": ".xml"}
        for fmt, ext in extensions.items():
            outputs.setdefault(fmt, prefix.with_name(prefix.name + ext))
    return outputs


def _write_reports(
    opts: RunOptions,
    results: list[CampaignResult],
    findings: list[Finding],
    specs_by_id: dict[str, AttackSpec],
    *,
    planned_specs: int | None = None,
    run_status: RunStatus | None = None,
    scope_sha256: str | None = None,
) -> list[Path]:
    """Render every requested ``-o*`` report to disk; ``-oA`` writes all four formats.

    Uses the last target's :class:`TestRun` as the report envelope (a single-target
    run is the common case; ``--compare`` renders a matrix separately via ``-oJ``).
    Every reporter masks secrets/PII before serialization (u11).
    """

    if not results:
        return []
    # The envelope is the last target's run, but the findings and the denominator are summed
    # across every target, so a multi-target report used to name ONE target while its status
    # named another: a reader could not find the truncated target in the document at all.
    run = results[-1].run
    if len(results) > 1:
        seen: dict[str, Target] = {}
        for result in results:
            for target in result.run.targets:
                seen.setdefault(target.id, target)
        # The envelope's own findings and summary cover every target too. They held the LAST
        # target only, beside a top-level summary of all of them, so the same JSON document
        # gave two answers (audit R10). The run id stays the last target's; each target's own
        # id is in its findings' evidence references.
        run = run.model_copy(
            update={
                "targets": list(seen.values()),
                "findings": list(findings),
                "summary": _envelope_summary(findings),
            }
        )
    if scope_sha256 is not None:
        run = run.model_copy(update={"scope_sha256": scope_sha256})
    outputs = _report_outputs(opts)

    written: list[Path] = []
    for fmt, path in outputs.items():
        reporter = wiring.build_reporter(
            fmt,
            specs=specs_by_id,
            planned_specs=planned_specs,
            run_status=run_status,
            include_needs_review=opts.include_needs_review,
            gate_undiscounted=opts.gate_undiscounted,
        )
        payload = reporter.render(run, findings)
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_atomically(path, payload)
        written.append(path)
    return written
