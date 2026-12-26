"""What a GGUF Radar report says of a model file, as evidence (u12 A-148, ADR-0033).

GGUF Radar (https://github.com/Root0ne/gguf-radar, MIT) reads model files on disk or on Hugging
Face without running them. The operator runs it; this module reads the JSON report it wrote and
nothing else: it starts no process, opens no connection and never opens the model.

The report is untrusted twice over: anyone may have edited it, and most of its text was copied
from a model file that may be hostile. So it is read under a byte cap, parsed strictly (an
unknown field, value or tool version is refused, never skipped), checked against itself (a verdict
milder than the evidence beside it is refused), and every text that leaves here is masked by the
redactor, has its control characters written out, is cut to a length, and names no local folder.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ildottore.redactor import Redactor, visible_controls
from ildottore.shared.files import read_bytes_capped
from ildottore.shared.nesting import MAX_DEPTH, text_depth
from ildottore.shared.wellformed import well_formed_json

__all__ = [
    "MAX_REPORT_BYTES",
    "SUPPORTED_VERSIONS",
    "ArtifactEvidence",
    "GgufRadarImport",
    "Observation",
    "Verdict",
    "load_report",
]

#: The most of a report that is read. A file of the reports in ``tests/fixtures/gguf-radar`` takes
#: about 1.2 KB, so this holds some thousands of files; a larger scan is split by its operator.
MAX_REPORT_BYTES: Final = 4 * 1024 * 1024

#: The GGUF Radar versions whose report this build reads. The report carries no schema version of
#: its own, so the tool's version stands for it: another version may mean something else by the
#: same field, and is refused until its report has been read against its source.
SUPPORTED_VERSIONS: Final = frozenset({"0.2.8"})

#: The longest text kept from the report, and how much of one is given to the redactor first (it
#: masks before the cut, so a credential across the cut is not left in two readable halves).
MAX_TEXT: Final = 400
_MAX_REDACTED: Final = 16 * MAX_TEXT

Verdict = Literal["CLEAN", "INCOMPLETE", "ERROR", "SUSPICIOUS", "MALICIOUS"]

#: GGUF Radar's own order, in which a target takes the worst verdict of its files.
_RANK: Final[dict[Verdict, int]] = {
    "CLEAN": 0,
    "INCOMPLETE": 1,
    "ERROR": 2,
    "SUSPICIOUS": 3,
    "MALICIOUS": 4,
}

_Count = Field(ge=0)


# --- the report, as version 0.2.8 writes it ------------------------------------------------


class _Wire(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)


class _NotChecked(_Wire):
    part: Literal["weights", "padding", "end_of_file"]
    status: Literal["not_checked", "partly_checked"]
    reason: str


class _TemplateFinding(_Wire):
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    category: str = Field(pattern=r"^[a-z][a-z0-9_]{0,79}$")
    description: str
    snippet: str
    template_key: str
    trigger_literals: list[str]
    absent_literals: list[str]
    branch_text: str
    known_template: str
    count: int = Field(ge=1)


class _VocabFinding(_Wire):
    kind: Literal["merge"]
    id: int
    text: str
    rule: str


class _File(_Wire):
    target: str
    source_type: Literal["local", "local_template", "hf_gguf", "hf_template"]
    verdict: Verdict
    file_size: int | None = _Count
    bytes_inspected: int = _Count
    gguf_version: int | None
    architecture: str
    alignment: int | None
    expected_eof: int | None
    overlay_bytes: int = _Count
    overlay_magic: list[str]
    overlay_entropy: float
    slack_nonzero_bytes: int = _Count
    not_checked: list[_NotChecked]
    zero_scale_data_blocks: int = _Count
    zero_scale_uncompared_blocks: int = _Count
    flat_quantizer_consistent_blocks: int = _Count
    partly_unused_data_blocks: int = _Count
    dead_block_payloads: int = _Count
    zero_scale_content: list[str]
    #: Per-tensor counts, typed ``dict[str, Any]`` upstream: read, never carried over.
    zero_scale_tensors: list[dict[str, Any]]
    neg_zero_scales: int = _Count
    duplicate_keys: list[str]
    anomalies: list[str]
    template_risk_score: int = Field(ge=0, le=100)
    template_sha256: str = Field(pattern=r"^(?:[0-9a-f]{64})?$")
    template_key: str
    template_findings: list[_TemplateFinding]
    vocab_findings: list[_VocabFinding]
    error: str | None


class _Target(_Wire):
    target: str
    repo_id: str | None
    verdict: Verdict
    files: list[_File]
    files_not_scanned: list[str]
    error: str | None
    note: str | None


class _Report(_Wire):
    tool: Literal["gguf-radar"]
    version: str
    authenticated: bool
    targets_scanned: int
    results: list[_Target] = Field(min_length=1)


# --- the evidence --------------------------------------------------------------------------


@dataclass(frozen=True)
class Observation:
    """One thing the scanner reported, in words made safe to print. ``excerpt`` is model text."""

    where: Literal["chat_template", "file_structure"]
    category: str
    severity: str | None
    description: str
    excerpt: str = ""
    template_key: str = ""
    count: int = 1


@dataclass(frozen=True)
class ArtifactEvidence:
    """What the report says of one file, or of a target no file of which was read."""

    name: str
    origin: Literal["local", "huggingface"]
    verdict: Verdict
    observations: tuple[Observation, ...] = ()
    #: The parts nobody reviewed, in words. Never empty when the verdict is ``INCOMPLETE``.
    not_reviewed: tuple[str, ...] = ()
    error: str | None = None
    file_size: int | None = None
    gguf_version: int | None = None
    architecture: str = ""
    template_sha256: str = ""
    #: Declared by the operator, compared with nothing: the report carries no digest of the model.
    model_sha256: str | None = None

    @property
    def flagged(self) -> bool:
        return self.verdict in ("SUSPICIOUS", "MALICIOUS")

    @property
    def fully_reviewed(self) -> bool:
        """Whether the scanner read all of it; a flagged file can have unread parts too."""

        return self.verdict not in ("INCOMPLETE", "ERROR") and not self.not_reviewed


@dataclass(frozen=True)
class GgufRadarImport:
    """One report read whole: which one it was, and the evidence it holds."""

    scanner_version: str
    report_name: str
    report_sha256: str
    report_bytes: int
    artifacts: tuple[ArtifactEvidence, ...]


def load_report(path: Path, *, model_sha256: str | None = None) -> GgufRadarImport:
    """Read the report at ``path``. Raises ``OSError`` or ``ValueError`` on anything unexpected.

    ``model_sha256`` is the operator's word for the digest of the one file the report covers.
    """

    raw = read_bytes_capped(path, cap=MAX_REPORT_BYTES)
    try:
        report = _parsed(raw)
        artifacts = _told_apart([_artifacts(target) for target in report.results])
        if model_sha256 is not None:
            artifacts = [_with_model_digest(artifacts, model_sha256)]
    except ValueError as exc:
        raise ValueError(f"cannot import {path}: {exc}") from None
    return GgufRadarImport(
        scanner_version=report.version,
        report_name=_name(path.name),
        report_sha256=hashlib.sha256(raw).hexdigest(),
        report_bytes=len(raw),
        artifacts=tuple(artifacts),
    )


def _told_apart(results: list[list[ArtifactEvidence]]) -> list[ArtifactEvidence]:
    """Every artifact in one list; a name used twice says which result of the report it is.

    The folders are gone from the names, so ``a/model.gguf`` and ``b/model.gguf`` read the same.
    """

    uses = Counter(artifact.name for result in results for artifact in result)
    return [
        artifact
        if uses[artifact.name] == 1
        else replace(artifact, name=f"{artifact.name} (result {number} of the report)")
        for number, result in enumerate(results, start=1)
        for artifact in result
    ]


def _with_model_digest(artifacts: list[ArtifactEvidence], digest: str) -> ArtifactEvidence:
    if re.fullmatch(r"[0-9a-fA-F]{64}", digest) is None:
        raise ValueError("--model-sha256 is not 64 hexadecimal digits")
    if len(artifacts) != 1:
        raise ValueError(
            f"--model-sha256 names one file and the report covers {len(artifacts)}; "
            "scan and import that file on its own"
        )
    return replace(artifacts[0], model_sha256=digest.lower())


# --- reading it ----------------------------------------------------------------------------


def _parsed(raw: bytes) -> _Report:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"not UTF-8 text (byte {exc.start})") from None
    if text_depth(text) > MAX_DEPTH:
        raise ValueError(f"not a report: nested more than {MAX_DEPTH} levels deep")
    try:
        document = json.loads(text, object_pairs_hook=_no_repeated_key, parse_constant=_no_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"not valid JSON, or cut short (line {exc.lineno}: {exc.msg})") from None
    document = well_formed_json(document)
    if not isinstance(document, dict) or document.get("tool") != "gguf-radar":
        raise ValueError("not a GGUF Radar report (its `tool` is not gguf-radar)")
    version = document.get("version")
    if not isinstance(version, str) or version not in SUPPORTED_VERSIONS:
        raise ValueError(
            f"written by GGUF Radar {str(version)[:40]!r}; this build reads the report of "
            f"{', '.join(sorted(SUPPORTED_VERSIONS))} only"
        )
    try:
        report = _Report.model_validate(document)
    except ValidationError as exc:
        # Where and what, never the value: it is the report's text, unmasked.
        first = exc.errors(include_input=False, include_url=False, include_context=False)[0]
        where = ".".join(str(part)[:60] for part in first["loc"])[:200]
        raise ValueError(
            f"not the report GGUF Radar {version} writes with `scan --json`: "
            f"{exc.error_count()} problem(s), the first at `{where}` ({first['type']})"
        ) from None
    if report.targets_scanned != len(report.results):
        raise ValueError(
            f"it says {report.targets_scanned} target(s) were scanned and holds "
            f"{len(report.results)}: it was cut or edited"
        )
    return report


def _no_repeated_key(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Python keeps the last of two equal keys, another reader the first: neither is trusted."""

    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("an object repeats a key, so two readers could read two verdicts")
    return found


def _no_constant(name: str) -> None:
    raise ValueError(f"it holds {name}, which is not JSON")


def _floor(file: _File) -> Verdict:
    """The mildest verdict the evidence of ``file`` allows, by the tool's documented rules."""

    severities = {finding.severity for finding in file.template_findings}
    if file.error:
        return "ERROR"
    payload = file.overlay_bytes and (
        file.overlay_magic or file.overlay_entropy >= 6.5 or file.overlay_bytes >= 65536
    )
    if "CRITICAL" in severities or payload or file.slack_nonzero_bytes or file.zero_scale_content:
        return "MALICIOUS"
    # A template file next to a model may note "No chat template in this file" and stay CLEAN;
    # in a GGUF file every anomaly is at least SUSPICIOUS.
    anomalous = bool(file.anomalies) and file.source_type in ("local", "hf_gguf")
    if (
        severities & {"HIGH", "MEDIUM"}
        or file.overlay_bytes
        or file.dead_block_payloads
        or file.neg_zero_scales
        or file.duplicate_keys
        or anomalous
    ):
        return "SUSPICIOUS"
    return "INCOMPLETE" if file.not_checked else "CLEAN"


def _artifacts(target: _Target) -> list[ArtifactEvidence]:
    """The evidence for each file of ``target``, and for what the target says beyond them."""

    clean = _Words(target)
    found = [_file_evidence(file, clean) for file in target.files]
    worst = max((_RANK[file.verdict] for file in target.files), default=0)
    if _RANK[target.verdict] < worst:
        raise ValueError("a target's verdict is milder than that of one of its files")

    gaps = [clean.free(target.note)] if target.note else []
    if target.files_not_scanned:
        gaps.append(f"{len(target.files_not_scanned):,} GGUF file(s) of the repository not scanned")
    verdict = target.verdict
    if not target.files and verdict == "CLEAN":
        # What the tool gives a repository with no GGUF file: nothing was read, so nothing passed.
        verdict = "INCOMPLETE"
        gaps.append("no file was scanned")
    if not gaps and _RANK[verdict] == worst and target.files:
        return found
    if verdict in ("SUSPICIOUS", "MALICIOUS") and _RANK[verdict] > worst:
        raise ValueError("a target is flagged and none of its files says why")
    if verdict == "ERROR" and not target.error:
        raise ValueError("a target reads ERROR and gives no reason")
    if verdict != "ERROR" and not gaps:
        raise ValueError(f"a target reads {verdict} and does not say what was not checked")
    found.append(
        ArtifactEvidence(
            name=clean.target,
            origin=clean.origin,
            verdict="ERROR" if verdict == "ERROR" else "INCOMPLETE",
            not_reviewed=tuple(gaps) or ("the whole target: it could not be read",),
            error=clean.free(target.error) if target.error else None,
        )
    )
    return found


def _file_evidence(file: _File, clean: _Words) -> ArtifactEvidence:
    floor = _floor(file)
    if _RANK[file.verdict] < _RANK[floor] or (file.verdict == "ERROR") != (floor == "ERROR"):
        raise ValueError(
            f"a file reads {file.verdict} beside evidence of {floor}: the report contradicts itself"
        )
    if file.verdict == "INCOMPLETE" and not file.not_checked:
        raise ValueError("a file reads INCOMPLETE and does not say what was not checked")
    local = file.source_type.startswith("local")
    gaps = [f"{gap.part} ({gap.status}): {clean.free(gap.reason)}" for gap in file.not_checked]
    return ArtifactEvidence(
        name=_name(_basename(file.target) if local else file.target),
        origin="local" if local else "huggingface",
        verdict=file.verdict,
        observations=(*_structure(file, clean), *_template(file, clean)),
        not_reviewed=tuple(
            gaps or (["the whole file: it could not be read"] if file.error else [])
        ),
        error=clean.free(file.error) if file.error else None,
        file_size=file.file_size,
        gguf_version=file.gguf_version,
        architecture=clean.text(file.architecture),
        template_sha256=file.template_sha256,
    )


def _structure(file: _File, clean: _Words) -> list[Observation]:
    """The signals outside the template: one per count the tool judges, then its own notes."""

    signals = {
        "bytes_after_the_last_tensor": file.overlay_bytes,
        "nonzero_padding_bytes": file.slack_nonzero_bytes,
        "content_under_zero_scales": len(file.zero_scale_content),
        "zero_scale_blocks_unlike_quantizer_output": file.dead_block_payloads,
        "negative_zero_scales": file.neg_zero_scales,
        "duplicate_metadata_keys": len(file.duplicate_keys),
        "merges_that_contradict_the_vocabulary": len(file.vocab_findings),
    }
    found = [
        Observation("file_structure", name, None, f"{count:,} found", count=count)
        for name, count in signals.items()
        if count
    ]
    notes = [Observation("file_structure", "note", None, clean.text(a)) for a in file.anomalies]
    return found + notes


def _template(file: _File, clean: _Words) -> list[Observation]:
    return [
        Observation(
            where="chat_template",
            category=finding.category,
            severity=finding.severity,
            description=clean.text(finding.description),
            excerpt=clean.text(finding.snippet or finding.branch_text),
            template_key=clean.text(finding.template_key),
            count=finding.count,
        )
        for finding in file.template_findings
    ]


# --- text that may leave -------------------------------------------------------------------

#: An absolute path in a message of the tool, quoted or running to the end of its line (a folder
#: name may hold spaces, so nothing after it is safe to keep). Not a URL's ``//host/path``.
_QUOTED_PATH: Final = re.compile(r"(['\"])(?:[A-Za-z]:|~[^\\/\s]*|\\\\)?[\\/][^\n]*?\1")
_BARE_PATH: Final = re.compile(
    r"(?<![\w:/\\.~])(?:[A-Za-z]:[\\/]|(?:~[^\\/\s]*)?/|\\\\)[^\s'\"][^\n]*"
)
_REDACTOR: Final = Redactor()
#: For names: the entropy rule reads ``Meta-Llama-3.1-8B-Instruct-Q4_K_M`` as a secret. The
#: key formats and the PII rules still apply.
_NAME_REDACTOR: Final = _REDACTOR.without_entropy()


def _safe(text: str, redactor: Redactor) -> str:
    shown = visible_controls(redactor.redact_text(text[:_MAX_REDACTED]))
    if len(shown) <= MAX_TEXT and len(text) <= _MAX_REDACTED:
        return shown
    return f"{shown[:MAX_TEXT]}... [cut]"


def _name(name: str) -> str:
    return _safe(name, _NAME_REDACTOR)


def _basename(target: str) -> str:
    """The last component of a path of either system: the folders above name people."""

    return re.split(r"[\\/]", target.rstrip("\\/"))[-1] or "(unnamed)"


@dataclass
class _Words:
    """The report's texts about one target, without the local folders they may repeat."""

    scanned: _Target
    origin: Literal["local", "huggingface"] = field(init=False)
    target: str = field(init=False)
    _folders: list[tuple[str, str]] = field(init=False)

    def __post_init__(self) -> None:
        local = self.scanned.repo_id is None
        self.origin = "local" if local else "huggingface"
        self.target = _name(_basename(self.scanned.target) if local else self.scanned.target)
        paths = {f.target for f in self.scanned.files if f.source_type.startswith("local")}
        if local:
            paths.add(self.scanned.target)
        self._folders = [
            (path, _basename(path))
            for path in sorted(paths, key=len, reverse=True)
            if re.search(r"[\\/]", path)
        ]

    def text(self, value: str) -> str:
        """Text copied from the model: only the scanned paths are taken out of it."""

        for path, name in self._folders:
            value = value.replace(path, name)
        return _safe(value, _REDACTOR)

    def free(self, value: str) -> str:
        """The tool's own message: any absolute path in it is the operator's, so none stays."""

        for path, name in self._folders:
            value = value.replace(path, name)
        # Cut before the patterns run: they look for a closing quote to the end of the text.
        value = _QUOTED_PATH.sub("[path]", value[: _MAX_REDACTED + 1])
        return _safe(_BARE_PATH.sub("[path]", value), _REDACTOR)
