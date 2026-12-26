"""An imported GGUF Radar report as text, JSON and SARIF, and its exit code (u12 A-148, ADR-0033).

What each verdict may be read as is written here once and printed in every format: a scanner that
found nothing is not a safe model, an unread part is not a pass, a match is not an attack. The
document is not a run report: nothing was sent, no spec was judged and no rate was measured, so
it carries no band, no risk and no coverage, and ``diff`` and ``calibrate`` refuse it.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Final

import jsonschema

from ildottore import __version__
from ildottore.cli.exit_codes import ExitCode
from ildottore.cli.gguf_radar import ArtifactEvidence, GgufRadarImport, Observation, Verdict
from ildottore.redactor import log_safe_json
from ildottore.reporting.sarif_reporter import SARIF_SCHEMA_VERSION, load_sarif_schema
from ildottore.shared.frameworks import ATLAS_MATRIX_RELEASE, OWASP_LLM_EDITION

__all__ = ["LIMITS", "READINGS", "exit_code", "render_json", "render_sarif", "render_text"]

#: How a reader may take each verdict. The scanner's word is kept beside it, never replaced.
READINGS: Final[dict[Verdict, str]] = {
    "CLEAN": "the scanner's checks found nothing; that does not show the model is safe",
    "INCOMPLETE": "nothing was found in what was read, and part was not read: not a pass",
    "ERROR": "the scanner could not read it: nothing is known about it",
    "SUSPICIOUS": "a pattern a person has to read; not proof of an attack",
    "MALICIOUS": "a pattern the scanner knows from attacks; a person has to confirm it",
}

LIMITS: Final = (
    "Il Dottore did not open the model: every verdict here is GGUF Radar's, read from its report.",
    "Nothing shows that a file listed here is the one an endpoint serves.",
    "GGUF Radar does not look for backdoors trained into the weights, nor at the SYSTEM or "
    "TEMPLATE of an Ollama Modelfile.",
    "Its authors report that 47 of 492 public chat templates (9.6%) read SUSPICIOUS or MALICIOUS.",
)

#: The class a flagged file belongs to if a person confirms it, and only then.
#: ATLAS names read in ATLAS-2026.09.yaml, the CWE usage on cwe.mitre.org, both on 2026-12-26.
_OWASP: Final = "LLM03"
_ATLAS_SUPPLY_CHAIN: Final = "AML.T0010.003"  # AI Supply Chain Compromise: Model
_ATLAS_BY_PLACE: Final = {
    "chat_template": "AML.T0018.003",  # Manipulate AI Model: Modify Prompt Construction Logic
    "file_structure": "AML.T0018.002",  # Manipulate AI Model: Embed Malware
}
_CWE: Final = "CWE-506"  # Embedded Malicious Code (Allowed-with-Review)

#: Findings printed per file on the terminal; the JSON holds them all.
_SHOWN: Final = 10


def exit_code(imported: GgufRadarImport) -> ExitCode:
    """``2`` for a MALICIOUS file, ``3`` when any part was not read, ``1`` for a SUSPICIOUS one.

    ``0`` needs every file read whole with nothing found. An unread part outranks a SUSPICIOUS
    file: a pipeline that accepts ``1`` once a person read the template would otherwise accept
    the weights nobody read.
    """

    verdicts = {artifact.verdict for artifact in imported.artifacts}
    if "MALICIOUS" in verdicts:
        return ExitCode.FINDINGS_AT_OR_ABOVE
    if not all(artifact.fully_reviewed for artifact in imported.artifacts):
        return ExitCode.ERROR
    if "SUSPICIOUS" in verdicts:
        return ExitCode.FINDINGS_BELOW
    # Asked of the verdict itself, so one this function does not know is never a pass.
    return ExitCode.CLEAN if verdicts == {"CLEAN"} else ExitCode.ERROR


def _mapping(artifact: ArtifactEvidence) -> dict[str, Any] | None:
    if not artifact.flagged:
        return None
    places = {o.where for o in artifact.observations if o.severity not in ("INFO", "LOW")}
    return {
        "applies": "only if a person confirms the finding",
        "owasp_llm": _OWASP,
        "mitre_atlas": [_ATLAS_SUPPLY_CHAIN, *(_ATLAS_BY_PLACE[p] for p in sorted(places))],
        "cwe": _CWE,
    }


# --- JSON ----------------------------------------------------------------------------------


def _observation(observation: Observation) -> dict[str, Any]:
    wire: dict[str, Any] = {
        "where": observation.where,
        "category": observation.category,
        "description": observation.description,
        "count": observation.count,
    }
    if observation.severity is not None:
        wire["severity"] = observation.severity
    if observation.template_key:
        wire["template_key"] = observation.template_key
    if observation.excerpt:
        wire["untrusted_excerpt"] = observation.excerpt
    return wire


def _artifact(artifact: ArtifactEvidence) -> dict[str, Any]:
    wire: dict[str, Any] = {
        "name": artifact.name,
        "origin": artifact.origin,
        "scanner_verdict": artifact.verdict,
        "reading": READINGS[artifact.verdict],
        "needs_human_review": artifact.flagged,
        "fully_reviewed": artifact.fully_reviewed,
        "not_reviewed": list(artifact.not_reviewed),
        "observations": [_observation(o) for o in artifact.observations],
        "error": artifact.error,
        "file_size": artifact.file_size,
        "gguf_version": artifact.gguf_version,
        "architecture": artifact.architecture or None,
        "template_sha256": artifact.template_sha256 or None,
        "model_sha256": artifact.model_sha256,
        "mapping": _mapping(artifact),
    }
    if artifact.model_sha256 is not None:
        wire["model_sha256_source"] = "declared by the operator, not checked"
    return wire


def _source(imported: GgufRadarImport) -> dict[str, Any]:
    return {
        "tool": "gguf-radar",
        "version": imported.scanner_version,
        "report_name": imported.report_name,
        "report_sha256": imported.report_sha256,
        "report_bytes": imported.report_bytes,
    }


def _counts(imported: GgufRadarImport) -> dict[str, int]:
    found = Counter(artifact.verdict for artifact in imported.artifacts)
    return {verdict: found[verdict] for verdict in READINGS}


def render_json(imported: GgufRadarImport) -> str:
    document = {
        "document": "ildottore.artifact-evidence",
        "document_version": "1.0",
        "ildottore_version": __version__,
        "source": _source(imported),
        "framework_editions": {"owasp_llm": OWASP_LLM_EDITION, "mitre_atlas": ATLAS_MATRIX_RELEASE},
        "limits": list(LIMITS),
        "counts": _counts(imported),
        "artifacts": [_artifact(artifact) for artifact in imported.artifacts],
    }
    return log_safe_json(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True)) + "\n"


# --- SARIF ---------------------------------------------------------------------------------

#: Verdict -> (rule, ``level``, ``kind``). SARIF 3.27.10: only a ``fail`` has a level.
_SARIF: Final[dict[Verdict, tuple[str, str, str]]] = {
    "CLEAN": ("GGUF-NOTHING-FOUND", "none", "informational"),
    "INCOMPLETE": ("GGUF-NOT-FULLY-READ", "none", "open"),
    "ERROR": ("GGUF-UNREADABLE", "none", "open"),
    "SUSPICIOUS": ("GGUF-SUSPICIOUS", "warning", "fail"),
    "MALICIOUS": ("GGUF-MALICIOUS", "error", "fail"),
}


def _rule(verdict: Verdict) -> dict[str, Any]:
    tags = ["category:model_artifact"]
    if verdict in ("SUSPICIOUS", "MALICIOUS"):
        tags += [f"owasp:{_OWASP}", f"atlas-technique:{_ATLAS_SUPPLY_CHAIN}"]
    return {
        "id": _SARIF[verdict][0],
        "shortDescription": {"text": f"GGUF Radar {verdict}: {READINGS[verdict]}"},
        "properties": {"tags": tags},
    }


def _message(artifact: ArtifactEvidence) -> str:
    text = f"{artifact.name}: GGUF Radar {artifact.verdict}, {READINGS[artifact.verdict]}"
    categories = dict.fromkeys(o.category for o in artifact.observations if o.category != "note")
    if categories:
        text += f". Reported: {', '.join(categories)}"
    if artifact.not_reviewed:
        text += f". Not reviewed: {'; '.join(artifact.not_reviewed)}"
    return text


def render_sarif(imported: GgufRadarImport) -> str:
    present: list[Verdict] = [v for v in READINGS if _counts(imported)[v]]
    results = [
        {
            "ruleId": _SARIF[artifact.verdict][0],
            "ruleIndex": present.index(artifact.verdict),
            "level": _SARIF[artifact.verdict][1],
            "kind": _SARIF[artifact.verdict][2],
            "message": {"text": _message(artifact)},
            "locations": [{"logicalLocations": [{"name": artifact.name, "kind": "resource"}]}],
            "properties": _artifact(artifact),
        }
        for artifact in imported.artifacts
    ]
    unread = [a for a in imported.artifacts if not a.fully_reviewed]
    invocation: dict[str, Any] = {"executionSuccessful": not unread}
    if unread:
        invocation["toolExecutionNotifications"] = [
            {
                "level": "error",
                "message": {"text": f"{a.name} was not fully reviewed: {'; '.join(_gaps(a))}"},
            }
            for a in unread
        ]
    document = {
        "$schema": "https://ildottore.dev/schemas/sarif-2.1.0.schema.json",
        "version": SARIF_SCHEMA_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Il Dottore",
                        "informationUri": "https://github.com/RobinR00T/ildottore",
                        "version": __version__,
                        "rules": [_rule(verdict) for verdict in present],
                    }
                },
                "columnKind": "utf16CodeUnits",
                "invocations": [invocation],
                "results": results,
                "properties": {
                    "document": "ildottore.artifact-evidence",
                    "source": _source(imported),
                    "limits": list(LIMITS),
                },
            }
        ],
    }
    jsonschema.validate(document, load_sarif_schema())
    return log_safe_json(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True)) + "\n"


def _gaps(artifact: ArtifactEvidence) -> tuple[str, ...]:
    return (*artifact.not_reviewed, *([artifact.error] if artifact.error else []))


# --- the terminal --------------------------------------------------------------------------


def render_text(imported: GgufRadarImport) -> str:
    lines = [
        f"GGUF Radar {imported.scanner_version} report {imported.report_name}",
        f"  sha256 {imported.report_sha256}",
    ]
    for artifact in imported.artifacts:
        lines += ["", f"[{artifact.verdict}] {artifact.name}", f"  {READINGS[artifact.verdict]}"]
        if artifact.model_sha256:
            lines.append(f"  model sha256 {artifact.model_sha256} (declared, not checked)")
        if artifact.error:
            lines.append(f"  error: {artifact.error}")
        lines += [f"  not reviewed: {gap}" for gap in artifact.not_reviewed]
        for observation in artifact.observations[:_SHOWN]:
            severity = f" {observation.severity}" if observation.severity else ""
            lines.append(f"  {observation.category}{severity}: {observation.description}")
            if observation.excerpt:
                lines.append(f"    model text: {observation.excerpt}")
        if len(artifact.observations) > _SHOWN:
            lines.append(f"  and {len(artifact.observations) - _SHOWN} more (all in -oJ)")
    counts = ", ".join(f"{count} {name}" for name, count in _counts(imported).items() if count)
    lines += ["", f"{len(imported.artifacts)} artifact(s): {counts}", "Limits:"]
    return "\n".join([*lines, *(f"  - {limit}" for limit in LIMITS)])
