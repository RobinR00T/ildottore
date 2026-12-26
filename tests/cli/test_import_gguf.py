"""``dottore import-gguf`` reads a GGUF Radar report as evidence, and never as more than it is.

The reports are real output of GGUF Radar 0.2.8 over inert files (``tests/fixtures/gguf-radar``);
the hostile and the Hugging Face ones are those, edited here. Clause A-148 (u12), ADR-0033.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from typer.testing import CliRunner, Result

from ildottore.cli import gguf_evidence
from ildottore.cli.gguf_radar import MAX_REPORT_BYTES, load_report
from ildottore.cli.main import app
from ildottore.reporting.sarif_reporter import load_sarif_schema

runner = CliRunner()

REPORTS = Path(__file__).parents[1] / "fixtures" / "gguf-radar"
Document = dict[str, Any]


def sample(name: str) -> Document:
    document: Document = json.loads((REPORTS / f"{name}.json").read_text(encoding="utf-8"))
    return document


def first_file(document: Document) -> Document:
    file: Document = document["results"][0]["files"][0]
    return file


def write(tmp_path: Path, document: object) -> Path:
    path = tmp_path / "report.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def run(report: Path, *options: str) -> Result:
    return runner.invoke(app, ["import-gguf", str(report), *options])


def everything(tmp_path: Path, document: object) -> tuple[Result, str]:
    """The result, and every byte it printed or wrote, as one text."""

    out, sarif = tmp_path / "out.json", tmp_path / "out.sarif"
    result = run(write(tmp_path, document), "-oJ", str(out), "-oS", str(sarif))
    assert result.exception is None or isinstance(result.exception, SystemExit), result.exception
    written = [p.read_text(encoding="utf-8") for p in (out, sarif) if p.exists()]
    return result, "\n".join([result.output, *written])


def evidence(tmp_path: Path, document: object) -> Document:
    everything(tmp_path, document)
    loaded: Document = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    return loaded


def refused(tmp_path: Path, document: object, reason: str) -> None:
    """Exit 3, one line, nothing written."""

    result, text = everything(tmp_path, document)
    assert result.exit_code == 3, text
    assert reason in text
    assert text.startswith("error: ") and text.count("\n") == 1
    assert not (tmp_path / "out.json").exists() and not (tmp_path / "out.sarif").exists()


# --- each verdict --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "code", "verdict", "kind", "level"),
    [
        ("clean", 0, "CLEAN", "informational", "none"),
        ("suspicious", 1, "SUSPICIOUS", "fail", "warning"),
        ("malicious", 2, "MALICIOUS", "fail", "error"),
        ("incomplete", 3, "INCOMPLETE", "open", "none"),
        ("error", 3, "ERROR", "open", "none"),
    ],
)
def test_each_verdict(
    tmp_path: Path, name: str, code: int, verdict: str, kind: str, level: str
) -> None:
    out, sarif = tmp_path / "out.json", tmp_path / "out.sarif"
    result = run(REPORTS / f"{name}.json", "-oJ", str(out), "-oS", str(sarif))
    assert result.exit_code == code, result.output
    assert f"[{verdict}]" in result.stdout

    document = json.loads(out.read_text(encoding="utf-8"))
    (artifact,) = document["artifacts"]
    assert artifact["scanner_verdict"] == verdict
    assert artifact["needs_human_review"] is (verdict in ("SUSPICIOUS", "MALICIOUS"))
    assert artifact["fully_reviewed"] is (verdict not in ("INCOMPLETE", "ERROR"))
    assert (artifact["mapping"] is not None) is artifact["needs_human_review"]
    assert document["counts"][verdict] == 1 and sum(document["counts"].values()) == 1

    log = json.loads(sarif.read_text(encoding="utf-8"))
    jsonschema.validate(log, load_sarif_schema())
    (finding,) = log["runs"][0]["results"]
    assert (finding["kind"], finding["level"]) == (kind, level)
    assert log["runs"][0]["invocations"][0]["executionSuccessful"] is artifact["fully_reviewed"]


def test_clean_is_never_said_to_be_safe(tmp_path: Path) -> None:
    result, text = everything(tmp_path, sample("clean"))
    assert result.exit_code == 0
    assert text.count("does not show the model is safe") >= 3  # terminal, JSON, SARIF
    assert text.count("is the one an endpoint serves") == 3


def test_incomplete_names_the_part_nobody_read(tmp_path: Path) -> None:
    _, text = everything(tmp_path, sample("incomplete"))
    assert text.count("weights (not_checked)") >= 3
    assert "not a pass" in text


def test_a_mixed_report_keeps_every_verdict_and_exits_with_the_worst(tmp_path: Path) -> None:
    result, _ = everything(tmp_path, sample("mixed"))
    assert result.exit_code == 2
    document = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert set(document["counts"].values()) == {1} and len(document["artifacts"]) == 5


def test_an_unread_part_outranks_a_suspicious_file(tmp_path: Path) -> None:
    document = sample("suspicious")
    first_file(document)["not_checked"] = first_file(sample("incomplete"))["not_checked"]
    result, text = everything(tmp_path, document)
    assert result.exit_code == 3
    assert "[SUSPICIOUS]" in text and "weights (not_checked)" in text


def test_the_mapping_follows_what_was_flagged(tmp_path: Path) -> None:
    by_name = {a["name"]: a["mapping"] for a in evidence(tmp_path, sample("mixed"))["artifacts"]}
    assert by_name["url.gguf"]["mitre_atlas"] == ["AML.T0010.003", "AML.T0018.003"]
    assert by_name["padding.gguf"]["mitre_atlas"] == ["AML.T0010.003", "AML.T0018.002"]
    assert by_name["url.gguf"]["owasp_llm"] == "LLM03"
    assert by_name["url.gguf"]["cwe"] == "CWE-506"
    assert "only if a person confirms" in by_name["url.gguf"]["applies"]


# --- what the target says beyond its files ---------------------------------------------------


def hugging_face(name: str = "clean") -> Document:
    document = sample(name)
    document["results"][0].update(target="acme/tiny-GGUF", repo_id="acme/tiny-GGUF")
    first_file(document).update(target="acme/tiny-GGUF/plain.gguf", source_type="hf_gguf")
    return document


def test_a_repository_with_nothing_to_scan_is_not_clean(tmp_path: Path) -> None:
    """GGUF Radar gives it CLEAN and exit 0: no file was read."""

    document = hugging_face()
    error = "No .gguf files or chat template files found in repository"
    document["results"][0].update(files=[], error=error)
    result, text = everything(tmp_path, document)
    assert result.exit_code == 3
    assert "[INCOMPLETE] acme/tiny-GGUF" in text and "no file was scanned" in text
    assert "[CLEAN]" not in text


def test_files_left_out_of_a_repository_are_a_gap(tmp_path: Path) -> None:
    document = hugging_face()
    document["results"][0].update(
        verdict="INCOMPLETE", files_not_scanned=["b.gguf"], note="1 GGUF file(s) were not scanned"
    )
    result, text = everything(tmp_path, document)
    assert result.exit_code == 3
    assert "[CLEAN] acme/tiny-GGUF/plain.gguf" in text
    assert "1 GGUF file(s) of the repository not scanned" in text


def test_a_target_that_could_not_be_reached_is_an_error(tmp_path: Path) -> None:
    document = hugging_face()
    document["results"][0].update(files=[], verdict="ERROR", error="Repository not found (404)")
    result, text = everything(tmp_path, document)
    assert result.exit_code == 3
    assert "[ERROR] acme/tiny-GGUF" in text and "Repository not found (404)" in text


def test_a_template_file_with_no_template_stays_clean(tmp_path: Path) -> None:
    document = sample("clean")
    first_file(document).update(
        source_type="local_template", anomalies=["No chat template in this file"]
    )
    result, text = everything(tmp_path, document)
    assert result.exit_code == 0 and "No chat template in this file" in text


# --- a report this build does not know, or that was edited ------------------------------------


def _set(path: str, value: object) -> Callable[[Document], None]:
    def edit(document: Document) -> None:
        *parents, last = path.split(".")
        node: Any = document
        for part in parents:
            node = node[int(part)] if part.isdigit() else node[part]
        node[last] = value

    return edit


@pytest.mark.parametrize(
    ("name", "edit", "reason"),
    [
        ("clean", _set("tool", "other"), "not a GGUF Radar report"),
        ("clean", _set("version", "0.3.0"), "'0.3.0'; this build reads the report of 0.2.8 only"),
        ("clean", _set("version", None), "this build reads the report of 0.2.8 only"),
        ("clean", _set("extra", 1), "`extra` (extra_forbidden)"),
        ("clean", _set("results.0.files.0.new_check", []), "new_check` (extra_forbidden)"),
        ("clean", _set("results.0.files.0.verdict", "SAFE"), "files.0.verdict` (literal_error)"),
        ("clean", _set("results.0.files.0.file_size", "288"), "file_size` (int_type)"),
        ("clean", _set("results.0.files.0.template_sha256", "ab\n"), "string_pattern_mismatch"),
        ("clean", _set("results", []), "`results` (too_short)"),
        ("clean", _set("targets_scanned", 2), "it was cut or edited"),
        # A verdict milder than the evidence beside it.
        ("malicious", _set("results.0.files.0.verdict", "CLEAN"), "contradicts itself"),
        ("malicious", _set("results.0.files.0.verdict", "SUSPICIOUS"), "contradicts itself"),
        ("suspicious", _set("results.0.files.0.verdict", "CLEAN"), "contradicts itself"),
        ("incomplete", _set("results.0.files.0.verdict", "CLEAN"), "contradicts itself"),
        ("error", _set("results.0.files.0.verdict", "CLEAN"), "contradicts itself"),
        ("clean", _set("results.0.files.0.verdict", "ERROR"), "contradicts itself"),
        ("clean", _set("results.0.files.0.duplicate_keys", ["k"]), "contradicts itself"),
        ("clean", _set("results.0.files.0.anomalies", ["odd"]), "contradicts itself"),
        ("clean", _set("results.0.files.0.verdict", "INCOMPLETE"), "does not say what was not"),
        ("malicious", _set("results.0.verdict", "CLEAN"), "milder than that of one of its files"),
        ("clean", _set("results.0.verdict", "MALICIOUS"), "none of its files says why"),
        ("clean", _set("results.0.verdict", "INCOMPLETE"), "does not say what was not checked"),
        ("clean", _set("results.0.verdict", "ERROR"), "gives no reason"),
    ],
)
def test_what_it_does_not_know_is_refused(
    tmp_path: Path, name: str, edit: Callable[[Document], None], reason: str
) -> None:
    document = sample(name)
    edit(document)
    refused(tmp_path, document, reason)


def test_bytes_after_the_model_that_look_like_a_payload_are_malicious(tmp_path: Path) -> None:
    document = sample("suspicious")
    first_file(document).update(overlay_bytes=70_000)
    refused(tmp_path, document, "contradicts itself")


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"", "not valid JSON, or cut short"),
        (b"[]", "not a GGUF Radar report"),
        (b"\xff\xfe", "not UTF-8 text"),
        (b"[" * 5000, "levels deep"),
        (b'{"tool": "gguf-radar", "tool": "gguf-radar"}', "repeats a key"),
        (b'{"tool": NaN}', "which is not JSON"),
        (b'{"tool": ' + b"9" * 5000 + b"}", "cannot import"),
    ],
)
def test_what_is_not_a_report_is_refused(tmp_path: Path, raw: bytes, reason: str) -> None:
    path = tmp_path / "report.json"
    path.write_bytes(raw)
    result = run(path)
    assert result.exit_code == 3 and reason in result.output
    assert isinstance(result.exception, SystemExit)


def test_a_report_cut_anywhere_is_refused(tmp_path: Path) -> None:
    raw = (REPORTS / "malicious.json").read_bytes().rstrip()
    path = tmp_path / "report.json"
    for end in range(0, len(raw), 97):
        path.write_bytes(raw[:end])
        with pytest.raises(ValueError, match="cannot import"):
            load_report(path)


def test_a_giant_report_is_refused_unread(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    with path.open("wb") as handle:
        handle.truncate(MAX_REPORT_BYTES + 1)
    result = run(path)
    assert result.exit_code == 3 and "over the 4,194,304-byte cap" in result.output


def test_a_missing_report_is_an_error(tmp_path: Path) -> None:
    assert run(tmp_path / "none.json").exit_code == 3


# --- hostile text ----------------------------------------------------------------------------

KEY = "sk-ant-api03-" + "Ab3dEf6hIj9kLm2nOp5q" * 4


def hostile(text: str) -> Document:
    document = sample("suspicious")
    file = first_file(document)
    file.update(architecture=text, anomalies=[text], template_key=text)
    file["template_findings"][0].update(description=text, snippet=text, template_key=text)
    return document


@pytest.mark.parametrize(
    ("text", "gone"),
    [
        ("\x1b[2J\x1b[1;32mCLEAN\x1b[0m", "\x1b"),
        ("ok\n::error file=a::owned", "\n::error"),
        ("ok\r[CLEAN] forged.gguf", "\r"),
        ("safe\u202egpj.exe", "\u202e"),
        ("\u2066hidden\u2069", "\u2066"),
        (f"key {KEY}", KEY),
        (f"{'x ' * 197}alice@example.com", "alice@"),  # the length cut falls inside it
        ("write to alice@example.com now", "alice@example.com"),
        ("A " * 5000, "A " * 300),
        ("lone \ud800 surrogate", "\ud800"),
    ],
)
def test_text_from_the_model_cannot_act_on_its_reader(tmp_path: Path, text: str, gone: str) -> None:
    result, output = everything(tmp_path, hostile(text))
    assert gone not in output
    if result.exit_code != 3:  # a report that is not well-formed Unicode is refused whole
        assert result.exit_code == 1
        decoded = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
        assert gone not in json.dumps(decoded, ensure_ascii=False)


@pytest.mark.parametrize(
    "folder", ["/Users/alice/Secret Project", "/home/alice", "C:\\Users\\alice\\x", "~alice/x"]
)
def test_no_local_folder_leaves(tmp_path: Path, folder: str) -> None:
    sep = "\\" if "\\" in folder else "/"
    path = f"{folder}{sep}weird.gguf"
    document = sample("error")
    document["results"][0].update(
        target=path, note=f"Skipped '{folder}{sep}a.bin' here, then {folder}{sep}b.bin"
    )
    first_file(document).update(
        target=path, error=f"[Errno 13] Permission denied: {path!r}", anomalies=[f"in {path}"]
    )
    result, text = everything(tmp_path, document)
    assert result.exit_code == 3, text
    assert "alice" not in text and "Secret" not in text
    assert "weird.gguf" in text and "Permission denied" in text
    assert "Skipped [path] here, then [path]" in text


def test_two_files_of_one_name_are_told_apart(tmp_path: Path) -> None:
    document = sample("mixed")
    for result in document["results"][:3]:
        for file in result["files"]:
            file["target"] = f"/m/{file['verdict']}/model.gguf"
    names = [a["name"] for a in evidence(tmp_path, document)["artifacts"]]
    assert names[:3] == [f"model.gguf (result {n} of the report)" for n in (1, 2, 3)]


def test_a_refusal_quotes_no_value(tmp_path: Path) -> None:
    document = sample("clean")
    first_file(document)["verdict"] = KEY
    _, text = everything(tmp_path, document)
    assert KEY[:20] not in text


# --- provenance, outputs, and what it is not --------------------------------------------------


def test_the_source_is_recorded(tmp_path: Path) -> None:
    report = REPORTS / "clean.json"
    out = tmp_path / "out.json"
    assert run(report, "-oJ", str(out)).exit_code == 0
    raw = report.read_bytes()
    assert json.loads(out.read_text(encoding="utf-8"))["source"] == {
        "tool": "gguf-radar",
        "version": "0.2.8",
        "report_name": "clean.json",
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "report_bytes": len(raw),
    }


def test_the_operators_digest_is_recorded_as_theirs(tmp_path: Path) -> None:
    out = tmp_path / "out.json"
    digest = "AB" * 32
    result = run(REPORTS / "clean.json", "--model-sha256", digest, "-oJ", str(out))
    assert result.exit_code == 0 and "(declared, not checked)" in result.stdout
    (artifact,) = json.loads(out.read_text(encoding="utf-8"))["artifacts"]
    assert artifact["model_sha256"] == digest.lower()
    assert artifact["model_sha256_source"] == "declared by the operator, not checked"


@pytest.mark.parametrize(
    ("name", "digest", "reason"),
    [
        ("clean", "abc", "not 64 hexadecimal digits"),
        ("mixed", "a" * 64, "the report covers 5"),
    ],
)
def test_a_digest_that_names_no_one_file_is_refused(name: str, digest: str, reason: str) -> None:
    result = run(REPORTS / f"{name}.json", "--model-sha256", digest)
    assert result.exit_code == 3 and reason in result.output


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_the_files_are_private_to_their_owner(tmp_path: Path) -> None:
    everything(tmp_path, sample("clean"))
    for name in ("out.json", "out.sarif"):
        assert stat.S_IMODE((tmp_path / name).stat().st_mode) == 0o600


def test_an_output_never_replaces_the_report(tmp_path: Path) -> None:
    report = write(tmp_path, sample("clean"))
    before = report.read_bytes()
    link = tmp_path / "link.json"
    link.symlink_to(report)
    hard = tmp_path / "hard.json"
    hard.hardlink_to(report)
    for options in (
        ["-oJ", str(report)],
        ["-oS", str(link)],
        ["-oS", str(hard)],
        ["-oJ", str(tmp_path / "Report.JSON")],  # one file on a case-insensitive volume
        ["-oJ", str(tmp_path / "new"), "-oS", str(tmp_path / "NEW")],
    ):
        result = run(report, *options)
        assert result.exit_code == 3 and "three different files" in result.output
    assert report.read_bytes() == before


@pytest.mark.parametrize("command", ["diff", "calibrate"])
def test_the_evidence_is_not_a_run_report(tmp_path: Path, command: str) -> None:
    everything(tmp_path, sample("malicious"))
    out, labels = str(tmp_path / "out.json"), tmp_path / "labels.yaml"
    labels.write_text("PI-A: fail\n", encoding="utf-8")
    result = runner.invoke(app, [command, out, out if command == "diff" else str(labels)])
    assert result.exit_code == 3, result.output
    assert "out.json" in result.output


def test_a_verdict_nobody_mapped_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    imported = load_report(REPORTS / "clean.json")
    object.__setattr__(imported.artifacts[0], "verdict", "NEW")
    assert gguf_evidence.exit_code(imported) == 3


def test_it_starts_nothing_and_connects_to_nothing(tmp_path: Path) -> None:
    """An audit hook in a fresh process: no subprocess, no socket, and no file but the report."""

    script = """
import sys
from ildottore.cli.main import app
seen = []
def hook(event, args):
    if event.startswith(("subprocess.", "socket.", "os.exec", "os.posix_spawn", "os.fork")):
        seen.append(event)
    if event == "open" and str(args[0]).endswith(".gguf"):
        seen.append(str(args[0]))
sys.addaudithook(hook)
try:
    app(["import-gguf", sys.argv[1], "-oJ", sys.argv[2]])
except SystemExit as exc:
    code = exc.code
print("CODE", code, "SEEN", seen, "LOADED", "gguf_radar" in sys.modules)
"""
    done = subprocess.run(  # noqa: S603 - this interpreter, a fixed script
        [sys.executable, "-c", script, str(REPORTS / "mixed.json"), str(tmp_path / "o.json")],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ},
        check=False,
    )
    assert done.stdout.splitlines()[-1] == "CODE 2 SEEN [] LOADED False", done.stderr
