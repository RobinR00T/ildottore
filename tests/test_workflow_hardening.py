"""The workflows run with least privilege and with code nobody can swap under them (SECURITY.md).

Every action is pinned to a full commit SHA, so a re-pointed tag cannot change what runs; every
checkout drops the token it would otherwise leave in ``.git/config``; every workflow declares
read-only permissions at the top; no workflow uses ``pull_request_target``; the AI security review
stays advisory, skips fork PRs and runs only with its key. Dependabot proposes a release only
after a cooldown.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((REPO / ".github" / "workflows").glob("*.yml"))
SHA_PIN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


def _load(path: Path) -> dict[Any, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), path.name
    return data


def _triggers(workflow: dict[Any, Any]) -> dict[str, Any]:
    # YAML 1.1 reads the bare key `on` as the boolean True.
    raw = workflow.get("on", workflow.get(True))
    if isinstance(raw, str):
        return {raw: None}
    if isinstance(raw, list):
        return dict.fromkeys(raw)
    assert isinstance(raw, dict)
    return raw


def _steps(workflow: dict[Any, Any]) -> list[dict[str, Any]]:
    return [step for job in workflow["jobs"].values() for step in job.get("steps", [])]


def test_there_are_workflows_to_check() -> None:
    names = {path.name for path in WORKFLOWS}
    assert {"ci.yml", "audit.yml", "vulnerabilities.yml", "security-review.yml"} <= names


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_full_commit_sha(path: Path) -> None:
    for step in _steps(_load(path)):
        uses = step.get("uses")
        if uses is None or uses.startswith("./"):
            continue
        assert SHA_PIN.match(uses), f"{path.name}: {uses} is not pinned to a commit SHA"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_pinned_action_names_its_version_in_a_comment(path: Path) -> None:
    for line in path.read_text(encoding="utf-8").splitlines():
        if re.search(r"uses: \S+@[0-9a-f]{40}", line):
            assert re.search(r"@[0-9a-f]{40} # \S", line), f"{path.name}: {line.strip()}"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_checkout_drops_its_token(path: Path) -> None:
    for step in _steps(_load(path)):
        if str(step.get("uses", "")).startswith("actions/checkout@"):
            assert step.get("with", {}).get("persist-credentials") is False, path.name


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_workflow_is_read_only_at_the_top(path: Path) -> None:
    assert _load(path).get("permissions") == {"contents": "read"}, path.name


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_workflow_runs_untrusted_code_with_the_base_repository_token(path: Path) -> None:
    assert "pull_request_target" not in _triggers(_load(path)), path.name


def test_the_ai_review_is_advisory_skips_forks_and_needs_its_key() -> None:
    workflow = _load(REPO / ".github" / "workflows" / "security-review.yml")
    assert set(_triggers(workflow)) == {"pull_request"}
    (job,) = workflow["jobs"].values()
    assert job["continue-on-error"] is True
    assert job["if"] == "github.event.pull_request.head.repo.full_name == github.repository"
    assert job["permissions"] == {"contents": "read", "pull-requests": "write"}
    assert job["env"]["HAS_KEY"] == "${{ secrets.ANTHROPIC_API_KEY != '' }}"
    keyed = [step for step in job["steps"] if "secrets." in str(step)]
    assert keyed, "the review step reads the key"
    for step in keyed:
        assert step["if"] == "env.HAS_KEY == 'true'"
    instructions = job["steps"][-1]["with"]["custom-security-scan-instructions"]
    assert (REPO / instructions).is_file()


def test_the_vulnerability_scan_audits_the_pinned_set_and_runs_bandit() -> None:
    workflow = _load(REPO / ".github" / "workflows" / "vulnerabilities.yml")
    runs = "\n".join(str(step.get("run", "")) for step in _steps(workflow))
    assert "pip-audit -r ci-constraints-requirements.txt --no-deps --disable-pip" in runs
    assert "pip-audit --skip-editable" in runs
    assert "bandit -q -c pyproject.toml -r src" in runs  # the same command as `make bandit`
    assert "schedule" in _triggers(workflow)


def test_dependabot_waits_before_proposing_a_release() -> None:
    config = _load(REPO / ".github" / "dependabot.yml")
    for update in config["updates"]:
        assert update["cooldown"]["default-days"] >= 7, update["package-ecosystem"]
