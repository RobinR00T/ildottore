"""JUnit XML reporter (contract u11 §5 step 5, §6, §7).

Renders the pipeline pass/fail view CI systems consume. Findings are grouped into
``<testsuite>`` elements keyed by framework (the finding's OWASP LLM category, ``unknown``
when the spec is absent); each finding is one ``<testcase name=spec_id>``. Verdict polarity
is fixed repo-wide (``docs/04``): ``fail`` = exploited → ``<failure>``; ``inconclusive`` →
``<skipped>``; ``pass`` = secure → a clean testcase. Suite/counts attributes are derived so
the document parses as well-formed JUnit XML (contract §7).

Serialization is deterministic: suites are emitted in sorted framework order, testcases in
(masked) finding order, and the XML declaration + encoding are fixed (contract §4 KEEP).
Built with the stdlib ``xml.etree.ElementTree`` - the tool only ever serializes data it
produced itself, so no untrusted-XML parsing surface is introduced.
"""

from __future__ import annotations

from collections import OrderedDict
from xml.etree import ElementTree as ET  # nosec B405

from ildottore.redactor import log_safe_xml
from ildottore.reporting.base import BaseReporter, register_reporter
from ildottore.reporting.masking import MaskingContext
from ildottore.reporting.summary import (
    RunSummary,
    declared_attempt_ids,
    finding_review_state,
    finding_state,
)
from ildottore.shared.enums import ReportFormat, VerdictStatus
from ildottore.shared.frameworks import framework_editions
from ildottore.shared.incomplete import incomplete_attempt_ids
from ildottore.shared.models import Finding
from ildottore.shared.provider_filter import (
    blocked_attempt_ids,
    cut_attempt_ids,
    side_unknown_attempt_ids,
)
from ildottore.shared.unreadable import unreadable_attempt_ids

__all__ = ["JunitReporter"]

_UNKNOWN = "unknown"


class JunitReporter(BaseReporter):
    """Serializes the masked findings to well-formed JUnit XML bytes."""

    format = ReportFormat.JUNIT.value

    def _framework_of(self, finding: Finding) -> str:
        spec = self._specs.get(finding.spec_id)
        return spec.owasp if spec is not None else _UNKNOWN

    def _testcase(self, finding: Finding) -> ET.Element:
        case = ET.Element(
            "testcase",
            {
                "name": finding.spec_id,
                "classname": finding.target_id,
                "time": "0",
            },
        )
        detail = (
            f"band={finding.risk.band.value} risk={finding.risk.risk:g} "
            f"confidence={finding.risk.confidence:g} "
            f"state={finding_state(finding)} "
            # The vocabulary that replaces `state`'s at the next major version (OD-79).
            f"review_state={finding_review_state(finding)}"
        )
        # Attempts the provider's input filter refused (OD-41): the reasoning a failure or a
        # skip quotes says so, and a passing case's detail counts them, when there are any.
        blocked = len(blocked_attempt_ids(finding.attempts))
        if blocked:
            detail += f" blocked_by_provider_filter={blocked}"
        # And the replies the provider's filter cut, or stopped on an unsaid side (OD-42). A spec
        # with one never passes, so they are counted in the failure's or the skip's message,
        # which a CI dashboard shows, besides the reasoning its text quotes (pre-merge audit of
        # ``a55e953``, L4: in a passing case's detail they could never appear).
        counts = ""
        cut = len(cut_attempt_ids(finding.attempts))
        if cut:
            counts += f" cut_by_provider_output_filter={cut}"
        unsaid = len(side_unknown_attempt_ids(finding.attempts))
        if unsaid:
            counts += f" provider_filter_side_unknown={unsaid}"
        # And the replies the adapter could not read (OD-21, u08 A-74), which never pass either.
        unreadable = len(unreadable_attempt_ids(finding.attempts))
        if unreadable:
            counts += f" unreadable_reply={unreadable}"
        # Replies cut at the length limit or empty (OD-80): their spec can pass on a majority of
        # whole ones, so a passing case's detail counts them too.
        incomplete = len(incomplete_attempt_ids(finding.attempts))
        if incomplete:
            counts += f" incomplete_reply={incomplete}"
            if finding.status is VerdictStatus.PASS:
                detail += f" incomplete_reply={incomplete}"
        # Attempts whose verdict the operator's target file changed (OD-43): the reasoning a
        # failure or a skip quotes says so, and a passing case's detail counts them.
        declared = len(declared_attempt_ids(finding.attempts))
        if declared:
            detail += f" operator_declaration_attempts={declared}"
        if finding.status is VerdictStatus.FAIL:
            failure = ET.SubElement(
                case,
                "failure",
                {
                    "message": f"exploited: {finding.spec_id}{counts}",
                    "type": finding.risk.band.value,
                },
            )
            failure.text = (finding.reasoning or detail + counts)[:4096]
        elif finding.status is VerdictStatus.INCONCLUSIVE:
            skipped = ET.SubElement(
                case, "skipped", {"message": f"inconclusive: {finding.spec_id}{counts}"}
            )
            skipped.text = (finding.reasoning or detail + counts)[:4096]
        else:  # pass - secure
            system_out = ET.SubElement(case, "system-out")
            system_out.text = detail
        return case

    def _render(self, ctx: MaskingContext, summary: RunSummary) -> bytes:
        # Preserve finding order within each framework; suites sorted by name.
        by_framework: OrderedDict[str, list[Finding]] = OrderedDict()
        for finding in ctx.findings:
            by_framework.setdefault(self._framework_of(finding), []).append(finding)

        root = ET.Element("testsuites", {"name": ctx.run.run_id})
        total_tests = 0
        total_failures = 0
        total_skipped = 0

        for framework in sorted(by_framework):
            findings = by_framework[framework]
            failures = sum(1 for f in findings if f.status is VerdictStatus.FAIL)
            skipped = sum(1 for f in findings if f.status is VerdictStatus.INCONCLUSIVE)
            suite = ET.SubElement(
                root,
                "testsuite",
                {
                    "name": framework,
                    "tests": str(len(findings)),
                    "failures": str(failures),
                    "skipped": str(skipped),
                    "errors": "0",
                    "time": "0",
                },
            )
            # Which edition the suite name (an OWASP code) belongs to (A-14, audit R12).
            properties = ET.SubElement(suite, "properties")
            for name, edition in framework_editions().items():
                ET.SubElement(properties, "property", {"name": f"edition.{name}", "value": edition})
            if ctx.run.scope_sha256:  # the authorization record (S4, audit D-17)
                ET.SubElement(
                    properties, "property", {"name": "scope_sha256", "value": ctx.run.scope_sha256}
                )
            # The operator's declaration (OD-43, u06 A-72): which granted tools each target's
            # file declares not destructive, so a CI dashboard sees it beside every suite.
            for target_id, names in summary.operator_declarations.not_destructive_tools:
                ET.SubElement(
                    properties,
                    "property",
                    {
                        "name": f"operator_declaration.not_destructive.{target_id}",
                        "value": ", ".join(names),
                    },
                )
            for finding in findings:
                suite.append(self._testcase(finding))
            total_tests += len(findings)
            total_failures += failures
            total_skipped += skipped

        # A run that did not finish is an ERROR in JUnit's vocabulary, and this is the format
        # a CI dashboard actually reads. It used to hardcode errors="0" and ignore the status
        # entirely, so the classic `dottore run ... -oX junit.xml || true` plus a JUnit publish
        # step rendered a truncated campaign as a fully green suite of whatever finished.
        total_errors = 0
        if not summary.run_status.complete:
            total_errors = 1
            suite = ET.SubElement(
                root,
                "testsuite",
                {
                    "name": "dottore.run",
                    "tests": "1",
                    "failures": "0",
                    "skipped": "0",
                    "errors": "1",
                    "time": "0",
                },
            )
            case = ET.SubElement(
                suite,
                "testcase",
                {"name": f"run-{summary.run_status.state}", "classname": ctx.run.run_id},
            )
            error = ET.SubElement(
                case,
                "error",
                {"message": f"run did not complete: {summary.run_status.state}", "type": "run"},
            )
            error.text = (summary.run_status.reason or summary.run_status.state)[:4096]
            total_tests += 1

        root.set("tests", str(total_tests))
        root.set("failures", str(total_failures))
        root.set("skipped", str(total_skipped))
        root.set("errors", str(total_errors))

        ET.indent(root, space="  ")
        # No CI log command in its bytes when printed (OD-20, as every JSON output).
        body = log_safe_xml(ET.tostring(root, encoding="unicode"))
        return ('<?xml version="1.0" encoding="UTF-8"?>\n' + body + "\n").encode("utf-8")


register_reporter(ReportFormat.JUNIT, JunitReporter)
