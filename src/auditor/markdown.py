"""report.md, for people.

Names in the export are chosen by whoever controls the account, so every value is escaped. A bucket
called `[Fix it](https://evil.example)` shows as that text, not as a link, and a role name with a
newline in it can't start a fake heading or finding.
"""

import re
import string
from datetime import UTC, datetime

from auditor import __version__
from auditor.explainer import Explanation
from auditor.findings import Finding, Rule
from auditor.report import SCOPE_NOTE, Report
from auditor.risks import AcceptedRisk, Status

_PUNCTUATION = frozenset(string.punctuation)
_BACKTICKS = re.compile(r"`+")


def _printable(value: str) -> str:
    return "".join(char if char.isprintable() else "?" for char in value)


def text(value: str) -> str:
    """Markdown that renders as exactly this text. CommonMark lets any ASCII punctuation be
    backslash-escaped, so escaping all of it leaves nothing that can start a link, tag or list."""
    out = []
    for char in _printable(value):
        out.append("\\" + char if char in _PUNCTUATION else char)
    return "".join(out)


def code(value: str) -> str:
    """An inline code span. Nothing inside one is parsed, so it only has to be closed safely."""
    clean = _printable(value)
    if not clean:
        return text("(empty)")
    longest = max((len(run) for run in _BACKTICKS.findall(clean)), default=0)
    fence = "`" * (longest + 1)
    # CommonMark strips one space from each end, so a value starting with a backtick can't merge
    # with the fence.
    pad = " " if clean[0] in "` " or clean[-1] in "` " else ""
    return f"{fence}{pad}{clean}{pad}{fence}"


def _time(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _by_rule(
    findings: list[Finding], explanations: list[Explanation] | None
) -> list[tuple[Rule, list[tuple[Finding, Explanation | None]]]]:
    """Group findings under their rule, keeping the order of each rule's most severe finding."""
    groups: dict[str, tuple[Rule, list[tuple[Finding, Explanation | None]]]] = {}
    for i, finding in enumerate(findings):
        explanation = explanations[i] if explanations else None
        groups.setdefault(finding.rule.id, (finding.rule, []))[1].append((finding, explanation))
    return list(groups.values())


def _finding(
    finding: Finding, explanation: Explanation | None, accepted: AcceptedRisk | None = None
) -> list[str]:
    review = " " + text("Needs review.") if finding.needs_review else ""
    lines = [
        f"- **{finding.level.value.capitalize()}** {code(finding.resource)}: "
        f"{text(finding.detail)}{review}"
    ]
    if accepted is not None:
        lines.append(
            f"  - **Accepted** until {text(accepted.expires.isoformat())} by "
            f"{text(accepted.owner)}: {text(accepted.reason)}"
        )
    for key, value in finding.evidence.items():
        lines.append(f"  - {text(key)}: {code(value)}")
    lines.append(f"  - id: {code(finding.id)}")
    if explanation is not None and explanation.source == "model":
        lines.append(f"  - Explanation: {text(explanation.summary)} {text(explanation.impact)}")
        for n, step in enumerate(explanation.steps, 1):
            lines.append(f"    {n}. {text(step)}")
    elif explanation is not None:
        lines.append(f"  - Explanation: rule text used, {text(explanation.fallback_reason or '')}")
    return lines


def _explainer_lines(report: Report) -> list[str]:
    run, explanations = report.explainer, report.explanations
    if run is None or explanations is None:
        return []
    used = sum(e.source == "model" for e in explanations)
    digest = f" \\({text(run.digest[:12])}\\)" if run.digest else ""
    lines = [
        f"Explanations by {text(run.model)}{digest}: {used} from the model, "
        f"{len(explanations) - used} from rule text\\. Model text was checked for identifiers "
        "and wording, not for correctness\\. Review a fix before applying it\\.",
        "",
    ]
    if run.problem:
        lines[0:0] = [f"The model wasn't used: {text(run.problem)}\\.", ""]
    return lines


_STATUS = {
    Status.ACCEPTED: "Accepted",
    Status.EXPIRED: "Expired, so its finding counts again",
    Status.STALE: "Stale: no finding has this id",
    Status.MISMATCH: "Mismatch: the id belongs to a finding on another resource",
}


def _risk_lines(report: Report) -> list[str]:
    if report.risks is None:
        return []
    source = f" from {code(report.risks_file)}" if report.risks_file else ""
    lines = ["## Accepted risks", "", f"Every entry{source}, whether or not it matched\\.", ""]
    if not report.risks.outcomes:
        lines += ["The file has no entries\\.", ""]
    for outcome in report.risks.outcomes:
        risk = outcome.risk
        lines += [
            f"- **{text(_STATUS[outcome.status])}** {code(risk.id)} on {code(risk.resource)}",
            f"  - Owner {text(risk.owner)}, expires {text(risk.expires.isoformat())}: "
            f"{text(risk.reason)}",
        ]
        if outcome.status is Status.STALE and outcome.finding_id:
            lines.append(
                f"  - The same rule and resource now have {code(outcome.finding_id)}\\. "
                "Check it's the same problem and update the id\\."
            )
    return [*lines, ""]


REDACTED_NOTE = (
    "Redacted: names, account ids, key ids, IP ranges and emails from the export are replaced "
    "with placeholders. Finding ids are those of the real findings."
)


def _redacted_lines(report: Report) -> list[str]:
    return [f"> {text(REDACTED_NOTE)}", ""] if report.redacted else []


def to_markdown(report: Report) -> str:
    manifest = report.manifest
    lines = [
        "# AWS misconfiguration report",
        "",
        f"Account {text(manifest.account_id)} \\({text(manifest.partition)}\\), "
        f"regions {text(', '.join(manifest.regions))}\\.",
        "",
        f"Collected {text(_time(manifest.collected_at))} by auditor "
        f"{text(manifest.tool_version)}\\. Report made {text(_time(report.generated_at))} by "
        f"auditor {text(__version__)}\\.",
        "",
        f"> {text(SCOPE_NOTE)}",
        "",
        *_redacted_lines(report),
        *_explainer_lines(report),
        "## Summary",
        "",
        "| Level | Findings |",
        "|---|---|",
    ]
    for severity, count in report.counts().items():
        lines.append(f"| {severity.value.capitalize()} | {count} |")
    needs_review = sum(finding.needs_review for finding in report.findings)
    accepted = sum(report.accepted(finding) is not None for finding in report.findings)
    lines += [
        "",
        f"{len(report.findings)} findings, {needs_review} needing review, {accepted} accepted\\. "
        f"{len(report.rules) - len(report.not_checked)} of {len(report.rules)} rules ran\\.",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines += ["No findings\\.", ""]
    for rule, findings in _by_rule(report.findings, report.explanations):
        cis = f" CIS AWS Foundations v5\\.0\\.0: {text(rule.cis)}\\." if rule.cis else ""
        lines += [
            f"### {text(rule.id)}: {text(rule.title)}",
            "",
            f"Rule severity {rule.severity.value}\\.{cis}",
            "",
            f"**Why it matters:** {text(rule.why)}",
            "",
            f"**Fix:** {text(rule.fix)}",
            "",
        ]
        for finding, explanation in findings:
            lines += _finding(finding, explanation, report.accepted(finding))
        lines.append("")
    lines += _risk_lines(report)
    if report.not_checked:
        lines += ["## Rules not checked", ""]
        for skipped in report.not_checked:
            lines.append(f"- {text(skipped.rule.id)}: {text(skipped.reason)}")
        lines.append("")
    if report.gaps:
        lines += ["## Files not loaded", ""]
        for gap in report.gaps:
            lines.append(f"- {code(gap.file)}: {text(gap.reason)}")
        lines.append("")
    return "\n".join(lines)
