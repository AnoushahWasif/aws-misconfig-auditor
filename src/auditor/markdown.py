"""report.md, for people.

Names in the export are chosen by whoever controls the account, so every value is escaped. A bucket
called `[Fix it](https://evil.example)` shows as that text, not as a link, and a role name with a
newline in it can't start a fake heading or finding.
"""

import re
import string
from datetime import UTC, datetime

from auditor import __version__
from auditor.findings import Finding, Rule
from auditor.report import SCOPE_NOTE, Report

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


def _by_rule(findings: list[Finding]) -> list[tuple[Rule, list[Finding]]]:
    """Group findings under their rule, keeping the order of each rule's most severe finding."""
    groups: dict[str, tuple[Rule, list[Finding]]] = {}
    for finding in findings:
        groups.setdefault(finding.rule.id, (finding.rule, []))[1].append(finding)
    return list(groups.values())


def _finding(finding: Finding) -> list[str]:
    review = " " + text("Needs review.") if finding.needs_review else ""
    lines = [
        f"- **{finding.level.value.capitalize()}** {code(finding.resource)}: "
        f"{text(finding.detail)}{review}"
    ]
    for key, value in finding.evidence.items():
        lines.append(f"  - {text(key)}: {code(value)}")
    return lines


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
        "## Summary",
        "",
        "| Level | Findings |",
        "|---|---|",
    ]
    for severity, count in report.counts().items():
        lines.append(f"| {severity.value.capitalize()} | {count} |")
    needs_review = sum(finding.needs_review for finding in report.findings)
    lines += [
        "",
        f"{len(report.findings)} findings, {needs_review} needing review\\. "
        f"{len(report.rules) - len(report.not_checked)} of {len(report.rules)} rules ran\\.",
        "",
        "## Findings",
        "",
    ]
    if not report.findings:
        lines += ["No findings\\.", ""]
    for rule, findings in _by_rule(report.findings):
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
        for finding in findings:
            lines += _finding(finding)
        lines.append("")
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
