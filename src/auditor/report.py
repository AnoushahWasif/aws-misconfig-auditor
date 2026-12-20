"""The result of one scan, in the shape every report format is written from."""

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from auditor import __version__
from auditor.findings import Check, Finding, Rule, ScanResult, Severity, Skipped
from auditor.loader import Export, Gap
from auditor.models import Manifest

# Bumped when a field is removed or changes meaning, so readers can refuse a shape they don't know.
JSON_FORMAT = 1

SCOPE_NOTE = (
    "Only identity policies were evaluated. SCPs and permission boundaries may block some of what "
    "is reported here."
)


@dataclass(frozen=True)
class Report:
    manifest: Manifest
    gaps: list[Gap]
    findings: list[Finding]
    not_checked: list[Skipped]
    rules: list[Rule]
    generated_at: datetime

    def counts(self) -> dict[Severity, int]:
        found = Counter(finding.level for finding in self.findings)
        return {severity: found[severity] for severity in Severity}


def build(
    export: Export, result: ScanResult, checks: Iterable[Check], generated_at: datetime
) -> Report:
    return Report(
        manifest=export.manifest,
        gaps=list(export.gaps),
        findings=list(result.findings),
        not_checked=list(result.not_checked),
        rules=[check.rule for check in checks],
        generated_at=generated_at,
    )


def _finding(finding: Finding) -> dict[str, Any]:
    rule = finding.rule
    return {
        "rule": rule.id,
        "title": rule.title,
        "level": finding.level.value,
        "rule_severity": rule.severity.value,
        "needs_review": finding.needs_review,
        "resource": finding.resource,
        "detail": finding.detail,
        "evidence": dict(finding.evidence),
        "why": rule.why,
        "fix": rule.fix,
        "cis": rule.cis,
    }


def to_json(report: Report) -> str:
    manifest = report.manifest
    cred_report = manifest.credential_report_generated_at
    data = {
        "format": JSON_FORMAT,
        "tool": {"name": "aws-misconfig-auditor", "version": __version__},
        "generated_at": report.generated_at.isoformat(),
        "export": {
            "account_id": manifest.account_id,
            "partition": manifest.partition,
            "regions": list(manifest.regions),
            "collected_at": manifest.collected_at.isoformat(),
            "collected_by": manifest.tool_version,
            "credential_report_generated_at": cred_report.isoformat() if cred_report else None,
        },
        "scope_note": SCOPE_NOTE,
        "summary": {
            "findings": len(report.findings),
            "by_level": {severity.value: n for severity, n in report.counts().items()},
            "needs_review": sum(finding.needs_review for finding in report.findings),
            "rules": len(report.rules),
            "rules_not_checked": len(report.not_checked),
            "files_not_loaded": len(report.gaps),
        },
        "findings": [_finding(finding) for finding in report.findings],
        "not_checked": [
            {"rule": skipped.rule.id, "reason": skipped.reason} for skipped in report.not_checked
        ],
        "files_not_loaded": [{"file": gap.file, "reason": gap.reason} for gap in report.gaps],
    }
    return json.dumps(data, indent=2) + "\n"


def write(report: Report, out: Path) -> list[Path]:
    """Write every report format into out, creating it if needed. Returns the files written."""
    out.mkdir(parents=True, exist_ok=True)
    path = out / "report.json"
    path.write_text(to_json(report), encoding="utf-8", newline="\n")
    return [path]
