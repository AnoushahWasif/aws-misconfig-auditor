"""The result of one scan, in the shape every report format is written from."""

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from auditor import __version__
from auditor.explainer import Explanation, Run
from auditor.findings import Check, Finding, Rule, ScanResult, Severity, Skipped
from auditor.loader import Export, Gap
from auditor.models import Manifest
from auditor.risks import AcceptedRisk, Applied, Status

# Bumped when a field is removed or changes meaning, so readers can refuse a shape they don't know.
# 2: every finding has a stable "id" (rule, resource and key), for diffs and accepted risks.
JSON_FORMAT = 2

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
    # One per finding, in the same order, when the scan ran with --explain.
    explanations: list[Explanation] | None = None
    explainer: Run | None = None
    # Set when the scan ran with --accepted-risks.
    risks: Applied | None = None
    risks_file: str | None = None
    # True when names, account ids and addresses from the export were replaced (scan --redact).
    redacted: bool = False

    def accepted(self, finding: Finding) -> AcceptedRisk | None:
        return self.risks.acceptance(finding) if self.risks else None

    def counts(self) -> dict[Severity, int]:
        found = Counter(finding.level for finding in self.findings)
        return {severity: found[severity] for severity in Severity}


def build(
    export: Export,
    result: ScanResult,
    checks: Iterable[Check],
    generated_at: datetime,
    explanations: list[Explanation] | None = None,
    explainer: Run | None = None,
    risks: Applied | None = None,
    risks_file: str | None = None,
) -> Report:
    if explanations is not None and len(explanations) != len(result.findings):
        raise ValueError("one explanation per finding")
    return Report(
        manifest=export.manifest,
        gaps=list(export.gaps),
        findings=list(result.findings),
        not_checked=list(result.not_checked),
        rules=[check.rule for check in checks],
        generated_at=generated_at,
        explanations=explanations,
        explainer=explainer,
        risks=risks,
        risks_file=risks_file,
    )


def _acceptance(risk: AcceptedRisk | None) -> dict[str, str] | None:
    if risk is None:
        return None
    return {"owner": risk.owner, "reason": risk.reason, "expires": risk.expires.isoformat()}


def _risks(report: Report) -> dict[str, Any] | None:
    if report.risks is None:
        return None
    return {
        "file": report.risks_file,
        "counts": {status.value: report.risks.count(status) for status in Status},
        "entries": [
            {
                "id": outcome.risk.id,
                "rule": outcome.risk.rule,
                "resource": outcome.risk.resource,
                "owner": outcome.risk.owner,
                "reason": outcome.risk.reason,
                "expires": outcome.risk.expires.isoformat(),
                "status": outcome.status.value,
                # The finding it applies to; for a stale entry, the one it probably meant.
                "finding": outcome.finding_id,
            }
            for outcome in report.risks.outcomes
        ],
    }


def _finding(
    finding: Finding, explanation: Explanation | None, accepted: AcceptedRisk | None
) -> dict[str, Any]:
    rule = finding.rule
    data = {
        "id": finding.id,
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
        "accepted": _acceptance(accepted),
    }
    if explanation is not None:
        data["explanation"] = asdict(explanation)
    return data


def _explainer(report: Report) -> dict[str, Any] | None:
    run = report.explainer
    if run is None or report.explanations is None:
        return None
    used = sum(e.source == "model" for e in report.explanations)
    return {
        "model": run.model,
        "digest": run.digest,
        "limit": run.limit,
        "problem": run.problem,
        "from_model": used,
        "from_rule_text": len(report.explanations) - used,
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
        "redacted": report.redacted,
        "scope_note": SCOPE_NOTE,
        "summary": {
            "findings": len(report.findings),
            "by_level": {severity.value: n for severity, n in report.counts().items()},
            "needs_review": sum(finding.needs_review for finding in report.findings),
            "accepted": sum(report.accepted(finding) is not None for finding in report.findings),
            "rules": len(report.rules),
            "rules_not_checked": len(report.not_checked),
            "files_not_loaded": len(report.gaps),
        },
        "explainer": _explainer(report),
        "findings": [
            _finding(
                finding,
                report.explanations[i] if report.explanations else None,
                report.accepted(finding),
            )
            for i, finding in enumerate(report.findings)
        ],
        "accepted_risks": _risks(report),
        "not_checked": [
            {"rule": skipped.rule.id, "reason": skipped.reason} for skipped in report.not_checked
        ],
        "files_not_loaded": [{"file": gap.file, "reason": gap.reason} for gap in report.gaps],
    }
    return json.dumps(data, indent=2) + "\n"
