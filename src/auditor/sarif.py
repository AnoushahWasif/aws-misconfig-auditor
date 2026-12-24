"""report.sarif, SARIF 2.1.0 for GitHub code scanning.

Findings are about cloud resources, not lines of code, so each result points at the export file it
came from and names the resource as a logical location.
"""

import json
from typing import Any

from auditor import __version__
from auditor.findings import Finding, Rule, Severity
from auditor.loader import MANIFEST
from auditor.report import SCOPE_NOTE, Report
from auditor.risks import AcceptedRisk

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/AnoushahWasif/aws-misconfig-auditor"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
# GitHub's bands: over 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def message(value: str) -> str:
    """Plain SARIF message text that shows as exactly this value.

    The spec (3.11.5, 3.11.6) reads `{0}` as a placeholder and `[text](uri)` as a link, so a role
    named `[Fix it](https://evil.example)` would become a link in a viewer. Braces are doubled and
    brackets and backslashes are escaped, which leaves no `[` that can open a link.
    """
    out = []
    for char in value:
        if char in "{}":
            out.append(char * 2)
        elif char in "[]\\":
            out.append("\\" + char)
        else:
            out.append(char)
    return "".join(out)


def _rule(rule: Rule) -> dict[str, Any]:
    tags = ["security", "aws"]
    if rule.cis:
        tags.append(f"CIS AWS Foundations v5.0.0 {rule.cis}")
    return {
        "id": rule.id,
        "shortDescription": {"text": message(rule.title)},
        "fullDescription": {"text": message(rule.why)},
        "help": {"text": message(rule.fix)},
        "defaultConfiguration": {"level": _LEVEL[rule.severity]},
        "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[rule.severity]},
    }


def _result(
    finding: Finding, rule_index: int, accepted: AcceptedRisk | None = None
) -> dict[str, Any]:
    text = message(finding.detail)
    if finding.needs_review:
        text += " Needs review."
    source = finding.rule.needs[0] if finding.rule.needs else MANIFEST
    result: dict[str, Any] = {
        "ruleId": finding.rule.id,
        "ruleIndex": rule_index,
        "level": _LEVEL[finding.level],
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {"artifactLocation": {"uri": source, "uriBaseId": "EXPORT"}},
                "logicalLocations": [{"fullyQualifiedName": finding.resource, "kind": "resource"}],
            }
        ],
        # The finding id leaves out the detail, whose ages change every run, so GitHub keeps one
        # alert per problem instead of opening a new one each scan.
        "partialFingerprints": {"primaryLocationLineHash": finding.id},
        "properties": {
            "resource": finding.resource,
            "severity": finding.level.value,
            "needsReview": finding.needs_review,
            "evidence": dict(finding.evidence),
        },
    }
    if accepted is not None:
        # Spec 3.35: an external suppression, accepted, so viewers can show it as dismissed. An
        # expired entry gives no suppression and the result is active again.
        result["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": f"{accepted.reason} Owner: {accepted.owner}. "
                f"Accepted until {accepted.expires.isoformat()}.",
            }
        ]
    return result


def to_sarif(report: Report) -> str:
    rules = report.rules
    index = {rule.id: i for i, rule in enumerate(rules)}

    results = [
        _result(finding, index[finding.rule.id], report.accepted(finding))
        for finding in report.findings
    ]

    notifications = [
        {
            "level": "warning",
            "message": {"text": message(f"Not checked: {skipped.reason}")},
            "associatedRule": {"id": skipped.rule.id, "index": index[skipped.rule.id]},
        }
        for skipped in report.not_checked
    ] + [
        {"level": "warning", "message": {"text": message(f"{gap.file} not loaded: {gap.reason}")}}
        for gap in report.gaps
    ]

    manifest = report.manifest
    log = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "aws-misconfig-auditor",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [_rule(rule) for rule in rules],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.generated_at.isoformat(),
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "results": results,
                "properties": {
                    "accountId": manifest.account_id,
                    "partition": manifest.partition,
                    "regions": list(manifest.regions),
                    "collectedAt": manifest.collected_at.isoformat(),
                    "scopeNote": SCOPE_NOTE,
                    "redacted": report.redacted,
                },
            }
        ],
    }
    return json.dumps(log, indent=2) + "\n"
