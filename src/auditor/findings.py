"""Rules, the findings they report, and running them over an export.

A rule that can't run, because its file is missing or the export can't answer the question, is
listed as not checked. It never passes quietly.
"""

import hashlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import Enum

from auditor.loader import Export

# Rule ids are a short prefix and a number: IAM-004, S3-001. Finding ids add 12 hex characters.
RULE_ID = r"[A-Z][A-Z0-9]{1,4}-\d{3}"
FINDING_ID = RULE_ID + r"-[0-9a-f]{12}"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return _RANK[self]


_RANK = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    why: str
    fix: str
    # Export files the rule reads. If any is missing, the rule is not checked.
    needs: tuple[str, ...]
    # CIS AWS Foundations Benchmark v5.0.0 recommendation, where one applies.
    cis: str | None = None


@dataclass(frozen=True)
class Finding:
    rule: Rule
    resource: str
    detail: str
    # The exact values that triggered the rule, shown as they are in the export.
    evidence: dict[str, str] = field(default_factory=dict)
    # True when a Condition or policy variable means the export can't settle it.
    needs_review: bool = False
    # Set when this finding is more or less severe than the rule's usual level.
    severity: Severity | None = None
    # Tells apart findings of one rule on one resource, such as "access_key_2". Empty when a rule
    # reports a resource at most once. Never put ages, counts or prose here: the id must not
    # change between runs while the problem stays the same.
    key: str = ""
    # Set on a redacted copy, so it keeps the real finding's id: fingerprints and accepted risks
    # still match after the resource text is replaced.
    pinned_id: str | None = field(default=None, compare=False, repr=False)

    @property
    def level(self) -> Severity:
        return self.severity or self.rule.severity

    @property
    def id(self) -> str:
        """Same problem, same id, on every run: what accepted risks and diffs match on."""
        if self.pinned_id is not None:
            return self.pinned_id
        digest = hashlib.sha256(f"{self.rule.id}\n{self.resource}\n{self.key}".encode())
        return f"{self.rule.id}-{digest.hexdigest()[:12]}"


class NotChecked(Exception):
    """Raised by a check that can't decide from this export. The message says why."""


type CheckFn = Callable[[Export], Iterable[Finding]]


@dataclass(frozen=True)
class Check:
    rule: Rule
    run: CheckFn


@dataclass(frozen=True)
class Skipped:
    rule: Rule
    reason: str


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    not_checked: list[Skipped]


def run_checks(export: Export, checks: Iterable[Check]) -> ScanResult:
    missing = {gap.file for gap in export.gaps}
    findings: list[Finding] = []
    not_checked: list[Skipped] = []
    for check in checks:
        absent = [name for name in check.rule.needs if name in missing]
        if absent:
            not_checked.append(Skipped(check.rule, f"{', '.join(absent)} not loaded"))
            continue
        try:
            findings.extend(check.run(export))
        except NotChecked as e:
            not_checked.append(Skipped(check.rule, str(e)))
    findings.sort(key=lambda f: (f.level.rank, f.rule.id, f.resource, f.key))
    return ScanResult(_one_per_id(findings), not_checked)


def _one_per_id(findings: list[Finding]) -> list[Finding]:
    """Same id means same rule, resource and key: the same problem. An export can repeat a row
    (two trust principals from one account, a duplicated credential report line), so keep the
    first, which the sort makes the most severe, instead of failing the scan."""
    seen: set[str] = set()
    kept = []
    for finding in findings:
        if finding.id not in seen:
            seen.add(finding.id)
            kept.append(finding)
    return kept
