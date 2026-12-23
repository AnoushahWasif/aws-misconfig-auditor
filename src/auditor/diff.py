"""Compare two scans of one account: what's new, fixed, still open, or can't be told.

A finding that's missing from the newer report is only fixed if the newer scan could have seen it.
If its rule was skipped, or its region wasn't collected, it's "not checked now" instead.
"""

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from auditor.findings import FINDING_ID, RULE_ID

MAX_BYTES = 50_000_000
MAX_FINDINGS = 100_000


class DiffError(ValueError):
    pass


class _Model(BaseModel):
    # Later versions may add fields; only the ones read here are checked.
    model_config = ConfigDict(extra="ignore", frozen=True)


class Acceptance(_Model):
    owner: str
    reason: str
    expires: str


class ReportFinding(_Model):
    id: str = Field(pattern=f"^{FINDING_ID}$")
    rule: str = Field(pattern=f"^{RULE_ID}$")
    title: str
    level: Literal["critical", "high", "medium", "low"]
    resource: str
    detail: str
    accepted: Acceptance | None = None


class ReportExport(_Model):
    account_id: str = Field(pattern=r"^\d{12}$")
    partition: str
    regions: list[str]
    collected_at: AwareDatetime


class Skipped(_Model):
    rule: str
    reason: str


class Tool(_Model):
    version: str = Field(pattern=r"^[0-9A-Za-z.+\-]{1,64}$")


class ScanReport(_Model):
    format: Literal[2]
    tool: Tool
    generated_at: AwareDatetime
    export: ReportExport
    findings: list[ReportFinding] = Field(max_length=MAX_FINDINGS)
    not_checked: list[Skipped]


def read(path: Path) -> ScanReport:
    """A report.json, or a folder holding one."""
    if path.is_dir():
        path = path / "report.json"
    try:
        size = path.stat().st_size
        raw = path.read_bytes() if size <= MAX_BYTES else b""
    except OSError as e:
        raise DiffError(f"can't read {path}: {e.strerror or e}") from e
    if size > MAX_BYTES:
        raise DiffError(f"{path} is over {MAX_BYTES:,} bytes")
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise DiffError(f"{path} isn't JSON") from e
    try:
        report = ScanReport.model_validate(data)
    except ValidationError as e:
        problem = e.errors()[0]
        where = ".".join(str(part) for part in problem["loc"]) or "report"
        raise DiffError(f"{path}: {where}: {problem['msg']}") from e
    ids = [f.id for f in report.findings]
    if len(set(ids)) != len(ids):
        raise DiffError(f"{path} lists a finding id more than once")
    return report


class Change(Enum):
    NEW = "new"
    NOT_CHECKED = "not checked now"
    FIXED = "fixed"
    OPEN = "still open"


@dataclass(frozen=True)
class Entry:
    change: Change
    # The newer report's finding when it has one, else the older one's.
    finding: ReportFinding
    # Set when the finding is in both reports at different levels.
    was_level: str | None = None
    # Why a missing finding can't be called fixed.
    why: str | None = None


@dataclass(frozen=True)
class Diff:
    old: ScanReport
    new: ScanReport
    entries: list[Entry]

    def of(self, change: Change) -> list[Entry]:
        return [e for e in self.entries if e.change is change]

    @property
    def version_note(self) -> str | None:
        """A rule or key renamed between versions changes ids, so an old id can look fixed."""
        old, new = self.old.tool.version, self.new.tool.version
        if old == new:
            return None
        return (
            f"The reports come from auditor {old} and {new}. If a rule or its key changed "
            "between them, a finding can show as fixed and new under two ids."
        )


_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_ORDER = {change: i for i, change in enumerate(Change)}


def _region(resource: str) -> str | None:
    """arn:partition:service:region:account:resource. IAM and S3 ARNs leave the region empty."""
    parts = resource.split(":", 5)
    if len(parts) == 6 and parts[0] == "arn" and parts[3]:
        return parts[3]
    return None


def _unseen(finding: ReportFinding, new: ScanReport) -> str | None:
    skipped = {s.rule: s.reason for s in new.not_checked}
    if finding.rule in skipped:
        return f"{finding.rule} wasn't checked: {skipped[finding.rule]}"
    region = _region(finding.resource)
    if region is not None and region not in new.export.regions:
        return f"region {region} wasn't collected"
    return None


def compare(old: ScanReport, new: ScanReport) -> Diff:
    if (old.export.partition, old.export.account_id) != (
        new.export.partition,
        new.export.account_id,
    ):
        raise DiffError(
            f"the reports are for different accounts ({old.export.account_id} and "
            f"{new.export.account_id})"
        )
    if old.export.collected_at > new.export.collected_at:
        raise DiffError(
            "the old report's export was collected after the new one's; are they swapped?"
        )
    before = {f.id: f for f in old.findings}
    after = {f.id: f for f in new.findings}
    entries = []
    for fid, finding in after.items():
        earlier = before.get(fid)
        if earlier is None:
            entries.append(Entry(Change.NEW, finding))
        else:
            moved = earlier.level if earlier.level != finding.level else None
            entries.append(Entry(Change.OPEN, finding, was_level=moved))
    for fid, finding in before.items():
        if fid in after:
            continue
        why = _unseen(finding, new)
        entries.append(Entry(Change.NOT_CHECKED if why else Change.FIXED, finding, why=why))
    entries.sort(
        key=lambda e: (_ORDER[e.change], _RANK[e.finding.level], e.finding.rule, e.finding.id)
    )
    return Diff(old, new, entries)
