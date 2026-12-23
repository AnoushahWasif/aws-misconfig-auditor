"""Accepted risks: findings someone has looked at and decided to live with, until a date.

The file is TOML, one [[risk]] table per finding:

    [[risk]]
    id = "IAM-004-3f9c2a71b0de"
    rule = "IAM-004"
    resource = "arn:aws:iam::111122223333:user/ci"
    reason = "Rotated by the deploy pipeline; replaced in Q2."
    owner = "platform team"
    expires = 2027-03-31

Rule and resource are stored next to the id because ids aren't promised across versions that
change a rule's key. An entry whose id no longer matches is reported as stale, never dropped.
"""

import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date, datetime
from enum import Enum
from pathlib import Path
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    field_validator,
)

from auditor.findings import Finding

MAX_BYTES = 1_000_000
MAX_ENTRIES = 1_000

# Shown in the terminal and in every report, so no control characters.
Text = Annotated[str, StringConstraints(strip_whitespace=True, pattern=r"^[^\x00-\x1f\x7f]+$")]


class RiskFileError(ValueError):
    pass


class AcceptedRisk(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    id: str = Field(pattern=r"^[A-Z]{2,5}-\d{3}-[0-9a-f]{12}$")
    rule: str = Field(pattern=r"^[A-Z]{2,5}-\d{3}$")
    resource: Annotated[Text, Field(max_length=2048)]
    reason: Annotated[Text, Field(max_length=500)]
    owner: Annotated[Text, Field(max_length=200)]
    expires: date

    @field_validator("expires", mode="before")
    @classmethod
    def _date_only(cls, value: object) -> object:
        # A datetime is a date too, and a time zone would make "expires" mean different days.
        if isinstance(value, datetime):
            raise ValueError("must be a date like 2027-03-31, without a time")
        return value

    @property
    def rule_in_id(self) -> str:
        return self.id.rsplit("-", 1)[0]


def load(path: Path, rules: Iterable[str]) -> list[AcceptedRisk]:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise RiskFileError(f"{path.name} is over {MAX_BYTES:,} bytes")
        data = tomllib.loads(path.read_bytes().decode("utf-8"))
    except OSError as e:
        raise RiskFileError(f"can't read {path}: {e.strerror or e}") from e
    except UnicodeDecodeError as e:
        raise RiskFileError(f"{path.name} isn't UTF-8") from e
    except tomllib.TOMLDecodeError as e:
        raise RiskFileError(f"{path.name} isn't valid TOML: {e}") from e
    return parse(data, rules)


def parse(data: Mapping[str, Any], rules: Iterable[str]) -> list[AcceptedRisk]:
    extra = set(data) - {"risk"}
    if extra:
        raise RiskFileError(f"unknown top-level key {sorted(extra)[0]!r}; use [[risk]] tables")
    entries = data.get("risk", [])
    if not isinstance(entries, list):
        raise RiskFileError("'risk' must be a list of [[risk]] tables")
    if len(entries) > MAX_ENTRIES:
        raise RiskFileError(f"{len(entries):,} entries, more than {MAX_ENTRIES:,}")

    known = set(rules)
    risks: list[AcceptedRisk] = []
    seen: set[str] = set()
    for number, entry in enumerate(entries, start=1):
        try:
            risk = AcceptedRisk.model_validate(entry)
        except ValidationError as e:
            problem = e.errors()[0]
            where = ".".join(str(part) for part in problem["loc"]) or "entry"
            raise RiskFileError(f"risk {number}: {where}: {problem['msg']}") from e
        if risk.rule not in known:
            raise RiskFileError(f"risk {number}: unknown rule {risk.rule}")
        if risk.rule_in_id != risk.rule:
            raise RiskFileError(
                f"risk {number}: id {risk.id} is for {risk.rule_in_id}, not {risk.rule}"
            )
        if risk.id in seen:
            raise RiskFileError(f"risk {number}: {risk.id} is listed twice")
        seen.add(risk.id)
        risks.append(risk)
    return risks


class Status(Enum):
    ACCEPTED = "accepted"
    EXPIRED = "expired"
    STALE = "stale"
    MISMATCH = "mismatch"


@dataclass(frozen=True)
class Outcome:
    risk: AcceptedRisk
    status: Status
    # The finding the entry applies to; for a stale entry, the one it probably meant, if any.
    finding_id: str | None = None


@dataclass(frozen=True)
class Applied:
    outcomes: list[Outcome]

    def acceptance(self, finding: Finding) -> AcceptedRisk | None:
        """The entry that accepts this finding today, if any. Expired ones don't."""
        for outcome in self.outcomes:
            if outcome.status is Status.ACCEPTED and outcome.finding_id == finding.id:
                return outcome.risk
        return None

    def count(self, status: Status) -> int:
        return sum(outcome.status is status for outcome in self.outcomes)


def apply(risks: Iterable[AcceptedRisk], findings: Iterable[Finding], today: date) -> Applied:
    """Sort entries against one scan's findings. Expiry is inclusive: the day itself counts."""
    risks = list(risks)
    by_id = {finding.id: finding for finding in findings}
    named = {risk.id for risk in risks}
    outcomes = []
    for risk in risks:
        finding = by_id.get(risk.id)
        if finding is None:
            outcomes.append(Outcome(risk, Status.STALE, _likely(risk, by_id.values(), named)))
        elif finding.resource != risk.resource:
            outcomes.append(Outcome(risk, Status.MISMATCH, finding.id))
        elif risk.expires < today:
            outcomes.append(Outcome(risk, Status.EXPIRED, finding.id))
        else:
            outcomes.append(Outcome(risk, Status.ACCEPTED, finding.id))
    return Applied(outcomes)


def _likely(risk: AcceptedRisk, findings: Iterable[Finding], named: set[str]) -> str | None:
    """A finding with the entry's rule and resource that no entry names: probably the same problem
    under a new id. Only a hint; it is never accepted on the strength of it."""
    same = [
        f.id
        for f in findings
        if f.rule.id == risk.rule and f.resource == risk.resource and f.id not in named
    ]
    return same[0] if len(same) == 1 else None
