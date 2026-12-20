"""CloudTrail: is anything recording API calls in every region, and can the logs be trusted?

Event selectors aren't collected yet, so CT-001 checks that a multi-region trail exists and is
logging, not which events it records.
"""

from collections.abc import Iterator

from auditor.findings import Check, Finding, NotChecked, Rule, Severity
from auditor.loader import TRAILS, Export
from auditor.models import Trail

NO_TRAIL = Rule(
    id="CT-001",
    title="No multi-region CloudTrail trail is logging",
    severity=Severity.HIGH,
    why="Without a trail, there is no lasting record of who did what. After a break-in nobody can "
    "tell what the attacker touched, and activity in an unused region goes unseen.",
    fix="Create a multi-region trail that records read and write management events to an S3 "
    "bucket in a separate, locked-down account, or turn logging back on for the existing one.",
    needs=(TRAILS,),
    cis="3.1",
)

NO_VALIDATION = Rule(
    id="CT-002",
    title="Trail without log file validation",
    severity=Severity.MEDIUM,
    why="Without validation, someone who can write to the log bucket can edit or delete log files "
    "and nobody can prove it.",
    fix="Turn on log file validation for the trail, then check logs with "
    "'aws cloudtrail validate-logs' when they're needed as evidence.",
    needs=(TRAILS,),
    cis="3.2",
)


def _trails(export: Export) -> list[Trail]:
    if export.trails is None:
        raise NotChecked("the trail list wasn't loaded")
    return export.trails.trails


def no_trail(export: Export) -> Iterator[Finding]:
    trails = _trails(export)
    multi = [t for t in trails if t.is_multi_region_trail]
    if any(t.is_logging for t in multi):
        return
    resource = f"arn:{export.manifest.partition}:iam::{export.manifest.account_id}:root"
    unknown = [t for t in multi if t.is_logging is None]
    if unknown:
        yield Finding(
            rule=NO_TRAIL,
            resource=resource,
            detail=f"{len(unknown)} multi-region trail(s) exist, but whether they are logging "
            "couldn't be read.",
            evidence={t.trail_arn: "status unknown" for t in unknown},
            needs_review=True,
        )
        return
    evidence = {t.trail_arn: _state(t) for t in trails} or {"trails": "none"}
    yield Finding(
        rule=NO_TRAIL,
        resource=resource,
        detail="No multi-region trail is logging, so API calls in some or all regions go "
        "unrecorded.",
        evidence=evidence,
    )


def _state(trail: Trail) -> str:
    scope = "multi-region" if trail.is_multi_region_trail else f"only {trail.home_region}"
    logging = {True: "logging", False: "stopped", None: "status unknown"}[trail.is_logging]
    return f"{scope}, {logging}"


def no_validation(export: Export) -> Iterator[Finding]:
    for trail in _trails(export):
        if not trail.log_file_validation_enabled:
            yield Finding(
                rule=NO_VALIDATION,
                resource=trail.trail_arn,
                detail=f"Trail {trail.name} doesn't validate its log files.",
                evidence={"LogFileValidationEnabled": "false"},
            )


CHECKS = [Check(NO_TRAIL, no_trail), Check(NO_VALIDATION, no_validation)]
