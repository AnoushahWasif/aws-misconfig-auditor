from pathlib import Path
from typing import Any

from exports import ACCOUNT, valid_files, write_export

from auditor.findings import Finding, run_checks
from auditor.loader import TRAILS, load_export
from auditor.rules.cloudtrail import CHECKS


def trail(
    name: str, multi: bool = True, logging: bool | None = True, validation: bool = True
) -> dict[str, Any]:
    return {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/{name}",
        "HomeRegion": "us-east-1",
        "IsMultiRegionTrail": multi,
        "LogFileValidationEnabled": validation,
        "S3BucketName": "logs",
        "IsLogging": logging,
    }


def scan(tmp_path: Path, *trails: dict[str, Any]) -> list[Finding]:
    files = {**valid_files(), TRAILS: {"Trails": list(trails)}}
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    assert result.not_checked == []
    return result.findings


def test_logging_multi_region_trail_with_validation_is_clean(tmp_path: Path) -> None:
    assert scan(tmp_path, trail("main"), trail("extra", multi=False, logging=False)) == []


def test_no_trails_at_all(tmp_path: Path) -> None:
    [finding] = scan(tmp_path)
    assert finding.rule.id == "CT-001"
    assert finding.rule.cis == "3.1"
    assert finding.resource == f"arn:aws:iam::{ACCOUNT}:root"
    assert finding.evidence == {"trails": "none"}
    assert not finding.needs_review


def test_only_single_region_or_stopped_trails(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, trail("local", multi=False), trail("old", logging=False))
    assert finding.rule.id == "CT-001"
    assert finding.evidence == {
        f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/local": "only us-east-1, logging",
        f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/old": "multi-region, stopped",
    }


def test_unreadable_status_needs_review(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, trail("org", logging=None))
    assert finding.needs_review
    assert finding.detail.startswith("1 multi-region trail(s) exist, but whether")


def test_one_logging_trail_is_enough_even_if_another_is_unknown(tmp_path: Path) -> None:
    assert scan(tmp_path, trail("org", logging=None), trail("main")) == []


def test_trail_without_validation(tmp_path: Path) -> None:
    findings = scan(
        tmp_path, trail("main", validation=False), trail("local", multi=False, validation=False)
    )
    assert [(f.rule.id, f.resource.rsplit("/", 1)[1]) for f in findings] == [
        ("CT-002", "local"),
        ("CT-002", "main"),
    ]
    assert findings[0].rule.cis == "3.2"


def test_missing_trail_file_means_not_checked(tmp_path: Path) -> None:
    files = {k: v for k, v in valid_files().items() if k != TRAILS}
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    assert [s.rule.id for s in result.not_checked] == ["CT-001", "CT-002"]
