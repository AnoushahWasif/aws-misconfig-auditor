import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, write_export

from auditor.diff import MAX_BYTES, Change, DiffError, compare, read
from auditor.findings import run_checks
from auditor.loader import load_export
from auditor.report import build, to_json
from auditor.rules import ALL_CHECKS

ALICE = f"arn:aws:iam::{ACCOUNT}:user/alice"
SG = f"arn:aws:ec2:eu-west-1:{ACCOUNT}:security-group/sg-0123456789abcdef0"


def finding(fid: str, resource: str = ALICE, level: str = "high", **extra: Any) -> dict[str, Any]:
    return {
        "id": fid,
        "rule": fid.rsplit("-", 1)[0],
        "title": "t",
        "level": level,
        "resource": resource,
        "detail": "d",
        **extra,
    }


def report(
    *findings: dict[str, Any],
    collected: str = "2027-01-01T00:00:00Z",
    regions: tuple[str, ...] = ("eu-west-1",),
    not_checked: tuple[str, ...] = (),
    account: str = ACCOUNT,
    **extra: Any,
) -> dict[str, Any]:
    return {
        "format": 2,
        "tool": {"name": "aws-misconfig-auditor", "version": "0.1.0"},
        "generated_at": collected,
        "export": {
            "account_id": account,
            "partition": "aws",
            "regions": list(regions),
            "collected_at": collected,
        },
        "findings": list(findings),
        "not_checked": [
            {"rule": r, "reason": "credential_report.csv not loaded"} for r in not_checked
        ],
        **extra,
    }


def save(tmp_path: Path, name: str, data: dict[str, Any]) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def diff(tmp_path: Path, old: dict[str, Any], new: dict[str, Any]) -> Any:
    return compare(read(save(tmp_path, "old.json", old)), read(save(tmp_path, "new.json", new)))


LATER = "2027-02-01T00:00:00Z"
A, B, C = "IAM-004-aaaaaaaaaaaa", "IAM-006-bbbbbbbbbbbb", "NET-001-cccccccccccc"


def changes(result: Any) -> list[tuple[str, str]]:
    return [(e.change.value, e.finding.id) for e in result.entries]


def test_new_fixed_and_still_open(tmp_path: Path) -> None:
    result = diff(
        tmp_path,
        report(finding(A), finding(B)),
        report(finding(B), finding(C, SG), collected=LATER),
    )
    assert changes(result) == [("new", C), ("fixed", A), ("still open", B)]
    assert [e.finding.id for e in result.of(Change.FIXED)] == [A]


def test_a_level_change_and_acceptance_are_kept_on_still_open(tmp_path: Path) -> None:
    accepted = {"owner": "ops", "reason": "r", "expires": "2027-03-31"}
    result = diff(
        tmp_path,
        report(finding(A, level="medium")),
        report(finding(A, level="high", accepted=accepted), collected=LATER),
    )
    [entry] = result.entries
    assert (entry.change, entry.was_level, entry.finding.level) == (Change.OPEN, "medium", "high")
    assert entry.finding.accepted is not None
    assert entry.finding.accepted.owner == "ops"


def test_missing_because_its_rule_was_skipped_is_not_fixed(tmp_path: Path) -> None:
    result = diff(
        tmp_path,
        report(finding(A)),
        report(collected=LATER, not_checked=("IAM-004",)),
    )
    [entry] = result.entries
    assert entry.change is Change.NOT_CHECKED
    assert entry.why == "IAM-004 wasn't checked: credential_report.csv not loaded"


def test_missing_because_its_region_was_not_collected_is_not_fixed(tmp_path: Path) -> None:
    result = diff(
        tmp_path,
        report(finding(C, SG), regions=("eu-west-1", "us-east-1")),
        report(collected=LATER, regions=("us-east-1",)),
    )
    [entry] = result.entries
    assert (entry.change, entry.why) == (Change.NOT_CHECKED, "region eu-west-1 wasn't collected")


def test_a_global_resource_is_fixed_whatever_the_regions(tmp_path: Path) -> None:
    # IAM ARNs have an empty region field, so dropping a region can't hide an IAM fix.
    result = diff(tmp_path, report(finding(A)), report(collected=LATER, regions=("us-east-1",)))
    assert changes(result) == [("fixed", A)]


def test_the_same_export_twice_has_nothing_new_or_fixed(tmp_path: Path) -> None:
    same = report(finding(A), finding(C, SG))
    assert {e.change for e in diff(tmp_path, same, same).entries} == {Change.OPEN}


def test_new_findings_come_first_most_severe_first(tmp_path: Path) -> None:
    result = diff(
        tmp_path,
        report(),
        report(finding(A, level="low"), finding(C, SG, level="critical"), collected=LATER),
    )
    assert changes(result) == [("new", C), ("new", A)]


def test_reports_from_two_accounts_are_refused(tmp_path: Path) -> None:
    with pytest.raises(DiffError, match="different accounts"):
        diff(tmp_path, report(), report(collected=LATER, account="999988887777"))


def test_old_collected_after_new_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DiffError, match="are they swapped"):
        diff(tmp_path, report(collected=LATER), report())


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (report(format=1), "format"),
        (report(finding("IAM-004-XYZ")), "findings.0.id"),
        (report(finding(A, level="severe")), "findings.0.level"),
        ({"format": 2}, "tool"),
        (report(finding(A), finding(A)), "more than once"),
    ],
)
def test_bad_reports_are_refused(tmp_path: Path, data: dict[str, Any], message: str) -> None:
    with pytest.raises(DiffError, match=message):
        read(save(tmp_path, "r.json", data))


def test_not_json_missing_and_too_big(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(DiffError, match="isn't JSON"):
        read(bad)
    with pytest.raises(DiffError, match="can't read"):
        read(tmp_path / "missing.json")
    big = tmp_path / "big.json"
    big.write_bytes(b" " * (MAX_BYTES + 1))
    with pytest.raises(DiffError, match="over 50,000,000 bytes"):
        read(big)


def test_unknown_extra_fields_are_ignored(tmp_path: Path) -> None:
    data = report(finding(A, future_field=1), future_block={"x": 1})
    assert read(save(tmp_path, "r.json", data)).findings[0].id == A


def test_reads_what_scan_writes_from_a_folder(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path / "export"))
    built = build(export, run_checks(export, ALL_CHECKS), ALL_CHECKS, datetime.now(UTC))
    folder = tmp_path / "report"
    folder.mkdir()
    (folder / "report.json").write_text(to_json(built), encoding="utf-8")
    scanned = read(folder)
    assert len(scanned.findings) == 3
    assert {e.change for e in compare(scanned, scanned).entries} == {Change.OPEN}
