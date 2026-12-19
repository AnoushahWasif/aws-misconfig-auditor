from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, valid_files, valid_manifest, write_export

from auditor.findings import Finding, Severity, run_checks
from auditor.loader import CREDENTIAL_REPORT, load_export
from auditor.rules import ALL_CHECKS
from auditor.rules.credentials import CHECKS

# The report in valid_manifest() was generated at 2026-12-17T09:12:00Z.
RECENT = "2026-12-10T00:00:00+00:00"
OLD = "2026-06-01T00:00:00+00:00"

COLUMNS = [
    "user",
    "arn",
    "user_creation_time",
    "password_enabled",
    "password_last_used",
    "password_last_changed",
    "password_next_rotation",
    "mfa_active",
    "access_key_1_active",
    "access_key_1_last_rotated",
    "access_key_1_last_used_date",
    "access_key_2_active",
    "access_key_2_last_rotated",
    "access_key_2_last_used_date",
]


def root(**values: str) -> dict[str, str]:
    row = {
        "user": "<root_account>",
        "arn": f"arn:aws:iam::{ACCOUNT}:root",
        "user_creation_time": OLD,
        "password_enabled": "not_supported",
        "password_last_used": RECENT,
        "password_last_changed": "not_supported",
        "password_next_rotation": "not_supported",
        "mfa_active": "true",
        "access_key_1_active": "false",
        "access_key_1_last_rotated": "N/A",
        "access_key_1_last_used_date": "N/A",
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "N/A",
        "access_key_2_last_used_date": "N/A",
    }
    return {**row, **values}


def user(name: str, **values: str) -> dict[str, str]:
    row = root(
        user=name,
        arn=f"arn:aws:iam::{ACCOUNT}:user/{name}",
        password_enabled="false",
        password_last_used="N/A",
        password_last_changed="N/A",
        password_next_rotation="N/A",
        mfa_active="false",
    )
    return {**row, **values}


def scan(
    tmp_path: Path, *rows: dict[str, str], manifest: dict[str, Any] | None = None
) -> list[Finding]:
    lines = [",".join(COLUMNS)] + [",".join(row[c] for c in COLUMNS) for row in rows]
    files = {**valid_files(), CREDENTIAL_REPORT: "\r\n".join(lines) + "\r\n"}
    export = load_export(write_export(tmp_path, files, manifest))
    result = run_checks(export, CHECKS)
    assert result.not_checked == []
    return result.findings


def ids(findings: list[Finding]) -> list[str]:
    return [f.rule.id for f in findings]


def test_clean_account_has_no_findings(tmp_path: Path) -> None:
    alice = user(
        "alice",
        password_enabled="true",
        password_last_used=RECENT,
        password_last_changed=OLD,
        mfa_active="true",
        access_key_1_active="true",
        access_key_1_last_rotated="2026-11-01T00:00:00+00:00",
        access_key_1_last_used_date=RECENT,
    )
    assert scan(tmp_path, root(), alice) == []


def test_root_access_keys(tmp_path: Path) -> None:
    findings = scan(
        tmp_path,
        root(
            access_key_1_active="true",
            access_key_1_last_rotated=OLD,
            access_key_1_last_used_date="N/A",
            access_key_2_active="true",
            access_key_2_last_rotated=RECENT,
            access_key_2_last_used_date=RECENT,
        ),
    )
    assert ids(findings) == ["IAM-001", "IAM-001"]
    first = findings[0]
    assert first.rule.severity is Severity.CRITICAL
    assert first.rule.cis == "1.3"
    assert first.resource == f"arn:aws:iam::{ACCOUNT}:root"
    assert first.evidence["access_key_1_last_used_date"] == "never"


def test_inactive_root_key_is_fine(tmp_path: Path) -> None:
    assert scan(tmp_path, root(access_key_1_last_rotated=OLD)) == []


def test_root_without_mfa(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, root(mfa_active="false"))
    assert finding.rule.id == "IAM-002"
    assert finding.evidence == {"mfa_active": "false"}


def test_root_rules_are_not_checked_without_a_root_row(tmp_path: Path) -> None:
    files = {**valid_files()}
    lines = [",".join(COLUMNS), ",".join(user("bob")[c] for c in COLUMNS)]
    files[CREDENTIAL_REPORT] = "\r\n".join(lines) + "\r\n"
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    skipped = {s.rule.id: s.reason for s in result.not_checked}
    assert skipped == {
        "IAM-001": "the credential report has no root row",
        "IAM-002": "the credential report has no root row",
    }


def test_console_user_without_mfa(tmp_path: Path) -> None:
    bob = user(
        "bob", password_enabled="true", password_last_used=RECENT, password_last_changed=RECENT
    )
    [finding] = scan(tmp_path, root(), bob)
    assert finding.rule.id == "IAM-003"
    assert finding.resource.endswith(":user/bob")


def test_user_without_password_needs_no_mfa(tmp_path: Path) -> None:
    assert scan(tmp_path, root(), user("ci-bot")) == []


@pytest.mark.parametrize(
    ("rotated", "expected"),
    [
        ("2026-09-18T09:12:00+00:00", []),  # exactly 90 days before the report
        ("2026-09-18T09:11:00+00:00", ["IAM-004"]),
        (OLD, ["IAM-004"]),
    ],
)
def test_key_age_boundary(tmp_path: Path, rotated: str, expected: list[str]) -> None:
    key = user(
        "bob",
        access_key_1_active="true",
        access_key_1_last_rotated=rotated,
        access_key_1_last_used_date=RECENT,
    )
    assert ids(scan(tmp_path, root(), key)) == expected


def test_old_but_inactive_key_is_fine(tmp_path: Path) -> None:
    key = user("bob", access_key_2_active="false", access_key_2_last_rotated=OLD)
    assert scan(tmp_path, root(), key) == []


def test_age_is_measured_from_the_report_not_today(tmp_path: Path) -> None:
    # Rotated 30 days before the report: fine, even though it's long ago by the time tests run.
    manifest = {**valid_manifest(), "credential_report_generated_at": "2026-07-01T00:00:00Z"}
    key = user(
        "bob",
        access_key_1_active="true",
        access_key_1_last_rotated=OLD,
        access_key_1_last_used_date="2026-06-30T00:00:00+00:00",
    )
    assert scan(tmp_path, root(), key, manifest=manifest) == []


def test_without_report_time_the_collection_time_is_used(tmp_path: Path) -> None:
    manifest = {k: v for k, v in valid_manifest().items() if k != "credential_report_generated_at"}
    key = user(
        "bob",
        access_key_1_active="true",
        access_key_1_last_rotated=OLD,
        access_key_1_last_used_date=RECENT,
    )
    assert ids(scan(tmp_path, root(), key, manifest=manifest)) == ["IAM-004"]


def test_unused_password(tmp_path: Path) -> None:
    bob = user(
        "bob",
        password_enabled="true",
        password_last_used=OLD,
        password_last_changed=OLD,
        mfa_active="true",
    )
    [finding] = scan(tmp_path, root(), bob)
    assert finding.rule.id == "IAM-005"
    assert finding.evidence["password_last_used"] == "2026-06-01"


def test_never_used_password_counts_from_when_it_was_set(tmp_path: Path) -> None:
    fresh = user("new", password_enabled="true", password_last_changed=RECENT, mfa_active="true")
    stale = user("gone", password_enabled="true", password_last_changed=OLD, mfa_active="true")
    findings = scan(tmp_path, root(), fresh, stale)
    assert [(f.rule.id, f.resource.rsplit("/", 1)[1]) for f in findings] == [("IAM-005", "gone")]


def test_password_reset_recently_is_not_stale(tmp_path: Path) -> None:
    bob = user(
        "bob",
        password_enabled="true",
        password_last_used=OLD,
        password_last_changed=RECENT,
        mfa_active="true",
    )
    assert scan(tmp_path, root(), bob) == []


def test_unused_and_never_used_keys(tmp_path: Path) -> None:
    rotated = "2026-10-01T00:00:00+00:00"  # under 90 days, so only IAM-005 can fire
    bob = user(
        "bob",
        access_key_1_active="true",
        access_key_1_last_rotated=rotated,
        access_key_1_last_used_date="2026-10-02T00:00:00+00:00",
        access_key_2_active="true",
        access_key_2_last_rotated=rotated,
        access_key_2_last_used_date="N/A",
    )
    findings = scan(tmp_path, root(), bob)
    assert ids(findings) == ["IAM-005", "IAM-005"]
    assert {f.detail for f in findings} == {
        "bob's access key 1 was last used 76 days ago.",
        "bob's access key 2 was never used, and was set 77 days ago.",
    }


def test_findings_are_sorted_by_severity(tmp_path: Path) -> None:
    bob = user("bob", password_enabled="true", password_last_used=OLD, password_last_changed=OLD)
    findings = scan(tmp_path, root(mfa_active="false"), bob)
    assert ids(findings) == ["IAM-002", "IAM-003", "IAM-005"]


def test_missing_report_means_not_checked(tmp_path: Path) -> None:
    files = {k: v for k, v in valid_files().items() if k != CREDENTIAL_REPORT}
    result = run_checks(load_export(write_export(tmp_path, files)), ALL_CHECKS)
    assert result.findings == []
    assert {s.rule.id for s in result.not_checked} >= {
        "IAM-001",
        "IAM-002",
        "IAM-003",
        "IAM-004",
        "IAM-005",
    }
    assert all(s.reason == f"{CREDENTIAL_REPORT} not loaded" for s in result.not_checked)


def test_rule_ids_are_unique() -> None:
    rule_ids = [check.rule.id for check in ALL_CHECKS]
    assert len(rule_ids) == len(set(rule_ids))
