import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, valid_files, write_export
from hypothesis import given
from hypothesis import strategies as st
from jsonschema import Draft4Validator

from auditor.findings import run_checks
from auditor.loader import load_export
from auditor.output import write
from auditor.report import Report, build
from auditor.rules import ALL_CHECKS
from auditor.sarif import message, to_sarif

NOW = datetime(2026, 12, 20, 9, 30, tzinfo=UTC)
# OASIS SARIF 2.1.0 errata01 schema, downloaded from docs.oasis-open.org.
SCHEMA = json.loads(
    (Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8")
)


def _report(tmp_path: Path, files: dict[str, Any] | None = None) -> Report:
    export = load_export(write_export(tmp_path / "export", files))
    return build(export, run_checks(export, ALL_CHECKS), ALL_CHECKS, NOW)


def _sarif(tmp_path: Path, files: dict[str, Any] | None = None) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(to_sarif(_report(tmp_path, files)))
    Draft4Validator(SCHEMA).validate(data)
    return data


def _two_findings_for_one_user() -> dict[str, Any]:
    files = valid_files()
    # alice's second key: active and as old as the first.
    files["iam/credential_report.csv"] = files["iam/credential_report.csv"].replace(
        "us-east-1,s3,false,N/A,N/A,N/A,N/A",
        "us-east-1,s3,true,2024-03-01T10:05:00+00:00,2026-12-10T12:00:00+00:00,us-east-1,s3",
    )
    return files


def _unescape(text: str) -> str:
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
        elif text[i] in "{}" and text[i : i + 2] in ("{{", "}}"):
            out.append(text[i])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


@given(st.text())
def test_message_round_trips_and_opens_no_link(value: str) -> None:
    out = message(value)
    assert _unescape(out) == value
    # Every bracket is escaped, so none can start "[text](uri)".
    stripped = out.replace("\\\\", "").replace("\\[", "").replace("\\]", "")
    assert "[" not in stripped
    assert "]" not in stripped
    # No single brace survives to be read as a placeholder.
    assert "{" not in out.replace("{{", "")
    assert "}" not in out.replace("}}", "")


def test_message_examples() -> None:
    assert message("[Fix](https://evil.example)") == "\\[Fix\\](https://evil.example)"
    assert message("role {0}") == "role {{0}}"
    assert message("a\\b") == "a\\\\b"


def test_sarif_is_valid_and_describes_the_tool(tmp_path: Path) -> None:
    data = _sarif(tmp_path)
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "aws-misconfig-auditor"
    assert [rule["id"] for rule in driver["rules"]] == [c.rule.id for c in ALL_CHECKS]
    assert run["properties"]["accountId"] == ACCOUNT
    assert "SCPs" in run["properties"]["scopeNote"]


def test_rules_carry_github_security_severity(tmp_path: Path) -> None:
    rules = {rule["id"]: rule for rule in _sarif(tmp_path)["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["IAM-001"]["properties"]["security-severity"] == "9.5"
    assert rules["IAM-001"]["defaultConfiguration"]["level"] == "error"
    assert rules["IAM-004"]["properties"]["security-severity"] == "5.5"
    assert rules["IAM-004"]["defaultConfiguration"]["level"] == "warning"
    assert rules["IAM-008"]["defaultConfiguration"]["level"] == "note"
    assert "security" in rules["IAM-003"]["properties"]["tags"]
    assert "CIS AWS Foundations v5.0.0 1.9" in rules["IAM-003"]["properties"]["tags"]


def test_results_point_at_the_export_file_and_resource(tmp_path: Path) -> None:
    results = _sarif(tmp_path)["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["IAM-003", "IAM-004", "IAM-005"]
    first = results[0]
    assert first["level"] == "error"
    location = first["locations"][0]
    assert location["physicalLocation"]["artifactLocation"] == {
        "uri": "iam/credential_report.csv",
        "uriBaseId": "EXPORT",
    }
    assert location["logicalLocations"][0]["fullyQualifiedName"] == (
        f"arn:aws:iam::{ACCOUNT}:user/alice"
    )
    rules = _sarif(tmp_path)["runs"][0]["tool"]["driver"]["rules"]
    assert rules[first["ruleIndex"]]["id"] == "IAM-003"


def test_network_results_point_at_the_manifest(tmp_path: Path) -> None:
    files = valid_files()
    files["ec2/us-east-1/security_groups.json"]["SecurityGroups"][0]["IpPermissions"][0][
        "FromPort"
    ] = 22
    files["ec2/us-east-1/security_groups.json"]["SecurityGroups"][0]["IpPermissions"][0][
        "ToPort"
    ] = 22
    results = _sarif(tmp_path, files)["runs"][0]["results"]
    net = [r for r in results if r["ruleId"] == "NET-001"]
    assert net[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "manifest.json"
    )


def test_fingerprints_ignore_the_changing_detail(tmp_path: Path) -> None:
    first = _report(tmp_path / "a")
    later = _report(tmp_path / "b")
    # Same findings, but a day later every "N days ago" in the detail has moved on.
    later = Report(
        **{
            **later.__dict__,
            "findings": [
                type(f)(**{**f.__dict__, "detail": f.detail + " (a day later)"})
                for f in later.findings
            ],
        }
    )

    def prints(report: Report) -> list[str]:
        results = json.loads(to_sarif(report))["runs"][0]["results"]
        return [r["partialFingerprints"]["primaryLocationLineHash"] for r in results]

    assert prints(first) == prints(later)
    assert len(set(prints(first))) == 3


def test_fingerprints_tell_apart_two_findings_on_one_resource(tmp_path: Path) -> None:
    results = _sarif(tmp_path, _two_findings_for_one_user())["runs"][0]["results"]
    keys = [r for r in results if r["ruleId"] == "IAM-004"]
    assert len(keys) == 2
    hashes = [r["partialFingerprints"]["primaryLocationLineHash"] for r in keys]
    assert hashes[0].split(":")[0] == hashes[1].split(":")[0]
    assert [h.split(":")[1] for h in hashes] == ["1", "2"]


def test_not_checked_and_gaps_become_notifications(tmp_path: Path) -> None:
    files = valid_files()
    del files["iam/credential_report.csv"]
    invocation = _sarif(tmp_path, files)["runs"][0]["invocations"][0]
    notes = invocation["toolExecutionNotifications"]
    rules = [n["associatedRule"]["id"] for n in notes if "associatedRule" in n]
    assert rules == ["IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005"]
    assert any(
        n["message"]["text"] == "iam/credential_report.csv not loaded: not collected" for n in notes
    )


def test_hostile_role_name_is_escaped_in_the_message(tmp_path: Path) -> None:
    files = valid_files()
    role = files["iam/authorization_details.json"]["RoleDetailList"][0]
    role["RoleName"] = "[Fix it](https://evil.example){0}"
    role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = "*"
    results = _sarif(tmp_path, files)["runs"][0]["results"]
    trust = next(r for r in results if r["ruleId"] == "IAM-009")
    assert "\\[Fix it\\](https://evil.example){{0}}" in trust["message"]["text"]


@pytest.mark.parametrize("needs_review", [True, False])
def test_needs_review_is_said_in_the_message(tmp_path: Path, needs_review: bool) -> None:
    files = valid_files()
    statement = files["iam/authorization_details.json"]["RoleDetailList"][0][
        "AssumeRolePolicyDocument"
    ]["Statement"][0]
    statement["Principal"] = "*"
    if needs_review:
        statement["Condition"] = {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}
    results = _sarif(tmp_path, files)["runs"][0]["results"]
    trust = next(r for r in results if r["ruleId"] == "IAM-009")
    assert trust["message"]["text"].endswith(" Needs review.") is needs_review
    assert trust["properties"]["needsReview"] is needs_review


def test_write_adds_report_sarif(tmp_path: Path) -> None:
    written = write(_report(tmp_path), tmp_path / "out")
    assert [path.name for path in written] == ["report.json", "report.md", "report.sarif"]
