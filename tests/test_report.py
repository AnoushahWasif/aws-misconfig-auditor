import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from exports import ACCOUNT, valid_files, write_export
from typer.testing import CliRunner

from auditor import __version__
from auditor.cli import app
from auditor.findings import run_checks
from auditor.loader import load_export
from auditor.output import write
from auditor.report import JSON_FORMAT, Report, build, to_json
from auditor.rules import ALL_CHECKS

runner = CliRunner()
NOW = datetime(2026, 12, 20, 9, 30, tzinfo=UTC)


def _report(tmp_path: Path, files: dict[str, Any] | None = None) -> Report:
    export = load_export(write_export(tmp_path / "export", files))
    return build(export, run_checks(export, ALL_CHECKS), ALL_CHECKS, NOW)


def _json(tmp_path: Path, files: dict[str, Any] | None = None) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(to_json(_report(tmp_path, files)))
    return data


def test_json_describes_the_export_and_the_tool(tmp_path: Path) -> None:
    data = _json(tmp_path)
    assert data["format"] == JSON_FORMAT
    assert data["tool"] == {"name": "aws-misconfig-auditor", "version": __version__}
    assert data["generated_at"] == "2026-12-20T09:30:00+00:00"
    assert data["export"] == {
        "account_id": ACCOUNT,
        "partition": "aws",
        "regions": ["us-east-1"],
        "collected_at": "2026-12-17T10:00:00+00:00",
        "collected_by": "0.1.0",
        "credential_report_generated_at": "2026-12-17T09:12:00+00:00",
    }
    assert "SCPs and permission boundaries" in data["scope_note"]


def test_json_lists_findings_in_scan_order_with_rule_text(tmp_path: Path) -> None:
    data = _json(tmp_path)
    assert [f["rule"] for f in data["findings"]] == ["IAM-003", "IAM-004", "IAM-005"]
    first = data["findings"][0]
    assert first["level"] == "high"
    assert first["rule_severity"] == "high"
    assert first["needs_review"] is False
    assert first["resource"] == f"arn:aws:iam::{ACCOUNT}:user/alice"
    assert first["cis"] == "1.9"
    assert first["why"]
    assert first["fix"]
    assert isinstance(first["evidence"], dict)


def test_json_gives_each_finding_its_stable_id(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path / "export"))
    findings = run_checks(export, ALL_CHECKS).findings
    data = json.loads(to_json(build(export, run_checks(export, ALL_CHECKS), ALL_CHECKS, NOW)))
    assert [f["id"] for f in data["findings"]] == [f.id for f in findings]
    assert len({f["id"] for f in data["findings"]}) == len(findings)
    assert list(data["findings"][0])[0] == "id"


def test_json_counts_every_level_even_when_zero(tmp_path: Path) -> None:
    summary = _json(tmp_path)["summary"]
    assert summary["findings"] == 3
    assert summary["by_level"] == {"critical": 0, "high": 1, "medium": 2, "low": 0}
    assert summary["needs_review"] == 0
    assert summary["rules"] == len(ALL_CHECKS)
    assert summary["rules_not_checked"] == 0
    assert summary["files_not_loaded"] == 0


def test_json_keeps_a_finding_level_that_differs_from_its_rule(tmp_path: Path) -> None:
    files = valid_files()
    role = files["iam/authorization_details.json"]["RoleDetailList"][0]
    role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = {"AWS": "444455556666"}
    trust = [f for f in _json(tmp_path, files)["findings"] if f["rule"] == "IAM-009"]
    assert trust[0]["level"] == "medium"
    assert trust[0]["rule_severity"] == "high"


def test_json_lists_what_was_not_checked(tmp_path: Path) -> None:
    files = valid_files()
    del files["iam/credential_report.csv"]
    data = _json(tmp_path, files)
    assert {"file": "iam/credential_report.csv", "reason": "not collected"} in data[
        "files_not_loaded"
    ]
    assert {"rule": "IAM-001", "reason": "iam/credential_report.csv not loaded"} in data[
        "not_checked"
    ]
    assert data["summary"]["rules_not_checked"] == len(data["not_checked"]) == 5


def test_json_carries_hostile_names_as_data(tmp_path: Path) -> None:
    files = valid_files()
    role = files["iam/authorization_details.json"]["RoleDetailList"][0]
    role["RoleName"] = 'x"},"injected":{"a":"\x1b[2J\u202e'
    role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = "*"
    text = to_json(_report(tmp_path, files))
    assert "\x1b" not in text
    assert "\u202e" not in text
    data = json.loads(text)
    assert "injected" not in data
    details = [f["detail"] for f in data["findings"] if f["rule"] == "IAM-009"]
    assert role["RoleName"] in details[0]


def test_write_creates_the_folder(tmp_path: Path) -> None:
    out = tmp_path / "reports" / "acme"
    written = write(_report(tmp_path), out)
    assert written[0] == out / "report.json"
    assert json.loads(written[0].read_text(encoding="utf-8"))["format"] == JSON_FORMAT


def test_scan_writes_the_report(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    out = tmp_path / "out"
    result = runner.invoke(app, ["scan", str(export), "--report", str(out)])
    # The sample has findings, so exit 1, and the reports are written before that.
    assert result.exit_code == 1
    assert f"Wrote {out / 'report.json'}" in result.output
    assert len(json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]) == 3


def test_scan_without_report_writes_nothing(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    before = sorted(tmp_path.rglob("*"))
    runner.invoke(app, ["scan", str(export)])
    assert sorted(tmp_path.rglob("*")) == before


def test_scan_report_path_that_is_a_file_is_an_input_error(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    blocker = tmp_path / "taken"
    blocker.write_text("not a folder", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(export), "--report", str(blocker)])
    assert result.exit_code == 2
    assert "couldn't write the report" in result.output
    assert blocker.read_text(encoding="utf-8") == "not a folder"
