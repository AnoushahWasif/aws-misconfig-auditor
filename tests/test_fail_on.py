from pathlib import Path

import pytest
from exports import valid_files, write_export
from typer.testing import CliRunner

from auditor.cli import app

runner = CliRunner()


def _scan(export: Path, *args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["scan", str(export), *args])
    return result.exit_code, result.output


@pytest.mark.parametrize(
    ("fail_on", "code"),
    # The sample export has one high and two medium findings.
    [("critical", 0), ("high", 1), ("medium", 1), ("low", 1), ("none", 0)],
)
def test_exit_code_follows_the_threshold(tmp_path: Path, fail_on: str, code: int) -> None:
    exit_code, output = _scan(write_export(tmp_path), "--fail-on", fail_on)
    assert exit_code == code
    if code:
        n = 1 if fail_on == "high" else 3
        assert f"{n} findings at {fail_on} or above, so exit code 1." in output


def test_default_fails_on_any_finding(tmp_path: Path) -> None:
    exit_code, output = _scan(write_export(tmp_path))
    assert exit_code == 1
    assert "3 findings at low or above" in output


def test_needs_review_findings_count(tmp_path: Path) -> None:
    files = valid_files()
    statement = files["iam/authorization_details.json"]["RoleDetailList"][0][
        "AssumeRolePolicyDocument"
    ]["Statement"][0]
    statement["Principal"] = "*"
    statement["Condition"] = {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}
    exit_code, output = _scan(write_export(tmp_path, files), "--fail-on", "critical")
    assert "[needs review]" in output
    assert exit_code == 1


def test_rules_not_checked_do_not_fail_the_scan(tmp_path: Path) -> None:
    files = valid_files()
    del files["iam/credential_report.csv"]
    exit_code, output = _scan(write_export(tmp_path, files))
    assert "No findings." in output
    assert "Rules not checked (5):" in output
    assert exit_code == 0


def test_reports_are_written_before_failing(tmp_path: Path) -> None:
    out = tmp_path / "out"
    exit_code, _ = _scan(write_export(tmp_path / "export"), "--report", str(out))
    assert exit_code == 1
    assert sorted(p.name for p in out.iterdir()) == ["report.json", "report.md", "report.sarif"]


def test_unknown_level_is_a_usage_error(tmp_path: Path) -> None:
    exit_code, _ = _scan(write_export(tmp_path), "--fail-on", "severe")
    assert exit_code == 2


def test_input_error_is_still_2_with_fail_on_none(tmp_path: Path) -> None:
    exit_code, _ = _scan(tmp_path, "--fail-on", "none")
    assert exit_code == 2
