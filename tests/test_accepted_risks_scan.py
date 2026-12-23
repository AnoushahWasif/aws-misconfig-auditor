import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from exports import write_export
from typer.testing import CliRunner

from auditor.cli import app
from auditor.findings import Finding, run_checks
from auditor.loader import load_export
from auditor.rules import ALL_CHECKS

runner = CliRunner()
TODAY = datetime.now(UTC).date()
LATER = TODAY + timedelta(days=30)


def _findings(export: Path) -> list[Finding]:
    # The sample export has one high and two medium findings.
    return run_checks(load_export(export), ALL_CHECKS).findings


def _table(f: Finding, expires: date = LATER, **change: str) -> str:
    values = {"id": f.id, "rule": f.rule.id, "resource": f.resource} | change
    return (
        "[[risk]]\n"
        + "".join(f'{key} = "{value}"\n' for key, value in values.items())
        + 'reason = "Known; tracked in the platform backlog."\n'
        + 'owner = "platform team"\n'
        + f"expires = {expires.isoformat()}\n"
    )


def _risks(path: Path, findings: list[Finding], expires: date = LATER, **change: str) -> Path:
    path.write_text("\n".join(_table(f, expires, **change) for f in findings), encoding="utf-8")
    return path


def _scan(export: Path, *args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["scan", str(export), *args])
    return result.exit_code, result.output


def test_accepting_the_high_finding_passes_fail_on_high(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    high = _findings(export)[0]
    risks = _risks(tmp_path / "risks.toml", [high])

    code, output = _scan(export, "--fail-on", "high", "--accepted-risks", str(risks))
    assert code == 0
    assert f"[accepted until {LATER.isoformat()}]" in output
    assert "1 findings at high or above are accepted, so not counted." in output
    assert "1 accepted, 0 expired, 0 stale, 0 mismatch" in output

    # The two medium findings still fail the default threshold.
    code, output = _scan(export, "--accepted-risks", str(risks))
    assert code == 1
    assert "2 findings at low or above, so exit code 1." in output


def test_accepting_everything_exits_0_and_keeps_the_findings_listed(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    findings = _findings(export)
    code, output = _scan(export, "--accepted-risks", str(_risks(tmp_path / "risks.toml", findings)))
    assert code == 0
    assert "Findings (3):" in output
    assert output.count("[accepted until") == 3


def test_an_expired_entry_fails_again_and_says_so(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    high = _findings(export)[0]
    yesterday = TODAY - timedelta(days=1)
    risks = _risks(tmp_path / "risks.toml", [high], expires=yesterday)
    code, output = _scan(export, "--fail-on", "high", "--accepted-risks", str(risks))
    assert code == 1
    assert "[accepted until" not in output
    assert f"{high.id} (platform team): expired {yesterday.isoformat()}" in output


def test_stale_and_mismatched_entries_are_listed_but_do_not_fail(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    high = _findings(export)[0]
    risks = tmp_path / "risks.toml"
    _risks(risks, [high], id=f"{high.rule.id}-000000000000")
    code, output = _scan(export, "--fail-on", "critical", "--accepted-risks", str(risks))
    assert code == 0
    assert "0 accepted, 0 expired, 1 stale, 0 mismatch" in output
    assert "no finding has this id any more" in output
    assert f"same rule and resource now have {high.id}" in output

    _risks(risks, [high], resource="arn:aws:iam::123456789012:user/someone-else")
    code, output = _scan(export, "--fail-on", "high", "--accepted-risks", str(risks))
    assert code == 1
    assert "1 mismatch" in output


def test_a_bad_file_stops_the_scan_before_any_report(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    risks = tmp_path / "risks.toml"
    risks.write_text('[[risk]]\nid = "nope"\n', encoding="utf-8")
    code, output = _scan(export, "--report", str(tmp_path / "out"), "--accepted-risks", str(risks))
    assert code == 2
    assert "Error: accepted risks: risk 1: id" in output
    assert not (tmp_path / "out").exists()


def test_a_missing_file_is_a_usage_error(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    code, output = _scan(export, "--accepted-risks", str(tmp_path / "missing.toml"))
    assert code == 2
    assert "can't read" in output


def test_report_json_marks_accepted_findings_and_lists_every_entry(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    high, medium, _ = _findings(export)
    risks = tmp_path / "risks.toml"
    # The medium finding's entry has an id from an older version: stale, with a hint.
    old_id = f"{medium.rule.id}-000000000000"
    risks.write_text(_table(high) + "\n" + _table(medium, id=old_id), encoding="utf-8")
    out = tmp_path / "out"
    _scan(export, "--report", str(out), "--accepted-risks", str(risks))

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    by_id = {f["id"]: f for f in report["findings"]}
    assert by_id[high.id]["accepted"] == {
        "owner": "platform team",
        "reason": "Known; tracked in the platform backlog.",
        "expires": LATER.isoformat(),
    }
    assert by_id[medium.id]["accepted"] is None
    assert report["summary"]["findings"] == 3
    assert report["summary"]["accepted"] == 1

    block = report["accepted_risks"]
    assert block["file"] == "risks.toml"
    assert block["counts"] == {"accepted": 1, "expired": 0, "stale": 1, "mismatch": 0}
    assert [(e["status"], e["finding"]) for e in block["entries"]] == [
        ("accepted", high.id),
        ("stale", medium.id),
    ]


def test_without_the_option_reports_say_nothing_was_accepted(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    out = tmp_path / "out"
    _scan(export, "--report", str(out))
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["accepted_risks"] is None
    assert report["summary"]["accepted"] == 0
    assert all(f["accepted"] is None for f in report["findings"])
