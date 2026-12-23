import json
from pathlib import Path
from typing import Any

from exports import ACCOUNT, write_export
from markdown_it import MarkdownIt
from test_diff import LATER, SG, A, B, C, finding, report, save
from typer.testing import CliRunner

from auditor.cli import app

runner = CliRunner()
HOSTILE = f"arn:aws:iam::{ACCOUNT}:user/[click](https://evil.example)\x1b[31m"
ACCEPTED = {"owner": "ops", "reason": "known", "expires": "2027-03-31"}


def _diff(tmp_path: Path, old: dict[str, Any], new: dict[str, Any], *args: str) -> Any:
    o, n = save(tmp_path, "old.json", old), save(tmp_path, "new.json", new)
    return runner.invoke(app, ["diff", str(o), str(n), *args])


def test_prints_both_scans_counts_and_entries(tmp_path: Path) -> None:
    result = _diff(
        tmp_path,
        report(finding(A), finding(B, level="medium")),
        report(finding(B, level="high"), finding(C, SG), collected=LATER),
    )
    assert result.exit_code == 0
    assert (
        f"Older: account {ACCOUNT}, collected 2027-01-01 00:00 UTC, auditor 0.1.0" in result.output
    )
    assert "1 new, 0 not checked now, 1 fixed, 1 still open" in result.output
    assert "(was medium)" in result.output


def test_fail_on_counts_new_unaccepted_findings_only(tmp_path: Path) -> None:
    old = report(finding(A, level="critical"))
    new = report(finding(A, level="critical"), finding(C, SG, level="high"), collected=LATER)
    assert _diff(tmp_path, old, new).exit_code == 0  # default: none
    assert _diff(tmp_path, old, new, "--fail-on", "critical").exit_code == 0  # A isn't new
    result = _diff(tmp_path, old, new, "--fail-on", "high")
    assert result.exit_code == 1
    assert "1 new findings at high or above, so exit code 1." in result.output

    accepted = report(
        finding(A, level="critical"),
        finding(C, SG, level="high", accepted=ACCEPTED),
        collected=LATER,
    )
    result = _diff(tmp_path, old, accepted, "--fail-on", "high")
    assert result.exit_code == 0
    assert "[accepted]" in result.output


def test_bad_input_is_exit_2(tmp_path: Path) -> None:
    result = _diff(tmp_path, report(collected=LATER), report())
    assert result.exit_code == 2
    assert "are they swapped" in result.output
    result = runner.invoke(app, ["diff", str(tmp_path / "nope"), str(tmp_path / "nope2")])
    assert result.exit_code == 2
    assert "can't read" in result.output


def test_writes_diff_json_and_md(tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = _diff(
        tmp_path,
        report(finding(A), finding(C, SG), regions=("eu-west-1", "us-east-1")),
        report(finding(B), collected=LATER, regions=("us-east-1",)),
        "--report",
        str(out),
    )
    assert result.exit_code == 0
    data = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert data["format"] == 1
    assert data["counts"] == {"new": 1, "not checked now": 1, "fixed": 1, "still open": 0}
    [not_checked] = [e for e in data["entries"] if e["change"] == "not checked now"]
    assert not_checked["why_not_fixed"] == "region eu-west-1 wasn't collected"

    md = (out / "diff.md").read_text(encoding="utf-8")
    assert "| Not checked now | 1 |" in md
    assert "## Not checked now" in md
    assert "Not fixed for certain: region eu\\-west\\-1 wasn\\'t collected" in md
    assert "## Still open" not in md  # empty sections are left out


def test_version_note_when_tools_differ(tmp_path: Path) -> None:
    newer = report(finding(A), collected=LATER)
    newer["tool"]["version"] = "0.2.0"
    out = tmp_path / "out"
    result = _diff(tmp_path, report(finding(A)), newer, "--report", str(out))
    assert "auditor 0.1.0 and 0.2.0" in result.output
    assert "auditor 0\\.1\\.0 and 0\\.2\\.0" in (out / "diff.md").read_text(encoding="utf-8")
    data = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert data["version_note"].startswith("The reports come from auditor 0.1.0 and 0.2.0.")


def test_hostile_names_are_escaped_everywhere(tmp_path: Path) -> None:
    out = tmp_path / "out"
    result = _diff(
        tmp_path, report(), report(finding(A, HOSTILE), collected=LATER), "--report", str(out)
    )
    assert "\x1b" not in result.output
    tokens = MarkdownIt().parse((out / "diff.md").read_text(encoding="utf-8"))
    kinds = {child.type for token in tokens for child in token.children or []}
    assert not kinds & {"link_open", "html_inline", "image"}


def test_two_real_scans_of_one_export(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    for name in ("first", "second"):
        runner.invoke(app, ["scan", str(export), "--report", str(tmp_path / name)])
    result = runner.invoke(app, ["diff", str(tmp_path / "first"), str(tmp_path / "second")])
    assert result.exit_code == 0
    assert "0 new, 0 not checked now, 0 fixed, 3 still open" in result.output
