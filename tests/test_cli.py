from datetime import UTC, datetime, timedelta
from pathlib import Path

from exports import ACCOUNT, valid_files, valid_manifest, write_export
from typer.testing import CliRunner

from auditor import __version__
from auditor.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"auditor {__version__}"


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    # Click exits 2 when it shows help because a command was required.
    assert result.exit_code == 2
    assert "scan" in result.output


def test_scan_reports_the_account_and_no_gaps(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(write_export(tmp_path))])
    assert result.exit_code == 0
    assert f"Account {ACCOUNT} (aws)" in result.output
    assert "Collected 2026-12-17 10:00 UTC" in result.output
    assert "Regions: us-east-1" in result.output
    assert "Every file loaded." in result.output


def test_scan_flags_an_export_dated_in_the_future(tmp_path: Path) -> None:
    manifest = {**valid_manifest(), "collected_at": "2999-01-01T00:00:00Z"}
    result = runner.invoke(app, ["scan", str(write_export(tmp_path, manifest=manifest))])
    assert result.exit_code == 0
    assert "which is in the future" in result.output


def test_scan_says_one_day_not_one_days(tmp_path: Path) -> None:
    yesterday = datetime.now(UTC) - timedelta(days=1, hours=1)
    manifest = {**valid_manifest(), "collected_at": yesterday.isoformat()}
    result = runner.invoke(app, ["scan", str(write_export(tmp_path, manifest=manifest))])
    assert ", 1 day ago," in result.output


def test_scan_lists_the_gaps(tmp_path: Path) -> None:
    files = valid_files()
    del files["cloudtrail/trails.json"]
    files["s3/buckets.json"] = b"{broken"
    result = runner.invoke(app, ["scan", str(write_export(tmp_path, files))])

    assert result.exit_code == 0
    assert "Not checked (2):" in result.output
    assert "cloudtrail/trails.json: not collected" in result.output
    assert "s3/buckets.json: isn't valid JSON" in result.output


def test_scan_folder_without_a_manifest_is_an_input_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2
    assert "manifest.json not found" in result.output


def test_scan_with_a_bad_manifest_is_an_input_error(tmp_path: Path) -> None:
    write_export(tmp_path, manifest={**valid_manifest(), "account_id": "nope"})
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 2
    assert "account_id" in result.output


def test_scan_missing_folder_is_a_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path / "nope")])
    assert result.exit_code == 2


def test_scan_file_instead_of_folder_is_a_usage_error(tmp_path: Path) -> None:
    file = tmp_path / "export.json"
    file.write_text("{}")
    result = runner.invoke(app, ["scan", str(file)])
    assert result.exit_code == 2


def test_scan_without_a_folder_is_a_usage_error() -> None:
    result = runner.invoke(app, ["scan"])
    assert result.exit_code == 2


def test_unknown_command_is_a_usage_error() -> None:
    result = runner.invoke(app, ["fix-everything"])
    assert result.exit_code == 2
