from pathlib import Path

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


def test_scan_accepts_a_folder(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 0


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
