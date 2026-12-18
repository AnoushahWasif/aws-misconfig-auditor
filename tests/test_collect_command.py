import json
import re
import stat
import sys
from pathlib import Path

import boto3
import pytest
from conftest import MOTO_ACCOUNT, PROFILE
from typer.testing import CliRunner

from auditor import cli
from auditor.cli import app
from auditor.collector import (
    READ_ONLY_OPERATIONS,
    CollectError,
    Collection,
    ExportWriter,
    NotAllowed,
    read_only_session,
    whoami,
)
from auditor.loader import load_export

runner = CliRunner()
pytestmark = pytest.mark.usefixtures("aws")


@pytest.fixture(autouse=True)
def no_data_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    # These tests are about choosing the account. Collecting the data, which takes a few seconds
    # per region in moto, is tested in test_collect_data.py.
    monkeypatch.setattr(cli, "collect_all", lambda *_, **__: Collection(errors={}))


def collect(*args: str, input: str | None = None) -> tuple[int, str]:
    result = runner.invoke(app, ["collect", *args], input=input)
    # Typer forces colour on GitHub Actions, which splits words with escape codes.
    return result.exit_code, re.sub(r"\x1b\[[0-9;]*m", "", result.output)


# Choosing the account


def test_profile_is_required(tmp_path: Path) -> None:
    code, output = collect("--out", str(tmp_path / "x"))
    assert code == 2
    assert "--profile" in output


def test_unknown_profile_stops(tmp_path: Path) -> None:
    code, output = collect("--profile", "nope", "--out", str(tmp_path / "x"))
    assert code == 2
    assert "nope" in output
    assert not (tmp_path / "x").exists()


def test_matching_expected_account_collects(tmp_path: Path) -> None:
    out = tmp_path / "x"
    code, output = collect(
        "--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT
    )
    assert code == 0, output
    assert f"Profile audit is account {MOTO_ACCOUNT}" in output
    assert f"arn:aws:sts::{MOTO_ACCOUNT}:user/moto" in output
    assert (out / "manifest.json").is_file()


def test_other_account_stops_before_writing(tmp_path: Path) -> None:
    out = tmp_path / "x"
    code, output = collect(
        "--profile", PROFILE, "--out", str(out), "--expect-account", "999999999999"
    )
    assert code == 2
    assert "expected account 999999999999, so nothing was collected" in output
    assert not out.exists()


def test_expected_account_must_be_an_account_id(tmp_path: Path) -> None:
    code, output = collect("--profile", PROFILE, "--out", str(tmp_path), "--expect-account", "12")
    assert code == 2
    assert "12-digit" in output


def test_without_expected_account_a_script_is_refused(tmp_path: Path) -> None:
    out = tmp_path / "x"
    code, output = collect("--profile", PROFILE, "--out", str(out))
    assert code == 2
    assert "pass --expect-account" in output
    assert not out.exists()


def test_interactive_yes_collects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_stdin_is_interactive", lambda: True)
    out = tmp_path / "x"
    code, output = collect("--profile", PROFILE, "--out", str(out), input="y\n")
    assert code == 0, output
    assert "Collect from this account?" in output
    assert (out / "manifest.json").is_file()


def test_interactive_no_collects_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_stdin_is_interactive", lambda: True)
    out = tmp_path / "x"
    code, output = collect("--profile", PROFILE, "--out", str(out), input="n\n")
    assert code == 1
    assert "Nothing collected." in output
    assert not out.exists()


def test_account_alias_is_shown(tmp_path: Path) -> None:
    boto3.client("iam", region_name="us-east-1").create_account_alias(AccountAlias="acme-prod")
    code, output = collect(
        "--profile", PROFILE, "--out", str(tmp_path / "x"), "--expect-account", MOTO_ACCOUNT
    )
    assert code == 0
    assert f"account {MOTO_ACCOUNT} (acme-prod)" in output


# Regions


def test_regions_default_to_every_enabled_region(tmp_path: Path) -> None:
    out = tmp_path / "x"
    collect("--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT)
    regions = json.loads((out / "manifest.json").read_text())["regions"]
    assert "us-east-1" in regions
    assert "eu-west-2" in regions
    assert regions == sorted(regions)


def test_chosen_regions_are_deduplicated(tmp_path: Path) -> None:
    out = tmp_path / "x"
    code, _ = collect(
        "--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT,
        "--region", "eu-west-2", "--region", "us-east-1", "--region", "eu-west-2",
    )  # fmt: skip
    assert code == 0
    assert json.loads((out / "manifest.json").read_text())["regions"] == ["eu-west-2", "us-east-1"]


@pytest.mark.parametrize("bad", ["../etc", "EU-WEST-2", "eu-west-2/x", ""])
def test_bad_region_names_are_refused(tmp_path: Path, bad: str) -> None:
    code, output = collect(
        "--profile", PROFILE, "--out", str(tmp_path / "x"), "--expect-account", MOTO_ACCOUNT,
        "--region", bad,
    )  # fmt: skip
    assert code == 2
    assert "isn't a region name" in output


# The output folder


def test_existing_export_is_never_overwritten(tmp_path: Path) -> None:
    out = tmp_path / "x"
    out.mkdir()
    (out / "manifest.json").write_text("old")
    code, output = collect(
        "--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT
    )
    assert code == 2
    assert "isn't an empty folder" in output
    assert (out / "manifest.json").read_text() == "old"


def test_file_as_output_is_refused(tmp_path: Path) -> None:
    out = tmp_path / "x"
    out.write_text("")
    code, _ = collect("--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT)
    assert code == 2


def test_empty_folder_is_fine(tmp_path: Path) -> None:
    out = tmp_path / "empty"
    out.mkdir()
    code, _ = collect("--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT)
    assert code == 0


def test_collected_export_loads(tmp_path: Path) -> None:
    out = tmp_path / "x"
    collect("--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT)
    export = load_export(out)
    assert export.manifest.account_id == MOTO_ACCOUNT
    assert export.manifest.partition == "aws"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows doesn't use POSIX modes")
def test_export_is_readable_by_its_owner_only(tmp_path: Path) -> None:
    out = tmp_path / "x"
    collect("--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT)
    assert stat.S_IMODE(out.stat().st_mode) == 0o700
    assert stat.S_IMODE((out / "manifest.json").stat().st_mode) == 0o600


# The writer


def test_writer_hashes_each_file_and_refuses_duplicates(tmp_path: Path) -> None:
    writer = ExportWriter(tmp_path / "x")
    writer.write_json("s3/buckets.json", {"Buckets": []})
    assert len(writer.hashes["s3/buckets.json"]) == 64
    with pytest.raises(FileExistsError):
        writer.write_json("s3/buckets.json", {"Buckets": []})


# The read-only guard


def test_write_operations_are_refused_before_sending() -> None:
    session = read_only_session(PROFILE)
    with pytest.raises(NotAllowed, match="s3:CreateBucket isn't on the read-only allow-list"):
        session.client("s3").create_bucket(Bucket="should-not-exist")
    assert boto3.client("s3", region_name="us-east-1").list_buckets()["Buckets"] == []


def test_read_calls_outside_the_list_are_refused_too() -> None:
    session = read_only_session(PROFILE)
    with pytest.raises(NotAllowed, match="iam:ListUsers"):
        session.client("iam").list_users()


def test_allow_list_has_no_write_verbs() -> None:
    read_verbs = ("Get", "List", "Describe", "GenerateCredentialReport")
    for service, operation in READ_ONLY_OPERATIONS:
        assert operation.startswith(read_verbs), f"{service}:{operation}"


def test_whoami_reports_the_moto_account() -> None:
    identity = whoami(read_only_session(PROFILE))
    assert identity.account_id == MOTO_ACCOUNT
    assert identity.partition == "aws"
    assert identity.alias is None


def test_profile_without_credentials_is_a_collect_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "does-not-exist")
    with pytest.raises(CollectError, match="can't confirm which account"):
        whoami(read_only_session(PROFILE))
