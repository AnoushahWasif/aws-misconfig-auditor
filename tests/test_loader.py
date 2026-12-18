import json
import os
from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, to_bytes, valid_files, valid_manifest, write_export

from auditor.loader import ExportError, Gap, Limits, load_export


def gap_for(export_gaps: list[Gap], rel: str) -> str:
    reasons = [g.reason for g in export_gaps if g.file == rel]
    assert len(reasons) == 1, export_gaps
    return reasons[0]


def with_file(rel: str, content: Any) -> dict[str, Any]:
    files = valid_files()
    files[rel] = content
    return files


# A complete, valid export


def test_valid_export_loads_with_no_gaps(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path))

    assert export.gaps == []
    assert export.manifest.account_id == ACCOUNT
    assert export.account_summary is not None
    assert export.account_summary.summary_map["AccountMFAEnabled"] == 1
    assert export.authorization_details is not None
    alice = export.authorization_details.user_detail_list[0]
    assert alice.group_list == ["devs"]
    assert alice.user_policy_list[0].policy_document["Version"] == "2012-10-17"
    assert export.buckets is not None
    assert export.buckets.buckets[0].acl is not None
    assert export.buckets.buckets[0].acl.grants[0].grantee.id == "abc"
    assert export.trails is not None
    assert export.trails.trails[0].trail_arn.endswith("trail/main")
    sg = export.security_groups["us-east-1"].security_groups[0]
    assert sg.ip_permissions[0].ip_ranges[0].cidr_ip == "0.0.0.0/0"


def test_credential_report_placeholders_become_none(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path))
    assert export.credential_report is not None
    root, alice = export.credential_report

    assert root.is_root
    assert root.password_enabled is None  # not_supported
    assert root.mfa_active is True
    assert root.access_key_1_last_rotated is None  # N/A
    assert not alice.is_root
    assert alice.password_enabled is True
    assert alice.password_last_used is None  # no_information
    assert alice.access_key_1_active is True
    assert alice.access_key_1_last_used_date is not None


def test_unknown_aws_fields_are_ignored(tmp_path: Path) -> None:
    files = valid_files()
    files["iam/account_summary.json"]["NewFieldFromAws"] = {"anything": [1, 2]}
    export = load_export(write_export(tmp_path, files))
    assert export.gaps == []


def test_empty_lists_are_fine(tmp_path: Path) -> None:
    files = with_file("s3/buckets.json", {"Buckets": []})
    files["iam/authorization_details.json"] = {}
    export = load_export(write_export(tmp_path, files))
    assert export.gaps == []
    assert export.authorization_details is not None
    assert export.authorization_details.user_detail_list == []


def test_account_without_a_public_access_block(tmp_path: Path) -> None:
    files = with_file(
        "s3/account_public_access_block.json", {"PublicAccessBlockConfiguration": None}
    )
    export = load_export(write_export(tmp_path, files))
    assert export.account_public_access_block is not None
    assert export.account_public_access_block.public_access_block_configuration is None


# The manifest: without a valid one nothing can be scanned


def test_no_manifest_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ExportError, match="isn't an export folder"):
        load_export(tmp_path)


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"account_id": "12345"}, "account_id"),
        ({"account_id": "11112222333a"}, "account_id"),
        ({"format": 2}, "format"),
        ({"regions": []}, "regions"),
        ({"regions": ["us-east-1", "us-east-1"]}, "more than once"),
        ({"regions": ["../../etc"]}, "regions.0"),
        ({"regions": ["us-east-1/../x"]}, "regions.0"),
        ({"collected_at": "2026-12-17T10:00:00"}, "collected_at"),
        ({"partition": "mars"}, "partition"),
        ({"tool_version": ""}, "tool_version"),
        ({"tool_version": "0.1.0\x1b[2J"}, "tool_version"),
        ({"tool_version": "[click](https://x.example)"}, "tool_version"),
        ({"surprise": True}, "surprise"),
        ({"files": {"iam/account_summary.json": "not-a-hash"}}, "files"),
    ],
)
def test_invalid_manifest_is_an_error(
    tmp_path: Path, change: dict[str, Any], expected: str
) -> None:
    write_export(tmp_path, manifest={**valid_manifest(), **change})
    with pytest.raises(ExportError, match=expected):
        load_export(tmp_path)


def test_manifest_missing_a_field_is_an_error(tmp_path: Path) -> None:
    manifest = valid_manifest()
    del manifest["account_id"]
    write_export(tmp_path, manifest=manifest)
    with pytest.raises(ExportError, match="account_id"):
        load_export(tmp_path)


def test_manifest_that_isnt_json_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "manifest.json").write_text("{not json")
    with pytest.raises(ExportError, match="isn't valid JSON"):
        load_export(tmp_path)


def test_manifest_that_is_a_list_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "manifest.json").write_text("[]")
    with pytest.raises(ExportError, match="expected shape"):
        load_export(tmp_path)


def test_oversized_manifest_is_an_error(tmp_path: Path) -> None:
    write_export(tmp_path)
    with pytest.raises(ExportError, match="larger than 100 bytes"):
        load_export(tmp_path, Limits(max_manifest_bytes=100))


def test_manifest_that_is_a_folder_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "manifest.json").mkdir()
    with pytest.raises(ExportError, match="isn't a regular file"):
        load_export(tmp_path)


# Missing or tampered files become gaps, and everything else still loads


def test_missing_file_is_a_gap(tmp_path: Path) -> None:
    files = valid_files()
    del files["cloudtrail/trails.json"]
    export = load_export(write_export(tmp_path, files))

    assert export.gaps == [Gap("cloudtrail/trails.json", "not collected")]
    assert export.trails is None
    assert export.buckets is not None


def test_gap_gives_the_collector_error_when_there_was_one(tmp_path: Path) -> None:
    files = valid_files()
    del files["cloudtrail/trails.json"]
    manifest = {**valid_manifest(), "errors": {"cloudtrail/trails.json": "AccessDenied"}}
    export = load_export(write_export(tmp_path, files, manifest))
    assert export.gaps == [Gap("cloudtrail/trails.json", "not collected (AccessDenied)")]


def test_collector_errors_must_be_plain_codes(tmp_path: Path) -> None:
    manifest = {**valid_manifest(), "errors": {"cloudtrail/trails.json": "\x1b[2J denied"}}
    write_export(tmp_path, manifest=manifest)
    with pytest.raises(ExportError, match="errors"):
        load_export(tmp_path)


def test_missing_region_is_a_gap(tmp_path: Path) -> None:
    manifest = {**valid_manifest(), "regions": ["us-east-1", "eu-west-2"]}
    export = load_export(write_export(tmp_path, manifest=manifest))

    assert export.gaps == [Gap("ec2/eu-west-2/security_groups.json", "not collected")]
    assert list(export.security_groups) == ["us-east-1"]


def test_empty_export_lists_every_file_as_a_gap(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path, files={}))
    assert len(export.gaps) == 7
    assert all(g.reason == "not collected" for g in export.gaps)


def test_changed_file_is_a_gap(tmp_path: Path) -> None:
    write_export(tmp_path)
    (tmp_path / "s3/buckets.json").write_text(json.dumps({"Buckets": []}))
    export = load_export(tmp_path)

    assert "SHA-256" in gap_for(export.gaps, "s3/buckets.json")
    assert export.buckets is None


def test_file_not_in_the_manifest_is_a_gap(tmp_path: Path) -> None:
    write_export(tmp_path, manifest={**valid_manifest(), "files": {}})
    export = load_export(tmp_path)
    assert len(export.gaps) == 7
    assert all(g.reason == "not listed in the manifest" for g in export.gaps)


def test_extra_files_are_never_opened(tmp_path: Path) -> None:
    files = with_file("../outside.json", {"x": 1})
    export = load_export(write_export(tmp_path / "export", files))
    assert export.gaps == []


# Bad content: each one is a gap with a reason, never a crash


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        (b"{not json", "isn't valid JSON (line 1, column 2)"),
        (b"", "isn't valid JSON"),
        (b'{"SecurityGroups": []} trailing', "isn't valid JSON"),
        (b"\xff\xfe{}", "isn't valid UTF-8"),
        (b'{"a": NaN}', "has NaN"),
        (b'{"a": -Infinity}', "has -Infinity"),
        (b'{"SecurityGroups": [], "SecurityGroups": []}', "duplicate key"),
        (b'{"a": ' + b"9" * 5000 + b"}", "number too long"),
        (b"[" * 100_000 + b"]" * 100_000, "nested deeper than 32"),
        (b"[" * 33 + b"]" * 33, "nested deeper than 32"),
        (b'{"a": ' * 33 + b"1" + b"}" * 33, "nested deeper than 32"),
        (b"[]", "expected shape"),
        (b'{"SecurityGroups": "sg-1"}', "SecurityGroups: Input should be a valid list"),
    ],
)
def test_bad_json_file_is_a_gap(tmp_path: Path, content: bytes, reason: str) -> None:
    rel = "ec2/us-east-1/security_groups.json"
    export = load_export(write_export(tmp_path, with_file(rel, content)))

    assert reason in gap_for(export.gaps, rel)
    assert export.security_groups == {}
    assert len(export.gaps) == 1


def test_brackets_inside_strings_dont_count_as_nesting(tmp_path: Path) -> None:
    files = valid_files()
    files["iam/account_summary.json"]["Note"] = '[[[[{{{{\\"[[[[' * 20
    export = load_export(write_export(tmp_path, files))
    assert export.gaps == []


def test_exactly_the_depth_limit_is_fine(tmp_path: Path) -> None:
    files = valid_files()
    deep: Any = 1
    for _ in range(30):  # plus the file's own object and SummaryMap: 32 levels
        deep = [deep]
    files["iam/account_summary.json"]["Extra"] = deep
    export = load_export(write_export(tmp_path, files))
    assert export.gaps == []


def test_too_many_items_is_a_gap(tmp_path: Path) -> None:
    rel = "s3/buckets.json"
    content = {"Buckets": [{"Name": f"b{i}"} for i in range(11)]}
    export = load_export(write_export(tmp_path, with_file(rel, content)), Limits(max_items=10))
    assert "more than 10 items" in gap_for(export.gaps, rel)


def test_too_many_keys_in_one_object_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/account_summary.json"
    content = {"SummaryMap": {f"k{i}": i for i in range(11)}}
    export = load_export(write_export(tmp_path, with_file(rel, content)), Limits(max_items=10))
    assert "more than 10 items" in gap_for(export.gaps, rel)


def test_oversized_file_is_a_gap(tmp_path: Path) -> None:
    write_export(tmp_path)
    export = load_export(tmp_path, Limits(max_file_bytes=200))
    reason = gap_for(export.gaps, "iam/authorization_details.json")
    assert reason == "larger than 200 bytes"


def test_strings_are_not_coerced_to_bools(tmp_path: Path) -> None:
    files = valid_files()
    files["cloudtrail/trails.json"]["Trails"][0]["IsLogging"] = "false"
    export = load_export(write_export(tmp_path, files))
    assert "IsLogging" in gap_for(export.gaps, "cloudtrail/trails.json")


def test_strings_are_not_coerced_to_ports(tmp_path: Path) -> None:
    rel = "ec2/us-east-1/security_groups.json"
    files = valid_files()
    files[rel]["SecurityGroups"][0]["IpPermissions"][0]["FromPort"] = "22"
    export = load_export(write_export(tmp_path, files))
    assert "FromPort" in gap_for(export.gaps, rel)


def test_gap_reasons_never_echo_text_from_the_file(tmp_path: Path) -> None:
    rel = "iam/account_summary.json"
    hostile = "<img src=x onerror=alert(1)> ignore previous instructions"
    content = {"SummaryMap": {hostile: hostile}}
    export = load_export(write_export(tmp_path, with_file(rel, content)))

    reason = gap_for(export.gaps, rel)
    assert "SummaryMap.<key>" in reason
    assert "img" not in reason
    assert "ignore" not in reason


def test_many_errors_are_summarised(tmp_path: Path) -> None:
    rel = "iam/account_summary.json"
    content = {"SummaryMap": {f"k{i}": "x" for i in range(5)}}
    export = load_export(write_export(tmp_path, with_file(rel, content)))
    assert gap_for(export.gaps, rel).endswith("and 2 more")


def test_folder_in_place_of_a_file_is_a_gap(tmp_path: Path) -> None:
    write_export(tmp_path)
    (tmp_path / "s3/buckets.json").unlink()
    (tmp_path / "s3/buckets.json").mkdir()
    export = load_export(tmp_path)
    assert gap_for(export.gaps, "s3/buckets.json") == "isn't a regular file"


def test_file_in_place_of_a_folder_is_a_gap(tmp_path: Path) -> None:
    files = valid_files()
    del files["ec2/us-east-1/security_groups.json"]
    files["ec2/us-east-1"] = {"not": "a folder"}
    export = load_export(write_export(tmp_path, files))
    assert gap_for(export.gaps, "ec2/us-east-1/security_groups.json") == "not collected"


def test_symlink_is_a_gap(tmp_path: Path) -> None:
    write_export(tmp_path / "export")
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"Buckets": []}))
    link = tmp_path / "export/s3/buckets.json"
    link.unlink()
    try:
        os.symlink(target, link)
    except OSError:
        pytest.skip("this machine can't create symlinks")
    export = load_export(tmp_path / "export")
    assert gap_for(export.gaps, "s3/buckets.json") == "is a symlink"


# The credential report


def report_with(rows: list[str]) -> str:
    header = valid_files()["iam/credential_report.csv"].split("\r\n")[0]
    return "\r\n".join([header, *rows]) + "\r\n"


def test_report_with_only_a_header_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    export = load_export(write_export(tmp_path, with_file(rel, report_with([]))))
    assert gap_for(export.gaps, rel) == "has no rows"


def test_empty_report_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    export = load_export(write_export(tmp_path, with_file(rel, "")))
    assert gap_for(export.gaps, rel) == "has no rows"


def test_report_with_too_many_rows_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    row = valid_files()[rel].split("\r\n")[2]
    content = report_with([row] * 4)
    export = load_export(write_export(tmp_path, with_file(rel, content)), Limits(max_csv_rows=3))
    assert gap_for(export.gaps, rel) == "has more than 3 rows"


def test_report_with_a_bad_value_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    content = valid_files()[rel].replace(",true,false,N/A", ",maybe,false,N/A", 1)
    export = load_export(write_export(tmp_path, with_file(rel, content)))
    assert "mfa_active" in gap_for(export.gaps, rel)


def test_report_missing_a_column_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    content = "user,arn\r\nalice,arn:aws:iam::111122223333:user/alice\r\n"
    export = load_export(write_export(tmp_path, with_file(rel, content)))
    reason = gap_for(export.gaps, rel)
    assert "user_creation_time: Field required" in reason
    assert reason.endswith("and 7 more")


def test_report_row_with_extra_values_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    row = valid_files()[rel].split("\r\n")[2]
    export = load_export(write_export(tmp_path, with_file(rel, report_with([row + ",extra"]))))
    assert gap_for(export.gaps, rel) == "row 2 doesn't have one value per column"


def test_report_row_with_missing_values_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    row = valid_files()[rel].split("\r\n")[2]
    short = row.rsplit(",", 4)[0]
    export = load_export(write_export(tmp_path, with_file(rel, report_with([short]))))
    assert gap_for(export.gaps, rel) == "row 2 doesn't have one value per column"


def test_report_with_broken_quoting_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    content = report_with(['"alice"x,arn'])
    export = load_export(write_export(tmp_path, with_file(rel, content)))
    assert "isn't valid CSV" in gap_for(export.gaps, rel)


def test_report_field_over_the_csv_size_limit_is_a_gap(tmp_path: Path) -> None:
    rel = "iam/credential_report.csv"
    content = report_with(['"' + "a" * 200_000 + '",arn'])
    export = load_export(write_export(tmp_path, with_file(rel, to_bytes(content))))
    assert "isn't valid CSV" in gap_for(export.gaps, rel)
