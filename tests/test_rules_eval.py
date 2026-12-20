import json
from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, valid_files

from evaluation.rules_eval import (
    HERE,
    Case,
    CaseError,
    CaseResult,
    Label,
    load_case,
    main,
    markdown,
    run_case,
    score,
)

ALICE = f"arn:aws:iam::{ACCOUNT}:user/alice"
OPEN_SSH = {
    "IpProtocol": "tcp",
    "FromPort": 22,
    "ToPort": 22,
    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    "Ipv6Ranges": [],
}
SG = f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0123"


def case(labels: list[Label], files: dict[str, Any] | None = None) -> Case:
    return Case("example", ACCOUNT, ["us-east-1"], files or valid_files(), labels, [])


def with_open_ssh() -> dict[str, Any]:
    files = valid_files()
    files["ec2/us-east-1/security_groups.json"]["SecurityGroups"][0]["IpPermissions"].append(
        OPEN_SSH
    )
    return files


def test_run_case_scores_found_missed_and_extra() -> None:
    labels = [
        Label("NET-001", SG, "SSH open to the internet"),
        Label("IAM-003", ALICE, "console password, no MFA"),
        Label("IAM-006", ALICE, "a label the rules won't match"),
    ]
    result = run_case(case(labels, with_open_ssh()))
    assert result.expected & result.found == {("NET-001", SG), ("IAM-003", ALICE)}
    assert result.missed == {("IAM-006", ALICE)}
    # The valid export's old access key also trips the rotation and unused-key rules.
    assert result.extra == {("IAM-004", ALICE), ("IAM-005", ALICE)}
    assert result.not_checked == []

    scores = score([result])
    assert (scores["NET-001"].precision, scores["NET-001"].recall) == (1.0, 1.0)
    assert scores["IAM-006"].recall == 0.0
    assert scores["IAM-006"].precision is None
    assert scores["IAM-004"].precision == 0.0
    assert scores["IAM-004"].recall is None
    assert not scores["CT-002"].used


def test_a_missing_file_shows_as_not_checked() -> None:
    files = valid_files()
    del files["cloudtrail/trails.json"]
    result = run_case(case([], files))
    assert any(line.startswith("CT-001") for line in result.not_checked)


def write_case(path: Path, **change: Any) -> Path:
    data = {
        "scenario": "example",
        "account_id": ACCOUNT,
        "regions": ["us-east-1"],
        "files": valid_files(),
        "labels": [{"rule": "IAM-003", "resource": ALICE, "because": "no MFA"}],
    } | change
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_load_case(tmp_path: Path) -> None:
    labels = [{"rule": "IAM-003", "resource": ALICE, "because": "x", "uncertain": True}]
    loaded = load_case(write_case(tmp_path / "c.json", labels=labels))
    assert loaded.labels == [Label("IAM-003", ALICE, "x", uncertain=True)]
    assert loaded.not_represented == []


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"labels": [{"rule": "IAM-999", "resource": ALICE, "because": "x"}]}, "IAM-999"),
        ({"labels": [{"rule": "IAM-003"}]}, "missing or wrong field"),
        ({"labels": None}, "missing or wrong field"),
    ],
)
def test_bad_cases_are_refused(tmp_path: Path, change: dict[str, Any], message: str) -> None:
    with pytest.raises(CaseError, match=message):
        load_case(write_case(tmp_path / "c.json", **change))


def test_markdown_lists_misses_extras_and_review_mismatches() -> None:
    labels = [
        Label("NET-001", SG, "SSH open", needs_review=True),
        Label("IAM-006", ALICE, "admin via a group", uncertain=True),
    ]
    the_case = case(labels)
    result = CaseResult(
        "example",
        expected={("NET-001", SG), ("IAM-006", ALICE)},
        found={("NET-001", SG), ("IAM-004", ALICE)},
    )
    text = markdown([the_case], [result])
    assert "precision 50%, recall 50% (1 found, 1 extra, 1 missed)" in text
    assert "| NET-001 | 1 | 0 | 0 | 100% | 100% |" in text
    assert "| IAM-006 | 0 | 0 | 1 | n/a | 0% |" in text
    assert "- Missed IAM-006 on `" + ALICE + "` (label marked uncertain): admin via a group" in text
    assert "- Extra IAM-004 on `" + ALICE + "`" in text
    assert "- NET-001 on `" + SG + "` was found, but the label says needs review" in text
    assert "Not exercised by any scenario:" in text


def test_main_writes_the_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_case(tmp_path / "a.json")
    out = tmp_path / "RULES.md"
    assert main(["--cases", str(tmp_path), "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# Rules on held-out CloudGoat exports")
    assert b"\r\n" not in out.read_bytes()
    assert capsys.readouterr().out == "1 cases: 1 found, 2 extra, 0 missed\n"


def test_main_with_no_cases(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(["--cases", str(tmp_path), "--out", str(tmp_path / "o.md")])


def test_the_default_case_folder_is_next_to_the_script() -> None:
    assert HERE.name == "evaluation"
