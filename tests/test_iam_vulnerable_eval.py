import json
import re
from pathlib import Path
from typing import Any

import pytest

from auditor.findings import Finding
from auditor.loader import load_export
from auditor.rules import ALL_CHECKS
from evaluation.iam_vulnerable.score import (
    HERE,
    by_principal,
    load_labels,
    outcome,
    render,
    run,
    score,
)

RULES = {check.rule.id: check.rule for check in ALL_CHECKS}
ALICE = "arn:aws:iam::111111111111:user/alice"


def finding(rule: str, review: bool = False, resource: str = ALICE) -> Finding:
    return Finding(rule=RULES[rule], resource=resource, detail="x", needs_review=review)


def test_a_sure_finding_wins_over_needs_review_in_either_order() -> None:
    for order in ([True, False], [False, True]):
        found = by_principal(finding("IAM-007", review) for review in order)
        assert found == {ALICE: {"IAM-007": False}}


def test_needs_review_stays_when_every_finding_needs_review() -> None:
    found = by_principal([finding("IAM-007", True), finding("IAM-007", True)])
    assert found == {ALICE: {"IAM-007": True}}


@pytest.mark.parametrize(
    ("rules", "expected"),
    [
        ({}, "none"),
        ({"IAM-008": False}, "none"),  # not an escalation rule
        ({"IAM-007": True}, "review"),
        ({"IAM-007": True, "IAM-006": False}, "sure"),
        ({"IAM-006": False, "IAM-008": True}, "sure"),
    ],
)
def test_outcome(rules: dict[str, bool], expected: str) -> None:
    assert outcome(rules) == expected


def test_score_and_render_count_review_apart() -> None:
    labels = [
        {
            "arn": "arn:aws:iam::111111111111:user/a",
            "file": "privesc1.tf",
            "expected": "escalation",
        },
        {
            "arn": "arn:aws:iam::111111111111:user/b",
            "file": "privesc2.tf",
            "expected": "escalation",
        },
        {"arn": "arn:aws:iam::111111111111:user/c", "file": "fp1.tf", "expected": "none"},
        {"arn": "arn:aws:iam::111111111111:user/d", "file": "sre.tf", "expected": "target"},
    ]
    found = {
        "arn:aws:iam::111111111111:user/a": {"IAM-007": False},
        "arn:aws:iam::111111111111:user/c": {"IAM-007": True},
        "arn:aws:iam::111111111111:user/d": {"IAM-006": False},
    }
    rows = score(labels, found)
    assert [r.got for r in rows] == ["sure", "none", "review", "sure"]
    text = render({"source": "lab", "commit": "abc", "skipped": []}, rows, "1234567")
    assert "| Can escalate (2) | 1 | 0 | 1 |" in text
    assert "| Can't escalate (1) | 0 | 1 | 0 |" in text
    assert "Recall, sure findings only: 50%" in text
    # Targets are listed but not counted on either side.
    assert "| user/d | sre.tf | target | sure | IAM-006 |" in text
    assert "Left out" not in text


def test_render_with_no_cases_says_n_a() -> None:
    text = render({"source": "lab", "commit": "abc", "skipped": ["x"]}, [], "1234567")
    assert "Recall, sure findings only: n/a" in text
    assert "- x" in text


def write_labels(tmp_path: Path, labels: list[dict[str, str]]) -> Path:
    path = tmp_path / "labels.json"
    path.write_text(json.dumps({"source": "s", "commit": "c", "skipped": [], "labels": labels}))
    return path


def test_load_labels_refuses_duplicates(tmp_path: Path) -> None:
    label = {"arn": ALICE, "file": "f", "expected": "none"}
    with pytest.raises(ValueError, match="twice"):
        load_labels(write_labels(tmp_path, [label, label]))


def test_load_labels_refuses_unknown_expected_values(tmp_path: Path) -> None:
    label = {"arn": ALICE, "file": "f", "expected": "maybe"}
    with pytest.raises(ValueError, match="maybe"):
        load_labels(write_labels(tmp_path, [label]))


# The committed data: these catch a hand edit or a converter change that wasn't re-run.


def principals() -> set[str]:
    details: dict[str, Any] = json.loads(
        (HERE / "export" / "iam" / "authorization_details.json").read_text(encoding="utf-8")
    )
    return {
        entry["Arn"]
        for key in ("UserDetailList", "RoleDetailList")
        for entry in details.get(key, [])
    }


def test_the_export_loads_and_its_hashes_match() -> None:
    export = load_export(HERE / "export")
    assert export.manifest.account_id == "111111111111"


def test_every_user_and_role_has_exactly_one_label() -> None:
    labelled = {label["arn"] for label in load_labels()["labels"]}
    assert labelled == principals()


def test_labels_follow_the_lab_file_names() -> None:
    for label in load_labels()["labels"]:
        file, expected = label["file"], label["expected"]
        if re.match(r"(privesc|fn)\d", file):
            assert expected == "escalation", label
        elif re.match(r"fp\d", file):
            assert expected == "none", label


def test_results_md_matches_the_current_rules() -> None:
    data, rows = run()
    committed = (HERE / "RESULTS.md").read_text(encoding="utf-8")
    commit = re.search(r"Rules and engine as of `([0-9a-f]+)`", committed)
    assert commit, "RESULTS.md lost its rules commit line"
    assert render(data, rows, commit.group(1)) == committed, (
        "re-run: uv run python -m evaluation.iam_vulnerable.score"
    )
