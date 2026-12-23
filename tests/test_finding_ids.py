import re
from dataclasses import replace
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, valid_files, write_export
from test_credential_rules import OLD, RECENT, root, user
from test_credential_rules import scan as scan_credentials
from test_trust_rule import OTHER, assume, role
from test_trust_rule import scan as scan_trust

from auditor.findings import Finding, NotChecked, Severity, run_checks
from auditor.loader import Export, load_export
from auditor.rules import ALL_CHECKS
from evaluation import rules_eval
from evaluation.iam_vulnerable.score import HERE as IAM_VULNERABLE

REPO = Path(__file__).parents[1]
RULES = {check.rule.id: check.rule for check in ALL_CHECKS}
ALICE = f"arn:aws:iam::{ACCOUNT}:user/alice"


def finding(rule: str = "IAM-004", **change: object) -> Finding:
    base = Finding(rule=RULES[rule], resource=ALICE, detail="d", key="access_key_1")
    return replace(base, **change)  # type: ignore[arg-type]


def test_id_names_the_rule_and_is_short_enough_to_paste() -> None:
    assert re.fullmatch(r"IAM-004-[0-9a-f]{12}", finding().id)


def test_id_ignores_what_changes_between_runs() -> None:
    first = finding()
    later = finding(
        detail="alice's access key 1 was last rotated 400 days ago.",
        evidence={"access_key_1_last_rotated": "2025-01-01"},
        needs_review=True,
        severity=Severity.LOW,
    )
    assert later.id == first.id


@pytest.mark.parametrize(
    "change",
    [
        {"key": "access_key_2"},
        {"resource": f"arn:aws:iam::{ACCOUNT}:user/bob"},
        {"rule": "IAM-005"},
    ],
)
def test_id_changes_with_rule_resource_or_key(change: dict[str, Any]) -> None:
    assert finding(**change).id != finding().id


def test_rotating_one_key_keeps_the_other_keys_id(tmp_path: Path) -> None:
    two_old = user(
        "alice",
        access_key_1_active="true",
        access_key_1_last_rotated=OLD,
        access_key_1_last_used_date=RECENT,
        access_key_2_active="true",
        access_key_2_last_rotated=OLD,
        access_key_2_last_used_date=RECENT,
    )
    before = {
        f.key: f.id
        for f in scan_credentials(tmp_path / "a", root(), two_old)
        if f.rule.id == "IAM-004"
    }
    assert set(before) == {"access_key_1", "access_key_2"}
    assert before["access_key_1"] != before["access_key_2"]

    rotated = {**two_old, "access_key_1_last_rotated": RECENT}
    after = [f for f in scan_credentials(tmp_path / "b", root(), rotated) if f.rule.id == "IAM-004"]
    assert [(f.key, f.id) for f in after] == [("access_key_2", before["access_key_2"])]


def test_password_and_keys_are_separate_unused_findings(tmp_path: Path) -> None:
    idle = user(
        "alice",
        password_enabled="true",
        password_last_used=OLD,
        password_last_changed=OLD,
        access_key_1_active="true",
        access_key_1_last_rotated=OLD,
        access_key_1_last_used_date=OLD,
    )
    unused = [f for f in scan_credentials(tmp_path, root(), idle) if f.rule.id == "IAM-005"]
    assert sorted(f.key for f in unused) == ["access_key_1", "password"]
    assert len({f.id for f in unused}) == 2


def test_two_principals_from_one_account_are_one_finding(tmp_path: Path) -> None:
    both = assume({"AWS": [f"arn:aws:iam::{OTHER}:root", f"arn:aws:iam::{OTHER}:user/x"]})
    [only] = scan_trust(tmp_path, role("shared", both))
    assert only.key == f"statement 1: account {OTHER} with no condition"


def test_each_open_trust_statement_has_its_own_id(tmp_path: Path) -> None:
    findings = scan_trust(
        tmp_path,
        role("shared", assume({"AWS": f"arn:aws:iam::{OTHER}:root"}), assume({"AWS": "*"})),
    )
    assert len({f.id for f in findings}) == 2


def test_the_most_severe_of_two_same_id_findings_is_kept(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path, valid_files()))
    low = finding(severity=Severity.LOW, detail="low")
    high = finding(severity=Severity.CRITICAL, detail="high")
    check = replace(ALL_CHECKS[0], rule=RULES["IAM-004"], run=lambda _: [low, high])
    assert [f.detail for f in run_checks(export, [check]).findings] == ["high"]


# Every rule on every export in the repo, before run_checks merges same-id findings. A repeat
# here means a rule reports one resource twice without a key to tell them apart.


def exports(tmp_path: Path) -> dict[str, Export]:
    found = {
        "dev fixture": load_export(write_export(tmp_path / "dev", valid_files())),
        "demo": load_export(REPO / "examples" / "demo" / "export"),
        "iam-vulnerable": load_export(IAM_VULNERABLE / "export"),
    }
    for path in sorted((Path(rules_eval.__file__).parent / "heldout").glob("*.json")):
        case = rules_eval.load_case(path)
        found[case.scenario] = load_export(rules_eval.write_export(case, tmp_path / path.stem))
    return found


def test_no_rule_repeats_an_id_on_any_export_in_the_repo(tmp_path: Path) -> None:
    every = exports(tmp_path)
    assert len(every) >= 15
    for name, export in every.items():
        for check in ALL_CHECKS:
            try:
                ids = [f.id for f in check.run(export)]
            except NotChecked:
                continue
            assert len(ids) == len(set(ids)), f"{check.rule.id} repeats an id on {name}"


def test_every_rule_id_and_its_finding_ids_pass_the_file_readers() -> None:
    # S3-001 has a digit in its prefix; the first id pattern in risks.py and diff.py refused it.
    from auditor.diff import ReportFinding
    from auditor.risks import AcceptedRisk

    for rule in RULES.values():
        f = finding(rule.id, key="")
        AcceptedRisk(
            id=f.id, rule=rule.id, resource=ALICE, reason="r", owner="o", expires=date(2027, 1, 1)
        )
        ReportFinding(id=f.id, rule=rule.id, title="t", level="low", resource=ALICE, detail="d")
