from datetime import date
from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT

from auditor.findings import Finding
from auditor.risks import (
    MAX_BYTES,
    MAX_ENTRIES,
    RiskFileError,
    Status,
    apply,
    load,
    parse,
)
from auditor.rules import ALL_CHECKS

RULES = {check.rule.id: check.rule for check in ALL_CHECKS}
CI = f"arn:aws:iam::{ACCOUNT}:user/ci"
BOB = f"arn:aws:iam::{ACCOUNT}:user/bob"
TODAY = date(2027, 1, 15)


def finding(rule: str = "IAM-004", resource: str = CI, key: str = "access_key_1") -> Finding:
    return Finding(rule=RULES[rule], resource=resource, detail="d", key=key)


KEY = finding()


def entry(**change: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": KEY.id,
        "rule": "IAM-004",
        "resource": CI,
        "reason": "Rotated by the deploy pipeline; replaced in Q2.",
        "owner": "platform team",
        "expires": date(2027, 3, 31),
    }
    return {k: v for k, v in (base | change).items() if v is not None}


def risks(*entries: dict[str, Any]) -> list[Any]:
    return parse({"risk": list(entries)}, RULES)


# --- reading the file -----------------------------------------------------------------------


def test_reads_a_toml_file(tmp_path: Path) -> None:
    path = tmp_path / "accepted-risks.toml"
    path.write_text(
        "# Reviewed 2027-01-10\n"
        "[[risk]]\n"
        f'id = "{KEY.id}"\n'
        'rule = "IAM-004"\n'
        f'resource = "{CI}"\n'
        'reason = "Rotated by the pipeline."\n'
        'owner = "platform team"\n'
        "expires = 2027-03-31\n",
        encoding="utf-8",
    )
    [risk] = load(path, RULES)
    assert (risk.id, risk.expires, risk.owner) == (KEY.id, date(2027, 3, 31), "platform team")


def test_an_empty_file_accepts_nothing(tmp_path: Path) -> None:
    path = tmp_path / "accepted-risks.toml"
    path.write_text("# nothing accepted yet\n", encoding="utf-8")
    assert load(path, RULES) == []


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"[[risk]\nid = 1", "isn't valid TOML"),
        (b"\xff\xfe", "isn't UTF-8"),
        (b'[risks]\nid = "x"', "unknown top-level key 'risks'"),
        (b'risk = "x"', "must be a list"),
    ],
)
def test_unreadable_files_are_refused(tmp_path: Path, content: bytes, message: str) -> None:
    path = tmp_path / "accepted-risks.toml"
    path.write_bytes(content)
    with pytest.raises(RiskFileError, match=message):
        load(path, RULES)


def test_a_missing_file_is_an_error_not_an_empty_list(tmp_path: Path) -> None:
    with pytest.raises(RiskFileError, match="can't read"):
        load(tmp_path / "nope.toml", RULES)


def test_size_and_count_limits(tmp_path: Path) -> None:
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" * (MAX_BYTES + 1))
    with pytest.raises(RiskFileError, match="over 1,000,000 bytes"):
        load(big, RULES)
    with pytest.raises(RiskFileError, match="more than 1,000"):
        parse({"risk": [entry()] * (MAX_ENTRIES + 1)}, RULES)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"owner": None}, "risk 1: owner: Field required"),
        ({"reason": "   "}, "risk 1: reason"),
        ({"owner": "ops\x1b[31m"}, "risk 1: owner"),
        ({"note": "x"}, "risk 1: note: Extra inputs"),
        ({"id": "IAM-004-XYZ"}, "risk 1: id"),
        ({"id": "IAM-004-3f9c2a71b0de0"}, "risk 1: id"),
        ({"expires": "2027-03-31"}, "risk 1: expires"),
        ({"expires": 20270331}, "risk 1: expires"),
        ({"reason": "x" * 501}, "risk 1: reason"),
    ],
)
def test_bad_entries_are_refused_by_number(change: dict[str, Any], message: str) -> None:
    with pytest.raises(RiskFileError, match=message):
        risks(entry(**change))


def test_a_datetime_is_refused_because_its_day_depends_on_the_time_zone(tmp_path: Path) -> None:
    path = tmp_path / "accepted-risks.toml"
    path.write_text(
        f'[[risk]]\nid = "{KEY.id}"\nrule = "IAM-004"\nresource = "{CI}"\n'
        'reason = "r"\nowner = "o"\nexpires = 2027-03-31T23:00:00Z\n',
        encoding="utf-8",
    )
    with pytest.raises(RiskFileError, match="without a time"):
        load(path, RULES)


def test_unknown_rule_and_rule_that_disagrees_with_the_id() -> None:
    with pytest.raises(RiskFileError, match="unknown rule IAM-999"):
        risks(entry(rule="IAM-999", id="IAM-999-3f9c2a71b0de"))
    with pytest.raises(RiskFileError, match=f"id {KEY.id} is for IAM-004, not IAM-001"):
        risks(entry(rule="IAM-001"))


def test_an_id_listed_twice_is_refused() -> None:
    with pytest.raises(RiskFileError, match="risk 2: .* is listed twice"):
        risks(entry(), entry(owner="someone else"))


def test_surrounding_spaces_are_trimmed() -> None:
    [risk] = risks(entry(owner="  platform team  "))
    assert risk.owner == "platform team"


# --- matching against a scan ----------------------------------------------------------------


def test_a_matching_entry_accepts_its_finding_only() -> None:
    other = finding(resource=BOB)
    applied = apply(risks(entry()), [KEY, other], TODAY)
    assert [(o.status, o.finding_id) for o in applied.outcomes] == [(Status.ACCEPTED, KEY.id)]
    assert applied.acceptance(KEY) is not None
    assert applied.acceptance(other) is None


def test_expiry_day_itself_is_still_accepted_the_next_day_is_not() -> None:
    [risk] = risks(entry(expires=TODAY))
    assert apply([risk], [KEY], TODAY).outcomes[0].status is Status.ACCEPTED
    later = apply([risk], [KEY], date(2027, 1, 16))
    assert later.outcomes[0].status is Status.EXPIRED
    assert later.acceptance(KEY) is None
    assert later.count(Status.EXPIRED) == 1


def test_an_entry_with_no_finding_is_stale_not_dropped() -> None:
    applied = apply(risks(entry()), [finding(resource=BOB)], TODAY)
    assert [(o.status, o.finding_id) for o in applied.outcomes] == [(Status.STALE, None)]


def test_a_stale_entry_points_at_its_likely_new_id_but_accepts_nothing() -> None:
    # Same rule and resource, different key: what a version that renames a key would produce.
    renamed = finding(key="access_key_1_v2")
    applied = apply(risks(entry()), [renamed], TODAY)
    assert [(o.status, o.finding_id) for o in applied.outcomes] == [(Status.STALE, renamed.id)]
    assert applied.acceptance(renamed) is None


def test_no_hint_when_the_rule_and_resource_match_more_than_one_finding() -> None:
    two = [finding(key="access_key_8"), finding(key="access_key_9")]
    assert apply(risks(entry()), two, TODAY).outcomes[0].finding_id is None


def test_no_hint_toward_a_finding_another_entry_already_names() -> None:
    renamed = finding(key="access_key_2")
    both = risks(entry(), entry(id=renamed.id))
    outcomes = apply(both, [renamed], TODAY).outcomes
    assert [(o.status, o.finding_id) for o in outcomes] == [
        (Status.STALE, None),
        (Status.ACCEPTED, renamed.id),
    ]


def test_an_id_that_matches_a_finding_on_another_resource_is_a_mismatch() -> None:
    applied = apply(risks(entry(resource=BOB)), [KEY], TODAY)
    assert [(o.status, o.finding_id) for o in applied.outcomes] == [(Status.MISMATCH, KEY.id)]
    assert applied.acceptance(KEY) is None
