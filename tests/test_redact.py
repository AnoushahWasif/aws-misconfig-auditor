from pathlib import Path

import pytest
from exports import ACCOUNT, valid_files, write_export
from hypothesis import given
from hypothesis import strategies as st

from auditor.loader import load_export
from auditor.redact import Redactor, names

NAMES = {"user": ["alice", "ci", "ci-deploy"], "role": ["Deployer"], "bucket": ["acme-logs"]}


def redactor() -> Redactor:
    return Redactor(NAMES, ACCOUNT)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            f"arn:aws:iam::{ACCOUNT}:user/alice",
            "arn:aws:iam::redacted-account-1:user/redacted-user-1",
        ),
        (
            "User ci has a key; so does ci-deploy.",
            "User redacted-user-2 has a key; so does redacted-user-3.",
        ),
        ("circle and alice2 and xci stay", "circle and alice2 and xci stay"),
        ("alice, then alice.", "redacted-user-1, then redacted-user-1."),
        ("alice.smith is someone else", "alice.smith is someone else"),
        ("arn:aws:s3:::acme-logs/prefix", "arn:aws:s3:::redacted-bucket-1/prefix"),
        ("alice's access key 1", "redacted-user-1's access key 1"),
    ],
)
def test_names_are_replaced_only_as_whole_names(text: str, expected: str) -> None:
    assert redactor()(text) == expected


def test_an_email_containing_a_name_is_one_email() -> None:
    assert redactor()("owner ci@corp.example, cc alice") == (
        "owner redacted-email-1, cc redacted-user-1"
    )


def test_patterns_need_no_name_list() -> None:
    r = Redactor({})
    text = (
        "trusts 444455556666, key AKIAIOSFODNN7EXAMPLE, user id AIDAJQABLZS4A3QDU576Q, "
        "open to 203.0.113.0/24 and 2001:db8::/32 from 198.51.100.7"
    )
    assert r(text) == (
        "trusts redacted-account-1, key redacted-key-1, user id redacted-key-2, "
        "open to redacted-ip-1 and redacted-ipv6-1 from redacted-ip-2"
    )


def test_open_to_the_world_is_kept() -> None:
    assert Redactor({})("ingress 0.0.0.0/0 and ::/0 on port 22") == (
        "ingress 0.0.0.0/0 and ::/0 on port 22"
    )


def test_the_same_value_gets_the_same_placeholder() -> None:
    r = Redactor({})
    assert r("203.0.113.0/24, 198.51.100.0/24, 203.0.113.0/24") == (
        "redacted-ip-1, redacted-ip-2, redacted-ip-1"
    )


def test_the_exports_own_account_is_always_account_1() -> None:
    r = Redactor({}, ACCOUNT)
    assert r(f"444455556666 trusts {ACCOUNT}") == "redacted-account-2 trusts redacted-account-1"


def test_times_versions_and_arn_punctuation_are_left_alone() -> None:
    text = "collected 2026-12-17T10:00:00Z by auditor 0.1.0 in eu-west-1, arn:aws:iam::aws:policy/X"
    assert Redactor({})(text) == text


@given(st.text())
def test_redacting_twice_changes_nothing_more(text: str) -> None:
    r = redactor()
    once = r(text)
    assert r(once) == once


def test_names_from_an_export(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path / "export"))
    assert names(export) == {
        "user": ["alice"],
        "group": ["devs"],
        "role": ["ci"],
        "policy": ["dev", "read"],
        "bucket": ["acme-logs"],
        "trail": ["main"],
        "sg": ["web"],
    }


def test_root_and_aws_managed_policies_are_not_names(tmp_path: Path) -> None:
    files = valid_files()
    files["iam/authorization_details.json"]["Policies"].append(
        {
            "PolicyName": "AdministratorAccess",
            "Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
            "DefaultVersionId": "v1",
        }
    )
    found = names(load_export(write_export(tmp_path / "export", files)))
    assert "AdministratorAccess" not in found["policy"]
    assert "<root_account>" not in found["user"]


def test_one_export_always_gives_the_same_placeholders(tmp_path: Path) -> None:
    text = f"alice devs ci dev read acme-logs main web {ACCOUNT}"
    first = Redactor.from_export(load_export(write_export(tmp_path / "a")))(text)
    second = Redactor.from_export(load_export(write_export(tmp_path / "b")))(text)
    assert first == second
    assert first == (
        "redacted-user-1 redacted-group-1 redacted-role-1 redacted-policy-1 redacted-policy-2 "
        "redacted-bucket-1 redacted-trail-1 redacted-sg-1 redacted-account-1"
    )
