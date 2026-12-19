import time

import pytest

from auditor.patterns import Match, action_matches, resource_matches


@pytest.mark.parametrize(
    ("pattern", "action", "expected"),
    [
        ("iam:PassRole", "iam:PassRole", True),
        ("iam:*", "iam:PassRole", True),
        ("*", "s3:GetObject", True),
        ("s3:Get*", "s3:GetObject", True),
        ("s3:Get*", "s3:PutObject", False),
        ("s3:Get*", "s3:Get", True),
        ("iam:?etUser", "iam:GetUser", True),
        ("iam:?etUser", "iam:etUser", False),
        ("iam:Pass*", "iam:PassRole", True),
        ("iam:*Role", "iam:PassRole", True),
        ("iam:*Role", "iam:PassRoles", False),
        ("ec2:*Security*", "ec2:AuthorizeSecurityGroupIngress", True),
        ("", "", True),
        ("", "iam:PassRole", False),
    ],
)
def test_action_examples(pattern: str, action: str, expected: bool) -> None:
    assert action_matches(pattern, action) is expected


def test_actions_ignore_case() -> None:
    assert action_matches("IAM:passrole", "iam:PassRole")
    assert action_matches("iam:PASS*", "iam:passrole")


def test_actions_have_no_variables() -> None:
    assert not action_matches("iam:${aws:username}", "iam:PassRole")
    assert action_matches("iam:${aws:username}", "iam:${aws:username}")


@pytest.mark.parametrize(
    ("pattern", "resource", "expected"),
    [
        ("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/a/b.txt", Match.YES),
        ("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket", Match.NO),
        ("arn:aws:s3:::bucket*", "arn:aws:s3:::bucket-logs", Match.YES),
        ("arn:aws:iam::*:role/admin", "arn:aws:iam::123456789012:role/admin", Match.YES),
        ("*", "arn:aws:s3:::bucket", Match.YES),
        ("*", "*", Match.YES),
        ("arn:aws:s3:::*", "*", Match.NO),
    ],
)
def test_resource_examples(pattern: str, resource: str, expected: Match) -> None:
    assert resource_matches(pattern, resource, variables=True) is expected


def test_resources_keep_case() -> None:
    assert (
        resource_matches("arn:aws:s3:::Bucket", "arn:aws:s3:::bucket", variables=True) is Match.NO
    )


def test_variable_makes_a_match_uncertain() -> None:
    pattern = "arn:aws:iam::123456789012:user/${aws:username}"
    alice = "arn:aws:iam::123456789012:user/alice"
    assert resource_matches(pattern, alice, variables=True) is Match.UNCERTAIN


def test_variable_cant_rescue_a_mismatch() -> None:
    pattern = "arn:aws:iam::123456789012:user/${aws:username}"
    bucket = "arn:aws:s3:::bucket"
    assert resource_matches(pattern, bucket, variables=True) is Match.NO


def test_variable_with_default_value() -> None:
    pattern = "arn:aws:s3:::home/${aws:username, 'nobody'}/*"
    resource = "arn:aws:s3:::home/alice/notes.txt"
    assert resource_matches(pattern, resource, variables=True) is Match.UNCERTAIN


def test_without_variables_dollar_brace_is_text() -> None:
    pattern = "arn:aws:iam::123456789012:user/${aws:username}"
    alice = "arn:aws:iam::123456789012:user/alice"
    assert resource_matches(pattern, alice, variables=False) is Match.NO
    assert resource_matches(pattern, pattern, variables=False) is Match.YES


@pytest.mark.parametrize(
    ("pattern", "resource", "expected"),
    [
        ("a${*}", "a*", Match.YES),
        ("a${*}", "ab", Match.NO),
        ("a${?}", "a?", Match.YES),
        ("a${?}", "ab", Match.NO),
        ("a${$}", "a$", Match.YES),
    ],
)
def test_escaped_characters_are_literal(pattern: str, resource: str, expected: Match) -> None:
    assert resource_matches(pattern, resource, variables=True) is expected


def test_unclosed_variable_is_text() -> None:
    assert resource_matches("a${aws:user", "a${aws:user", variables=True) is Match.YES
    assert resource_matches("a${aws:user", "ab", variables=True) is Match.NO


def test_hostile_pattern_finishes_quickly() -> None:
    # A backtracking regex for this pattern takes exponential time on this value.
    pattern = "a*" * 40 + "b"
    value = "a" * 5_000
    start = time.perf_counter()
    assert not action_matches(pattern, value)
    assert resource_matches(pattern, value, variables=True) is Match.NO
    assert time.perf_counter() - start < 2
