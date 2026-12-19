from typing import Any

import pytest

from auditor.engine import Decision, StatementRef, evaluate
from auditor.policy import Policy, parse_policy

BUCKET_OBJECT = "arn:aws:s3:::reports/2026/q4.csv"
ALICE = "arn:aws:iam::123456789012:user/alice"
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def policy(*statements: dict[str, Any], source: str = "p", version: str = "2012-10-17") -> Policy:
    return parse_policy({"Version": version, "Statement": list(statements)}, source)


def stmt(
    effect: str = "Allow", action: Any = "s3:GetObject", resource: Any = "*", **extra: Any
) -> dict[str, Any]:
    return {"Effect": effect, "Action": action, "Resource": resource, **extra}


def decide(
    policies: list[Policy], action: str = "s3:GetObject", resource: str = BUCKET_OBJECT
) -> Decision:
    return evaluate(policies, action, resource).decision


def test_no_policies_means_not_allowed() -> None:
    assert decide([]) is Decision.NOT_ALLOWED


def test_matching_allow() -> None:
    result = evaluate(
        [policy(stmt(Sid="Read"), source="user alice")], "s3:GetObject", BUCKET_OBJECT
    )
    assert result.decision is Decision.ALLOWED
    assert result.allowed_by == (StatementRef("user alice", 1, "Read"),)
    assert result.denied_by == ()
    assert result.uncertain == ()


def test_allow_for_another_action_or_resource() -> None:
    assert decide([policy(stmt(action="s3:PutObject"))]) is Decision.NOT_ALLOWED
    assert decide([policy(stmt(resource="arn:aws:s3:::other/*"))]) is Decision.NOT_ALLOWED


def test_deny_in_another_policy_wins() -> None:
    allow = policy(stmt(action="s3:*"), source="managed ReadAll")
    deny = policy(stmt("Deny", resource="arn:aws:s3:::reports/*"), source="inline guard")
    result = evaluate([allow, deny], "s3:GetObject", BUCKET_OBJECT)
    assert result.decision is Decision.DENIED
    assert result.denied_by == (StatementRef("inline guard", 1, None),)
    assert result.allowed_by == (StatementRef("managed ReadAll", 1, None),)


def test_not_action_allow_covers_everything_else() -> None:
    p = policy({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})
    assert decide([p], "s3:DeleteBucket") is Decision.ALLOWED
    assert decide([p], "iam:CreateUser") is Decision.NOT_ALLOWED
    assert decide([p], "IAM:CreateUser") is Decision.NOT_ALLOWED


def test_deny_with_not_action_guards_all_but_listed() -> None:
    admin = policy(stmt(action="*"))
    guard = policy(
        {"Effect": "Deny", "NotAction": ["iam:ChangePassword", "sts:*"], "Resource": "*"}
    )
    assert decide([admin, guard], "s3:GetObject") is Decision.DENIED
    assert decide([admin, guard], "iam:ChangePassword") is Decision.ALLOWED


def test_not_resource() -> None:
    p = policy({"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::secrets/*"})
    assert decide([p]) is Decision.ALLOWED
    assert decide([p], resource="arn:aws:s3:::secrets/key.pem") is Decision.NOT_ALLOWED


def test_conditional_allow_needs_review() -> None:
    result = evaluate([policy(stmt(Condition=MFA))], "s3:GetObject", BUCKET_OBJECT)
    assert result.decision is Decision.NEEDS_REVIEW
    assert result.allowed_by == ()
    assert result.uncertain == (StatementRef("p", 1, None),)


def test_conditional_deny_puts_an_allow_in_doubt() -> None:
    allow = policy(stmt())
    deny = policy(stmt("Deny", Condition={"Bool": {"aws:SecureTransport": "false"}}))
    assert decide([allow, deny]) is Decision.NEEDS_REVIEW


def test_conditional_deny_alone_still_not_allowed() -> None:
    assert decide([policy(stmt("Deny", Condition=MFA))]) is Decision.NOT_ALLOWED


def test_conditional_allow_does_not_beat_a_deny() -> None:
    assert decide([policy(stmt(Condition=MFA)), policy(stmt("Deny"))]) is Decision.DENIED


def test_condition_on_a_statement_that_does_not_match_is_ignored() -> None:
    assert decide([policy(stmt(action="iam:*", Condition=MFA))]) is Decision.NOT_ALLOWED


def test_variable_in_resource_needs_review() -> None:
    own_user = policy(
        stmt(action="iam:*", resource="arn:aws:iam::123456789012:user/${aws:username}")
    )
    assert decide([own_user], "iam:UpdateLoginProfile", ALICE) is Decision.NEEDS_REVIEW
    assert decide([own_user], "iam:UpdateLoginProfile", BUCKET_OBJECT) is Decision.NOT_ALLOWED


def test_variable_in_2008_policy_is_plain_text() -> None:
    old = policy(
        stmt(action="iam:*", resource="arn:aws:iam::123456789012:user/${aws:username}"),
        version="2008-10-17",
    )
    assert decide([old], "iam:UpdateLoginProfile", ALICE) is Decision.NOT_ALLOWED


def test_not_resource_with_variable_is_uncertain() -> None:
    p = policy(
        {
            "Effect": "Deny",
            "Action": "*",
            "NotResource": "arn:aws:iam::123456789012:user/${aws:username}",
        }
    )
    assert decide([policy(stmt(action="*")), p], "iam:DeleteUser", ALICE) is Decision.NEEDS_REVIEW


def test_trust_statement_without_resource_applies() -> None:
    trust = policy({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"})
    assert decide([trust], "sts:AssumeRole", "anything") is Decision.ALLOWED


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        (stmt(action="*", resource="*"), Decision.ALLOWED),
        (stmt(action="s3:*", resource="*"), Decision.NOT_ALLOWED),
        (stmt(action="*", resource="arn:aws:s3:::*"), Decision.NOT_ALLOWED),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, Decision.ALLOWED),
        ({"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::a"}, Decision.ALLOWED),
    ],
)
def test_star_query_means_every_action_and_resource(
    statement: dict[str, Any], expected: Decision
) -> None:
    assert decide([policy(statement)], "*", "*") is expected


def test_every_matching_statement_is_listed() -> None:
    p = policy(
        stmt(Sid="A"), stmt(action="iam:*"), stmt(action="s3:Get*", Sid="C"), source="role app"
    )
    result = evaluate([p], "s3:GetObject", BUCKET_OBJECT)
    assert [ref.sid for ref in result.allowed_by] == ["A", "C"]
    assert [ref.index for ref in result.allowed_by] == [1, 3]
