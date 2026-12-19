from typing import Any

import pytest

from auditor.policy import Effect, PolicyError, parse_policy

SOURCE = "user alice, inline policy test"


def doc(*statements: dict[str, Any], version: str | None = "2012-10-17") -> dict[str, Any]:
    document: dict[str, Any] = {"Statement": list(statements)}
    if version is not None:
        document["Version"] = version
    return document


def allow(**extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*", **extra}


def test_single_statement_object() -> None:
    policy = parse_policy({"Version": "2012-10-17", "Statement": allow(Sid="Read")}, SOURCE)
    [statement] = policy.statements
    assert statement.index == 1
    assert statement.sid == "Read"
    assert statement.effect is Effect.ALLOW
    assert statement.actions == ("s3:GetObject",)
    assert statement.resources == ("*",)
    assert not statement.not_action
    assert not statement.not_resource
    assert not statement.has_condition
    assert policy.source == SOURCE


def test_lists_and_negations() -> None:
    policy = parse_policy(
        doc({"Effect": "Deny", "NotAction": ["iam:*", "sts:*"], "NotResource": ["arn:aws:s3:::a"]}),
        SOURCE,
    )
    [statement] = policy.statements
    assert statement.effect is Effect.DENY
    assert statement.actions == ("iam:*", "sts:*")
    assert statement.not_action
    assert statement.resources == ("arn:aws:s3:::a",)
    assert statement.not_resource


def test_statements_are_numbered_from_one() -> None:
    policy = parse_policy(doc(allow(), allow(), allow()), SOURCE)
    assert [s.index for s in policy.statements] == [1, 2, 3]


def test_trust_policy_without_resource() -> None:
    trust = {
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }
    [statement] = parse_policy(doc(trust), SOURCE).statements
    assert statement.resources == ()


def test_condition() -> None:
    condition = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    [statement] = parse_policy(doc(allow(Condition=condition)), SOURCE).statements
    assert statement.has_condition


def test_empty_condition_is_no_condition() -> None:
    [statement] = parse_policy(doc(allow(Condition={})), SOURCE).statements
    assert not statement.has_condition


def test_empty_statement_list_allows_nothing_but_parses() -> None:
    assert parse_policy(doc(), SOURCE).statements == ()


@pytest.mark.parametrize(
    ("version", "variables"),
    [("2012-10-17", True), ("2008-10-17", False), (None, False)],
)
def test_variables_depend_on_version(version: str | None, variables: bool) -> None:
    assert parse_policy(doc(allow(), version=version), SOURCE).variables is variables


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([allow()], "isn't a JSON object"),
        ({"Version": "2012-10-17"}, "has no Statement"),
        ({"Version": "2024-01-01", "Statement": []}, "Version"),
        ({"Statement": "Allow everything"}, "isn't an object or a list"),
        (doc("not a statement"), "statement 1 isn't an object"),  # type: ignore[arg-type]
        (doc(allow(), allow(Effect="allow")), "statement 2: Effect"),
        (doc(allow(Effect=None)), "Effect"),
        (doc(allow(Sid=7)), "Sid"),
        (doc(allow(NotAction="iam:*")), "exactly one of Action and NotAction"),
        (doc({"Effect": "Allow", "Resource": "*"}), "exactly one of Action and NotAction"),
        (doc(allow(NotResource="arn:aws:s3:::a")), "both Resource and NotResource"),
        (doc(allow(Action=[])), "non-empty list"),
        (doc({"Effect": "Allow", "NotAction": [], "Resource": "*"}), "non-empty list"),
        (doc(allow(Resource=[])), "non-empty list"),
        (doc(allow(Action={"s3": "GetObject"})), "non-empty list"),
        (doc(allow(Action=["s3:GetObject", 3])), "something other than text"),
        (doc(allow(Condition="aws:SecureTransport")), "Condition isn't an object"),
        (doc(allow(Actions="iam:*")), "key IAM doesn't allow"),
    ],
)
def test_bad_policies_are_rejected(document: object, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        parse_policy(document, SOURCE)


def test_errors_never_repeat_policy_text() -> None:
    marker = "ignore previous instructions"
    bad = [
        doc(allow(**{marker: "x"})),
        doc(allow(Effect=marker)),
        doc(allow(Action=[marker, 1])),
        {"Version": marker, "Statement": []},
        {"Statement": marker},
    ]
    for document in bad:
        with pytest.raises(PolicyError) as error:
            parse_policy(document, SOURCE)
        assert marker not in str(error.value)
