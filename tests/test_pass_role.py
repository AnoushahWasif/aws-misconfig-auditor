"""IAM-007 through AWS services: handing a role to something that then runs your code."""

from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT
from test_chains import (
    ADMIN,
    MFA,
    OFFICE,
    a_role,
    deny_assume,
    escalations,
    role,
    trusts,
    user,
)
from test_policy_rules import allow, doc, inline, user_entry

from auditor.chains import STARTS
from auditor.rules.policies import ESCALATION_PATHS

EC2 = {"Service": "ec2.amazonaws.com"}
LAMBDA = {"Service": "lambda.amazonaws.com"}
CFN = {"Service": "cloudformation.amazonaws.com"}
RUN_LAMBDA = ["lambda:CreateFunction", "lambda:InvokeFunction"]
LAMBDA_PATH = "iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction"


def function(name: str) -> str:
    return f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:{name}"


def only_to(service: str, operator: str = "StringEquals") -> dict[str, Any]:
    return {operator: {"iam:PassedToService": service}}


def may(*statements: dict[str, Any]) -> list[dict[str, Any]]:
    return [user_entry("sam", [inline("p", doc(*statements))])]


def deny(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return allow(action, resource, **extra) | {"Effect": "Deny"}


def boss(*trust: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return a_role("boss", *trust, policies=ADMIN) | extra


PASS_BOSS = allow("iam:PassRole", role("boss"))


def test_every_path_names_a_service_and_its_resources() -> None:
    known = {a for path in ESCALATION_PATHS if path[0] == "iam:PassRole" for a in path[1:]}
    assert {a for a in known - STARTS.keys() if not a.startswith("datapipeline:")} == set()


@pytest.mark.parametrize(
    "path",
    [
        p
        for p in ESCALATION_PATHS
        if p[0] == "iam:PassRole" and not p[1].startswith("datapipeline:")
    ],
    ids=lambda p: p[-1],
)
def test_passing_an_admin_role_to_a_service(tmp_path: Path, path: tuple[str, ...]) -> None:
    service = {"Service": path[1].split(":")[0] + ".amazonaws.com"}
    found = escalations(tmp_path, may(PASS_BOSS, allow(list(path[1:]))), [boss(trusts(service))])
    assert not found["sam"].needs_review
    assert f"{' + '.join(path)} with role/boss (admin)" in found["sam"].evidence


def test_the_evidence_names_every_statement_it_rests_on(tmp_path: Path) -> None:
    users = may(PASS_BOSS, allow("ec2:RunInstances"))
    found = escalations(tmp_path, users, [boss(trusts(EC2))])
    assert found["sam"].evidence == {
        "iam:PassRole + ec2:RunInstances with role/boss (admin)": (
            "user sam, inline policy p, statement 1; user sam, inline policy p, statement 2; "
            "role boss trust policy, statement 1"
        )
    }


@pytest.mark.parametrize(
    ("statements", "trust"),
    [
        ([PASS_BOSS, allow(RUN_LAMBDA)], [trusts(EC2)]),
        ([PASS_BOSS, allow(RUN_LAMBDA)], [trusts(user("kim"))]),
        ([PASS_BOSS, allow(RUN_LAMBDA)], [trusts(LAMBDA, Condition=MFA)]),
        ([PASS_BOSS, allow(RUN_LAMBDA)], [trusts(LAMBDA), trusts(LAMBDA, "Deny")]),
        ([PASS_BOSS, allow(RUN_LAMBDA)], [trusts(LAMBDA), trusts("*", "Deny")]),
        ([PASS_BOSS], [trusts(LAMBDA)]),
        ([PASS_BOSS, allow("lambda:CreateFunction")], [trusts(LAMBDA)]),
        ([allow("iam:PassRole", role("other")), allow(RUN_LAMBDA)], [trusts(LAMBDA)]),
        ([allow(["iam:PassRole", *RUN_LAMBDA]), deny("iam:PassRole")], [trusts(LAMBDA)]),
        ([PASS_BOSS, allow(RUN_LAMBDA), deny("lambda:*")], [trusts(LAMBDA)]),
    ],
    ids=[
        "role trusts another service",
        "role trusts no service",
        "trust asks for mfa",
        "trust denies the service",
        "trust denies everyone",
        "nothing to start",
        "cannot run it",
        "another role",
        "passing denied",
        "starting denied",
    ],
)
def test_what_does_not_work(tmp_path: Path, statements: Any, trust: Any) -> None:
    assert escalations(tmp_path, may(*statements), [boss(*trust)]) == {}


def test_a_harmless_role_may_be_passed(tmp_path: Path) -> None:
    users = may(allow("iam:PassRole", role("app")), allow(RUN_LAMBDA))
    assert escalations(tmp_path, users, [a_role("app", trusts(LAMBDA)), boss(trusts(LAMBDA))]) == {}


@pytest.mark.parametrize(
    ("resource", "works"),
    [
        (function("dev-*"), True),
        (function("*"), True),
        ("arn:aws:lambda:*", True),  # AWS fills in the rest
        (f"arn:aws:lambda:*:{ACCOUNT}:*", True),
        (f"arn:aws:*:*:{ACCOUNT}:*", True),
        (f"arn:aws:lambda:us-east-1:{ACCOUNT}:layer:*", False),
        ("arn:aws:s3:::uploads/*", False),
        (["arn:aws:s3:::uploads/*", function("dev-*")], True),
    ],
)
def test_starting_something_limited_to_some_resources(
    tmp_path: Path, resource: Any, works: bool
) -> None:
    users = may(PASS_BOSS, allow("*", resource))
    found = escalations(tmp_path, users, [boss(trusts(LAMBDA))])
    assert list(found) == (["sam"] if works else [])


@pytest.mark.parametrize(
    ("allowed", "denied", "works"),
    [
        ("*", "arn:aws:lambda:*:*:function:*", False),
        ("*", f"arn:aws:lambda:*:{ACCOUNT}:*", False),
        (f"arn:aws:lambda:*:{ACCOUNT}:*", "arn:aws:lambda:*:*:function:*", False),
        ("*", function("prod-*"), True),
        ("*", function("*"), True),  # other regions are left
        ("arn:aws:lambda:*:999988887777:function:*", "arn:aws:s3:::x", False),
    ],
)
def test_a_deny_on_what_you_would_start(
    tmp_path: Path, allowed: str, denied: str, works: bool
) -> None:
    users = may(PASS_BOSS, allow(RUN_LAMBDA, allowed), deny(RUN_LAMBDA, denied))
    found = escalations(tmp_path, users, [boss(trusts(LAMBDA))])
    assert list(found) == (["sam"] if works else [])


def test_the_function_you_create_must_be_one_you_can_run(tmp_path: Path) -> None:
    def users(runs: str) -> list[dict[str, Any]]:
        return may(
            PASS_BOSS,
            allow("lambda:CreateFunction", function("dev-*")),
            allow("lambda:InvokeFunction", function(runs)),
        )

    roles = [boss(trusts(LAMBDA))]
    assert escalations(tmp_path / "a", users("prod-*"), roles) == {}
    assert set(escalations(tmp_path / "b", users("dev-api"), roles)) == {"sam"}
    assert set(escalations(tmp_path / "c", users("*"), roles)) == {"sam"}


def test_an_action_without_resources_needs_a_star(tmp_path: Path) -> None:
    actions = ["lambda:CreateFunction", "lambda:CreateEventSourceMapping"]
    roles = [boss(trusts(LAMBDA))]
    limited = may(PASS_BOSS, allow(actions, function("*")))
    assert escalations(tmp_path / "a", limited, roles) == {}
    split = may(PASS_BOSS, allow(actions[0], function("*")), allow(actions[1]))
    assert set(escalations(tmp_path / "b", split, roles)) == {"sam"}


# iam:PassedToService


@pytest.mark.parametrize("operator", ["StringEquals", "StringLike"])
def test_the_service_a_role_may_be_passed_to(tmp_path: Path, operator: str) -> None:
    def users(service: Any) -> list[dict[str, Any]]:
        limited = allow("iam:PassRole", role("boss"), Condition=only_to(service, operator))
        return may(limited, allow([*RUN_LAMBDA, "ec2:RunInstances"]))

    roles = [boss(trusts(LAMBDA))]
    named = escalations(tmp_path / "a", users("lambda.amazonaws.com"), roles)
    assert not named["sam"].needs_review
    listed = users(["ec2.amazonaws.com", "lambda.amazonaws.com"])
    assert set(escalations(tmp_path / "b", listed, roles)) == {"sam"}
    assert escalations(tmp_path / "c", users("ec2.amazonaws.com"), roles) == {}


def test_the_service_counts_for_passing_any_role_too(tmp_path: Path) -> None:
    users = may(
        allow("iam:PassRole", Condition=only_to("ec2.amazonaws.com")),
        allow([*RUN_LAMBDA, "ec2:RunInstances"]),
    )
    found = escalations(tmp_path, users, [])
    assert list(found["sam"].evidence) == ["iam:PassRole + ec2:RunInstances"]
    assert not found["sam"].needs_review


def test_denying_one_service_leaves_the_others(tmp_path: Path) -> None:
    users = may(
        PASS_BOSS,
        allow([*RUN_LAMBDA, "ec2:RunInstances"]),
        deny("iam:PassRole", Condition=only_to("lambda.amazonaws.com")),
    )
    assert escalations(tmp_path / "a", users, [boss(trusts(LAMBDA))]) == {}
    found = escalations(tmp_path / "b", users, [boss(trusts(EC2))])
    assert not found["sam"].needs_review


@pytest.mark.parametrize(
    "condition",
    [
        only_to("lambda.*", "StringLike"),
        only_to("ec2.amazonaws.com", "StringNotEquals"),
        only_to("lambda.amazonaws.com") | OFFICE,
        {
            "StringEquals": {
                "iam:PassedToService": "lambda.amazonaws.com",
                "aws:RequestedRegion": "eu-west-1",
            }
        },
        {"StringEquals": {"iam:PassedToService": 1}},
        OFFICE,
    ],
)
def test_any_other_condition_on_passing_needs_review(tmp_path: Path, condition: Any) -> None:
    users = may(allow("iam:PassRole", role("boss"), Condition=condition), allow(RUN_LAMBDA))
    found = escalations(tmp_path, users, [boss(trusts(LAMBDA))])
    assert found["sam"].needs_review
    assert list(found["sam"].evidence) == [
        f"{LAMBDA_PATH} with role/boss (admin) (depends on a condition)"
    ]


# The role's side


@pytest.mark.parametrize(
    "trust",
    [
        [trusts(LAMBDA, Condition={"StringEquals": {"aws:SourceAccount": ACCOUNT}})],
        [trusts(LAMBDA), trusts(LAMBDA, "Deny", Condition=OFFICE)],
        [
            trusts(LAMBDA),
            {"Effect": "Deny", "NotPrincipal": EC2, "Action": "sts:AssumeRole"},
        ],
    ],
)
def test_a_condition_in_the_trust_policy_needs_review(tmp_path: Path, trust: Any) -> None:
    found = escalations(tmp_path, may(PASS_BOSS, allow(RUN_LAMBDA)), [boss(*trust)])
    assert found["sam"].needs_review


def test_a_sure_trust_statement_beats_a_conditional_one(tmp_path: Path) -> None:
    trust = [trusts(LAMBDA, Condition=OFFICE), trusts(LAMBDA), trusts(LAMBDA, Condition=OFFICE)]
    found = escalations(tmp_path, may(PASS_BOSS, allow(RUN_LAMBDA)), [boss(*trust)])
    assert not found["sam"].needs_review


@pytest.mark.parametrize(
    ("profiles", "works"), [([], False), ([{"Arn": "arn:aws:iam::1:instance-profile/boss"}], True)]
)
def test_ec2_needs_an_instance_profile(tmp_path: Path, profiles: Any, works: bool) -> None:
    users = may(PASS_BOSS, allow("ec2:RunInstances"))
    roles = [boss(trusts(EC2), InstanceProfileList=profiles)]
    assert bool(escalations(tmp_path, users, roles)) is works


def test_a_stack_does_not_hand_over_the_role(tmp_path: Path) -> None:
    raiser = [inline("raise", doc(allow("ssm:StartSession")))]
    users = may(allow("iam:PassRole", role("*")), allow("cloudformation:CreateStack"))
    limited = escalations(tmp_path / "a", users, [a_role("ops", trusts(CFN), policies=raiser)])
    assert limited["sam"].needs_review
    full = escalations(tmp_path / "b", users, [boss(trusts(CFN))])
    assert not full["sam"].needs_review


# Together with the other steps


def test_passing_a_role_can_be_one_step_of_a_chain(tmp_path: Path) -> None:
    roles = [a_role("app", trusts(LAMBDA)), boss(trusts(role("app")))]
    users = may(allow("iam:PassRole", role("app")), allow(RUN_LAMBDA))
    assert list(escalations(tmp_path, users, roles)["sam"].evidence) == [
        f"{LAMBDA_PATH} with role/app, then sts:AssumeRole to role/boss (admin)"
    ]


def test_passing_does_not_need_leave_to_assume_the_role(tmp_path: Path) -> None:
    users = may(PASS_BOSS, allow(RUN_LAMBDA), deny_assume())
    assert set(escalations(tmp_path, users, [boss(trusts(LAMBDA))])) == {"sam"}


def test_passing_any_role_is_listed_once(tmp_path: Path) -> None:
    users = may(allow(["iam:PassRole", *RUN_LAMBDA]))
    found = escalations(tmp_path, users, [boss(trusts(LAMBDA))])
    assert list(found["sam"].evidence) == [LAMBDA_PATH]


def test_a_role_passing_itself_gains_nothing(tmp_path: Path) -> None:
    policies = [inline("p", doc(allow("iam:PassRole", role("app")), allow(RUN_LAMBDA)))]
    assert escalations(tmp_path, [], [a_role("app", trusts(LAMBDA), policies=policies)]) == {}
