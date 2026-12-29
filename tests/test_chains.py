"""IAM-007 through roles: who can switch into a role that is an admin or can become one."""

from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT
from test_policy_rules import (
    allow,
    details,
    doc,
    group_entry,
    inline,
    managed,
    role_entry,
    scan,
    user_entry,
)

from auditor.findings import Finding

ROOT = f"arn:aws:iam::{ACCOUNT}:root"
ADMIN = [inline("admin", doc(allow("*")))]
MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
OFFICE = {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}


def user(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:user/{name}"


def role(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:role/{name}"


def trusts(principal: Any, effect: str = "Allow", **extra: Any) -> dict[str, Any]:
    if isinstance(principal, str) and principal != "*":
        principal = {"AWS": principal}
    return {"Effect": effect, "Principal": principal, "Action": "sts:AssumeRole", **extra}


def a_role(
    name: str, *trust: dict[str, Any], policies: Any = (), path: str = "/"
) -> dict[str, Any]:
    return role_entry(name, policies, path=path) | {"AssumeRolePolicyDocument": doc(*trust)}


def may_assume(resource: Any = "*", **extra: Any) -> list[dict[str, Any]]:
    return [inline("assume", doc(allow("sts:AssumeRole", resource, **extra)))]


def deny_assume(**extra: Any) -> dict[str, Any]:
    return allow("sts:AssumeRole", **extra) | {"Effect": "Deny"}


def escalations(tmp_path: Path, users: Any, roles: Any) -> dict[str, Finding]:
    found = scan(tmp_path, details(users=users, roles=roles))
    return {f.resource.rsplit("/", 1)[1]: f for f in found if f.rule.id == "IAM-007"}


def test_a_chain_of_harmless_looking_roles(tmp_path: Path) -> None:
    found = escalations(
        tmp_path,
        [user_entry("sam"), user_entry("kim")],
        [
            a_role("first", trusts(user("sam"))),
            a_role("second", trusts(role("first"))),
            a_role("boss", trusts(role("second")), policies=ADMIN),
        ],
    )
    assert set(found) == {"sam", "first", "second"}  # kim is trusted by nobody
    assert not any(f.needs_review for f in found.values())
    assert found["sam"].evidence == {
        "sts:AssumeRole to role/first, then sts:AssumeRole to role/second, "
        "then sts:AssumeRole to role/boss (admin)": (
            "role first trust policy, statement 1; role second trust policy, statement 1; "
            "role boss trust policy, statement 1"
        )
    }


def test_a_role_that_can_raise_its_own_permissions_is_a_goal_too(tmp_path: Path) -> None:
    raiser = [inline("raise", doc(allow("iam:PutRolePolicy")))]
    found = escalations(
        tmp_path, [user_entry("sam")], [a_role("ops", trusts(user("sam")), policies=raiser)]
    )
    assert list(found["sam"].evidence) == [
        "sts:AssumeRole to role/ops (can raise its own permissions)"
    ]


def test_a_role_path_is_part_of_its_name(tmp_path: Path) -> None:
    roles = [a_role("boss", trusts(user("sam")), policies=ADMIN, path="/it/")]
    found = escalations(tmp_path, [user_entry("sam")], roles)
    assert list(found["sam"].evidence) == ["sts:AssumeRole to role/it/boss (admin)"]


@pytest.mark.parametrize("principal", [ROOT, ACCOUNT, "*"])
def test_trusting_the_account_leaves_it_to_the_callers_policies(
    tmp_path: Path, principal: str
) -> None:
    users = [
        user_entry("sam", may_assume(role("boss"))),
        user_entry("kim", may_assume(role("other"))),
        user_entry("lee"),
    ]
    found = escalations(tmp_path, users, [a_role("boss", trusts(principal), policies=ADMIN)])
    assert set(found) == {"sam"}
    assert next(iter(found["sam"].evidence.values())) == (
        "user sam, inline policy assume, statement 1; role boss trust policy, statement 1"
    )


@pytest.mark.parametrize(
    "trust",
    [
        trusts({"Service": "lambda.amazonaws.com"}),
        trusts("arn:aws:iam::999988887777:root"),
        trusts(user("someone-else")),
        trusts(ROOT) | {"Action": "sts:TagSession"},
        trusts(ROOT, Condition=MFA),
        {"Effect": "Allow", "NotPrincipal": {"AWS": user("x")}, "Action": "sts:AssumeRole"},
    ],
    ids=["service", "other account", "other user", "other action", "asks for mfa", "notprincipal"],
)
def test_trust_that_is_not_followed(tmp_path: Path, trust: dict[str, Any]) -> None:
    users = [user_entry("sam", may_assume())]
    assert escalations(tmp_path, users, [a_role("boss", trust, policies=ADMIN)]) == {}


@pytest.mark.parametrize(
    ("policies", "trust"),
    [
        ([inline("no", doc(deny_assume()))], [trusts(user("sam"))]),
        ([inline("no", doc(allow("sts:AssumeRole"), deny_assume()))], [trusts(ROOT)]),
        (may_assume(), [trusts(ROOT), trusts(user("sam"), "Deny")]),
        (may_assume(), [trusts(user("sam")), trusts(ROOT, "Deny")]),
    ],
)
def test_a_deny_on_either_side_wins(tmp_path: Path, policies: Any, trust: Any) -> None:
    users = [user_entry("sam", policies)]
    assert escalations(tmp_path, users, [a_role("boss", *trust, policies=ADMIN)]) == {}


@pytest.mark.parametrize(
    ("policies", "trust"),
    [
        ([], [trusts(user("sam"), Condition=OFFICE)]),
        (may_assume(Condition=OFFICE), [trusts(ROOT)]),
        ([inline("no", doc(deny_assume(Condition=OFFICE)))], [trusts(user("sam"))]),
        ([], [trusts(user("sam")), trusts(user("sam"), "Deny", Condition=OFFICE)]),
        (
            [],
            [
                trusts(user("sam")),
                {"Effect": "Deny", "NotPrincipal": {"AWS": ROOT}, "Action": "sts:AssumeRole"},
            ],
        ),
    ],
)
def test_a_condition_on_the_way_needs_review(tmp_path: Path, policies: Any, trust: Any) -> None:
    users = [user_entry("sam", policies)]
    found = escalations(tmp_path, users, [a_role("boss", *trust, policies=ADMIN)])
    assert found["sam"].needs_review
    assert list(found["sam"].evidence) == [
        "sts:AssumeRole to role/boss (admin) (depends on a condition)"
    ]


def test_a_sure_way_in_beats_a_shorter_conditional_one(tmp_path: Path) -> None:
    roles = [
        a_role("hop", trusts(user("sam"))),
        a_role("boss", trusts(user("sam"), Condition=OFFICE), trusts(role("hop")), policies=ADMIN),
    ]
    found = escalations(tmp_path, [user_entry("sam")], roles)
    assert not found["sam"].needs_review
    assert list(found["sam"].evidence) == [
        "sts:AssumeRole to role/hop, then sts:AssumeRole to role/boss (admin)"
    ]


def test_a_role_that_is_only_maybe_admin_needs_review(tmp_path: Path) -> None:
    maybe = [inline("admin", doc(allow("*", Condition=OFFICE)))]
    roles = [a_role("boss", trusts(user("sam")), policies=maybe)]
    assert escalations(tmp_path, [user_entry("sam")], roles)["sam"].needs_review


def test_roles_that_trust_each_other_or_themselves_end(tmp_path: Path) -> None:
    roles = [
        a_role("a", trusts(role("b")), trusts(role("a"))),
        a_role("b", trusts(role("a"))),
        a_role(
            "alone", trusts(role("alone")), policies=[inline("r", doc(allow("ssm:StartSession")))]
        ),
    ]
    found = escalations(tmp_path, [], roles)
    assert list(found) == ["alone"]
    assert list(found["alone"].evidence) == ["ssm:StartSession"]


def test_an_unreadable_trust_policy_is_not_followed(tmp_path: Path) -> None:
    broken = role_entry("boss", ADMIN) | {"AssumeRolePolicyDocument": {"Version": "2012-10-17"}}
    assert escalations(tmp_path, [user_entry("sam", may_assume())], [broken]) == {}


# Actions limited to a named user, role, group or policy


def policy(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:policy/{name}"


def can(action: str, resource: str = "*", **extra: Any) -> list[dict[str, Any]]:
    return [inline("p", doc(allow(action, resource, **extra)))]


@pytest.mark.parametrize("action", ["iam:PutUserPolicy", "iam:AttachUserPolicy"])
def test_changing_your_own_user(tmp_path: Path, action: str) -> None:
    users = [
        user_entry("sam", can(action, user("sam"))),
        user_entry("kim", can(action, user("lee"))),  # makes lee stronger, not kim
        user_entry("lee"),
    ]
    found = escalations(tmp_path, users, [])
    assert set(found) == {"sam"}
    assert list(found["sam"].evidence) == [f"{action} on itself"]


@pytest.mark.parametrize("action", ["iam:PutRolePolicy", "iam:AttachRolePolicy"])
def test_changing_your_own_role(tmp_path: Path, action: str) -> None:
    roles = [
        role_entry("ops", can(action, role("ops"))),
        role_entry("web", can(action, role("other"))),
    ]
    assert set(escalations(tmp_path, [], roles)) == {"ops"}


def test_changing_your_own_group_or_policy(tmp_path: Path) -> None:
    mine = policy("team/mine")
    content = details(
        users=[
            user_entry("sam", can("iam:PutGroupPolicy", "*:group/dev"), ["dev"]),
            user_entry("kim", can("iam:PutGroupPolicy", "*:group/dev")),  # not in it
            user_entry("lee", can("iam:CreatePolicyVersion", policy("team/*")), arns=[mine]),
            user_entry("max", can("iam:CreatePolicyVersion", policy("team/*"))),  # not attached
            user_entry("pat", can("iam:CreatePolicyVersion", policy("team/*")), ["ops"]),
        ],
        groups=[group_entry("dev"), group_entry("ops", arns=[mine])],
        policies=[managed(mine, doc(allow("s3:ListAllMyBuckets")))],
    )
    found = {f.resource.rsplit("/", 1)[1]: list(f.evidence) for f in scan(tmp_path, content)}
    assert found == {
        "sam": ["iam:PutGroupPolicy on its own group dev"],
        "lee": ["iam:CreatePolicyVersion on its own policy team/mine"],
        "pat": ["iam:CreatePolicyVersion on its own policy team/mine"],
    }


def test_a_policy_aws_manages_cannot_be_changed(tmp_path: Path) -> None:
    arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
    content = details(
        users=[user_entry("sam", can("iam:CreatePolicyVersion", "arn:aws:iam::aws:*"), arns=[arn])],
        policies=[managed(arn, doc(allow("s3:Get*")))],
    )
    assert scan(tmp_path, content) == []


@pytest.mark.parametrize(
    "action", ["iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"]
)
def test_becoming_an_admin_user(tmp_path: Path, action: str) -> None:
    users = [
        user_entry("boss", ADMIN),
        user_entry("lee"),
        user_entry("sam", can(action, user("boss"))),
        user_entry("kim", can(action, user("lee"))),
    ]
    found = escalations(tmp_path, users, [])
    assert set(found) == {"sam"}
    assert list(found["sam"].evidence) == [f"{action} on user/boss (admin)"]


def test_rewriting_who_an_admin_role_trusts(tmp_path: Path) -> None:
    roles = [role_entry("boss", ADMIN)]  # trusts only a service
    users = [user_entry("sam", can("iam:UpdateAssumeRolePolicy", role("boss")))]
    assert list(escalations(tmp_path, users, roles)["sam"].evidence) == [
        "iam:UpdateAssumeRolePolicy on role/boss (admin)"
    ]


@pytest.mark.parametrize(("extra", "found"), [({}, None), ({"Condition": OFFICE}, True)])
def test_rewriting_trust_is_no_use_when_assuming_is_denied(
    tmp_path: Path, extra: dict[str, Any], found: bool | None
) -> None:
    rewrite = allow("iam:UpdateAssumeRolePolicy", role("boss"))
    users = [user_entry("sam", [inline("p", doc(rewrite, deny_assume(**extra)))])]
    result = escalations(tmp_path, users, [role_entry("boss", ADMIN)]).get("sam")
    assert (result.needs_review if result else None) is found


def test_different_steps_make_one_chain(tmp_path: Path) -> None:
    users = [user_entry("sam", can("iam:CreateAccessKey", user("lee"))), user_entry("lee")]
    roles = [a_role("boss", trusts(user("lee")), policies=ADMIN)]
    assert list(escalations(tmp_path, users, roles)["sam"].evidence) == [
        "iam:CreateAccessKey on user/lee, then sts:AssumeRole to role/boss (admin)"
    ]


@pytest.mark.parametrize("variable", ["${aws:username}", "${aws:UserName}"])
def test_managing_your_own_keys_is_fine(tmp_path: Path, variable: str) -> None:
    users = [
        user_entry("boss", ADMIN),
        user_entry("sam", can("iam:CreateAccessKey", user(variable))),
    ]
    assert escalations(tmp_path, users, []) == {}


def test_your_own_username_can_still_be_too_much(tmp_path: Path) -> None:
    users = [user_entry("sam", can("iam:PutUserPolicy", user("${aws:username}")))]
    found = escalations(tmp_path, users, [])
    assert not found["sam"].needs_review
    # Policies from 2008 have no variables, so the same text there names nobody.
    old = doc(allow("iam:PutUserPolicy", user("${aws:username}"))) | {"Version": "2008-10-17"}
    assert escalations(tmp_path / "old", [user_entry("sam", [inline("p", old)])], []) == {}


def test_a_condition_on_a_named_target_needs_review(tmp_path: Path) -> None:
    users = [
        user_entry("boss", ADMIN),
        user_entry("sam", can("iam:CreateAccessKey", user("*"), Condition=OFFICE)),
        user_entry("kim", can("iam:PutUserPolicy", user("kim"), Condition=OFFICE)),
    ]
    found = escalations(tmp_path, users, [])
    assert [found[name].needs_review for name in ("sam", "kim")] == [True, True]


def test_an_action_allowed_on_everything_is_listed_once(tmp_path: Path) -> None:
    actions = ["iam:CreateAccessKey", "iam:UpdateAssumeRolePolicy", "sts:AssumeRole"]
    users = [
        user_entry("boss", ADMIN),
        user_entry("sam", [inline("p", doc(allow([*actions, "iam:PutUserPolicy"])))]),
        user_entry("kim", can("iam:CreateAccessKey", Condition=OFFICE)),
    ]
    found = escalations(tmp_path, users, [a_role("chief", trusts(ROOT), policies=ADMIN)])
    assert list(found["sam"].evidence) == [
        "iam:CreateAccessKey",
        "iam:PutUserPolicy",
        "iam:UpdateAssumeRolePolicy + sts:AssumeRole",
    ]
    assert list(found["kim"].evidence) == ["iam:CreateAccessKey (depends on a condition)"]
