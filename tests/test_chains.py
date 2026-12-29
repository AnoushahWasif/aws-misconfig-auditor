"""IAM-007 through roles: who can switch into a role that is an admin or can become one."""

from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT
from test_policy_rules import allow, details, doc, inline, role_entry, scan, user_entry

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
        "sts:AssumeRole to /first, then /second, then /boss (admin)": (
            "role first trust policy, statement 1; role second trust policy, statement 1; "
            "role boss trust policy, statement 1"
        )
    }


def test_a_role_that_can_raise_its_own_permissions_is_a_goal_too(tmp_path: Path) -> None:
    raiser = [inline("raise", doc(allow("iam:PutRolePolicy")))]
    found = escalations(
        tmp_path, [user_entry("sam")], [a_role("ops", trusts(user("sam")), policies=raiser)]
    )
    assert list(found["sam"].evidence) == ["sts:AssumeRole to /ops (can raise its own permissions)"]


def test_a_role_path_is_part_of_its_name(tmp_path: Path) -> None:
    roles = [a_role("boss", trusts(user("sam")), policies=ADMIN, path="/it/")]
    found = escalations(tmp_path, [user_entry("sam")], roles)
    assert list(found["sam"].evidence) == ["sts:AssumeRole to /it/boss (admin)"]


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
        "sts:AssumeRole to /boss (admin) (depends on a condition)"
    ]


def test_a_sure_way_in_beats_a_shorter_conditional_one(tmp_path: Path) -> None:
    roles = [
        a_role("hop", trusts(user("sam"))),
        a_role("boss", trusts(user("sam"), Condition=OFFICE), trusts(role("hop")), policies=ADMIN),
    ]
    found = escalations(tmp_path, [user_entry("sam")], roles)
    assert not found["sam"].needs_review
    assert list(found["sam"].evidence) == ["sts:AssumeRole to /hop, then /boss (admin)"]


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
