"""Properties that must hold for any policies, on random statements from a small vocabulary."""

from typing import Any

from hypothesis import given
from hypothesis import strategies as st

from auditor.engine import Decision, evaluate
from auditor.policy import Policy, parse_policy

ACTION_PATTERNS = ["*", "s3:*", "s3:Get*", "s3:?etObject", "iam:*", "iam:PassRole", "ec2:Describe*"]
RESOURCE_PATTERNS = [
    "*",
    "arn:aws:s3:::reports/*",
    "arn:aws:s3:::*",
    "arn:aws:iam::123456789012:user/${aws:username}",
    "arn:aws:iam::123456789012:*",
]
ACTIONS = [
    "s3:GetObject",
    "s3:PutObject",
    "iam:PassRole",
    "iam:CreateUser",
    "ec2:DescribeVpcs",
    "*",
]
RESOURCES = [
    "arn:aws:s3:::reports/q4.csv",
    "arn:aws:s3:::other",
    "arn:aws:iam::123456789012:user/alice",
    "*",
]

# How permissive each decision is. DENIED and NOT_ALLOWED both mean the request fails.
RANK = {Decision.DENIED: 0, Decision.NOT_ALLOWED: 0, Decision.NEEDS_REVIEW: 1, Decision.ALLOWED: 2}


@st.composite
def statements(draw: st.DrawFn, effect: str | None = None) -> dict[str, Any]:
    action_key = draw(st.sampled_from(["Action", "NotAction"]))
    resource_key = draw(st.sampled_from(["Resource", "NotResource"]))
    statement: dict[str, Any] = {
        "Effect": effect or draw(st.sampled_from(["Allow", "Deny"])),
        action_key: draw(st.lists(st.sampled_from(ACTION_PATTERNS), min_size=1, max_size=3)),
        resource_key: draw(st.lists(st.sampled_from(RESOURCE_PATTERNS), min_size=1, max_size=2)),
    }
    if draw(st.booleans()):
        statement["Condition"] = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    return statement


def as_policy(items: list[dict[str, Any]]) -> Policy:
    return parse_policy({"Version": "2012-10-17", "Statement": items}, "p")


requests = st.tuples(st.sampled_from(ACTIONS), st.sampled_from(RESOURCES))


@given(st.lists(statements(), max_size=6), st.randoms(), requests)
def test_statement_order_does_not_matter(
    items: list[dict[str, Any]], rng: Any, request: tuple[str, str]
) -> None:
    shuffled = list(items)
    rng.shuffle(shuffled)
    assert (
        evaluate([as_policy(items)], *request).decision
        is evaluate([as_policy(shuffled)], *request).decision
    )


@given(st.lists(statements(), max_size=6), requests)
def test_splitting_into_policies_does_not_matter(
    items: list[dict[str, Any]], request: tuple[str, str]
) -> None:
    one = evaluate([as_policy(items)], *request).decision
    many = evaluate([as_policy([item]) for item in items], *request).decision
    assert one is many


@given(st.lists(statements(), max_size=6), statements(effect="Deny"), requests)
def test_adding_a_deny_never_allows_more(
    items: list[dict[str, Any]], deny: dict[str, Any], request: tuple[str, str]
) -> None:
    before = evaluate([as_policy(items)], *request).decision
    after = evaluate([as_policy([*items, deny])], *request).decision
    assert RANK[after] <= RANK[before]


@given(st.lists(statements(), max_size=6), statements(effect="Allow"), requests)
def test_adding_an_allow_never_allows_less(
    items: list[dict[str, Any]], allow: dict[str, Any], request: tuple[str, str]
) -> None:
    before = evaluate([as_policy(items)], *request).decision
    after = evaluate([as_policy([*items, allow])], *request).decision
    assert RANK[after] >= RANK[before]
    if before is Decision.DENIED:
        assert after is Decision.DENIED


@given(st.lists(statements(), max_size=6), requests)
def test_unconditional_deny_everything_always_wins(
    items: list[dict[str, Any]], request: tuple[str, str]
) -> None:
    deny_all = {"Effect": "Deny", "Action": "*", "Resource": "*"}
    assert evaluate([as_policy([*items, deny_all])], *request).decision is Decision.DENIED


@given(st.sampled_from(ACTION_PATTERNS), requests)
def test_not_action_is_the_opposite_of_action(pattern: str, request: tuple[str, str]) -> None:
    plain = as_policy([{"Effect": "Allow", "Action": pattern, "Resource": "*"}])
    negated = as_policy([{"Effect": "Allow", "NotAction": pattern, "Resource": "*"}])
    allowed = evaluate([plain], *request).decision is Decision.ALLOWED
    assert allowed is not (evaluate([negated], *request).decision is Decision.ALLOWED)


@given(st.lists(statements(), max_size=6), requests)
def test_evidence_agrees_with_the_decision(
    items: list[dict[str, Any]], request: tuple[str, str]
) -> None:
    result = evaluate([as_policy(items)], *request)
    if result.decision is Decision.DENIED:
        assert result.denied_by
    if result.decision is Decision.ALLOWED:
        assert result.allowed_by and not result.denied_by
    if result.decision is Decision.NEEDS_REVIEW:
        assert result.uncertain and not result.denied_by
    if result.decision is Decision.NOT_ALLOWED:
        assert not result.allowed_by and not result.denied_by
