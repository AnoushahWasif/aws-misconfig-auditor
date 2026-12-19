from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, valid_files, write_export

from auditor.findings import Finding, Severity, run_checks
from auditor.loader import AUTHORIZATION_DETAILS, load_export
from auditor.rules.trust import CHECKS

OTHER = "444455556666"
GITHUB = f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
AUD = {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}


def assume(principal: Any, action: str = "sts:AssumeRole", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Principal": principal, "Action": action, **extra}


def role(name: str, *statements: Any, path: str = "/") -> dict[str, Any]:
    return {
        "RoleName": name,
        "RoleId": f"AROA{name.upper()}",
        "Arn": f"arn:aws:iam::{ACCOUNT}:role{path}{name}",
        "Path": path,
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)},
    }


def scan(tmp_path: Path, *roles: dict[str, Any]) -> list[Finding]:
    content = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": list(roles),
        "Policies": [],
    }
    files = {**valid_files(), AUTHORIZATION_DETAILS: content}
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    assert result.not_checked == []
    return result.findings


def summary(findings: list[Finding]) -> list[tuple[str, Severity, bool]]:
    return [(f.detail, f.level, f.needs_review) for f in findings]


@pytest.mark.parametrize(
    "principal",
    [
        {"Service": "lambda.amazonaws.com"},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
        {"AWS": ACCOUNT},
        {"AWS": f"arn:aws:iam::{ACCOUNT}:role/admin"},
    ],
)
def test_ordinary_trust_is_fine(tmp_path: Path, principal: dict[str, str]) -> None:
    assert scan(tmp_path, role("app", assume(principal))) == []


@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}])
def test_anyone_can_assume(tmp_path: Path, principal: Any) -> None:
    findings = scan(tmp_path, role("open", assume(principal)))
    assert summary(findings) == [
        ("Role open can be assumed by any AWS principal, in any account.", Severity.CRITICAL, False)
    ]
    assert findings[0].evidence == {
        "trust policy statement 1": "any AWS principal, in any account",
        "condition": "none",
    }


def test_anyone_with_a_condition_needs_review(tmp_path: Path) -> None:
    org = {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}
    [finding] = scan(tmp_path, role("org", assume({"AWS": "*"}, Condition=org)))
    assert (finding.level, finding.needs_review) == (Severity.CRITICAL, True)


def test_not_principal_allow(tmp_path: Path) -> None:
    statement = {"Effect": "Allow", "NotPrincipal": {"AWS": OTHER}, "Action": "sts:AssumeRole"}
    [finding] = scan(tmp_path, role("inverted", statement))
    assert (
        finding.detail
        == "Role inverted can be assumed by everyone except the principals NotPrincipal lists."
    )


def test_other_account_without_condition(tmp_path: Path) -> None:
    findings = scan(
        tmp_path,
        role("vendor", assume({"AWS": f"arn:aws:iam::{OTHER}:root"})),
        role("partner", assume({"AWS": OTHER})),
    )
    assert summary(findings) == [
        (
            f"Role partner can be assumed by account {OTHER} with no condition.",
            Severity.MEDIUM,
            False,
        ),
        (
            f"Role vendor can be assumed by account {OTHER} with no condition.",
            Severity.MEDIUM,
            False,
        ),
    ]


def test_other_account_with_external_id_is_fine(tmp_path: Path) -> None:
    external = {"StringEquals": {"sts:ExternalId": "abc"}}
    assert scan(tmp_path, role("vendor", assume({"AWS": OTHER}, Condition=external))) == []


def test_github_without_any_condition(tmp_path: Path) -> None:
    [finding] = scan(
        tmp_path, role("deploy", assume({"Federated": GITHUB}, "sts:AssumeRoleWithWebIdentity"))
    )
    assert finding.level is Severity.CRITICAL
    assert finding.detail.endswith("anyone with a token from token.actions.githubusercontent.com.")


def test_github_with_audience_only(tmp_path: Path) -> None:
    statement = assume(
        {"Federated": GITHUB}, "sts:AssumeRoleWithWebIdentity", Condition={"StringEquals": AUD}
    )
    [finding] = scan(tmp_path, role("deploy", statement))
    assert summary([finding]) == [
        (
            "Role deploy can be assumed by any GitHub repository: the condition has no :sub key.",
            Severity.HIGH,
            False,
        )
    ]


def test_github_with_sub_is_fine(tmp_path: Path) -> None:
    condition = {
        "StringEquals": AUD,
        "StringLike": {
            "Token.Actions.GithubUserContent.com:Sub": "repo:acme/site:ref:refs/heads/main"
        },
    }
    statement = assume({"Federated": GITHUB}, "sts:AssumeRoleWithWebIdentity", Condition=condition)
    assert scan(tmp_path, role("deploy", statement)) == []


def test_other_oidc_provider_without_condition(tmp_path: Path) -> None:
    statement = assume(
        {"Federated": "cognito-identity.amazonaws.com"}, "sts:AssumeRoleWithWebIdentity"
    )
    [finding] = scan(tmp_path, role("mobile", statement))
    assert finding.detail.endswith("anyone with a token from cognito-identity.amazonaws.com.")


def test_saml_is_left_alone(tmp_path: Path) -> None:
    saml = f"arn:aws:iam::{ACCOUNT}:saml-provider/okta"
    assert scan(tmp_path, role("sso", assume({"Federated": saml}, "sts:AssumeRoleWithSAML"))) == []


def test_deny_and_unrelated_actions_are_ignored(tmp_path: Path) -> None:
    deny = {"Effect": "Deny", "Principal": "*", "Action": "sts:AssumeRole"}
    tag_only = assume("*", "sts:TagSession")
    assert scan(tmp_path, role("app", deny, tag_only)) == []


def test_wildcard_action_counts(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, role("open", assume({"AWS": "*"}, "sts:*")))
    assert finding.level is Severity.CRITICAL


def test_service_linked_roles_are_skipped(tmp_path: Path) -> None:
    assert (
        scan(
            tmp_path,
            role("AWSServiceRoleForX", assume("*"), path="/aws-service-role/x.amazonaws.com/"),
        )
        == []
    )


def test_unreadable_trust_policy_needs_review(tmp_path: Path) -> None:
    broken = role("odd", assume({"Anyone": "*"}))
    [finding] = scan(tmp_path, broken)
    assert finding.needs_review
    assert finding.evidence == {"problem": "statement 1: Principal has a type IAM doesn't allow"}


def test_sid_is_shown_in_evidence(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, role("open", assume("*", Sid="Public")))
    assert "trust policy statement 1 (Public)" in finding.evidence
