"""Who can assume each role, from its trust policy."""

import re
from collections.abc import Iterator

from auditor.findings import Check, Finding, NotChecked, Rule, Severity
from auditor.loader import AUTHORIZATION_DETAILS, Export
from auditor.patterns import action_matches
from auditor.policy import Effect, PolicyError, Statement, parse_policy
from auditor.principals import SERVICE_LINKED_PATH

OPEN_TRUST = Rule(
    id="IAM-009",
    title="Role can be assumed by more than it should",
    severity=Severity.HIGH,
    why="Whoever can assume a role gets all of its permissions. A trust policy open to anyone, "
    "to any GitHub repository, or to another account with no check hands those permissions out.",
    fix="Name the exact principals that may assume the role. For another account add an "
    "sts:ExternalId or aws:PrincipalOrgID condition; for GitHub Actions add a "
    "token.actions.githubusercontent.com:sub condition naming the repository and branch.",
    needs=(AUTHORIZATION_DETAILS,),
)

ASSUME_ACTIONS = ("sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML")
GITHUB_OIDC = "token.actions.githubusercontent.com"
ACCOUNT_IN_ARN = re.compile(r"^arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):")


def _can_assume(statement: Statement) -> bool:
    if statement.effect is not Effect.ALLOW:
        return False
    for action in ASSUME_ACTIONS:
        listed = any(action_matches(pattern, action) for pattern in statement.actions)
        if listed != statement.not_action:
            return True
    return False


def _account(value: str) -> str | None:
    if re.fullmatch(r"\d{12}", value):
        return value
    match = ACCOUNT_IN_ARN.match(value)
    return match.group(1) if match else None


def _problems(statement: Statement, own_account: str) -> Iterator[tuple[Severity, bool, str]]:
    """(severity, needs review, what's wrong) for each way the statement is too open."""
    conditioned = statement.has_condition
    if statement.not_principal:
        yield Severity.CRITICAL, conditioned, "everyone except the principals NotPrincipal lists"
        return
    for kind, value in statement.principals:
        if value == "*" and kind in ("*", "AWS"):
            yield Severity.CRITICAL, conditioned, "any AWS principal, in any account"
        elif kind == "AWS":
            account = _account(value)
            if account and account != own_account and not conditioned:
                yield Severity.MEDIUM, False, f"account {account} with no condition"
        elif kind == "Federated" and ":saml-provider/" not in value:
            # A web-identity provider: an oidc-provider ARN, or a host such as
            # cognito-identity.amazonaws.com. SAML is left out: assuming with SAML needs an
            # assertion from the account's own identity provider.
            host = value.split("oidc-provider/", 1)[-1]
            if not conditioned:
                yield Severity.CRITICAL, False, f"anyone with a token from {host}"
            elif host == GITHUB_OIDC and not any(
                key.endswith(":sub") for key in statement.condition_keys
            ):
                yield Severity.HIGH, False, "any GitHub repository: the condition has no :sub key"


def open_trust(export: Export) -> Iterator[Finding]:
    details = export.authorization_details
    if details is None:
        raise NotChecked("the IAM authorization details weren't loaded")
    own = export.manifest.account_id
    for role in details.role_detail_list:
        if role.path.startswith(SERVICE_LINKED_PATH):
            continue
        try:
            policy = parse_policy(role.assume_role_policy_document, f"role {role.role_name} trust")
        except PolicyError as e:
            yield Finding(
                rule=OPEN_TRUST,
                resource=role.arn,
                detail=f"Role {role.role_name}'s trust policy couldn't be read.",
                evidence={"problem": str(e)},
                needs_review=True,
            )
            continue
        for statement in policy.statements:
            if not _can_assume(statement):
                continue
            for severity, review, what in _problems(statement, own):
                where = f"trust policy statement {statement.index}"
                if statement.sid:
                    where += f" ({statement.sid})"
                yield Finding(
                    rule=OPEN_TRUST,
                    resource=role.arn,
                    detail=f"Role {role.role_name} can be assumed by {what}.",
                    evidence={
                        where: what,
                        "condition": "yes" if statement.has_condition else "none",
                    },
                    needs_review=review,
                    severity=severity,
                    key=f"statement {statement.index}: {what}",
                )


CHECKS = [Check(OPEN_TRUST, open_trust)]
