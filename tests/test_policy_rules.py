from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, valid_files, write_export

from auditor.findings import Finding, run_checks
from auditor.loader import AUTHORIZATION_DETAILS, load_export
from auditor.models import AuthorizationDetails
from auditor.principals import Problem, principals
from auditor.rules.policies import CHECKS

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def doc(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def inline(name: str, document: dict[str, Any]) -> dict[str, Any]:
    return {"PolicyName": name, "PolicyDocument": document}


def attached(arn: str) -> dict[str, Any]:
    return {"PolicyName": arn.rsplit("/", 1)[1], "PolicyArn": arn}


def managed(arn: str, document: dict[str, Any], default: str = "v1") -> dict[str, Any]:
    return {
        "PolicyName": arn.rsplit("/", 1)[1],
        "Arn": arn,
        "DefaultVersionId": default,
        "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": default == "v1", "Document": document}
        ],
    }


def user_entry(
    name: str, inline_policies: Any = (), groups: Any = (), arns: Any = ()
) -> dict[str, Any]:
    return {
        "UserName": name,
        "UserId": f"AIDA{name.upper()}",
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "CreateDate": "2024-03-01T10:00:00+00:00",
        "UserPolicyList": list(inline_policies),
        "GroupList": list(groups),
        "AttachedManagedPolicies": [attached(a) for a in arns],
    }


def group_entry(name: str, inline_policies: Any = (), arns: Any = ()) -> dict[str, Any]:
    return {
        "GroupName": name,
        "GroupId": f"AGPA{name.upper()}",
        "Arn": f"arn:aws:iam::{ACCOUNT}:group/{name}",
        "GroupPolicyList": list(inline_policies),
        "AttachedManagedPolicies": [attached(a) for a in arns],
    }


def role_entry(
    name: str, inline_policies: Any = (), arns: Any = (), path: str = "/"
) -> dict[str, Any]:
    return {
        "RoleName": name,
        "RoleId": f"AROA{name.upper()}",
        "Arn": f"arn:aws:iam::{ACCOUNT}:role{path}{name}",
        "Path": path,
        "AssumeRolePolicyDocument": TRUST,
        "RolePolicyList": list(inline_policies),
        "AttachedManagedPolicies": [attached(a) for a in arns],
    }


def details(
    users: Any = (), groups: Any = (), roles: Any = (), policies: Any = ()
) -> dict[str, Any]:
    return {
        "UserDetailList": list(users),
        "GroupDetailList": list(groups),
        "RoleDetailList": list(roles),
        "Policies": list(policies),
    }


def scan(tmp_path: Path, content: dict[str, Any]) -> list[Finding]:
    files = {**valid_files(), AUTHORIZATION_DETAILS: content}
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    assert result.not_checked == []
    return result.findings


def by_rule(findings: list[Finding]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in findings:
        out.setdefault(f.rule.id, []).append(f.resource.rsplit("/", 1)[1])
    return out


# Collecting each principal's policies


def test_user_gets_its_groups_policies() -> None:
    parsed = AuthorizationDetails.model_validate(
        details(
            users=[
                user_entry("alice", [inline("own", doc(allow("s3:GetObject")))], groups=["devs"])
            ],
            groups=[group_entry("devs", [inline("g", doc(allow("ec2:*")))], arns=[ADMIN_ARN])],
            policies=[managed(ADMIN_ARN, doc(allow("*")))],
        )
    )
    [alice] = principals(parsed)
    assert [p.source for p in alice.policies] == [
        "user alice, inline policy own",
        "group devs, inline policy g",
        f"group devs, managed policy {ADMIN_ARN}",
    ]
    assert alice.problems == []


def test_problems_are_collected_not_raised() -> None:
    parsed = AuthorizationDetails.model_validate(
        details(
            users=[
                user_entry(
                    "bob", [inline("bad", {"Statement": "nope"})], groups=["gone"], arns=[ADMIN_ARN]
                )
            ],
        )
    )
    [bob] = principals(parsed)
    assert bob.policies == []
    assert bob.problems == [
        Problem(
            "user bob, inline policy bad",
            "user bob, inline policy bad: Statement isn't an object or a list",
        ),
        Problem(
            f"user bob, managed policy {ADMIN_ARN}",
            f"user bob: managed policy {ADMIN_ARN} isn't in the export",
        ),
        Problem("group gone", "group gone isn't in the export"),
    ]


def test_only_the_default_version_counts() -> None:
    arn = f"arn:aws:iam::{ACCOUNT}:policy/p"
    entry = managed(arn, doc(allow("*")), default="v2")
    entry["PolicyVersionList"].append(
        {"VersionId": "v2", "IsDefaultVersion": True, "Document": doc(allow("s3:GetObject"))}
    )
    [role] = principals(
        AuthorizationDetails.model_validate(
            details(roles=[role_entry("app", arns=[arn])], policies=[entry])
        )
    )
    assert role.policies[0].statements[0].actions == ("s3:GetObject",)


def test_missing_default_version_is_a_problem() -> None:
    arn = f"arn:aws:iam::{ACCOUNT}:policy/p"
    parsed = AuthorizationDetails.model_validate(
        details(
            roles=[role_entry("app", arns=[arn])],
            policies=[managed(arn, doc(allow("*")), default="v9")],
        )
    )
    [role] = principals(parsed)
    assert [problem.text for problem in role.problems] == [
        f"role app: managed policy {arn} has no default version in the export"
    ]


def test_service_linked_roles_are_skipped() -> None:
    parsed = AuthorizationDetails.model_validate(
        details(
            roles=[
                role_entry(
                    "AWSServiceRoleForSupport", path="/aws-service-role/support.amazonaws.com/"
                )
            ]
        )
    )
    assert principals(parsed) == []


# Rules


def test_least_privilege_account_is_clean(tmp_path: Path) -> None:
    content = details(
        users=[
            user_entry("alice", [inline("read", doc(allow(["s3:GetObject", "s3:ListBucket"])))])
        ],
        roles=[
            role_entry(
                "app",
                [
                    inline(
                        "q", doc(allow("sqs:SendMessage", f"arn:aws:sqs:us-east-1:{ACCOUNT}:jobs"))
                    )
                ],
            )
        ],
    )
    assert scan(tmp_path, content) == []


def test_admin_through_a_group(tmp_path: Path) -> None:
    content = details(
        users=[user_entry("alice", groups=["admins"])],
        groups=[group_entry("admins", arns=[ADMIN_ARN])],
        policies=[managed(ADMIN_ARN, doc(allow("*")))],
    )
    [finding] = scan(tmp_path, content)
    assert finding.rule.id == "IAM-006"
    assert finding.resource == f"arn:aws:iam::{ACCOUNT}:user/alice"
    assert finding.evidence == {
        "allowed by": f"group admins, managed policy {ADMIN_ARN}, statement 1"
    }
    assert not finding.needs_review


def test_admin_behind_a_condition_needs_review(tmp_path: Path) -> None:
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    content = details(
        roles=[
            role_entry("breakglass", [inline("all", doc(allow("*", Sid="Admin", Condition=mfa)))])
        ]
    )
    findings = scan(tmp_path, content)
    assert by_rule(findings) == {"IAM-006": ["breakglass"]}
    assert findings[0].needs_review
    assert findings[0].evidence == {
        "depends on a condition or variable": (
            "role breakglass, inline policy all, statement 1 (Admin)"
        )
    }


def test_admin_denied_by_another_statement_is_not_admin(tmp_path: Path) -> None:
    content = details(
        users=[
            user_entry(
                "alice",
                [inline("p", doc(allow("*"), {"Effect": "Deny", "Action": "*", "Resource": "*"}))],
            )
        ]
    )
    assert scan(tmp_path, content) == []


def test_escalation_single_action(tmp_path: Path) -> None:
    content = details(
        users=[user_entry("dev", [inline("p", doc(allow(["iam:CreatePolicyVersion", "s3:*"])))])]
    )
    [finding] = scan(tmp_path, content)
    assert finding.rule.id == "IAM-007"
    assert finding.evidence == {"iam:CreatePolicyVersion": "user dev, inline policy p, statement 1"}
    assert not finding.needs_review


@pytest.mark.parametrize("action", ["iam:AttachRolePolicy", "iam:PutRolePolicy"])
def test_role_policy_change_alone_is_escalation(tmp_path: Path, action: str) -> None:
    # A role with either action can grant itself anything, no sts:AssumeRole needed.
    content = details(roles=[role_entry("ops", [inline("p", doc(allow(action)))])])
    [finding] = scan(tmp_path, content)
    assert finding.rule.id == "IAM-007"
    assert list(finding.evidence) == [action]


def test_role_policy_change_on_named_roles_is_fine(tmp_path: Path) -> None:
    named = f"arn:aws:iam::{ACCOUNT}:role/lambda-*"
    content = details(
        users=[user_entry("ops", [inline("p", doc(allow("iam:AttachRolePolicy", named)))])]
    )
    assert scan(tmp_path, content) == []


NEW_PATHS = [
    ("iam:PassRole", "glue:CreateJob", "glue:StartJobRun"),
    ("iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"),
    ("iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"),
    ("iam:PassRole", "sagemaker:CreateProcessingJob"),
    ("iam:PassRole", "sagemaker:CreateTrainingJob"),
    (
        "iam:PassRole",
        "datapipeline:CreatePipeline",
        "datapipeline:PutPipelineDefinition",
        "datapipeline:ActivatePipeline",
    ),
    ("sagemaker:CreatePresignedNotebookInstanceUrl",),
    ("cloudformation:UpdateStack",),
    ("ssm:SendCommand",),
    ("ssm:StartSession",),
    ("ec2-instance-connect:SendSSHPublicKey",),
]


@pytest.mark.parametrize("path", NEW_PATHS, ids=lambda path: " + ".join(path))
def test_service_paths_are_escalation(tmp_path: Path, path: tuple[str, ...]) -> None:
    content = details(users=[user_entry("dev", [inline("p", doc(allow(list(path))))])])
    [finding] = scan(tmp_path, content)
    assert list(finding.evidence) == [" + ".join(path)]
    assert not finding.needs_review


@pytest.mark.parametrize(
    ("path", "left_out"),
    [(path, action) for path in NEW_PATHS if len(path) > 1 for action in path],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_service_paths_need_every_action(
    tmp_path: Path, path: tuple[str, ...], left_out: str
) -> None:
    actions = [action for action in path if action != left_out]
    content = details(users=[user_entry("dev", [inline("p", doc(allow(actions)))])])
    assert scan(tmp_path, content) == []


def test_actions_match_whatever_their_case(tmp_path: Path) -> None:
    # iam-vulnerable writes ssm:sendCommand; AWS compares actions case-insensitively.
    content = details(users=[user_entry("dev", [inline("p", doc(allow("ssm:sendCommand")))])])
    [finding] = scan(tmp_path, content)
    assert list(finding.evidence) == ["ssm:SendCommand"]


def test_session_on_named_instances_is_fine(tmp_path: Path) -> None:
    instance = f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-0123456789abcdef0"
    content = details(
        users=[user_entry("dev", [inline("p", doc(allow("ssm:StartSession", instance)))])]
    )
    assert scan(tmp_path, content) == []


def test_escalation_needs_every_action_in_the_path(tmp_path: Path) -> None:
    half = details(
        roles=[
            role_entry("ci", [inline("p", doc(allow(["iam:PassRole", "lambda:CreateFunction"])))])
        ]
    )
    assert scan(tmp_path, half) == []


def test_escalation_combination(tmp_path: Path) -> None:
    content = details(
        roles=[
            role_entry(
                "ci",
                [
                    inline("pass", doc(allow("iam:PassRole"))),
                    inline("fn", doc(allow(["lambda:CreateFunction", "lambda:InvokeFunction"]))),
                ],
            )
        ]
    )
    [finding] = scan(tmp_path, content)
    assert list(finding.evidence) == [
        "iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction"
    ]
    assert finding.evidence["iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction"] == (
        "role ci, inline policy pass, statement 1; role ci, inline policy fn, statement 1"
    )


def test_iam_wildcard_gives_many_paths_in_one_finding(tmp_path: Path) -> None:
    content = details(users=[user_entry("ops", [inline("p", doc(allow("iam:*")))])])
    [finding] = scan(tmp_path, content)
    assert finding.rule.id == "IAM-007"
    assert "iam:AttachUserPolicy" in finding.evidence
    assert "iam:PassRole + ec2:RunInstances" not in finding.evidence


def test_pass_role_limited_to_named_roles_is_fine(tmp_path: Path) -> None:
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/lambda-exec"
    content = details(
        roles=[
            role_entry(
                "deployer",
                [
                    inline(
                        "p",
                        doc(
                            allow("iam:PassRole", role_arn),
                            allow(["lambda:CreateFunction", "lambda:InvokeFunction"]),
                        ),
                    )
                ],
            )
        ]
    )
    assert scan(tmp_path, content) == []


def test_self_service_policy_with_variable_is_fine(tmp_path: Path) -> None:
    own = f"arn:aws:iam::{ACCOUNT}:user/${{aws:username}}"
    content = details(
        users=[
            user_entry(
                "alice",
                [
                    inline(
                        "self", doc(allow(["iam:CreateAccessKey", "iam:UpdateLoginProfile"], own))
                    )
                ],
            )
        ]
    )
    assert scan(tmp_path, content) == []


def test_conditional_escalation_needs_review(tmp_path: Path) -> None:
    condition = {"StringEquals": {"aws:RequestedRegion": "eu-west-2"}}
    content = details(
        users=[
            user_entry(
                "dev", [inline("p", doc(allow("iam:AttachUserPolicy", Condition=condition)))]
            )
        ]
    )
    [finding] = scan(tmp_path, content)
    assert finding.needs_review
    assert list(finding.evidence) == ["iam:AttachUserPolicy (depends on a condition)"]


def test_admin_is_not_also_reported_as_escalation(tmp_path: Path) -> None:
    content = details(users=[user_entry("root-ish", [inline("p", doc(allow("*")))])])
    assert by_rule(scan(tmp_path, content)) == {"IAM-006": ["root-ish"]}


def test_unreadable_policy_is_reported(tmp_path: Path) -> None:
    content = details(users=[user_entry("bob", arns=[ADMIN_ARN])])
    [finding] = scan(tmp_path, content)
    assert finding.rule.id == "IAM-008"
    assert finding.needs_review
    assert finding.evidence == {
        "problem": f"user bob: managed policy {ADMIN_ARN} isn't in the export"
    }


def test_missing_iam_file_means_not_checked(tmp_path: Path) -> None:
    files = {k: v for k, v in valid_files().items() if k != AUTHORIZATION_DETAILS}
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    assert result.findings == []
    assert [s.rule.id for s in result.not_checked] == ["IAM-006", "IAM-007", "IAM-008"]


def test_conditional_admin_with_a_sure_escalation_reports_both(tmp_path: Path) -> None:
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    statements = doc(allow("*", Condition=mfa), allow("iam:CreatePolicyVersion"))
    content = details(users=[user_entry("ops", [inline("p", statements)])])
    findings = scan(tmp_path, content)
    assert by_rule(findings) == {"IAM-006": ["ops"], "IAM-007": ["ops"]}
    assert [f.needs_review for f in findings] == [True, False]
