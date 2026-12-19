from pathlib import Path
from typing import Any

import pytest
from exports import ACCOUNT, valid_files, write_export

from auditor.findings import Finding, Severity, run_checks
from auditor.loader import ACCOUNT_PUBLIC_ACCESS_BLOCK, BUCKETS, load_export
from auditor.rules.s3 import CHECKS

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
OWNER = {"Grantee": {"Type": "CanonicalUser", "ID": "abc"}, "Permission": "FULL_CONTROL"}


def block(**off: bool) -> dict[str, bool]:
    settings = {
        "BlockPublicAcls": True,
        "IgnorePublicAcls": True,
        "BlockPublicPolicy": True,
        "RestrictPublicBuckets": True,
    }
    return {**settings, **off}


ACCOUNT_OFF = {"PublicAccessBlockConfiguration": None}
ACCOUNT_ON = {"PublicAccessBlockConfiguration": block()}


def bucket(name: str = "site", **values: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "Name": name,
        "Region": "us-east-1",
        "Policy": None,
        "Acl": {"Grants": [OWNER]},
        "PublicAccessBlock": None,
        "CollectionErrors": {},
    }
    return {**entry, **values}


def public_read(**extra: Any) -> dict[str, Any]:
    statement = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::site/*",
        **extra,
    }
    return {"Version": "2012-10-17", "Statement": [statement]}


def group_grant(uri: str, permission: str = "READ") -> dict[str, Any]:
    return {"Grantee": {"Type": "Group", "URI": uri}, "Permission": permission}


def scan(
    tmp_path: Path, buckets: list[dict[str, Any]], account: Any = ACCOUNT_OFF
) -> list[Finding]:
    files = {**valid_files(), BUCKETS: {"Buckets": buckets}}
    if account is None:
        del files[ACCOUNT_PUBLIC_ACCESS_BLOCK]
    else:
        files[ACCOUNT_PUBLIC_ACCESS_BLOCK] = account
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    return result.findings


def s3_only(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.rule.id != "S3-001"]


# S3-001


def test_account_block_fully_on_is_clean(tmp_path: Path) -> None:
    assert scan(tmp_path, [bucket()], ACCOUNT_ON) == []


def test_account_block_missing(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, [bucket()], ACCOUNT_OFF)
    assert finding.rule.id == "S3-001"
    assert finding.rule.cis == "2.1.4"
    assert finding.resource == f"arn:aws:iam::{ACCOUNT}:root"
    assert finding.evidence == {"PublicAccessBlockConfiguration": "not set"}


def test_account_block_partly_off(tmp_path: Path) -> None:
    account = {
        "PublicAccessBlockConfiguration": block(RestrictPublicBuckets=False, IgnorePublicAcls=False)
    }
    [finding] = scan(tmp_path, [bucket()], account)
    assert finding.detail == "2 of the 4 account-level Block Public Access settings are off."
    assert finding.evidence["restrict_public_buckets"] == "false"
    assert finding.evidence["block_public_acls"] == "true"


def test_account_file_missing_means_s3_001_not_checked(tmp_path: Path) -> None:
    files = {k: v for k, v in valid_files().items() if k != ACCOUNT_PUBLIC_ACCESS_BLOCK}
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    assert [s.rule.id for s in result.not_checked] == ["S3-001"]


# S3-002


def test_public_read_policy(tmp_path: Path) -> None:
    [finding] = s3_only(scan(tmp_path, [bucket(Policy=public_read(Sid="Public"))]))
    assert finding.rule.id == "S3-002"
    assert finding.level is Severity.HIGH
    assert finding.resource == "arn:aws:s3:::site"
    assert finding.detail == "Bucket site's policy lets anyone read from it."
    assert finding.evidence == {
        "statement 1 (Public)": "s3:GetObject",
        "RestrictPublicBuckets": "off",
    }
    assert not finding.needs_review


@pytest.mark.parametrize(
    "action", ["s3:*", "s3:PutObject", ["s3:GetObject", "s3:DeleteObject"], "*"]
)
def test_public_write_policy_is_critical(tmp_path: Path, action: Any) -> None:
    [finding] = s3_only(scan(tmp_path, [bucket(Policy=public_read(Action=action))]))
    assert finding.level is Severity.CRITICAL
    assert finding.detail.endswith("lets anyone change its contents.")


@pytest.mark.parametrize(
    "principal", [{"AWS": "*"}, {"AWS": ["arn:aws:iam::444455556666:root", "*"]}]
)
def test_aws_star_principal_is_public(tmp_path: Path, principal: Any) -> None:
    assert len(s3_only(scan(tmp_path, [bucket(Policy=public_read(Principal=principal))]))) == 1


def test_not_principal_allow_is_public(tmp_path: Path) -> None:
    policy = public_read()
    statement = policy["Statement"][0]
    del statement["Principal"]
    statement["NotPrincipal"] = {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}
    assert len(s3_only(scan(tmp_path, [bucket(Policy=policy)]))) == 1


def test_named_principals_and_deny_are_not_public(tmp_path: Path) -> None:
    named = public_read(Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})
    deny = public_read(Effect="Deny", Condition={"Bool": {"aws:SecureTransport": "false"}})
    assert s3_only(scan(tmp_path, [bucket("a", Policy=named), bucket("b", Policy=deny)])) == []


def test_conditional_public_policy_needs_review(tmp_path: Path) -> None:
    policy = public_read(Action="s3:*", Condition={"StringEquals": {"aws:SourceVpce": "vpce-1a2b"}})
    [finding] = s3_only(scan(tmp_path, [bucket(Policy=policy)]))
    assert finding.needs_review
    assert finding.level is Severity.HIGH
    assert finding.evidence["statement 1"] == "s3:* (with a condition)"


@pytest.mark.parametrize(
    ("account", "bucket_block"),
    [
        (ACCOUNT_ON, None),
        ({"PublicAccessBlockConfiguration": block(BlockPublicPolicy=False)}, None),
        (
            ACCOUNT_OFF,
            block(BlockPublicAcls=False, IgnorePublicAcls=False, BlockPublicPolicy=False),
        ),
    ],
)
def test_restrict_public_buckets_on_either_level_stops_it(
    tmp_path: Path, account: Any, bucket_block: Any
) -> None:
    entry = bucket(Policy=public_read(), PublicAccessBlock=bucket_block)
    assert s3_only(scan(tmp_path, [entry], account)) == []


def test_block_public_policy_alone_does_not_stop_an_existing_policy(tmp_path: Path) -> None:
    bucket_block = block(RestrictPublicBuckets=False)
    assert (
        len(s3_only(scan(tmp_path, [bucket(Policy=public_read(), PublicAccessBlock=bucket_block)])))
        == 1
    )


def test_unknown_block_settings_mean_needs_review(tmp_path: Path) -> None:
    entry = bucket(Policy=public_read(), CollectionErrors={"GetPublicAccessBlock": "AccessDenied"})
    [finding] = s3_only(scan(tmp_path, [entry]))
    assert finding.needs_review
    assert finding.evidence["RestrictPublicBuckets"] == "unknown"


def test_missing_account_file_makes_bucket_findings_need_review(tmp_path: Path) -> None:
    [finding] = scan(tmp_path, [bucket(Policy=public_read())], account=None)
    assert (finding.rule.id, finding.needs_review) == ("S3-002", True)


def test_unknown_but_bucket_blocks_is_still_blocked(tmp_path: Path) -> None:
    entry = bucket(Policy=public_read(), PublicAccessBlock=block())
    assert scan(tmp_path, [entry], account=None) == []


def test_unreadable_policy_is_not_a_pass(tmp_path: Path) -> None:
    entry = bucket(CollectionErrors={"GetBucketPolicy": "AccessDenied"})
    [finding] = s3_only(scan(tmp_path, [entry]))
    assert (finding.rule.id, finding.level, finding.needs_review) == ("S3-002", Severity.LOW, True)
    assert (
        finding.detail
        == "Can't tell whether bucket site is public: its policy couldn't be read (AccessDenied)."
    )


def test_invalid_policy_needs_review(tmp_path: Path) -> None:
    [finding] = s3_only(scan(tmp_path, [bucket(Policy={"Statement": "x"})]))
    assert finding.needs_review
    assert "its policy is invalid" in finding.detail


# S3-003


@pytest.mark.parametrize(
    ("uri", "permission", "level", "who"),
    [
        (ALL_USERS, "READ", Severity.HIGH, "everyone (AllUsers)"),
        (AUTH_USERS, "READ_ACP", Severity.HIGH, "any AWS account (AuthenticatedUsers)"),
        (ALL_USERS, "WRITE", Severity.CRITICAL, "everyone (AllUsers)"),
        (AUTH_USERS, "FULL_CONTROL", Severity.CRITICAL, "any AWS account (AuthenticatedUsers)"),
    ],
)
def test_public_acl(tmp_path: Path, uri: str, permission: str, level: Severity, who: str) -> None:
    entry = bucket(Acl={"Grants": [OWNER, group_grant(uri, permission)]})
    [finding] = s3_only(scan(tmp_path, [entry]))
    assert finding.rule.id == "S3-003"
    assert finding.level is level
    assert finding.detail == f"Bucket site's ACL gives {who} {permission} access."


def test_several_public_grants_in_one_finding(tmp_path: Path) -> None:
    entry = bucket(Acl={"Grants": [group_grant(ALL_USERS), group_grant(AUTH_USERS, "WRITE")]})
    [finding] = s3_only(scan(tmp_path, [entry]))
    assert finding.detail.endswith(", and 1 more grant(s).")
    assert finding.level is Severity.CRITICAL


def test_log_delivery_group_is_not_public(tmp_path: Path) -> None:
    log_delivery = group_grant("http://acs.amazonaws.com/groups/s3/LogDelivery", "WRITE")
    assert s3_only(scan(tmp_path, [bucket(Acl={"Grants": [OWNER, log_delivery]})])) == []


def test_ignore_public_acls_stops_it(tmp_path: Path) -> None:
    entry = bucket(
        Acl={"Grants": [group_grant(ALL_USERS)]},
        PublicAccessBlock=block(RestrictPublicBuckets=False),
    )
    assert s3_only(scan(tmp_path, [entry])) == []


def test_unreadable_acl_is_not_a_pass(tmp_path: Path) -> None:
    entry = bucket(Acl=None, CollectionErrors={"GetBucketAcl": "AccessDenied"})
    [finding] = s3_only(scan(tmp_path, [entry]))
    assert (finding.rule.id, finding.needs_review) == ("S3-003", True)


def test_missing_bucket_file_means_not_checked(tmp_path: Path) -> None:
    files = {k: v for k, v in valid_files().items() if k != BUCKETS}
    result = run_checks(load_export(write_export(tmp_path, files)), CHECKS)
    assert [s.rule.id for s in result.not_checked] == ["S3-002", "S3-003"]
