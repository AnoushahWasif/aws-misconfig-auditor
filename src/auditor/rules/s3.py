"""S3 public access: the account's Block Public Access, bucket policies and bucket ACLs.

S3 applies a Block Public Access setting when the account or the bucket turns it on, so a
public policy or ACL only counts when neither does. A setting the collector couldn't read is
unknown, which makes a finding "needs review", never a pass.
"""

from collections.abc import Iterator
from typing import Literal

from auditor.findings import Check, Finding, NotChecked, Rule, Severity
from auditor.loader import ACCOUNT_PUBLIC_ACCESS_BLOCK, BUCKETS, Export
from auditor.models import Bucket, PublicAccessBlockConfiguration
from auditor.patterns import action_matches
from auditor.policy import Effect, PolicyError, Statement, parse_policy

ACCOUNT_BLOCK = Rule(
    id="S3-001",
    title="Account-level S3 Block Public Access is not fully on",
    severity=Severity.HIGH,
    why="Block Public Access is the account-wide backstop: with it on, no bucket policy or ACL can "
    "make data public by mistake.",
    fix="In S3, Block Public Access settings for this account, turn on all four settings. Check "
    "first that no bucket is meant to be public, for example a website served straight from S3.",
    needs=(ACCOUNT_PUBLIC_ACCESS_BLOCK,),
    cis="2.1.4",
)

PUBLIC_POLICY = Rule(
    id="S3-002",
    title="Bucket policy lets anyone in",
    severity=Severity.HIGH,
    why="A statement allowing Principal * works for anyone on the internet, with no AWS "
    "account needed.",
    fix="Remove the public statement, or limit it with a condition such as aws:SourceVpce or "
    "aws:PrincipalOrgID. Serve public files through CloudFront with origin access control.",
    needs=(BUCKETS,),
)

PUBLIC_ACL = Rule(
    id="S3-003",
    title="Bucket ACL grants access to everyone",
    severity=Severity.HIGH,
    why="AllUsers means anyone on the internet. AuthenticatedUsers means anyone with any AWS "
    "account, not just this one.",
    fix="Remove the grant, then set Object Ownership to 'Bucket owner enforced' so ACLs stop "
    "applying to the bucket at all.",
    needs=(BUCKETS,),
)

SETTINGS = (
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
)
GROUPS = "http://acs.amazonaws.com/groups/global/"
PUBLIC_GROUPS = {
    f"{GROUPS}AllUsers": "everyone (AllUsers)",
    f"{GROUPS}AuthenticatedUsers": "any AWS account (AuthenticatedUsers)",
}
WRITE_PERMISSIONS = {"WRITE", "WRITE_ACP", "FULL_CONTROL"}
# Allowing any of these to everyone lets them change or destroy the bucket's contents.
WRITE_ACTIONS = ("s3:PutObject", "s3:DeleteObject", "s3:PutBucketPolicy", "s3:PutBucketAcl")

Setting = Literal["ignore_public_acls", "restrict_public_buckets"]


def _buckets(export: Export) -> list[Bucket]:
    if export.buckets is None:
        raise NotChecked("the bucket list wasn't loaded")
    return export.buckets.buckets


def _blocked(export: Export, bucket: Bucket, setting: Setting) -> bool | None:
    """True if the account or the bucket turns the setting on, None if that can't be known."""
    known: list[bool | None] = []
    account = export.account_public_access_block
    if account is None:
        known.append(None)
    else:
        config = account.public_access_block_configuration
        known.append(bool(config and getattr(config, setting)))
    if "GetPublicAccessBlock" in bucket.collection_errors:
        known.append(None)
    else:
        known.append(
            bool(bucket.public_access_block and getattr(bucket.public_access_block, setting))
        )
    if True in known:
        return True
    return None if None in known else False


def _arn(bucket: Bucket) -> str:
    return f"arn:aws:s3:::{bucket.name}"


def account_block(export: Export) -> Iterator[Finding]:
    if export.account_public_access_block is None:
        raise NotChecked("the account's Block Public Access settings weren't loaded")
    config: PublicAccessBlockConfiguration | None = (
        export.account_public_access_block.public_access_block_configuration
    )
    resource = f"arn:aws:iam::{export.manifest.account_id}:root"
    if config is None:
        yield Finding(
            rule=ACCOUNT_BLOCK,
            resource=resource,
            detail="The account has no Block Public Access configuration at all.",
            evidence={"PublicAccessBlockConfiguration": "not set"},
        )
        return
    off = [name for name in SETTINGS if not getattr(config, name)]
    if off:
        yield Finding(
            rule=ACCOUNT_BLOCK,
            resource=resource,
            detail=f"{len(off)} of the 4 account-level Block Public Access settings are off.",
            evidence={name: str(getattr(config, name)).lower() for name in SETTINGS},
        )


def _is_public(statement: Statement) -> bool:
    if statement.effect is not Effect.ALLOW:
        return False
    if statement.not_principal:
        return True
    return any(value == "*" and kind in ("*", "AWS") for kind, value in statement.principals)


def _allows_write(statement: Statement) -> bool:
    for action in WRITE_ACTIONS:
        listed = any(action_matches(pattern, action) for pattern in statement.actions)
        if listed != statement.not_action:
            return True
    return False


def public_policy(export: Export) -> Iterator[Finding]:
    for bucket in _buckets(export):
        if "GetBucketPolicy" in bucket.collection_errors:
            code = bucket.collection_errors["GetBucketPolicy"]
            yield _unknown(PUBLIC_POLICY, bucket, f"its policy couldn't be read ({code})")
            continue
        if bucket.policy is None:
            continue
        try:
            policy = parse_policy(bucket.policy, f"bucket {bucket.name} policy")
        except PolicyError as e:
            yield _unknown(PUBLIC_POLICY, bucket, f"its policy is invalid: {e}")
            continue
        public = [s for s in policy.statements if _is_public(s)]
        if not public:
            continue
        blocked = _blocked(export, bucket, "restrict_public_buckets")
        if blocked:
            continue
        write = any(_allows_write(s) for s in public)
        conditional = all(s.has_condition for s in public)
        evidence = {
            f"statement {s.index}" + (f" ({s.sid})" if s.sid else ""): ", ".join(s.actions)
            + (" (with a condition)" if s.has_condition else "")
            for s in public
        }
        evidence["RestrictPublicBuckets"] = "unknown" if blocked is None else "off"
        yield Finding(
            rule=PUBLIC_POLICY,
            resource=_arn(bucket),
            detail=f"Bucket {bucket.name}'s policy lets anyone "
            + ("change its contents." if write else "read from it."),
            evidence=evidence,
            needs_review=conditional or blocked is None,
            severity=Severity.CRITICAL if write and not conditional else None,
        )


def public_acl(export: Export) -> Iterator[Finding]:
    for bucket in _buckets(export):
        if "GetBucketAcl" in bucket.collection_errors:
            code = bucket.collection_errors["GetBucketAcl"]
            yield _unknown(PUBLIC_ACL, bucket, f"its ACL couldn't be read ({code})")
            continue
        if bucket.acl is None:
            continue
        grants = [
            (PUBLIC_GROUPS[g.grantee.uri], g.permission)
            for g in bucket.acl.grants
            if g.grantee.type == "Group" and g.grantee.uri in PUBLIC_GROUPS
        ]
        if not grants:
            continue
        blocked = _blocked(export, bucket, "ignore_public_acls")
        if blocked:
            continue
        write = any(permission in WRITE_PERMISSIONS for _, permission in grants)
        evidence = {
            f"grant {i}": f"{who}: {permission}" for i, (who, permission) in enumerate(grants, 1)
        }
        evidence["IgnorePublicAcls"] = "unknown" if blocked is None else "off"
        yield Finding(
            rule=PUBLIC_ACL,
            resource=_arn(bucket),
            detail=f"Bucket {bucket.name}'s ACL gives {grants[0][0]} {grants[0][1]} access"
            + (f", and {len(grants) - 1} more grant(s)." if len(grants) > 1 else "."),
            evidence=evidence,
            needs_review=blocked is None,
            severity=Severity.CRITICAL if write else None,
        )


def _unknown(rule: Rule, bucket: Bucket, why: str) -> Finding:
    return Finding(
        rule=rule,
        resource=_arn(bucket),
        detail=f"Can't tell whether bucket {bucket.name} is public: {why}.",
        evidence={"problem": why},
        needs_review=True,
        severity=Severity.LOW,
    )


CHECKS = [
    Check(ACCOUNT_BLOCK, account_block),
    Check(PUBLIC_POLICY, public_policy),
    Check(PUBLIC_ACL, public_acl),
]
