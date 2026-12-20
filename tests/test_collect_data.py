import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from conftest import MOTO_ACCOUNT, PROFILE
from typer.testing import CliRunner

from auditor import collector
from auditor.cli import app
from auditor.collector import (
    READ_ONLY_OPERATIONS,
    REPORT_ATTEMPTS,
    Collection,
    ExportWriter,
    NotAllowed,
    collect_all,
    read_only_session,
    whoami,
)
from auditor.loader import Export, Gap, load_export

pytestmark = pytest.mark.usefixtures("aws")

REGIONS = ["eu-west-2", "us-east-1"]
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"},
    ],
}
PUBLIC_READ = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::acme-public/*",
        }
    ],
}


@pytest.fixture
def account(aws: None) -> None:
    """A small account with one of most things the rules will look at.

    Depends on `aws` by name, so the mock is always running before the first call here.
    """
    iam = boto3.client("iam", region_name="us-east-1")
    iam.create_user(UserName="alice")
    iam.create_access_key(UserName="alice")
    iam.put_user_policy(
        UserName="alice",
        PolicyName="everything",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        ),
    )
    iam.create_group(GroupName="devs")
    iam.add_user_to_group(GroupName="devs", UserName="alice")
    arn = iam.create_policy(PolicyName="dev", PolicyDocument=json.dumps(PUBLIC_READ))["Policy"][
        "Arn"
    ]
    iam.attach_group_policy(GroupName="devs", PolicyArn=arn)
    iam.create_role(RoleName="anyone", AssumeRolePolicyDocument=json.dumps(TRUST))

    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="acme-public")
    s3.put_bucket_policy(Bucket="acme-public", Policy=json.dumps(PUBLIC_READ))
    s3.put_bucket_acl(Bucket="acme-public", ACL="public-read")
    s3.create_bucket(Bucket="acme-trail")
    s3_eu = boto3.client("s3", region_name="eu-west-2")
    s3_eu.create_bucket(
        Bucket="acme-eu", CreateBucketConfiguration={"LocationConstraint": "eu-west-2"}
    )
    s3_eu.put_public_access_block(
        Bucket="acme-eu",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    cloudtrail = boto3.client("cloudtrail", region_name="us-east-1")
    cloudtrail.create_trail(
        Name="main",
        S3BucketName="acme-trail",
        IsMultiRegionTrail=True,
        EnableLogFileValidation=True,
    )
    cloudtrail.start_logging(Name="main")
    boto3.client("cloudtrail", region_name="eu-west-2").create_trail(
        Name="eu-only", S3BucketName="acme-trail"
    )

    ec2 = boto3.client("ec2", region_name="eu-west-2")
    group = ec2.create_security_group(GroupName="ssh-open", Description="ssh from anywhere")
    ec2.authorize_security_group_ingress(
        GroupId=group["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )


def run(out: Path, session: Any = None, wait: Any = None) -> tuple[Collection, Export]:
    session = session or read_only_session(PROFILE)
    identity = whoami(session)
    writer = ExportWriter(out)
    collection = collect_all(session, identity, REGIONS, writer, wait=wait or (lambda _: None))
    writer.finish(identity, REGIONS, collection.credential_report_generated_at, collection.errors)
    return collection, load_export(out)


def deny(operation: str) -> Any:
    def handler(**_: Any) -> None:
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, operation)

    return handler


# A full export


@pytest.mark.usefixtures("account")
def test_every_file_is_collected_and_loads(tmp_path: Path) -> None:
    collection, export = run(tmp_path / "x")
    assert collection.errors == {}
    assert export.gaps == []
    assert export.manifest.account_id == MOTO_ACCOUNT
    assert export.manifest.credential_report_generated_at is not None


@pytest.mark.usefixtures("account")
def test_iam_is_collected(tmp_path: Path) -> None:
    _, export = run(tmp_path / "x")
    assert export.account_summary is not None
    assert export.account_summary.summary_map["Users"] == 1

    details = export.authorization_details
    assert details is not None
    alice = next(u for u in details.user_detail_list if u.user_name == "alice")
    assert alice.group_list == ["devs"]
    assert alice.user_policy_list[0].policy_document["Statement"][0]["Action"] == "*"
    devs = next(g for g in details.group_detail_list if g.group_name == "devs")
    assert devs.attached_managed_policies[0].policy_name == "dev"
    role = next(r for r in details.role_detail_list if r.role_name == "anyone")
    assert role.assume_role_policy_document["Statement"][0]["Principal"] == {"AWS": "*"}
    assert any(p.arn.endswith(":policy/dev") for p in details.policies)

    assert export.credential_report is not None
    users = {row.user: row for row in export.credential_report}
    assert users["alice"].access_key_1_active is True


@pytest.mark.usefixtures("account")
def test_s3_is_collected(tmp_path: Path) -> None:
    _, export = run(tmp_path / "x")
    assert export.buckets is not None
    buckets = {b.name: b for b in export.buckets.buckets}

    public = buckets["acme-public"]
    assert public.region == "us-east-1"
    assert public.policy is not None
    assert public.policy["Statement"][0]["Principal"] == "*"
    assert public.acl is not None
    uris = {g.grantee.uri for g in public.acl.grants}
    assert "http://acs.amazonaws.com/groups/global/AllUsers" in uris
    assert public.public_access_block is None
    assert public.collection_errors == {}

    eu = buckets["acme-eu"]
    assert eu.region == "eu-west-2"
    assert eu.policy is None
    assert eu.public_access_block is not None
    assert eu.public_access_block.block_public_policy is True

    assert export.account_public_access_block is not None
    assert export.account_public_access_block.public_access_block_configuration is None


def test_account_public_access_block_is_collected(tmp_path: Path) -> None:
    boto3.client("s3control", region_name="us-east-1").put_public_access_block(
        AccountId=MOTO_ACCOUNT,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        },
    )
    _, export = run(tmp_path / "x")
    assert export.account_public_access_block is not None
    block = export.account_public_access_block.public_access_block_configuration
    assert block is not None
    assert block.block_public_policy is False


@pytest.mark.usefixtures("account")
def test_trails_from_every_region_once_each(tmp_path: Path) -> None:
    _, export = run(tmp_path / "x")
    assert export.trails is not None
    trails = {t.name: t for t in export.trails.trails}
    assert sorted(trails) == ["eu-only", "main"]

    assert trails["main"].is_multi_region_trail is True
    assert trails["main"].log_file_validation_enabled is True
    assert trails["main"].is_logging is True
    assert trails["eu-only"].home_region == "eu-west-2"
    assert trails["eu-only"].is_multi_region_trail is False
    assert trails["eu-only"].is_logging is False


@pytest.mark.usefixtures("account")
def test_security_groups_per_region(tmp_path: Path) -> None:
    _, export = run(tmp_path / "x")
    assert sorted(export.security_groups) == REGIONS
    groups = {g.group_name: g for g in export.security_groups["eu-west-2"].security_groups}
    rule = groups["ssh-open"].ip_permissions[0]
    assert (rule.from_port, rule.to_port) == (22, 22)
    assert rule.ip_ranges[0].cidr_ip == "0.0.0.0/0"
    assert "ssh-open" not in {
        g.group_name for g in export.security_groups["us-east-1"].security_groups
    }


def test_empty_account_still_gives_a_complete_export(tmp_path: Path) -> None:
    # Real AWS always lists the root user in the credential report; moto only lists IAM users.
    boto3.client("iam", region_name="us-east-1").create_user(UserName="only")
    collection, export = run(tmp_path / "x")
    assert collection.errors == {}
    assert export.gaps == []
    assert export.buckets is not None
    assert export.buckets.buckets == []


# Only allowed operations, every time


@pytest.mark.usefixtures("account")
def test_every_operation_called_is_on_the_allow_list(tmp_path: Path) -> None:
    session = read_only_session(PROFILE)
    called: set[tuple[str, str]] = set()

    def record(model: Any, **_: Any) -> None:
        called.add((model.service_model.service_name, model.name))

    session.events.register("before-call", record)
    run(tmp_path / "x", session)

    assert called <= READ_ONLY_OPERATIONS, called - READ_ONLY_OPERATIONS
    # And the list has nothing the collector never uses. GetBucketLocation is only a fallback
    # for ListBuckets responses without a region, and DescribeRegions only runs without --region.
    unused = READ_ONLY_OPERATIONS - called
    assert unused <= {("s3", "GetBucketLocation"), ("ec2", "DescribeRegions")}, unused


@pytest.mark.usefixtures("account")
def test_an_operation_off_the_list_stops_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        collector, "READ_ONLY_OPERATIONS", READ_ONLY_OPERATIONS - {("s3", "GetBucketAcl")}
    )
    with pytest.raises(NotAllowed, match="s3:GetBucketAcl"):
        run(tmp_path / "x")
    assert not (tmp_path / "x/manifest.json").exists()


# Failed calls are recorded, and the rest still runs


@pytest.mark.usefixtures("account")
def test_denied_file_is_recorded_and_becomes_a_gap(tmp_path: Path) -> None:
    session = read_only_session(PROFILE)
    session.events.register("before-call.cloudtrail.DescribeTrails", deny("DescribeTrails"))
    collection, export = run(tmp_path / "x", session)

    assert collection.errors == {"cloudtrail/trails.json": "AccessDenied"}
    assert export.gaps == [Gap("cloudtrail/trails.json", "not collected (AccessDenied)")]
    assert export.buckets is not None


@pytest.mark.usefixtures("account")
def test_denied_region_only_skips_that_region(tmp_path: Path) -> None:
    session = read_only_session(PROFILE)
    calls = 0

    def deny_second(**_: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise ClientError(
                {"Error": {"Code": "UnauthorizedOperation"}}, "DescribeSecurityGroups"
            )

    session.events.register("before-call.ec2.DescribeSecurityGroups", deny_second)
    collection, export = run(tmp_path / "x", session)

    assert collection.errors == {"ec2/us-east-1/security_groups.json": "UnauthorizedOperation"}
    assert list(export.security_groups) == ["eu-west-2"]


@pytest.mark.usefixtures("account")
def test_denied_bucket_setting_is_unknown_not_unset(tmp_path: Path) -> None:
    session = read_only_session(PROFILE)
    session.events.register("before-call.s3.GetBucketPolicy", deny("GetBucketPolicy"))
    collection, export = run(tmp_path / "x", session)

    assert collection.errors == {}
    assert export.buckets is not None
    public = next(b for b in export.buckets.buckets if b.name == "acme-public")
    assert public.policy is None
    assert public.collection_errors == {"GetBucketPolicy": "AccessDenied"}
    assert public.acl is not None


@pytest.mark.usefixtures("account")
def test_unreadable_trail_status_is_unknown(tmp_path: Path) -> None:
    session = read_only_session(PROFILE)
    session.events.register("before-call.cloudtrail.GetTrailStatus", deny("GetTrailStatus"))
    _, export = run(tmp_path / "x", session)
    assert export.trails is not None
    assert {t.is_logging for t in export.trails.trails} == {None}


def test_credential_report_that_never_finishes_is_recorded(tmp_path: Path) -> None:
    session = read_only_session(PROFILE)

    def still_running(**_: Any) -> tuple[Any, dict[str, str]]:
        # A before-call handler that returns a response stops the real call being made.
        return SimpleNamespace(status_code=200), {"State": "STARTED"}

    session.events.register("before-call.iam.GenerateCredentialReport", still_running)
    waits: list[float] = []
    collection, export = run(tmp_path / "x", session, wait=waits.append)

    assert collection.errors == {"iam/credential_report.csv": "ReportNotReady"}
    assert len(waits) == REPORT_ATTEMPTS
    assert export.credential_report is None
    assert export.manifest.credential_report_generated_at is None


# From the command line


@pytest.mark.usefixtures("account")
def test_collect_then_scan(tmp_path: Path) -> None:
    out = tmp_path / "x"
    runner = CliRunner()
    collected = runner.invoke(
        app,
        ["collect", "--profile", PROFILE, "--out", str(out), "--expect-account", MOTO_ACCOUNT,
         "--region", "us-east-1"],
    )  # fmt: skip
    assert collected.exit_code == 0, collected.output
    assert "Wrote 7 files" in collected.output

    scanned = runner.invoke(app, ["scan", str(out), "--fail-on", "none"])
    assert scanned.exit_code == 0, scanned.output
    assert "Every file loaded." in scanned.output


@pytest.mark.usefixtures("account")
def test_collect_lists_what_it_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = collector.read_only_session

    def denying_session(profile: str) -> Any:
        session = real(profile)
        session.events.register("before-call.cloudtrail.DescribeTrails", deny("DescribeTrails"))
        return session

    monkeypatch.setattr("auditor.cli.read_only_session", denying_session)
    result = CliRunner().invoke(
        app,
        ["collect", "--profile", PROFILE, "--out", str(tmp_path / "x"), "--expect-account",
         MOTO_ACCOUNT, "--region", "us-east-1"],
    )  # fmt: skip
    assert result.exit_code == 0
    assert "Wrote 6 files" in result.output
    assert "cloudtrail/trails.json: AccessDenied" in result.output
