"""Collect an export from one AWS account, with read-only calls only. See docs/EXPORT_FORMAT.md."""

import hashlib
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from pydantic import ValidationError

from auditor import __version__
from auditor.loader import (
    ACCOUNT_PUBLIC_ACCESS_BLOCK,
    ACCOUNT_SUMMARY,
    AUTHORIZATION_DETAILS,
    BUCKETS,
    CREDENTIAL_REPORT,
    MANIFEST,
    TRAILS,
    describe,
    security_groups_file,
)
from auditor.models import Manifest

# Every operation the collector may call. Anything else is refused before the request is built,
# so a bug or a future change can't write to the account (threat model E1).
READ_ONLY_OPERATIONS = frozenset(
    {
        ("sts", "GetCallerIdentity"),
        ("iam", "ListAccountAliases"),
        ("iam", "GetAccountSummary"),
        ("iam", "GetAccountAuthorizationDetails"),
        # Asks AWS to build the report; it changes nothing in the account. Part of SecurityAudit.
        ("iam", "GenerateCredentialReport"),
        ("iam", "GetCredentialReport"),
        ("s3control", "GetPublicAccessBlock"),
        ("s3", "ListBuckets"),
        ("s3", "GetBucketLocation"),
        ("s3", "GetBucketPolicy"),
        ("s3", "GetBucketAcl"),
        ("s3", "GetPublicAccessBlock"),
        ("cloudtrail", "DescribeTrails"),
        ("cloudtrail", "GetTrailStatus"),
        ("ec2", "DescribeRegions"),
        ("ec2", "DescribeSecurityGroups"),
    }
)

# Global services are called here. Collecting from aws-cn or GovCloud isn't supported yet.
HOME_REGION = "us-east-1"


class CollectError(Exception):
    """Collection can't start or go on."""


class NotAllowed(CollectError):
    pass


def _refuse_writes(model: Any, **_: Any) -> None:
    operation = (model.service_model.service_name, model.name)
    if operation not in READ_ONLY_OPERATIONS:
        raise NotAllowed(f"{operation[0]}:{operation[1]} isn't on the read-only allow-list")


def read_only_session(profile: str) -> boto3.Session:
    try:
        session = boto3.Session(profile_name=profile, region_name=HOME_REGION)
    except BotoCoreError as e:
        raise CollectError(str(e)) from None
    # Registered before any client exists: each client copies the handlers when it's created.
    session.events.register("before-call", _refuse_writes)
    return session


@dataclass(frozen=True)
class Identity:
    account_id: str
    arn: str
    partition: str
    alias: str | None


def whoami(session: boto3.Session) -> Identity:
    try:
        caller = session.client("sts").get_caller_identity()
    except (BotoCoreError, ClientError) as e:
        raise CollectError(f"can't confirm which account this profile uses: {e}") from None
    try:
        aliases = session.client("iam").list_account_aliases()["AccountAliases"]
    except ClientError:
        # Only a nicer name for the prompt. The account id is what gets checked.
        aliases = []
    return Identity(
        account_id=caller["Account"],
        arn=caller["Arn"],
        partition=caller["Arn"].split(":")[1],
        alias=aliases[0] if aliases else None,
    )


def enabled_regions(session: boto3.Session) -> list[str]:
    try:
        response = session.client("ec2").describe_regions(AllRegions=False)
    except (BotoCoreError, ClientError) as e:
        raise CollectError(f"can't list the account's regions, pass --region: {e}") from None
    return sorted(r["RegionName"] for r in response["Regions"])


def _json_default(value: object) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"can't write {type(value).__name__} as JSON")


class ExportWriter:
    """Writes files into a new folder, then the manifest last.

    Without a manifest the scan refuses the folder, so a run that stops halfway can't be scanned
    as if it were complete.
    """

    def __init__(self, root: Path) -> None:
        if root.exists() and (not root.is_dir() or any(root.iterdir())):
            raise CollectError(f"{root} already exists and isn't an empty folder")
        # Owner-only where the OS supports it: an export maps the whole account (I1).
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.root = root
        self.hashes: dict[str, str] = {}

    def write_bytes(self, rel: str, data: bytes) -> None:
        path = self.root / rel
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # O_EXCL: never overwrite, even if something else created the file meanwhile.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        self.hashes[rel] = hashlib.sha256(data).hexdigest()

    def write_json(self, rel: str, value: object) -> None:
        text = json.dumps(value, indent=2, default=_json_default, ensure_ascii=False)
        self.write_bytes(rel, text.encode())

    def finish(
        self,
        identity: Identity,
        regions: list[str],
        credential_report_generated_at: datetime | None = None,
        errors: dict[str, str] | None = None,
    ) -> Manifest:
        try:
            manifest = Manifest.model_validate(
                {
                    "format": 1,
                    "account_id": identity.account_id,
                    "partition": identity.partition,
                    "regions": regions,
                    "collected_at": datetime.now(UTC),
                    "tool_version": __version__,
                    "credential_report_generated_at": credential_report_generated_at,
                    "files": self.hashes,
                    "errors": errors or {},
                }
            )
        except ValidationError as e:
            raise CollectError(f"the manifest would be invalid: {describe(e)}") from None
        self.write_bytes(MANIFEST, manifest.model_dump_json(indent=2).encode())
        return manifest


# What a "not set" answer looks like for each call, as opposed to a real error.
NO_BUCKET_POLICY = "NoSuchBucketPolicy"
NO_PUBLIC_ACCESS_BLOCK = "NoSuchPublicAccessBlockConfiguration"
AUTHORIZATION_DETAIL_KEYS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")
REPORT_ATTEMPTS = 10


@dataclass
class Collection:
    errors: dict[str, str]
    credential_report_generated_at: datetime | None = None


def _error_code(error: Exception) -> str:
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code", "ClientError"))
    return type(error).__name__


class _Clients:
    def __init__(self, session: boto3.Session) -> None:
        self.session = session
        self._cache: dict[tuple[str, str], Any] = {}

    def get(self, service: str, region: str = HOME_REGION) -> Any:
        key = (service, region)
        if key not in self._cache:
            self._cache[key] = self.session.client(service, region_name=region)
        return self._cache[key]


def collect_all(
    session: boto3.Session,
    identity: Identity,
    regions: list[str],
    writer: ExportWriter,
    wait: Callable[[float], None] = time.sleep,
) -> Collection:
    """Write every file the export needs. A failed call skips its file and is recorded."""
    clients = _Clients(session)
    result = Collection(errors={})

    def attempt(rel: str, fetch: Callable[[], object]) -> None:
        # NotAllowed isn't caught: a call off the allow-list is a bug and must stop the run.
        try:
            value = fetch()
        except (ClientError, BotoCoreError, CollectError) as e:
            if isinstance(e, NotAllowed):
                raise
            result.errors[rel] = _error_code(e)
            return
        if isinstance(value, bytes):
            writer.write_bytes(rel, value)
        else:
            writer.write_json(rel, value)

    def credential_report() -> bytes:
        content, generated = _credential_report(clients, wait)
        result.credential_report_generated_at = generated
        return content

    attempt(ACCOUNT_SUMMARY, lambda: _account_summary(clients))
    attempt(AUTHORIZATION_DETAILS, lambda: _authorization_details(clients))
    attempt(CREDENTIAL_REPORT, credential_report)
    attempt(ACCOUNT_PUBLIC_ACCESS_BLOCK, lambda: _account_block(clients, identity.account_id))
    attempt(BUCKETS, lambda: _buckets(clients))
    attempt(TRAILS, lambda: _trails(clients, regions))
    for region in regions:
        attempt(security_groups_file(region), partial(_security_groups, clients, region))
    return result


def _account_summary(clients: _Clients) -> object:
    return {"SummaryMap": clients.get("iam").get_account_summary()["SummaryMap"]}


def _authorization_details(clients: _Clients) -> object:
    merged: dict[str, list[Any]] = {key: [] for key in AUTHORIZATION_DETAIL_KEYS}
    paginator = clients.get("iam").get_paginator("get_account_authorization_details")
    for page in paginator.paginate():
        for key in AUTHORIZATION_DETAIL_KEYS:
            merged[key].extend(page.get(key, []))
    return merged


class ReportNotReady(CollectError):
    pass


def _credential_report(
    clients: _Clients, wait: Callable[[float], None]
) -> tuple[bytes, datetime | None]:
    iam = clients.get("iam")
    for _ in range(REPORT_ATTEMPTS):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        wait(2)
    else:
        raise ReportNotReady("the credential report wasn't ready in time")
    report = iam.get_credential_report()
    return report["Content"], report.get("GeneratedTime")


def _account_block(clients: _Clients, account_id: str) -> object:
    try:
        response = clients.get("s3control").get_public_access_block(AccountId=account_id)
    except ClientError as e:
        if _error_code(e) == NO_PUBLIC_ACCESS_BLOCK:
            return {"PublicAccessBlockConfiguration": None}
        raise
    return {"PublicAccessBlockConfiguration": response["PublicAccessBlockConfiguration"]}


def _bucket_region(clients: _Clients, bucket: dict[str, Any]) -> str:
    if bucket.get("BucketRegion"):
        return str(bucket["BucketRegion"])
    location = clients.get("s3").get_bucket_location(Bucket=bucket["Name"])["LocationConstraint"]
    # S3 reports us-east-1 as no constraint, and the oldest eu-west-1 buckets as "EU".
    return str({None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(location, location))


def _buckets(clients: _Clients) -> object:
    return {"Buckets": [_bucket(clients, b) for b in clients.get("s3").list_buckets()["Buckets"]]}


def _bucket(clients: _Clients, bucket: dict[str, Any]) -> dict[str, Any]:
    name = bucket["Name"]
    errors: dict[str, str] = {}

    def read(operation: str, fetch: Callable[[], Any], not_set: str | None = None) -> Any:
        # "Not set" is a real answer (None). Any other error means unknown, and is recorded.
        try:
            return fetch()
        except ClientError as e:
            if _error_code(e) != not_set:
                errors[operation] = _error_code(e)
            return None

    region = read("GetBucketLocation", lambda: _bucket_region(clients, bucket))
    s3 = clients.get("s3", region or HOME_REGION)
    policy = read(
        "GetBucketPolicy",
        lambda: json.loads(s3.get_bucket_policy(Bucket=name)["Policy"]),
        not_set=NO_BUCKET_POLICY,
    )
    acl = read("GetBucketAcl", lambda: _without_metadata(s3.get_bucket_acl(Bucket=name)))
    block = read(
        "GetPublicAccessBlock",
        lambda: s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"],
        not_set=NO_PUBLIC_ACCESS_BLOCK,
    )
    return {
        "Name": name,
        "Region": region,
        "Policy": policy,
        "Acl": acl,
        "PublicAccessBlock": block,
        "CollectionErrors": errors,
    }


def _trails(clients: _Clients, regions: list[str]) -> object:
    # Single-region trails only show up in their own region, so every region is asked. A region
    # that fails fails the whole file: a partial list could hide the one trail that is logging.
    found: dict[str, dict[str, Any]] = {}
    for region in regions:
        response = clients.get("cloudtrail", region).describe_trails(includeShadowTrails=True)
        for trail in response["trailList"]:
            found.setdefault(trail["TrailARN"], trail)
    trails = []
    for arn, trail in sorted(found.items()):
        try:
            status = clients.get("cloudtrail", trail["HomeRegion"]).get_trail_status(Name=arn)
            is_logging = status["IsLogging"]
        except ClientError:
            # Organization trails owned by another account often can't be read from here.
            is_logging = None
        trails.append(
            {
                "Name": trail["Name"],
                "TrailARN": arn,
                "HomeRegion": trail["HomeRegion"],
                "IsMultiRegionTrail": trail.get("IsMultiRegionTrail", False),
                "LogFileValidationEnabled": trail.get("LogFileValidationEnabled", False),
                "S3BucketName": trail.get("S3BucketName"),
                "IsLogging": is_logging,
            }
        )
    return {"Trails": trails}


def _security_groups(clients: _Clients, region: str) -> object:
    groups: list[Any] = []
    paginator = clients.get("ec2", region).get_paginator("describe_security_groups")
    for page in paginator.paginate():
        groups.extend(page["SecurityGroups"])
    return {"SecurityGroups": groups}


def _without_metadata(response: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}
