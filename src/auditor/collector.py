"""Collect an export from one AWS account, with read-only calls only. See docs/EXPORT_FORMAT.md."""

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from pydantic import ValidationError

from auditor import __version__
from auditor.loader import MANIFEST, describe
from auditor.models import Manifest

# Every operation the collector may call. Anything else is refused before the request is built,
# so a bug or a future change can't write to the account (threat model E1).
READ_ONLY_OPERATIONS = frozenset(
    {
        ("sts", "GetCallerIdentity"),
        ("iam", "ListAccountAliases"),
        ("ec2", "DescribeRegions"),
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
                }
            )
        except ValidationError as e:
            raise CollectError(f"the manifest would be invalid: {describe(e)}") from None
        self.write_bytes(MANIFEST, manifest.model_dump_json(indent=2).encode())
        return manifest
