"""Build small synthetic exports for tests. Each test changes one thing from a valid export."""

import hashlib
import json
from pathlib import Path
from typing import Any

ACCOUNT = "111122223333"

POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}

CREDENTIAL_REPORT = (
    "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
    "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
    "access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,"
    "cert_1_last_rotated,cert_2_active,cert_2_last_rotated\r\n"
    f"<root_account>,arn:aws:iam::{ACCOUNT}:root,2020-01-01T00:00:00+00:00,not_supported,"
    "2026-12-01T08:00:00+00:00,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,"
    "false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\r\n"
    f"alice,arn:aws:iam::{ACCOUNT}:user/alice,2024-03-01T10:00:00+00:00,true,no_information,"
    "2024-03-01T10:00:00+00:00,N/A,false,true,2024-03-01T10:05:00+00:00,"
    "2026-12-10T12:00:00+00:00,us-east-1,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\r\n"
)


def valid_files() -> dict[str, Any]:
    """Path to content: dicts and lists are written as JSON, str as text, bytes as they are."""
    return {
        "iam/account_summary.json": {"SummaryMap": {"AccountMFAEnabled": 1, "Users": 1}},
        "iam/authorization_details.json": {
            "UserDetailList": [
                {
                    "UserName": "alice",
                    "UserId": "AIDAEXAMPLE",
                    "Arn": f"arn:aws:iam::{ACCOUNT}:user/alice",
                    "CreateDate": "2024-03-01T10:00:00+00:00",
                    "UserPolicyList": [{"PolicyName": "read", "PolicyDocument": POLICY}],
                    "GroupList": ["devs"],
                    "AttachedManagedPolicies": [],
                    "Tags": [{"Key": "team", "Value": "data"}],
                }
            ],
            "GroupDetailList": [
                {
                    "GroupName": "devs",
                    "GroupId": "AGPAEXAMPLE",
                    "Arn": f"arn:aws:iam::{ACCOUNT}:group/devs",
                    "AttachedManagedPolicies": [
                        {"PolicyName": "dev", "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/dev"}
                    ],
                }
            ],
            "RoleDetailList": [
                {
                    "RoleName": "ci",
                    "RoleId": "AROAEXAMPLE",
                    "Arn": f"arn:aws:iam::{ACCOUNT}:role/ci",
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "codebuild.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }
                        ],
                    },
                }
            ],
            "Policies": [
                {
                    "PolicyName": "dev",
                    "Arn": f"arn:aws:iam::{ACCOUNT}:policy/dev",
                    "DefaultVersionId": "v2",
                    "AttachmentCount": 1,
                    "PolicyVersionList": [
                        {"VersionId": "v2", "IsDefaultVersion": True, "Document": POLICY}
                    ],
                }
            ],
        },
        "iam/credential_report.csv": CREDENTIAL_REPORT,
        "s3/account_public_access_block.json": {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        },
        "s3/buckets.json": {
            "Buckets": [
                {
                    "Name": "acme-logs",
                    "Region": "us-east-1",
                    "Policy": None,
                    "Acl": {
                        "Owner": {"ID": "abc"},
                        "Grants": [
                            {
                                "Grantee": {"Type": "CanonicalUser", "ID": "abc"},
                                "Permission": "FULL_CONTROL",
                            }
                        ],
                    },
                    "PublicAccessBlock": None,
                }
            ]
        },
        "cloudtrail/trails.json": {
            "Trails": [
                {
                    "Name": "main",
                    "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/main",
                    "HomeRegion": "us-east-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                    "S3BucketName": "acme-logs",
                    "IsLogging": True,
                }
            ]
        },
        "ec2/us-east-1/security_groups.json": {
            "SecurityGroups": [
                {
                    "GroupId": "sg-0123",
                    "GroupName": "web",
                    "Description": "web servers",
                    "VpcId": "vpc-1",
                    "OwnerId": ACCOUNT,
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                            "Ipv6Ranges": [],
                        }
                    ],
                }
            ]
        },
    }


def valid_manifest() -> dict[str, Any]:
    return {
        "format": 1,
        "account_id": ACCOUNT,
        "partition": "aws",
        "regions": ["us-east-1"],
        "collected_at": "2026-12-17T10:00:00Z",
        "tool_version": "0.1.0",
        "credential_report_generated_at": "2026-12-17T09:12:00Z",
    }


def to_bytes(content: Any) -> bytes:
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode()
    return json.dumps(content).encode()


def write_export(
    root: Path,
    files: dict[str, Any] | None = None,
    manifest: dict[str, Any] | None = None,
    hash_files: bool = True,
) -> Path:
    """Write files and a manifest whose hashes match them, unless hash_files is False."""
    files = valid_files() if files is None else files
    manifest = valid_manifest() if manifest is None else manifest
    hashes = {}
    for rel, content in files.items():
        data = to_bytes(content)
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        hashes[rel] = hashlib.sha256(data).hexdigest()
    if hash_files and "files" not in manifest:
        manifest = {**manifest, "files": hashes}
    (root / "manifest.json").write_bytes(to_bytes(manifest))
    return root
