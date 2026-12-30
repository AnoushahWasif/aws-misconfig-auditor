"""Typed views of the export files. See docs/EXPORT_FORMAT.md."""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    field_validator,
)
from pydantic.alias_generators import to_pascal

AccountId = Annotated[str, StringConstraints(pattern=r"^\d{12}$")]
# Region names become folder names, so nothing outside this shape is accepted.
Region = Annotated[str, StringConstraints(pattern=r"^[a-z]{2}(-[a-z]+)+-\d{1,2}$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
# An AWS error code such as AccessDenied, printed in the scan output, so nothing but plain names.
ErrorCode = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9.]{1,64}$")]

# Typed properly by the policy engine (day 4). Size and depth are already limited by the loader.
PolicyDocument = dict[str, Any]


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    format: Literal[1]
    account_id: AccountId
    partition: Literal["aws", "aws-cn", "aws-us-gov"] = "aws"
    regions: list[Region] = Field(min_length=1, max_length=50)
    collected_at: AwareDatetime
    # Printed on every report, so no room for terminal escape codes or Markdown.
    tool_version: str = Field(pattern=r"^[0-9A-Za-z.+\-]{1,64}$")
    credential_report_generated_at: AwareDatetime | None = None
    files: dict[str, Sha256] = Field(max_length=500)
    # Files the collector couldn't write, and the error it got.
    errors: dict[str, ErrorCode] = Field(default={}, max_length=500)

    @field_validator("regions")
    @classmethod
    def _unique(cls, regions: list[str]) -> list[str]:
        if len(set(regions)) != len(regions):
            raise ValueError("regions are listed more than once")
        return regions


class AwsModel(BaseModel):
    """AWS response shapes: PascalCase keys, unknown fields ignored, no loose type coercion."""

    model_config = ConfigDict(alias_generator=to_pascal, extra="ignore", frozen=True)


# IAM


class AccountSummary(AwsModel):
    summary_map: dict[str, StrictInt]


class InlinePolicy(AwsModel):
    policy_name: str
    policy_document: PolicyDocument


class AttachedPolicy(AwsModel):
    policy_name: str
    policy_arn: str


class User(AwsModel):
    user_name: str
    user_id: str
    arn: str
    create_date: datetime
    user_policy_list: list[InlinePolicy] = []
    group_list: list[str] = []
    attached_managed_policies: list[AttachedPolicy] = []


class Group(AwsModel):
    group_name: str
    group_id: str
    arn: str
    group_policy_list: list[InlinePolicy] = []
    attached_managed_policies: list[AttachedPolicy] = []


class InstanceProfile(AwsModel):
    arn: str


class Role(AwsModel):
    role_name: str
    role_id: str
    arn: str
    path: str = "/"
    assume_role_policy_document: PolicyDocument
    role_policy_list: list[InlinePolicy] = []
    # None when the export doesn't say. EC2 can only use a role that has one.
    instance_profile_list: list[InstanceProfile] | None = None
    attached_managed_policies: list[AttachedPolicy] = []


class PolicyVersion(AwsModel):
    version_id: str
    is_default_version: StrictBool
    document: PolicyDocument


class ManagedPolicy(AwsModel):
    # AWS documents PolicyName here, but moto leaves it out. The ARN ends in the name and is
    # what the rules use, so a missing name shouldn't cost the whole IAM file.
    policy_name: str | None = None
    arn: str
    default_version_id: str
    attachment_count: StrictInt = 0
    policy_version_list: list[PolicyVersion] = []


class AuthorizationDetails(AwsModel):
    user_detail_list: list[User] = []
    group_detail_list: list[Group] = []
    role_detail_list: list[Role] = []
    policies: list[ManagedPolicy] = []


def _not_applicable_to_none(value: object) -> object:
    # The credential report writes these where a value doesn't exist.
    if value in ("N/A", "no_information", "not_supported", ""):
        return None
    return value


Maybe = BeforeValidator(_not_applicable_to_none)


class CredentialReportRow(BaseModel):
    """One CSV row. The CSV gives every value as text, so bools and dates are parsed from it."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    user: str
    arn: str
    user_creation_time: Annotated[datetime | None, Maybe]
    password_enabled: Annotated[bool | None, Maybe]
    password_last_used: Annotated[datetime | None, Maybe]
    password_last_changed: Annotated[datetime | None, Maybe] = None
    mfa_active: bool
    access_key_1_active: bool
    access_key_1_last_rotated: Annotated[datetime | None, Maybe]
    access_key_1_last_used_date: Annotated[datetime | None, Maybe]
    access_key_2_active: bool
    access_key_2_last_rotated: Annotated[datetime | None, Maybe]
    access_key_2_last_used_date: Annotated[datetime | None, Maybe]

    @property
    def is_root(self) -> bool:
        return self.user == "<root_account>"


# S3


class PublicAccessBlockConfiguration(AwsModel):
    block_public_acls: StrictBool
    ignore_public_acls: StrictBool
    block_public_policy: StrictBool
    restrict_public_buckets: StrictBool


class AccountPublicAccessBlock(AwsModel):
    public_access_block_configuration: PublicAccessBlockConfiguration | None


class Grantee(AwsModel):
    type: str
    uri: str | None = Field(default=None, alias="URI")
    id: str | None = Field(default=None, alias="ID")


class Grant(AwsModel):
    grantee: Grantee
    permission: str


class BucketAcl(AwsModel):
    grants: list[Grant] = []


class Bucket(AwsModel):
    name: str
    region: str | None
    policy: PolicyDocument | None
    acl: BucketAcl | None
    public_access_block: PublicAccessBlockConfiguration | None
    # Operation name to error code, for settings that couldn't be read. A None above with an
    # entry here means "unknown", not "not set".
    collection_errors: dict[str, ErrorCode] = {}


class Buckets(AwsModel):
    buckets: list[Bucket]


# CloudTrail


class Trail(AwsModel):
    name: str
    trail_arn: str = Field(alias="TrailARN")
    home_region: str
    is_multi_region_trail: StrictBool
    log_file_validation_enabled: StrictBool
    s3_bucket_name: str | None = None
    is_logging: StrictBool | None


class Trails(AwsModel):
    trails: list[Trail]


# EC2


class IpRange(AwsModel):
    cidr_ip: str


class Ipv6Range(AwsModel):
    cidr_ipv6: str


class IpPermission(AwsModel):
    ip_protocol: str
    from_port: StrictInt | None = None
    to_port: StrictInt | None = None
    ip_ranges: list[IpRange] = []
    ipv6_ranges: list[Ipv6Range] = []


class SecurityGroup(AwsModel):
    group_id: str
    group_name: str
    description: str = ""
    vpc_id: str | None = None
    owner_id: str
    ip_permissions: list[IpPermission] = []


class SecurityGroups(AwsModel):
    security_groups: list[SecurityGroup]
