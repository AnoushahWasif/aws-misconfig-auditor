# Export format

`auditor collect` writes one folder per account. `auditor scan` reads it and needs nothing else. This page is the contract between the two.

```
exports/acme/
  manifest.json
  iam/account_summary.json
  iam/authorization_details.json
  iam/credential_report.csv
  s3/account_public_access_block.json
  s3/buckets.json
  cloudtrail/trails.json
  ec2/<region>/security_groups.json     one folder per region in the manifest
```

Files are UTF-8 JSON, except the credential report, which is the CSV that AWS returns. Field names inside the AWS files keep AWS's spelling (`UserName`, `IpPermissions`), so they can be checked against the AWS API reference. The manifest is the tool's own file and uses snake_case.

## manifest.json

```json
{
  "format": 1,
  "account_id": "123456789012",
  "partition": "aws",
  "regions": ["us-east-1", "eu-west-2"],
  "collected_at": "2026-12-17T10:00:00Z",
  "tool_version": "0.1.0",
  "credential_report_generated_at": "2026-12-17T09:12:00Z",
  "files": {
    "iam/account_summary.json": "<sha-256 hex>"
  },
  "errors": {
    "cloudtrail/trails.json": "AccessDenied"
  }
}
```

- `files` maps each file's path to its SHA-256. The scan only opens the paths listed above, never a path taken from the manifest, and it compares each file's hash with this map.
- `errors` lists the files the collector couldn't write and the AWS error code it got, so the scan can say "not collected (AccessDenied)". Codes are letters, digits and dots only.
- Region names must look like AWS region names (`eu-west-2`), because they become folder names.
- Times must include a time zone.

## The other files

| File | Source | Shape |
|------|--------|-------|
| `iam/account_summary.json` | `iam:GetAccountSummary` | The response: `{"SummaryMap": {...}}` |
| `iam/authorization_details.json` | `iam:GetAccountAuthorizationDetails`, all pages merged | `UserDetailList`, `GroupDetailList`, `RoleDetailList`, `Policies`. Policy documents are JSON objects (boto3 decodes them), not URL-encoded strings |
| `iam/credential_report.csv` | `iam:GetCredentialReport` | The CSV as AWS returns it |
| `s3/account_public_access_block.json` | `s3control:GetPublicAccessBlock` | `{"PublicAccessBlockConfiguration": {...}}`, or `null` for the configuration when none is set |
| `s3/buckets.json` | `s3:ListBuckets`, then per bucket `GetBucketLocation`, `GetBucketPolicy`, `GetBucketAcl`, `GetPublicAccessBlock` | `{"Buckets": [{"Name", "Region", "Policy", "Acl", "PublicAccessBlock", "CollectionErrors"}]}`. `Policy` and `PublicAccessBlock` are `null` when the bucket has none. `CollectionErrors` maps an operation to its error code when a setting couldn't be read: then its `null` means unknown, not "not set" |
| `cloudtrail/trails.json` | `cloudtrail:DescribeTrails`, then `GetTrailStatus` per trail | `{"Trails": [{"Name", "TrailARN", "HomeRegion", "IsMultiRegionTrail", "LogFileValidationEnabled", "S3BucketName", "IsLogging"}]}`. `IsLogging` is `null` when the status couldn't be read |
| `ec2/<region>/security_groups.json` | `ec2:DescribeSecurityGroups`, all pages merged | The response: `{"SecurityGroups": [...]}` |

Fields the rules don't use are allowed and ignored.

## Permissions for collect

Collect makes only the 16 calls in `READ_ONLY_OPERATIONS` (`src/auditor/collector.py`), and refuses any other call before it's sent. The AWS managed policy `SecurityAudit` grants 15 of them (checked against its v96, December 2026). The 16th, `sts:GetCallerIdentity`, needs no permission. Note that the IAM action for `s3control:GetPublicAccessBlock` is `s3:GetAccountPublicAccessBlock`. Don't give the profile write access: collect never needs it.

A call that's denied doesn't stop the run. The file is skipped and listed in the manifest's `errors`, or, for one bucket setting, in that bucket's `CollectionErrors`.

## What the scan does with a bad export

- **No manifest, or an invalid one:** the scan stops with exit code 2. Without it there is no account id and no hashes, so nothing can be trusted.
- **Any other file missing, invalid, too large, too deeply nested, or not matching its hash:** recorded as a gap, and the scan goes on. Every report lists its gaps, so a missing file never reads as a pass.

Limits, all checked before a file reaches the models:

| Limit | Default |
|-------|---------|
| File size | 64 MiB (manifest: 1 MiB) |
| Nesting depth | 32 |
| Items in one list or object | 50,000 |
| Credential report rows | 10,000 (IAM allows 5,000 users) |

The loader also rejects duplicate keys in a JSON object (two parsers could pick different values), `NaN` and `Infinity`, symlinks, and anything that isn't a regular file.
