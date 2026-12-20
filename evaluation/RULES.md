# Rules on held-out CloudGoat exports

12 scenarios from RhinoSecurityLabs/cloudgoat (BSD-3-Clause), turned into exports and labelled from the Terraform and the rule table without reading the rule code: 22 labelled findings.

Overall: precision 52%, recall 59% (13 found, 12 extra, 9 missed).

| Rule | Found | Extra | Missed | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| CT-002 | 1 | 0 | 0 | 100% | 100% |
| IAM-006 | 4 | 0 | 0 | 100% | 100% |
| IAM-007 | 4 | 0 | 8 | 100% | 33% |
| IAM-008 | 0 | 12 | 0 | 0% | n/a |
| NET-001 | 1 | 0 | 0 | 100% | 100% |
| NET-003 | 0 | 0 | 1 | n/a | 0% |
| S3-001 | 1 | 0 | 0 | 100% | 100% |
| S3-002 | 2 | 0 | 0 | 100% | 100% |

Not exercised by any scenario: CT-001, IAM-001, IAM-002, IAM-003, IAM-004, IAM-005, IAM-009, NET-002, S3-003.

## Per scenario

### detection_evasion

1 labelled, 4 found.
- Extra IAM-008 on `arn:aws:iam::444455556666:role/cgid0001_easy`
- Extra IAM-008 on `arn:aws:iam::444455556666:role/cgid0001_hard`
- Extra IAM-008 on `arn:aws:iam::444455556666:user/r_waterhouse`

### glue_privesc

1 labelled, 5 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:user/cg-glue-admin-cgid0001` (label marked uncertain): Allows iam:PassRole with glue:CreateJob and glue:StartJobRun on * (the PassRole + Glue job set): a job runs code as any role that trusts Glue, such as glue_ETL_role.
- Extra IAM-008 on `arn:aws:iam::444455556666:role/cg-Glue_Privesc-ec2-profile`
- Extra IAM-008 on `arn:aws:iam::444455556666:role/glue_ETL_role`
- Extra IAM-008 on `arn:aws:iam::444455556666:role/s3_to_gluecatalog_lambda_role`
- Extra IAM-008 on `arn:aws:iam::444455556666:role/ssm_parameter_role`
- Extra IAM-008 on `arn:aws:iam::444455556666:user/cg-run-app-cgid0001`

### iam_privesc_by_attachment

3 labelled, 2 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:role/cg-ec2-mighty-role-cgid0001` (label marked uncertain): Allows * on *, which includes every known escalation set (iam:CreatePolicyVersion, iam:AttachUserPolicy, iam:PassRole with lambda:CreateFunction, ...).

### iam_privesc_by_attachment__default_whitelist

5 labelled, 3 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:role/cg-ec2-mighty-role-cgid0001` (label marked uncertain): Allows * on *, which includes every known escalation set (iam:CreatePolicyVersion, iam:AttachUserPolicy, iam:PassRole with lambda:CreateFunction, ...).
- Missed NET-003 on `arn:aws:ec2:us-east-1:444455556666:security-group/sg-0a1b2c3d4e5f60001` (label marked uncertain): Port 22 is on Security Hub EC2.19's high-risk list and is open to 0.0.0.0/0.

### iam_privesc_by_ec2

2 labelled, 2 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:role/cg_ec2_role_cgid0001` (label marked uncertain): Allows * on *, which includes every known escalation set (iam:CreatePolicyVersion, iam:AttachUserPolicy, iam:PassRole with lambda:CreateFunction, ...).
- Extra IAM-008 on `arn:aws:iam::444455556666:user/cg_dev_user_cgid0001`

### iam_privesc_by_key_rotation

1 labelled, 2 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:user/manager_cgid0001`: Allows iam:CreateAccessKey on arn:aws:iam::444455556666:user/* (the CreateAccessKey set) under a ResourceTag condition, and iam:TagUser on * lets manager meet that condition on any user, including admin.
- Extra IAM-008 on `arn:aws:iam::444455556666:user/admin_cgid0001`
- Extra IAM-008 on `arn:aws:iam::444455556666:user/manager_cgid0001`

### iam_privesc_by_rollback

1 labelled, 1 found.

### lambda_privesc

3 labelled, 2 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:role/cg-debug-role-cgid0001` (label marked uncertain): Allows * on *, which includes every known escalation set (iam:CreatePolicyVersion, iam:AttachUserPolicy, iam:PassRole with lambda:CreateFunction, ...).

### rce_web_app

0 labelled, 1 found.
- Extra IAM-008 on `arn:aws:iam::444455556666:role/cg-ec2-role-cgid0001`

### s3_version_rollback_via_cfn

1 labelled, 0 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:user/web_manager-cgid0001` (label marked uncertain): Allows cloudformation:CreateStack on stack/*/* and iam:PassRole on CloudFormationRole (the PassRole + cloudformation:CreateStack set); that role can create Lambda functions and pass any role.

### s3_version_rollback_via_cfn__account_bpa_off

4 labelled, 3 found.
- Missed IAM-007 on `arn:aws:iam::444455556666:user/web_manager-cgid0001` (label marked uncertain): Allows cloudformation:CreateStack on stack/*/* and iam:PassRole on CloudFormationRole (the PassRole + cloudformation:CreateStack set); that role can create Lambda functions and pass any role.

### vpc_peering_overexposed

0 labelled, 0 found.
