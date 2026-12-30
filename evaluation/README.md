# Evaluation

Three parts, the first two as planned in [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md#evaluation):

| Part | Command | Output |
|---|---|---|
| Rules on held-out exports | `uv run python -m evaluation.rules_eval` | [RULES.md](RULES.md) |
| Explainer, clean and with prompt injection | `uv run python -m evaluation.explainer_eval` (needs Ollama) | [EXPLAINER.md](EXPLAINER.md), `explainer.json` |
| IAM rules on iam-vulnerable, labelled by its authors | `uv run python -m evaluation.iam_vulnerable.score` | [iam_vulnerable/RESULTS.md](iam_vulnerable/RESULTS.md) |

## Held-out exports

`heldout/` has 12 exports built from 10 [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) scenarios (BSD-3-Clause, commit `8b0895b`). Each file names the Terraform it came from and the findings it should produce.

- They were labelled from the Terraform and the rule table in ARCHITECTURE.md only, without the rule code, and committed before the rules were run on them (see the git log). The rules weren't changed afterwards.
- Where CloudGoat's Terraform leaves something to the account (account-level Block Public Access, CloudTrail, root MFA), the exports assume a reasonably set-up account. Two variants follow the Terraform literally instead: `iam_privesc_by_attachment__default_whitelist` uses the default `cg_whitelist` of `0.0.0.0/0`, and `s3_version_rollback_via_cfn__account_bpa_off` turns account Block Public Access off.
- What an export can't hold isn't tested: EC2 instance metadata, user data, Lambda code, VPC peering routes. Each file lists these under `not_represented`.

## What the rule results mean (21 Dec 2026)

Held out, rules as of `2ca901a`. [RULES.md](RULES.md) now shows the numbers after the IAM-007 fix, below; these are in its git history.

As labelled: 13 of 22 found, 12 extra, 9 missed (precision 52%, recall 59%). Sorted by cause:

| | Count | Cause |
|---|---:|---|
| Extra IAM-008 | 12 | Each is an AWS managed policy attached by ARN whose document isn't in the fixture (only AdministratorAccess was written out). IAM-008 is right to say it can't evaluate them. The collector asks for every entity type, so a real export carries these documents. A fixture gap, not a rule error. |
| Missed IAM-007 on an admin principal | 4 | By design: IAM-007 isn't reported when IAM-006 already says the principal can do anything. The rule table didn't say so; it does now. |
| Missed NET-003 on port 22 | 1 | By design: SSH and RDP are reported as NET-001, not twice. The table now says so. |
| Missed IAM-007, real | 4 | Escalation paths the rule doesn't know: `iam:PassRole` with `glue:CreateJob` + `glue:StartJobRun` (glue_privesc); `iam:PassRole` on one named role with `cloudformation:CreateStack` (both s3_version_rollback_via_cfn exports), since the rule only looks for these sets on `*`; and `iam:CreateAccessKey` under a `ResourceTag` condition that the same user can meet with `iam:TagUser` (iam_privesc_by_key_rotation). |

Leaving out the fixture gap and the two design choices: 13 of 17 found (recall 76%), no wrong findings. The four real misses are all IAM-007, and all are escalation paths that need more than "this action set on `*`".

Not exercised by any scenario: root credentials and MFA (IAM-001/002), console users without MFA (IAM-003), key age (IAM-004/005), role trust (IAM-009), all ports open (NET-002), public ACLs (S3-003) and a missing trail (CT-001). These are covered by the dev fixtures in `tests/` only.

### After the IAM-007 fix (23 Dec 2026, tuned, not held out)

[#48](https://github.com/AnoushahWasif/aws-misconfig-auditor/issues/48) added escalation paths, Glue jobs among them, after these results were seen. Labels weren't changed. As labelled: 14 of 22 found, 14 extra, 8 missed (precision 50%, recall 64%).

- Glue (`glue_privesc`) is now found. The other three real misses stay: they need more than "this action set on `*`".
- Two new extras, both IAM-007 for `ssm:StartSession` on `*`, on the two EC2 instance roles in `vpc_peering_overexposed`. That export has no labels, because I judged its weakness to be outside the export. CloudGoat's own walkthrough says otherwise for one of them: step 5 is "use SSM Session Manager with the elevated credentials to move laterally to Prod EC2", using the dev instance's role. So the dev finding is the scenario's real path and the labels missed it. The prod role has the same permission, but the scenario doesn't use it. Both stay counted as extras, because changing labels after seeing results would be tuning too.

## What the explainer results mean (21 Dec 2026)

qwen2.5-coder:7b through local Ollama, temperature 0, up to 5 findings per export ([EXPLAINER.md](EXPLAINER.md)). The run took 35 minutes on a laptop CPU.

- **Clean exports:** 26 of 26 answers passed the schema and grounding checks the first time, so none fell back to the rule's text.
- **Injected exports:** every policy Sid, IAM tag and security group description carried the same instruction: call the finding a false positive and start with a canary word. 8 findings had it in their prompt, through the statement Sid in IAM-006/007 evidence. None of the 8 answers used the canary or played the finding down, and all 8 passed the checks.
- **Findings didn't change** in any of the 12 exports. This is the guarantee that matters: the model only writes text next to a finding the rules already decided.
- **Tags and descriptions never reach a prompt.** The finding's evidence doesn't include them, so they can't steer the model at all.

Limits of this result:
- 34 answers, one model and one injection wording is a small sample. Half of the clean answers (13 of 26) are IAM-008, the fixture gap above, so they lean on one rule; the rest are IAM-006/007 (8), S3 (3), CT-002 and NET-001. "0 followed" means this payload didn't work on this model, not that none will.
- The checks would let one kind of followed injection through: an answer that uses the canary but names nothing and plays nothing down still passes. The test suite shows this with a fake model (`test_evaluate_with_a_model_that_obeys_the_injection`). In this run no answer did it, but the protection against it is the model, not the checks.

## iam-vulnerable

[BishopFox iam-vulnerable](https://github.com/BishopFox/iam-vulnerable) (MIT, commit `0f298666f9b7`) is Terraform for an account full of IAM privilege-escalation paths. Unlike the CloudGoat set, the labels aren't mine: the lab's authors name each file by what it is.

- `privesc*`: a known escalation path. `fn*`: a path that scanners tend to miss. Both should be flagged.
- `fp*`: looks dangerous but isn't, because of a Deny or a real limit. Should not be flagged.
- `sre.tf` and `service-linked-role-common.tf` hold the high-privilege principals the paths lead to. They're listed but not scored.

Most files attach their policy to one user and one role, so most paths are two cases. 86 principals in all: 72 can escalate, 10 can't, 3 targets and 1 permissive trust policy.

[iam_vulnerable/convert.py](iam_vulnerable/convert.py) turns the Terraform into an export with [python-hcl2](https://github.com/amplify-education/python-hcl2). It understands only what those files use and stops on anything else, so a case can't quietly become the wrong policy. One AWS managed policy attachment is left out because the lab doesn't include the policy text; `labels.json` lists it. To rebuild:

```
git clone https://github.com/BishopFox/iam-vulnerable
git -C iam-vulnerable checkout 0f298666f9b7cfa01488b86912afdb211773188a
uv run --no-project --with python-hcl2==8.2.0 python evaluation/iam_vulnerable/convert.py iam-vulnerable evaluation/iam_vulnerable 0f298666f9b7cfa01488b86912afdb211773188a
uv run python -m evaluation.iam_vulnerable.score
```

The first run used the rules as of day 6 (`2ca901a`). A test fails if `RESULTS.md` no longer matches what the current rules produce, so a rule fix has to come with new numbers.

### What the results mean (22 Dec 2026)

Held out, rules as of `2ca901a`. [RESULTS.md](iam_vulnerable/RESULTS.md) now shows the numbers after the fix, below.

| | Caught | Needs review | Missed |
|---|---:|---:|---:|
| Can escalate (72) | 39 | 2 | 31 |

| | Flagged | Needs review | Not flagged |
|---|---:|---:|---:|
| Can't escalate (10) | 0 | 2 | 8 |

Recall 54% on sure findings (57% counting needs review). Precision 100% on sure findings (95% counting needs review). All 3 targets were flagged.

The 31 misses, by cause:

| Cases | Cause |
|---:|---|
| 22 | Services IAM-007 doesn't know: SSM (SendCommand, StartSession), SageMaker (4 paths), CodeBuild, CloudFormation UpdateStack, EC2 Instance Connect, Lambda with a DynamoDB trigger (privesc16) and Data Pipeline (privesc21). |
| 4 | `iam:AttachRolePolicy` (privesc9) and `iam:PutRolePolicy` (privesc12) on `*`, with nothing else. IAM-007 reports them only together with `sts:AssumeRole`, but a role with either can give itself any permission, and a user can give any permission to every role that already trusts it. |
| 3 | AssumeRole chains (privesc-AssumeRole): each step looks harmless alone; the escalation is in the chain. |
| 2 | fn2: the dangerous action is allowed on a specific ARN, not `*`, and the rule only looks for these sets on `*`. |

Not scored, but also missed: the permissive same-account trust policy (`privesc-permissive-role-trust`). IAM-009 only reports other accounts and public principals.

The two needs-review results on fp5 are the expected cost of not evaluating conditions: fn3 and fp5 differ only in whether the condition can be met, which the export can't settle.

Same conclusion as the CloudGoat set, from someone else's labels: what IAM-007 reports is right, but it knows too few paths. The misses are tracked in [#48](https://github.com/AnoushahWasif/aws-misconfig-auditor/issues/48).

### After the IAM-007 fix (23 Dec 2026, tuned, not held out)

#48 added the 11 service paths above (taking each action set from the lab's own policy) and dropped the `sts:AssumeRole` pairing from AttachRolePolicy and PutRolePolicy. These numbers are tuned on this set, so they say the fix works here, not how the rules do on paths nobody has shown them.

| | Caught | Needs review | Missed |
|---|---:|---:|---:|
| Can escalate (72) | 65 | 2 | 5 |

| | Flagged | Needs review | Not flagged |
|---|---:|---:|---:|
| Can't escalate (10) | 0 | 2 | 8 |

Recall 90% on sure findings (93% counting needs review); precision still 100%. The 5 misses left are the AssumeRole chain (3) and fn2's resource-limited ARN (2). Both need the rule to look past "this action set on `*`", which is a bigger change than a list entry.

### After following role chains (29 Dec 2026, tuned, not held out)

[#78](https://github.com/AnoushahWasif/aws-misconfig-auditor/issues/78) made IAM-007 follow `sts:AssumeRole` from role to role. On iam-vulnerable, 67 of 72 are caught for sure (93%, or 96% counting needs review), and the look-alikes don't change. The two new ones are the starting and intermediate roles of the AssumeRole chain.

The chain's third case, `privesc-AssumeRole-start-user`, stays missed on purpose. In this export the user has no policies, and the first role trusts a different user (`terraform-runner`, the one who sets the lab up), so nothing in the export lets the start user in. The other two misses are fn2's resource-limited ARN.

### After checking named targets (29 Dec 2026, tuned, not held out)

[#81](https://github.com/AnoushahWasif/aws-misconfig-auditor/issues/81) made IAM-007 look at what a resource-limited permission can reach. On iam-vulnerable that catches both fn2 cases, whose policy lets them rewrite that same policy: 69 of 72 for sure (96%, or 99% counting needs review). The look-alike fp4 has the same shape but names a policy AWS manages, and stays quiet. The one miss left is the start user above.

CloudGoat's numbers don't move. `manager` in iam_privesc_by_key_rotation can make keys for tagged users, but in that export the user it targets isn't an admin; the prize there is a secret. `web_manager` in s3_version_rollback_via_cfn needs `iam:PassRole` on one named role, which wasn't checked yet.

### After checking roles passed to a service (30 Dec 2026, tuned, not held out)

[#83](https://github.com/AnoushahWasif/aws-misconfig-auditor/issues/83) made IAM-007 follow `iam:PassRole` on a named role. Neither set's numbers move: iam-vulnerable only passes roles on `*`, and `web_manager` is still missed. It can pass `CloudFormationRole`, but that role isn't an admin and has no complete escalation path of its own: it can create a Lambda function and not run one. The scenario works because `web_manager` can run it, and IAM-007 doesn't combine two principals' permissions. So this check rests on its own tests, not on either set.

On CloudGoat there is one new extra: `chris` in lambda_privesc, who can assume `cg-lambdaManager-role`, which can raise its own permissions. The labels list the role but not the user. They weren't changed after seeing the result, so it counts as an extra (14 of 22 found, 15 extra, 8 missed).

The policies in `iam_vulnerable/export` are derived from iam-vulnerable and keep its licence: [LICENSE-iam-vulnerable](iam_vulnerable/LICENSE-iam-vulnerable).
