"""Rules over what each user's and role's identity policies allow.

Only identity policies count here: an SCP or permission boundary may block what these rules
report, and the report says so.
"""

from collections.abc import Iterator

from auditor.chains import ASSUME, PASSROLE, Chains, Step, passed_to, passing
from auditor.engine import Decision, Result, StatementRef, evaluate
from auditor.findings import Check, Finding, NotChecked, Rule, Severity
from auditor.loader import AUTHORIZATION_DETAILS, Export
from auditor.principals import Principal, principals

ADMIN = Rule(
    id="IAM-006",
    title="User or role allowed every action on every resource",
    severity=Severity.HIGH,
    why="Full admin access means one leaked credential or one bad script can delete or read "
    "anything in the account, including the audit trail.",
    fix="Grant only the actions this user or role needs. Keep full admin for a few people who "
    "sign in through a role with MFA, not for long-lived users or app roles.",
    needs=(AUTHORIZATION_DETAILS,),
)

ESCALATION = Rule(
    id="IAM-007",
    title="User or role can raise its own permissions",
    severity=Severity.HIGH,
    why="These permissions let a principal give itself, or a role it controls, more access than "
    "it was meant to have. They are admin access one step removed.",
    fix="Remove the listed actions, or limit them to specific resources. iam:PassRole should name "
    "the exact roles it may pass. For a role it can assume, narrow that role's trust policy or "
    "require MFA there.",
    needs=(AUTHORIZATION_DETAILS,),
)

UNREADABLE = Rule(
    id="IAM-008",
    title="Policy couldn't be evaluated",
    severity=Severity.LOW,
    why="The rules above can't see what this policy allows, so a problem in it would be missed.",
    fix="Check that the export is complete (collect again with SecurityAudit), then review the "
    "named policy by hand.",
    needs=(AUTHORIZATION_DETAILS,),
)

# Known ways to escalate when each action is allowed on any resource. From Rhino Security Labs'
# published list, trimmed to services the export covers well.
ESCALATION_PATHS: list[tuple[str, ...]] = [
    ("iam:CreatePolicyVersion",),
    ("iam:SetDefaultPolicyVersion",),
    ("iam:CreateAccessKey",),
    ("iam:CreateLoginProfile",),
    ("iam:UpdateLoginProfile",),
    ("iam:AttachUserPolicy",),
    ("iam:AttachGroupPolicy",),
    # No sts:AssumeRole needed: a role can change its own policy, and a user can change every role
    # that already trusts it (iam-vulnerable privesc9 and privesc12).
    ("iam:AttachRolePolicy",),
    ("iam:PutUserPolicy",),
    ("iam:PutGroupPolicy",),
    ("iam:PutRolePolicy",),
    ("iam:AddUserToGroup",),
    ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
    ("iam:PassRole", "ec2:RunInstances"),
    ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
    ("iam:PassRole", "cloudformation:CreateStack"),
    ("iam:PassRole", "glue:CreateDevEndpoint"),
    ("lambda:UpdateFunctionCode",),
    ("glue:UpdateDevEndpoint",),
    # Added after the held-out runs missed them (CloudGoat glue_privesc; iam-vulnerable privesc
    # files). Results on those sets after this change are tuned, not held out.
    ("iam:PassRole", "glue:CreateJob", "glue:StartJobRun"),
    ("iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"),
    ("iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"),
    ("iam:PassRole", "sagemaker:CreateProcessingJob"),
    ("iam:PassRole", "sagemaker:CreateTrainingJob"),
    (
        "iam:PassRole",
        "datapipeline:CreatePipeline",
        "datapipeline:PutPipelineDefinition",
        "datapipeline:ActivatePipeline",
    ),
    # These act as a role that already exists: an instance's, a notebook's or a stack's.
    ("sagemaker:CreatePresignedNotebookInstanceUrl",),
    ("cloudformation:UpdateStack",),
    ("ssm:SendCommand",),
    ("ssm:StartSession",),
    ("ec2-instance-connect:SendSSHPublicKey",),
]

EVERYTHING = "*"
CONDITIONAL = " (depends on a condition)"


def _principals(export: Export) -> list[Principal]:
    if export.authorization_details is None:
        raise NotChecked("the IAM authorization details weren't loaded")
    return principals(export.authorization_details)


def _refs(refs: tuple[StatementRef, ...]) -> str:
    return "; ".join(
        f"{r.source}, statement {r.index}" + (f" ({r.sid})" if r.sid else "") for r in refs
    )


def _all_refs(chain: list[Step]) -> tuple[StatementRef, ...]:
    return tuple(dict.fromkeys(ref for step in chain for ref in step.refs))


def _evidence(result: Result) -> dict[str, str]:
    evidence = {}
    if result.allowed_by:
        evidence["allowed by"] = _refs(result.allowed_by)
    if result.uncertain:
        evidence["depends on a condition or variable"] = _refs(result.uncertain)
    return evidence


def _is_admin(p: Principal) -> Result:
    return evaluate(p.policies, EVERYTHING, EVERYTHING)


def admin(export: Export) -> Iterator[Finding]:
    for p in _principals(export):
        result = _is_admin(p)
        if result.decision in (Decision.ALLOWED, Decision.NEEDS_REVIEW):
            yield Finding(
                rule=ADMIN,
                resource=p.arn,
                detail=f"{p.kind.capitalize()} {p.name} is allowed every action on every resource.",
                evidence=_evidence(result),
                needs_review=result.decision is Decision.NEEDS_REVIEW,
            )


def _own_paths(p: Principal) -> tuple[dict[str, str], bool]:
    """(evidence for each path its own policies allow, whether any needs nothing checked)."""
    found: dict[str, str] = {}
    sure = False
    for path in ESCALATION_PATHS:
        results = [evaluate(p.policies, action, EVERYTHING) for action in path]
        if service := passed_to(path):
            results[0] = evaluate(passing(p.policies, service), PASSROLE, EVERYTHING)
        decisions = {r.decision for r in results}
        if not decisions <= {Decision.ALLOWED, Decision.NEEDS_REVIEW}:
            continue
        path_sure = decisions == {Decision.ALLOWED}
        sure = sure or path_sure
        refs = tuple(ref for r in results for ref in (*r.allowed_by, *r.uncertain))
        label = " + ".join(path) + ("" if path_sure else CONDITIONAL)
        found[label] = _refs(tuple(dict.fromkeys(refs)))
    for action, target, what in _own_targets(p):
        if action in found:
            continue  # allowed on everything, so already listed
        result = evaluate(p.policies, action, target)
        if result.decision not in (Decision.ALLOWED, Decision.NEEDS_REVIEW):
            continue
        path_sure = result.decision is Decision.ALLOWED
        if not path_sure and action + CONDITIONAL in found:
            continue
        sure = sure or path_sure
        label = f"{action} on {what}" + ("" if path_sure else CONDITIONAL)
        found[label] = _refs((*result.allowed_by, *result.uncertain))
    return found, sure


def _own_targets(p: Principal) -> Iterator[tuple[str, str, str]]:
    """(action, resource, what it is) for each change that gives the principal itself more."""
    for action in ("iam:PutUserPolicy", "iam:AttachUserPolicy"):
        if p.kind == "user":
            yield action, p.arn, "itself"
    for action in ("iam:PutRolePolicy", "iam:AttachRolePolicy"):
        if p.kind == "role":
            yield action, p.arn, "itself"
    for group in p.groups:
        for action in ("iam:PutGroupPolicy", "iam:AttachGroupPolicy"):
            yield action, group, f"its own group {group.split(':group/', 1)[-1]}"
    for policy in dict.fromkeys(p.managed):
        if ":iam::aws:policy/" not in policy:  # nobody can change the ones AWS manages
            yield (
                "iam:CreatePolicyVersion",
                policy,
                f"its own policy {policy.split(':policy/', 1)[-1]}",
            )


def _listed(found: dict[str, str]) -> tuple[set[str], set[str]]:
    """The actions, and sets of them, already reported as allowed on everything: (for sure, for
    sure or not)."""
    sure = {label for label in found if CONDITIONAL not in label}
    maybe = {label.removesuffix(CONDITIONAL) for label in found}
    return (
        sure | {a for label in sure for a in label.split(" + ")},
        maybe | {a for label in maybe for a in label.split(" + ")},
    )


def _chain_label(chain: list[Step], what: str) -> str:
    steps = []
    for step in chain:
        name = step.target.split(":", 5)[-1]  # user/sam or role/ops
        link = (
            "to" if step.action == ASSUME else "with" if step.action.startswith(PASSROLE) else "on"
        )
        steps.append(f"{step.action} {link} {name}")
    return f"{', then '.join(steps)} ({what})"


def escalation(export: Export) -> Iterator[Finding]:
    everyone = _principals(export)
    admins = {p.arn: _is_admin(p).decision for p in everyone}
    own = {p.arn: _own_paths(p) for p in everyone if admins[p.arn] is not Decision.ALLOWED}
    # What makes a user or role worth becoming, split by whether that needs checking.
    certain: dict[str, str] = {}
    possible: dict[str, str] = {}
    for p in everyone:
        paths, paths_sure = own.get(p.arn, ({}, False))
        if admins[p.arn] is Decision.ALLOWED:
            certain[p.arn] = "admin"
        elif paths_sure:
            certain[p.arn] = "can raise its own permissions"
        elif paths or admins[p.arn] is Decision.NEEDS_REVIEW:
            possible[p.arn] = "may be admin or able to raise its own permissions"
    goals = certain | possible
    assert export.authorization_details is not None  # noqa: S101 - _principals checked it
    chains = Chains(
        export.authorization_details,
        everyone,
        export.manifest.account_id,
        paths=ESCALATION_PATHS,
        admins={arn for arn, decision in admins.items() if decision is Decision.ALLOWED},
    )

    for p in everyone:
        admin_decision = admins[p.arn]
        if admin_decision is Decision.ALLOWED:
            continue  # IAM-006 already says it can do anything.
        found, sure = own[p.arn]
        # Someone with iam:CreateAccessKey on every user doesn't need each admin listed as well.
        listed, maybe_listed = _listed(found)
        reached = chains.shortest(p.arn, certain, sure=True)
        for target, chain in reached.items():
            if chain[0].action not in listed:
                found[_chain_label(chain, certain[target])] = _refs(_all_refs(chain))
        sure = sure or bool(reached)
        for target, chain in chains.shortest(p.arn, goals, sure=False).items():
            if target not in reached and chain[0].action not in maybe_listed:
                label = _chain_label(chain, goals[target]) + CONDITIONAL
                found[label] = _refs(_all_refs(chain))
        # A conditional admin already gets a needs-review IAM-006. Only a path that works without
        # that condition adds anything.
        if found and (sure or admin_decision is not Decision.NEEDS_REVIEW):
            yield Finding(
                rule=ESCALATION,
                resource=p.arn,
                detail=f"{p.kind.capitalize()} {p.name} has {len(found)} way(s) to raise its "
                "own permissions.",
                evidence=found,
                needs_review=not sure,
            )


def unreadable(export: Export) -> Iterator[Finding]:
    for p in _principals(export):
        for problem in p.problems:
            yield Finding(
                rule=UNREADABLE,
                resource=p.arn,
                detail=f"Part of {p.kind} {p.name}'s permissions couldn't be read.",
                evidence={"problem": problem.text},
                key=problem.where,
                needs_review=True,
            )


CHECKS = [Check(ADMIN, admin), Check(ESCALATION, escalation), Check(UNREADABLE, unreadable)]
