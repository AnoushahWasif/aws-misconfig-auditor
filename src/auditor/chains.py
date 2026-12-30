"""Which users and roles can a user or role become, directly or through others?

It can assume a role, make itself a key or password for a user, rewrite a role's trust policy, or
hand a role to an AWS service that then runs what the caller tells it to.

Inside one account, a trust policy that names a user or role by ARN is enough on its own. One that
names the account leaves the choice to the caller's own policies. An explicit Deny in either wins.

A trust statement that asks for MFA isn't followed: an admin role behind MFA is the setup IAM-006
recommends, not a way around it. Principals in other accounts are IAM-009's job.
"""

from collections.abc import Collection, Iterator
from dataclasses import dataclass, replace

from auditor.engine import Decision, Result, StatementRef, covers, evaluate, evaluate_somewhere
from auditor.models import AuthorizationDetails
from auditor.policy import Effect, Policy, PolicyError, Statement, parse_policy
from auditor.principals import SERVICE_LINKED_PATH, Principal

ASSUME = "sts:AssumeRole"
PASSROLE = "iam:PassRole"
# What each action that puts a passed role to work applies to: how that part of the ARN starts, or
# None when AWS only accepts "*". From AWS's service authorization reference. Data Pipeline isn't
# here: it takes two roles, and the export can't say which one the pipeline would run as.
STARTS: dict[str, str | None] = {
    "ec2:RunInstances": "instance/",
    "lambda:CreateFunction": "function:",
    "lambda:InvokeFunction": "function:",
    "lambda:CreateEventSourceMapping": None,
    "cloudformation:CreateStack": "stack/",
    "glue:CreateDevEndpoint": None,
    "glue:CreateJob": "job/",
    "glue:StartJobRun": "job/",
    "codebuild:CreateProject": "project/",
    "codebuild:StartBuild": "project/",
    "sagemaker:CreateProcessingJob": "processing-job/",
    "sagemaker:CreateTrainingJob": "training-job/",
}
EC2 = "ec2.amazonaws.com"
CLOUDFORMATION = "cloudformation.amazonaws.com"
TAKEOVER = {
    "user": ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"),
    # Naming yourself in the trust policy is then enough to assume the role.
    "role": ("iam:UpdateAssumeRolePolicy",),
}
# What a trust policy naming the caller does: the caller's own policies can then only take it away.
GRANTED = parse_policy(
    {"Statement": {"Effect": "Allow", "Action": ASSUME, "Resource": "*"}}, "the trust policy"
)
MFA_KEYS = {"aws:multifactorauthpresent", "aws:multifactorauthage"}


@dataclass(frozen=True)
class Step:
    action: str
    target: str  # ARN of the user or role it becomes
    sure: bool
    refs: tuple[StatementRef, ...]


@dataclass(frozen=True)
class _Trust:
    policy: Policy
    statements: tuple[Statement, ...]  # those about sts:AssumeRole


def passed_to(path: tuple[str, ...]) -> str | None:
    """The service a set of actions hands a role to, if it does and STARTS knows how."""
    if path[0] != PASSROLE or not STARTS.keys() >= set(path[1:]):
        return None
    return path[1].split(":", 1)[0] + ".amazonaws.com"


def passing(policies: list[Policy], service: str) -> list[Policy]:
    """The policies as they apply to iam:PassRole for one service."""
    return [
        replace(
            policy,
            statements=tuple(
                replace(s, has_condition=False) if s.passed_to else s
                for s in policy.statements
                if not s.passed_to or service in s.passed_to
            ),
        )
        for policy in policies
    ]


class Chains:
    def __init__(
        self,
        details: AuthorizationDetails,
        principals: list[Principal],
        account: str,
        *,
        paths: Collection[tuple[str, ...]],
        admins: Collection[str],
    ) -> None:
        self._passing = [(path, service) for path in paths if (service := passed_to(path))]
        self._admins = admins
        self._principals = {p.arn: p for p in principals}
        self._accounts = {"*", account} | {
            role.arn.split(":role/", 1)[0] + ":root" for role in details.role_detail_list
        }
        self._trusts: dict[str, _Trust] = {}
        # For each role, the services its trust policy lets use it.
        self._services: dict[str, dict[str, tuple[StatementRef, bool]]] = {}
        # Which roles a set of policies may pass. Asked again for each service, and for each member
        # of a group.
        self._passable: dict[tuple[Policy, ...], dict[str, Result]] = {}
        self._steps: dict[str, list[Step]] = {}
        inside = self._accounts | self._principals.keys()
        for role in details.role_detail_list:
            if role.path.startswith(SERVICE_LINKED_PATH):
                continue
            try:
                policy = parse_policy(
                    role.assume_role_policy_document, f"role {role.role_name} trust policy"
                )
            except PolicyError:
                continue  # IAM-009 reports it
            statements = tuple(s for s in policy.statements if covers(s, ASSUME))
            self._services[role.arn] = _services(policy, statements)
            if role.instance_profile_list == []:
                self._services[role.arn].pop(EC2, None)
            # Most roles trust only an AWS service or another account: nobody here can assume them.
            if any(
                s.effect is Effect.ALLOW and any(value in inside for _, value in s.principals)
                for s in statements
            ):
                self._trusts[role.arn] = _Trust(policy, statements)

    def shortest(self, start: str, goals: Collection[str], *, sure: bool) -> dict[str, list[Step]]:
        """The shortest chain from start to each goal it can reach. A chain ends at its first goal.

        With sure, only steps that need nothing checked are followed."""
        found: dict[str, list[Step]] = {}
        seen, frontier = {start}, [(start, list[Step]())]
        while frontier:
            following = []
            for arn, path in frontier:
                for step in self._from(arn):
                    if step.target in seen or (sure and not step.sure):
                        continue
                    seen.add(step.target)
                    chain = [*path, step]
                    if step.target in goals:
                        found[step.target] = chain
                    else:
                        following.append((step.target, chain))
            frontier = following
        return found

    def _from(self, arn: str) -> list[Step]:
        if arn not in self._steps:
            caller = self._principals[arn]
            self._steps[arn] = [
                *self._assumable(caller),
                *self._takeovers(caller),
                *self._passes(caller),
            ]
        return self._steps[arn]

    def _takeovers(self, caller: Principal) -> Iterator[Step]:
        enters = _about(caller.policies, ASSUME)
        for kind, actions in TAKEOVER.items():
            for action in actions:
                asks = _about(caller.policies, action)
                if not asks:
                    continue
                for target in self._principals.values():
                    if target.kind != kind or target.arn == caller.arn:
                        continue
                    own = evaluate(asks, action, target.arn)
                    decisions = {own.decision}
                    if kind == "role":  # a Deny on assuming it still stops the caller
                        decisions.add(evaluate([*enters, GRANTED], ASSUME, target.arn).decision)
                    if decisions <= {Decision.ALLOWED, Decision.NEEDS_REVIEW}:
                        refs = (*own.allowed_by, *own.uncertain)
                        yield Step(action, target.arn, decisions == {Decision.ALLOWED}, refs)

    def _passes(self, caller: Principal) -> Iterator[Step]:
        grants = _about(caller.policies, PASSROLE)
        if not grants:
            return
        for path, service in self._passing:
            starts = _starts(caller, path[1:])
            if not {r.decision for r in starts} <= {Decision.ALLOWED, Decision.NEEDS_REVIEW}:
                continue
            asks = passing(grants, service)
            known = self._passable.setdefault(tuple(asks), {})
            for role, services in self._services.items():
                if role == caller.arn or service not in services:
                    continue
                trust, trusted = services[service]
                if role not in known:
                    known[role] = evaluate(asks, PASSROLE, role)
                results = [known[role], *starts]
                decisions = {r.decision for r in results}
                if not decisions <= {Decision.ALLOWED, Decision.NEEDS_REVIEW}:
                    continue
                sure = trusted and decisions == {Decision.ALLOWED}
                # A stack only creates things with the role. It doesn't hand over its credentials,
                # so what a role short of admin is good for there needs a person to look.
                if service == CLOUDFORMATION and role not in self._admins:
                    sure = False
                refs = [ref for r in results for ref in (*r.allowed_by, *r.uncertain)]
                yield Step(" + ".join(path), role, sure, tuple(dict.fromkeys([*refs, trust])))

    def _assumable(self, caller: Principal) -> Iterator[Step]:
        asks = _about(caller.policies, ASSUME)
        for role, trust in self._trusts.items():
            if role == caller.arn:
                continue
            named: list[tuple[StatementRef, bool]] = []
            account: list[tuple[StatementRef, bool]] = []
            denied = doubted = False
            for s in trust.statements:
                ref = StatementRef(trust.policy.source, s.index, s.sid)
                values = {value for kind, value in s.principals if kind in ("AWS", "*")}
                by_name, by_account = caller.arn in values, bool(values & self._accounts)
                if s.effect is Effect.DENY:
                    if s.not_principal:
                        doubted = doubted or not by_name
                    elif by_name or by_account:
                        denied, doubted = denied or not s.has_condition, doubted or s.has_condition
                elif not s.not_principal and not MFA_KEYS & set(s.condition_keys):
                    if by_name:
                        named.append((ref, not s.has_condition))
                    elif by_account:
                        account.append((ref, not s.has_condition))
            if denied:
                continue
            options: list[Step] = []
            for trusted, policies in (
                (named, [*asks, GRANTED]),
                (account, asks),
            ):
                if not trusted:
                    continue
                own = evaluate(policies, ASSUME, role)
                if own.decision not in (Decision.ALLOWED, Decision.NEEDS_REVIEW):
                    continue
                refs = tuple(
                    r for r in (*own.allowed_by, *own.uncertain) if r.source != GRANTED.source
                )
                certain = own.decision is Decision.ALLOWED and not doubted
                options += [
                    Step(ASSUME, role, sure and certain, (*refs, ref)) for ref, sure in trusted
                ]
            if options:
                yield max(options, key=lambda step: step.sure)


def _starts(caller: Principal, actions: tuple[str, ...]) -> list[Result]:
    _, partition, _, _, account, _ = caller.arn.split(":", 5)
    service = actions[0].split(":", 1)[0]
    results = []
    for kind in dict.fromkeys(STARTS[action] for action in actions):
        anything = f"arn:{partition}:{service}:*:{account}:{kind}*" if kind else "*"
        same = [action for action in actions if STARTS[action] == kind]
        results += evaluate_somewhere(caller.policies, same, anything)
    return results


def _services(
    policy: Policy, statements: tuple[Statement, ...]
) -> dict[str, tuple[StatementRef, bool]]:
    """The services a trust policy lets use the role, and whether that needs nothing checked."""
    found: dict[str, tuple[StatementRef, bool]] = {}
    for s in statements:
        if (
            s.effect is Effect.ALLOW
            and not s.not_principal
            and not MFA_KEYS & set(s.condition_keys)
        ):
            for kind, service in s.principals:
                if kind == "Service" and not found.get(service, (None, False))[1]:
                    ref = StatementRef(policy.source, s.index, s.sid)
                    found[service] = ref, not s.has_condition
    for s in statements:
        if s.effect is not Effect.DENY:
            continue
        for service in list(found):
            listed = bool({("Service", service), ("*", "*")} & set(s.principals))
            if listed == s.not_principal:
                continue
            if s.has_condition or s.not_principal:
                found[service] = found[service][0], False
            else:
                del found[service]
    return found


def _about(policies: list[Policy], action: str) -> list[Policy]:
    """Only the statements about one action: they're asked about every user or role in turn."""
    return [
        replace(policy, statements=about)
        for policy in policies
        if (about := tuple(s for s in policy.statements if covers(s, action)))
    ]
