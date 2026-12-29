"""Which users and roles can a user or role become, directly or through others?

It can assume a role, make itself a key or password for a user, or rewrite a role's trust policy.

Inside one account, a trust policy that names a user or role by ARN is enough on its own. One that
names the account leaves the choice to the caller's own policies. An explicit Deny in either wins.

A trust statement that asks for MFA isn't followed: an admin role behind MFA is the setup IAM-006
recommends, not a way around it. Principals in other accounts are IAM-009's job.
"""

from collections.abc import Collection, Iterator
from dataclasses import dataclass, replace

from auditor.engine import Decision, StatementRef, covers, evaluate
from auditor.models import AuthorizationDetails
from auditor.policy import Effect, Policy, PolicyError, Statement, parse_policy
from auditor.principals import SERVICE_LINKED_PATH, Principal

ASSUME = "sts:AssumeRole"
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


class Chains:
    def __init__(
        self, details: AuthorizationDetails, principals: list[Principal], account: str
    ) -> None:
        self._principals = {p.arn: p for p in principals}
        self._accounts = {"*", account} | {
            role.arn.split(":role/", 1)[0] + ":root" for role in details.role_detail_list
        }
        self._trusts: dict[str, _Trust] = {}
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
            self._steps[arn] = [*self._assumable(caller), *self._takeovers(caller)]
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


def _about(policies: list[Policy], action: str) -> list[Policy]:
    """Only the statements about one action: they're asked about every user or role in turn."""
    return [
        replace(policy, statements=about)
        for policy in policies
        if (about := tuple(s for s in policy.statements if covers(s, action)))
    ]
