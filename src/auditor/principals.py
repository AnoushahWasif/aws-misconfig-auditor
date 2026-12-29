"""Every user's and role's identity policies, parsed and ready for the engine.

A user's policies include those of each group it's in. Anything that can't be read becomes a
problem on that principal, so the rules can say what they couldn't check.
"""

import re
from dataclasses import dataclass, field, replace
from typing import Literal

from auditor.models import AttachedPolicy, AuthorizationDetails, InlinePolicy, ManagedPolicy
from auditor.policy import Policy, PolicyError, parse_policy

# Roles AWS creates for its own services. Their policies can't be changed, so findings on them
# would be noise nobody can act on.
SERVICE_LINKED_PATH = "/aws-service-role/"
USERNAME = re.compile(r"\$\{aws:username\}", re.IGNORECASE)


@dataclass(frozen=True)
class Problem:
    # Which policy or group couldn't be read. Finding ids use this, not the text: the text can
    # carry a parser message that changes between versions.
    where: str
    text: str


@dataclass(frozen=True)
class Principal:
    kind: Literal["user", "role"]
    name: str
    arn: str
    policies: list[Policy] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)
    # ARNs of the groups it's in, and of the managed policies it gets directly or through them.
    groups: list[str] = field(default_factory=list)
    managed: list[str] = field(default_factory=list)


def principals(details: AuthorizationDetails) -> list[Principal]:
    managed = _Managed(details.policies)
    groups = {group.group_name: group for group in details.group_detail_list}
    result = []
    for user in details.user_detail_list:
        p = Principal("user", user.user_name, user.arn)
        owner = f"user {user.user_name}"
        _add(p, owner, user.user_policy_list, user.attached_managed_policies, managed)
        for name in user.group_list:
            group = groups.get(name)
            if group is None:
                p.problems.append(Problem(f"group {name}", f"group {name} isn't in the export"))
            else:
                p.groups.append(group.arn)
                owner = f"group {group.group_name}"
                _add(p, owner, group.group_policy_list, group.attached_managed_policies, managed)
        p.policies[:] = [_with_username(policy, user.user_name) for policy in p.policies]
        result.append(p)
    for role in details.role_detail_list:
        if role.path.startswith(SERVICE_LINKED_PATH):
            continue
        p = Principal("role", role.role_name, role.arn)
        owner = f"role {role.role_name}"
        _add(p, owner, role.role_policy_list, role.attached_managed_policies, managed)
        result.append(p)
    return result


def _add(
    p: Principal,
    owner: str,
    inline: list[InlinePolicy],
    attached: list[AttachedPolicy],
    managed: "_Managed",
) -> None:
    for item in inline:
        source = f"{owner}, inline policy {item.policy_name}"
        try:
            p.policies.append(parse_policy(item.policy_document, source))
        except PolicyError as e:
            p.problems.append(Problem(source, f"{source}: {e}"))
    for link in attached:
        p.managed.append(link.policy_arn)
        policy = managed.get(link.policy_arn, owner)
        if isinstance(policy, str):
            p.problems.append(Problem(f"{owner}, managed policy {link.policy_arn}", policy))
        else:
            p.policies.append(policy)


def _with_username(policy: Policy, name: str) -> Policy:
    """The one policy variable an export can answer. Without it, the common policy that lets users
    manage their own keys would look as if it might reach everyone's."""
    if not policy.variables:
        return policy
    return replace(
        policy,
        statements=tuple(
            replace(s, resources=tuple(USERNAME.sub(lambda _: name, r) for r in s.resources))
            for s in policy.statements
        ),
    )


class _Managed:
    """Managed policies by ARN, parsed once however many principals use them."""

    def __init__(self, policies: list[ManagedPolicy]) -> None:
        self._raw = {policy.arn: policy for policy in policies}
        self._parsed: dict[str, Policy | str] = {}

    def get(self, arn: str, owner: str) -> Policy | str:
        if arn not in self._parsed:
            self._parsed[arn] = self._parse(arn)
        result = self._parsed[arn]
        if isinstance(result, str):
            return f"{owner}: {result}"
        # Same statements, but the source names who it's attached to.
        return Policy(f"{owner}, managed policy {arn}", result.version, result.statements)

    def _parse(self, arn: str) -> Policy | str:
        raw = self._raw.get(arn)
        if raw is None:
            return f"managed policy {arn} isn't in the export"
        default = [v for v in raw.policy_version_list if v.version_id == raw.default_version_id]
        if not default:
            return f"managed policy {arn} has no default version in the export"
        try:
            return parse_policy(default[0].document, arn)
        except PolicyError as e:
            return f"managed policy {arn}: {e}"
