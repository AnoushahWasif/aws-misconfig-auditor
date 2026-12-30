"""Does a principal's identity policies allow an action on a resource?

Only identity policies are evaluated: SCPs, permission boundaries, session policies and resource
policies aren't, and every report says so. An explicit Deny wins. A statement that applies only
under a Condition or through a policy variable makes the answer "needs review", because the
export has no request to evaluate them against.

Queries are plain strings, not patterns. Asking about "*" asks about the literal value "*", so a
statement covers it when its pattern is all wildcards, or when it's a NotAction or NotResource
statement that doesn't list "*". That over-reports "allows everything" for something like
NotAction iam:*, which is close enough to admin to be worth a finding.
"""

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from enum import Enum

from auditor.patterns import Match, action_matches, resource_matches
from auditor.policy import Effect, Policy, Statement


class Decision(Enum):
    ALLOWED = "allowed"
    # An Allow that may or may not apply, or an Allow that a conditional Deny may cancel.
    NEEDS_REVIEW = "needs review"
    DENIED = "denied"
    NOT_ALLOWED = "not allowed"


@dataclass(frozen=True)
class StatementRef:
    source: str
    index: int
    sid: str | None


@dataclass(frozen=True)
class Result:
    decision: Decision
    allowed_by: tuple[StatementRef, ...]
    denied_by: tuple[StatementRef, ...]
    # Statements that may apply, depending on a condition or variable.
    uncertain: tuple[StatementRef, ...]


def evaluate(policies: Iterable[Policy], action: str, resource: str) -> Result:
    allowed: list[StatementRef] = []
    denied: list[StatementRef] = []
    maybe_allowed: list[StatementRef] = []
    maybe_denied: list[StatementRef] = []
    for policy in policies:
        for statement in policy.statements:
            match = applies(statement, action, resource, variables=policy.variables)
            if match is Match.NO:
                continue
            ref = StatementRef(policy.source, statement.index, statement.sid)
            sure = match is Match.YES
            if statement.effect is Effect.DENY:
                (denied if sure else maybe_denied).append(ref)
            else:
                (allowed if sure else maybe_allowed).append(ref)

    if denied:
        decision = Decision.DENIED
    elif allowed:
        decision = Decision.NEEDS_REVIEW if maybe_denied else Decision.ALLOWED
    elif maybe_allowed:
        decision = Decision.NEEDS_REVIEW
    else:
        decision = Decision.NOT_ALLOWED
    return Result(
        decision=decision,
        allowed_by=tuple(allowed),
        denied_by=tuple(denied),
        uncertain=tuple(maybe_allowed + maybe_denied),
    )


def evaluate_somewhere(
    policies: Iterable[Policy], actions: Collection[str], anything: str
) -> list[Result]:
    """One result per action, on the resource where the policies allow the most of them together.

    ``anything`` is the widest resource the actions work on, such as
    "arn:aws:lambda:*:111122223333:function:*", or "*" for actions that take no other. The other
    resources tried are the parts of it the policies name: a pattern asked about as plain text is
    covered by itself and by anything wider."""
    policies = list(policies)
    tried = [anything]
    if anything != "*":
        tried += [
            part
            for policy in policies
            for s in policy.statements
            if s.effect is Effect.ALLOW
            and not s.not_resource
            and any(covers(s, a) for a in actions)
            for resource in s.resources
            if (part := _within(resource, anything))
        ]
    rank = [Decision.NOT_ALLOWED, Decision.DENIED, Decision.NEEDS_REVIEW, Decision.ALLOWED]
    options = ([evaluate(policies, a, resource) for a in actions] for resource in tried)
    return max(options, key=lambda results: min(rank.index(r.decision) for r in results))


def _within(pattern: str, anything: str) -> str | None:
    """The part of ``anything`` a pattern names. None for "arn:aws:s3:::x/*" and functions."""
    parts, widest = pattern.split(":", 5), anything.split(":", 5)
    if len(parts) < 6:
        return None
    for i in (1, 2, 4):  # partition, service, account
        if not action_matches(parts[i], widest[i]):
            return None
        parts[i] = widest[i]
    kind = widest[5].removesuffix("*")
    start = parts[5].split("*", 1)[0].split("?", 1)[0]
    if not start.startswith(kind):
        if not kind.startswith(start):
            return None
        parts[5] = widest[5]
    return ":".join(parts)


def covers(statement: Statement, action: str) -> bool:
    """Is the statement about this action, whatever its resource and effect?"""
    listed = any(action_matches(pattern, action) for pattern in statement.actions)
    return listed != statement.not_action


def applies(statement: Statement, action: str, resource: str, *, variables: bool) -> Match:
    if not covers(statement, action):
        return Match.NO

    match = _resource_match(statement, resource, variables=variables)
    if match is Match.YES and statement.has_condition:
        return Match.UNCERTAIN
    return match


def _resource_match(statement: Statement, resource: str, *, variables: bool) -> Match:
    if not statement.resources:
        # Trust policies have no Resource: the statement is about the role it's attached to.
        return Match.YES
    results = {resource_matches(p, resource, variables=variables) for p in statement.resources}
    if Match.YES in results:
        listed = Match.YES
    elif Match.UNCERTAIN in results:
        listed = Match.UNCERTAIN
    else:
        listed = Match.NO
    if not statement.not_resource:
        return listed
    # NotResource covers what isn't listed. If the listing is uncertain, so is the inverse.
    return {Match.YES: Match.NO, Match.NO: Match.YES, Match.UNCERTAIN: Match.UNCERTAIN}[listed]
