"""IAM policy documents, parsed into statements the engine can evaluate.

Error messages name the statement and the problem but never repeat policy text: anyone who can
write a policy in the account chooses that text.
"""

from dataclasses import dataclass
from enum import Enum

VERSIONS = {"2012-10-17", "2008-10-17"}
PRINCIPAL_TYPES = {"AWS", "Service", "Federated", "CanonicalUser"}
_STATEMENT_KEYS = {
    "Sid",
    "Effect",
    "Principal",
    "NotPrincipal",
    "Action",
    "NotAction",
    "Resource",
    "NotResource",
    "Condition",
}


class PolicyError(ValueError):
    pass


class Effect(Enum):
    ALLOW = "Allow"
    DENY = "Deny"


@dataclass(frozen=True)
class Statement:
    index: int
    sid: str | None
    effect: Effect
    actions: tuple[str, ...]
    # True for NotAction: the statement covers every action except these.
    not_action: bool
    # Empty when the statement has neither Resource nor NotResource, as in a trust policy.
    resources: tuple[str, ...]
    not_resource: bool
    has_condition: bool
    # Condition keys in lower case (IAM ignores their case), such as "aws:sourceaccount".
    condition_keys: tuple[str, ...] = ()
    # The services iam:PassedToService names, when that is the whole condition. It's how AWS says to
    # limit iam:PassRole, and knowing the service is enough to answer it.
    passed_to: tuple[str, ...] = ()
    # (type, value) pairs such as ("AWS", "123456789012") or ("Service", "ec2.amazonaws.com").
    # A bare "Principal": "*" is ("*", "*"). Empty for identity policies.
    principals: tuple[tuple[str, str], ...] = ()
    not_principal: bool = False


@dataclass(frozen=True)
class Policy:
    # Where the policy came from, such as "user alice, inline policy admin". Set by the caller.
    source: str
    version: str | None
    statements: tuple[Statement, ...]

    @property
    def variables(self) -> bool:
        """Only 2012-10-17 policies have ${...} variables. A missing Version means 2008."""
        return self.version == "2012-10-17"


def parse_policy(document: object, source: str) -> Policy:
    if not isinstance(document, dict):
        raise PolicyError("the policy isn't a JSON object")
    version = document.get("Version")
    if version is not None and version not in VERSIONS:
        raise PolicyError("Version isn't 2012-10-17 or 2008-10-17")
    if "Statement" not in document:
        raise PolicyError("the policy has no Statement")
    raw = document["Statement"]
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raise PolicyError("Statement isn't an object or a list")
    statements = tuple(_parse_statement(item, index) for index, item in enumerate(raw, start=1))
    return Policy(source=source, version=version, statements=statements)


def _parse_statement(item: object, index: int) -> Statement:
    where = f"statement {index}"
    if not isinstance(item, dict):
        raise PolicyError(f"{where} isn't an object")
    if not set(item) <= _STATEMENT_KEYS:
        raise PolicyError(f"{where} has a key IAM doesn't allow")

    sid = item.get("Sid")
    if sid is not None and not isinstance(sid, str):
        raise PolicyError(f"{where}: Sid isn't a string")

    effect = item.get("Effect")
    if effect not in ("Allow", "Deny"):
        raise PolicyError(f"{where}: Effect isn't Allow or Deny")

    if ("Action" in item) == ("NotAction" in item):
        raise PolicyError(f"{where} needs exactly one of Action and NotAction")
    not_action = "NotAction" in item
    actions = _strings(item["NotAction" if not_action else "Action"], where)

    if "Resource" in item and "NotResource" in item:
        raise PolicyError(f"{where} has both Resource and NotResource")
    not_resource = "NotResource" in item
    resources: tuple[str, ...] = ()
    if "Resource" in item or not_resource:
        resources = _strings(item["NotResource" if not_resource else "Resource"], where)

    if "Principal" in item and "NotPrincipal" in item:
        raise PolicyError(f"{where} has both Principal and NotPrincipal")
    not_principal = "NotPrincipal" in item
    principals: tuple[tuple[str, str], ...] = ()
    if "Principal" in item or not_principal:
        principals = _principals(item["NotPrincipal" if not_principal else "Principal"], where)

    condition = item.get("Condition")
    if condition is not None and not isinstance(condition, dict):
        raise PolicyError(f"{where}: Condition isn't an object")
    condition_keys: list[str] = []
    for block in (condition or {}).values():
        if not isinstance(block, dict):
            raise PolicyError(f"{where}: a Condition operator isn't followed by an object")
        condition_keys.extend(key.lower() for key in block)

    return Statement(
        index=index,
        sid=sid,
        effect=Effect(effect),
        actions=actions,
        not_action=not_action,
        resources=resources,
        not_resource=not_resource,
        has_condition=bool(condition),
        condition_keys=tuple(condition_keys),
        passed_to=_passed_to(condition or {}),
        principals=principals,
        not_principal=not_principal,
    )


def _passed_to(condition: dict[str, dict[str, object]]) -> tuple[str, ...]:
    if len(condition) != 1:
        return ()
    [(operator, block)] = condition.items()
    if operator not in ("StringEquals", "StringLike") or len(block) != 1:
        return ()
    [(key, value)] = block.items()
    values = value if isinstance(value, list) else [value]
    names = tuple(v for v in values if isinstance(v, str) and not set(v) & set("*?$"))
    # A wildcard or anything odd leaves it an ordinary condition, which needs review.
    return names if key.lower() == "iam:passedtoservice" and len(names) == len(values) else ()


def _principals(value: object, where: str) -> tuple[tuple[str, str], ...]:
    if value == "*":
        return (("*", "*"),)
    if not isinstance(value, dict) or not value:
        raise PolicyError(f'{where}: Principal isn\'t "*" or a non-empty object')
    if not set(value) <= PRINCIPAL_TYPES:
        raise PolicyError(f"{where}: Principal has a type IAM doesn't allow")
    return tuple(
        (kind, entry)
        for kind, raw in value.items()
        for entry in _strings(raw, where, "a principal")
    )


def _strings(value: object, where: str, what: str = "an action or resource") -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    # An empty list would turn NotAction or NotResource into "everything".
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{where}: {what} isn't a string or a non-empty list")
    if not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where}: {what} list holds something other than text")
    return tuple(value)
