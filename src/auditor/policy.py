"""IAM policy documents, parsed into statements the engine can evaluate.

Error messages name the statement and the problem but never repeat policy text: anyone who can
write a policy in the account chooses that text.
"""

from dataclasses import dataclass
from enum import Enum

VERSIONS = {"2012-10-17", "2008-10-17"}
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

    condition = item.get("Condition")
    if condition is not None and not isinstance(condition, dict):
        raise PolicyError(f"{where}: Condition isn't an object")

    return Statement(
        index=index,
        sid=sid,
        effect=Effect(effect),
        actions=actions,
        not_action=not_action,
        resources=resources,
        not_resource=not_resource,
        has_condition=bool(condition),
    )


def _strings(value: object, where: str) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    # An empty list would turn NotAction or NotResource into "everything".
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{where}: an action or resource isn't a string or a non-empty list")
    if not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where}: an action or resource list holds something other than text")
    return tuple(value)
