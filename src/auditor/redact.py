"""Replace account ids, names and addresses in report text with stable placeholders.

For reports that will be read outside the team, such as SARIF uploaded to a public repository's
code scanning (threat model I3). Everything is replaced in one regex pass, so a placeholder is
never itself redacted.
"""

import re
from collections.abc import Iterable, Mapping

from auditor.loader import Export

# Characters IAM allows in names. A name only matches when it isn't touching one of them, so a
# user called "ci" doesn't change "circle", "ci-deploy" or "ci@corp.com". A "." or "," right
# after a name ends it unless another name character follows: "so does ci-deploy." is redacted.
_NAME_CHAR = r"[\w+=,.@-]"
_NAME_END = r"(?![\w+=@-]|[.,][\w+=,.@-])"
WORLD = frozenset({"0.0.0.0/0", "::/0"})

_PATTERNS = {
    "account": r"(?<!\d)\d{12}(?!\d)",
    # Access key ids are 20 characters, user and role ids 21.
    "key": r"\b(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|AIPA)[A-Z0-9]{16,17}\b",
    "email": r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
    "ip": r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d.])",
    # Only with a prefix length: bare IPv6 text is too easy to confuse with times and ARNs.
    "ipv6": r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*/\d{1,3}(?![\d])",
}


def names(export: Export) -> dict[str, list[str]]:
    """Every name in the export that says something about the account, by kind."""
    found: dict[str, set[str]] = {
        kind: set() for kind in ("user", "group", "role", "policy", "bucket", "trail", "sg")
    }
    details = export.authorization_details
    if details is not None:
        for user in details.user_detail_list:
            found["user"].add(user.user_name)
            found["policy"].update(p.policy_name for p in user.user_policy_list)
        for group in details.group_detail_list:
            found["group"].add(group.group_name)
            found["policy"].update(p.policy_name for p in group.group_policy_list)
        for role in details.role_detail_list:
            found["role"].add(role.role_name)
            found["policy"].update(p.policy_name for p in role.role_policy_list)
        for policy in details.policies:
            # AWS-managed policies (arn:aws:iam::aws:policy/...) are public names.
            if policy.arn.split(":")[4:5] != ["aws"]:
                found["policy"].add(policy.policy_name or policy.arn.rsplit("/", 1)[-1])
    for row in export.credential_report or []:
        if not row.is_root:
            found["user"].add(row.user)
    if export.buckets is not None:
        found["bucket"].update(b.name for b in export.buckets.buckets)
    if export.trails is not None:
        for trail in export.trails.trails:
            found["trail"].add(trail.name)
            if trail.s3_bucket_name:
                found["bucket"].add(trail.s3_bucket_name)
    for groups in export.security_groups.values():
        found["sg"].update(g.group_name for g in groups.security_groups)
    return {kind: sorted(n for n in values if n) for kind, values in found.items()}


class Redactor:
    def __init__(self, names: Mapping[str, Iterable[str]], account_id: str | None = None):
        self._placeholders: dict[str, str] = {}
        self._counts: dict[str, int] = {}
        if account_id is not None:
            self._placeholder("account", account_id)
        for kind, values in names.items():
            for name in values:
                if name not in self._placeholders:
                    self._placeholder(kind, name)
        named = sorted(
            (n for n, p in self._placeholders.items() if not p.startswith("redacted-account-")),
            key=len,
            reverse=True,  # longest first, so "ci-deploy" wins over "ci"
        )
        parts = [f"(?P<{kind}>{pattern})" for kind, pattern in _PATTERNS.items()]
        if named:
            alternatives = "|".join(re.escape(n) for n in named)
            parts.insert(0, f"(?P<name>(?<!{_NAME_CHAR})(?:{alternatives}){_NAME_END})")
        self._pattern = re.compile("|".join(parts))

    @classmethod
    def from_export(cls, export: Export) -> "Redactor":
        return cls(names(export), export.manifest.account_id)

    def _placeholder(self, kind: str, value: str) -> str:
        if value not in self._placeholders:
            self._counts[kind] = self._counts.get(kind, 0) + 1
            self._placeholders[value] = f"redacted-{kind}-{self._counts[kind]}"
        return self._placeholders[value]

    def _replace(self, match: re.Match[str]) -> str:
        value, kind = match.group(0), match.lastgroup or "name"
        if kind == "name":
            return self._placeholders[value]
        if value in WORLD:
            return value
        return self._placeholder(kind, value)

    def __call__(self, text: str) -> str:
        return self._pattern.sub(self._replace, text)
