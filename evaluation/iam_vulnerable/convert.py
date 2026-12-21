"""Turn BishopFox iam-vulnerable's Terraform into an auditor export, plus labels.

    uv run --no-project --with python-hcl2==8.2.0 python evaluation/iam_vulnerable/convert.py \
        path/to/iam-vulnerable evaluation/iam_vulnerable COMMIT

Only the constructs those files use are understood. Anything else stops the conversion, so a case
can't be turned into the wrong policy without anyone noticing.
"""

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import hcl2

ACCOUNT = "111111111111"
# What the lab's roles trust when no ARN is configured: the principal that ran Terraform, in the
# same account. A same-account principal is not an IAM-009 finding.
RUNNER = f"arn:aws:iam::{ACCOUNT}:user/terraform-runner"
FOLDERS = ["modules/free-resources/privesc-paths", "modules/free-resources/tool-testing"]
# High-privilege principals the paths escalate into. Not cases, but a finding on them is right.
TARGETS = ("sre.tf", "service-linked-role-common.tf")


class Unsupported(Exception):
    pass


def unquote(value: Any) -> Any:
    if isinstance(value, str) and len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


class Lab:
    def __init__(self) -> None:
        self.policies: dict[str, dict[str, Any]] = {}  # terraform name -> {name, doc}
        self.documents: dict[str, Any] = {}  # data.aws_iam_policy_document
        self.users: dict[str, dict[str, Any]] = {}
        self.roles: dict[str, dict[str, Any]] = {}
        self.groups: dict[str, dict[str, Any]] = {}
        self.attachments: list[tuple[str, str, str]] = []  # kind, principal ref, policy ref
        self.memberships: list[tuple[str, list[str]]] = []  # group ref, user refs
        # Attachments of AWS managed policies: the lab doesn't include their text, so they are
        # left out and listed rather than guessed.
        self.skipped: list[str] = []

    # References look like aws_iam_user.<tf name>.name or var.aws_assume_role_arn.
    def resolve(self, ref: str) -> str:
        parts = ref.split(".")
        if ref in ("var.aws_assume_role_arn",):
            return RUNNER
        if ref == "var.aws_root_user":
            return f"arn:aws:iam::{ACCOUNT}:root"
        kind, name, attr = parts[0], parts[1], parts[-1]
        table = {
            "aws_iam_user": self.users,
            "aws_iam_role": self.roles,
            "aws_iam_group": self.groups,
            "aws_iam_policy": self.policies,
        }.get(kind)
        if table is None or name not in table:
            raise Unsupported(f"reference {ref}")
        item = table[name]
        if attr == "name":
            return str(item["name"])
        if attr == "arn":
            return str(item["arn"])
        raise Unsupported(f"reference {ref}")

    def value(self, raw: Any) -> Any:
        """A Terraform attribute value as plain data."""
        if isinstance(raw, list):
            return [self.value(item) for item in raw]
        if not isinstance(raw, str):
            return raw
        if raw.startswith('"'):
            return unquote(raw)
        match = re.fullmatch(r"\$\{(.*)\}", raw, re.S)
        if not match:
            raise Unsupported(f"value {raw[:60]}")
        inner = match[1].strip()
        if inner.startswith("jsonencode(") and inner.endswith(")"):
            return HclLiteral(inner[len("jsonencode(") : -1], self).parse()
        if inner.startswith("data.aws_iam_policy_document.") and inner.endswith(".json"):
            name = inner.split(".")[2]
            if name not in self.documents:
                raise Unsupported(f"document {name}")
            return self.documents[name]
        return self.resolve(inner)


class HclLiteral:
    """Parses the object literal inside jsonencode(...)."""

    TOKEN = re.compile(r'\s*(?:(\{|\}|\[|\]|=|:|,)|("(?:[^"\\]|\\.)*")|([A-Za-z_][\w.\-]*))')

    def __init__(self, text: str, lab: Lab) -> None:
        self.tokens: list[tuple[str, str]] = []
        pos = 0
        text = text.strip()
        while pos < len(text):
            match = self.TOKEN.match(text, pos)
            if not match or match.end() == pos:
                raise Unsupported(f"literal near {text[pos : pos + 40]!r}")
            if match[1]:
                self.tokens.append(("punct", match[1]))
            elif match[2]:
                self.tokens.append(("string", json.loads(match[2])))
            else:
                self.tokens.append(("name", match[3]))
            pos = match.end()
            while pos < len(text) and text[pos].isspace():
                pos += 1
        self.i = 0
        self.lab = lab

    def next(self) -> tuple[str, str]:
        token = self.tokens[self.i]
        self.i += 1
        return token

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def parse(self) -> Any:
        result = self.parse_value()
        if self.peek() is not None:
            raise Unsupported("trailing tokens in literal")
        return result

    def parse_value(self) -> Any:
        kind, text = self.next()
        if (kind, text) == ("punct", "{"):
            obj: dict[str, Any] = {}
            while self.peek() != ("punct", "}"):
                key_kind, key = self.next()
                if key_kind not in ("name", "string"):
                    raise Unsupported(f"key {key}")
                if self.next()[1] not in ("=", ":"):
                    raise Unsupported("expected = in object")
                obj[key] = self.parse_value()
                if self.peek() == ("punct", ","):
                    self.next()
            self.next()
            return obj
        if (kind, text) == ("punct", "["):
            items = []
            while self.peek() != ("punct", "]"):
                items.append(self.parse_value())
                if self.peek() == ("punct", ","):
                    self.next()
            self.next()
            return items
        if kind == "string":
            return text
        if kind == "name" and text in ("true", "false"):
            return text == "true"
        if kind == "name" and "." in text:
            return self.lab.resolve(text)
        raise Unsupported(f"token {text}")


def document(lab: Lab, blocks: list[dict[str, Any]]) -> dict[str, Any]:
    """data "aws_iam_policy_document" as a policy document."""
    statements = []
    for block in blocks:
        statement: dict[str, Any] = {"Effect": unquote(block.get("effect", '"Allow"'))}
        for key, field in (
            ("actions", "Action"),
            ("not_actions", "NotAction"),
            ("resources", "Resource"),
            ("not_resources", "NotResource"),
        ):
            if key in block:
                statement[field] = lab.value(block[key])
        for condition in block.get("condition", []):
            test, variable = unquote(condition["test"]), unquote(condition["variable"])
            statement.setdefault("Condition", {}).setdefault(test, {})[variable] = lab.value(
                condition["values"]
            )
        unknown = set(block) - {
            "effect", "actions", "not_actions", "resources", "not_resources", "condition",
            "__is_block__",
        }  # fmt: skip
        if unknown:
            raise Unsupported(f"policy document keys {sorted(unknown)}")
        statements.append(statement)
    return {"Version": "2012-10-17", "Statement": statements}


def load(root: Path) -> Lab:
    lab = Lab()
    files = sorted(path for folder in FOLDERS for path in (root / folder).glob("*.tf"))
    parsed = []
    for path in files:
        with path.open(encoding="utf-8") as f:
            parsed.append((path.name, hcl2.load(f)))
    # Names first, so references resolve in any order.
    for filename, tree in parsed:
        for block in tree.get("resource", []):
            for kind, items in block.items():
                kind = unquote(kind)
                for tf_name, body in items.items():
                    tf_name = unquote(tf_name)
                    name = unquote(body.get("name"))
                    if kind == "aws_iam_user":
                        arn = f"arn:aws:iam::{ACCOUNT}:user/{name}"
                        lab.users[tf_name] = {"name": name, "arn": arn, "file": filename}
                    elif kind == "aws_iam_role":
                        arn = f"arn:aws:iam::{ACCOUNT}:role/{name}"
                        lab.roles[tf_name] = {"name": name, "arn": arn, "file": filename}
                    elif kind == "aws_iam_group":
                        arn = f"arn:aws:iam::{ACCOUNT}:group/{name}"
                        lab.groups[tf_name] = {"name": name, "arn": arn, "file": filename}
                    elif kind == "aws_iam_policy":
                        arn = f"arn:aws:iam::{ACCOUNT}:policy/{name}"
                        lab.policies[tf_name] = {"name": name, "arn": arn, "body": body}
    for _, tree in parsed:
        for block in tree.get("data", []):
            for kind, items in block.items():
                if unquote(kind) == "aws_iam_policy":
                    continue  # a lookup of an AWS managed policy by ARN; see skipped
                if unquote(kind) != "aws_iam_policy_document":
                    raise Unsupported(f"data {kind}")
                for tf_name, body in items.items():
                    lab.documents[unquote(tf_name)] = document(lab, body["statement"])
    for _, tree in parsed:
        for block in tree.get("resource", []):
            for kind, items in block.items():
                kind = unquote(kind)
                for tf_name, body in items.items():
                    tf_name = unquote(tf_name)
                    if kind == "aws_iam_policy":
                        lab.policies[tf_name]["doc"] = lab.value(body["policy"])
                    elif kind == "aws_iam_role":
                        lab.roles[tf_name]["trust"] = lab.value(body["assume_role_policy"])
                    elif kind in (
                        "aws_iam_user_policy_attachment",
                        "aws_iam_role_policy_attachment",
                    ):
                        who = "user" if "user" in kind else "role"
                        principal, arn = lab.value(body[who]), lab.value(body["policy_arn"])
                        if arn.startswith("arn:aws:iam::aws:policy/"):
                            lab.skipped.append(f"{who} {principal}: {arn}")
                        else:
                            lab.attachments.append((who, principal, arn))
                    elif kind == "aws_iam_group_policy_attachment":
                        lab.attachments.append(
                            ("group", lab.value(body["group"]), lab.value(body["policy_arn"]))
                        )
                    elif kind == "aws_iam_group_membership":
                        lab.memberships.append((lab.value(body["group"]), lab.value(body["users"])))
                    elif kind in ("aws_iam_access_key", "aws_iam_instance_profile"):
                        pass  # no effect on what a principal is allowed to do
                    elif kind not in ("aws_iam_user", "aws_iam_group"):
                        raise Unsupported(f"resource {kind}")
    return lab


def export(lab: Lab) -> dict[str, Any]:
    by_arn = {p["arn"]: p for p in lab.policies.values()}

    def attached(kind: str, name: str) -> list[dict[str, str]]:
        return [
            {"PolicyName": by_arn[arn]["name"], "PolicyArn": arn}
            for who, principal, arn in lab.attachments
            if who == kind and principal == name
        ]

    groups_of: dict[str, list[str]] = {}
    for group, users in lab.memberships:
        for user in users:
            groups_of.setdefault(user, []).append(group)
    created = "2026-01-01T00:00:00+00:00"
    return {
        "UserDetailList": [
            {
                "UserName": u["name"],
                "UserId": f"AIDA{i:016d}",
                "Arn": u["arn"],
                "CreateDate": created,
                "GroupList": groups_of.get(u["name"], []),
                "AttachedManagedPolicies": attached("user", u["name"]),
            }
            for i, u in enumerate(lab.users.values())
        ],
        "GroupDetailList": [
            {
                "GroupName": g["name"],
                "GroupId": f"AGPA{i:016d}",
                "Arn": g["arn"],
                "AttachedManagedPolicies": attached("group", g["name"]),
            }
            for i, g in enumerate(lab.groups.values())
        ],
        "RoleDetailList": [
            {
                "RoleName": r["name"],
                "RoleId": f"AROA{i:016d}",
                "Arn": r["arn"],
                "AssumeRolePolicyDocument": r["trust"],
                "AttachedManagedPolicies": attached("role", r["name"]),
            }
            for i, r in enumerate(lab.roles.values())
        ],
        "Policies": [
            {
                "PolicyName": p["name"],
                "Arn": p["arn"],
                "DefaultVersionId": "v1",
                "AttachmentCount": sum(arn == p["arn"] for *_, arn in lab.attachments),
                "PolicyVersionList": [
                    {"VersionId": "v1", "IsDefaultVersion": True, "Document": p["doc"]}
                ],
            }
            for p in lab.policies.values()
        ],
    }


def labels(lab: Lab) -> list[dict[str, str]]:
    """One label per user and role, from the upstream file name and README."""
    out = []
    for kind, table in (("user", lab.users), ("role", lab.roles)):
        for item in table.values():
            filename = item["file"]
            if filename.startswith(("privesc", "fn")) and filename not in TARGETS:
                expected = "escalation"
            elif filename.startswith("fp"):
                expected = "none"
            elif filename in TARGETS:
                expected = "target"
            else:
                raise Unsupported(f"no label for {filename}")
            if filename == "privesc-permissive-role-trust.tf":
                expected = "trust"
            out.append({"arn": item["arn"], "kind": kind, "file": filename, "expected": expected})
    return sorted(out, key=lambda label: label["arn"])


def write(lab: Lab, out: Path, source_commit: str) -> None:
    export_dir = out / "export"
    (export_dir / "iam").mkdir(parents=True, exist_ok=True)
    details = json.dumps(export(lab), indent=2) + "\n"
    (export_dir / "iam" / "authorization_details.json").write_bytes(details.encode())
    manifest = {
        "format": 1,
        "account_id": ACCOUNT,
        "partition": "aws",
        "regions": ["us-east-1"],
        "collected_at": "2026-12-21T00:00:00Z",
        "tool_version": "eval",
        "files": {"iam/authorization_details.json": hashlib.sha256(details.encode()).hexdigest()},
    }
    (export_dir / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
    data = {
        "source": "BishopFox/iam-vulnerable",
        "commit": source_commit,
        "skipped": lab.skipped,
        "labels": labels(lab),
    }
    (out / "labels.json").write_bytes((json.dumps(data, indent=2) + "\n").encode())


if __name__ == "__main__":
    source, out, commit = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
    write(load(source), out, commit)
