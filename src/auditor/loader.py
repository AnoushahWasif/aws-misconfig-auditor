"""Read an export folder into typed models, treating every file as untrusted.

A bad manifest stops the scan. Any other bad or missing file becomes a gap and the scan goes on,
so the report can say what wasn't checked.
"""

import csv
import hashlib
import io
import json
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from auditor.models import (
    AccountPublicAccessBlock,
    AccountSummary,
    AuthorizationDetails,
    Buckets,
    CredentialReportRow,
    Manifest,
    SecurityGroups,
    Trails,
)

MANIFEST = "manifest.json"
ACCOUNT_SUMMARY = "iam/account_summary.json"
AUTHORIZATION_DETAILS = "iam/authorization_details.json"
CREDENTIAL_REPORT = "iam/credential_report.csv"
ACCOUNT_PUBLIC_ACCESS_BLOCK = "s3/account_public_access_block.json"
BUCKETS = "s3/buckets.json"
TRAILS = "cloudtrail/trails.json"


def security_groups_file(region: str) -> str:
    return f"ec2/{region}/security_groups.json"


@dataclass(frozen=True)
class Limits:
    max_file_bytes: int = 64 * 1024 * 1024
    max_manifest_bytes: int = 1024 * 1024
    max_depth: int = 32
    max_items: int = 50_000
    max_csv_rows: int = 10_000


class ExportError(Exception):
    """The export can't be scanned at all."""


class BadFile(Exception):
    """One file can't be used. Becomes a gap."""


@dataclass(frozen=True)
class Gap:
    file: str
    reason: str


@dataclass(frozen=True)
class Export:
    root: Path
    manifest: Manifest
    account_summary: AccountSummary | None
    authorization_details: AuthorizationDetails | None
    credential_report: list[CredentialReportRow] | None
    account_public_access_block: AccountPublicAccessBlock | None
    buckets: Buckets | None
    trails: Trails | None
    security_groups: dict[str, SecurityGroups] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)


def load_export(root: Path, limits: Limits | None = None) -> Export:
    limits = limits or Limits()
    manifest = _load_manifest(root, limits)
    gaps: list[Gap] = []

    def load[M: BaseModel](rel: str, parse: Callable[[bytes], M]) -> M | None:
        try:
            data = _read(root / rel, limits.max_file_bytes)
        except FileNotFoundError:
            error = manifest.errors.get(rel)
            gaps.append(Gap(rel, f"not collected ({error})" if error else "not collected"))
            return None
        except BadFile as e:
            gaps.append(Gap(rel, str(e)))
            return None
        expected = manifest.files.get(rel)
        if expected is None:
            gaps.append(Gap(rel, "not listed in the manifest"))
            return None
        if hashlib.sha256(data).hexdigest() != expected:
            gaps.append(Gap(rel, "changed since it was collected (SHA-256 doesn't match)"))
            return None
        try:
            return parse(data)
        except BadFile as e:
            gaps.append(Gap(rel, str(e)))
            return None

    def json_file[M: BaseModel](model: type[M]) -> Callable[[bytes], M]:
        def parse(data: bytes) -> M:
            return _validate(model, parse_json(data, limits))

        return parse

    def csv_file(data: bytes) -> _CredentialReport:
        return _CredentialReport(rows=_parse_csv(data, limits))

    account_summary = load(ACCOUNT_SUMMARY, json_file(AccountSummary))
    authorization_details = load(AUTHORIZATION_DETAILS, json_file(AuthorizationDetails))
    report = load(CREDENTIAL_REPORT, csv_file)
    account_block = load(ACCOUNT_PUBLIC_ACCESS_BLOCK, json_file(AccountPublicAccessBlock))
    buckets = load(BUCKETS, json_file(Buckets))
    trails = load(TRAILS, json_file(Trails))
    security_groups: dict[str, SecurityGroups] = {}
    for region in manifest.regions:
        groups = load(security_groups_file(region), json_file(SecurityGroups))
        if groups is not None:
            security_groups[region] = groups

    return Export(
        root=root,
        manifest=manifest,
        account_summary=account_summary,
        authorization_details=authorization_details,
        credential_report=report.rows if report is not None else None,
        account_public_access_block=account_block,
        buckets=buckets,
        trails=trails,
        security_groups=security_groups,
        gaps=gaps,
    )


class _CredentialReport(BaseModel):
    rows: list[CredentialReportRow]


def _load_manifest(root: Path, limits: Limits) -> Manifest:
    try:
        data = _read(root / MANIFEST, limits.max_manifest_bytes)
        return _validate(Manifest, parse_json(data, limits))
    except FileNotFoundError:
        raise ExportError(f"{MANIFEST} not found: this isn't an export folder") from None
    except BadFile as e:
        raise ExportError(f"{MANIFEST}: {e}") from None


def _read(path: Path, max_bytes: int) -> bytes:
    # lstat first: a symlink could point anywhere, and a FIFO or device would block or never end.
    try:
        mode = path.lstat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        # Linux raises NotADirectoryError when a parent is a file; Windows says not found.
        raise FileNotFoundError(path) from None
    except OSError as e:
        raise BadFile(f"can't be read ({e.strerror})") from None
    if stat.S_ISLNK(mode):
        raise BadFile("is a symlink")
    if not stat.S_ISREG(mode):
        raise BadFile("isn't a regular file")
    try:
        with path.open("rb") as f:
            # Checked again on the open file, in case it was swapped after the lstat.
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise BadFile("isn't a regular file")
            data = f.read(max_bytes + 1)
    except OSError as e:
        raise BadFile(f"can't be read ({e.strerror})") from None
    if len(data) > max_bytes:
        raise BadFile(f"larger than {max_bytes:,} bytes")
    return data


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise BadFile("isn't valid UTF-8") from None


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BadFile("has a duplicate key in one object")
        result[key] = value
    return result


def _no_constants(name: str) -> Any:
    raise BadFile(f"has {name}, which isn't valid JSON")


# A JSON string, written so the regex engine doesn't backtrack on long ones.
_JSON_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"', re.DOTALL)
_BRACKET = re.compile(r"[\[\]{}]")


def _check_depth_before_parsing(text: str, max_depth: int) -> None:
    # Whether json.loads survives deep nesting depends on the platform's stack (Windows raises
    # RecursionError where Linux keeps going), so depth is checked before it ever runs.
    depth = 0
    for match in _BRACKET.finditer(_JSON_STRING.sub("", text)):
        if match.group() in "[{":
            depth += 1
            if depth > max_depth:
                raise BadFile(f"nested deeper than {max_depth} levels")
        else:
            depth -= 1


def parse_json(data: bytes, limits: Limits) -> Any:
    text = _decode(data)
    _check_depth_before_parsing(text, limits.max_depth)
    try:
        value = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constants)
    except RecursionError:
        raise BadFile("nested too deeply") from None
    except json.JSONDecodeError as e:
        raise BadFile(f"isn't valid JSON (line {e.lineno}, column {e.colno})") from None
    except ValueError:
        # Python refuses integers longer than 4,300 digits with a plain ValueError.
        raise BadFile("has a number too long to read") from None
    _check_shape(value, limits)
    return value


def _check_shape(value: Any, limits: Limits) -> None:
    # Iterative, so a deep document can't hit Python's recursion limit here.
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        if depth > limits.max_depth:
            raise BadFile(f"nested deeper than {limits.max_depth} levels")
        if len(item) > limits.max_items:
            raise BadFile(f"has a list or object with more than {limits.max_items:,} items")
        stack.extend((child, depth + 1) for child in children)


def _parse_csv(data: bytes, limits: Limits) -> list[CredentialReportRow]:
    reader = csv.DictReader(io.StringIO(_decode(data), newline=""), strict=True)
    rows: list[dict[str, str | None]] = []
    try:
        for row in reader:
            if len(rows) == limits.max_csv_rows:
                raise BadFile(f"has more than {limits.max_csv_rows:,} rows")
            # DictReader puts extra values under None and fills missing ones with None. Either
            # way the columns no longer line up, so values could land in the wrong field.
            if None in row or None in row.values():
                raise BadFile(f"row {reader.line_num} doesn't have one value per column")
            rows.append(row)
    except csv.Error as e:
        raise BadFile(f"isn't valid CSV ({e})") from None
    if not rows:
        raise BadFile("has no rows")
    return [_validate(CredentialReportRow, row) for row in rows]


def _validate[M: BaseModel](model: type[M], value: Any) -> M:
    try:
        return model.model_validate(value)
    except ValidationError as e:
        raise BadFile(f"doesn't match the expected shape: {describe(e)}") from None


def describe(error: ValidationError, limit: int = 3) -> str:
    """Field paths and messages only: input values are text from the account, never echoed."""
    parts = []
    for item in error.errors(include_input=False, include_url=False)[:limit]:
        # A location can include a dict key from the file, so only plain names are shown.
        where = ".".join(_safe_loc(p) for p in item["loc"]) or "top level"
        parts.append(f"{where}: {item['msg']}")
    more = error.error_count() - limit
    if more > 0:
        parts.append(f"and {more} more")
    return "; ".join(parts)


_PLAIN_NAME = re.compile(r"[A-Za-z0-9_\-]{1,64}")


def _safe_loc(part: int | str) -> str:
    text = str(part)
    return text if _PLAIN_NAME.fullmatch(text) else "<key>"
