"""diff.json and diff.md, written from one Diff.

The reports being compared may come from someone else's scan, so every value from them is escaped
in diff.md the same way report.md escapes export values.
"""

import json
from pathlib import Path
from typing import Any

from auditor import __version__
from auditor.diff import Change, Diff, Entry, ScanReport
from auditor.markdown import code, text

# Bumped when a field is removed or changes meaning.
JSON_FORMAT = 1


def _scan(report: ScanReport) -> dict[str, Any]:
    return {
        "account_id": report.export.account_id,
        "collected_at": report.export.collected_at.isoformat(),
        "regions": list(report.export.regions),
        "tool_version": report.tool.version,
    }


def _entry(entry: Entry) -> dict[str, Any]:
    f = entry.finding
    return {
        "change": entry.change.value,
        "id": f.id,
        "rule": f.rule,
        "title": f.title,
        "level": f.level,
        "was_level": entry.was_level,
        "resource": f.resource,
        "detail": f.detail,
        "accepted": f.accepted.model_dump()
        if f.accepted and entry.change is not Change.FIXED
        else None,
        "why_not_fixed": entry.why,
    }


def to_json(diff: Diff) -> str:
    data = {
        "format": JSON_FORMAT,
        "tool": {"name": "aws-misconfig-auditor", "version": __version__},
        "old": _scan(diff.old),
        "new": _scan(diff.new),
        "version_note": diff.version_note,
        "counts": {change.value: len(diff.of(change)) for change in Change},
        "entries": [_entry(entry) for entry in diff.entries],
    }
    return json.dumps(data, indent=2) + "\n"


_HEADINGS = {
    Change.NEW: "New",
    Change.NOT_CHECKED: "Not checked now",
    Change.FIXED: "Fixed",
    Change.OPEN: "Still open",
}
_INTRO = {
    Change.NEW: "In the newer scan only.",
    Change.NOT_CHECKED: "Gone from the newer scan, but it couldn't have seen them, so they aren't "
    "counted as fixed.",
    Change.FIXED: "Gone from the newer scan, which checked their rule and region.",
    Change.OPEN: "In both scans.",
}


def _line(entry: Entry) -> list[str]:
    f = entry.finding
    level = f.level.capitalize()
    if entry.was_level:
        level += f" \\(was {text(entry.was_level)}\\)"
    lines = [f"- **{level}** {text(f.rule)} {code(f.resource)}: {text(f.detail)}"]
    lines.append(f"  - id: {code(f.id)}")
    if entry.why:
        lines.append(f"  - Not fixed for certain: {text(entry.why)}")
    if f.accepted and entry.change is not Change.FIXED:
        lines.append(
            f"  - Accepted until {text(f.accepted.expires)} by {text(f.accepted.owner)}: "
            f"{text(f.accepted.reason)}"
        )
    return lines


def _when(report: ScanReport) -> str:
    return text(report.export.collected_at.strftime("%Y-%m-%d %H:%M UTC"))


def to_markdown(diff: Diff) -> str:
    old, new = diff.old, diff.new
    lines = [
        "# AWS misconfiguration changes",
        "",
        f"Account {text(new.export.account_id)}\\. Older scan: export collected {_when(old)}, "
        f"auditor {text(old.tool.version)}\\. Newer scan: export collected {_when(new)}, "
        f"auditor {text(new.tool.version)}\\.",
        "",
    ]
    if diff.version_note:
        lines += [f"> {text(diff.version_note)}", ""]
    lines += ["## Summary", "", "| Change | Findings |", "|---|---|"]
    for change in Change:
        lines.append(f"| {_HEADINGS[change]} | {len(diff.of(change))} |")
    lines.append("")
    for change in Change:
        entries = diff.of(change)
        if not entries:
            continue
        lines += [f"## {_HEADINGS[change]}", "", text(_INTRO[change]), ""]
        for entry in entries:
            lines += _line(entry)
        lines.append("")
    return "\n".join(lines)


def write(diff: Diff, out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, content in (("diff.json", to_json(diff)), ("diff.md", to_markdown(diff))):
        path = out / name
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
    return written
