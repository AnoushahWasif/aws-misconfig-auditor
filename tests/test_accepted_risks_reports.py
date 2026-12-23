import json
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from exports import write_export
from jsonschema import Draft4Validator
from markdown_it import MarkdownIt
from test_sarif import SCHEMA

from auditor.findings import run_checks
from auditor.loader import load_export
from auditor.markdown import to_markdown
from auditor.report import Report, build
from auditor.risks import apply, parse
from auditor.rules import ALL_CHECKS
from auditor.sarif import to_sarif

NOW = datetime(2027, 1, 15, 9, 30, tzinfo=UTC)
RULES = [check.rule.id for check in ALL_CHECKS]
# Written by whoever edits the file, and shown in reports others read.
HOSTILE = "See [the ticket](https://evil.example) {0} <b>now</b>"


def _report(tmp_path: Path, *entries: dict[str, Any]) -> Report:
    export = load_export(write_export(tmp_path / "export"))
    result = run_checks(export, ALL_CHECKS)
    applied = apply(parse({"risk": list(entries)}, RULES), result.findings, NOW.date())
    return build(export, result, ALL_CHECKS, NOW, risks=applied, risks_file="risks.toml")


def _findings(tmp_path: Path) -> list[Any]:
    export = load_export(write_export(tmp_path / "ids"))
    return run_checks(export, ALL_CHECKS).findings


def _entry(finding: Any, expires: date = date(2027, 3, 31), **change: Any) -> dict[str, Any]:
    return {
        "id": finding.id,
        "rule": finding.rule.id,
        "resource": finding.resource,
        "reason": HOSTILE,
        "owner": "platform team",
        "expires": expires,
    } | change


def test_markdown_marks_the_finding_and_lists_every_entry(tmp_path: Path) -> None:
    high, medium, _ = _findings(tmp_path)
    old = f"{medium.rule.id}-000000000000"
    out = to_markdown(_report(tmp_path, _entry(high), _entry(medium, id=old)))

    assert "  - **Accepted** until 2027\\-03\\-31 by platform team: See \\[the ticket\\]" in out
    assert "## Accepted risks" in out
    assert "Every entry from `risks.toml`, whether or not it matched\\." in out
    assert f"- **Stale\\: no finding has this id** `{old}`" in out
    assert f"The same rule and resource now have `{medium.id}`" in out
    assert "3 findings, 0 needing review, 1 accepted\\." in out


def test_reason_text_opens_no_link_or_tag_in_markdown(tmp_path: Path) -> None:
    high, *_ = _findings(tmp_path)
    tokens = MarkdownIt().parse(to_markdown(_report(tmp_path, _entry(high))))
    kinds = {child.type for token in tokens for child in token.children or []}
    assert not kinds & {"link_open", "html_inline", "image"}


def test_markdown_says_when_the_file_is_empty(tmp_path: Path) -> None:
    out = to_markdown(_report(tmp_path))
    assert "The file has no entries\\." in out


def test_no_section_without_the_option(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path / "export"))
    report = build(export, run_checks(export, ALL_CHECKS), ALL_CHECKS, NOW)
    assert "Accepted risks" not in to_markdown(report)
    assert all("suppressions" not in r for r in json.loads(to_sarif(report))["runs"][0]["results"])


def test_sarif_suppresses_accepted_results_only(tmp_path: Path) -> None:
    high, medium, _ = _findings(tmp_path)
    expired = _entry(medium, expires=date(2027, 1, 14))
    data = json.loads(to_sarif(_report(tmp_path, _entry(high), expired)))
    Draft4Validator(SCHEMA).validate(data)

    by_id = {
        r["partialFingerprints"]["primaryLocationLineHash"]: r for r in data["runs"][0]["results"]
    }
    assert by_id[high.id]["suppressions"] == [
        {
            "kind": "external",
            "status": "accepted",
            "justification": f"{HOSTILE} Owner: platform team. Accepted until 2027-03-31.",
        }
    ]
    assert "suppressions" not in by_id[medium.id]
    assert len(by_id) == 3
