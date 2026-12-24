import json
import re
from datetime import UTC, datetime
from pathlib import Path

from exports import ACCOUNT, write_export
from jsonschema import Draft4Validator
from test_sarif import SCHEMA
from typer.testing import CliRunner

from auditor.cli import app
from auditor.explainer import Explanation
from auditor.findings import run_checks
from auditor.loader import load_export
from auditor.redact import Redactor, redact_report
from auditor.report import build
from auditor.risks import apply, parse
from auditor.rules import ALL_CHECKS

runner = CliRunner()
NOW = datetime(2027, 1, 15, tzinfo=UTC)
# Names in the sample export that aren't ordinary words, so a hit can only be a leak.
LEAKS = ["alice", "acme-logs", "devs", ACCOUNT]
FILES = ("report.json", "report.md", "report.sarif")


def _leaks(text: str) -> list[str]:
    found = [n for n in LEAKS if re.search(rf"(?<![\w-]){re.escape(n)}(?![\w-])", text)]
    found += re.findall(r"(?<!\d)\d{12}(?!\d)", text)
    return found


def _risks_file(tmp_path: Path, export: Path) -> Path:
    first = run_checks(load_export(export), ALL_CHECKS).findings[0]
    path = tmp_path / "risks.toml"
    path.write_text(
        f'[[risk]]\nid = "{first.id}"\nrule = "{first.rule.id}"\nresource = "{first.resource}"\n'
        'reason = "Agreed with alice."\nowner = "alice@acme.example"\nexpires = 2099-01-01\n',
        encoding="utf-8",
    )
    return path


def test_no_export_name_or_account_id_is_left_in_any_report(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    plain, redacted = tmp_path / "plain", tmp_path / "redacted"
    risks = str(_risks_file(tmp_path, export))
    runner.invoke(app, ["scan", str(export), "--report", str(plain), "--accepted-risks", risks])
    result = runner.invoke(
        app,
        ["scan", str(export), "--report", str(redacted), "--redact", "--accepted-risks", risks],
    )
    assert "Report files are redacted." in result.output
    for name in FILES:
        assert _leaks((plain / name).read_text(encoding="utf-8")), f"{name}: test sees no names"
        assert _leaks((redacted / name).read_text(encoding="utf-8")) == [], name


def test_ids_and_acceptance_survive_redaction(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    risks = str(_risks_file(tmp_path, export))
    for name, extra in (("plain", []), ("redacted", ["--redact"])):
        args = ["scan", str(export), "--report", str(tmp_path / name), "--accepted-risks", risks]
        runner.invoke(app, args + extra)
    plain = json.loads((tmp_path / "plain" / "report.json").read_text(encoding="utf-8"))
    redacted = json.loads((tmp_path / "redacted" / "report.json").read_text(encoding="utf-8"))
    assert [f["id"] for f in redacted["findings"]] == [f["id"] for f in plain["findings"]]
    assert redacted["summary"]["accepted"] == plain["summary"]["accepted"] == 1
    assert (plain["redacted"], redacted["redacted"]) == (False, True)
    assert redacted["export"]["account_id"] == "redacted-account-1"
    [entry] = redacted["accepted_risks"]["entries"]
    assert (entry["owner"], entry["reason"]) == ("redacted-email-1", "Agreed with redacted-user-1.")

    sarif = json.loads((tmp_path / "redacted" / "report.sarif").read_text(encoding="utf-8"))
    Draft4Validator(SCHEMA).validate(sarif)
    assert sarif["runs"][0]["properties"]["redacted"] is True
    md = (tmp_path / "redacted" / "report.md").read_text(encoding="utf-8")
    assert "> Redacted\\: names\\, account ids" in md


def test_the_terminal_is_not_redacted(tmp_path: Path) -> None:
    export = write_export(tmp_path / "export")
    result = runner.invoke(app, ["scan", str(export), "--report", str(tmp_path / "r"), "--redact"])
    assert f"Account {ACCOUNT}" in result.output
    assert "alice" in result.output


def test_redact_needs_report(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(write_export(tmp_path / "export")), "--redact"])
    assert result.exit_code == 2
    assert "--redact changes the report files, so it needs --report" in result.output


def test_explanations_and_reasons_are_redacted(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path / "export"))
    result = run_checks(export, ALL_CHECKS)
    explanations = [
        Explanation(
            summary="alice can do this",
            impact=f"anyone in {ACCOUNT}",
            steps=["remove alice from devs", "check 203.0.113.0/24"],
            source="model",
        )
        for _ in result.findings
    ]
    report = build(export, result, ALL_CHECKS, NOW, explanations)
    out = redact_report(report, Redactor.from_export(export))
    assert out.explanations is not None
    e = out.explanations[0]
    assert (e.summary, e.impact) == ("redacted-user-1 can do this", "anyone in redacted-account-1")
    assert e.steps == ["remove redacted-user-1 from redacted-group-1", "check redacted-ip-1"]
    assert [f.id for f in out.findings] == [f.id for f in report.findings]
    assert report.findings[0].resource != out.findings[0].resource  # the original is untouched


def test_redaction_keeps_acceptance_matching(tmp_path: Path) -> None:
    export = load_export(write_export(tmp_path / "export"))
    result = run_checks(export, ALL_CHECKS)
    first = result.findings[0]
    risks = parse(
        {
            "risk": [
                {
                    "id": first.id,
                    "rule": first.rule.id,
                    "resource": first.resource,
                    "reason": "r",
                    "owner": "o",
                    "expires": NOW.date(),
                }
            ]
        },
        [c.rule.id for c in ALL_CHECKS],
    )
    report = build(export, result, ALL_CHECKS, NOW, risks=apply(risks, result.findings, NOW.date()))
    out = redact_report(report, Redactor.from_export(export))
    assert out.accepted(out.findings[0]) is not None
