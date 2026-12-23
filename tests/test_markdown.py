import re
import string
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from exports import ACCOUNT, valid_files, write_export
from hypothesis import given
from hypothesis import strategies as st
from markdown_it import MarkdownIt

from auditor.findings import run_checks
from auditor.loader import load_export
from auditor.markdown import code, text, to_markdown
from auditor.output import write
from auditor.report import Report, build
from auditor.rules import ALL_CHECKS

NOW = datetime(2026, 12, 20, 9, 30, tzinfo=UTC)
HOSTILE = (
    "[Fix it](https://evil.example)\n# Fake heading\n<img src=x onerror=alert(1)>"
    "| a | b |\n- [x] done `tick` ![p](https://evil.example/p.png) &amp; \u202e"
)
md = MarkdownIt("commonmark").enable("table")


def _report(tmp_path: Path, files: dict[str, Any] | None = None) -> Report:
    export = load_export(write_export(tmp_path / "export", files))
    return build(export, run_checks(export, ALL_CHECKS), ALL_CHECKS, NOW)


def _hostile_role(tmp_path: Path) -> str:
    files = valid_files()
    role = files["iam/authorization_details.json"]["RoleDetailList"][0]
    role["RoleName"] = HOSTILE
    role["AssumeRolePolicyDocument"]["Statement"][0]["Principal"] = "*"
    return to_markdown(_report(tmp_path, files))


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


@given(st.text())
def test_text_renders_as_exactly_the_value(value: str) -> None:
    out = text(value)
    printable = "".join(c if c.isprintable() else "?" for c in value)
    assert _unescape(out) == printable
    assert "\n" not in out
    for i, char in enumerate(out):
        if char in string.punctuation and char != "\\":
            assert out[i - 1] == "\\"


@given(st.text())
def test_code_span_is_one_line_and_closed(value: str) -> None:
    out = code(value)
    assert "\n" not in out
    if value:
        fence = re.match(r"`+", out)
        assert fence is not None
        inner = out[len(fence[0]) : -len(fence[0])]
        assert out.endswith(fence[0])
        assert all(len(run) < len(fence[0]) for run in re.findall(r"`+", inner))


def test_code_span_keeps_backticks_inside() -> None:
    assert code("a`b") == "``a`b``"
    assert code("`x`") == "`` `x` ``"
    html = md.renderInline(code("`x`"))
    assert html == "<code>`x`</code>"


def test_empty_value_is_named() -> None:
    assert code("") == "\\(empty\\)"


def test_report_has_header_summary_and_findings(tmp_path: Path) -> None:
    out = to_markdown(_report(tmp_path))
    assert out.startswith("# AWS misconfiguration report\n")
    assert f"Account {ACCOUNT} \\(aws\\), regions us\\-east\\-1\\." in out
    assert "Collected 2026\\-12\\-17 10\\:00 UTC by auditor 0\\.1\\.0\\." in out
    assert "| High | 1 |" in out
    assert "| Medium | 2 |" in out
    assert "| Critical | 0 |" in out
    assert "3 findings, 0 needing review, 0 accepted\\." in out
    assert "SCPs and permission boundaries" in _unescape(out)
    assert out.index("### IAM\\-003") < out.index("### IAM\\-004") < out.index("### IAM\\-005")
    assert f"`arn:aws:iam::{ACCOUNT}:user/alice`" in out


def test_each_finding_shows_its_id_to_copy(tmp_path: Path) -> None:
    report = _report(tmp_path)
    out = to_markdown(report)
    for finding in report.findings:
        assert f"  - id: `{finding.id}`" in out


def test_findings_of_one_rule_share_its_why_and_fix(tmp_path: Path) -> None:
    files = valid_files()
    users = files["iam/authorization_details.json"]["UserDetailList"]
    files["iam/credential_report.csv"] += (
        files["iam/credential_report.csv"].splitlines()[-1].replace("alice", "bob") + "\r\n"
    )
    users.append({**users[0], "UserName": "bob", "Arn": f"arn:aws:iam::{ACCOUNT}:user/bob"})
    out = to_markdown(_report(tmp_path, files))
    assert out.count("### IAM\\-003") == 1
    section = out[out.index("### IAM\\-003") : out.index("### IAM\\-004")]
    assert section.count("**Why it matters:**") == 1
    assert "user/alice`" in section
    assert "user/bob`" in section


def test_no_findings_says_so(tmp_path: Path) -> None:
    files = valid_files()
    del files["iam/credential_report.csv"]
    out = to_markdown(_report(tmp_path, files))
    assert "No findings\\." in out
    assert "## Rules not checked" in out
    assert "- IAM\\-001: iam\\/credential\\_report\\.csv not loaded" in out
    assert "## Files not loaded" in out
    assert "- `iam/credential_report.csv`: not collected" in out


def test_hostile_name_stays_text_when_rendered(tmp_path: Path) -> None:
    out = _hostile_role(tmp_path)
    html = md.render(out)
    assert "<a " not in html
    assert "<img" not in html
    assert html.count("<h1>") == 1
    assert "Fake heading" not in re.findall(r"<h\d>(.*?)</h\d>", html)
    assert "<li>done" not in html
    assert "\u202e" not in out
    # Only the summary table, not one made from the name.
    assert html.count("<table>") == 1


def test_hostile_name_cannot_add_lines(tmp_path: Path) -> None:
    out = _hostile_role(tmp_path)
    hostile_lines = [line for line in out.splitlines() if "Fake heading" in line]
    assert len(hostile_lines) == 1
    assert hostile_lines[0].startswith("- **Critical** ")


def test_write_adds_report_md(tmp_path: Path) -> None:
    out = tmp_path / "out"
    written = write(_report(tmp_path), out)
    assert out / "report.md" in written
    assert (out / "report.md").read_text(encoding="utf-8").startswith("# AWS misconfiguration")
