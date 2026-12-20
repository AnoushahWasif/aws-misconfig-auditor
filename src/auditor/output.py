"""Writing the report files."""

from pathlib import Path

from auditor.markdown import to_markdown
from auditor.report import Report, to_json
from auditor.sarif import to_sarif


def write(report: Report, out: Path) -> list[Path]:
    """Write every report format into out, creating it if needed. Returns the files written."""
    out.mkdir(parents=True, exist_ok=True)
    written = []
    formats = (
        ("report.json", to_json(report)),
        ("report.md", to_markdown(report)),
        ("report.sarif", to_sarif(report)),
    )
    for name, content in formats:
        path = out / name
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
    return written
