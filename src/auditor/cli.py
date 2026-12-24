import re
import sys
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from auditor import __version__
from auditor.collector import (
    CollectError,
    ExportWriter,
    collect_all,
    enabled_regions,
    read_only_session,
    whoami,
)
from auditor.diff import Change, DiffError, compare
from auditor.diff import read as read_report
from auditor.diff_report import write as write_diff
from auditor.explainer import Explanation, Run, explain_all, from_rule
from auditor.findings import Finding, Severity, run_checks
from auditor.loader import ExportError, load_export
from auditor.ollama import DEFAULT_URL, Ollama, OllamaError
from auditor.output import write
from auditor.redact import Redactor, redact_report
from auditor.report import SCOPE_NOTE, build
from auditor.risks import Applied, RiskFileError, Status, apply
from auditor.risks import load as load_risks
from auditor.rules import ALL_CHECKS

app = typer.Typer(
    name="auditor",
    help="Find risky AWS settings in an offline account export.",
    no_args_is_help=True,
    add_completion=False,
)


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"auditor {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """Find risky AWS settings in an offline account export."""


ACCOUNT_ID = re.compile(r"\d{12}")
REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-\d{1,2}")


def _stdin_is_interactive() -> bool:
    return sys.stdin.isatty()


def _fail(message: str) -> NoReturn:
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(2)


@app.command()
def collect(
    profile: Annotated[
        str,
        typer.Option(
            help="AWS profile to use. Required: the default profile is never used, because it "
            "may belong to a different account."
        ),
    ],
    out: Annotated[Path, typer.Option(help="New or empty folder for the export.")],
    expect_account: Annotated[
        str | None,
        typer.Option(
            help="Stop unless the profile is in this account. Needed when not interactive."
        ),
    ] = None,
    region: Annotated[
        list[str] | None,
        typer.Option(help="Region to collect. Repeat for more. Default: every enabled region."),
    ] = None,
) -> None:
    """Export one account's settings with read-only calls, for 'auditor scan'."""
    if expect_account is not None and not ACCOUNT_ID.fullmatch(expect_account):
        _fail("--expect-account must be a 12-digit account id")
    for name in region or []:
        if not REGION.fullmatch(name):
            _fail(f"{name!r} isn't a region name like eu-west-2")

    try:
        session = read_only_session(profile)
        identity = whoami(session)
    except CollectError as e:
        _fail(str(e))

    alias = f" ({identity.alias})" if identity.alias else ""
    typer.echo(f"Profile {profile} is account {identity.account_id}{alias}")
    typer.echo(f"Signed in as {identity.arn}")

    if expect_account is not None:
        if identity.account_id != expect_account:
            _fail(f"expected account {expect_account}, so nothing was collected")
    elif not _stdin_is_interactive():
        _fail("not running interactively: pass --expect-account to confirm the account")
    elif not typer.confirm("Collect from this account?"):
        typer.echo("Nothing collected.")
        raise typer.Exit(1)

    try:
        regions = sorted(set(region)) if region else enabled_regions(session)
        writer = ExportWriter(out)
        typer.echo(f"Collecting from {len(regions)} regions...")
        collection = collect_all(session, identity, regions, writer)
        manifest = writer.finish(
            identity, regions, collection.credential_report_generated_at, collection.errors
        )
    except CollectError as e:
        _fail(str(e))
    typer.echo(f"Wrote {len(manifest.files)} files to {out}")
    if manifest.errors:
        typer.echo(f"Skipped {len(manifest.errors)}, and the scan will list them as not checked:")
        for rel, code in manifest.errors.items():
            typer.echo(f"  {rel}: {code}")


def _safe(text: str) -> str:
    """Names in the export are chosen by whoever controls the account, so an escape sequence in a
    role name mustn't reach the terminal."""
    return "".join(char if char.isprintable() else "?" for char in text)


def _age(collected_at: datetime) -> str:
    delta = datetime.now(UTC) - collected_at
    if delta.total_seconds() < 0:
        return "which is in the future: check this machine's clock and the export"
    days = delta.days
    return f"{days} day ago" if days == 1 else f"{days} days ago"


class FailOn(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"


def _failing(
    findings: list[Finding], fail_on: FailOn, risks: Applied | None = None
) -> list[Finding]:
    if fail_on is FailOn.NONE:
        return []
    threshold = Severity(fail_on.value).rank
    return [
        finding
        for finding in findings
        if finding.level.rank <= threshold and not (risks and risks.acceptance(finding))
    ]


_NOT_ACCEPTED = {
    Status.EXPIRED: "expired {expires}, so its finding counts again",
    Status.STALE: "no finding has this id any more",
    Status.MISMATCH: "the id belongs to a finding on another resource, so nothing is accepted",
}


def _show_risks(applied: Applied, name: str) -> None:
    counts = ", ".join(f"{applied.count(status)} {status.value}" for status in Status)
    typer.echo(f"Accepted risks from {_safe(name)}: {counts}")
    for outcome in applied.outcomes:
        if outcome.status is Status.ACCEPTED:
            continue
        risk = outcome.risk
        why = _NOT_ACCEPTED[outcome.status].format(expires=risk.expires.isoformat())
        typer.echo(f"  {risk.id} ({_safe(risk.owner)}): {why}")
        if outcome.status is Status.STALE and outcome.finding_id:
            typer.echo(
                f"    same rule and resource now have {outcome.finding_id}; check and update"
            )


def _explain(
    findings: list[Finding], client: Ollama, model: str, limit: int
) -> tuple[list[Explanation], Run]:
    try:
        digest = client.model_digest(model)
    except OllamaError as e:
        typer.echo(f"Explanations: rule text only, because {_safe(str(e))}")
        problem = str(e)
        return [from_rule(f, problem) for f in findings], Run(model, None, limit, problem)
    count = min(limit, len(findings))
    typer.echo(f"Explaining {count} of {len(findings)} findings with {_safe(model)}...")
    explanations = explain_all(findings, client, model, limit)
    used = sum(e.source == "model" for e in explanations[:count])
    typer.echo(f"Explanations: {used} from the model, {len(findings) - used} from rule text.")
    reasons = {e.fallback_reason for e in explanations[:count] if e.source == "rule"}
    for reason in sorted(r for r in reasons if r):
        typer.echo(f"  rule text because {_safe(reason)}")
    return explanations, Run(model, digest, limit)


@app.command()
def scan(
    export_dir: Annotated[
        Path,
        typer.Argument(
            exists=True,
            file_okay=False,
            dir_okay=True,
            readable=True,
            help="Folder written by 'auditor collect'.",
        ),
    ],
    report: Annotated[
        Path | None,
        typer.Option(
            help="Folder to write report.json, report.md and report.sarif into. Created if missing."
        ),
    ] = None,
    fail_on: Annotated[
        FailOn,
        typer.Option(
            help="Exit with 1 if any finding is at this level or above, needs-review ones "
            "included. 'none' always exits 0 once the scan has run."
        ),
    ] = FailOn.LOW,
    explain: Annotated[
        bool,
        typer.Option(
            help="Add a plain-language explanation to each finding in the reports, from a local "
            "Ollama model. Findings and the exit code are the same either way."
        ),
    ] = False,
    model: Annotated[str, typer.Option(help="Ollama model for --explain.")] = "qwen2.5-coder:7b",
    ollama_url: Annotated[str, typer.Option(help="Ollama server for --explain.")] = DEFAULT_URL,
    allow_remote_llm: Annotated[
        bool,
        typer.Option(
            help="Let --ollama-url be another machine. Each finding's evidence is sent to it."
        ),
    ] = False,
    explain_limit: Annotated[
        int, typer.Option(min=0, help="Explain at most this many findings, most severe first.")
    ] = 20,
    explain_timeout: Annotated[
        float, typer.Option(min=1, help="Seconds to wait for the model on one finding.")
    ] = 120,
    redact: Annotated[
        bool,
        typer.Option(
            help="Replace names, account ids, key ids, IP ranges and emails in the report files "
            "with placeholders, for reports read outside the team. The terminal isn't redacted."
        ),
    ] = False,
    accepted_risks: Annotated[
        Path | None,
        typer.Option(
            dir_okay=False,
            help="TOML file of findings accepted until a date. They stay in the reports, marked "
            "as accepted, and don't fail the scan until they expire.",
        ),
    ] = None,
) -> None:
    """Check an export folder for risky settings."""
    if redact and report is None:
        _fail("--redact changes the report files, so it needs --report")
    client = None
    if explain:
        if report is None:
            _fail("--explain writes into the reports, so it needs --report")
        try:
            client = Ollama(ollama_url, timeout=explain_timeout, allow_remote=allow_remote_llm)
        except OllamaError as e:
            _fail(str(e))
    try:
        export = load_export(export_dir)
    except ExportError as e:
        _fail(str(e))
    risks = None
    if accepted_risks is not None:
        try:
            risks = load_risks(accepted_risks, [check.rule.id for check in ALL_CHECKS])
        except RiskFileError as e:
            _fail(f"accepted risks: {e}")

    manifest = export.manifest
    collected = manifest.collected_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    typer.echo(f"Account {manifest.account_id} ({manifest.partition})")
    typer.echo(
        f"Collected {collected}, {_age(manifest.collected_at)}, by auditor {manifest.tool_version}"
    )
    typer.echo(f"Regions: {', '.join(manifest.regions)}")
    if export.gaps:
        typer.echo(f"Not checked ({len(export.gaps)}):")
        for gap in export.gaps:
            typer.echo(f"  {_safe(gap.file)}: {_safe(gap.reason)}")
    else:
        typer.echo("Every file loaded.")

    result = run_checks(export, ALL_CHECKS)
    applied = apply(risks, result.findings, datetime.now(UTC).date()) if risks is not None else None
    typer.echo("")
    if result.findings:
        typer.echo(f"Findings ({len(result.findings)}):")
        for finding in result.findings:
            review = " [needs review]" if finding.needs_review else ""
            accepted = applied.acceptance(finding) if applied else None
            if accepted:
                review += f" [accepted until {accepted.expires.isoformat()}]"
            level = finding.level.value.upper()
            typer.echo(f"  {level:<8} {finding.rule.id}  {_safe(finding.detail)}{review}")
            typer.echo(f"  {'':<8} {'':<7}  {_safe(finding.resource)}")
    else:
        typer.echo("No findings.")
    if result.not_checked:
        typer.echo(f"Rules not checked ({len(result.not_checked)}):")
        for skipped in result.not_checked:
            typer.echo(f"  {skipped.rule.id}: {_safe(skipped.reason)}")
    if applied is not None and accepted_risks is not None:
        _show_risks(applied, accepted_risks.name)
    typer.echo(SCOPE_NOTE)

    explanations, run = None, None
    if client is not None:
        explanations, run = _explain(result.findings, client, model, explain_limit)

    if report is not None:
        built = build(
            export,
            result,
            ALL_CHECKS,
            datetime.now(UTC),
            explanations,
            run,
            applied,
            accepted_risks.name if accepted_risks else None,
        )
        if redact:
            built = redact_report(built, Redactor.from_export(export))
            typer.echo("Report files are redacted.")
        try:
            written = write(built, report)
        except OSError as e:
            _fail(f"couldn't write the report to {report}: {e.strerror or e}")
        for path in written:
            typer.echo(f"Wrote {path}")

    failing = _failing(result.findings, fail_on, applied)
    not_counted = len(_failing(result.findings, fail_on)) - len(failing)
    if not_counted:
        typer.echo(
            f"{not_counted} findings at {fail_on.value} or above are accepted, so not counted."
        )
    if failing:
        typer.echo(f"{len(failing)} findings at {fail_on.value} or above, so exit code 1.")
        raise typer.Exit(1)


@app.command()
def diff(
    old: Annotated[Path, typer.Argument(help="Older report.json, or the folder holding it.")],
    new: Annotated[Path, typer.Argument(help="Newer report.json, or the folder holding it.")],
    report: Annotated[
        Path | None,
        typer.Option(help="Folder to write diff.json and diff.md into. Created if missing."),
    ] = None,
    fail_on: Annotated[
        FailOn,
        typer.Option(
            help="Exit with 1 if a new finding at this level or above isn't accepted. Findings "
            "still open from before don't count here; 'scan' already reports them."
        ),
    ] = FailOn.NONE,
) -> None:
    """Compare two scans of one account: new, fixed, still open, or not checked now."""
    try:
        result = compare(read_report(old), read_report(new))
    except DiffError as e:
        _fail(str(e))

    for label, scan_report in (("Older", result.old), ("Newer", result.new)):
        when = scan_report.export.collected_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        typer.echo(
            f"{label}: account {scan_report.export.account_id}, collected {when}, "
            f"auditor {_safe(scan_report.tool.version)}"
        )
    if result.version_note:
        typer.echo(result.version_note)
    typer.echo(", ".join(f"{len(result.of(c))} {c.value}" for c in Change))
    for entry in result.entries:
        f = entry.finding
        was = f" (was {entry.was_level})" if entry.was_level else ""
        tags = " [accepted]" if f.accepted and entry.change is not Change.FIXED else ""
        head = f"  {entry.change.value:<16} {f.level.upper():<8} {f.rule}"
        typer.echo(f"{head}  {_safe(f.detail)}{was}{tags}")
        typer.echo(f"  {'':<16} {'':<8} {'':<7}  {_safe(f.resource)}")
        if entry.why:
            typer.echo(f"  {'':<16} {'':<8} {'':<7}  not counted as fixed: {_safe(entry.why)}")

    if report is not None:
        try:
            written = write_diff(result, report)
        except OSError as e:
            _fail(f"couldn't write the diff to {report}: {e.strerror or e}")
        for path in written:
            typer.echo(f"Wrote {path}")

    if fail_on is not FailOn.NONE:
        threshold = Severity(fail_on.value).rank
        failing = [
            e
            for e in result.of(Change.NEW)
            if Severity(e.finding.level).rank <= threshold and e.finding.accepted is None
        ]
        if failing:
            typer.echo(f"{len(failing)} new findings at {fail_on.value} or above, so exit code 1.")
            raise typer.Exit(1)
