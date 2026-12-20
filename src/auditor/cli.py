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
from auditor.findings import Finding, Severity, run_checks
from auditor.loader import ExportError, load_export
from auditor.output import write
from auditor.report import SCOPE_NOTE, build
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


def _failing(findings: list[Finding], fail_on: FailOn) -> list[Finding]:
    if fail_on is FailOn.NONE:
        return []
    threshold = Severity(fail_on.value).rank
    return [finding for finding in findings if finding.level.rank <= threshold]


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
) -> None:
    """Check an export folder for risky settings."""
    try:
        export = load_export(export_dir)
    except ExportError as e:
        _fail(str(e))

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
    typer.echo("")
    if result.findings:
        typer.echo(f"Findings ({len(result.findings)}):")
        for finding in result.findings:
            review = " [needs review]" if finding.needs_review else ""
            level = finding.level.value.upper()
            typer.echo(f"  {level:<8} {finding.rule.id}  {_safe(finding.detail)}{review}")
            typer.echo(f"  {'':<8} {'':<7}  {_safe(finding.resource)}")
    else:
        typer.echo("No findings.")
    if result.not_checked:
        typer.echo(f"Rules not checked ({len(result.not_checked)}):")
        for skipped in result.not_checked:
            typer.echo(f"  {skipped.rule.id}: {_safe(skipped.reason)}")
    typer.echo(SCOPE_NOTE)

    if report is not None:
        built = build(export, result, ALL_CHECKS, datetime.now(UTC))
        try:
            written = write(built, report)
        except OSError as e:
            _fail(f"couldn't write the report to {report}: {e.strerror or e}")
        for path in written:
            typer.echo(f"Wrote {path}")

    failing = _failing(result.findings, fail_on)
    if failing:
        typer.echo(f"{len(failing)} findings at {fail_on.value} or above, so exit code 1.")
        raise typer.Exit(1)
