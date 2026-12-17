from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from auditor import __version__
from auditor.loader import ExportError, load_export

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


def _age(collected_at: datetime) -> str:
    delta = datetime.now(UTC) - collected_at
    if delta.total_seconds() < 0:
        return "which is in the future: check this machine's clock and the export"
    days = delta.days
    return f"{days} day ago" if days == 1 else f"{days} days ago"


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
) -> None:
    """Check an export folder for risky settings."""
    try:
        export = load_export(export_dir)
    except ExportError as e:
        typer.echo(f"Error: {e}", err=True)
        raise typer.Exit(2) from None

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
            typer.echo(f"  {gap.file}: {gap.reason}")
    else:
        typer.echo("Every file loaded.")
    typer.echo("No rules yet.")
