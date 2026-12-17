from pathlib import Path
from typing import Annotated

import typer

from auditor import __version__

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
    typer.echo(f"Export: {export_dir}")
    typer.echo("No rules yet.")
