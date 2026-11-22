"""Command line entry point: `gulyabani scan <namespace>.<name>` (Requirement 13).

Every failure is one plain line on stderr and exit code 1. Nothing prints a stack trace, and
every line that is printed is scrubbed of secret values first.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Secret values shorter than 8 characters are not masked (a short value would also mask ordinary
  text). The masking covers the LLM key and every environment variable whose name contains KEY,
  TOKEN, SECRET or PASSWORD.
- Wrong command-line options (for example `--bogus`) are reported by Typer itself with exit code 2.
- The scan prints nothing until it is done.
"""

from __future__ import annotations

import os
import sys
from typing import Annotated

import typer
from pydantic import ValidationError

from gulyabani.config import Settings
from gulyabani.contract_card import contract_card_from_file
from gulyabani.ingester import parse_semver
from gulyabani.models import GulyabaniError
from gulyabani.pipeline import EXTENSION_ID, PipelineError, map_exception, run_scan
from gulyabani.scrub import scrub

app = typer.Typer(help="Gulyabani: guards AI code editors from bad extensions.", add_completion=False)

USAGE = "Usage: gulyabani scan <namespace>.<name> [--version <semver>] [--output text|json] [--no-ai]"
CONTRACT_USAGE = "Usage: gulyabani scan-contract <path-to-file.sol> [--json] [--output text|json]"
OUTPUT_CHOICES = ("text", "json")


def _use_utf8() -> None:
    """Print any character without crashing on a console with a narrow encoding."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def _fail(message: str, settings: Settings | None = None, *, usage: bool = False, usage_line: str = USAGE) -> typer.Exit:
    text = f"Error: {message}" + (f"\n{usage_line}" if usage else "")
    typer.echo(scrub(text, settings), err=True)
    return typer.Exit(1)


def _settings_problem(error: ValidationError) -> str:
    """A setting error without the offending values (they could be secrets)."""
    parts = [f"{'.'.join(str(p) for p in e['loc']).upper()}: {e['msg']}" for e in error.errors()]
    return "A setting has a bad value (" + "; ".join(parts) + "). Check your environment or .env file."


def load_settings() -> Settings:
    return Settings()


def check_arguments(extension_id: str | None, output: str, version: str | None) -> None:
    """Validate what the user typed. Raises typer.Exit(1) after printing a plain message."""
    advice = "Use <namespace>.<name>, for example redhat.vscode-yaml."
    if not extension_id:
        raise _fail(f"The extension ID is missing. {advice}", usage=True)
    if not EXTENSION_ID.match(extension_id):
        raise _fail(f"'{extension_id}' is not a valid extension ID. {advice}", usage=True)
    if output not in OUTPUT_CHOICES:
        raise _fail(f"--output must be 'text' or 'json', not '{output}'.", usage=True)
    if version is not None:
        try:
            parse_semver(version)
        except GulyabaniError as error:
            raise _fail(f"{map_exception(error)}") from None


@app.callback()
def main() -> None:
    """Gulyabani command line tool."""


@app.command()
def scan(
    extension_id: Annotated[str | None, typer.Argument(help="Extension to scan, as <namespace>.<name>.")] = None,
    version: Annotated[str | None, typer.Option("--version", help="Specific semver version to analyze.")] = None,
    output: Annotated[str, typer.Option("--output", help="Output format: text or json.")] = "text",
    no_ai: Annotated[bool, typer.Option("--no-ai", help="Run Stage 1 only. No AI calls.")] = False,
) -> None:
    """Scan one Open VSX extension and print its X-Ray Card."""
    _use_utf8()
    check_arguments(extension_id, output, version)
    assert extension_id is not None
    try:
        settings = load_settings()
    except ValidationError as error:
        raise _fail(_settings_problem(error)) from None
    try:
        card = run_scan(extension_id, version, no_ai, settings)
    except PipelineError as error:
        raise _fail(str(error), settings) from None
    except GulyabaniError as error:
        raise _fail(str(map_exception(error)), settings) from None
    except Exception as error:  # a bug: say so plainly, without a stack trace or any value
        raise _fail(f"The scan failed unexpectedly ({type(error).__name__}).", settings) from None
    text = card.to_json() if output == "json" else card.to_text()
    typer.echo(scrub(text, settings), nl=False)
    if output == "json":
        typer.echo("")


@app.command("scan-contract")
def scan_contract(
    path: Annotated[str | None, typer.Argument(help="Solidity source file (.sol) to scan.")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print the card as JSON.")] = False,
    output: Annotated[str, typer.Option("--output", help="Output format: text or json.")] = "text",
) -> None:
    """Scan one Solidity file with the Contract Gate and print its X-Ray Card.

    The file is read as text only. Nothing is compiled, run or fetched.
    """
    _use_utf8()
    if not path:
        raise _fail("The file path is missing.", usage=True, usage_line=CONTRACT_USAGE)
    if output not in OUTPUT_CHOICES:
        raise _fail(f"--output must be 'text' or 'json', not '{output}'.", usage=True, usage_line=CONTRACT_USAGE)
    if not os.path.isfile(path):
        raise _fail(f"'{path}' is not a file that can be found.", usage=True, usage_line=CONTRACT_USAGE)
    try:
        card = contract_card_from_file(path)
    except Exception as error:  # a bug: say so plainly, without a stack trace or any value
        raise _fail(f"The scan failed unexpectedly ({type(error).__name__}).") from None
    text = card.to_json() if (json_output or output == "json") else card.to_text()
    typer.echo(scrub(text), nl=False)
    if json_output or output == "json":
        typer.echo("")


if __name__ == "__main__":
    app()
