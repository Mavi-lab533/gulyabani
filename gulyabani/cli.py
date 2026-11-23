"""Command line entry point: `gulyabani scan <namespace>.<name>` (Requirement 13).

Every failure is one plain line on stderr and exit code 1. Nothing prints a stack trace, and
every line that is printed is scrubbed of secret values first.

`--fail-on malicious,suspicious,could_not_be_checked` makes a finished scan exit with code 1 when
its verdict is one of the listed values (for CI). Without it a finished scan always exits 0. An
unknown `--fail-on` value exits with code 2, the same code Typer uses for wrong options.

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
from gulyabani.models import OUTPUT_VERDICT_COULD_NOT_BE_CHECKED, GulyabaniError, XRayCard
from gulyabani.pipeline import EXTENSION_ID, PipelineError, map_exception, run_scan
from gulyabani.scrub import scrub

app = typer.Typer(help="Gulyabani: guards AI code editors from bad extensions.", add_completion=False)

USAGE = (
    "Usage: gulyabani scan <namespace>.<name> [--version <semver>] [--output text|json] [--no-ai] "
    "[--fail-on malicious,suspicious,could_not_be_checked]"
)
FAIL_ON_CHOICES = ("malicious", "suspicious", OUTPUT_VERDICT_COULD_NOT_BE_CHECKED)
FAIL_ON_HELP = (
    "Comma-separated verdicts that make the command exit with code 1: malicious, suspicious, "
    "could_not_be_checked. Without this option the exit code is 0 whenever the scan finished."
)
USAGE_ERROR_EXIT_CODE = 2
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


def _usage_error(message: str) -> typer.Exit:
    """A wrong option value: one plain line and the usage line on stderr, exit code 2 (like Typer's own)."""
    typer.echo(scrub(f"Error: {message}\n{USAGE}"), err=True)
    return typer.Exit(USAGE_ERROR_EXIT_CODE)


def parse_fail_on(value: str | None) -> frozenset[str]:
    """The verdicts named by `--fail-on a,b`. None when the option is absent. Raises typer.Exit(2) for a bad value."""
    if value is None:
        return frozenset()
    items = [item.strip() for item in value.split(",")]
    unknown = [item for item in items if item not in FAIL_ON_CHOICES]
    if unknown or not any(items):
        named = [f"'{item}'" for item in unknown if item]
        shown = ", ".join(named) if named else "an empty value"
        raise _usage_error(f"--fail-on does not accept {shown}. Use a comma-separated list of: {', '.join(FAIL_ON_CHOICES)}.")
    return frozenset(items)


def output_verdict(card: XRayCard) -> str:
    """The verdict as written in the JSON output: "unscanned" is shown as "could_not_be_checked"."""
    kind = card.verdict.verdict
    return OUTPUT_VERDICT_COULD_NOT_BE_CHECKED if kind == "unscanned" else kind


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
    fail_on: Annotated[str | None, typer.Option("--fail-on", help=FAIL_ON_HELP)] = None,
) -> None:
    """Scan one Open VSX extension and print its X-Ray Card.

    Exit codes: 0 when the scan finished (whatever the verdict), 1 when the scan failed or when the
    verdict is one of the --fail-on values, 2 for a wrong option or option value.
    """
    _use_utf8()
    failing = parse_fail_on(fail_on)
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
    text = card.to_output_json() if output == "json" else card.to_text()
    typer.echo(scrub(text, settings), nl=False)
    if output == "json":
        typer.echo("")
    if output_verdict(card) in failing:
        raise typer.Exit(1)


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
