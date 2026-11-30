"""Command line entry point: `gulyabani scan <namespace>.<name>` (Requirement 13).

Every failure is one plain line on stderr and exit code 1 (a bad LLM_BASE_URL exits with code 2,
Group 28a). Nothing prints a stack trace, and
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
import sqlite3
import sys
from dataclasses import replace
from typing import Annotated

import typer
from pydantic import ValidationError

from gulyabani.config import Settings
from gulyabani.ingester import parse_semver
from gulyabani.kiro_setup import MCP_SNIPPET, KiroSetupError
from gulyabani.kiro_setup import setup as run_kiro_setup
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
    "could_not_be_checked. Without this option the exit code is 0 whenever the scan finished. With "
    "--contract-source the attached contract card counts too: contract findings count as suspicious, "
    "contract could_not_be_checked counts as could_not_be_checked, never as malicious."
)
USAGE_ERROR_EXIT_CODE = 2
CONTRACT_USAGE = (
    "Usage: gulyabani scan-contract <file.sol or folder> [--json] [--output text|json] [--no-ai] "
    "[--fail-on findings,could_not_be_checked]"
)
CONTRACT_FAIL_ON_CHOICES = ("findings", OUTPUT_VERDICT_COULD_NOT_BE_CHECKED)
CONTRACT_FAIL_ON_HELP = (
    "Comma-separated contract verdicts that make the command exit with code 1: findings, could_not_be_checked. "
    "With a folder, one matching file is enough. Without this option the exit code is 0 whenever the scan finished."
)
CONTRACT_SOURCE_HELP = (
    "A Solidity source file (.sol) that belongs to this extension. It is scanned offline by the Contract Gate "
    "and its card is attached to the extension card. Addresses are never looked up on any chain."
)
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


# Settings whose bad value is a usage error (exit code 2), not a failed scan (Group 28a).
USAGE_ERROR_SETTINGS = ("llm_base_url",)


def _settings_failure(error: ValidationError) -> typer.Exit:
    """Print the plain settings message. A bad LLM_BASE_URL exits with code 2; other bad settings with 1."""
    usage = any(e["loc"] and e["loc"][0] in USAGE_ERROR_SETTINGS for e in error.errors())
    exit_ = _fail(_settings_problem(error))
    return typer.Exit(USAGE_ERROR_EXIT_CODE) if usage else exit_


def _usage_error(message: str) -> typer.Exit:
    """A wrong option value: one plain line and the usage line on stderr, exit code 2 (like Typer's own)."""
    typer.echo(scrub(f"Error: {message}\n{USAGE}"), err=True)
    return typer.Exit(USAGE_ERROR_EXIT_CODE)


def parse_fail_on(
    value: str | None, choices: tuple[str, ...] = FAIL_ON_CHOICES, usage_line: str = USAGE
) -> frozenset[str]:
    """The verdicts named by `--fail-on a,b`. None when the option is absent. Raises typer.Exit(2) for a bad value."""
    if value is None:
        return frozenset()
    items = [item.strip() for item in value.split(",")]
    unknown = [item for item in items if item not in choices]
    if unknown or not any(items):
        named = [f"'{item}'" for item in unknown if item]
        shown = ", ".join(named) if named else "an empty value"
        message = f"--fail-on does not accept {shown}. Use a comma-separated list of: {', '.join(choices)}."
        typer.echo(scrub(f"Error: {message}\n{usage_line}"), err=True)
        raise typer.Exit(USAGE_ERROR_EXIT_CODE)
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
    contract_source: Annotated[str | None, typer.Option("--contract-source", help=CONTRACT_SOURCE_HELP)] = None,
) -> None:
    """Scan one Open VSX extension and print its X-Ray Card.

    Exit codes: 0 when the scan finished (whatever the verdict), 1 when the scan failed or when the
    verdict is one of the --fail-on values, 2 for a wrong option or option value. With --contract-source,
    --fail-on also reads the attached contract card: contract findings count as suspicious and a contract
    that could not be checked counts as could_not_be_checked. A contract result never counts as malicious.
    """
    _use_utf8()
    failing = parse_fail_on(fail_on)
    check_arguments(extension_id, output, version)
    assert extension_id is not None
    if contract_source is not None and not os.path.isfile(contract_source):
        raise _fail(f"--contract-source '{contract_source}' is not a file that can be found.", usage=True)
    try:
        settings = load_settings()
    except ValidationError as error:
        raise _settings_failure(error) from None
    try:
        card = run_scan(extension_id, version, no_ai, settings)
    except PipelineError as error:
        raise _fail(str(error), settings) from None
    except GulyabaniError as error:
        raise _fail(str(map_exception(error)), settings) from None
    except Exception as error:  # a bug: say so plainly, without a stack trace or any value
        raise _fail(f"The scan failed unexpectedly ({type(error).__name__}).", settings) from None
    if contract_source is not None:
        (attached,) = _contract_cards([contract_source], no_ai, settings)
        card = replace(card, attached_contract=attached)
    text = card.to_output_json() if output == "json" else card.to_text()
    typer.echo(scrub(text, settings), nl=False)
    if output == "json":
        typer.echo("")
    if failing & _verdicts_for_fail_on(card):
        raise typer.Exit(1)


def _verdicts_for_fail_on(card: XRayCard) -> frozenset[str]:
    """The --fail-on values this card matches: its own verdict plus the mapped verdict of an attached contract card.

    Mapping: contract `findings` counts as `suspicious`, contract `could_not_be_checked` counts as
    `could_not_be_checked`. No contract result ever counts as `malicious`.
    """
    matched = {output_verdict(card)}
    attached = card.attached_contract
    if attached is not None:
        contract_verdict = _contract_output_verdict(attached)
        if contract_verdict == "findings":
            matched.add("suspicious")
        elif contract_verdict == OUTPUT_VERDICT_COULD_NOT_BE_CHECKED:
            matched.add(OUTPUT_VERDICT_COULD_NOT_BE_CHECKED)
    return frozenset(matched)


def _contract_cards(paths: list[str], no_ai: bool, settings: Settings) -> list[XRayCard]:
    """Scan and store each file. Raises typer.Exit(1) with a plain message when the scan cannot finish."""
    from gulyabani.contract_pipeline import scan_contract_file

    try:
        return [scan_contract_file(p, settings, no_ai=no_ai) for p in paths]
    except GulyabaniError as error:
        raise _fail(str(map_exception(error)), settings) from None
    except Exception as error:  # a bug or a database problem: say so plainly, without a stack trace or any value
        if isinstance(error, sqlite3.Error):
            raise _fail(str(map_exception(error)), settings) from None
        raise _fail(f"The scan failed unexpectedly ({type(error).__name__}).", settings) from None


@app.command("scan-contract")
def scan_contract(
    path: Annotated[str | None, typer.Argument(help="Solidity source file (.sol), or a folder of .sol files.")] = None,
    json_output: Annotated[bool, typer.Option("--json", help="Print the card as JSON.")] = False,
    output: Annotated[str, typer.Option("--output", help="Output format: text or json.")] = "text",
    no_ai: Annotated[bool, typer.Option("--no-ai", help="Run the rules only. No AI calls.")] = False,
    fail_on: Annotated[str | None, typer.Option("--fail-on", help=CONTRACT_FAIL_ON_HELP)] = None,
) -> None:
    """Scan Solidity source with the Contract Gate and print its X-Ray Card (one per file).

    Files are read as text only. Nothing is compiled, run or fetched. Every card is stored in the history.
    A folder gives one card per .sol file; with --json they are printed as one JSON list.
    Exit codes: 0 when the scan finished, 1 when it failed or a verdict is one of the --fail-on values,
    2 for a wrong --fail-on value.
    """
    _use_utf8()
    failing = parse_fail_on(fail_on, CONTRACT_FAIL_ON_CHOICES, CONTRACT_USAGE)
    if not path:
        raise _fail("The file path is missing.", usage=True, usage_line=CONTRACT_USAGE)
    if output not in OUTPUT_CHOICES:
        raise _fail(f"--output must be 'text' or 'json', not '{output}'.", usage=True, usage_line=CONTRACT_USAGE)
    folder = os.path.isdir(path)
    if not folder and not os.path.isfile(path):
        raise _fail(f"'{path}' is not a file or folder that can be found.", usage=True, usage_line=CONTRACT_USAGE)
    from gulyabani.contract_pipeline import solidity_files

    paths = solidity_files(path) if folder else [path]
    if not paths:
        raise _fail(f"No .sol files were found in '{path}'.", usage=True, usage_line=CONTRACT_USAGE)
    try:
        settings = load_settings()
    except ValidationError as error:
        raise _settings_failure(error) from None
    cards = _contract_cards(paths, no_ai, settings)
    as_json = json_output or output == "json"
    if as_json:
        text = cards[0].to_json() if not folder else "[" + ", ".join(c.to_json() for c in cards) + "]"
        typer.echo(scrub(text, settings))
    else:
        typer.echo(scrub("\n".join(c.to_text() for c in cards), settings), nl=False)
    if any(_contract_output_verdict(c) in failing for c in cards):
        raise typer.Exit(1)


def _contract_output_verdict(card: XRayCard) -> str:
    return "findings" if card.contract_verdict == "findings" else (
        OUTPUT_VERDICT_COULD_NOT_BE_CHECKED if card.contract_verdict == OUTPUT_VERDICT_COULD_NOT_BE_CHECKED else "none"
    )


@app.command("kiro-setup")
def kiro_setup(
    project: Annotated[str | None, typer.Argument(help="Project folder to set up. Default: the current folder.")] = None,
    force: Annotated[bool, typer.Option("--force", help="Overwrite files that already exist.")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show what would be written. Writes nothing.")] = False,
) -> None:
    """Write the Kiro steering file and a read-only card-reader agent into a project's .kiro/ folder."""
    from pathlib import Path

    try:
        result = run_kiro_setup(Path(project or "."), force=force, dry_run=dry_run)
    except KiroSetupError as exc:
        raise _fail(str(exc)) from exc
    verb = "Would write" if dry_run else "Wrote"
    for rel in result.written:
        typer.echo(f"{verb} {rel.as_posix()}")
    for rel in result.skipped:
        typer.echo(f"Skipped {rel.as_posix()} (already exists; use --force to overwrite)")
    typer.echo(
        "\nNot written by this command, add by hand if you want them:\n"
        "- To let Kiro call Gulyabani, add this to .kiro/settings/mcp.json:\n"
        f"{MCP_SNIPPET}\n"
        "- Permission rules are personal settings; allow only the gulyabani read tools you trust.\n"
        "- Consider a .kiroignore line for folders that hold unpacked extensions you have not reviewed."
    )


LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
SERVE_REFUSAL = (
    "The web UI has no login and is for local use only. Use --host 127.0.0.1, ::1 or localhost."
)


def is_loopback_host(host: str) -> bool:
    """True only for the three loopback names. No other address or hostname is accepted."""
    return host in LOOPBACK_HOSTS


def check_serve_host(host: str) -> None:
    """Raise typer.Exit(2) with a plain message when the host is not a loopback address."""
    if not is_loopback_host(host):
        typer.echo(scrub(f"Error: '{host}' is not allowed. {SERVE_REFUSAL}"), err=True)
        raise typer.Exit(USAGE_ERROR_EXIT_CODE)


@app.command()
def serve(
    host: Annotated[str, typer.Option("--host", help="Address to listen on. Loopback only: 127.0.0.1, ::1 or localhost.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", min=1, max=65535, help="Port to listen on.")] = 8000,
) -> None:
    """Start the web UI and the HTTP API on this computer only.

    The UI has no login, so any host that is not a loopback address is refused with exit code 2.
    Open http://127.0.0.1:8000/ui in a browser.
    """
    check_serve_host(host)
    import uvicorn

    uvicorn.run("gulyabani.api:app", host=host, port=port)


if __name__ == "__main__":
    app()
