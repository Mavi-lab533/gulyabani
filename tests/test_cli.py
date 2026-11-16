"""Tests for the command line (tasks 17.1 to 17.6). The pipeline is a stub or a fake; no network, no real AI."""

from __future__ import annotations

import functools
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from gulyabani import cli, pipeline
from gulyabani.config import Settings
from gulyabani.ingester import IngestError
from gulyabani.models import MaliciousListInfo, Verdict, XRayCard
from gulyabani.pipeline import (
    ChecksumMismatch,
    ConfigError,
    DatabaseFailure,
    ExtensionNotFound,
    MigrationFailure,
    NetworkProblem,
    PipelineError,
    VersionProblem,
)
from gulyabani.xray_card import render_card
from tests.court_helpers import sig
from tests.pipeline_helpers import RISKY, make_deps, scan_settings

runner = CliRunner()
NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)
KEY = "sk-fake-secret-value-12345"


def make_card(kind: str = "suspicious", summary: str | None = None) -> XRayCard:
    verdict = Verdict(kind, 0.7, [], [], "stage1")  # type: ignore[arg-type]
    card = render_card(
        "acme.tool", "Tool", "1.2.3", verdict,
        signals=[sig("raw_ip", "medium", "extension/a.js", 3, "const h = '203.0.113.5';")], malicious_list=NOT_LISTED,
    )
    if summary is not None:
        card.plain_summary = summary
    return card


class Stub:
    """A stand-in for run_scan that records how it was called."""

    def __init__(self, result: XRayCard | Exception | None = None) -> None:
        self.result = result if result is not None else make_card()
        self.calls: list[tuple[Any, ...]] = []

    def __call__(self, extension_id: str, version: str | None, no_ai: bool, settings: Settings) -> XRayCard:
        self.calls.append((extension_id, version, no_ai))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture(autouse=True)
def isolated_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings come from the environment only, never from a .env file on the developer's machine."""
    monkeypatch.setattr(cli, "load_settings", lambda: Settings(_env_file=None))
    for name in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)


def invoke(monkeypatch: pytest.MonkeyPatch, args: list[str], stub: Stub | None = None, env: dict[str, str] | None = None):  # type: ignore[no-untyped-def]
    active = stub or Stub()
    monkeypatch.setattr(cli, "run_scan", active)
    return runner.invoke(cli.app, args, env=env), active


# --- 17.1 extension ID ---------------------------------------------------------------------------------------------


def test_a_valid_id_reaches_the_pipeline(monkeypatch: pytest.MonkeyPatch) -> None:
    result, stub = invoke(monkeypatch, ["scan", "redhat.vscode-yaml"])
    assert result.exit_code == 0 and stub.calls == [("redhat.vscode-yaml", None, False)]


def test_segments_of_128_characters_are_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    result, stub = invoke(monkeypatch, ["scan", "a" * 128 + "." + "b_-" * 42 + "bb"])
    assert result.exit_code == 0 and len(stub.calls) == 1


def test_a_missing_id_prints_usage_to_stderr_and_exits_1(monkeypatch: pytest.MonkeyPatch) -> None:
    result, stub = invoke(monkeypatch, ["scan"])
    assert result.exit_code == 1 and stub.calls == [] and result.stdout == ""
    assert "missing" in result.stderr and "Usage: gulyabani scan <namespace>.<name>" in result.stderr


@pytest.mark.parametrize(
    "bad",
    ["nodot", "a.b.c", "a." + "x" * 129, "x" * 129 + ".a", "a b.c", "a.b/c", "../x.y", ".a", "a.", "a.b\n", "é.b", "a.b;rm"],
)
def test_a_malformed_id_prints_usage_and_exits_1(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    result, stub = invoke(monkeypatch, ["scan", bad])
    assert result.exit_code == 1 and stub.calls == [] and result.stdout == ""
    assert "is not a valid extension ID" in result.stderr and "Usage:" in result.stderr
    assert "Traceback" not in result.stderr


# --- 17.2 text output ------------------------------------------------------------------------------------------------


def test_the_card_text_is_printed_to_stdout_and_the_exit_code_is_0(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = invoke(monkeypatch, ["scan", "acme.tool"])
    assert result.exit_code == 0 and result.stderr == ""
    lines = result.stdout.splitlines()
    for label in ("Name: Tool", "Extension: acme.tool", "Version: 1.2.3", "Verdict: Suspicious", "Summary: ", "Malicious list: ", "What to do: "):
        assert any(line.startswith(label) for line in lines), label


def test_every_verdict_exits_0_when_the_scan_finished(monkeypatch: pytest.MonkeyPatch) -> None:
    for kind in ("clean", "suspicious", "malicious", "unscanned"):
        result, _ = invoke(monkeypatch, ["scan", "acme.tool"], Stub(make_card(kind)))
        assert result.exit_code == 0, kind


def test_a_character_the_console_cannot_print_does_not_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = invoke(monkeypatch, ["scan", "acme.tool"], Stub(make_card(summary="Name \u2014 with a \u5b57 and \u2026")))
    assert result.exit_code == 0 and "\u2014" in result.stdout


# --- 17.3 --output --------------------------------------------------------------------------------------------------------


def test_json_output_parses_and_equals_the_card(monkeypatch: pytest.MonkeyPatch) -> None:
    card = make_card()
    result, _ = invoke(monkeypatch, ["scan", "acme.tool", "--output", "json"], Stub(card))
    assert result.exit_code == 0 and XRayCard.from_json(result.stdout) == card
    assert result.stdout.endswith("\n") and "Name: " not in result.stdout


def test_text_can_be_asked_for_explicitly(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = invoke(monkeypatch, ["scan", "acme.tool", "--output", "text"])
    assert result.exit_code == 0 and result.stdout.startswith("Name: Tool")


@pytest.mark.parametrize("bad", ["xml", "JSON", "", "yaml"])
def test_another_output_value_is_rejected_with_usage_and_exit_1(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    result, stub = invoke(monkeypatch, ["scan", "acme.tool", "--output", bad])
    assert result.exit_code == 1 and stub.calls == [] and result.stdout == ""
    assert "'text' or 'json'" in result.stderr and "Usage:" in result.stderr


# --- 17.4 --version ----------------------------------------------------------------------------------------------------------


def test_a_valid_version_is_passed_through(monkeypatch: pytest.MonkeyPatch) -> None:
    result, stub = invoke(monkeypatch, ["scan", "acme.tool", "--version", "2.0.1-beta.1"])
    assert result.exit_code == 0 and stub.calls == [("acme.tool", "2.0.1-beta.1", False)]


@pytest.mark.parametrize("bad", ["1.2", "v1.2.3", "latest", "1.2.3.4", "01.2.3"])
def test_an_invalid_version_is_a_plain_error_and_exit_1(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    result, stub = invoke(monkeypatch, ["scan", "acme.tool", "--version", bad])
    assert result.exit_code == 1 and stub.calls == [] and result.stdout == ""
    assert "not a valid semver version" in result.stderr and "--version" in result.stderr


def test_an_unknown_version_is_a_plain_error_and_exit_1(monkeypatch: pytest.MonkeyPatch) -> None:
    error = VersionProblem("Version 9.9.9 is not published for this extension. Use --version with a published version such as 1.2.3.")
    result, stub = invoke(monkeypatch, ["scan", "acme.tool", "--version", "9.9.9"], Stub(error))
    assert result.exit_code == 1 and stub.calls == [("acme.tool", "9.9.9", False)]
    assert result.stderr.startswith("Error: Version 9.9.9 is not published") and result.stdout == ""


# --- 17.5 --no-ai -------------------------------------------------------------------------------------------------------------


def test_the_flag_is_passed_through(monkeypatch: pytest.MonkeyPatch) -> None:
    _, stub = invoke(monkeypatch, ["scan", "acme.tool", "--no-ai"])
    assert stub.calls == [("acme.tool", None, True)]
    _, other = invoke(monkeypatch, ["scan", "acme.tool"])
    assert other.calls == [("acme.tool", None, False)]


def test_no_ai_runs_with_an_empty_environment_and_has_no_debate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cli, "load_settings", lambda: scan_settings(tmp_path))
    monkeypatch.setattr(cli, "run_scan", functools.partial(pipeline.run_scan, deps=make_deps(RISKY)))  # a fake that fails if the AI is used
    result = runner.invoke(cli.app, ["scan", "acme.tool", "--no-ai"])
    assert result.exit_code == 0, result.stderr
    assert "Verdict: Suspicious" in result.stdout and "Debate summary" not in result.stdout
    assert "Evidence coverage: not applicable (Stage 1 only)" in result.stdout


# --- 17.6 errors ----------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error",
    [
        NetworkProblem("Could not get the extension from Open VSX: HTTP 503. Check your internet connection and try again."),
        ExtensionNotFound("Extension acme.tool was not found on Open VSX. Check the spelling of the extension ID (namespace.name)."),
        ChecksumMismatch("Archive hash mismatch: expected a, got b. Nothing was analyzed. Try again later."),
        DatabaseFailure("Could not open or create the database file at x: boom."),
        MigrationFailure("Migration 002_coverage.py failed and was rolled back: boom The scan was not run."),
        ConfigError("LLM_PROVIDER is not set. Set it to use the AI review, or run with --no-ai."),
        VersionProblem("Version 9.9.9 is not published for this extension."),
        PipelineError("The scan failed."),
    ],
)
def test_each_pipeline_error_is_one_readable_stderr_line_and_exit_1(monkeypatch: pytest.MonkeyPatch, error: PipelineError) -> None:
    result, _ = invoke(monkeypatch, ["scan", "acme.tool"], Stub(error))
    assert result.exit_code == 1 and result.stdout == ""
    assert result.stderr == f"Error: {error}\n"
    assert "Traceback" not in result.stderr and 'File "' not in result.stderr


def test_a_low_level_error_is_turned_into_a_plain_message(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = invoke(monkeypatch, ["scan", "acme.tool"], Stub(IngestError("Request failed with HTTP 500.", 500)))
    assert result.exit_code == 1 and "Could not get the extension from Open VSX" in result.stderr


def test_an_unexpected_error_shows_only_its_type(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = invoke(monkeypatch, ["scan", "acme.tool"], Stub(RuntimeError(f"boom with {KEY}")), env={"LLM_API_KEY": KEY})
    assert result.exit_code == 1 and result.stderr == "Error: The scan failed unexpectedly (RuntimeError).\n"
    assert "boom" not in result.output and KEY not in result.output


def test_a_secret_in_an_error_message_is_masked(monkeypatch: pytest.MonkeyPatch) -> None:
    error = NetworkProblem(f"The provider answered 401 for key {KEY}.")
    result, _ = invoke(monkeypatch, ["scan", "acme.tool"], Stub(error), env={"LLM_API_KEY": KEY})
    assert KEY not in result.output and "[REDACTED]" in result.stderr


@pytest.mark.parametrize("args", [["scan", "acme.tool"], ["scan", "acme.tool", "--output", "json"]])
def test_a_secret_in_the_card_is_masked_in_text_and_json(monkeypatch: pytest.MonkeyPatch, args: list[str]) -> None:
    result, _ = invoke(monkeypatch, args, Stub(make_card(summary=f"Leaked {KEY} here.")), env={"LLM_API_KEY": KEY})
    assert result.exit_code == 0 and KEY not in result.output and "[REDACTED]" in result.stdout


def test_secret_looking_environment_values_are_masked_but_short_ones_are_not(monkeypatch: pytest.MonkeyPatch) -> None:
    env = {"MY_SERVICE_TOKEN": "tok-abcdefgh-123456", "SOME_PASSWORD": "pw"}
    result, _ = invoke(monkeypatch, ["scan", "acme.tool"], Stub(PipelineError("bad tok-abcdefgh-123456 and pw")), env=env)
    assert "tok-abcdefgh-123456" not in result.stderr and "bad [REDACTED] and pw" in result.stderr


def test_a_bad_setting_is_reported_without_its_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "load_settings", Settings)  # the real loader, reading only the environment below
    monkeypatch.setattr(Settings, "model_config", {**Settings.model_config, "env_file": None})
    result, stub = invoke(monkeypatch, ["scan", "acme.tool"], env={"LLM_MAX_TOKENS": "0", "LLM_API_KEY": KEY})
    assert result.exit_code == 1 and stub.calls == []
    assert "LLM_MAX_TOKENS" in result.stderr and "A setting has a bad value" in result.stderr
    assert KEY not in result.output and "Traceback" not in result.stderr


def test_the_real_pipeline_error_for_an_unknown_extension_reaches_stderr(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from gulyabani.ingester import ExtensionNotFoundError

    deps = make_deps(RISKY)

    def missing(*args: object, **kwargs: object) -> Any:
        raise ExtensionNotFoundError("Extension acme.tool was not found on Open VSX.")

    deps.ingest = missing
    monkeypatch.setattr(cli, "load_settings", lambda: scan_settings(tmp_path))
    monkeypatch.setattr(cli, "run_scan", functools.partial(pipeline.run_scan, deps=deps))
    result = runner.invoke(cli.app, ["scan", "acme.tool", "--no-ai"])
    assert result.exit_code == 1 and result.stdout == ""
    assert "was not found on Open VSX" in result.stderr and "Check the spelling" in result.stderr
