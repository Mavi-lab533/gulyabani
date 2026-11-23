"""Task 22.5: `gulyabani scan --fail-on <verdicts>`.

Exit 1 when the verdict is one of the listed values, 0 otherwise. Without the option the old rule
holds: 0 whenever the scan finished. An unknown value exits with 2 and a plain message. The pipeline
is a stub; no network, no real AI.
"""

from __future__ import annotations

from typing import Any

import pytest
from typer.testing import CliRunner

from gulyabani import cli
from gulyabani.config import Settings
from gulyabani.models import MaliciousListInfo, Verdict, XRayCard
from gulyabani.xray_card import render_card

NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)
runner = CliRunner()


def card_of(kind: str) -> XRayCard:
    return render_card("acme.tool", "Tool", "1.0.0", Verdict(kind, 0.7, [], [], "stage1"), malicious_list=NOT_LISTED)  # type: ignore[arg-type]


class Stub:
    def __init__(self, card: XRayCard) -> None:
        self.card = card
        self.calls: list[tuple[Any, ...]] = []

    def __call__(self, extension_id: str, version: str | None, no_ai: bool, settings: Settings) -> XRayCard:
        self.calls.append((extension_id, version, no_ai))
        return self.card


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "load_settings", lambda: Settings(_env_file=None))
    for name in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)


def run(monkeypatch: pytest.MonkeyPatch, kind: str, *extra: str):  # type: ignore[no-untyped-def]
    stub = Stub(card_of(kind))
    monkeypatch.setattr(cli, "run_scan", stub)
    return runner.invoke(cli.app, ["scan", "acme.tool", *extra]), stub


ALL = "malicious,suspicious,could_not_be_checked"


def test_a_clean_run_exits_0_even_with_every_value(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = run(monkeypatch, "clean", "--fail-on", ALL)
    assert result.exit_code == 0
    assert "Verdict: Clean" in result.stdout


@pytest.mark.parametrize("kind", ["malicious", "suspicious"])
def test_a_listed_verdict_exits_1_and_still_prints_the_card(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    result, _ = run(monkeypatch, kind, "--fail-on", kind)
    assert result.exit_code == 1
    assert f"Verdict: {kind.capitalize()}" in result.stdout and result.stderr == ""


def test_a_verdict_that_is_not_listed_exits_0(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = run(monkeypatch, "suspicious", "--fail-on", "malicious")
    assert result.exit_code == 0


def test_could_not_be_checked_without_the_option_exits_0(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = run(monkeypatch, "unscanned")
    assert result.exit_code == 0
    assert "Verdict: Could not be checked" in result.stdout


def test_could_not_be_checked_with_the_option_exits_1(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = run(monkeypatch, "unscanned", "--fail-on", "could_not_be_checked")
    assert result.exit_code == 1


def test_could_not_be_checked_is_not_matched_by_the_other_values(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = run(monkeypatch, "unscanned", "--fail-on", "malicious,suspicious")
    assert result.exit_code == 0


def test_spaces_around_values_are_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = run(monkeypatch, "malicious", "--fail-on", " suspicious , malicious ")
    assert result.exit_code == 1


def test_json_output_with_a_listed_verdict_exits_1(monkeypatch: pytest.MonkeyPatch) -> None:
    result, _ = run(monkeypatch, "unscanned", "--output", "json", "--fail-on", "could_not_be_checked")
    assert result.exit_code == 1 and '"could_not_be_checked"' in result.stdout


@pytest.mark.parametrize("bad", ["clean", "unscanned", "Malicious", "bogus", "malicious,bogus", "", ","])
def test_an_unknown_value_is_refused_with_exit_2_before_any_scan(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    result, stub = run(monkeypatch, "malicious", "--fail-on", bad)
    assert result.exit_code == 2 and result.exit_code != 1
    assert stub.calls == [] and result.stdout == ""
    assert "Error: --fail-on does not accept" in result.stderr
    assert "malicious, suspicious, could_not_be_checked" in result.stderr
    assert "Usage: gulyabani scan" in result.stderr and "Traceback" not in result.stderr


def test_the_option_is_documented_in_the_help() -> None:
    result = runner.invoke(cli.app, ["scan", "--help"])
    assert result.exit_code == 0
    assert "--fail-on" in result.stdout and "could_not_be_checked" in result.stdout
