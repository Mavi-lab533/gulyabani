"""Task 24.7: a skipped AI court is always said out loud, on the card, in the CLI output and in the JSON.

Code paths: gulyabani/pipeline.py (_analyze sets `ai_court_note`; missing LLM settings skip the
court instead of stopping the scan), gulyabani/xray_card.py (card_to_text prints the note) and
gulyabani/cli.py. Fakes only: no network, no real AI.
"""

from __future__ import annotations

import functools
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from gulyabani import cli
from gulyabani.ai_adapter import AIAdapterProviderError, AIAdapterTimeoutError
from gulyabani.pipeline import run_scan
from tests.helpers.replay_adapter import ReplayAdapter
from tests.pipeline_helpers import HARMLESS, RISKY, ScriptedAdapter, llm_settings, make_deps, scan_settings

ID = "acme.tool"


def scan(tmp_path: Path, deps, *, no_ai: bool, settings=None):  # type: ignore[no-untyped-def]
    return run_scan(ID, None, no_ai, settings or scan_settings(tmp_path), deps=deps)


def shown_everywhere(card, needle: str) -> None:  # type: ignore[no-untyped-def]
    assert card.ai_court_note is not None and needle in card.ai_court_note
    assert card.ai_court_note in card.to_text()
    assert json.loads(card.to_output_json())["ai_court_note"] == card.ai_court_note


def test_no_ai_flag_with_flagged_code_says_the_court_was_skipped(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY), no_ai=True)
    shown_everywhere(card, "AI court skipped: --no-ai was used")
    assert card.verdict.verdict == "suspicious" and card.verdict.stage == "stage1"
    assert card.ai_court_note in card.skipped_checks


def test_no_ai_flag_on_a_harmless_archive_still_says_so_but_stays_clean(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(HARMLESS), no_ai=True)
    shown_everywhere(card, "AI court skipped: --no-ai was used")
    assert "not needed" in card.ai_court_note  # type: ignore[operator]
    assert card.verdict.verdict == "clean" and card.ai_court_note not in card.skipped_checks


def test_no_model_configured_skips_the_court_instead_of_failing(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY, adapter=ScriptedAdapter()), no_ai=False)
    shown_everywhere(card, "AI court skipped: no AI model is configured")
    assert "LLM_PROVIDER" in card.ai_court_note  # type: ignore[operator]
    assert card.verdict.verdict == "suspicious" and card.verdict.stage == "stage1" and card.ai_unavailable is True
    assert card.debate_summary is None and card.ai_court_note in card.skipped_checks


def test_no_model_configured_on_a_harmless_archive_is_still_clean(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(HARMLESS), no_ai=False)
    assert card.verdict.verdict == "clean"
    assert card.ai_court_note is not None and "not needed" in card.ai_court_note


@pytest.mark.parametrize(
    ("error", "reason"),
    [(AIAdapterTimeoutError("slow"), "the AI did not answer in time"), (AIAdapterProviderError("down"), "the AI service failed")],
)
def test_a_model_error_says_the_court_was_skipped_and_why(tmp_path: Path, error: Exception, reason: str) -> None:
    card = scan(tmp_path, make_deps(RISKY, adapter=ReplayAdapter([error])), no_ai=False, settings=llm_settings(tmp_path))
    shown_everywhere(card, f"AI court skipped: the AI call failed ({reason})")
    assert card.verdict.verdict != "clean" and card.ai_unavailable is True


def test_a_court_that_ran_has_no_skip_note(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY, adapter=ScriptedAdapter()), no_ai=False, settings=llm_settings(tmp_path))
    assert card.ai_court_note is None and "AI court skipped" not in card.to_text()


def test_hard_proof_says_the_court_was_not_needed(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY, listed=[ID]), no_ai=False, settings=llm_settings(tmp_path))
    assert card.verdict.verdict == "malicious"
    assert card.ai_court_note is not None and card.ai_court_note.startswith("AI court not run: hard proof")


def test_the_cli_prints_the_skip_note_in_text_and_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "run_scan", functools.partial(run_scan, deps=make_deps(RISKY)))
    monkeypatch.setattr(cli, "load_settings", lambda: scan_settings(tmp_path))
    runner = CliRunner()
    text = runner.invoke(cli.app, ["scan", ID, "--no-ai"])
    assert text.exit_code == 0 and "AI court skipped: --no-ai was used" in text.stdout
    as_json = runner.invoke(cli.app, ["scan", ID, "--no-ai", "--output", "json"])
    assert "AI court skipped: --no-ai was used" in json.loads(as_json.stdout)["ai_court_note"]
