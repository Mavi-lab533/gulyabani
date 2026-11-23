"""Task 22.4: user-facing JSON says "could_not_be_checked", never "unscanned", "clean" or null.

The stored form keeps "unscanned" (old rows must still load). Only the output edge maps it: the
CLI `--output json` and `POST /scan`. The pipeline is a stub; no network, no real AI.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from gulyabani import api, cli, store
from gulyabani.config import Settings
from gulyabani.court.judge import judge
from gulyabani.db import open_db, run_migrations
from gulyabani.models import Coverage, GulyabaniGrimoire, MaliciousListInfo, UnreadFile, Verdict, XRayCard
from gulyabani.xray_card import render_card
from tests.court_helpers import SETTINGS

NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)
runner = CliRunner()


def card_of(kind: str) -> XRayCard:
    return render_card("acme.tool", "Tool", "1.0.0", Verdict(kind, 0.7, [], [], "stage1"), malicious_list=NOT_LISTED)  # type: ignore[arg-type]


def unread_file_card() -> XRayCard:
    """A card for an extension with a file that could not be read (Req 21.5b), made by the real Judge."""
    coverage = Coverage(100, 0, 0, [], [UnreadFile("extension/bin/tool.node", "binary", False)], True)
    verdict = judge(GulyabaniGrimoire(excerpts=[]), None, None, [], hard_proof=False, settings=SETTINGS, coverage=coverage)
    return render_card("acme.tool", "Tool", "1.0.0", verdict, malicious_list=NOT_LISTED)


def stub(card: XRayCard):  # type: ignore[no-untyped-def]
    def run(extension_id: str, version: str | None, no_ai: bool, settings: Settings) -> XRayCard:
        return card
    return run


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "load_settings", lambda: Settings(_env_file=None))
    monkeypatch.setattr(api, "load_settings", lambda: Settings(_env_file=None))
    for name in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)


def cli_json(monkeypatch: pytest.MonkeyPatch, card: XRayCard) -> dict[str, Any]:
    monkeypatch.setattr(cli, "run_scan", stub(card))
    result = runner.invoke(cli.app, ["scan", "acme.tool", "--output", "json"])
    assert result.exit_code == 0, result.output
    return json.loads(result.stdout)


def api_json(monkeypatch: pytest.MonkeyPatch, card: XRayCard) -> dict[str, Any]:
    monkeypatch.setattr(api, "run_scan", stub(card))
    response = TestClient(api.app).post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == 200
    return response.json()


# --- the unread-file case end to end ---------------------------------------------------------------------------


def test_the_judge_makes_an_unread_file_card_could_not_be_checked() -> None:
    card = unread_file_card()
    assert card.verdict.verdict == "unscanned"  # the stored form
    assert "Verdict: Could not be checked" in card.to_text()


def test_cli_json_of_an_unread_file_card_says_could_not_be_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    data = cli_json(monkeypatch, unread_file_card())
    assert data["verdict"]["verdict"] == "could_not_be_checked"


def test_api_json_of_an_unread_file_card_says_could_not_be_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    data = api_json(monkeypatch, unread_file_card())
    assert data["verdict"]["verdict"] == "could_not_be_checked"


@pytest.mark.parametrize("output", ["cli", "api"])
def test_the_output_never_says_unscanned(monkeypatch: pytest.MonkeyPatch, output: str) -> None:
    card = card_of("unscanned")
    data = cli_json(monkeypatch, card) if output == "cli" else api_json(monkeypatch, card)
    assert data["verdict"]["verdict"] == "could_not_be_checked"
    assert data["verdict"]["verdict"] not in ("unscanned", "clean", None)


@pytest.mark.parametrize("kind", ["clean", "suspicious", "malicious"])
def test_other_verdicts_are_written_unchanged(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    assert cli_json(monkeypatch, card_of(kind))["verdict"]["verdict"] == kind
    assert api_json(monkeypatch, card_of(kind))["verdict"]["verdict"] == kind


# --- the stored form and round trips --------------------------------------------------------------------------


def test_the_stored_card_keeps_unscanned(tmp_path) -> None:  # type: ignore[no-untyped-def]
    conn = open_db(tmp_path / "s.db")
    try:
        run_migrations(conn)
        card = unread_file_card()
        store.save_card(conn, "acme.tool@1.0.0", card)
        raw = conn.execute("SELECT card_json FROM xray_cards").fetchone()[0]
        assert json.loads(raw)["verdict"]["verdict"] == "unscanned"
        assert store.load_card(conn, "acme.tool@1.0.0") == card
    finally:
        conn.close()


def test_the_output_json_loads_back_as_the_same_card() -> None:
    card = unread_file_card()
    assert XRayCard.from_json(card.to_output_json()) == card


def test_a_non_unscanned_card_has_identical_output_and_stored_json() -> None:
    card = card_of("suspicious")
    assert card.to_output_json() == card.to_json()
