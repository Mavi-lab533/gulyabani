"""Tests for saving and loading pipeline outputs (tasks 16.1 and 16.9). Temp database, no network."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings

from gulyabani import store
from gulyabani.constants import RULESET_VERSION
from gulyabani.db import open_db, run_migrations
from gulyabani.models import (
    Coverage,
    DroppedSignal,
    GulyabaniGrimoire,
    Excerpt,
    MaliciousListInfo,
    Signal,
    UnreadFile,
    Verdict,
)
from gulyabani.xray_card import render_card
from tests.court_helpers import SETTINGS, settings_with
from tests.strategies import st_verdict

VID = "acme.tool@1.0.0"


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "store.db")
    run_migrations(connection)
    yield connection
    connection.close()


def coverage() -> Coverage:
    return Coverage(900, 12, 4, [DroppedSignal("raw_ip", "medium", "extension/a.js", 3)],
                    [UnreadFile("extension/x.node", "binary", True)], False)


def verdict(kind: str = "suspicious", cov: Coverage | None = None, note: str = "") -> Verdict:
    return Verdict(kind, 0.7, ["reason one", "reason two"], [1, 2], "stage2", note, cov)  # type: ignore[arg-type]


def test_the_ruleset_version_is_eleven() -> None:
    assert store.RULESET_VERSION == RULESET_VERSION == "11"  # raised after the live-window review and the audit triage (was "10")


# --- 16.1 save, load, overwrite -------------------------------------------------------------------------------------


def test_signals_save_load_and_overwrite(conn: sqlite3.Connection) -> None:
    first = [
        Signal("raw_ip", "medium", "extension/a.js", 3, "203.0.113.5", {"dense": True, "col_start": 4}),
        Signal("evil_twin", "medium", None, None, "Copy of a real extension."),
    ]
    store.save_signals(conn, VID, first)
    assert store.load_signals(conn, VID) == first
    store.save_signals(conn, VID, first[:1])
    assert store.load_signals(conn, VID) == first[:1]
    assert store.load_signals(conn, "acme.other@1.0.0") == []


def test_bundle_save_load_and_overwrite(conn: sqlite3.Connection) -> None:
    one = GulyabaniGrimoire([Excerpt(1, "extension/a.js", 1, 2, "text")], header="H\n", coverage=coverage(), total_chars=10)
    store.save_grimoire(conn, VID, one)
    assert store.load_grimoire(conn, VID) == one
    two = GulyabaniGrimoire([], header="", coverage=None, total_chars=0)
    store.save_grimoire(conn, VID, two)
    assert store.load_grimoire(conn, VID) == two
    assert store.load_grimoire(conn, "acme.other@1.0.0") is None


def test_verdict_save_load_and_overwrite_with_the_rules_it_was_made_under(conn: sqlite3.Connection) -> None:
    store.save_verdict(conn, VID, verdict(), settings_with(malicious_threshold=4.0, suspicious_threshold=1.5))
    loaded = store.load_verdict(conn, VID)
    assert loaded is not None
    assert loaded.verdict == verdict()
    assert (loaded.ruleset_version, loaded.malicious_threshold, loaded.suspicious_threshold) == ("11", 4.0, 1.5)  # the ruleset version in force when it was saved
    store.save_verdict(conn, VID, verdict("malicious"), SETTINGS)
    again = store.load_verdict(conn, VID)
    assert again is not None and again.verdict.verdict == "malicious" and again.malicious_threshold == 3.0
    assert conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0] == 1


def test_card_save_load_and_overwrite(conn: sqlite3.Connection) -> None:
    card = render_card("acme.tool", "Tool", "1.0.0", verdict("suspicious"), signals=[Signal("raw_ip", "medium", "extension/a.js", 3, "x")])
    store.save_card(conn, VID, card)
    assert store.load_card(conn, VID) == card
    other = render_card("acme.tool", "Tool", "1.0.0", verdict("unscanned"))
    store.save_card(conn, VID, other)
    assert store.load_card(conn, VID) == other
    assert conn.execute("SELECT COUNT(*) FROM xray_cards").fetchone()[0] == 1


def test_archive_hash_save_load_and_overwrite(conn: sqlite3.Connection) -> None:
    assert store.load_archive_hash(conn, VID) is None
    store.save_archive_hash(conn, VID, "a" * 64, 100)
    assert store.load_archive_hash(conn, VID) == "a" * 64
    store.save_archive_hash(conn, VID, "b" * 64)
    assert store.load_archive_hash(conn, VID) == "b" * 64


def test_every_save_creates_the_version_rows_and_keeps_other_versions_apart(conn: sqlite3.Connection) -> None:
    store.save_signals(conn, VID, [Signal("raw_ip", "low", None, None, "a")])
    store.save_signals(conn, "acme.tool@1.1.0", [Signal("raw_ip", "low", None, None, "b")])
    assert [s.evidence_text for s in store.load_signals(conn, VID)] == ["a"]
    assert [s.evidence_text for s in store.load_signals(conn, "acme.tool@1.1.0")] == ["b"]


def test_a_failed_save_leaves_no_half_written_version(conn: sqlite3.Connection) -> None:
    bad = [Signal("raw_ip", "low", None, None, "ok", {"x": object()})]
    with pytest.raises(TypeError):
        store.save_signals(conn, VID, bad)  # extra cannot be turned into JSON
    assert store.load_signals(conn, VID) == [] and not conn.in_transaction


def test_unreadable_rows_load_as_not_stored(conn: sqlite3.Connection) -> None:
    store.save_card(conn, VID, render_card("acme.tool", "Tool", "1", verdict("unscanned")))
    conn.execute("UPDATE xray_cards SET card_json = 'not json'")
    assert store.load_card(conn, VID) is None
    store.save_grimoire(conn, VID, GulyabaniGrimoire([]))
    conn.execute("UPDATE evidence_bundles SET bundle_json = '{broken'")
    assert store.load_grimoire(conn, VID) is None
    store.save_verdict(conn, VID, verdict(), SETTINGS)
    conn.execute("UPDATE verdicts SET reasons_json = '{broken'")
    assert store.load_verdict(conn, VID) is None


# --- 16.9 coverage and the ruleset version ------------------------------------------------------------------------------


def test_a_verdict_with_coverage_round_trips_and_a_null_coverage_loads_as_none(conn: sqlite3.Connection) -> None:
    store.save_verdict(conn, VID, verdict(cov=coverage()), SETTINGS)
    loaded = store.load_verdict(conn, VID)
    assert loaded is not None and loaded.verdict.coverage == coverage()
    assert conn.execute("SELECT coverage_json FROM verdicts").fetchone()[0] is not None
    store.save_verdict(conn, VID, verdict(cov=None), SETTINGS)
    assert conn.execute("SELECT coverage_json FROM verdicts").fetchone()[0] is None
    again = store.load_verdict(conn, VID)
    assert again is not None and again.verdict.coverage is None


def test_the_note_comes_back_from_the_stored_card(conn: sqlite3.Connection) -> None:
    note = "Stage 1 signals reviewed and judged benign by AI agents."
    clean = Verdict("clean", 0.8, [], [], "stage2", note)
    store.save_verdict(conn, VID, clean, SETTINGS)
    assert store.load_verdict(conn, VID).verdict.stage1_signals_note == ""  # type: ignore[union-attr]
    not_listed = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)
    store.save_card(conn, VID, render_card("acme.tool", "Tool", "1", clean, malicious_list=not_listed))
    assert store.load_verdict(conn, VID).verdict.stage1_signals_note == note  # type: ignore[union-attr]


def test_a_row_written_by_an_older_ruleset_keeps_its_version(conn: sqlite3.Connection) -> None:
    store.save_verdict(conn, VID, verdict(), SETTINGS)
    conn.execute("UPDATE verdicts SET ruleset_version = '1'")
    loaded = store.load_verdict(conn, VID)
    assert loaded is not None and loaded.ruleset_version == "1"


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(v=st_verdict())
def test_verdict_round_trip_property(conn: sqlite3.Connection, v: Verdict) -> None:
    """Any verdict, with or without coverage, comes back the same (the note is held by the card)."""
    store.save_verdict(conn, VID, v, SETTINGS)
    loaded = store.load_verdict(conn, VID)
    assert loaded is not None
    expected = Verdict(v.verdict, v.confidence, v.reasons, v.citations, v.stage, "", v.coverage)
    assert loaded.verdict == expected
