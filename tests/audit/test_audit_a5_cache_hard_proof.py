"""A5 (fixed in task 21.2): decide_cache reads an explicit hard-proof flag.

The old code guessed "had hard proof" from `verdict == "malicious" and confidence == 1.0`. But
judge._confidence gives a Stage 2 "malicious" verdict confidence 1.0 once the accusation score
reaches 2 x malicious_threshold, so a strong AI verdict looked like stored hard proof, and new hard
proof (for example the extension joining Open VSX's malicious list) was ignored.

Now `store.save_verdict` stores a `hard_proof` flag (migration 003) and `decide_cache` reads it.
A row saved before migration 003 has no flag (NULL): it counts as "no hard proof".
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from gulyabani import store
from gulyabani.db import open_db, run_migrations
from gulyabani.models import MaliciousListInfo, Verdict
from gulyabani.pipeline import decide_cache, run_scan
from gulyabani.xray_card import render_card
from tests.court_helpers import SETTINGS
from tests.pipeline_helpers import RISKY, make_deps, scan_settings

VID = "acme.tool@1.0.0"
SHA = "a" * 64
LISTED_NOT = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "cache.db")
    run_migrations(connection)
    yield connection
    connection.close()


def _store(conn: sqlite3.Connection, verdict: Verdict, *, hard_proof: bool) -> None:
    store.save_archive_hash(conn, VID, SHA)
    store.save_verdict(conn, VID, verdict, SETTINGS, hard_proof=hard_proof)
    store.save_card(conn, VID, render_card("acme.tool", "Tool", "1.0.0", verdict, malicious_list=LISTED_NOT))


def test_stage2_malicious_with_full_confidence_is_rescanned_when_hard_proof_appears(conn: sqlite3.Connection) -> None:
    _store(conn, Verdict("malicious", 1.0, ["reason"], [], "stage2"), hard_proof=False)

    decision = decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=True)

    assert (decision.reuse, decision.reason) == (False, "new hard proof was found")


def test_a_stored_hard_proof_verdict_is_reused_when_the_hard_proof_is_still_there(conn: sqlite3.Connection) -> None:
    _store(conn, Verdict("malicious", 1.0, ["listed"], [], "stage1"), hard_proof=True)

    decision = decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=True)

    assert (decision.reuse, decision.reason) == (True, "nothing changed")


def test_the_flag_is_stored_and_read_back(conn: sqlite3.Connection) -> None:
    verdict = Verdict("malicious", 1.0, ["listed"], [], "stage1")
    store.save_verdict(conn, VID, verdict, SETTINGS, hard_proof=True)
    assert store.load_verdict(conn, VID).hard_proof is True  # type: ignore[union-attr]
    store.save_verdict(conn, VID, verdict, SETTINGS)  # the default is "no hard proof"
    assert store.load_verdict(conn, VID).hard_proof is False  # type: ignore[union-attr]


def test_a_row_saved_before_migration_003_counts_as_no_hard_proof(conn: sqlite3.Connection) -> None:
    _store(conn, Verdict("malicious", 1.0, ["listed"], [], "stage1"), hard_proof=True)
    with conn:
        conn.execute("UPDATE verdicts SET hard_proof = NULL")  # what an old row looks like

    assert store.load_verdict(conn, VID).hard_proof is None  # type: ignore[union-attr]
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=True).reuse is False
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False).reuse is True


@pytest.mark.parametrize(("listed", "expected"), [(True, True), (False, False)])
def test_the_pipeline_saves_the_flag(tmp_path: Path, listed: bool, expected: bool) -> None:
    settings = scan_settings(tmp_path)
    deps = make_deps(RISKY, listed=["acme.tool"] if listed else None)
    card = run_scan("acme.tool", None, True, settings, deps=deps)
    assert (card.verdict.verdict == "malicious") is listed
    connection = open_db(settings.database_path)
    try:
        saved = store.load_verdict(connection, "acme.tool@" + card.version)
    finally:
        connection.close()
    assert saved is not None and saved.hard_proof is expected


def test_confidence_alone_never_sets_the_flag(conn: sqlite3.Connection) -> None:
    _store(conn, Verdict("malicious", 1.0, ["reason"], [], "stage2"), hard_proof=False)
    assert store.load_verdict(conn, VID).hard_proof is False  # type: ignore[union-attr]
