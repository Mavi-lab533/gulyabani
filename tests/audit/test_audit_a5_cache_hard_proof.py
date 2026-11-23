"""A5: decide_cache mistakes a strong Stage 2 verdict for stored hard proof.

Code path: gulyabani/pipeline.py decide_cache computes
`had_hard_proof = verdict == "malicious" and confidence == 1.0`. But judge._confidence
(gulyabani/court/judge.py) gives a Stage 2 "malicious" verdict confidence
clamp(score / (2 * malicious_threshold), .., 1.0), which is exactly 1.0 once the accusation score
reaches 6.0 (two reachable high excerpts, 3.0 each). Such a stored verdict came from the AI court
(stage "stage2"), not from hard proof. When hard proof shows up later (for example the extension joins
Open VSX's malicious list), the cache should be discarded, but it is reused.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from gulyabani import store
from gulyabani.db import open_db, run_migrations
from gulyabani.models import MaliciousListInfo, Verdict
from gulyabani.pipeline import decide_cache
from gulyabani.xray_card import render_card
from tests.court_helpers import SETTINGS

VID = "acme.tool@1.0.0"
SHA = "a" * 64
LISTED_NOT = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "cache.db")
    run_migrations(connection)
    yield connection
    connection.close()


@pytest.mark.xfail(strict=True, reason="A5: claim not yet fixed")
def test_stage2_malicious_with_full_confidence_is_rescanned_when_hard_proof_appears(conn: sqlite3.Connection) -> None:
    verdict = Verdict("malicious", 1.0, ["reason"], [], "stage2")
    store.save_archive_hash(conn, VID, SHA)
    store.save_verdict(conn, VID, verdict, SETTINGS)
    store.save_card(conn, VID, render_card("acme.tool", "Tool", "1.0.0", verdict, malicious_list=LISTED_NOT))

    decision = decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=True)

    assert (decision.reuse, decision.reason) == (False, "new hard proof was found")
