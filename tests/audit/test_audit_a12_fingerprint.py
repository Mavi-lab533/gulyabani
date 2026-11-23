"""A12: fingerprint reuse and blob threshold boundary.

A12a, gulyabani/filter/fingerprint.py `fingerprint_for_version`: a stored
fingerprint is returned for the version id without checking that the archive or
`min_blob_decoded_bytes` match what it was computed from.

A12b, `has_encoded_blob` uses `>=` on the decoded size, while
gulyabani/filter/static_rules.py `blob_hits` uses `>`. A blob that decodes to
exactly the threshold is a blob for one and not for the other.
"""

from __future__ import annotations

import sqlite3

import pytest

from gulyabani.db import open_db, run_migrations
from gulyabani.filter.fingerprint import blob_decoded_size, fingerprint_for_version, has_encoded_blob
from gulyabani.filter.static_rules import blob_hits
from tests.court_helpers import MAIN, archive_of

VID = "acme.tool@1.0.0"
HEX_BLOB = "0123456789abcdef" * 8  # 128 hex characters, 16 distinct, decodes to 64 bytes


@pytest.fixture
def conn(tmp_path) -> sqlite3.Connection:
    connection = open_db(tmp_path / "t.db")
    run_migrations(connection)
    return connection


@pytest.mark.xfail(strict=True, reason="A12a: claim not yet fixed")
def test_stored_fingerprint_is_not_reused_for_a_different_archive(conn: sqlite3.Connection) -> None:
    first = archive_of({MAIN: "const x = 1;"})
    other = archive_of({MAIN: 'const h = "http://evil.example.invalid/x";'})
    fingerprint_for_version(conn, VID, first)

    result = fingerprint_for_version(conn, VID, other)

    assert result.fingerprint is not None
    assert result.fingerprint.network_refs == ["evil.example.invalid"]


@pytest.mark.xfail(strict=True, reason="A12a: claim not yet fixed")
def test_stored_fingerprint_is_not_reused_for_a_different_blob_threshold(conn: sqlite3.Connection) -> None:
    archive = archive_of({MAIN: f'const d = "{HEX_BLOB}";'})
    first = fingerprint_for_version(conn, VID, archive, min_blob_decoded_bytes=512)
    assert first.fingerprint is not None and not first.fingerprint.has_obfuscation  # setup

    second = fingerprint_for_version(conn, VID, archive, min_blob_decoded_bytes=16)

    assert second.fingerprint is not None
    assert second.fingerprint.has_obfuscation


@pytest.mark.xfail(strict=True, reason="A12b: claim not yet fixed")
def test_blob_exactly_at_threshold_gets_the_same_answer_from_both_functions() -> None:
    line = f'const d = "{HEX_BLOB}";'
    threshold = blob_decoded_size(HEX_BLOB)
    assert threshold == 64  # setup

    assert has_encoded_blob(line, threshold) == bool(blob_hits(line, threshold))
