"""A12: fingerprint reuse and blob threshold boundary.

A12a, gulyabani/filter/fingerprint.py `fingerprint_for_version`: a stored
fingerprint is returned for the version id without checking that the archive or
`min_blob_decoded_bytes` match what it was computed from.

A12b, `has_encoded_blob` uses `>=` on the decoded size, while
gulyabani/filter/static_rules.py `blob_hits` uses `>`. A blob that decodes to
exactly the threshold is a blob for one and not for the other.

Fixed in task 22.3: a stored fingerprint is reused only for the same archive SHA-256, the same
`min_blob_decoded_bytes` and the same trusted-publishing flag (migration 004). Every blob check
uses one rule: the decoded size must exceed the threshold (Req 5.2, 7.4).
"""

from __future__ import annotations

import sqlite3

import pytest

from gulyabani.court.decoder import decode_blobs
from gulyabani.db import open_db, run_migrations
from gulyabani.filter.fingerprint import (
    archive_sha256,
    blob_decoded_size,
    fingerprint_for_version,
    has_encoded_blob,
)
from gulyabani.filter.static_rules import blob_hits
from tests.court_helpers import MAIN, archive_of

VID = "acme.tool@1.0.0"
HEX_BLOB = "0123456789abcdef" * 8  # 128 hex characters, 16 distinct, decodes to 64 bytes


@pytest.fixture
def conn(tmp_path) -> sqlite3.Connection:
    connection = open_db(tmp_path / "t.db")
    run_migrations(connection)
    return connection


def test_stored_fingerprint_is_not_reused_for_a_different_archive(conn: sqlite3.Connection) -> None:
    first = archive_of({MAIN: "const x = 1;"})
    other = archive_of({MAIN: 'const h = "http://evil.example.invalid/x";'})
    fingerprint_for_version(conn, VID, first)

    result = fingerprint_for_version(conn, VID, other)

    assert result.fingerprint is not None
    assert result.fingerprint.network_refs == ["evil.example.invalid"]


def test_stored_fingerprint_is_not_reused_for_a_different_blob_threshold(conn: sqlite3.Connection) -> None:
    archive = archive_of({MAIN: f'const d = "{HEX_BLOB}";'})
    first = fingerprint_for_version(conn, VID, archive, min_blob_decoded_bytes=512)
    assert first.fingerprint is not None and not first.fingerprint.has_obfuscation  # setup

    second = fingerprint_for_version(conn, VID, archive, min_blob_decoded_bytes=16)

    assert second.fingerprint is not None
    assert second.fingerprint.has_obfuscation


def test_blob_exactly_at_threshold_gets_the_same_answer_from_both_functions() -> None:
    line = f'const d = "{HEX_BLOB}";'
    threshold = blob_decoded_size(HEX_BLOB)
    assert threshold == 64  # setup

    assert has_encoded_blob(line, threshold) == bool(blob_hits(line, threshold))


@pytest.mark.parametrize(("threshold", "expected"), [(63, True), (64, False), (65, False)])
def test_one_rule_for_every_blob_check_the_size_must_exceed_the_threshold(threshold: int, expected: bool) -> None:
    # Req 5.2 and 7.4: "decoded byte length exceeds the configured minimum".
    line = f'const d = "{HEX_BLOB}";'
    assert has_encoded_blob(line, threshold) is expected
    assert bool(blob_hits(line, threshold)) is expected
    assert bool(decode_blobs(line, threshold)) is expected


def test_the_same_archive_and_threshold_reuse_the_stored_fingerprint(conn: sqlite3.Connection) -> None:
    archive = archive_of({MAIN: "const x = 1;"})
    first = fingerprint_for_version(conn, VID, archive)
    second = fingerprint_for_version(conn, VID, archive)
    assert (first.reused, second.reused) == (False, True)
    assert second.fingerprint == first.fingerprint


def test_a_row_without_recorded_inputs_is_computed_again(conn: sqlite3.Connection) -> None:
    archive = archive_of({MAIN: "const x = 1;"})
    fingerprint_for_version(conn, VID, archive)
    with conn:
        conn.execute("UPDATE fingerprints SET archive_sha256 = NULL, min_blob_decoded_bytes = NULL")

    again = fingerprint_for_version(conn, VID, archive)

    assert again.reused is False
    assert conn.execute("SELECT archive_sha256 FROM fingerprints").fetchone()[0] == archive_sha256(archive)


def test_a_change_of_the_trusted_publishing_flag_is_computed_again(conn: sqlite3.Connection) -> None:
    archive = archive_of({MAIN: "const x = 1;"})
    fingerprint_for_version(conn, VID, archive, published_with_trusted_publishing=False)

    again = fingerprint_for_version(conn, VID, archive, published_with_trusted_publishing=True)

    assert again.reused is False
    assert again.fingerprint is not None and again.fingerprint.published_with_trusted_publishing is True
