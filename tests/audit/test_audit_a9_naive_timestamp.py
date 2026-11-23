"""A9: `cache_is_fresh` raises TypeError for a naive stored timestamp.

Code path: gulyabani/filter/popular.py `cache_is_fresh`. `datetime.fromisoformat`
of "2024-01-01T00:00:00" gives a naive datetime. Subtracting it from the aware
`now` raises TypeError, which the `except ValueError` does not catch.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

import pytest

from gulyabani.db import open_db, run_migrations
from gulyabani.filter.popular import cache_is_fresh


@pytest.fixture
def conn(tmp_path) -> sqlite3.Connection:
    connection = open_db(tmp_path / "t.db")
    run_migrations(connection)
    return connection


@pytest.mark.xfail(strict=True, reason="A9: claim not yet fixed")
def test_naive_timestamp_does_not_raise(conn: sqlite3.Connection) -> None:
    with conn:
        conn.execute(
            "INSERT INTO popular_extensions_cache "
            "(id, display_name, description, download_count, fetched_at) VALUES (?, ?, ?, ?, ?)",
            ("ns.ext", "Ext", "A thing", 10, "2024-01-01T00:00:00"),
        )
    result = cache_is_fresh(conn, datetime(2024, 1, 1, 12, 0, tzinfo=UTC))
    assert isinstance(result, bool)
