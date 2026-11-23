"""A9 (fixed in task 21.4): `cache_is_fresh` no longer raises for a naive timestamp.

Code path: gulyabani/filter/popular.py `cache_is_fresh`. `datetime.fromisoformat`
of "2024-01-01T00:00:00" gives a naive datetime, and subtracting it from an aware
`now` raised TypeError. A time without a timezone is now read as UTC (Gulyabani
always writes UTC), for the stored value and for `now`.
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta, timezone

import pytest

from gulyabani.db import open_db, run_migrations
from gulyabani.filter.popular import CACHE_MAX_AGE_S, cache_is_fresh


@pytest.fixture
def conn(tmp_path) -> sqlite3.Connection:  # type: ignore[no-untyped-def]
    connection = open_db(tmp_path / "t.db")
    run_migrations(connection)
    return connection


def _store(conn: sqlite3.Connection, fetched_at: str) -> None:
    with conn:
        conn.execute(
            "INSERT INTO popular_extensions_cache "
            "(id, display_name, description, download_count, fetched_at) VALUES (?, ?, ?, ?, ?)",
            ("ns.ext", "Ext", "A thing", 10, fetched_at),
        )


def test_naive_timestamp_does_not_raise(conn: sqlite3.Connection) -> None:
    _store(conn, "2024-01-01T00:00:00")
    result = cache_is_fresh(conn, datetime(2024, 1, 1, 12, 0, tzinfo=UTC))
    assert isinstance(result, bool)


def test_a_naive_stored_time_is_read_as_utc(conn: sqlite3.Connection) -> None:
    _store(conn, "2024-01-01T00:00:00")
    fetched = datetime(2024, 1, 1, tzinfo=UTC)
    assert cache_is_fresh(conn, fetched + timedelta(seconds=CACHE_MAX_AGE_S - 1)) is True
    assert cache_is_fresh(conn, fetched + timedelta(seconds=CACHE_MAX_AGE_S)) is False


def test_a_naive_now_is_read_as_utc(conn: sqlite3.Connection) -> None:
    _store(conn, "2024-01-01T00:00:00+00:00")
    assert cache_is_fresh(conn, datetime(2024, 1, 1, 12, 0)) is True
    assert cache_is_fresh(conn, datetime(2024, 1, 3, 0, 0)) is False


def test_an_aware_time_in_another_zone_is_converted(conn: sqlite3.Connection) -> None:
    _store(conn, "2024-01-01T03:00:00+03:00")  # the same moment as 00:00 UTC
    plus_three = timezone(timedelta(hours=3))
    assert cache_is_fresh(conn, datetime(2024, 1, 2, 2, 59, tzinfo=plus_three)) is True  # 23:59 UTC


def test_an_unreadable_stored_time_is_not_fresh(conn: sqlite3.Connection) -> None:
    _store(conn, "yesterday")
    assert cache_is_fresh(conn, datetime(2024, 1, 1, tzinfo=UTC)) is False
