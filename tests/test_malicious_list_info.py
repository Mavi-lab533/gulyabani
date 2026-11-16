"""Tests for the malicious-list result as the X-Ray Card shows it (source and age). No network."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from gulyabani.db import open_db, run_migrations
from gulyabani.malicious_list import MALICIOUS_LIST_URL, malicious_list_info, store_list
from tests.court_helpers import SETTINGS, settings_with

NOW = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "ml.db")
    run_migrations(connection)
    yield connection
    connection.close()


def test_no_cached_copy_is_not_checked_never_not_listed(conn: sqlite3.Connection) -> None:
    info = malicious_list_info("acme.tool", "1.0.0", conn, SETTINGS, NOW)
    assert info.status == "not_checked" and info.fetched_at is None and info.age_seconds is None
    assert info.note and "could not be checked" in info.note and info.source == MALICIOUS_LIST_URL


def test_not_listed_carries_source_and_age(conn: sqlite3.Connection) -> None:
    store_list(conn, ["other.thing"], NOW - timedelta(minutes=12))
    info = malicious_list_info("acme.tool", "1.0.0", conn, SETTINGS, NOW)
    assert (info.status, info.source, info.age_seconds, info.stale, info.entry) == (
        "not_listed", MALICIOUS_LIST_URL, 720, False, None,
    )
    assert info.fetched_at == (NOW - timedelta(minutes=12)).isoformat()


def test_listed_names_the_entry_for_any_version(conn: sqlite3.Connection) -> None:
    store_list(conn, ["Acme.Tool"], NOW - timedelta(seconds=30))
    info = malicious_list_info("acme.tool", "9.9.9", conn, SETTINGS, NOW)
    assert (info.status, info.entry, info.age_seconds) == ("listed", "Acme.Tool", 30)


def test_an_old_copy_is_marked_stale(conn: sqlite3.Connection) -> None:
    store_list(conn, [], NOW - timedelta(hours=3))
    assert malicious_list_info("a.b", "1", conn, settings_with(malicious_list_max_age_s=3600), NOW).stale is True
    assert malicious_list_info("a.b", "1", conn, settings_with(malicious_list_max_age_s=86_400), NOW).stale is False


def test_the_lookup_makes_no_network_call(conn: sqlite3.Connection, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("network access in a cache-only lookup")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    store_list(conn, [], NOW)
    assert malicious_list_info("a.b", "1", conn, SETTINGS, NOW).status == "not_listed"
