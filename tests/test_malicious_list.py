"""Tests for the Open VSX malicious list (tasks 10.1 to 10.3). No real network."""

from __future__ import annotations

import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from gulyabani.db import open_db, run_migrations
from gulyabani.ingester import IngestError
from gulyabani.malicious_list import (
    MALICIOUS_LIST_URL,
    check_extension,
    fetch_malicious_list,
    find_entry,
    is_malicious,
    load_cached,
    parse_malicious_list,
    refresh_if_stale,
)
from tests.http_helpers import make_http, make_settings

FIXTURE = Path(__file__).parent / "fixtures" / "malicious_list.json"
NOW = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path) -> sqlite3.Connection:
    connection = open_db(tmp_path / "t.db")
    run_migrations(connection)
    return connection


def serve_fixture(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, content=FIXTURE.read_bytes())


def failing(request: httpx.Request) -> httpx.Response:
    return httpx.Response(404)


def test_parse_keeps_only_malicious_array() -> None:
    ids = parse_malicious_list(FIXTURE.read_bytes())
    assert ids == ["fake-publisher.evil-theme", "Example-Corp.Bad-Tool"]


@pytest.mark.parametrize(
    "body",
    [b"not json", b"{}", b'{"malicious": "x"}', b'{"malicious": [1, 2]}', b"[]"],
)
def test_parse_rejects_unexpected_shapes(body: bytes) -> None:
    with pytest.raises(IngestError):
        parse_malicious_list(body)


def test_fetch_uses_the_documented_url() -> None:
    http, recorder, _ = make_http(serve_fixture)
    assert len(fetch_malicious_list(http)) == 2
    assert recorder.urls == [MALICIOUS_LIST_URL]


def test_refresh_writes_row_with_timestamp(conn) -> None:
    http, _, _ = make_http(serve_fixture)
    assert refresh_if_stale(conn, make_settings(), http, now=NOW) == "refreshed"
    ids, fetched = load_cached(conn)
    assert ids == ["fake-publisher.evil-theme", "Example-Corp.Bad-Tool"]
    assert fetched == NOW
    assert conn.execute("SELECT COUNT(*) FROM malicious_list_cache").fetchone()[0] == 1


def test_fresh_cache_skips_fetch(conn) -> None:
    http, recorder, _ = make_http(serve_fixture)
    refresh_if_stale(conn, make_settings(), http, now=NOW)
    calls = len(recorder.urls)
    later = NOW + timedelta(seconds=3599)
    assert refresh_if_stale(conn, make_settings(), http, now=later) == "fresh"
    assert len(recorder.urls) == calls


def test_stale_cache_refreshes(conn) -> None:
    http, recorder, _ = make_http(serve_fixture)
    refresh_if_stale(conn, make_settings(), http, now=NOW)
    later = NOW + timedelta(seconds=3601)
    assert refresh_if_stale(conn, make_settings(), http, now=later) == "refreshed"
    assert len(recorder.urls) == 2
    assert load_cached(conn)[1] == later


def test_failure_without_cache_is_skipped_and_warns(conn, caplog) -> None:
    http, _, _ = make_http(failing)
    with caplog.at_level(logging.WARNING):
        assert refresh_if_stale(conn, make_settings(), http, now=NOW) == "skipped"
    assert any("not checked" in r.message for r in caplog.records)
    assert load_cached(conn) is None


def test_failure_with_stale_cache_keeps_it_and_warns(conn, caplog) -> None:
    good, _, _ = make_http(serve_fixture)
    refresh_if_stale(conn, make_settings(), good, now=NOW)
    bad, _, _ = make_http(failing)
    with caplog.at_level(logging.WARNING):
        status = refresh_if_stale(conn, make_settings(), bad, now=NOW + timedelta(days=1))
    assert status == "stale_used"
    assert any("stale" in r.message for r in caplog.records)
    assert is_malicious("fake-publisher.evil-theme", conn)


def test_malformed_download_is_not_cached(conn) -> None:
    http, _, _ = make_http(lambda r: httpx.Response(200, content=b'{"deprecated": {}}'))
    assert refresh_if_stale(conn, make_settings(), http, now=NOW) == "skipped"
    assert load_cached(conn) is None


def _filled(conn) -> None:
    http, _, _ = make_http(serve_fixture)
    refresh_if_stale(conn, make_settings(), http, now=NOW)


@pytest.mark.parametrize("version", ["0.0.1", "1.2.3", "9.9.9-beta.1"])
def test_listed_id_matches_any_version(conn, version) -> None:
    _filled(conn)
    result = check_extension("fake-publisher.evil-theme", version, conn)
    assert result.status == "listed"
    (signal,) = result.signals
    assert signal.signal_type == "malicious_list_match"
    assert signal.severity == "high"
    assert signal.file_path is None and signal.line_number is None
    assert '"fake-publisher.evil-theme"' in signal.evidence_text
    assert len(signal.evidence_text) <= 200


def test_match_ignores_letter_case_and_reports_list_spelling(conn) -> None:
    _filled(conn)
    assert find_entry("example-corp.bad-tool", conn) == "Example-Corp.Bad-Tool"


def test_unlisted_id_and_ignored_keys(conn) -> None:
    _filled(conn)
    for ext in ("good.extension", "old-publisher.old-ext", "someone.some-ext"):
        assert check_extension(ext, "1.0.0", conn).status == "not_listed"
        assert not is_malicious(ext, conn)


def test_lookup_makes_no_network_call(conn) -> None:
    _filled(conn)
    http, recorder, _ = make_http(lambda r: pytest.fail("network used during lookup"))
    check_extension("fake-publisher.evil-theme", "1.0.0", conn)
    is_malicious("good.extension", conn)
    assert recorder.urls == []
    assert http is not None


def test_no_cache_is_not_checked_never_clean(conn) -> None:
    result = check_extension("good.extension", "1.0.0", conn)
    assert result.status == "not_checked"
    assert result.signals == []
    assert "could not be checked" in result.note


def test_lookup_is_deterministic(conn) -> None:
    _filled(conn)
    first = check_extension("fake-publisher.evil-theme", "1.0.0", conn)
    second = check_extension("fake-publisher.evil-theme", "1.0.0", conn)
    assert first == second
