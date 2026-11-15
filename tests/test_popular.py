"""Tests for the popular-extensions cache (task 4.4). HTTP is served by MockTransport."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from gulyabani.db import open_db, run_migrations
from gulyabani.filter.popular import load_popular, refresh_popular_if_needed
from gulyabani.ingester import IngestError
from tests.http_helpers import make_http, make_settings

NOW = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)


@pytest.fixture
def conn(tmp_path) -> sqlite3.Connection:
    connection = open_db(tmp_path / "t.db")
    run_migrations(connection)
    return connection


def search_handler(total: int = 5):
    """Serves a fake search API with `total` extensions, honouring size and offset."""

    def handler(request: httpx.Request) -> httpx.Response:
        params = request.url.params
        size, offset = int(params["size"]), int(params["offset"])
        assert params["sortBy"] == "downloadCount"
        items = [
            {
                "namespace": "ns",
                "name": f"ext{i}",
                "displayName": f"Extension {i}",
                "description": f"Does thing {i}",
                "downloadCount": 1000 - i,
            }
            for i in range(offset, min(offset + size, total))
        ]
        return httpx.Response(200, content=json.dumps({"extensions": items}))

    return handler


def test_first_use_fetches_and_stores(conn) -> None:
    http, recorder, _ = make_http(search_handler(5))
    result = refresh_popular_if_needed(conn, http, make_settings(), now=NOW)
    assert [e.id for e in result][:2] == ["ns.ext0", "ns.ext1"]
    assert len(load_popular(conn)) == 5
    assert recorder.urls  # a fetch happened


def test_fresh_cache_does_not_fetch(conn) -> None:
    http, recorder, _ = make_http(search_handler(3))
    refresh_popular_if_needed(conn, http, make_settings(), now=NOW)
    calls = len(recorder.urls)
    later = NOW + timedelta(seconds=86_399)
    refresh_popular_if_needed(conn, http, make_settings(), now=later)
    assert len(recorder.urls) == calls


def test_stale_cache_refreshes_and_replaces(conn) -> None:
    http, recorder, _ = make_http(search_handler(3))
    refresh_popular_if_needed(conn, http, make_settings(), now=NOW)
    calls = len(recorder.urls)
    http2, recorder2, _ = make_http(search_handler(2))
    refresh_popular_if_needed(conn, http2, make_settings(), now=NOW + timedelta(seconds=86_401))
    assert len(recorder2.urls) > 0 and calls > 0
    assert len(load_popular(conn)) == 2


def test_size_limit_is_respected_across_pages(conn) -> None:
    http, recorder, _ = make_http(search_handler(1000))
    settings = make_settings(popular_extensions_max=250)
    result = refresh_popular_if_needed(conn, http, settings, now=NOW)
    assert len(result) == 250
    assert len(recorder.urls) == 2  # 200 + 50


def test_nothing_is_fetched_without_a_request_for_it(conn) -> None:
    http, recorder, _ = make_http(search_handler(3))
    assert load_popular(conn) == []
    assert recorder.urls == []


def test_failed_refresh_keeps_old_rows(conn) -> None:
    http, _, _ = make_http(search_handler(3))
    refresh_popular_if_needed(conn, http, make_settings(), now=NOW)
    broken, _, _ = make_http(lambda r: httpx.Response(404), network_max_retries=1)
    result = refresh_popular_if_needed(
        conn, broken, make_settings(), now=NOW + timedelta(days=2)
    )
    assert len(result) == 3


def test_failed_first_fetch_raises(conn) -> None:
    broken, _, _ = make_http(lambda r: httpx.Response(404))
    with pytest.raises(IngestError):
        refresh_popular_if_needed(conn, broken, make_settings(), now=NOW)


def test_malformed_search_response_raises(conn) -> None:
    bad, _, _ = make_http(lambda r: httpx.Response(200, content=b'{"nope": 1}'))
    with pytest.raises(IngestError):
        refresh_popular_if_needed(conn, bad, make_settings(), now=NOW)
