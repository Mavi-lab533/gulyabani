"""Popular-extensions cache, filled lazily from the Open VSX search API (Req 4.6).

The cache is refreshed only when a check asks for it and the cache is empty or
older than 24 hours. Nothing is fetched at startup.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from gulyabani.config import Settings
from gulyabani.ingester import IngestError, SafeHttp

CACHE_MAX_AGE_S = 86_400
SEARCH_PAGE_SIZE = 200


@dataclass(frozen=True)
class PopularExtension:
    id: str  # "namespace.name"
    display_name: str
    description: str
    download_count: int

    @property
    def namespace(self) -> str:
        return self.id.split(".", 1)[0]


def _now() -> datetime:
    return datetime.now(UTC)


def load_popular(conn: sqlite3.Connection) -> list[PopularExtension]:
    """Cached entries, most downloaded first."""
    rows = conn.execute(
        "SELECT id, display_name, description, download_count FROM popular_extensions_cache "
        "ORDER BY download_count DESC, id"
    ).fetchall()
    return [PopularExtension(r[0], r[1] or "", r[2] or "", r[3] or 0) for r in rows]


def _as_utc(moment: datetime) -> datetime:
    """A timezone-naive time is taken to be UTC (Gulyabani always writes UTC); an aware one is converted."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def cache_is_fresh(conn: sqlite3.Connection, now: datetime) -> bool:
    """True when the saved list is younger than CACHE_MAX_AGE_S.

    A time without a timezone (audit A9), stored or passed as `now`, is read as UTC, so the
    comparison never raises. An unreadable stored time means "not fresh", so the list is
    downloaded again.
    """
    row = conn.execute("SELECT COUNT(*), MIN(fetched_at) FROM popular_extensions_cache").fetchone()
    if not row[0]:
        return False
    try:
        fetched = _as_utc(datetime.fromisoformat(str(row[1])))
    except (ValueError, TypeError):
        return False
    return (_as_utc(now) - fetched).total_seconds() < CACHE_MAX_AGE_S


def _parse_page(body: bytes) -> list[PopularExtension]:
    try:
        data: Any = json.loads(body)
        items = data["extensions"]
        return [
            PopularExtension(
                id=f"{item['namespace']}.{item['name']}",
                display_name=str(item.get("displayName") or ""),
                description=str(item.get("description") or ""),
                download_count=int(item.get("downloadCount") or 0),
            )
            for item in items
        ]
    except (ValueError, KeyError, TypeError) as exc:
        raise IngestError(f"Open VSX search returned an unexpected response: {exc}") from None


def fetch_popular(http: SafeHttp, settings: Settings) -> list[PopularExtension]:
    """Download up to `popular_extensions_max` extensions, sorted by downloads."""
    base = settings.openvsx_api_url.rstrip("/")
    wanted = settings.popular_extensions_max
    found: list[PopularExtension] = []
    while len(found) < wanted:
        size = min(SEARCH_PAGE_SIZE, wanted - len(found))
        url = f"{base}/-/search?sortBy=downloadCount&sortOrder=desc&size={size}&offset={len(found)}"
        page = _parse_page(http.get(url).body)
        if not page:
            break
        found.extend(page)
    return found[:wanted]


def refresh_popular_if_needed(
    conn: sqlite3.Connection,
    http: SafeHttp,
    settings: Settings,
    now: datetime | None = None,
) -> list[PopularExtension]:
    """Return the cached list, refreshing it first if it is empty or stale.

    If the refresh fails and old rows exist, the old rows are kept and used.
    """
    moment = now or _now()
    if not cache_is_fresh(conn, moment):
        try:
            fresh = fetch_popular(http, settings)
        except IngestError:
            if not load_popular(conn):
                raise
        else:
            stamp = moment.isoformat()
            with conn:
                conn.execute("DELETE FROM popular_extensions_cache")
                conn.executemany(
                    "INSERT OR REPLACE INTO popular_extensions_cache "
                    "(id, display_name, description, download_count, fetched_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [(e.id, e.display_name, e.description, e.download_count, stamp) for e in fresh],
                )
    return load_popular(conn)
