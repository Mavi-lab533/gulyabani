"""Open VSX malicious-extension list: fetch, cache, lookup (Requirement 17).

The list is a JSON file in the open-vsx/publish-extensions repository. Only its
"malicious" array is used. The array is cached in the `malicious_list_cache`
singleton row. Lookups read the cache only and never touch the network.

A lookup that cannot be answered (no cache at all) is reported as
"not_checked", never as "not_listed". Callers must not treat it as clean.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from gulyabani.config import Settings
from gulyabani.ingester import IngestError, SafeHttp
from gulyabani.models import MaliciousListInfo, Signal
from gulyabani.quotes import clip_head

log = logging.getLogger(__name__)

MALICIOUS_LIST_URL = (
    "https://raw.githubusercontent.com/open-vsx/publish-extensions/master/"
    "extension-control/extensions.json"
)

RefreshStatus = Literal["fresh", "refreshed", "stale_used", "skipped"]
CheckStatus = Literal["listed", "not_listed", "not_checked"]

NOT_CHECKED_NOTE = "Open VSX malicious list could not be checked (no cached copy and fetch failed)."


def _now() -> datetime:
    return datetime.now(UTC)


def parse_malicious_list(body: bytes) -> list[str]:
    """Return the "malicious" array. Other keys are ignored.

    Raises IngestError when the body is not the expected shape, so a broken
    download is never cached as an empty list.
    """
    try:
        data: Any = json.loads(body)
        items = data["malicious"]
        if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
            raise TypeError("'malicious' must be a list of strings")
    except (ValueError, KeyError, TypeError) as exc:
        raise IngestError(f"The Open VSX malicious list has an unexpected format: {exc}") from None
    entries = [i.strip() for i in items if i.strip()]
    if not entries:
        # A list with no entries is not a valid copy: the real list is never empty, and an empty one would
        # make every lookup answer "not listed" with no skipped-check line (audit finding 1b).
        raise IngestError("The Open VSX malicious list has an unexpected format: it has no entries.")
    return entries


def fetch_malicious_list(http: SafeHttp, url: str = MALICIOUS_LIST_URL) -> list[str]:
    """Download the list through the SSRF-safe helper."""
    return parse_malicious_list(http.get(url).body)


def store_list(conn: sqlite3.Connection, ids: list[str], now: datetime) -> None:
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO malicious_list_cache (id, extension_ids_json, fetched_at) "
            "VALUES (1, ?, ?)",
            (json.dumps(ids), now.isoformat()),
        )


def load_cached(conn: sqlite3.Connection) -> tuple[list[str], datetime] | None:
    """The cached ids and fetch time, or None if there is no usable cache."""
    row = conn.execute(
        "SELECT extension_ids_json, fetched_at FROM malicious_list_cache WHERE id = 1"
    ).fetchone()
    if row is None:
        return None
    try:
        ids = [str(i) for i in json.loads(row[0])]
        fetched = datetime.fromisoformat(row[1])
    except (ValueError, TypeError):
        return None
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=UTC)
    return ids, fetched


def refresh_if_stale(
    conn: sqlite3.Connection,
    settings: Settings,
    http: SafeHttp,
    now: datetime | None = None,
) -> RefreshStatus:
    """Refresh the cache when it is older than `malicious_list_max_age_s`.

    Fetch failure with no cache: warn, return "skipped".
    Fetch failure with a stale cache: warn, keep it, return "stale_used".
    """
    moment = now or _now()
    cached = load_cached(conn)
    if cached is not None:
        age = (moment - cached[1]).total_seconds()
        if 0 <= age < settings.malicious_list_max_age_s:
            return "fresh"
    try:
        ids = fetch_malicious_list(http)
    except IngestError as exc:
        if cached is None:
            log.warning("Open VSX malicious list not checked: %s", exc)
            return "skipped"
        log.warning("Open VSX malicious list could not be refreshed, using stale copy: %s", exc)
        return "stale_used"
    store_list(conn, ids, moment)
    return "refreshed"


def _norm(extension_id: str) -> str:
    return extension_id.strip().casefold()


def find_entry(extension_id: str, conn: sqlite3.Connection) -> str | None:
    """The exact list entry that matches `extension_id`, or None. Cache only."""
    cached = load_cached(conn)
    if cached is None:
        return None
    wanted = _norm(extension_id)
    for entry in sorted(cached[0]):
        if _norm(entry) == wanted:
            return entry
    return None


def is_malicious(extension_id: str, conn: sqlite3.Connection) -> bool:
    """True when the cached list names this extension (any version).

    False only means "not in the cache". With no cache it is also False, so use
    `check_extension` when "could not be checked" must be told apart.
    """
    return find_entry(extension_id, conn) is not None


@dataclass(frozen=True)
class MaliciousListCheck:
    status: CheckStatus
    signals: list[Signal]
    note: str | None = None  # plain-language reason when status is "not_checked"


def check_extension(extension_id: str, version: str, conn: sqlite3.Connection) -> MaliciousListCheck:
    """Look the extension up in the cache and build the signal on a match."""
    if load_cached(conn) is None:
        return MaliciousListCheck("not_checked", [], NOT_CHECKED_NOTE)
    entry = find_entry(extension_id, conn)
    if entry is None:
        return MaliciousListCheck("not_listed", [])
    text = f'Open VSX malicious list entry: "{entry}" (matches all versions, checked {version})'
    signal = Signal(
        signal_type="malicious_list_match",
        severity="high",
        file_path=None,
        line_number=None,
        evidence_text=clip_head(text, 200),
        extra={"list_entry": entry, "source": MALICIOUS_LIST_URL},
    )
    return MaliciousListCheck("listed", [signal])


def malicious_list_info(
    extension_id: str,
    version: str,
    conn: sqlite3.Connection,
    settings: Settings,
    now: datetime | None = None,
) -> MaliciousListInfo:
    """The malicious-list result in the form the X-Ray Card shows: status, source and age of the copy.

    Reads the cache only (no network). With no cached copy the status is "not_checked" and the note
    says so; it is never "not_listed". `stale` is True when the copy is older than
    `malicious_list_max_age_s`, which happens when a refresh failed and the old copy was used.
    The pipeline calls `refresh_if_stale` first, then this function (group 16).
    """
    moment = now or _now()
    check = check_extension(extension_id, version, conn)
    cached = load_cached(conn)
    if cached is None:
        return MaliciousListInfo("not_checked", MALICIOUS_LIST_URL, None, None, False, None, check.note)
    age = max(0, int((moment - cached[1]).total_seconds()))
    entry = check.signals[0].extra.get("list_entry") if check.signals else None
    return MaliciousListInfo(
        status=check.status,
        source=MALICIOUS_LIST_URL,
        fetched_at=cached[1].isoformat(),
        age_seconds=age,
        stale=age >= settings.malicious_list_max_age_s,
        entry=entry,
        note=check.note,
    )
