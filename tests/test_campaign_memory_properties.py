"""Property tests for campaign memory (Properties 7, 8 and 9)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.archive_reader import read_archive
from gulyabani.db import run_migrations
from gulyabani.filter import campaign_memory as cm
from tests.conftest import make_vsix
from tests.strategies import st_endpoint

_CAMPAIGN = st.text(alphabet=st.characters(categories=["L", "N"]), min_size=1, max_size=30)
_HASH = st.binary(min_size=1, max_size=64).map(lambda b: __import__("hashlib").sha256(b).hexdigest())


@contextmanager
def _memory_db() -> Iterator[sqlite3.Connection]:
    """A fresh in-memory database per example (no files, no network)."""
    conn = sqlite3.connect(":memory:", isolation_level=None)
    run_migrations(conn)
    try:
        yield conn
    finally:
        conn.close()


def _count(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM campaign_memory").fetchone()[0]


# Feature: core-detection-pipeline, Property 7: campaign memory rejects shared hosts. Any endpoint whose host is on the shared-host exclusion list, or a subdomain of one, is rejected at insertion time and is not stored.
@settings(max_examples=100)
@given(endpoint=st_endpoint(shared=True), campaign=_CAMPAIGN)
def test_property_7_shared_hosts_are_rejected(endpoint: tuple[str, bool], campaign: str) -> None:
    with _memory_db() as conn:
        assert cm.add(conn, "endpoint", endpoint[0], campaign) == "rejected"
        assert _count(conn) == 0


# Feature: core-detection-pipeline, Property 7 (converse): endpoints that are not shared hosts are stored.
@settings(max_examples=100)
@given(endpoint=st_endpoint(shared=False), campaign=_CAMPAIGN)
def test_property_7_other_endpoints_are_stored(endpoint: tuple[str, bool], campaign: str) -> None:
    with _memory_db() as conn:
        assert cm.add(conn, "endpoint", endpoint[0], campaign) == "added"
        assert _count(conn) == 1


# Feature: core-detection-pipeline, Property 9: campaign memory idempotence. Adding the same endpoint twice leaves one entry with the original campaign name.
@settings(max_examples=100)
@given(endpoint=st_endpoint(shared=False), first=_CAMPAIGN, second=_CAMPAIGN)
def test_property_9_adding_twice_keeps_one_original_entry(
    endpoint: tuple[str, bool], first: str, second: str
) -> None:
    with _memory_db() as conn:
        assert cm.add(conn, "endpoint", endpoint[0], first) == "added"
        assert cm.add(conn, "endpoint", endpoint[0], second) == "duplicate"
        rows = conn.execute("SELECT campaign_name FROM campaign_memory").fetchall()
        assert rows == [(first.strip(),)]


# Feature: core-detection-pipeline, Property 8: campaign memory round-trip. Any value added successfully is found by an exact-match lookup with the correct campaign name.
@settings(max_examples=100)
@given(endpoint=st_endpoint(shared=False), digest=_HASH, campaign=_CAMPAIGN, use_hash=st.booleans())
def test_property_8_added_values_are_found(
    endpoint: tuple[str, bool], digest: str, campaign: str, use_hash: bool
) -> None:
    entry_type, value = ("hash", digest) if use_hash else ("endpoint", endpoint[0])
    with _memory_db() as conn:
        assert cm.add(conn, entry_type, value, campaign) == "added"
        stored = cm.normalize_value(entry_type, value)
        assert stored is not None
        assert cm.lookup(conn, [stored]) == {stored: (entry_type, campaign.strip())}


# Feature: core-detection-pipeline, Property 8 (scan): an added endpoint written in a source file is linked by the archive scan with the correct campaign name.
@settings(max_examples=100)
@given(endpoint=st_endpoint(shared=False), campaign=_CAMPAIGN)
def test_property_8_added_endpoints_are_found_in_archives(endpoint: tuple[str, bool], campaign: str) -> None:
    value = endpoint[0]
    if "://" in value:
        written = value
    elif ":" in value:  # IPv6 is found only inside a URL, in brackets
        written = f"http://[{value}]/"
    elif value.replace(".", "").isdigit():  # a bare IPv4 address is found as is
        written = value
    else:  # a bare hostname is found only inside a URL
        written = f"https://{value}/"
    code = f"fetch('{written}');\n"
    raw = make_vsix({"extension/package.json": json.dumps({"name": "demo"}), "extension/a.js": code})
    with _memory_db() as conn:
        cm.add(conn, "endpoint", value, campaign)
        signals = cm.find_campaign_links(conn, read_archive(raw))
        stored = cm.normalize_value("endpoint", value)
        matched = {(s.extra["matched_value"], s.extra["campaign_name"]) for s in signals}
        assert (stored, campaign.strip()) in matched
