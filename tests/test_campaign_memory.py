"""Unit tests for Stage 1 campaign memory (tasks 9.1 and 9.4)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from gulyabani.archive_reader import read_archive
from gulyabani.db import open_db, run_migrations
from gulyabani.filter import campaign_memory as cm
from gulyabani.models import ArchiveContents
from tests.conftest import make_vsix

MANIFEST = json.dumps({"name": "demo", "publisher": "example", "version": "1.0.0"})


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "cm.db")
    run_migrations(connection)
    yield connection
    connection.close()


def _rows(conn: sqlite3.Connection) -> list[tuple[str, str, str]]:
    return conn.execute("SELECT entry_type, value, campaign_name FROM campaign_memory ORDER BY id").fetchall()


def _archive(files: dict[str, str | bytes]) -> ArchiveContents:
    return read_archive(make_vsix({"extension/package.json": MANIFEST, **files}))


# --- task 9.1: add ------------------------------------------------------------------


@pytest.mark.parametrize("host", sorted(cm.DEFAULT_SHARED_HOSTS))
def test_each_shared_host_is_rejected(conn: sqlite3.Connection, host: str) -> None:
    assert cm.add(conn, "endpoint", host, "Campaign A") == "rejected"
    assert cm.add(conn, "endpoint", f"https://{host}/unique-token-123", "Campaign A") == "rejected"
    assert _rows(conn) == []


@pytest.mark.parametrize("host", sorted(cm.DEFAULT_SHARED_HOSTS))
def test_subdomains_of_shared_hosts_are_rejected(conn: sqlite3.Connection, host: str) -> None:
    assert cm.add(conn, "endpoint", f"abc123.{host}", "Campaign A") == "rejected"
    assert cm.add(conn, "endpoint", f"https://raw.{host.upper()}/x", "Campaign A") == "rejected"
    assert _rows(conn) == []


def test_lookalike_of_shared_host_is_not_a_subdomain(conn: sqlite3.Connection) -> None:
    # "evilgithub.com" is not "github.com" and not one of its subdomains.
    assert cm.add(conn, "endpoint", "evilgithub.com", "Campaign A") == "added"
    assert cm.add(conn, "endpoint", "github.com.example.invalid", "Campaign A") == "added"


def test_raw_ip_is_accepted(conn: sqlite3.Connection) -> None:
    assert cm.add(conn, "endpoint", "127.0.0.1", "Campaign A") == "added"
    assert cm.add(conn, "endpoint", "::1", "Campaign A") == "added"
    assert [r[1] for r in _rows(conn)] == ["127.0.0.1", "::1"]


def test_hostname_and_unique_url_are_accepted(conn: sqlite3.Connection) -> None:
    assert cm.add(conn, "endpoint", "Payload.Example.Invalid", "Campaign A") == "added"
    assert cm.add(conn, "endpoint", "HTTP://Drop.Example.Invalid/Tok3nAbC", "Campaign A") == "added"
    # Host and scheme are lower-cased, the path keeps its case.
    assert [r[1] for r in _rows(conn)] == ["payload.example.invalid", "http://drop.example.invalid/Tok3nAbC"]


def test_hash_is_accepted_and_lower_cased(conn: sqlite3.Connection) -> None:
    digest = hashlib.sha256(b"harmless").hexdigest()
    assert cm.add(conn, "hash", digest.upper(), "Campaign A") == "added"
    assert _rows(conn) == [("hash", digest, "Campaign A")]


@pytest.mark.parametrize(
    ("entry_type", "value"),
    [("hash", "abc"), ("hash", "z" * 64), ("endpoint", ""), ("endpoint", "has space.example"),
     ("endpoint", "http://"), ("endpoint", "-bad-.example")],
)
def test_malformed_values_are_rejected(conn: sqlite3.Connection, entry_type: str, value: str) -> None:
    assert cm.add(conn, entry_type, value, "Campaign A") == "rejected"
    assert _rows(conn) == []


def test_empty_campaign_name_is_rejected(conn: sqlite3.Connection) -> None:
    assert cm.add(conn, "endpoint", "10.0.0.5", "   ") == "rejected"


def test_unknown_entry_type_raises(conn: sqlite3.Connection) -> None:
    with pytest.raises(cm.CampaignMemoryError):
        cm.add(conn, "email", "x@example.invalid", "Campaign A")


def test_duplicate_keeps_the_original_campaign_name(conn: sqlite3.Connection) -> None:
    assert cm.add(conn, "endpoint", "10.0.0.5", "First") == "added"
    assert cm.add(conn, "endpoint", "10.0.0.5", "Second") == "duplicate"
    assert cm.add(conn, "endpoint", " 10.0.0.5 ", "Third") == "duplicate"
    assert _rows(conn) == [("endpoint", "10.0.0.5", "First")]


def test_custom_shared_host_list(conn: sqlite3.Connection) -> None:
    assert cm.add(conn, "endpoint", "github.com", "A", shared_hosts=["example.invalid"]) == "added"
    assert cm.add(conn, "endpoint", "x.example.invalid", "A", shared_hosts=["example.invalid"]) == "rejected"


# --- task 9.4: lookup and campaign_link -------------------------------------------


def test_endpoint_match_records_a_high_signal(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "beacon.example.invalid", "Night Shift")
    archive = _archive({"extension/out/main.js": "const a = 1;\nfetch('https://beacon.example.invalid:8080/p');\n"})
    signals = cm.find_campaign_links(conn, archive)
    assert len(signals) == 1
    s = signals[0]
    assert (s.signal_type, s.severity, s.file_path, s.line_number) == (
        "campaign_link", "high", "extension/out/main.js", 2)
    assert "beacon.example.invalid" in s.evidence_text and "Night Shift" in s.evidence_text
    assert s.extra == {"matched_value": "beacon.example.invalid", "entry_type": "endpoint",
                       "campaign_name": "Night Shift"}


def test_ip_and_url_entries_match(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "127.0.0.1", "Loopback Demo")
    cm.add(conn, "endpoint", "http://drop.example.invalid/Tok3n", "Token Demo")
    archive = _archive({"extension/a.js": "x('127.0.0.1');\ny(\"http://drop.example.invalid/Tok3n\");\n"})
    found = {s.extra["matched_value"]: s.line_number for s in cm.find_campaign_links(conn, archive)}
    assert found == {"127.0.0.1": 1, "http://drop.example.invalid/Tok3n": 2}


def test_hash_match_records_a_signal_without_line(conn: sqlite3.Connection) -> None:
    data = "\ufeffconsole.log('harmless');\r\n"
    cm.add(conn, "hash", hashlib.sha256(data.encode("utf-8")).hexdigest(), "Hash Campaign")
    signals = cm.find_campaign_links(conn, _archive({"extension/x.js": data}))
    assert [(s.file_path, s.line_number, s.extra["campaign_name"]) for s in signals] == [
        ("extension/x.js", None, "Hash Campaign")]


def test_binary_files_are_hashed(conn: sqlite3.Connection) -> None:
    blob = b"\x00\x01harmless-binary"
    cm.add(conn, "hash", hashlib.sha256(blob).hexdigest(), "Binary Campaign")
    signals = cm.find_campaign_links(conn, _archive({"extension/bin/a.node": blob}))
    assert [s.file_path for s in signals] == ["extension/bin/a.node"]


def test_no_match_gives_no_signal(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "beacon.example.invalid", "Night Shift")
    archive = _archive({"extension/a.js": "fetch('https://other.example.invalid/');\n"})
    assert cm.find_campaign_links(conn, archive) == []


@pytest.mark.parametrize(
    "code",
    ["fetch('https://beacon.example.invalid.evil.invalid/')",
     "fetch('https://sub.beacon.example.invalid/')",
     "fetch('https://beacon-example.invalid/')",
     "x('127.0.0.10')"],
)
def test_near_miss_endpoint_is_not_matched(conn: sqlite3.Connection, code: str) -> None:
    cm.add(conn, "endpoint", "beacon.example.invalid", "Night Shift")
    cm.add(conn, "endpoint", "127.0.0.1", "Loopback Demo")
    assert cm.find_campaign_links(conn, _archive({"extension/a.js": code + "\n"})) == []


def test_url_entry_needs_the_exact_path(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "http://drop.example.invalid/Tok3n", "Token Demo")
    archive = _archive({"extension/a.js": "y('http://drop.example.invalid/Tok3nX');\ny('http://drop.example.invalid/tok3n');\n"})
    assert cm.find_campaign_links(conn, archive) == []


def test_one_signal_per_value_per_file_at_first_line(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "10.1.2.3", "Repeat")
    archive = _archive({"extension/a.js": "a\nb('10.1.2.3')\nc('10.1.2.3')\n",
                        "extension/b.js": "d('10.1.2.3')\n"})
    found = [(s.file_path, s.line_number) for s in cm.find_campaign_links(conn, archive)]
    assert found == [("extension/a.js", 2), ("extension/b.js", 1)]


def test_same_archive_and_state_give_the_same_result(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "10.1.2.3", "Repeat")
    raw = make_vsix({"extension/package.json": MANIFEST, "extension/a.js": "b('10.1.2.3')\n"})
    first = cm.find_campaign_links(conn, read_archive(raw))
    second = cm.find_campaign_links(conn, read_archive(raw))
    assert first == second and len(first) == 1


def test_empty_memory_gives_no_signal(conn: sqlite3.Connection) -> None:
    assert cm.find_campaign_links(conn, _archive({"extension/a.js": "b('10.1.2.3')\n"})) == []


def test_lookup_handles_more_values_than_one_batch(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "10.9.9.9", "Batch")
    values = [f"host{i}.example.invalid" for i in range(1000)] + ["10.9.9.9"]
    assert cm.lookup(conn, values) == {"10.9.9.9": ("endpoint", "Batch")}


def test_evidence_text_is_capped(conn: sqlite3.Connection) -> None:
    cm.add(conn, "endpoint", "10.1.2.3", "C" * 400)
    signals = cm.find_campaign_links(conn, _archive({"extension/a.js": "b('10.1.2.3')\n"}))
    assert len(signals[0].evidence_text) <= cm.EVIDENCE_MAX_CHARS
    assert signals[0].extra["campaign_name"] == "C" * 400
