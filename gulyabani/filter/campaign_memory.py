"""Stage 1 campaign memory: exact-match links to known malicious campaigns.

Campaign memory stores network endpoints (raw IPs, hostnames, URLs with unique
path tokens) and SHA-256 file hashes taken from confirmed malicious extension
versions. A scan looks up every endpoint and every file hash of an archive. An
exact match is a high `campaign_link` signal. Nothing is guessed or fuzzy: the
same archive and the same memory always give the same result (Req 6.7).

Everything here reads text and bytes only. Nothing is executed.

Known limits (also listed in the docs):
- Only exact matches count. A changed file, a new host or a re-encoded URL is not linked.
- Hosts are found with plain patterns, so addresses built at run time are not seen.
- A hash match cites the whole file, so the signal has a file but no line number.
- Only decoded text files are searched for endpoints. Files kept as bytes are
  still hashed, but their contents are not read for hosts.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import sqlite3
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from gulyabani.filter.fingerprint import extract_endpoints
from gulyabani.models import ArchiveContents, GulyabaniError, Signal
from gulyabani.quotes import clip_head

EntryType = Literal["endpoint", "hash"]
AddResult = Literal["added", "duplicate", "rejected"]

ENTRY_TYPES: tuple[str, ...] = ("endpoint", "hash")

# Req 6.1. Hosts that many unrelated sites use, so a match proves nothing.
DEFAULT_SHARED_HOSTS: frozenset[str] = frozenset(
    {
        "github.com",
        "githubusercontent.com",
        "microsoft.com",
        "visualstudio.com",
        "open-vsx.org",
        "npmjs.com",
        "ngrok.io",
        "webhook.site",
        "pipedream.net",
        "requestcatcher.com",
    }
)

EVIDENCE_MAX_CHARS = 200
_QUERY_BATCH = 400  # stays under SQLite's variable limit
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_HOSTNAME = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_URL = re.compile(r"\b(?:https?|wss?|ftps?)://[^\s'\"`<>\\()\[\]{}]+", re.IGNORECASE)
_TRAILING_PUNCTUATION = ".,;:!?"


class CampaignMemoryError(GulyabaniError):
    """The campaign memory was used with an unknown entry type."""


# --- normalizing and checking values ----------------------------------------------


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _split_endpoint(value: str) -> tuple[str, str] | None:
    """(normalized value, host) for a valid endpoint, else None.

    A bare host or IP is lower-cased. A URL keeps its path, query and fragment as
    written; only its scheme and host are lower-cased.
    """
    text = value.strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    if "://" in text:
        try:
            parts = urlsplit(text)
            host = (parts.hostname or "").lower()
        except ValueError:
            return None
        if not host or not (_is_ip(host) or _HOSTNAME.match(host)):
            return None
        netloc = parts.netloc
        at = netloc.rfind("@")
        authority = netloc[at + 1 :]
        rest = text[len(parts.scheme) + 3 + len(netloc) :]
        user = netloc[: at + 1]
        return f"{parts.scheme.lower()}://{user}{authority.lower()}{rest}", host
    host = text.lower().strip("[]")
    if _is_ip(host) or _HOSTNAME.match(host):
        return host, host
    return None


def normalize_value(entry_type: str, value: str) -> str | None:
    """The stored form of `value`, or None if it is not a valid entry of that type."""
    if entry_type == "hash":
        lowered = value.strip().lower()
        return lowered if _SHA256.match(lowered) else None
    if entry_type == "endpoint":
        split = _split_endpoint(value)
        return split[0] if split else None
    raise CampaignMemoryError(f"Unknown campaign memory entry type '{entry_type}'. Use 'endpoint' or 'hash'.")


def is_shared_host(host: str, shared_hosts: Iterable[str] = DEFAULT_SHARED_HOSTS) -> bool:
    """True if `host` is a shared host or a subdomain of one."""
    name = host.lower().rstrip(".")
    return any(name == shared or name.endswith("." + shared) for shared in (s.lower() for s in shared_hosts))


# --- adding entries ---------------------------------------------------------------


def add(
    conn: sqlite3.Connection,
    entry_type: str,
    value: str,
    campaign_name: str,
    *,
    shared_hosts: Iterable[str] = DEFAULT_SHARED_HOSTS,
) -> AddResult:
    """Add one entry. Returns "added", "duplicate" or "rejected".

    "duplicate" is a success: the existing row, including its campaign name,
    stays unchanged (Req 6.6). "rejected" means the entry was not stored: it is
    malformed, has an empty campaign name, or names a shared host (Req 6.1).
    An unknown `entry_type` raises CampaignMemoryError.
    """
    normalized = normalize_value(entry_type, value)
    name = campaign_name.strip()
    if normalized is None or not name:
        return "rejected"
    if entry_type == "endpoint":
        split = _split_endpoint(normalized)
        if split is None or is_shared_host(split[1], shared_hosts):
            return "rejected"
    cursor = conn.execute(
        "INSERT OR IGNORE INTO campaign_memory (entry_type, value, campaign_name, added_at) "
        "VALUES (?, ?, ?, ?)",
        (entry_type, normalized, name, datetime.now(UTC).isoformat()),
    )  # open_db uses autocommit; inside a caller's transaction the caller commits
    return "added" if cursor.rowcount == 1 else "duplicate"


def lookup(conn: sqlite3.Connection, values: Iterable[str]) -> dict[str, tuple[str, str]]:
    """Exact-match lookup: stored value -> (entry_type, campaign_name) for each hit."""
    unique = sorted(set(values))
    found: dict[str, tuple[str, str]] = {}
    for start in range(0, len(unique), _QUERY_BATCH):
        batch = unique[start : start + _QUERY_BATCH]
        marks = ",".join("?" * len(batch))
        rows = conn.execute(
            f"SELECT value, entry_type, campaign_name FROM campaign_memory WHERE value IN ({marks})",
            batch,
        ).fetchall()
        found.update({row[0]: (row[1], row[2]) for row in rows})
    return found


# --- scanning an archive ----------------------------------------------------------


def _line_candidates(text: str) -> set[str]:
    """Hosts, IPs and full URLs on one line, in the stored form."""
    found = set(extract_endpoints(text))
    for match in _URL.finditer(text):
        normalized = normalize_value("endpoint", match.group().rstrip(_TRAILING_PUNCTUATION))
        if normalized:
            found.add(normalized)
    return found


def _file_bytes(content: str | bytes) -> bytes:
    return content.encode("utf-8") if isinstance(content, str) else content


def _endpoint_hits(archive: ArchiveContents, path: str) -> Iterator[tuple[str, int]]:
    """(candidate, line number) for every candidate on every line of one text entry."""
    for line in archive.view(path).lines:  # type: ignore[attr-defined]
        if line.text:
            for candidate in sorted(_line_candidates(line.text)):
                yield candidate, line.number


def _signal(path: str, line: int | None, value: str, entry_type: str, campaign: str) -> Signal:
    what = "file hash" if entry_type == "hash" else "network endpoint"
    text = f"Matches the {what} {value} from the known campaign '{campaign}'."
    return Signal(
        signal_type="campaign_link",
        severity="high",
        file_path=path,
        line_number=line,
        evidence_text=clip_head(text, EVIDENCE_MAX_CHARS),  # a cut text ends with "…"
        extra={"matched_value": value, "entry_type": entry_type, "campaign_name": campaign},
    )


def find_campaign_links(conn: sqlite3.Connection, archive: ArchiveContents) -> list[Signal]:
    """High `campaign_link` signals for every exact match in the archive (Req 6.2 to 6.4).

    Every file is hashed (SHA-256 of its bytes) and every decoded text file is
    searched for hosts, IPs and URLs. One signal per matched value per file, at
    the first line where an endpoint appears. Hash matches have no line number.
    The result is sorted by file path, line and value, so it is deterministic.
    """
    hash_of = {p: hashlib.sha256(_file_bytes(e.content)).hexdigest() for p, e in archive.entries.items()}
    hits: dict[str, list[tuple[str, int]]] = {}  # candidate -> [(path, first line)]
    for path in sorted(archive.entries):
        if not archive.entries[path].is_text:
            continue
        first: dict[str, int] = {}
        for candidate, number in _endpoint_hits(archive, path):
            first.setdefault(candidate, number)
        for candidate, number in first.items():
            hits.setdefault(candidate, []).append((path, number))
    known = lookup(conn, [*hash_of.values(), *hits])
    signals: list[Signal] = []
    for path, digest in sorted(hash_of.items()):
        if digest in known and known[digest][0] == "hash":
            signals.append(_signal(path, None, digest, "hash", known[digest][1]))
    for candidate, places in hits.items():
        if candidate in known and known[candidate][0] == "endpoint":
            signals.extend(_signal(p, n, candidate, "endpoint", known[candidate][1]) for p, n in places)
    key: Any = lambda s: (s.file_path or "", s.line_number or 0, s.extra["matched_value"])  # noqa: E731
    return sorted(signals, key=key)
