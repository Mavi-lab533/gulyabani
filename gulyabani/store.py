"""Saving and loading pipeline outputs in SQLite (Requirements 14.1, 21.5).

Everything is keyed by `namespace.name@semver`. Saving again overwrites the earlier row. Each save
is one transaction, so a crash never leaves half a version behind.

Known limits (also listed in docs/what-it-does-not-cover.md):
- The `verdicts` table has no column for `stage1_signals_note`. It is read back from the stored
  X-Ray Card, so a verdict saved without a card loads with an empty note.
- A row that cannot be read (damaged JSON) loads as "not stored", never as an error, so the scan
  runs again.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

from gulyabani.config import Settings
from gulyabani.constants import RULESET_VERSION
from gulyabani.filter.fingerprint import ensure_version_rows
from gulyabani.models import Coverage, GulyabaniGrimoire, Signal, Verdict, XRayCard

__all__ = [
    "RULESET_VERSION", "StoredVerdict", "load_archive_hash", "load_grimoire", "load_card", "load_signals",
    "load_verdict", "save_archive_hash", "save_grimoire", "save_card", "save_signals", "save_verdict",
    "version_id",
]


def version_id(namespace: str, name: str, semver: str) -> str:
    return f"{namespace}.{name}@{semver}"


def _now() -> str:
    return datetime.now(UTC).isoformat()


@contextmanager
def _transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """One atomic write. Joins a transaction the caller already started."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


# --- archive hash ----------------------------------------------------------------------------------


def save_archive_hash(conn: sqlite3.Connection, vid: str, sha256: str, size_bytes: int | None = None) -> None:
    """Remember the SHA-256 of the archive that was analyzed (used by the cache decision)."""
    with _transaction(conn):
        ensure_version_rows(conn, vid)
        conn.execute(
            "UPDATE extension_versions SET vsix_sha256 = ?, vsix_size_bytes = ?, fetched_at = ? WHERE id = ?",
            (sha256, size_bytes, _now(), vid),
        )


def load_archive_hash(conn: sqlite3.Connection, vid: str) -> str | None:
    row = conn.execute("SELECT vsix_sha256 FROM extension_versions WHERE id = ?", (vid,)).fetchone()
    return row[0] if row and row[0] else None


# --- signals -----------------------------------------------------------------------------------------


def save_signals(conn: sqlite3.Connection, vid: str, signals: list[Signal]) -> None:
    """Replace the stored signals of this version."""
    with _transaction(conn):
        ensure_version_rows(conn, vid)
        conn.execute("DELETE FROM signals WHERE version_id = ?", (vid,))
        conn.executemany(
            "INSERT INTO signals (version_id, signal_type, severity, file_path, line_number, evidence_text, "
            "extra_json, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (vid, s.signal_type, s.severity, s.file_path, s.line_number, s.evidence_text,
                 json.dumps(s.extra, sort_keys=True), _now())
                for s in signals
            ],
        )


def load_signals(conn: sqlite3.Connection, vid: str) -> list[Signal]:
    """The stored signals in the order they were saved."""
    rows = conn.execute(
        "SELECT signal_type, severity, file_path, line_number, evidence_text, extra_json FROM signals "
        "WHERE version_id = ? ORDER BY id",
        (vid,),
    ).fetchall()
    signals = []
    for kind, severity, path, line, text, extra in rows:
        try:
            parsed = json.loads(extra) if extra else {}
        except ValueError:
            parsed = {}
        signals.append(Signal(kind, severity, path, line, text or "", parsed))
    return signals


# --- GulyabaniGrimoire (stored in the `evidence_bundles` table: that name is kept, see the docs) -----------------------------------------------------------------------------------


def save_grimoire(conn: sqlite3.Connection, vid: str, bundle: GulyabaniGrimoire) -> None:
    with _transaction(conn):
        ensure_version_rows(conn, vid)
        conn.execute(
            "INSERT OR REPLACE INTO evidence_bundles (version_id, bundle_json, computed_at) VALUES (?, ?, ?)",
            (vid, bundle.to_json(), _now()),
        )


def load_grimoire(conn: sqlite3.Connection, vid: str) -> GulyabaniGrimoire | None:
    row = conn.execute("SELECT bundle_json FROM evidence_bundles WHERE version_id = ?", (vid,)).fetchone()
    if row is None:
        return None
    try:
        return GulyabaniGrimoire.from_json(row[0])
    except (ValueError, TypeError, KeyError):
        return None


# --- X-Ray Card ------------------------------------------------------------------------------------------


def save_card(conn: sqlite3.Connection, vid: str, card: XRayCard) -> None:
    with _transaction(conn):
        ensure_version_rows(conn, vid)
        conn.execute(
            "INSERT OR REPLACE INTO xray_cards (version_id, card_json, rendered_at) VALUES (?, ?, ?)",
            (vid, card.to_json(), _now()),
        )


def load_card(conn: sqlite3.Connection, vid: str) -> XRayCard | None:
    row = conn.execute("SELECT card_json FROM xray_cards WHERE version_id = ?", (vid,)).fetchone()
    if row is None:
        return None
    try:
        return XRayCard.from_json(row[0])
    except (ValueError, TypeError, KeyError):
        return None


# --- verdict ---------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class StoredVerdict:
    """A verdict with the rules it was made under, which decide whether it may be reused."""

    verdict: Verdict
    ruleset_version: str
    malicious_threshold: float
    suspicious_threshold: float
    # True: the verdict was based on hard proof. False: it was not. None: unknown (a row saved before
    # migration 003). Never guessed from the confidence (audit A5).
    hard_proof: bool | None = None


def save_verdict(
    conn: sqlite3.Connection, vid: str, verdict: Verdict, settings: Settings, *, hard_proof: bool = False
) -> None:
    """Save the verdict with the ruleset version, the thresholds in force (Req 14.3) and the hard-proof flag."""
    coverage = json.dumps(verdict.coverage.to_dict(), sort_keys=True) if verdict.coverage is not None else None
    with _transaction(conn):
        ensure_version_rows(conn, vid)
        conn.execute(
            "INSERT OR REPLACE INTO verdicts (version_id, verdict, confidence, reasons_json, citations_json, stage, "
            "ruleset_version, malicious_threshold, suspicious_threshold, rendered_at, coverage_json, hard_proof) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (vid, verdict.verdict, verdict.confidence, json.dumps(verdict.reasons), json.dumps(verdict.citations),
             verdict.stage, RULESET_VERSION, settings.malicious_threshold, settings.suspicious_threshold,
             _now(), coverage, int(hard_proof)),
        )


def load_verdict(conn: sqlite3.Connection, vid: str) -> StoredVerdict | None:
    """The stored verdict, or None if there is none or the row cannot be read. NULL coverage loads as None."""
    row = conn.execute(
        "SELECT verdict, confidence, reasons_json, citations_json, stage, ruleset_version, malicious_threshold, "
        "suspicious_threshold, coverage_json, hard_proof FROM verdicts WHERE version_id = ?",
        (vid,),
    ).fetchone()
    if row is None:
        return None
    kind, confidence, reasons, citations, stage, ruleset, t_m, t_s, coverage, hard = row
    try:
        card = load_card(conn, vid)
        verdict = Verdict(
            verdict=kind, confidence=confidence, reasons=json.loads(reasons), citations=json.loads(citations),
            stage=stage,
            stage1_signals_note=card.verdict.stage1_signals_note if card is not None else "",
            coverage=Coverage.from_dict(json.loads(coverage)) if coverage else None,
        )
    except (ValueError, TypeError, KeyError):
        return None
    return StoredVerdict(verdict, str(ruleset), float(t_m), float(t_s), None if hard is None else bool(hard))
