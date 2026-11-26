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
    "RULESET_VERSION", "ContractCardRow", "ScanRow", "StoredVerdict", "list_contract_cards", "list_scan_rows",
    "load_card_by_id", "load_contract_card_by_id", "load_archive_hash",
    "load_contract_card", "load_grimoire", "load_card", "load_signals", "load_verdict", "save_archive_hash",
    "save_contract_card", "save_grimoire", "save_card", "save_signals", "save_verdict", "version_id",
]
MAX_CONTRACT_ROWS = 200  # the most rows one listing returns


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


# --- contract cards (migration 005, task 25a.2) ------------------------------------------------------------------


@dataclass(frozen=True)
class ContractCardRow:
    """One stored contract scan, as listed in the history (no card body)."""

    id: int
    source_name: str
    source_sha256: str | None
    contract_verdict: str
    finding_count: int
    scanned_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id, "gate": "contract", "source_name": self.source_name, "source_sha256": self.source_sha256,
            "contract_verdict": self.contract_verdict, "finding_count": self.finding_count, "scanned_at": self.scanned_at,
        }


def save_contract_card(conn: sqlite3.Connection, card: XRayCard, source_sha256: str | None) -> int:
    """Add one contract card to the history and return its row id. A card of another gate is refused."""
    if card.subject_kind != "contract" or card.contract_verdict is None:
        raise ValueError("Only contract cards can be saved as contract cards.")
    with _transaction(conn):
        cursor = conn.execute(
            "INSERT INTO contract_cards (source_name, source_sha256, contract_verdict, finding_count, card_json, "
            "scanned_at) VALUES (?, ?, ?, ?, ?, ?)",
            (card.display_name, source_sha256, card.contract_verdict, len(card.findings), card.to_json(), _now()),
        )
    return int(cursor.lastrowid or 0)


def list_contract_cards(conn: sqlite3.Connection, limit: int = 50) -> list[ContractCardRow]:
    """The newest contract scans first, at most `limit` (1 to MAX_CONTRACT_ROWS)."""
    limit = max(1, min(int(limit), MAX_CONTRACT_ROWS))
    rows = conn.execute(
        "SELECT id, source_name, source_sha256, contract_verdict, finding_count, scanned_at FROM contract_cards "
        "ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [ContractCardRow(int(r[0]), r[1], r[2], r[3], int(r[4]), r[5]) for r in rows]


def load_contract_card(conn: sqlite3.Connection, row_id: int) -> XRayCard | None:
    """The stored card, or None when there is no such row or it cannot be read."""
    row = conn.execute("SELECT card_json FROM contract_cards WHERE id = ?", (row_id,)).fetchone()
    if row is None:
        return None
    try:
        return XRayCard.from_json(row[0])
    except (ValueError, TypeError, KeyError):
        return None


# --- listing and lookup by id (migration 006, web UI) ----------------------------------------------------------


@dataclass(frozen=True)
class ScanRow:
    """One stored extension scan, as listed in the history (no card body)."""

    id: int
    extension_id: str
    version: str
    verdict: str  # the stored verdict word; "unreadable" when the stored card cannot be read
    scanned_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id, "extension_id": self.extension_id, "version": self.version, "verdict": self.verdict,
            "scanned_at": self.scanned_at,
        }


UNREADABLE_VERDICT = "unreadable"


def _stored_verdict_word(card_json: str) -> str:
    try:
        return str(json.loads(card_json)["verdict"]["verdict"])
    except (ValueError, TypeError, KeyError):
        return UNREADABLE_VERDICT


def list_scan_rows(conn: sqlite3.Connection, limit: int = MAX_CONTRACT_ROWS) -> list[ScanRow]:
    """The newest extension scans first, at most `limit` (1 to MAX_CONTRACT_ROWS). A single read."""
    limit = max(1, min(int(limit), MAX_CONTRACT_ROWS))
    rows = conn.execute(
        "SELECT id, version_id, card_json, rendered_at FROM xray_cards ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    result = []
    for row_id, vid, card_json, scanned_at in rows:
        name, _, semver = str(vid).rpartition("@")
        result.append(ScanRow(int(row_id), name, semver, _stored_verdict_word(card_json), scanned_at))
    return result


def _card_by_id(conn: sqlite3.Connection, table: str, row_id: int) -> tuple[bool, XRayCard | None]:
    """(row exists, card). The card is None when the row is missing or its JSON cannot be read."""
    if table not in ("xray_cards", "contract_cards"):  # fixed names only, never user input
        raise ValueError("Unknown card table.")
    row = conn.execute(f"SELECT card_json FROM {table} WHERE id = ?", (row_id,)).fetchone()  # noqa: S608
    if row is None:
        return False, None
    try:
        return True, XRayCard.from_json(row[0])
    except (ValueError, TypeError, KeyError):
        return True, None


def load_card_by_id(conn: sqlite3.Connection, row_id: int) -> tuple[bool, XRayCard | None]:
    """The stored extension card with this id, as (row exists, card)."""
    return _card_by_id(conn, "xray_cards", row_id)


def load_contract_card_by_id(conn: sqlite3.Connection, row_id: int) -> tuple[bool, XRayCard | None]:
    """The stored contract card with this id, as (row exists, card)."""
    return _card_by_id(conn, "contract_cards", row_id)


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
