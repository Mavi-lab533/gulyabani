"""One contract scan, from source text to a stored X-Ray Card (tasks 25a.2 and 25a.3).

Used by `gulyabani scan-contract`, by `POST /scan/contract` and by `gulyabani scan --contract-source`.

Steps: the deterministic Contract Gate rules; then, when a medium or high finding exists and the AI is
allowed and configured, the AI court (Hunter, Devil's Advocate, deterministic Judge) on a GulyabaniGrimoire
of the source; then the card is saved in the `contract_cards` table.

Rules it keeps:
- Offline: nothing is fetched. The source is text that the caller already has. The only outgoing call is
  the AI model call through the one adapter, and only when the AI court runs.
- The deterministic result is the floor. The AI can only raise a severity or add an `ai_proposed` finding.
- Every case where the AI court did not review flagged lines is said on the card: "AI court skipped: ..."
  with the reason, and it is listed under "Could not be checked".
- A contract card is never "malicious" and never uses the words "safe" or "clean".
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING

from gulyabani.config import Settings
from gulyabani.contract_card import card_from_result
from gulyabani.contract_gate import ScanResult, Verdict as GateVerdict, scan_text
from gulyabani.contract_gate.scanner import MAX_BYTES
from gulyabani.db import open_db, run_migrations
from gulyabani.models import XRayCard
from gulyabani.pipeline import missing_llm_settings

if TYPE_CHECKING:
    from gulyabani.court.agent_schema import ModelAdapter

NO_AI_REASON = "--no-ai was used"
NOT_REVIEWED = "so the flagged lines were not reviewed by the AI court"
NOT_NEEDED = "the rules found no medium or high finding, so the AI review was not needed"
NOT_CHECKED = "the contract could not be checked, so there was nothing to review"
COURT_SEVERITIES = frozenset({"medium", "high"})


def _default_adapter(settings: Settings) -> ModelAdapter:
    from gulyabani.ai_adapter import AIAdapter

    return AIAdapter(settings)


def needs_court(result: ScanResult) -> bool:
    return result.verdict == GateVerdict.FINDINGS and any(f.severity in COURT_SEVERITIES for f in result.findings)


def court_note(result: ScanResult, no_ai: bool, skip_reason: str | None, missing: list[str]) -> str | None:
    """The AI court line for the card, or None when the court will run."""
    reason = skip_reason or NO_AI_REASON
    if result.verdict == GateVerdict.COULD_NOT_BE_CHECKED:
        return f"AI court skipped: {reason}." if no_ai else f"AI court not run: {NOT_CHECKED}."
    if not needs_court(result):
        return f"AI court skipped: {reason}. {NOT_NEEDED[0].upper()}{NOT_NEEDED[1:]}." if no_ai else f"AI court not run: {NOT_NEEDED}."
    if no_ai:
        return f"AI court skipped: {reason}, {NOT_REVIEWED}."
    if missing:
        names = ", ".join(missing)
        verb = "is" if len(missing) == 1 else "are"
        return f"AI court skipped: no AI model is configured ({names} {verb} not set), {NOT_REVIEWED}."
    return None


def _apply_court(card: XRayCard, result: ScanResult, text: str, name: str, settings: Settings,
                 adapter_factory: Callable[[Settings], ModelAdapter]) -> XRayCard:
    from gulyabani.contract_evidence import RED_FLAG_RULES, contract_grimoire
    from gulyabani.court.contract_court import run_contract_court
    from gulyabani.quotes import strip_marks

    evidence = contract_grimoire(result, text, name, settings)
    red_flags = [strip_marks(f.quote).strip().lower() for f in card.findings if f.technical in RED_FLAG_RULES]
    court = run_contract_court(evidence, list(card.findings), text, red_flags, adapter_factory(settings), settings)
    if court.failure_reason is not None:
        note = f"AI court skipped: the AI call failed ({court.failure_reason}), {NOT_REVIEWED}."
        return replace(card, ai_court_note=note, ai_unavailable=True, skipped_checks=[*card.skipped_checks, note])
    verdict = GateVerdict.FINDINGS if court.findings else card.contract_verdict
    return replace(card, findings=court.findings, notes=[*card.notes, *court.notes], debate_summary=court.summary,
                   contract_verdict=verdict)


def build_contract_card(
    text: str | None, name: str, settings: Settings, *, no_ai: bool, skip_reason: str | None = None,
    adapter_factory: Callable[[Settings], ModelAdapter] = _default_adapter, unreadable: ScanResult | None = None,
) -> XRayCard:
    """The card for one source text. `unreadable` is the gate's result for a file that could not be read."""
    result = unreadable if unreadable is not None else scan_text(text or "", name)
    card = card_from_result(result, name, text or "")
    missing = missing_llm_settings(settings) if needs_court(result) and not no_ai else []
    note = court_note(result, no_ai, skip_reason, missing)
    if note is not None:
        skipped = [*card.skipped_checks, note] if needs_court(result) else card.skipped_checks
        return replace(card, ai_court_note=note, skipped_checks=skipped, ai_unavailable=bool(missing))
    return _apply_court(card, result, text or "", name, settings, adapter_factory)


def save(card: XRayCard, text: str | None, settings: Settings) -> int:
    """Store the card in the history. Raises the database errors; the caller maps them to plain messages."""
    conn = open_db(settings.database_path)
    try:
        run_migrations(conn)
        from gulyabani import store

        digest = hashlib.sha256(text.encode("utf-8")).hexdigest() if text is not None else None
        return store.save_contract_card(conn, card, digest)
    finally:
        conn.close()


def scan_contract_source(text: str, name: str, settings: Settings, *, no_ai: bool, skip_reason: str | None = None,
                         adapter_factory: Callable[[Settings], ModelAdapter] = _default_adapter) -> XRayCard:
    """Scan source text, store the card and return it."""
    card = build_contract_card(text, name, settings, no_ai=no_ai, skip_reason=skip_reason, adapter_factory=adapter_factory)
    save(card, text, settings)
    return card


def read_source(path: str) -> tuple[str | None, ScanResult | None]:
    """(text, None), or (None, a could-not-be-checked result) when the file is too large or not UTF-8 text."""
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None, ScanResult(path, GateVerdict.COULD_NOT_BE_CHECKED, reason="file is too large")
        with open(path, encoding="utf-8") as handle:
            return handle.read(), None
    except (OSError, UnicodeDecodeError) as exc:
        return None, ScanResult(path, GateVerdict.COULD_NOT_BE_CHECKED, reason=f"cannot read file: {exc}")


def scan_contract_file(path: str, settings: Settings, *, no_ai: bool,
                       adapter_factory: Callable[[Settings], ModelAdapter] = _default_adapter) -> XRayCard:
    """Read one file as text only, scan it, store the card and return it."""
    text, unreadable = read_source(path)
    card = build_contract_card(text, path, settings, no_ai=no_ai, adapter_factory=adapter_factory, unreadable=unreadable)
    save(card, text, settings)
    return card


def solidity_files(folder: str) -> list[str]:
    """Every .sol file under `folder`, in a stable order. Symbolic links to folders are not followed."""
    found: list[str] = []
    for root, dirs, names in os.walk(folder):
        dirs.sort()
        found += [os.path.join(root, n) for n in sorted(names) if n.endswith(".sol")]
    return found


def list_history(settings: Settings, limit: int = 50) -> list[dict[str, object]]:
    """The stored contract scans, newest first."""
    from gulyabani import store

    conn: sqlite3.Connection = open_db(settings.database_path)
    try:
        run_migrations(conn)
        return [row.to_dict() for row in store.list_contract_cards(conn, limit)]
    finally:
        conn.close()
