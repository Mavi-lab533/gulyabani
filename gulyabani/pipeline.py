"""The pipeline: one scan from an extension ID to an X-Ray Card (Requirements 13 to 17, 21).

`run_scan` opens the database, refreshes the malicious list, fetches the extension, reads the
archives, runs Stage 1, decides whether Stage 2 runs, calls the Judge, renders the card and saves
everything. The rules it keeps:

- The malicious-list check is run here (not in the Stage 1 coordinator), and its result, with its
  source and the age of the saved copy, goes to the card.
- Every check that did not run is carried forward as a skipped check. A skipped or failed check
  can never end in "clean": the answer is "could not be checked".
- With `--no-ai` no adapter is created and no LLM setting is read.
- A "not on the malicious list" answer from an out-of-date saved copy is a skipped check, so it
  cannot end in "clean". A match found in an old copy still counts. A text file that could not be
  read is a skipped check too (listed as "could not be read"); findings from other files decide as before.
- A hard-proof match is confirmed by the Judge without the AI.
- An AI failure falls back to Stage 1; it does not stop the scan.

Imports of the court and the card are inside functions on purpose: the Judge imports this module
for the hard-proof rule, so importing the Judge here at the top would create a cycle.

Known limits (also listed in docs/what-it-does-not-cover.md):
- The archives are always downloaded; the cache saves analysis and AI calls, not the download.
- A version whose archive cannot be read gets only the malicious-list check, not the campaign check.
- Hunter and Devil's Advocate answers are not stored, so a reused card keeps its stored debate text.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from gulyabani import ingester
from gulyabani.ai_adapter import AIAdapterConfigError
from gulyabani.archive_reader import ArchiveReadError, read_archive, unscanned_reason
from gulyabani.config import Settings
from gulyabani.constants import RULESET_VERSION
from gulyabani.db import DatabaseError, MigrationError, open_db, run_migrations
from gulyabani.filter import FilterRunner
from gulyabani.filter.campaign_memory import find_campaign_links
from gulyabani.filter.chain_refs import find_chain_references, more_references_note, wallet_secret_signals
from gulyabani.ingester import (
    BlockedAddressError,
    ChecksumMismatchError,
    ExtensionNotFoundError,
    IngestError,
    IngestResult,
    InvalidVersionError,
    SafeHttp,
    VersionNotFoundError,
)
from gulyabani.malicious_list import check_extension, malicious_list_info, refresh_if_stale
from gulyabani.models import (
    ArchiveContents,
    GulyabaniGrimoire,
    GulyabaniError,
    MaliciousListInfo,
    Signal,
    Verdict,
    XRayCard,
)
from gulyabani.sensitive_lines import compute_coverage
from gulyabani import store

if TYPE_CHECKING:
    from gulyabani.court.agent_schema import ModelAdapter

# Req 16.2, 16.3: these signals are hard proof. The AI may not overturn them.
HARD_PROOF_SIGNAL_TYPES = frozenset({"campaign_link", "malicious_list_match"})
STAGE2_SEVERITIES = frozenset({"medium", "high"})
EXTENSION_ID = re.compile(r"^([A-Za-z0-9_-]{1,128})\.([A-Za-z0-9_-]{1,128})\Z")  # \Z: `$` would allow a trailing newline
MEGABYTE = 1024 * 1024

__all__ = [
    "RULESET_VERSION", "CacheDecision", "PipelineDeps", "PipelineError", "decide_cache", "has_hard_proof",
    "map_exception", "run_scan", "should_trigger_stage2", "validate_llm_settings",
]


def has_hard_proof(signals: Iterable[Signal]) -> bool:
    """True if any signal is a campaign link or an Open VSX malicious-list match."""
    return any(s.signal_type in HARD_PROOF_SIGNAL_TYPES for s in signals)


def should_trigger_stage2(signals: Iterable[Signal], no_ai: bool) -> bool:
    """Whether Stage 2 (Hunter, Gulyabani, AI-assisted Judge) runs.

    True only when all of these hold: `no_ai` is false, at least one signal is
    medium or high, and there is no hard proof. Low-only signals and hard proof
    skip Stage 2. The result depends only on the severities, the hard-proof
    types and `no_ai`, so the same input always gives the same answer (Req 16.5).
    """
    if no_ai:
        return False
    items = list(signals)
    if has_hard_proof(items):
        return False
    return any(s.severity in STAGE2_SEVERITIES for s in items)


# --- errors in plain language (task 16.6) ---------------------------------------------------------------------


class PipelineError(GulyabaniError):
    """A scan could not finish. The message is plain English and holds no stack trace."""


class InvalidExtensionId(PipelineError):
    """The extension ID is not `<namespace>.<name>`."""


class NetworkProblem(PipelineError):
    """Open VSX could not be reached, or answered with an error."""


class ExtensionNotFound(PipelineError):
    """Open VSX has no such extension."""


class VersionProblem(PipelineError):
    """The requested version is not valid semver or is not published."""


class ChecksumMismatch(PipelineError):
    """The downloaded archive does not match its published hash."""


class DatabaseFailure(PipelineError):
    """The database could not be opened or written."""


class MigrationFailure(PipelineError):
    """A database migration failed."""


class ConfigError(PipelineError):
    """A required setting is missing. The message names the variable, never its value."""


def map_exception(exc: Exception) -> PipelineError:
    """Turn a low-level error into a PipelineError with a message a person can act on."""
    if isinstance(exc, PipelineError):
        return exc
    text = str(exc).strip()
    if isinstance(exc, ExtensionNotFoundError):
        return ExtensionNotFound(f"{text} Check the spelling of the extension ID (namespace.name).")
    if isinstance(exc, (VersionNotFoundError, InvalidVersionError)):
        return VersionProblem(f"{text} Use --version with a published version such as 1.2.3.")
    if isinstance(exc, ChecksumMismatchError):
        return ChecksumMismatch(f"{text} Nothing was analyzed. Try again later.")
    if isinstance(exc, (BlockedAddressError, IngestError)):
        return NetworkProblem(f"Could not get the extension from Open VSX: {text} Check your internet connection and try again.")
    if isinstance(exc, DatabaseError):
        return DatabaseFailure(text)
    if isinstance(exc, MigrationError):
        return MigrationFailure(f"{text} The scan was not run.")
    if isinstance(exc, sqlite3.Error):
        return DatabaseFailure(f"The database failed: {text}. Check that you can write to DATABASE_PATH.")
    if isinstance(exc, AIAdapterConfigError):
        return ConfigError(text)
    return PipelineError(text or "The scan failed.")


def missing_llm_settings(settings: Settings) -> list[str]:
    """Names of the LLM variables that are not set (empty or blank). A value is never returned."""
    return [
        name
        for name, value in (
            ("LLM_PROVIDER", settings.llm_provider.strip()),
            ("LLM_API_KEY", settings.llm_api_key.get_secret_value().strip()),
            ("LLM_MODEL", settings.llm_model.strip()),
        )
        if not value
    ]


def validate_llm_settings(settings: Settings) -> None:
    """Check the three LLM variables (Req 15.2, 15.5).

    Raises ConfigError naming every missing variable. A value is never printed. The scan itself does not
    call this: a missing model setting skips the AI court with a visible note (task 24.7).
    """
    missing = missing_llm_settings(settings)
    if missing:
        names, verb = _names_and_verb(missing)
        raise ConfigError(f"{names} {verb} not set. Set {'it' if len(missing) == 1 else 'them'} to use the AI review, or run with --no-ai.")


def _names_and_verb(missing: list[str]) -> tuple[str, str]:
    return ", ".join(missing), "is" if len(missing) == 1 else "are"


# --- AI court notes (task 24.7) -----------------------------------------------------------------------------------

NO_AI_REASON = "--no-ai was used"
AI_NOT_NEEDED = "Stage 1 found no medium or high signal, so the AI review was not needed"
AI_NOT_REVIEWED = "so the flagged code was not reviewed by the AI court"
HARD_PROOF_NOTE = (
    "AI court not run: hard proof (the Open VSX malicious list or campaign memory) decided the verdict, "
    "so no AI review was needed."
)


def not_needed_note(no_ai: bool, reason: str | None) -> str:
    """The note for a scan whose Stage 1 signals did not call for the AI court."""
    if no_ai:
        return f"AI court skipped: {reason or NO_AI_REASON}. {AI_NOT_NEEDED}."
    return f"AI court not run: {AI_NOT_NEEDED}."


def no_ai_note(reason: str | None) -> str:
    return f"AI court skipped: {reason or NO_AI_REASON}, {AI_NOT_REVIEWED}."


def no_model_note(missing: list[str]) -> str:
    names, verb = _names_and_verb(missing)
    return f"AI court skipped: no AI model is configured ({names} {verb} not set), {AI_NOT_REVIEWED}."


def ai_failed_note(reason: str | None) -> str:
    return f"AI court skipped: the AI call failed ({reason or 'the AI step failed'}), {AI_NOT_REVIEWED}."


# --- cache decision (task 16.2) ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class CacheDecision:
    """Whether a stored verdict may be reused, and why or why not."""

    reuse: bool
    reason: str
    stored: store.StoredVerdict | None = None
    card: XRayCard | None = None


def decide_cache(
    conn: sqlite3.Connection, vid: str, archive_sha256: str, settings: Settings, *, hard_proof_now: bool,
    no_ai: bool = False,
) -> CacheDecision:
    """Reuse a stored verdict only if nothing it depends on has changed (Req 14.3).

    It is reused only when the archive SHA-256, the ruleset version and both thresholds are the same,
    the stored card exists, and the stored result was fully checked (not "could not be checked", no
    skipped check, no AI failure). A hard-proof signal that the stored verdict lacked discards it.

    One skipped check may be reused: an AI court skipped by --no-ai, and only by a scan that also uses
    --no-ai. A scan with the AI on never reuses a result whose flagged code the AI court did not review.
    """
    stored = store.load_verdict(conn, vid)
    if stored is None:
        return CacheDecision(False, "nothing is stored for this version")
    if store.load_archive_hash(conn, vid) != archive_sha256:
        return CacheDecision(False, "the archive changed")
    if stored.ruleset_version != RULESET_VERSION:
        return CacheDecision(False, "the rules changed")
    if (stored.malicious_threshold, stored.suspicious_threshold) != (settings.malicious_threshold, settings.suspicious_threshold):
        return CacheDecision(False, "the thresholds changed")
    card = store.load_card(conn, vid)
    if card is None:
        return CacheDecision(False, "the stored card is missing")
    court_skipped = card.ai_court_note is not None and card.ai_court_note in card.skipped_checks
    others = [s for s in card.skipped_checks if s != card.ai_court_note]
    if stored.verdict.verdict == "unscanned" or others or card.ai_unavailable:
        return CacheDecision(False, "the stored result was not fully checked")
    if court_skipped and not no_ai:
        return CacheDecision(False, "the AI court did not review the stored result")
    # The stored flag decides, never the confidence: a strong Stage 2 verdict also reaches 1.0 (audit A5).
    # An unknown flag (a row saved before migration 003) counts as "no hard proof", so the scan runs again.
    if hard_proof_now and stored.hard_proof is not True:
        return CacheDecision(False, "new hard proof was found")
    return CacheDecision(True, "nothing changed", stored, card)


# --- the scan -------------------------------------------------------------------------------------------------------


class _NoAdapter:
    """Stands in for the AI when it must not be used. Calling it is a bug."""

    def call(self, *args: object, **kwargs: object) -> dict[str, object]:
        raise PipelineError("The AI was called on a path that must not use it.")


def _default_adapter(settings: Settings) -> ModelAdapter:
    from gulyabani.ai_adapter import AIAdapter

    return AIAdapter(settings)


def _utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass
class PipelineDeps:
    """Things a test can replace. The defaults are the real ones."""

    ingest: Callable[..., IngestResult] = ingester.ingest
    http_factory: Callable[[Settings], SafeHttp] = SafeHttp
    adapter_factory: Callable[[Settings], ModelAdapter] = _default_adapter
    now: Callable[[], datetime] = field(default=_utc_now)


def split_extension_id(extension_id: str) -> tuple[str, str]:
    match = EXTENSION_ID.match(extension_id or "")
    if match is None:
        raise InvalidExtensionId(f"'{extension_id}' is not a valid extension ID. Use <namespace>.<name>, for example redhat.vscode-yaml.")
    return match.group(1), match.group(2)


def _read_archive(raw: bytes, settings: Settings) -> ArchiveContents:
    return read_archive(
        raw, max_text_file_bytes=settings.max_text_file_bytes, max_unpacked_bytes=settings.max_unpacked_size_mb * MEGABYTE
    )


def read_target(result: IngestResult, settings: Settings) -> tuple[ArchiveContents | None, str | None]:
    """(archive, None) or (None, plain reason why it cannot be judged) (Req 1.9, 2.6)."""
    record = result.target
    if record.unscanned_too_large:
        return None, unscanned_reason(True, None, None, max_archive_size_mb=settings.max_archive_size_mb)
    if record.raw_bytes is None:
        return None, unscanned_reason(False, None, None)
    try:
        archive = _read_archive(record.raw_bytes, settings)
    except ArchiveReadError as error:
        return None, unscanned_reason(False, error, None, max_archive_size_mb=settings.max_archive_size_mb)
    reason = unscanned_reason(False, None, archive, max_archive_size_mb=settings.max_archive_size_mb)
    return (None, reason) if reason else (archive, None)


def read_prior(result: IngestResult, settings: Settings) -> ArchiveContents | None:
    """The earlier version's archive, or None when there is none or it cannot be read."""
    if result.prior is None or result.prior.raw_bytes is None:
        return None
    try:
        return _read_archive(result.prior.raw_bytes, settings)
    except ArchiveReadError:
        return None


def _open_database(settings: Settings) -> sqlite3.Connection:
    conn = open_db(settings.database_path)
    try:
        run_migrations(conn)
    except Exception:
        conn.close()
        raise
    return conn


def run_scan(
    extension_id: str,
    version: str | None,
    no_ai: bool,
    settings: Settings,
    *,
    deps: PipelineDeps | None = None,
    ai_skip_reason: str | None = None,
    extra_skipped: Iterable[str] = (),
) -> XRayCard:
    """Scan one extension version and return its X-Ray Card.

    Raises a PipelineError (a plain-language message, no stack trace) when the scan cannot finish.
    An AI failure is not an error: the card says "AI unavailable" and uses the Stage 1 result. A missing
    LLM setting is not an error either: the AI court is skipped and the card says so. An unknown
    provider name is still an error (ConfigError). `ai_skip_reason` replaces "--no-ai was used" in
    the note when the caller turns the AI off for another reason (for example the MCP server).
    `extra_skipped` are checks the caller already knows could not run (for example "version diff
    skipped: no earlier version available"). They are listed on the card and make "clean" impossible.
    """
    namespace, name = split_extension_id(extension_id)
    active = deps or PipelineDeps()
    try:
        conn = _open_database(settings)
        try:
            http = active.http_factory(settings)
            try:
                return _scan(conn, http, namespace, name, version, no_ai, settings, active, ai_skip_reason,
                             tuple(extra_skipped))
            finally:
                http.close()
        finally:
            conn.close()
    except PipelineError:
        raise
    except (GulyabaniError, sqlite3.Error) as error:
        raise map_exception(error) from None


# A reused card repeats only the archive-based results. The registry checks depend on registry state, which can
# change while the archive stays the same (audit finding 1a), so the card says they were not repeated.
REUSED_CARD_NOTE = (
    "This card was reused from an earlier scan of the same archive. The checks that depend on registry data "
    "(publisher change, Evil Twin, name collision) were not repeated; scan again with a changed ruleset to repeat them."
)


@dataclass
class _Context:
    conn: sqlite3.Connection
    settings: Settings
    extension_id: str
    display_name: str
    version: str
    vid: str
    info: MaliciousListInfo
    ml_signals: list[Signal]
    sha256: str | None
    extra_skipped: tuple[str, ...] = ()  # checks the caller already knows could not run


def _scan(
    conn: sqlite3.Connection, http: SafeHttp, namespace: str, name: str, version: str | None, no_ai: bool,
    settings: Settings, deps: PipelineDeps, ai_skip_reason: str | None = None, extra_skipped: tuple[str, ...] = (),
) -> XRayCard:
    now = deps.now()
    refresh_if_stale(conn, settings, http, now)
    result = deps.ingest(namespace, name, version, settings, http)
    extension_id, target_version = f"{namespace}.{name}", result.target.version
    check = check_extension(extension_id, target_version, conn)
    ctx = _Context(
        conn, settings, extension_id, result.meta.display_name or name, target_version,
        store.version_id(namespace, name, target_version),
        malicious_list_info(extension_id, target_version, conn, settings, now), list(check.signals),
        result.target.expected_sha256, extra_skipped,
    )
    archive, reason = read_target(result, settings)
    if archive is None:
        return _unscanned_card(ctx, reason or "Archive could not be read")
    prior = read_prior(result, settings)
    cached = _try_cache(ctx, archive, no_ai, ai_skip_reason)
    if cached is not None:
        return cached
    return _analyze(ctx, result, archive, prior, http, no_ai, deps, ai_skip_reason)


def _reused_court_note(stored: str | None, no_ai: bool, reason: str | None) -> str | None:
    """The AI court note of a reused card. A "not needed" note is rebuilt for this run's --no-ai choice."""
    if stored is not None and AI_NOT_NEEDED in stored:
        return not_needed_note(no_ai, reason)
    return stored


def _try_cache(ctx: _Context, archive: ArchiveContents, no_ai: bool = False,
               ai_skip_reason: str | None = None) -> XRayCard | None:
    """Return a card made from stored results, or None when the scan must run (Req 14.3).

    A caller that already knows a check could not run (`extra_skipped`) never gets a reused card: a
    stored "clean" card would hide that skipped check.
    """
    if ctx.sha256 is None or ctx.extra_skipped:
        return None
    hard_now = has_hard_proof([*ctx.ml_signals, *find_campaign_links(ctx.conn, archive)])
    decision = decide_cache(ctx.conn, ctx.vid, ctx.sha256, ctx.settings, hard_proof_now=hard_now, no_ai=no_ai)
    if not decision.reuse or decision.stored is None or decision.card is None:
        return None
    from gulyabani.xray_card import render_card

    card = render_card(
        ctx.extension_id, ctx.display_name, ctx.version, decision.stored.verdict,
        bundle=store.load_grimoire(ctx.conn, ctx.vid), signals=store.load_signals(ctx.conn, ctx.vid),
        malicious_list=ctx.info, archive=archive,  # task 24.1: quotes are re-verified against the file
    )
    card = replace(
        card, debate_summary=decision.card.debate_summary, ai_unavailable=decision.card.ai_unavailable,
        ai_court_note=_reused_court_note(decision.card.ai_court_note, no_ai, ai_skip_reason),
        notes=[*card.notes, REUSED_CARD_NOTE],
    )
    return with_chain_references(card, archive)


def _unscanned_card(ctx: _Context, reason: str) -> XRayCard:
    """The archive cannot be judged. Hard proof from the malicious list still counts."""
    from gulyabani.court.gulyabani_grimoire import metadata_excerpts
    from gulyabani.court.judge import judge
    from gulyabani.xray_card import malicious_list_skip_line, render_card

    skipped: list[str] = [*ctx.extra_skipped]
    line = malicious_list_skip_line(ctx.info)
    if line:
        skipped.append(line)
    if has_hard_proof(ctx.ml_signals):
        excerpts = metadata_excerpts(ctx.ml_signals, ctx.settings.excerpt_max_chars)
        for number, excerpt in enumerate(excerpts, 1):
            excerpt.number = number
        bundle = GulyabaniGrimoire(excerpts=excerpts)
        verdict = judge(bundle, None, None, ctx.ml_signals, hard_proof=True, settings=ctx.settings, skipped_checks=skipped)
    else:
        bundle = None
        verdict = Verdict("unscanned", 0.0, [reason], [], "stage1")
    card = render_card(
        ctx.extension_id, ctx.display_name, ctx.version, verdict, bundle=bundle, signals=ctx.ml_signals,
        skipped_checks=skipped, malicious_list=ctx.info, unscanned_reason=reason,
    )
    _save(ctx, card, ctx.ml_signals, bundle)
    return card


def _analyze(
    ctx: _Context, result: IngestResult, archive: ArchiveContents, prior: ArchiveContents | None,
    http: SafeHttp, no_ai: bool, deps: PipelineDeps, ai_skip_reason: str | None = None,
) -> XRayCard:
    from gulyabani.court import run_court
    from gulyabani.court.gulyabani_grimoire import build_grimoire
    from gulyabani.court.judge import judge
    from gulyabani.xray_card import malicious_list_skip_line, render_card

    runner = FilterRunner(ctx.settings, ctx.conn, http=http)
    signals = [*runner(archive, prior, result), *ctx.ml_signals]
    skipped = [*runner.notes, *ctx.extra_skipped]
    try:  # task 25a.5: wallet secrets in a file that also contacts a raw IP or a tunnel
        signals += wallet_secret_signals(archive, signals)
    except Exception as error:  # a failed check is said, never silent
        skipped.append(f"wallet secret check could not run ({type(error).__name__})")
    line = malicious_list_skip_line(ctx.info)
    if line:
        skipped.append(line)
    hard = has_hard_proof(signals)
    bundle: GulyabaniGrimoire | None = None
    hunter = advocate = None
    ai_unavailable = False
    needs_court = should_trigger_stage2(signals, no_ai=False)
    missing = missing_llm_settings(ctx.settings) if needs_court and not no_ai else []
    note: str | None
    if hard:
        note = HARD_PROOF_NOTE
    elif not needs_court:
        note = not_needed_note(no_ai, ai_skip_reason)
    elif no_ai:
        note = no_ai_note(ai_skip_reason)
    elif missing:
        note, ai_unavailable = no_model_note(missing), True
    else:
        note = None
    if note is not None and needs_court and not hard:
        skipped.append(note)  # the flagged code was not reviewed: never "clean"
    if hard or (needs_court and note is None):
        bundle = build_grimoire(archive, signals, ctx.settings, prior_archive=prior)
        adapter = _NoAdapter() if hard else deps.adapter_factory(ctx.settings)  # an unknown provider raises here
        court = run_court(bundle, signals, adapter, ctx.settings, skipped_checks=skipped)
        verdict, hunter, advocate, ai_unavailable = court.verdict, court.hunter, court.advocate, court.ai_unavailable
        if court.ai_unavailable:
            note = ai_failed_note(court.failure_reason)
    else:
        coverage = compute_coverage(archive, signals, ctx.settings, None)
        verdict = judge(GulyabaniGrimoire(excerpts=[]), None, None, signals, hard_proof=False, settings=ctx.settings,
                        coverage=coverage, skipped_checks=skipped)
    card = render_card(
        ctx.extension_id, ctx.display_name, ctx.version, verdict, hunter, advocate, ai_unavailable,
        bundle=bundle, signals=signals, skipped_checks=skipped, malicious_list=ctx.info, ai_court_note=note,
        archive=archive,  # task 24.1: every quote is re-verified against the file text
    )
    card = with_chain_references(card, archive)
    _save(ctx, card, signals, bundle)
    return card


def with_chain_references(card: XRayCard, archive: ArchiveContents) -> XRayCard:
    """The card with its chain references (informational, task 25a.5). They never change the verdict."""
    refs, total = find_chain_references(archive)
    note = more_references_note(len(refs), total)
    return replace(card, chain_references=refs, notes=[*card.notes, note] if note else card.notes)


def _save(ctx: _Context, card: XRayCard, signals: list[Signal], bundle: GulyabaniGrimoire | None) -> None:
    """Persist everything for this version. Saving again overwrites the earlier rows."""
    if ctx.sha256:
        store.save_archive_hash(ctx.conn, ctx.vid, ctx.sha256)
    store.save_signals(ctx.conn, ctx.vid, signals)
    if bundle is not None:
        store.save_grimoire(ctx.conn, ctx.vid, bundle)
    store.save_verdict(ctx.conn, ctx.vid, card.verdict, ctx.settings, hard_proof=has_hard_proof(signals))
    store.save_card(ctx.conn, ctx.vid, card)
