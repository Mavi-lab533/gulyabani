"""Stage 1 coordinator: runs every Stage 1 check and returns one flat signal list.

`FilterRunner` runs, in this fixed order: identity, fingerprint and Possession,
static rules, AI patterns, archive shape (odd files and entries), campaign memory. The Open VSX malicious-list check is
run by the pipeline through `malicious_list.py` and merged into the same list.

A check that raises is caught and recorded as a low `scan_error` signal that says
which check failed and carries `extra["could_not_be_checked"] = True`. The other
checks still run. A check that is skipped on purpose (no network client, no
fingerprint) leaves a plain-language note in `FilterRunner.notes`. Neither case
is ever "clean": the caller must show both to the user.

Nothing here runs extension code.

Known limits (also listed in docs/what-it-does-not-cover.md):
- A failed check yields only a low signal. Per Requirement 16.4, low signals alone
  do not start Stage 2, so a scan where every check failed still has no medium or
  high signal. The `scan_error` signals and `notes` are the only trace.
- Network checks (Evil Twin, popular-extension cache refresh) run only when the
  caller gives the runner an HTTP client. Without one they are skipped with a note.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from gulyabani.archive_reader import MANIFEST_PATH
from gulyabani.config import Settings
from gulyabani.filter import (
    ai_patterns,
    archive_shape,
    campaign_memory,
    identity,
    marketplace,
    popular,
    static_rules,
)
from gulyabani.filter.fingerprint import detect_possession, fingerprint_for_version
from gulyabani.ingester import IngestError, IngestResult, SafeHttp
from gulyabani.models import ArchiveContents, Fingerprint, Signal
from gulyabani.quotes import clip_head

if TYPE_CHECKING:
    from gulyabani.version_diff import AddedLine

log = logging.getLogger(__name__)

EVIDENCE_MAX_CHARS = 200


@dataclass
class FilterContext:
    """Everything one run shares between checks."""

    archive: ArchiveContents
    prior_archive: ArchiveContents | None
    result: IngestResult
    added_lines: list[AddedLine] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


Check = Callable[[FilterContext], list[Signal]]


def check_failed_signal(check_name: str, exc: BaseException) -> Signal:
    """The low `scan_error` signal for a check that raised."""
    text = f"The {check_name} check could not be completed ({type(exc).__name__}: {exc})."
    return Signal(
        "scan_error",
        "low",
        None,
        None,
        clip_head(text, EVIDENCE_MAX_CHARS),
        {"check": check_name, "could_not_be_checked": True},
    )


def _manifest(archive: ArchiveContents) -> dict[str, Any]:
    entry = archive.entries.get(MANIFEST_PATH)
    if entry is None or not entry.is_text:
        return {}
    try:
        data = json.loads(entry.content.lstrip("\ufeff"))  # type: ignore[union-attr]
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def version_id(result: IngestResult, version: str) -> str:
    return f"{result.meta.namespace}.{result.meta.name}@{version}"


class FilterRunner:
    """Run all Stage 1 checks. Call the instance to get the flat `list[Signal]`."""

    def __init__(
        self,
        settings: Settings,
        conn: sqlite3.Connection,
        *,
        http: SafeHttp | None = None,
        checks: list[tuple[str, Check]] | None = None,
    ) -> None:
        self.settings = settings
        self.conn = conn
        self.http = http
        self.notes: list[str] = []
        self.checks: list[tuple[str, Check]] = checks if checks is not None else [
            ("identity", self._identity),
            ("fingerprint and possession", self._possession),
            ("static rules", self._static_rules),
            ("AI patterns", self._ai_patterns),
            ("archive shape", self._archive_shape),
            ("campaign memory", self._campaign_memory),
        ]

    # --- entry point ---------------------------------------------------------------

    def __call__(
        self,
        archive: ArchiveContents,
        prior_archive: ArchiveContents | None,
        extension_meta: IngestResult,
    ) -> list[Signal]:
        """Run every check. `notes` is reset and refilled on each call."""
        context = FilterContext(archive, prior_archive, extension_meta)
        self.notes = context.notes
        signals: list[Signal] = []
        signals.extend(self._compute_added_lines(context))
        for name, check in self.checks:
            try:
                signals.extend(check(context))
            except Exception as exc:  # one broken check must not stop the others
                log.warning("Stage 1 check '%s' failed: %s", name, exc)
                signals.append(check_failed_signal(name, exc))
        return signals

    def _compute_added_lines(self, context: FilterContext) -> list[Signal]:
        """Diff once (Req 20.2). On failure Possession is still emitted without locations."""
        from gulyabani.version_diff import compute_added_lines

        try:
            context.added_lines = compute_added_lines(context.archive, context.prior_archive)
        except Exception as exc:
            context.added_lines = []
            context.notes.append("Possession lines could not be located: the version diff failed.")
            return [check_failed_signal("version diff", exc)]
        return []

    # --- the five checks -----------------------------------------------------------

    def _identity(self, context: FilterContext) -> list[Signal]:
        result, settings = context.result, self.settings
        meta = result.meta
        manifest = _manifest(context.archive)
        repository = meta.repository or identity.manifest_repository_url(manifest)
        found: list[Signal | None] = [
            identity.publisher_change(result),
            identity.trusted_publishing_dropped(result),
            identity.github_owner_mismatch(meta.namespace, meta.repository, manifest),
            identity.low_version_signal(result.target.version, has_history=result.prior is not None),
        ]
        found.append(self._name_collision(context))
        if self.http is None:
            if not meta.verified:
                context.notes.append("Evil Twin check skipped: no network client was given.")
        else:
            twin = marketplace.check_evil_twin(
                meta.namespace, meta.name, meta.verified, meta.display_name or None, repository,
                settings, self.http,
            )
            if twin.note:
                context.notes.append(twin.note)
            found.append(twin.signal)
        return [s for s in found if s is not None]

    def _name_collision(self, context: FilterContext) -> Signal | None:
        meta = context.result.meta
        try:
            if self.http is None:
                entries = popular.load_popular(self.conn)
                if not entries:
                    context.notes.append(
                        "Name collision check skipped: the popular-extensions list is empty and no network client was given."
                    )
            else:
                entries = popular.refresh_popular_if_needed(self.conn, self.http, self.settings)
        except IngestError as exc:
            context.notes.append(f"Name collision check skipped: the popular-extensions list could not be loaded ({exc}).")
            return None
        return identity.name_collision(
            meta.namespace, meta.name, meta.display_name, meta.description, meta.published_by,
            entries, self.settings.name_similarity_threshold,
        )

    def _possession(self, context: FilterContext) -> list[Signal]:
        result = context.result
        target_fp = self._fingerprint(context.archive, result, result.target.version, context)
        if result.prior is None:
            return []  # a first version has nothing to compare with: not a skipped check
        if context.prior_archive is None:
            context.notes.append("Possession check skipped: the earlier version could not be downloaded.")
            return []
        prior_fp = self._fingerprint(context.prior_archive, result, result.prior.version, context)
        if prior_fp is None or target_fp is None:
            context.notes.append("Possession check skipped: a fingerprint could not be computed.")
            return []
        signal = detect_possession(
            prior_fp,
            target_fp,
            added_lines=context.added_lines,
            target_archive=context.archive,
            prior_archive=context.prior_archive,
            settings=self.settings,
        )
        return [signal] if signal else []

    def _fingerprint(
        self, archive: ArchiveContents, result: IngestResult, version: str, context: FilterContext
    ) -> Fingerprint | None:
        record = result.target if version == result.target.version else result.prior
        trusted = bool(record and record.meta.published_with_trusted_publishing)
        outcome = fingerprint_for_version(
            self.conn,
            version_id(result, version),
            archive,
            published_with_trusted_publishing=trusted,
            min_blob_decoded_bytes=self.settings.min_blob_decoded_bytes,
        )
        if outcome.error:
            context.notes.append(f"Fingerprint of {outcome.version_id} could not be computed: {outcome.error}")
        return outcome.fingerprint

    def _static_rules(self, context: FilterContext) -> list[Signal]:
        return static_rules.scan_archive(context.archive, self.settings)

    def _ai_patterns(self, context: FilterContext) -> list[Signal]:
        return ai_patterns.scan_archive(context.archive)

    def _archive_shape(self, context: FilterContext) -> list[Signal]:
        return archive_shape.scan_archive(context.archive)

    def _campaign_memory(self, context: FilterContext) -> list[Signal]:
        return campaign_memory.find_campaign_links(self.conn, context.archive)
