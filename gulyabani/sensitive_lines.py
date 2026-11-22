"""Sensitive-line scan and the coverage object (Requirement 21.3, 21.4).

A "sensitive line" is a line of executable code that touches processes, the network,
the file system or the environment, even when no static rule fired. The coverage
object says how much of that code the AI reviewers were actually shown, so a
missing view is never mistaken for a clean file.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Patterns are plain substrings (see `patterns.py`). `exec` also matches `execute`.
- Comment text is not excluded, so a comment that mentions `fetch(` is a sensitive line.
- Only executable-code files are scanned. Other text files (JSON, Markdown) are not.
- A line that was cut by the 800-character excerpt cap counts as not shown.
- Packaging files added by the VSIX tool (`extension.vsixmanifest`) are not listed
  as unread files.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import PurePosixPath

from gulyabani.archive_reader import PACKAGING_FILES, entry_size, extension_of, unread_reason
from gulyabani.config import Settings
from gulyabani.court.reachability import trace_reachability
from gulyabani.court.render import METADATA_PATH
from gulyabani.court.windows import cap_text, shown_range
from gulyabani.filter.fingerprint import EXECUTABLE_EXTENSIONS
from gulyabani.models import (
    ArchiveContents,
    Coverage,
    DroppedSignal,
    GulyabaniGrimoire,
    Signal,
    UnreadFile,
)
from gulyabani.patterns import FILE_SYSTEM_EXEMPTION_MARKERS, FILE_SYSTEM_PATTERNS, SENSITIVE_TIERS

SIGNAL_TIER = 4  # a line that only carries a Stage 1 signal comes after tiers 1 to 3
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class SensitiveLine:
    path: str
    line: int
    tier: int
    is_entry_file: bool
    # First and last column (1-based, in the view line) of the first match, so the
    # excerpt of a very long line starts at the match. Lines that only carry a signal
    # start at column 1.
    column: int = 1
    column_end: int = 1


def is_code_file(path: str) -> bool:
    return extension_of(path) in EXECUTABLE_EXTENSIONS


def line_match(text: str, tiers: dict[int, tuple[str, ...]] | None = None) -> tuple[int, int, int] | None:
    """(tier, first column, last column) of the first match in the lowest matching tier, or None.

    File-system patterns are ignored on a line that names the extension's own folder.
    """
    table = SENSITIVE_TIERS if tiers is None else tiers
    own_folder = any(marker in text for marker in FILE_SYSTEM_EXEMPTION_MARKERS)
    for tier in sorted(table):
        best: tuple[int, int] | None = None
        for pattern in table[tier]:
            if own_folder and pattern in FILE_SYSTEM_PATTERNS:
                continue
            index = text.find(pattern)
            if index >= 0 and (best is None or index < best[0]):
                best = (index, index + len(pattern) - 1)
        if best is not None:
            return tier, best[0] + 1, best[1] + 1
    return None


def line_tier(text: str, tiers: dict[int, tuple[str, ...]] | None = None) -> int | None:
    """The lowest tier whose pattern is in `text`, or None."""
    found = line_match(text, tiers)
    return found[0] if found else None


def scan(
    archive: ArchiveContents,
    signals: Iterable[Signal],
    reachable: set[str],
    tiers: dict[int, tuple[str, ...]] | None = None,
) -> list[SensitiveLine]:
    """Unique sensitive lines of executable-code text files, in the order they are offered.

    Order: entry files first, then tier, then file path, then line. View line
    numbers are used (virtual lines in dense JS/TS files).
    """
    marked: dict[str, set[int]] = {}
    for signal in signals:
        if signal.file_path and signal.line_number:
            marked.setdefault(signal.file_path, set()).add(signal.line_number)
    found: list[SensitiveLine] = []
    for path in sorted(archive.entries):
        view = archive.view(path) if is_code_file(path) else None
        if view is None:
            continue
        for line in view.lines:
            match = line_match(line.text, tiers)
            if match is None and line.number in marked.get(path, ()):
                match = (SIGNAL_TIER, 1, 1)
            if match is not None:
                tier, first, last = match
                found.append(SensitiveLine(path, line.number, tier, path in reachable, first, last))
    return sorted(found, key=lambda s: (not s.is_entry_file, s.tier, s.path, s.line))


# --- coverage -------------------------------------------------------------------------


def line_is_shown(path: str, line: int, bundle: GulyabaniGrimoire) -> bool:
    """True if some admitted excerpt of `path` shows the whole of `line`."""
    for excerpt in bundle.excerpts:
        if excerpt.file_path != path:
            continue
        span = shown_range(excerpt)
        if span is not None and span[0] <= line <= span[1]:
            return True
    return False


def signal_is_shown(signal: Signal, bundle: GulyabaniGrimoire, excerpt_max_chars: int) -> bool:
    """Metadata signals are shown if their `<metadata>` excerpt was admitted; located ones by line."""
    if signal.file_path and signal.line_number:
        return line_is_shown(signal.file_path, signal.line_number, bundle)
    wanted = cap_text(signal.evidence_text, excerpt_max_chars)
    return any(
        e.file_path == METADATA_PATH and e.text == wanted and e.stage1_severity == signal.severity
        for e in bundle.excerpts
    )


def without_bundle(coverage: Coverage) -> Coverage:
    """The same coverage as `compute_coverage` gives without a bundle.

    Used when no bundle reached an AI reviewer (Stage 2 skipped, or the AI step failed).
    Totals and unread files stay; nothing counts as shown; `stage1_only` is True (Req 21.4).
    """
    return replace(coverage, sensitive_lines_shown=0, signals_dropped=[], stage1_only=True)


def unread_files(archive: ArchiveContents, settings: Settings, reachable: set[str]) -> list[UnreadFile]:
    found: list[UnreadFile] = []
    for path in sorted(archive.entries):
        if PurePosixPath(path).name in PACKAGING_FILES:
            continue
        reason = unread_reason(path, archive.entries[path], settings.max_text_file_bytes)
        if reason is not None:
            found.append(UnreadFile(path, reason, path in reachable))
    return found


def compute_coverage(
    archive: ArchiveContents,
    signals: list[Signal],
    settings: Settings,
    bundle: GulyabaniGrimoire | None = None,
    *,
    reachable: set[str] | None = None,
) -> Coverage:
    """How much of the sensitive code the reviewers saw (Req 21.4).

    Without a bundle: `stage1_only` is True, nothing counts as shown and no signal is
    listed as dropped, but the totals and the unread files are still filled in.
    `reachable` may be passed to avoid tracing the archive a second time.
    """
    entry_files = trace_reachability(archive).reachable if reachable is None else reachable
    sensitive = scan(archive, signals, entry_files)
    code_bytes = sum(entry_size(e) for p, e in archive.entries.items() if is_code_file(p))
    shown = 0
    dropped_signals: list[DroppedSignal] = []
    if bundle is not None:
        shown = sum(1 for s in sensitive if line_is_shown(s.path, s.line, bundle))
        dropped_signals = sorted(
            (
                DroppedSignal(s.signal_type, s.severity, s.file_path, s.line_number)
                for s in signals
                if not signal_is_shown(s, bundle, settings.excerpt_max_chars)
            ),
            key=lambda d: (SEVERITY_ORDER[d.severity], d.signal_type, d.file_path or "", d.line_number or 0),
        )
    return Coverage(
        code_bytes_total=code_bytes,
        sensitive_lines_total=len(sensitive),
        sensitive_lines_shown=shown,
        signals_dropped=dropped_signals,
        unread_files=unread_files(archive, settings, entry_files),
        stage1_only=bundle is None,
    )
