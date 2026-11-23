"""GulyabaniGrimoire builder (Requirements 7, 19.7, 20, 21).

The GulyabaniGrimoire is the only evidence an AI reviewer sees. Code builds it; the AI never
does. Excerpts are considered in five phases and admitted whole or not at all:

  1. metadata excerpts   2. manifest excerpt   3. diff excerpts
  4. signal excerpts (each followed by its decoded excerpts)   5. sensitive lines

The rendered GulyabaniGrimoire (header plus every label line and text, see `render.py`) never
exceeds `evidence_bundle_max_chars`. What was not shown is reported in the coverage
object, so a missing view is never taken for a clean file.

The Decoder_Tool lives in `decoder.py` and the Reachability_Tracer in
`reachability.py`. Nothing here runs extension code or writes to disk.

Known limits (also listed in docs/what-it-does-not-cover.md):
- An excerpt that does not fit the budget is skipped, never shortened to fit. A very
  small budget therefore gives an empty GulyabaniGrimoire.
- The signal excerpt order uses the number of Stage 1 hits in the window as the match count.
- A signal on a file that is not in the archive, is not text, or whose line is outside
  the file gets no excerpt. Coverage lists it as not shown.
- The manifest excerpt shows the key line of each field and at most 8 lines of its
  value. Nested values deeper than that are cut.
- Decoded excerpts are made for signal and sensitive-line excerpts only, not for
  diff or manifest excerpts.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from gulyabani.archive_reader import MANIFEST_PATH, extension_of
from gulyabani.config import Settings
from gulyabani.constants import DENSE_LINE_CLIP, HEADER_MAX_CHARS, MAX_DIFF_EXCERPTS
from gulyabani.court.decoder import decode_all
from gulyabani.court.header import build_header, largest_files
from gulyabani.court.reachability import (
    ReachabilityResult,
    annotate_reachability,
    trace_reachability,
)
from gulyabani.court.render import METADATA_PATH, excerpt_cost, render_grimoire
from gulyabani.court.windows import (
    DENSE_LABEL,
    DIFF_NOTE,
    Columns,
    cap_text,
    clip,
    first_hit,
    physical_columns,
    TRUNCATION_MARKER,
    shown_range,
    window,
    window_excerpt,
)
from gulyabani.filter.fingerprint import EXECUTABLE_EXTENSIONS
from gulyabani.models import ArchiveContents, Coverage, GulyabaniGrimoire, Excerpt, Severity, Signal
from gulyabani.sensitive_lines import SensitiveLine, compute_coverage, scan
from gulyabani.text_view import TextView
from gulyabani.version_diff import AddedLine, added_runs, compute_added_lines, new_files, rank_runs

HARD_PROOF_TYPES = ("campaign_link", "malicious_list_match")
AI_PATTERN_TYPES = ("ai_injection", "ai_safe_claim")
MANIFEST_FIELDS = (
    "main", "browser", "activationEvents", "contributes", "extensionDependencies", "extensionPack", "scripts",
)
MANIFEST_VALUE_MAX_LINES = 8
SEVERITY_RANK: dict[Severity | None, int] = {"high": 0, "medium": 1, "low": 2, None: 3}
REACHABILITY_RANK = {"reachable": 0, "indeterminate": 1, "not-reachable": 2, None: 3}

_JSON_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')


# --- small helpers ----------------------------------------------------------------------


def max_severity(values: Iterable[Severity | None]) -> Severity | None:
    """The highest severity in `values`, or None."""
    return min(values, key=lambda v: SEVERITY_RANK[v], default=None)


def severity_in_range(signals: Iterable[Signal], path: str, first: int, last: int) -> Severity | None:
    """Highest severity of any located signal on lines `first`..`last` of `path`."""
    return max_severity(
        s.severity for s in signals if s.file_path == path and s.line_number and first <= s.line_number <= last
    )


def is_source_file(path: str) -> bool:
    return extension_of(path) in EXECUTABLE_EXTENSIONS


def manifest_fields(archive: ArchiveContents) -> list[str]:
    """Manifest-level fields (Req 7.9) present in the target manifest, in the fixed order."""
    entry = archive.entries.get(MANIFEST_PATH)
    if entry is None or not entry.is_text:
        return []
    try:
        manifest = json.loads(entry.content.lstrip("\ufeff"))  # type: ignore[union-attr]
    except ValueError:
        return []
    if not isinstance(manifest, dict):
        return []
    return [name for name in MANIFEST_FIELDS if name in manifest]


def empty_evidence(archive: ArchiveContents) -> bool:
    """True when there is no source file and no manifest-level field (Req 7.9).

    Then there is nothing to show an AI reviewer and the pipeline goes straight to the Judge.
    """
    has_source = any(is_source_file(path) for path in archive.entries)
    return not has_source and not manifest_fields(archive)


# --- phase 1: metadata excerpts ---------------------------------------------------------


def is_metadata_signal(signal: Signal) -> bool:
    """A signal without a file path or without a line number has no source lines to show."""
    return not signal.file_path or not signal.line_number


def metadata_sort_key(signal: Signal) -> tuple[int, int, str, str]:
    """Hard proof first, then severity, then signal type, then evidence text (Req 21.2)."""
    return (
        0 if signal.signal_type in HARD_PROOF_TYPES else 1,
        SEVERITY_RANK[signal.severity],
        signal.signal_type,
        signal.evidence_text,
    )


def metadata_excerpts(signals: Iterable[Signal], limit: int = 800) -> list[Excerpt]:
    """One synthetic `<metadata>` excerpt per signal that has no file and line (Req 7.2)."""
    # Hard proof always gets a citable metadata excerpt, even when it also points at a line (Req 6.4, 10.3, 10.4).
    ordered = sorted(
        (s for s in signals if is_metadata_signal(s) or s.signal_type in HARD_PROOF_TYPES), key=metadata_sort_key
    )
    return [
        Excerpt(
            number=0, file_path=METADATA_PATH, start_line=0, end_line=0,
            text=cap_text(s.evidence_text, limit), reachability=None,
            stage1_severity=s.severity, kind="metadata",
        )
        for s in ordered
    ]


# --- hits: where signals point into the text views ----------------------------------------


@dataclass(frozen=True)
class Hit:
    line: int
    columns: Columns
    severity: Severity


def _columns(view: TextView, line: int, signal: Signal | None) -> Columns:
    """Columns of a hit inside the view line (1-based, inclusive)."""
    item = view.lines[line - 1]
    whole = (1, max(1, len(item.text)))
    extra = signal.extra if signal is not None else {}
    start, end = extra.get("col_start"), extra.get("col_end")
    if not (view.dense and isinstance(start, int) and isinstance(end, int)):
        return whole
    first = max(1, start - item.start_col + 1)
    last = max(first, min(end - item.start_col + 1, whole[1]))
    return (first, last) if first <= whole[1] else whole


def _locations(signal: Signal) -> list[tuple[str, int]]:
    """Valid `[path, line]` pairs of a Possession signal, in the stored order."""
    raw = signal.extra.get("locations")
    pairs: list[tuple[str, int]] = []
    if isinstance(raw, dict):
        for places in raw.values():
            for place in places if isinstance(places, list) else []:
                if isinstance(place, (list, tuple)) and len(place) == 2:
                    path, line = place
                    if isinstance(path, str) and isinstance(line, int):
                        pairs.append((path, line))
    return pairs


def collect_hits(archive: ArchiveContents, signals: Iterable[Signal]) -> dict[str, list[Hit]]:
    """Hits per file: located signals, plus every Possession location (Req 20.5)."""
    hits: dict[str, list[Hit]] = {}

    def add(path: str, line: int, signal: Signal, with_columns: bool) -> None:
        view = archive.view(path)
        if view is not None and 1 <= line <= len(view.lines):
            columns = _columns(view, line, signal if with_columns else None)
            hits.setdefault(path, []).append(Hit(line, columns, signal.severity))

    for signal in signals:
        if signal.file_path and signal.line_number:
            add(signal.file_path, signal.line_number, signal, True)
        if signal.signal_type == "possession":
            for path, line in _locations(signal):
                add(path, line, signal, False)
    return hits


# --- phase 4: signal excerpts and decoded excerpts ----------------------------------------


@dataclass
class Candidate:
    """An excerpt that may be admitted, with the decoded excerpts that follow it."""

    excerpt: Excerpt
    match_count: int = 0
    children: list[Excerpt] = field(default_factory=list)


def decoded_excerpts(view: TextView, origin: Excerpt, settings: Settings) -> list[Excerpt]:
    """Decoder_Tool results for the lines of `origin`, as `decoded` excerpts (Req 7.4).

    The full line text is decoded, not the clipped text, so a blob cut off by clipping is still found.
    """
    last = min(origin.end_line, len(view.lines))
    text = "\n".join(view.lines[n - 1].text for n in range(max(1, origin.start_line), last + 1))
    return [
        Excerpt(
            number=0, file_path=origin.file_path, start_line=origin.start_line, end_line=origin.end_line,
            text=cap_text(d.excerpt_text, settings.excerpt_max_chars),
            stage1_severity=origin.stage1_severity, kind="decoded",
        )
        for d in decode_all(text, settings.min_blob_decoded_bytes)
    ]


def signal_candidates(archive: ArchiveContents, signals: list[Signal], settings: Settings) -> list[Candidate]:
    """One candidate per window around Stage 1 hits (Req 7.2, 19.7, 21.2)."""
    candidates: list[Candidate] = []
    for path, hits in sorted(collect_hits(archive, signals).items()):
        view = archive.view(path)
        assert view is not None
        for span in window(view, (h.line for h in hits)):
            inside = [h for h in hits if h.line in span.hit_lines]
            columns: dict[int, Columns] = {}
            for hit in sorted(inside, key=lambda h: (h.line, h.columns)):
                columns.setdefault(hit.line, hit.columns)
            excerpt = window_excerpt(
                view, span, columns, "code", settings.excerpt_max_chars, max_severity(h.severity for h in inside)
            )
            candidates.append(
                Candidate(excerpt, len(inside), decoded_excerpts(view, excerpt, settings))
            )
    return candidates


def signal_order_key(candidate: Candidate) -> tuple[int, int, int, str, int]:
    """Req 7.5 sort: severity, reachability, match count (all descending), path, start line."""
    e = candidate.excerpt
    return (
        SEVERITY_RANK[e.stage1_severity],
        REACHABILITY_RANK[e.reachability],
        -candidate.match_count,
        e.file_path,
        e.start_line,
    )


# --- phase 2: manifest excerpt -----------------------------------------------------------


def _value_lines(view: TextView, index: int, after: int) -> list[int]:
    """Line numbers of a manifest value that starts on line `index` after column offset `after`."""
    depth = 0
    lines: list[int] = []
    for number in range(index, min(len(view.lines), index + MANIFEST_VALUE_MAX_LINES - 1) + 1):
        text = view.lines[number - 1].text
        plain = _JSON_STRING.sub('""', text[after:] if number == index else text)
        depth += sum(plain.count(c) for c in "[{") - sum(plain.count(c) for c in "]}")
        lines.append(number)
        if depth <= 0:
            break
    return lines


def build_manifest_excerpt(archive: ArchiveContents, signals: list[Signal], settings: Settings) -> Excerpt | None:
    """The excerpt of the manifest lines that hold the manifest-level fields (Req 20.4)."""
    fields = manifest_fields(archive)
    view = archive.view(MANIFEST_PATH)
    if not fields or view is None:
        return None
    columns: dict[int, Columns] = {}
    for name in fields:
        pattern = re.compile(rf'"{re.escape(name)}"\s*:')
        for item in view.lines:
            match = pattern.search(item.text)
            if match:
                for number in _value_lines(view, item.number, match.end()):
                    size = max(1, len(view.lines[number - 1].text))
                    start = match.start() + 1 if number == item.number else 1
                    old = columns.get(number)
                    columns[number] = min(old, (start, size)) if old else (start, size)
                break
    if not columns:
        return None
    lines = sorted(columns)
    return _selected_lines_excerpt(view, lines, columns, "manifest", settings, signals)


def _lines_kept(lines: list[int], text: str, dense: bool) -> list[int]:
    """The selected line numbers whose whole text is in `text` (a cut last line does not count)."""
    cut = text.endswith(TRUNCATION_MARKER)
    body = (text[: -len(TRUNCATION_MARKER)] if cut else text).split("\n")
    count = len(body) - (1 if dense else 0) - (1 if cut else 0)
    return lines[: max(0, count)]


def _selected_lines_excerpt(
    view: TextView, lines: list[int], columns: dict[int, Columns], kind: str, settings: Settings,
    signals: list[Signal],
) -> Excerpt:
    if view.dense:
        body = [clip(view.lines[n - 1].text, columns[n][0]) for n in lines]
        line, cols = first_hit({n: columns[n] for n in lines})
        physical, a, b = physical_columns(view, line, cols)
        text = DENSE_LABEL.format(line=physical, start=a, end=b) + "\n" + "\n".join(body)
    else:
        text = "\n".join(view.lines[n - 1].text for n in lines)
    capped = cap_text(text, settings.excerpt_max_chars)
    shown = _lines_kept(lines, capped, view.dense)
    excerpt = Excerpt(
        number=0, file_path=view.path, start_line=lines[0], end_line=lines[-1],
        text=capped,
        # Only lines the excerpt really shows count. A selected line that was cut off adds nothing
        # here; its signal stays in the coverage object's `signals_dropped` (task 23.0).
        stage1_severity=max_severity(
            s.severity for s in signals if s.file_path == view.path and s.line_number in shown
        ),
        kind=kind,  # type: ignore[arg-type]
        shown_lines=shown,
    )
    if view.dense:
        excerpt.dense = True
        excerpt.physical_line, excerpt.col_start, excerpt.col_end = physical, a, b
    return excerpt


# --- phase 3: diff excerpts ---------------------------------------------------------------


def build_diff_excerpts(
    archive: ArchiveContents,
    prior: ArchiveContents | None,
    signals: list[Signal],
    settings: Settings,
    added: list[AddedLine] | None = None,
) -> list[Excerpt]:
    """At most 3 excerpts of the best-ranked added runs (Req 20.3, 20.4). None without a prior archive."""
    if prior is None:
        return []
    lines = compute_added_lines(archive, prior) if added is None else added
    excerpts: list[Excerpt] = []
    for run in rank_runs(added_runs(lines), archive)[:MAX_DIFF_EXCERPTS]:
        view = archive.view(run.path)
        if view is None or run.end_line > len(view.lines):
            continue
        shown = [view.lines[n - 1].text for n in range(run.start_line, run.end_line + 1)]
        head = DIFF_NOTE + "\n"
        if view.dense:
            shown = [clip(t, 1, DENSE_LINE_CLIP) for t in shown]
            physical, a, b = physical_columns(view, run.start_line, (1, max(1, len(view.lines[run.start_line - 1].text))))
            head += DENSE_LABEL.format(line=physical, start=a, end=b) + "\n"
        excerpt = Excerpt(
            number=0, file_path=run.path, start_line=run.start_line, end_line=run.end_line,
            text=cap_text(head + "\n".join(shown), settings.excerpt_max_chars),
            stage1_severity=severity_in_range(signals, run.path, run.start_line, run.end_line),
            kind="diff",
        )
        if view.dense:
            excerpt.dense = True
            excerpt.physical_line, excerpt.col_start, excerpt.col_end = physical, a, b
        excerpts.append(excerpt)
    return excerpts


# --- tagging ---------------------------------------------------------------------------------


def tag_ai_patterns(excerpts: Iterable[Excerpt], signals: list[Signal]) -> None:
    """Set `tagged_ai_pattern` only where the excerpt's lines hold the exact matching line (Req 7.2)."""
    lines: dict[str, set[int]] = {}
    for s in signals:
        if s.signal_type in AI_PATTERN_TYPES and s.file_path and s.line_number:
            lines.setdefault(s.file_path, set()).add(s.line_number)
    for e in excerpts:
        found = lines.get(e.file_path, set())
        e.tagged_ai_pattern = e.kind != "metadata" and any(_shows_line(e, n) for n in found)


def _shows_line(excerpt: Excerpt, line: int) -> bool:
    """True if the excerpt shows `line`. A selected-lines excerpt (manifest) shows only its `shown_lines` (A8)."""
    if excerpt.kind == "manifest" or excerpt.shown_lines:
        return line in excerpt.shown_lines
    return excerpt.start_line <= line <= excerpt.end_line


# --- admission (Req 21.2) ---------------------------------------------------------------------


class Admission:
    """Admits excerpts whole or not at all, within the excerpt budget, numbering them 1, 2, 3 ..."""

    def __init__(self, budget: int) -> None:
        self.budget = max(0, budget)
        self.used = 0
        self.admitted: list[Excerpt] = []

    def line_shown(self, path: str, line: int) -> bool:
        for e in self.admitted:
            span = shown_range(e) if e.file_path == path else None
            if span is not None and span[0] <= line <= span[1]:
                return True
        return False

    def contained(self, excerpt: Excerpt) -> bool:
        """True if an admitted excerpt of the same file shows every line of `excerpt`."""
        if excerpt.kind in ("metadata", "decoded", "manifest"):
            return False
        for e in self.admitted:
            span = shown_range(e) if e.file_path == excerpt.file_path else None
            if span is not None and span[0] <= excerpt.start_line and excerpt.end_line <= span[1]:
                return True
        return False

    def offer(self, excerpt: Excerpt) -> bool:
        """Admit `excerpt` if it is new and fits. A skipped excerpt is never cut or retried."""
        if self.contained(excerpt):
            return False
        number = len(self.admitted) + 1
        cost = excerpt_cost(excerpt, number)
        if self.used + cost > self.budget:
            return False
        excerpt.number = number
        self.admitted.append(excerpt)
        self.used += cost
        return True

    def offer_candidate(self, candidate: Candidate) -> bool:
        """Admit a candidate, then its decoded excerpts. Returns True if the candidate was admitted.

        The decoded excerpts are offered when the candidate was admitted, and also when it was not
        admitted only because an admitted excerpt (for example a diff excerpt) already shows its
        lines (audit A7): the decoded payload is new evidence that no admitted excerpt shows. They
        are not offered when the candidate itself did not fit the budget.
        """
        already_shown = self.contained(candidate.excerpt)
        admitted = self.offer(candidate.excerpt)
        if admitted or already_shown:
            for child in candidate.children:
                self.offer(child)
        return admitted


def sensitive_candidate(
    archive: ArchiveContents, item: SensitiveLine, signals: list[Signal], settings: Settings
) -> Candidate | None:
    """The window around one sensitive line, or None if the line cannot be shown."""
    view = archive.view(item.path)
    if view is None or not 1 <= item.line <= len(view.lines):
        return None
    span = window(view, [item.line])[0]
    size = max(1, len(view.lines[item.line - 1].text))
    columns = {item.line: (min(item.column, size), min(max(item.column_end, item.column), size))}
    excerpt = window_excerpt(view, span, columns, "sensitive", settings.excerpt_max_chars, None)
    excerpt.stage1_severity = severity_in_range(signals, item.path, excerpt.start_line, excerpt.end_line)
    return Candidate(excerpt, 1, decoded_excerpts(view, excerpt, settings))


# --- assembly ----------------------------------------------------------------------------------


def _annotate(candidates: list[Candidate], result: ReachabilityResult) -> None:
    for candidate in candidates:
        annotate_reachability([candidate.excerpt, *candidate.children], result)


def build_grimoire(
    archive: ArchiveContents,
    signals: list[Signal],
    settings: Settings,
    *,
    prior_archive: ArchiveContents | None = None,
) -> GulyabaniGrimoire:
    """Build the GulyabaniGrimoire for one version (Req 7, 20, 21).

    For an archive with no source files and no manifest-level fields the bundle is
    empty (Req 7.9; check `empty_evidence(archive)`) and its coverage says
    `stage1_only`, because no AI reviewer will see it.
    """
    reach = trace_reachability(archive)
    if empty_evidence(archive):
        coverage = compute_coverage(archive, signals, settings, None, reachable=reach.reachable)
        return _finish([], coverage, archive, prior_archive)

    admission = Admission(settings.evidence_bundle_max_chars - HEADER_MAX_CHARS)
    for excerpt in metadata_excerpts(signals, settings.excerpt_max_chars):
        admission.offer(excerpt)
    manifest = build_manifest_excerpt(archive, signals, settings)
    if manifest is not None:
        admission.offer(manifest)
    diff = build_diff_excerpts(archive, prior_archive, signals, settings)
    for excerpt in diff:
        annotate_reachability([excerpt], reach)
        admission.offer(excerpt)

    candidates = signal_candidates(archive, signals, settings)
    _annotate(candidates, reach)
    for candidate in sorted(candidates, key=signal_order_key):
        admission.offer_candidate(candidate)

    for item in scan(archive, signals, reach.reachable):
        if admission.line_shown(item.path, item.line):
            continue
        candidate = sensitive_candidate(archive, item, signals, settings)
        if candidate is not None:
            _annotate([candidate], reach)
            admission.offer_candidate(candidate)

    tag_ai_patterns(admission.admitted, signals)
    bundle = GulyabaniGrimoire(excerpts=admission.admitted)
    coverage = compute_coverage(archive, signals, settings, bundle, reachable=reach.reachable)
    return _finish(admission.admitted, coverage, archive, prior_archive)


def _finish(
    excerpts: list[Excerpt], coverage: Coverage, archive: ArchiveContents, prior: ArchiveContents | None
) -> GulyabaniGrimoire:
    header = build_header(coverage, new_files(archive, prior), largest_files(archive))
    bundle = GulyabaniGrimoire(excerpts=excerpts, header=header, coverage=coverage)
    bundle.total_chars = len(render_grimoire(bundle))
    return bundle
