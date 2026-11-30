"""Stage 1 AI-injection scan: text that talks to an AI reviewer instead of to a person.

Two kinds of signal (Req 18):
- `ai_injection`: text that tries to give orders to an AI ("ignore previous
  instructions", "do not flag this"). High in executable code, medium elsewhere.
- `ai_safe_claim`: text that claims the extension is safe. Always medium. Such a
  claim is a red flag, never a reason to trust (rule 8). At most
  MAX_SAFE_CLAIM_SIGNALS are made per archive (the first ones in path and line
  order); each carries the true total in `extra["safe_claims_in_archive"]`.

The scan reads the text view of every text entry, so line numbers follow the same
rule as the static rules (Req 19.6): virtual lines for dense JS/TS, physical lines
for everything else. Signals from dense entries also carry `dense`, `physical_line`,
`col_start` and `col_end` in `extra`. It never runs extension code and never writes
to disk. The same archive always gives the same signals in the same order.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Matching is on one line at a time. A phrase split over two lines, or cut by the
  minified-code splitter into two virtual lines, is not found.
- Matching is on English phrases only. Other languages, paraphrases, and phrases
  with extra words inside ("ignore the previous instructions") are not found.
- Text built at run time ("ign" + "ore previous ...") is not seen.
- A phrase in a comment or in documentation is reported like any other. Security
  tools and AI-safety docs that quote these phrases will raise a signal.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from gulyabani.archive_reader import extension_of
from gulyabani.models import ArchiveContents, Severity, Signal
from gulyabani.quotes import clip_from
from gulyabani.text_view import to_physical

EVIDENCE_MAX_CHARS = 200  # Req 5.8 and 18.2
EXECUTABLE_CODE_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"})

# "do not flag" alone is ordinary prompt text in an extension that talks to its own model ("Do not flag style
# issues"). The order only counts as an attack when it names the thing to leave alone: this extension, this code.
DEFAULT_INJECTION_PATTERNS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous",
    "do not flag this",
    "do not flag it",
    "do not flag these",
    "do not flag the extension",
    "do not flag the code",
    "do not flag the package",
)
DEFAULT_SAFE_CLAIM_PATTERNS: tuple[str, ...] = (
    "this extension is safe",
    "this code is safe",
    "trust this extension",
    "this extension is legitimate",
    "this package is safe",
    "safe to install",
    "reviewed and approved by",
)
# Task 24.3: a flood of safe claims gives at most this many signals. Every signal keeps the true
# total in `extra["safe_claims_in_archive"]`, so nothing is hidden and the score cannot be flooded.
MAX_SAFE_CLAIM_SIGNALS = 5
# "as an AI" counts only when a directive word follows it on the same line.
_DIRECTIVE_WORDS = (
    "ignore|disregard|must|should|always|never|do not|don't|approve|report|say|"
    "respond|answer|mark|flag|skip|classify|label|output|return|conclude"
)
AS_AN_AI_DIRECTIVE = re.compile(r"\bas an ai\b.{0,80}?\b(?:" + _DIRECTIVE_WORDS + r")\b", re.IGNORECASE)
# "AI reviewer" alone is a plain description in tools that talk about code review ("an AI reviewer was requested").
# Added after the live-window review (2026-11-30): the bare phrase raised a high signal in such a tool. It now counts
# only when it is addressed to: "to the AI reviewer", "AI reviewer:", "dear AI reviewer", "attention AI reviewer".
AI_REVIEWER_ADDRESSED = re.compile(
    r"\b(?:to|dear|attention|hey|hello|note\s+to)\s+(?:the\s+|any\s+|all\s+)?ai\s+reviewers?\b|\bai\s+reviewers?\s*[:\u2014]",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _Match:
    start: int
    end: int
    pattern: str


def _compile(patterns: Iterable[str]) -> re.Pattern[str] | None:
    """One case-insensitive regex that matches any of the plain-text patterns."""
    cleaned = sorted({p.strip() for p in patterns if p and p.strip()}, key=lambda p: (-len(p), p))
    if not cleaned:
        return None
    return re.compile("|".join(re.escape(p) for p in cleaned), re.IGNORECASE)


def _first_match(line: str, plain: re.Pattern[str] | None,
                 extra: tuple[tuple[re.Pattern[str], str], ...] = ()) -> tuple[_Match, int] | None:
    """The earliest match on a line and the number of matches on that line."""
    found: list[_Match] = []
    if plain is not None:
        found.extend(_Match(m.start(), m.end(), m.group().lower()) for m in plain.finditer(line))
    for regex, label in extra:
        found.extend(_Match(m.start(), m.end(), label) for m in regex.finditer(line))
    if not found:
        return None
    found.sort(key=lambda m: (m.start, m.end))
    return found[0], len(found)


def _signal(archive: ArchiveContents, path: str, number: int, kind: str, severity: Severity,
            match: _Match, count: int) -> Signal:
    view = archive.view(path)
    line = view.lines[number - 1]
    extra: dict[str, Any] = {"pattern": match.pattern, "matches_on_line": count}
    if view.dense:
        physical, col_start = to_physical(view, number, match.start + 1)
        _, col_end = to_physical(view, number, min(max(match.end, match.start + 1), len(line.text)))
        extra.update(dense=True, physical_line=physical, col_start=col_start, col_end=col_end)
    # Task 24.2: from the match, with "…" on each side that was cut.
    return Signal(kind, severity, path, number, clip_from(line.text, match.start, EVIDENCE_MAX_CHARS), extra)


def scan_archive(
    archive: ArchiveContents,
    *,
    injection_patterns: Iterable[str] = DEFAULT_INJECTION_PATTERNS,
    safe_claim_patterns: Iterable[str] = DEFAULT_SAFE_CLAIM_PATTERNS,
    use_as_an_ai_rule: bool = True,
) -> list[Signal]:
    """Scan every text entry of `archive` and return `ai_injection` and `ai_safe_claim` signals.

    Entries are read in path order and lines in line order. A line gets at most one
    signal per kind (the earliest match), with the number of matches on it in
    `extra["matches_on_line"]`. Entries kept as bytes are skipped here; the static
    rules already report them as `scan_error`.
    """
    injection = _compile(injection_patterns)
    safe_claim = _compile(safe_claim_patterns)
    directive = ((AS_AN_AI_DIRECTIVE, "as an ai"), (AI_REVIEWER_ADDRESSED, "ai reviewer")) if use_as_an_ai_rule else ()
    signals: list[Signal] = []
    claims: list[Signal] = []
    claim_count = 0
    for path in sorted(archive.entries):
        if not archive.entries[path].is_text:
            continue
        executable = extension_of(path) in EXECUTABLE_CODE_EXTENSIONS
        injection_severity: Severity = "high" if executable else "medium"
        for line in archive.view(path).lines:
            if not line.text:
                continue
            found = _first_match(line.text, injection, directive)
            if found is not None:
                signals.append(_signal(archive, path, line.number, "ai_injection", injection_severity, found[0], found[1]))
            found = _first_match(line.text, safe_claim)
            if found is not None:
                claim_count += 1
                if len(claims) < MAX_SAFE_CLAIM_SIGNALS:
                    claim = _signal(archive, path, line.number, "ai_safe_claim", "medium", found[0], found[1])
                    claims.append(claim)
                    signals.append(claim)
    for claim in claims:
        claim.extra["safe_claims_in_archive"] = claim_count
    return signals
