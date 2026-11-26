"""The floor rule shared by both gates: an AI answer may raise a result, never lower it.

Pure helpers, no I/O, no AI. Used by the Contract Gate court and by tests of the Extension Gate.

- `never_lower` compares two lists of findings. A finding is matched by its place and its technical
  name (file, start line, technical), not by its position in the list.
- `verdict_never_lower` compares two verdict words with the Judge's rank.
- `restore_missing` returns the findings of the floor that are missing or lowered in a result, so a
  failed guard can be repaired by adding them back instead of raising an error.
"""

from __future__ import annotations

from collections.abc import Sequence

from gulyabani.models import Finding

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
VERDICT_RANK = {"unscanned": -1, "clean": 0, "suspicious": 1, "malicious": 2}

FindingKey = tuple[str, int, str | None]


def finding_key(finding: Finding) -> FindingKey:
    return (finding.file_path, finding.start_line, finding.technical)


def _rank(finding: Finding) -> int:
    return SEVERITY_RANK[finding.severity or "low"]


def _best_by_key(findings: Sequence[Finding]) -> dict[FindingKey, int]:
    best: dict[FindingKey, int] = {}
    for f in findings:
        key = finding_key(f)
        best[key] = max(best.get(key, -1), _rank(f))
    return best


def missing_or_lowered(before: Sequence[Finding], after: Sequence[Finding]) -> list[Finding]:
    """Findings of `before` that are absent from `after`, or present with a lower severity."""
    kept = _best_by_key(after)
    return [f for f in before if kept.get(finding_key(f), -1) < _rank(f)]


def never_lower(before: Sequence[Finding], after: Sequence[Finding]) -> bool:
    """True when every finding in `before` is still in `after`, at the same place and name, with equal or higher severity."""
    return not missing_or_lowered(before, after)


def restore_missing(before: Sequence[Finding], after: Sequence[Finding]) -> list[Finding]:
    """`after` plus the floor findings that were missing or lowered. Never raises."""
    return [*after, *missing_or_lowered(before, after)]


def verdict_never_lower(before: str, after: str) -> bool:
    """True when the verdict word `after` ranks at least as high as `before` (unscanned < clean < suspicious < malicious)."""
    return VERDICT_RANK[after] >= VERDICT_RANK[before]
