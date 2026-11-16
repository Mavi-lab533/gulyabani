"""Context windows around hit lines, with dense-file clipping and size fitting.

Requirements 7.8, 19.7, 21.2. Everything here works on the read-only text view and
never changes the archive.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Hits that are far apart but chained by the merge rule can produce one very long
  window. Its text is cut at the excerpt cap, so the later hits are not shown.
  Coverage reports such signals as not shown.
- A line that is cut by the excerpt cap counts as not shown, even when only its last
  few characters were lost.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from gulyabani.constants import DENSE_LINE_CLIP, DENSE_WINDOW_LINES
from gulyabani.models import Excerpt, ExcerptKind, Severity
from gulyabani.text_view import TextView

TRUNCATION_MARKER = "[…truncated]"
ELLIPSIS = "…"
NORMAL_CONTEXT_LINES = 10  # Req 7.2
NORMAL_MERGE_DISTANCE = 20  # Req 7.2: hits at most this far apart share a window
DENSE_MERGE_DISTANCE = 2 * DENSE_WINDOW_LINES + 1  # windows overlap or touch
DENSE_LABEL = "[dense file] physical line {line}, columns {start}-{end}"
DIFF_NOTE = "added in this version"

# A hit inside one line: first and last column (1-based, inclusive, in the view line).
Columns = tuple[int, int]


@dataclass(frozen=True)
class WindowSpan:
    start: int
    end: int
    hit_lines: tuple[int, ...]


def clip(line: str, start_col: int, limit: int = DENSE_LINE_CLIP) -> str:
    """At most `limit` characters of `line` from `start_col` (1-based), with `…` marks.

    A leading `…` is added when the text starts after column 1 and a trailing `…`
    when more characters follow the clipped part (Req 19.7).
    """
    begin = max(start_col, 1) - 1
    text = line[begin : begin + limit]
    if start_col > 1:
        text = ELLIPSIS + text
    if begin + limit < len(line):
        text += ELLIPSIS
    return text


def window(view: TextView, hit_lines: Iterable[int]) -> list[WindowSpan]:
    """Windows around hit lines, in order.

    Ordinary entries use 10 lines on each side and merge hits at most 20 lines apart.
    Dense entries use 5 lines on each side and merge windows that overlap or touch.
    Hit numbers outside the view are ignored.
    """
    hits = sorted({n for n in hit_lines if 1 <= n <= len(view.lines)})
    if not hits:
        return []
    context, distance = (
        (DENSE_WINDOW_LINES, DENSE_MERGE_DISTANCE) if view.dense else (NORMAL_CONTEXT_LINES, NORMAL_MERGE_DISTANCE)
    )
    groups: list[list[int]] = [[hits[0]]]
    for number in hits[1:]:
        if number - groups[-1][-1] <= distance:
            groups[-1].append(number)
        else:
            groups.append([number])
    total = len(view.lines)
    return [WindowSpan(max(1, g[0] - context), min(total, g[-1] + context), tuple(g)) for g in groups]


def cap_text(text: str, limit: int) -> str:
    """Keep `text` within `limit` characters; a longer text is cut and ends with the marker."""
    if len(text) <= limit:
        return text
    keep = max(0, limit - len(TRUNCATION_MARKER))
    return text[:keep] + TRUNCATION_MARKER


def first_hit(hits: dict[int, Columns]) -> tuple[int, Columns]:
    """The first hit: lowest line, then lowest column."""
    line = min(hits)
    return line, hits[line]


def physical_columns(view: TextView, line: int, columns: Columns) -> tuple[int, int, int]:
    """(physical line, physical first column, physical last column) of a hit in a view line."""
    item = view.lines[line - 1]
    return item.physical_line, item.start_col + columns[0] - 1, item.start_col + columns[1] - 1


def _line_text(view: TextView, number: int, hits: dict[int, Columns]) -> str:
    text = view.lines[number - 1].text
    if not view.dense:
        return text
    return clip(text, hits[number][0] if number in hits else 1)


def render_window(view: TextView, start: int, end: int, hits: dict[int, Columns]) -> str:
    """The excerpt text for lines `start`..`end` (before the 800-character cap)."""
    body = "\n".join(_line_text(view, n, hits) for n in range(start, end + 1))
    if not view.dense:
        return body
    line, columns = first_hit(hits)
    physical, a, b = physical_columns(view, line, columns)
    return DENSE_LABEL.format(line=physical, start=a, end=b) + "\n" + body


def fit_window(view: TextView, start: int, end: int, hits: dict[int, Columns], limit: int) -> tuple[int, int]:
    """Remove context lines until the text fits `limit` or only the hit lines remain (Req 21.2).

    Lines are removed one at a time from the side that still has more context
    lines, and from the earlier side when both have the same number.
    """
    first, last = min(hits), max(hits)
    while len(render_window(view, start, end, hits)) > limit and (start < first or end > last):
        before, after = first - start, end - last
        if before >= after:
            start += 1
        else:
            end -= 1
    return start, end


def window_excerpt(
    view: TextView,
    span: WindowSpan,
    hits: dict[int, Columns],
    kind: ExcerptKind,
    limit: int,
    severity: Severity | None,
) -> Excerpt:
    """Build the excerpt (number 0) for one window: fit it, then apply the cap."""
    start, end = fit_window(view, span.start, span.end, hits, limit)
    text = cap_text(render_window(view, start, end, hits), limit)
    excerpt = Excerpt(
        number=0, file_path=view.path, start_line=start, end_line=end, text=text,
        stage1_severity=severity, kind=kind,
    )
    if view.dense:
        line, columns = first_hit(hits)
        excerpt.dense = True
        excerpt.physical_line, excerpt.col_start, excerpt.col_end = physical_columns(view, line, columns)
    return excerpt


def shown_range(excerpt: Excerpt) -> tuple[int, int] | None:
    """Lines whose whole text is inside the excerpt text, or None.

    Only source-line excerpts (code, sensitive, diff) have a shown range. The last
    line of a cut text counts as not shown. Used for admission (Req 21.2) and
    coverage (Req 21.4).
    """
    if excerpt.kind not in ("code", "sensitive", "diff"):
        return None
    text = excerpt.text
    cut = text.endswith(TRUNCATION_MARKER)
    if cut:
        text = text[: -len(TRUNCATION_MARKER)]
    lines = text.split("\n")
    lines = lines[(1 if excerpt.kind == "diff" else 0) + (1 if excerpt.dense else 0) :]
    if cut:
        lines = lines[:-1]
    if not lines:
        return None
    return excerpt.start_line, excerpt.start_line + len(lines) - 1
