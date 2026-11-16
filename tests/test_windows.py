"""Tests for context windows, clipping, fitting and the excerpt cap (tasks 12.2, 12.3, 12.14, 12.15)."""

from __future__ import annotations

from gulyabani.court.windows import (
    TRUNCATION_MARKER,
    cap_text,
    clip,
    fit_window,
    render_window,
    shown_range,
    window,
    window_excerpt,
)
from gulyabani.models import Excerpt
from tests.court_helpers import archive_of, numbered

LIMIT = 800


def view_of(path: str, text: str):  # type: ignore[no-untyped-def]
    return archive_of({path: text}).view(path)


def spans(view, hits):  # type: ignore[no-untyped-def]
    return [(w.start, w.end, w.hit_lines) for w in window(view, hits)]


# --- ordinary entries (12.2) --------------------------------------------------------------


def test_single_hit_takes_ten_lines_each_side() -> None:
    view = view_of("extension/a.js", numbered(100))
    assert spans(view, [50]) == [(40, 60, (50,))]


def test_hits_twenty_lines_apart_merge_and_twenty_one_do_not() -> None:
    view = view_of("extension/a.js", numbered(100))
    assert spans(view, [10, 30]) == [(1, 40, (10, 30))]
    assert spans(view, [10, 31]) == [(1, 20, (10,)), (21, 41, (31,))]


def test_hit_near_file_start_and_end_is_clamped() -> None:
    view = view_of("extension/a.js", numbered(100))
    assert spans(view, [3]) == [(1, 13, (3,))]
    assert spans(view, [100]) == [(90, 100, (100,))]


def test_hits_outside_the_view_are_ignored() -> None:
    view = view_of("extension/a.js", numbered(5))
    assert spans(view, [0, 6, 99]) == []


def test_window_text_is_the_original_lines() -> None:
    view = view_of("extension/a.js", numbered(30))
    hits = {15: (1, 6)}
    span = window(view, [15])[0]
    excerpt = window_excerpt(view, span, hits, "code", LIMIT, "medium")
    assert (excerpt.start_line, excerpt.end_line) == (5, 25)
    assert excerpt.text.split("\n") == [f"line{i}" for i in range(5, 26)]
    assert excerpt.dense is False and excerpt.stage1_severity == "medium"


# --- the 800-character cap (12.3) -----------------------------------------------------------


def test_text_of_exactly_800_is_unchanged() -> None:
    assert cap_text("x" * 800, LIMIT) == "x" * 800


def test_text_of_801_is_cut_and_marked_within_the_cap() -> None:
    result = cap_text("x" * 801, LIMIT)
    assert len(result) == 800
    assert result.endswith(TRUNCATION_MARKER)
    assert result.startswith("x" * (800 - len(TRUNCATION_MARKER)))


# --- dense entries (12.14) --------------------------------------------------------------------

LONG = 1200


def dense_json(lines: int, width: int = LONG) -> str:
    return "\n".join(f"{i:04d}" + "x" * (width - 4) for i in range(1, lines + 1))


def test_clip_marks_both_ends() -> None:
    line = "a" * 6000
    assert clip(line, 1) == "a" * 240 + "…"
    assert clip(line, 5000) == "…" + "a" * 240 + "…"
    assert clip("short", 1) == "short"
    assert clip("a" * 240, 1) == "a" * 240


def test_hit_at_column_5000_is_visible_with_both_marks() -> None:
    text = '{"k": "' + "x" * 5000 + "HIT" + "y" * 1000 + '"}'
    view = view_of("extension/a.json", text)
    assert view.dense and not view.virtual
    column = text.index("HIT") + 1
    span = window(view, [1])[0]
    excerpt = window_excerpt(view, span, {1: (column, column + 2)}, "code", LIMIT, None)
    label, body = excerpt.text.split("\n")
    assert label == f"[dense file] physical line 1, columns {column}-{column + 2}"
    assert body.startswith("…HIT") and body.endswith("…")
    assert excerpt.dense and excerpt.physical_line == 1
    assert (excerpt.col_start, excerpt.col_end) == (column, column + 2)


def test_hit_in_the_first_240_characters_has_no_leading_mark() -> None:
    view = view_of("extension/a.json", dense_json(1))
    excerpt = window_excerpt(view, window(view, [1])[0], {1: (1, 4)}, "code", LIMIT, None)
    body = excerpt.text.split("\n")[1]
    assert body.startswith("0001") and not body.startswith("…") and body.endswith("…")


def test_context_lines_are_clipped_from_column_one() -> None:
    view = view_of("extension/a.json", dense_json(13))
    excerpt = window_excerpt(view, window(view, [7])[0], {7: (500, 510)}, "code", 5000, None)
    lines = excerpt.text.split("\n")[1:]
    assert (excerpt.start_line, excerpt.end_line) == (2, 12)  # 5 lines on each side
    assert lines[0] == "0002" + "x" * 236 + "…"
    assert lines[5].startswith("…x") and lines[5].endswith("…")  # the hit line starts at its hit


def test_dense_windows_stop_at_file_start_and_end() -> None:
    view = view_of("extension/a.json", dense_json(13))
    assert spans(view, [2]) == [(1, 7, (2,))]
    assert spans(view, [12]) == [(7, 13, (12,))]


def test_dense_windows_merge_when_they_overlap_or_touch() -> None:
    view = view_of("extension/a.json", dense_json(40))
    assert spans(view, [10, 21]) == [(5, 26, (10, 21))]  # windows 5-15 and 16-26 touch
    assert len(spans(view, [10, 22])) == 2


def test_two_hits_in_one_line_use_the_first() -> None:
    view = view_of("extension/a.json", dense_json(3))
    hits = {2: (30, 40)}
    excerpt = window_excerpt(view, window(view, [2])[0], hits, "code", 5000, None)
    assert excerpt.col_start == 30


def test_dense_js_uses_virtual_lines() -> None:
    text = "".join(f"var v{i}=1;" for i in range(300))  # one physical line of 2,700 characters
    view = view_of("extension/a.js", text)
    assert view.dense and view.virtual and len(view.lines) == 300
    span = window(view, [50])[0]
    assert (span.start, span.end) == (45, 55)
    excerpt = window_excerpt(view, span, {50: (1, 6)}, "code", 5000, None)
    assert excerpt.text.startswith("[dense file] physical line 1, columns ")
    assert (excerpt.start_line, excerpt.end_line) == (45, 55)


def test_ordinary_file_keeps_ten_lines_and_no_label() -> None:
    view = view_of("extension/a.js", numbered(40))
    excerpt = window_excerpt(view, window(view, [20])[0], {20: (1, 6)}, "code", LIMIT, None)
    assert not excerpt.text.startswith("[dense file]") and excerpt.dense is False


# --- fitting (12.15) ---------------------------------------------------------------------------


def wide(count: int, width: int = 100) -> str:
    return "\n".join(f"{i:03d}" + "y" * (width - 3) for i in range(1, count + 1))


def test_window_that_fits_is_unchanged() -> None:
    view = view_of("extension/a.js", numbered(30))
    assert fit_window(view, 5, 25, {15: (1, 6)}, LIMIT) == (5, 25)


def test_equal_sides_remove_the_earlier_side_first() -> None:
    view = view_of("extension/a.js", wide(30))
    assert fit_window(view, 5, 25, {15: (1, 6)}, LIMIT) == (12, 18)


def test_the_larger_side_is_removed_first() -> None:
    view = view_of("extension/a.js", wide(30))
    assert fit_window(view, 1, 13, {3: (1, 6)}, LIMIT) == (1, 7)


def test_hit_stays_visible_after_fitting() -> None:
    view = view_of("extension/a.js", wide(30))
    excerpt = window_excerpt(view, window(view, [15])[0], {15: (1, 6)}, "code", LIMIT, None)
    assert "015yyy" in excerpt.text and len(excerpt.text) <= LIMIT
    assert excerpt.start_line <= 15 <= excerpt.end_line


def test_only_hit_lines_remain_and_are_then_truncated() -> None:
    lines = ["a"] * 30
    lines[14] = "z" * 900  # long, but the file is not dense
    view = view_of("extension/a.js", "\n".join(lines))
    assert not view.dense
    excerpt = window_excerpt(view, window(view, [15])[0], {15: (1, 6)}, "code", LIMIT, None)
    assert (excerpt.start_line, excerpt.end_line) == (15, 15)
    assert len(excerpt.text) == LIMIT and excerpt.text.endswith(TRUNCATION_MARKER)
    assert shown_range(excerpt) is None  # the one line is cut


def test_shown_range_excludes_the_line_cut_by_truncation() -> None:
    view = view_of("extension/a.js", "\n".join(f"{i}" * 200 for i in range(1, 6)))
    hits = {1: (1, 3), 5: (1, 3)}
    excerpt = window_excerpt(view, window(view, [1, 5])[0], hits, "code", LIMIT, None)
    assert (excerpt.start_line, excerpt.end_line) == (1, 5)
    assert shown_range(excerpt) == (1, 3)


def test_shown_range_of_a_whole_excerpt_and_of_other_kinds() -> None:
    whole = Excerpt(1, "extension/a.js", 5, 7, "a\nb\nc")
    assert shown_range(whole) == (5, 7)
    dense = Excerpt(1, "extension/a.js", 5, 6, "[dense file] physical line 1, columns 1-2\na\nb", dense=True)
    assert shown_range(dense) == (5, 6)
    diff = Excerpt(1, "extension/a.js", 5, 6, "added in this version\na\nb", kind="diff")
    assert shown_range(diff) == (5, 6)
    for kind in ("metadata", "manifest", "decoded"):
        assert shown_range(Excerpt(1, "x", 1, 1, "t", kind=kind)) is None  # type: ignore[arg-type]
