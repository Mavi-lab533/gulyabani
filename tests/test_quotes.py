"""Task 24.2: one shared helper shortens every quote, and every cut side carries the `…` mark."""

from __future__ import annotations

from gulyabani.quotes import (
    ELLIPSIS,
    clip_first_line,
    clip_head,
    clip_window,
    is_marked_as_cut,
    strip_marks,
)


def test_a_short_text_is_returned_unchanged() -> None:
    assert clip_head("abc", 10) == "abc"
    assert clip_window("abc", 1, 2, 10).quote == "abc"


def test_clip_head_ends_with_the_mark_and_respects_the_limit() -> None:
    out = clip_head("a" * 300, 200)
    assert len(out) == 200 and out.endswith(ELLIPSIS)


def test_clip_first_line_marks_extra_lines() -> None:
    assert clip_first_line("one\ntwo") == "one" + ELLIPSIS
    assert clip_first_line("one") == "one"


def test_a_window_deep_in_a_long_line_is_marked_on_both_sides_and_holds_the_match() -> None:
    line = "x" * 50_000 + "NEEDLE_MATCH" + "y" * 50_000
    clipped = clip_window(line, 50_000, 50_012, 160)
    assert clipped.quote.startswith(ELLIPSIS) and clipped.quote.endswith(ELLIPSIS)
    assert "NEEDLE_MATCH" in clipped.quote and len(clipped.quote) <= 160
    assert is_marked_as_cut(clipped.quote, line)


def test_a_match_near_the_end_is_marked_only_at_the_start() -> None:
    line = "x" * 1000 + "NEEDLE"
    quote = clip_window(line, 1000, 1006, 160).quote
    assert quote.startswith(ELLIPSIS) and not quote.endswith(ELLIPSIS) and quote.endswith("NEEDLE")


def test_a_match_at_the_start_is_marked_only_at_the_end() -> None:
    quote = clip_window("NEEDLE" + "y" * 1000, 0, 6, 160).quote
    assert quote.endswith(ELLIPSIS) and not quote.startswith(ELLIPSIS)


def test_an_unmarked_cut_is_detected() -> None:
    assert not is_marked_as_cut("abc", "xxabcxx")
    assert is_marked_as_cut(ELLIPSIS + "abc" + ELLIPSIS, "xxabcxx")


def test_an_empty_quote_is_never_marked_as_properly_cut() -> None:
    assert not is_marked_as_cut("", "abc")
    assert not is_marked_as_cut(ELLIPSIS, "abc")


def test_a_real_trailing_ascii_ellipsis_is_not_treated_as_a_mark() -> None:
    assert strip_marks("wait...") == "wait..."
    assert not is_marked_as_cut("wait", "wait...")


def test_a_trimmed_first_line_is_still_an_exact_piece_of_the_line() -> None:
    line = "        cp.exec(cmd);"
    assert clip_first_line(line) in line


def test_strip_marks_removes_one_mark_on_each_side() -> None:
    assert strip_marks(ELLIPSIS + "abc" + ELLIPSIS) == "abc"
