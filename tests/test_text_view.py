"""Unit tests for text_view.py (tasks 3.8-3.12)."""

from __future__ import annotations

import time

import pytest

from gulyabani.text_view import (
    REGEX_AFTER_OPS,
    REGEX_AFTER_WORDS,
    build_view,
    is_dense,
    physical_lines,
    restore,
    to_physical,
    to_virtual,
    tokenize_line,
)


def split(s: str) -> list[str]:
    """Virtual lines of one physical line, as strings."""
    parts, start = [], 0
    for end in tokenize_line(s):
        parts.append(s[start:end])
        start = end
    assert "".join(parts) == s
    return parts


# --- 3.8 physical lines and dense test ------------------------------------

SHORT = ["a"] * 49


def test_long_line_threshold() -> None:
    assert not is_dense(["x" * 1000] + SHORT)
    assert is_dense(["x" * 1001] + SHORT)


def test_long_line_counts_only_in_first_50() -> None:
    assert is_dense(["a"] * 49 + ["x" * 1001])  # position 50
    assert not is_dense(["a"] * 50 + ["x" * 1001])  # position 51


def test_average_threshold() -> None:
    assert not is_dense(["x" * 300] * 3)
    assert is_dense(["x" * 301] * 3)


def test_empty_lines_are_ignored() -> None:
    assert is_dense(["", "", "x" * 301])
    assert not is_dense(["x" * 300, "", ""])


def test_no_non_empty_lines_is_not_dense() -> None:
    assert not is_dense([])
    assert not is_dense(["", ""])


def test_characters_not_bytes_are_counted() -> None:
    cjk = "字" * 600
    assert len(cjk.encode("utf-8")) == 1800
    assert not is_dense([cjk] + SHORT)


def test_physical_line_breaks() -> None:
    assert physical_lines("a\r\nb") == [("a", "\r\n"), ("b", "")]
    assert physical_lines("a\rb\n") == [("a\rb", "\n")]
    assert physical_lines("a\u2028b\u2029c") == [("a\u2028b\u2029c", "")]
    assert physical_lines("a\n\nb\n") == [("a", "\n"), ("", "\n"), ("b", "\n")]
    assert physical_lines("last") == [("last", "")]
    assert physical_lines("\r\n") == [("", "\r\n")]
    assert physical_lines("") == []


# --- 3.9 strings, comments, split points ----------------------------------


def test_split_after_each_split_char() -> None:
    assert split("a;b{c}d") == ["a;", "b{", "c}", "d"]


def test_no_split_inside_strings() -> None:
    assert split("x='a;b{';y") == ["x='a;b{';", "y"]
    assert split('x="a;}";y') == ['x="a;}";', "y"]


def test_escaped_quote() -> None:
    assert split('x="a\\";b";y') == ['x="a\\";b";', "y"]


def test_nested_braces() -> None:
    assert split("{{{}}}") == list("{{{}}}")


def test_for_loop_splits_at_each_semicolon() -> None:
    assert split("for(a;b;c)") == ["for(a;", "b;", "c)"]


def test_split_char_at_end_gives_no_empty_line() -> None:
    assert split("a;") == ["a;"]
    assert split(";;") == [";", ";"]
    assert tokenize_line("") == []


def test_unterminated_string_stops_splitting() -> None:
    assert split("a;'open;b;c") == ["a;", "'open;b;c"]


def test_closed_block_comment_kept_whole() -> None:
    assert split("a;/* x;y{ */b;c") == ["a;", "/* x;y{ */b;", "c"]


def test_unclosed_block_comment_stops_splitting() -> None:
    assert split("a;/* open; b;") == ["a;", "/* open; b;"]


def test_line_comment_is_not_split() -> None:
    assert split("a;// c; d;") == ["a;", "// c; d;"]


# --- 3.10 template literals -------------------------------------------------


def test_closed_template_not_split() -> None:
    assert split("a=`x;{y}`;b") == ["a=`x;{y}`;", "b"]


def test_template_expression_stops_splitting() -> None:
    assert split("a;b=`x${y};z`;c;d") == ["a;", "b=`x${y};z`;c;d"]


def test_unclosed_template_stops_splitting() -> None:
    assert split("a;`open;b") == ["a;", "`open;b"]


def test_escaped_backtick_does_not_close() -> None:
    assert split("a=`x\\`;y`;b") == ["a=`x\\`;y`;", "b"]


def test_next_physical_line_starts_in_code_state() -> None:
    text = "`" + "x;" * 600 + "\na;b"
    view = build_view("min.js", text)
    assert view.virtual
    second = [v.text for v in view.lines if v.physical_line == 2]
    assert second == ["a;", "b"]


# --- 3.11 regex versus division ---------------------------------------------


@pytest.mark.parametrize("op", sorted(REGEX_AFTER_OPS))
def test_regex_after_operator(op: str) -> None:
    parts = split(f"x{op}/;{{/;y")
    assert parts[-1] == "y"
    assert any("/;{/;" in p for p in parts)


@pytest.mark.parametrize("word", sorted(REGEX_AFTER_WORDS))
def test_regex_after_keyword(word: str) -> None:
    assert split(f"{word} /;{{/;y") == [f"{word} /;{{/;", "y"]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("a / b; c / d", ["a / b;", " c / d"]),
        ("1 / 2;x", ["1 / 2;", "x"]),
        ("a[0] / 2;x", ["a[0] / 2;", "x"]),
        ("'s' / 2;x", ["'s' / 2;", "x"]),
        ("/a/ / 2;x", None),  # line start is ambiguous: no splits at all
    ],
)
def test_division_cases(line: str, expected: list[str] | None) -> None:
    assert split(line) == (expected or [line])


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("a;f(x) / 2;y", ["a;", "f(x) / 2;y"]),
        ("a;{} / 2;y", ["a;", "{", "}", " / 2;y"]),
        ("/ 2;y", ["/ 2;y"]),
        ("a;b./ 2;y", ["a;", "b./ 2;y"]),
    ],
)
def test_ambiguous_slash_stops_splitting(line: str, expected: list[str]) -> None:
    assert split(line) == expected


def test_regex_class_with_slash_semicolon_brace() -> None:
    assert split("x=/[/;{]+/;y") == ["x=/[/;{]+/;", "y"]


def test_regex_with_flags() -> None:
    assert split("x=/a;b/gi;y") == ["x=/a;b/gi;", "y"]


def test_unterminated_regex_stops_splitting() -> None:
    assert split("a;x=/abc;d") == ["a;", "x=/abc;d"]


# --- 3.12 views, restore, mapping -------------------------------------------

DENSE_LINE = "x;" * 600  # 1,200 characters: dense


@pytest.mark.parametrize(
    "text",
    [
        DENSE_LINE + "\n" + "a;b\n",
        DENSE_LINE + "\r\n" + "a;b\r\n",
        DENSE_LINE + "\n" + "tail without break",
        DENSE_LINE,
    ],
)
def test_restore_round_trip(text: str) -> None:
    view = build_view("min.js", text)
    assert view.virtual
    assert restore(view) == text


def test_dense_json_is_dense_but_not_split() -> None:
    view = build_view("data.JSON", '{"a":"' + "x;" * 600 + '"}')
    assert view.dense and not view.virtual
    assert len(view.lines) == 1


def test_non_dense_js_is_not_split() -> None:
    view = build_view("a.js", "a;b;c\nd;e\n")
    assert not view.dense and not view.virtual
    assert [v.text for v in view.lines] == ["a;b;c", "d;e"]


def test_dense_virtual_extensions_case_insensitive() -> None:
    for ext in [".js", ".MJS", ".cjs", ".ts", ".jsx", ".TSX"]:
        assert build_view(f"f{ext}", DENSE_LINE).virtual


def test_empty_physical_line_gives_one_empty_virtual_line() -> None:
    view = build_view("min.js", DENSE_LINE + "\n\ny;")
    empty = [v for v in view.lines if v.physical_line == 2]
    assert len(empty) == 1
    assert empty[0].text == "" and empty[0].start_col == 1 and empty[0].end_col == 0
    assert restore(view) == DENSE_LINE + "\n\ny;"


def mapping_view():
    return build_view("min.js", "ab;cd;" + "e" * 1000)


def test_columns_of_virtual_lines() -> None:
    lines = mapping_view().lines
    assert [(v.start_col, v.end_col) for v in lines] == [(1, 3), (4, 6), (7, 1006)]
    assert [v.number for v in lines] == [1, 2, 3]


def test_mapping_both_ways() -> None:
    view = mapping_view()
    cases = {(1, 1): (1, 1), (1, 3): (1, 3), (1, 4): (2, 1), (1, 6): (2, 3), (1, 7): (3, 1), (1, 1006): (3, 1000)}
    for physical, virtual in cases.items():
        assert to_virtual(view, *physical) == virtual
        assert to_physical(view, *virtual) == physical


def test_positions_without_a_character_have_no_mapping() -> None:
    view = build_view("min.js", "ab;cd;" + "e" * 1000 + "\n\nz;")
    with pytest.raises(ValueError):
        to_virtual(view, 1, 1007)  # the line break
    with pytest.raises(ValueError):
        to_virtual(view, 2, 1)  # empty line
    with pytest.raises(ValueError):
        to_physical(view, 2, 4)  # past the end of virtual line 2
    with pytest.raises(ValueError):
        to_physical(view, 99, 1)


def test_non_virtual_mapping_is_identity() -> None:
    view = build_view("a.js", "short;\n")
    assert to_virtual(view, 1, 3) == (1, 3)
    assert to_physical(view, 1, 3) == (1, 3)


def test_long_line_without_split_chars_is_linear() -> None:
    text = "x" * 200_000
    started = time.perf_counter()
    view = build_view("big.js", text)
    elapsed = time.perf_counter() - started
    assert view.virtual and len(view.lines) == 1
    assert restore(view) == text
    assert elapsed < 2.0


def test_same_text_same_view() -> None:
    text = DENSE_LINE + "\n`a${b}`;c"
    assert build_view("m.js", text) == build_view("m.js", text)
