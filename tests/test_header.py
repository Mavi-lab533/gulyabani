"""Tests for the bundle header (task 12.25)."""

from __future__ import annotations

from gulyabani.constants import HEADER_MAX_CHARS
from gulyabani.court.header import build_header, coverage_line, fit_list, largest_files
from gulyabani.models import Coverage, UnreadFile
from tests.court_helpers import archive_of


def coverage(unread: list[UnreadFile] | None = None) -> Coverage:
    return Coverage(1234, 10, 7, [], unread or [], False)


def lines_of(header: str) -> list[str]:
    return header.splitlines()


def test_all_lists_short() -> None:
    header = build_header(
        coverage([UnreadFile("extension/a.node", "binary", True)]),
        [("extension/new.js", 40)],
        [("extension/big.js", 900), ("extension/a.js", 5)],
    )
    assert lines_of(header) == [
        "Coverage: sensitive lines shown 7 of 10; signals not shown 0; unread files 1; code bytes 1234",
        "Unread files: extension/a.node (binary)",
        "New files: extension/new.js (40)",
        "Largest files: extension/big.js (900), extension/a.js (5)",
    ]
    assert header.endswith("\n")


def test_empty_lists_print_none() -> None:
    header = build_header(coverage(), [], [])
    assert lines_of(header)[1:] == ["Unread files: none", "New files: none", "Largest files: none"]


def test_coverage_line_has_the_five_values() -> None:
    c = Coverage(55, 9, 4, [], [UnreadFile("p", "binary", False)], False)
    line = coverage_line(c)
    for value in ("4 of 9", "signals not shown 0", "unread files 1", "code bytes 55"):
        assert value in line


def test_26_files_give_25_and_a_more_marker() -> None:
    files = [(f"extension/f{i:02d}.js", 1000 - i) for i in range(26)]
    line = lines_of(build_header(coverage(), [], files))[3]
    assert line.count("extension/f") == 25 and line.endswith("(+1 more)")
    assert "f25.js" not in line


def test_equal_sizes_are_ordered_by_path() -> None:
    archive = archive_of({"extension/b.js": "xx", "extension/a.js": "xx"})
    ordered = [p for p, size in largest_files(archive) if size == 2]
    assert ordered == ["extension/a.js", "extension/b.js"]


def test_a_list_is_cut_to_whole_leading_items_and_fits_the_budget() -> None:
    items = [f"extension/some/long/path/file-number-{i:03d}.js (123456)" for i in range(60)]
    line = fit_list("Largest files", items, 300)
    assert len(line) <= 300 and line.endswith(" more)\n")
    shown = line.count("file-number-")
    assert shown >= 1 and f"file-number-{shown - 1:03d}.js (123456)" in line  # leading items only
    assert f"(+{60 - shown} more)" in line


def test_unread_list_is_cut_first_come() -> None:
    unread = [UnreadFile(f"extension/lib/{i:03d}-" + "n" * 40 + ".node", "binary", False) for i in range(100)]
    header = build_header(coverage(unread), [], [])
    line = lines_of(header)[1]
    assert line.startswith("Unread files: extension/lib/000-") and "(+" in line
    assert "extension/lib/099-" not in line


def test_the_header_never_exceeds_the_limit_in_a_generated_worst_case() -> None:
    names = ["字" * 90 + f"{i:04d}" for i in range(500)]
    unread = [UnreadFile(n, "undecodable", True) for n in names]
    files = [(n, 10**9 + i) for i, n in enumerate(names)]
    header = build_header(Coverage(10**12, 10**6, 10**6, [], unread, False), files, files)
    assert len(header) <= HEADER_MAX_CHARS and header.endswith("\n")
    assert len(lines_of(header)) == 4


def test_long_names_are_shortened_to_60_in_the_header() -> None:
    long_name = "extension/" + "d" * 80 + ".js"
    header = build_header(coverage(), [(long_name, 5)], [])
    assert "d" * 49 + "…" in header and long_name not in header


def test_the_header_is_deterministic() -> None:
    args = (coverage(), [("extension/n.js", 3)], [("extension/n.js", 3)])
    assert build_header(*args) == build_header(*args)
