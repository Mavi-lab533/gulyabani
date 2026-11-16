"""Tests for added runs, run ranking and new files (tasks 12.16 and 12.17, helpers)."""

from __future__ import annotations

from gulyabani.version_diff import AddedLine, added_runs, new_files, rank_runs, run_categories
from tests.court_helpers import archive_of

A = "extension/a.js"
B = "extension/b.js"
README = "extension/README.md"
PKG = "extension/package.json"


def lines(path: str, *items: tuple[int, str]) -> list[AddedLine]:
    return [AddedLine(path, number, text) for number, text in items]


def archive_with(*paths: str):  # type: ignore[no-untyped-def]
    return archive_of({p: "x" for p in paths if p != PKG})


def test_runs_split_at_a_gap_and_at_a_file_change() -> None:
    added = lines(A, (1, "a"), (2, "b"), (4, "c")) + lines(B, (5, "d"), (6, "e"))
    runs = added_runs(added)
    assert [(r.path, r.start_line, r.end_line) for r in runs] == [(A, 1, 2), (A, 4, 4), (B, 5, 6)]


def test_runs_are_built_from_unsorted_input() -> None:
    runs = added_runs(lines(A, (3, "c"), (1, "a"), (2, "b")))
    assert len(runs) == 1 and [x.line_number for x in runs[0].lines] == [1, 2, 3]


def test_a_category_counts_once_however_many_lines_match() -> None:
    run = added_runs(lines(A, (1, "fetch(a)"), (2, "fetch(b)"), (3, "new WebSocket(c)")))[0]
    assert run_categories(run) == {"network"}


def test_ordering_by_score() -> None:
    risky = lines(A, (1, 'fetch("http://x.invalid"); exec("ls");'))
    mild = lines(B, (1, "console.log(1);"))
    ranked = rank_runs(added_runs(mild + risky), archive_with(A, B))
    assert [r.path for r in ranked] == [A, B]


def test_equal_score_is_ordered_by_shorter_length() -> None:
    long_run = lines(A, (1, "fetch(a)" + " " * 50))
    short_run = lines(B, (1, "fetch(b)"))
    ranked = rank_runs(added_runs(long_run + short_run), archive_with(A, B))
    assert [r.path for r in ranked] == [B, A]


def test_equal_score_and_length_is_ordered_by_path_then_start_line() -> None:
    added = lines(B, (1, "fetch(x)")) + lines(A, (9, "fetch(x)")) + lines(A, (2, "fetch(x)"))
    ranked = rank_runs(added_runs(added), archive_with(A, B))
    assert [(r.path, r.start_line) for r in ranked] == [(A, 2), (A, 9), (B, 1)]


def test_a_run_without_keywords_ranks_last_but_stays_eligible() -> None:
    ranked = rank_runs(added_runs(lines(A, (1, "let a = 1;")) + lines(B, (1, "fetch(a)"))), archive_with(A, B))
    assert [r.path for r in ranked] == [B, A]


def test_runs_in_readme_and_manifest_are_not_eligible() -> None:
    added = lines(README, (1, "fetch(x)")) + lines(PKG, (1, "fetch(x)")) + lines(A, (1, "x"))
    ranked = rank_runs(added_runs(added), archive_of({A: "x", README: "x"}))
    assert [r.path for r in ranked] == [A]


def test_ranking_is_identical_on_repeated_calls() -> None:
    added = lines(A, (1, "fetch(x)"), (5, "exec(y)")) + lines(B, (2, "eval(z)"))
    archive = archive_with(A, B)
    assert rank_runs(added_runs(added), archive) == rank_runs(added_runs(added), archive)


def test_custom_categories_replace_the_defaults() -> None:
    run = added_runs(lines(A, (1, "zzz")))[0]
    assert run_categories(run, {"mine": ("zzz",)}) == {"mine"}
    assert run_categories(run) == set()


# --- new files ---------------------------------------------------------------------------------


def test_new_files_sorted_by_size_then_path() -> None:
    prior = archive_of({"extension/old.js": "1"})
    target = archive_of(
        {"extension/old.js": "1", "extension/b.js": "bb", "extension/a.js": "aa", "extension/big.bin": b"x" * 100}
    )
    assert new_files(target, prior) == [("extension/big.bin", 100), ("extension/a.js", 2), ("extension/b.js", 2)]


def test_no_prior_archive_means_no_new_files() -> None:
    assert new_files(archive_of({"extension/a.js": "1"}), None) == []


def test_new_file_size_is_the_original_byte_size() -> None:
    target = archive_of({"extension/u.js": "é字"})
    assert dict(new_files(target, archive_of()))["extension/u.js"] == len("é字".encode())
