"""Tests for version_diff.py (tasks 7.5, 7.7). Synthetic archives only, no network."""

from __future__ import annotations

import base64
import json

import pytest

from gulyabani.archive_reader import read_archive
from gulyabani.config import Settings
from gulyabani.models import ArchiveContents, ArchiveEntry, Fingerprint
from gulyabani.version_diff import (
    AddedLine,
    activation_events_span,
    compute_added_lines,
    line_key,
    locate_class_lines,
    url_allowlist,
    wildcard_event_lines,
)
from tests.conftest import make_vsix

MANIFEST = "extension/package.json"
SETTINGS = Settings()


def archive(files: dict[str, str | bytes], manifest: str | dict | None = None) -> ArchiveContents:
    text = manifest if isinstance(manifest, str) else json.dumps(manifest or {"name": "tool"}, indent=2)
    all_files: dict[str, str | bytes] = {MANIFEST: text}
    all_files.update(files)
    return read_archive(make_vsix(all_files))


def added(target: ArchiveContents, prior: ArchiveContents | None) -> list[tuple[str, int]]:
    return [(a.path, a.line_number) for a in compute_added_lines(target, prior)]


# --- 7.5 line keys and added lines --------------------------------------------------


def test_line_key_removes_only_space_tab_and_carriage_return() -> None:
    assert line_key(" a\tb\r c ") == "abc"
    assert line_key("a\u00a0b") == "a\u00a0b"  # a no-break space is not removed
    assert line_key(" \t\r") == ""


def test_identical_archives_add_nothing() -> None:
    a = archive({"extension/a.js": "one\ntwo\n"})
    assert compute_added_lines(a, a) == []


def test_no_prior_archive_gives_nothing() -> None:
    assert compute_added_lines(archive({"extension/a.js": "one\n"}), None) == []


def test_new_line_is_added_with_its_text_and_number() -> None:
    prior = archive({"extension/a.js": "one\ntwo\n"})
    target = archive({"extension/a.js": "one\nnew line\ntwo\n"})
    assert compute_added_lines(target, prior) == [AddedLine("extension/a.js", 2, "new line")]


def test_line_moved_inside_a_file_is_not_added() -> None:
    prior = archive({"extension/a.js": "one\ntwo\nthree\n"})
    assert added(archive({"extension/a.js": "three\none\ntwo\n"}), prior) == []


def test_line_moved_to_another_file_is_not_added() -> None:
    prior = archive({"extension/a.js": "one\ntwo\n", "extension/b.js": "x\n"})
    target = archive({"extension/a.js": "one\n", "extension/b.js": "x\ntwo\n"})
    assert added(target, prior) == []


def test_renamed_file_is_not_added() -> None:
    prior = archive({"extension/old.js": "one\ntwo\n"})
    assert added(archive({"extension/new.js": "one\ntwo\n"}), prior) == []


def test_whitespace_only_change_is_not_added() -> None:
    prior = archive({"extension/a.js": "a = 1;\n"})
    assert added(archive({"extension/a.js": "\ta  =\t1 ;\r\n"}), prior) == []


def test_duplicate_lines_first_occurrences_are_added() -> None:
    prior = archive({"extension/a.js": "dup\n"})
    target = archive({"extension/a.js": "dup\nx\ndup\ndup\n", "extension/b.js": "dup\n"})
    # T = 4 (three in a.js, one in b.js), P = 1: the first three occurrences in path, line order,
    # plus the genuinely new line "x" at a.js:2.
    assert added(target, prior) == [
        ("extension/a.js", 1),
        ("extension/a.js", 2),
        ("extension/a.js", 3),
        ("extension/a.js", 4),
    ]


def test_duplicate_count_exactly() -> None:
    prior = archive({"extension/a.js": "dup\n"})
    target = archive({"extension/a.js": "dup\ndup\ndup\n"})
    assert added(target, prior) == [("extension/a.js", 1), ("extension/a.js", 2)]


def test_duplicates_are_taken_in_path_then_line_order() -> None:
    prior = archive({"extension/z.js": "dup\n"})
    target = archive({"extension/b.js": "dup\n", "extension/a.js": "dup\n", "extension/z.js": "dup\n"})
    assert added(target, prior) == [("extension/a.js", 1), ("extension/b.js", 1)]


def test_new_file_contributes_only_lines_not_already_in_prior() -> None:
    prior = archive({"extension/a.js": "shared\n"})
    target = archive({"extension/new.js": "shared\nfresh\n"})  # a.js was renamed to new.js
    assert added(target, prior) == [("extension/new.js", 2)]


def test_copied_line_reports_the_first_occurrence_by_path_order() -> None:
    # Documented limit: by count, the first T - P occurrences are reported, not the copy.
    prior = archive({"extension/b.js": "shared\n"})
    target = archive({"extension/a.js": "shared\n", "extension/b.js": "shared\n"})
    assert added(target, prior) == [("extension/a.js", 1)]


def test_lines_with_an_empty_key_are_never_added() -> None:
    prior = archive({"extension/a.js": "one\n"})
    target = archive({"extension/a.js": "one\n\n \t \n\n"})
    assert added(target, prior) == []


def test_minified_target_against_formatted_prior_adds_only_new_statements() -> None:
    prior_src = "const a = 1;\nconst b = 2;\nrun(a, b);\n"
    minified = "const a = 1;const b = 2;run(a, b);" + ";" .join(f"var pad{i}=0" for i in range(80)) + ";evil();"
    prior_src += "\n".join(f"var pad{i}=0;" for i in range(80)) + "\n"
    prior = archive({"extension/a.js": prior_src})
    target = archive({"extension/a.js": minified + "x" * 1000})
    result = compute_added_lines(target, prior)
    assert [a.text.strip() for a in result if "evil" in a.text] != []
    assert not any(a.text.strip() in {"const a = 1;", "const b = 2;", "run(a, b);"} for a in result)


def test_manifest_lines_are_compared_too() -> None:
    prior = archive({}, '{\n  "name": "tool"\n}')
    target = archive({}, '{\n  "name": "tool",\n  "activationEvents": ["*"]\n}')
    assert (MANIFEST, 3) in added(target, prior)


def test_binary_entries_are_ignored() -> None:
    prior = archive({"extension/a.node": b"\x00\x01"})
    target = archive({"extension/a.node": b"\x00\x02"})
    assert compute_added_lines(target, prior) == []


# --- 7.7 locating the lines of each class -----------------------------------------------


def locate(cls: str, target_files: dict[str, str], prior_files: dict[str, str], *, manifest=None, prior_fp=None,
           prior_manifest=None):
    prior = archive(prior_files, prior_manifest)
    target = archive(target_files, manifest)
    return locate_class_lines(cls, compute_added_lines(target, prior), target, prior_fp, SETTINGS)


def no_fp(**kw) -> Fingerprint:
    base = dict(extension_id="a.b@1.0.0", network_refs=[], file_path_refs=[], child_process_calls=[],
                activation_events=[], has_obfuscation=False, has_native_binary=False,
                published_with_trusted_publishing=False)
    base.update(kw)
    return Fingerprint(**base)


def test_network_host_added_line_is_located() -> None:
    result = locate(
        "new_network_host",
        {"extension/a.js": 'a();\nfetch("https://evil.example.invalid/x");\n'},
        {"extension/a.js": "a();\n"},
    )
    assert result == [("extension/a.js", 2)]


def test_network_host_moved_line_is_not_located() -> None:
    line = 'fetch("https://evil.example.invalid/x");'
    assert locate("new_network_host", {"extension/a.js": f"b();\n{line}\n"}, {"extension/a.js": f"{line}\nb();\n"}) == []


def test_network_host_allowlisted_or_known_is_not_located() -> None:
    files = {"extension/a.js": 'fetch("https://github.com/x");\nfetch("https://known.example.invalid/");\n'}
    result = locate("new_network_host", files, {"extension/a.js": "//\n"},
                    prior_fp=no_fp(network_refs=["known.example.invalid"]))
    assert result == []


def test_network_host_of_manifest_homepage_is_not_located() -> None:
    result = locate(
        "new_network_host",
        {"extension/a.js": 'fetch("https://tool.acme.invalid/x");\n'},
        {"extension/a.js": "//\n"},
        manifest={"name": "tool", "homepage": "https://tool.acme.invalid"},
    )
    assert result == []


def test_network_host_in_non_code_file_is_not_located() -> None:
    assert locate("new_network_host", {"extension/notes.txt": "https://evil.example.invalid/\n"}, {}) == []


def test_child_process_added_line_is_located() -> None:
    target = 'const { exec } = require("child_process");\nexec("ls");\n'
    result = locate("new_child_process", {"extension/a.js": target}, {"extension/a.js": 'const { exec } = require("child_process");\n'})
    assert result == [("extension/a.js", 2)]


def test_child_process_lookalike_and_comment_are_not_located() -> None:
    target = 'const re = /a/;\nre.exec("x");\n// const cp = require("child_process"); cp.exec("x")\n'
    assert locate("new_child_process", {"extension/a.js": target}, {"extension/a.js": "//\n"}) == []


def test_obfuscation_blob_line_is_located() -> None:
    blob = base64.b64encode(bytes(range(256)) * 4).decode()
    result = locate("new_obfuscation", {"extension/a.js": f"a();\nconst p = '{blob}';\n"}, {"extension/a.js": "a();\n"})
    assert result == [("extension/a.js", 2)]


def test_obfuscation_eval_chain_line_is_located() -> None:
    result = locate("new_obfuscation", {"extension/a.js": "a();\neval(eval('1'));\n"}, {"extension/a.js": "a();\n"})
    assert result == [("extension/a.js", 2)]


def test_obfuscation_single_eval_and_moved_blob_are_not_located() -> None:
    blob = base64.b64encode(bytes(range(256)) * 4).decode()
    line = f"const p = '{blob}';"
    assert locate("new_obfuscation", {"extension/a.js": "eval('1');\n"}, {"extension/a.js": "//\n"}) == []
    assert locate("new_obfuscation", {"extension/a.js": f"a();\n{line}\n"}, {"extension/a.js": f"{line}\na();\n"}) == []


def test_wildcard_activation_added_line_is_located() -> None:
    prior = '{\n  "activationEvents": [\n    "onCommand:x"\n  ]\n}'
    target = '{\n  "activationEvents": [\n    "onCommand:x",\n    "*"\n  ]\n}'
    assert locate("new_wildcard_activation", {}, {}, manifest=target, prior_manifest=prior) == [(MANIFEST, 4)]


def test_on_startup_finished_is_located() -> None:
    target = '{\n  "activationEvents": [\n    "onStartupFinished"\n  ]\n}'
    assert locate("new_wildcard_activation", {}, {}, manifest=target, prior_manifest='{\n  "x": 1\n}') == [(MANIFEST, 3)]


def test_wildcard_string_outside_activation_events_is_not_located() -> None:
    target = '{\n  "activationEvents": [\n    "onCommand:x"\n  ],\n  "other": [\n    "*"\n  ]\n}'
    assert locate("new_wildcard_activation", {}, {}, manifest=target, prior_manifest='{\n  "x": 1\n}') == []


def test_minified_manifest_is_handled_by_the_bracket_scan() -> None:
    prior = '{"name":"a","activationEvents":["onCommand:x"],"other":["*"]}'
    target = '{"name":"a","activationEvents":["onCommand:x","*"],"other":["*"]}'
    assert locate("new_wildcard_activation", {}, {}, manifest=target, prior_manifest=prior) == [(MANIFEST, 1)]
    # the only "*" is outside the array: nothing is located
    only_outside = '{"name":"b","activationEvents":["onCommand:x"],"other":["*"]}'
    assert locate("new_wildcard_activation", {}, {}, manifest=only_outside, prior_manifest=prior) == []


def test_bracket_scan_skips_brackets_inside_strings() -> None:
    text = '{"activationEvents": ["a]b", "*"], "z": ["*"]}'
    start, end = activation_events_span(text)
    assert text[start:end] == '["a]b", "*"]'
    assert wildcard_event_lines(text) == {1}


def test_activation_events_span_edge_cases() -> None:
    assert activation_events_span('{"x": 1}') is None
    assert activation_events_span('{"activationEvents": "*"}') is None
    assert activation_events_span('{"k": "activationEvents", "v": ["*"]}') is None
    unclosed = '{"activationEvents": ["a", "*"'
    assert activation_events_span(unclosed) == (unclosed.index("["), len(unclosed))
    assert wildcard_event_lines('{"activationEvents": ["a\\"*"]}') == set()


def test_native_binary_has_no_lines() -> None:
    assert locate("new_native_binary", {"extension/a.js": 'fetch("https://evil.example.invalid/");\n'}, {}) == []


def test_unknown_class_and_no_added_lines() -> None:
    assert locate("new_nothing", {"extension/a.js": "x();\n"}, {}) == []
    same = archive({"extension/a.js": "x();\n"})
    assert locate_class_lines("new_child_process", [], same, None, SETTINGS) == []


def test_missing_or_broken_manifest_gives_default_allowlist_only() -> None:
    # read_archive refuses such archives, so these are built by hand.
    no_manifest = ArchiveContents(entries={}, raw_bytes=b"", size_bytes=0)
    broken = ArchiveContents(entries={MANIFEST: ArchiveEntry(MANIFEST, "{ not json")}, raw_bytes=b"", size_bytes=0)
    assert url_allowlist(no_manifest) == url_allowlist()
    assert url_allowlist(broken) == url_allowlist()
    assert "github.com" in url_allowlist()


@pytest.mark.parametrize("cls", ["new_network_host", "new_child_process", "new_obfuscation", "new_wildcard_activation"])
def test_locations_are_sorted_and_repeatable(cls: str) -> None:
    files = {
        "extension/b.js": 'const cp = require("child_process");\ncp.exec("a");\neval(eval("1"));\nfetch("https://b.example.invalid/");\n',
        "extension/a.js": 'const cp = require("child_process");\ncp.exec("a");\neval(eval("1"));\nfetch("https://a.example.invalid/");\n',
    }
    first = locate(cls, files, {"extension/a.js": "//\n"})
    assert first == sorted(first)
    assert first == locate(cls, files, {"extension/a.js": "//\n"})
