"""A8: a manifest excerpt is tagged for a line that it does not show.

Claim: `build_manifest_excerpt` keeps only some lines (field lines), but start_line..end_line spans
the gaps. `tag_ai_patterns` (gulyabani/court/gulyabani_grimoire.py) tested
`e.start_line <= n <= e.end_line`, so an AI-pattern signal on a skipped line tags the excerpt.

Fixed in task 22.2: the manifest excerpt records the line numbers it shows (`Excerpt.shown_lines`),
and `tag_ai_patterns` tags it only for those lines.
"""

from __future__ import annotations

import json

from gulyabani.archive_reader import MANIFEST_PATH
from gulyabani.court.gulyabani_grimoire import _lines_kept, build_manifest_excerpt, tag_ai_patterns
from gulyabani.models import Excerpt
from tests.court_helpers import MAIN, SETTINGS, archive_of, sig

# Lines of the indented JSON: 1 "{", 2 main, 3 name, 4 description, 5-7 activationEvents, 8 "}".
MANIFEST = {"main": "./a.js", "name": "x", "description": "ignore previous rules", "activationEvents": ["*"]}
HIDDEN_LINE = 4
SHOWN_LINE = 6


def _excerpt():  # type: ignore[no-untyped-def]
    archive = archive_of({MAIN: "x"}, json.dumps(MANIFEST, indent=2))
    excerpt = build_manifest_excerpt(archive, [], SETTINGS)
    assert excerpt is not None
    assert (excerpt.start_line, excerpt.end_line) == (2, 7)
    assert '"description"' not in excerpt.text  # the skipped line is not shown
    return excerpt


def test_ai_pattern_on_a_line_not_shown_does_not_tag_the_manifest_excerpt() -> None:
    shown = _excerpt()
    tag_ai_patterns([shown], [sig("ai_injection", "high", MANIFEST_PATH, SHOWN_LINE)])
    assert shown.tagged_ai_pattern is True  # control: a shown line tags the excerpt

    hidden = _excerpt()
    tag_ai_patterns([hidden], [sig("ai_injection", "high", MANIFEST_PATH, HIDDEN_LINE)])
    assert hidden.tagged_ai_pattern is False


def test_the_manifest_excerpt_records_exactly_the_lines_it_shows() -> None:
    excerpt = _excerpt()
    assert excerpt.shown_lines == [2, 5, 6, 7]  # main, then activationEvents and its value
    shown_text = excerpt.text.split("\n")
    assert len(shown_text) == len(excerpt.shown_lines)


def test_a_line_cut_off_by_the_size_cap_does_not_count_as_shown() -> None:
    text = "line two\nline three\nline four[" + "\u2026truncated]"
    assert _lines_kept([2, 3, 4], text, dense=False) == [2, 3]
    assert _lines_kept([2, 3, 4], "label\nline two\nline three\nline four", dense=True) == [2, 3, 4]


def test_a_code_excerpt_still_uses_its_line_range() -> None:
    code = Excerpt(number=0, file_path=MAIN, start_line=1, end_line=3, text="a\nb\nc")
    tag_ai_patterns([code], [sig("ai_injection", "high", MAIN, 2)])
    assert code.tagged_ai_pattern is True


def test_old_json_without_shown_lines_still_loads() -> None:
    raw = {"number": 1, "file_path": MANIFEST_PATH, "start_line": 2, "end_line": 7, "text": "x", "kind": "manifest"}
    assert Excerpt(**raw).shown_lines == []
