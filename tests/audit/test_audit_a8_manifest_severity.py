"""Task 23.0 (carry-over from A8): the manifest excerpt's severity comes only from shown lines.

`build_manifest_excerpt` selects the field lines of `package.json`, then caps the text at
`excerpt_max_chars`. A selected line that the cap cuts off is not shown, so a signal on it must
not raise the excerpt's `stage1_severity`. It is not lost: the coverage object lists it in
`signals_dropped`, which the Judge and the card use ("Some evidence was not shown to reviewers").
"""

from __future__ import annotations

import json

from gulyabani.archive_reader import MANIFEST_PATH
from gulyabani.court.gulyabani_grimoire import build_manifest_excerpt
from gulyabani.models import DroppedSignal, GulyabaniGrimoire
from gulyabani.sensitive_lines import compute_coverage
from tests.court_helpers import MAIN, SETTINGS, archive_of, sig

LONG = "onCommand:" + "x" * 900  # longer than the 800-character excerpt cap
# Lines of the indented JSON: 1 "{", 2 main, 3 "activationEvents": [, 4 the long value,
# 5 the second value, 6 "]", 7 "}".
MANIFEST = {"main": "./a.js", "activationEvents": [LONG, "onLanguage:yaml"]}
SHOWN_LINE = 2
HIDDEN_LINE = 5


def _archive():  # type: ignore[no-untyped-def]
    return archive_of({MAIN: "x"}, json.dumps(MANIFEST, indent=2))


def _signals() -> list:  # type: ignore[type-arg]
    return [
        sig("raw_ip", "low", MANIFEST_PATH, SHOWN_LINE, '"main": "./a.js",'),
        sig("tunnel_service", "high", MANIFEST_PATH, HIDDEN_LINE, '"onLanguage:yaml"'),
    ]


def test_setup_the_high_line_is_selected_but_not_shown() -> None:
    excerpt = build_manifest_excerpt(_archive(), _signals(), SETTINGS)
    assert excerpt is not None
    assert excerpt.end_line >= HIDDEN_LINE  # the line was selected
    assert HIDDEN_LINE not in excerpt.shown_lines  # but the cap cut it off
    assert SHOWN_LINE in excerpt.shown_lines
    assert "onLanguage:yaml" not in excerpt.text


def test_a_hidden_high_line_does_not_raise_the_shown_severity() -> None:
    excerpt = build_manifest_excerpt(_archive(), _signals(), SETTINGS)
    assert excerpt is not None
    assert excerpt.stage1_severity == "low"


def test_without_a_signal_on_a_shown_line_the_severity_is_none() -> None:
    excerpt = build_manifest_excerpt(_archive(), _signals()[1:], SETTINGS)
    assert excerpt is not None
    assert excerpt.stage1_severity is None


def test_the_hidden_signal_is_reported_as_not_shown_in_the_coverage() -> None:
    archive = _archive()
    signals = _signals()
    excerpt = build_manifest_excerpt(archive, signals, SETTINGS)
    assert excerpt is not None
    excerpt.number = 1
    coverage = compute_coverage(archive, signals, SETTINGS, GulyabaniGrimoire(excerpts=[excerpt]))
    assert DroppedSignal("tunnel_service", "high", MANIFEST_PATH, HIDDEN_LINE) in coverage.signals_dropped
