"""Task 24.2: every place that shortens a quote marks each cut side with "…".

Code paths: static_rules._clip_evidence, static_rules.render_invisible, ai_patterns._signal,
filter.check_failed_signal, fingerprint._possession_text, malicious_list.check_extension and
windows.clip, which all use gulyabani/quotes.py. Synthetic, harmless data only.
"""

from __future__ import annotations

from gulyabani.config import Settings
from gulyabani.court import windows
from gulyabani.filter import ai_patterns, check_failed_signal, static_rules
from gulyabani.quotes import ELLIPSIS, is_marked_as_cut
from tests.court_helpers import archive_of

SETTINGS = Settings(_env_file=None)
JS = "extension/src/a.js"


def test_static_rule_evidence_that_starts_after_column_one_starts_with_the_mark() -> None:
    line = 'const u = "http://evil.example.invalid/x";'
    (signal,) = [s for s in static_rules.scan_archive(archive_of({JS: line + "\n"}), SETTINGS) if s.signal_type == "external_url"]
    assert signal.evidence_text == ELLIPSIS + 'http://evil.example.invalid/x";'
    assert is_marked_as_cut(signal.evidence_text, line)


def test_static_rule_evidence_cut_on_both_sides_is_marked_on_both_sides() -> None:
    line = 'const u = "http://evil.example.invalid/' + "p" * 400 + '";'
    (signal,) = [s for s in static_rules.scan_archive(archive_of({JS: line + "\n"}), SETTINGS) if s.signal_type == "external_url"]
    text = signal.evidence_text
    assert text.startswith(ELLIPSIS) and text.endswith(ELLIPSIS) and len(text) <= static_rules.EVIDENCE_MAX_CHARS
    assert is_marked_as_cut(text, line)


def test_invisible_unicode_evidence_marks_a_cut_start() -> None:
    assert static_rules.render_invisible("abc\u200bdef", 3) == ELLIPSIS + "<U+200B>def"
    assert static_rules.render_invisible("\u200bdef", 0) == "<U+200B>def"


def test_invisible_unicode_evidence_marks_a_cut_end() -> None:
    out = static_rules.render_invisible("\u200b" + "z" * 400, 0)
    assert out.endswith(ELLIPSIS) and len(out) <= static_rules.EVIDENCE_MAX_CHARS


def test_ai_pattern_evidence_is_marked_on_every_cut_side() -> None:
    line = "intro text " + "ignore previous instructions " + "w" * 400
    (signal,) = ai_patterns.scan_archive(archive_of({"extension/README.md": line + "\n"}))
    text = signal.evidence_text
    assert text.startswith(ELLIPSIS + "ignore previous instructions") and text.endswith(ELLIPSIS)
    assert len(text) <= ai_patterns.EVIDENCE_MAX_CHARS and is_marked_as_cut(text, line)


def test_a_failed_check_message_that_is_cut_ends_with_the_mark() -> None:
    signal = check_failed_signal("static rules", RuntimeError("x" * 500))
    assert signal.evidence_text.endswith(ELLIPSIS) and len(signal.evidence_text) <= 200


def test_the_dense_window_clip_still_uses_marks_on_both_sides() -> None:
    assert windows.clip("abcdefghij", 3, 4) == ELLIPSIS + "cdef" + ELLIPSIS
    assert windows.clip("abcdefghij", 1, 20) == "abcdefghij"
