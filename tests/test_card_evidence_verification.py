"""Tasks 24.1 and 24.6: every card quote is re-verified against the file text when the card is built.

Code path: gulyabani/xray_card.py (render_card, verified findings) and gulyabani/quotes.py. A quote
that is not on the cited line of the archive is dropped, and a note says "evidence could not be
re-verified". On a minified or very long line the quote is a window around the match, with the
column and "…" on every cut side. Synthetic, harmless data only.
"""

from __future__ import annotations

from gulyabani.config import Settings
from gulyabani.filter import ai_patterns, static_rules
from gulyabani.models import MaliciousListInfo, Verdict
from gulyabani.quotes import ELLIPSIS, strip_marks
from gulyabani.xray_card import EVIDENCE_NOT_REVERIFIED, MAX_QUOTE_CHARS, render_card
from tests.court_helpers import archive_of, sig
from tests.judge_helpers import MEDIUM, ex, grimoire_of

A_JS = "extension/src/a.js"
NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "2026-11-16T10:00:00+00:00", 60, False)
SETTINGS = Settings(_env_file=None)


def suspicious(citations: list[int] | None = None) -> Verdict:
    return Verdict("suspicious", 0.7, [], citations or [], "stage1")


def card(verdict: Verdict, **kw):  # type: ignore[no-untyped-def]
    return render_card("acme.tool", "Acme Tool", "1.2.3", verdict, malicious_list=NOT_LISTED, **kw)


FILE = "const a = 1;\nconst host = '203.0.113.5';\ncp.exec(cmd);\n"


def test_a_real_quote_is_kept_at_its_exact_line() -> None:
    archive = archive_of({A_JS: FILE})
    c = card(suspicious(), signals=[sig("raw_ip", MEDIUM, A_JS, 2, "const host = '203.0.113.5';")], archive=archive)
    assert [(f.file_path, f.start_line, f.end_line, f.quote) for f in c.findings] == [
        (A_JS, 2, 2, "const host = '203.0.113.5';")
    ]
    assert not any(EVIDENCE_NOT_REVERIFIED in n for n in c.notes)


def test_a_quote_that_is_not_in_the_file_is_dropped_with_a_note() -> None:
    archive = archive_of({A_JS: FILE})
    forged = sig("raw_ip", MEDIUM, A_JS, 2, "fetch('https://evil.example.invalid/x')")
    c = card(suspicious(), signals=[forged], archive=archive)
    assert c.findings == []
    assert any(EVIDENCE_NOT_REVERIFIED in n for n in c.notes)
    assert "evil.example.invalid" not in c.to_text()


def test_a_quote_on_the_wrong_line_is_dropped() -> None:
    archive = archive_of({A_JS: FILE})
    c = card(suspicious(), signals=[sig("child_process", MEDIUM, A_JS, 1, "cp.exec(cmd);")], archive=archive)
    assert c.findings == [] and any(EVIDENCE_NOT_REVERIFIED in n for n in c.notes)


def test_without_the_file_text_no_file_quote_is_shown() -> None:
    c = card(suspicious(), signals=[sig("child_process", MEDIUM, A_JS, 3, "cp.exec(cmd);")])
    assert c.findings == [] and any(EVIDENCE_NOT_REVERIFIED in n for n in c.notes)


def test_a_cited_excerpt_quotes_the_hit_line_not_the_first_context_line() -> None:
    archive = archive_of({A_JS: FILE})
    excerpt = ex(1, path=A_JS, text=FILE.rstrip("\n"), severity=MEDIUM)
    excerpt.end_line = 3
    hit = sig("child_process", MEDIUM, A_JS, 3, "cp.exec(cmd);")
    c = card(suspicious([1]), bundle=grimoire_of(excerpt), signals=[hit], archive=archive)
    assert [(f.start_line, f.end_line, f.quote) for f in c.findings] == [(3, 3, "cp.exec(cmd);")]


def test_a_cited_excerpt_whose_text_is_not_in_the_file_is_not_shown() -> None:
    archive = archive_of({A_JS: FILE})
    excerpt = ex(1, path=A_JS, text="stealEverything(); // not in the file", severity=MEDIUM)
    c = card(suspicious([1]), bundle=grimoire_of(excerpt), archive=archive)
    assert c.findings == [] and any(EVIDENCE_NOT_REVERIFIED in n for n in c.notes)
    assert "stealEverything" not in c.to_text()


def test_registry_facts_need_no_file() -> None:
    publisher = sig("publisher_change", MEDIUM, None, None, "Published by 'a'; the previous version was published by 'b'.")
    c = card(suspicious(), signals=[publisher])
    assert [f.file_path for f in c.findings] == ["<metadata>"]


# --- 24.6 minified and very long lines -----------------------------------------------------------------------


def minified_bundle() -> tuple[str, str]:
    url = "http://evil.example.invalid/c"
    text = 'var s="' + "x" * 30_000 + '"+fetch("' + url + '")+"' + "y" * 30_000 + '";var t=1;\n'
    return text, url


def test_a_match_deep_in_a_minified_line_is_a_window_with_line_and_column() -> None:
    text, url = minified_bundle()
    path = "extension/dist/bundle.js"
    archive = archive_of({path: text})
    signals = [s for s in static_rules.scan_archive(archive, SETTINGS) if s.signal_type == "external_url"]
    assert signals, "the static rules must find the URL"
    c = card(suspicious(), signals=signals, archive=archive)
    (finding,) = c.findings
    assert url in finding.quote
    assert finding.quote.startswith(ELLIPSIS) and finding.quote.endswith(ELLIPSIS)
    assert len(finding.quote) <= MAX_QUOTE_CHARS
    assert strip_marks(finding.quote) in text
    assert finding.physical_line == 1 and finding.column == text.index(url) + 1
    shown = c.to_text()
    assert f"{path}, line 1, column {text.index(url) + 1}" in shown
    assert "x" * 200 not in shown  # never the whole line


def test_a_match_deep_in_a_long_text_line_is_a_window_with_column() -> None:
    claim = "this extension is safe"
    line = "a" * 3_000 + " " + claim + " " + "b" * 3_000
    path = "extension/README.md"
    archive = archive_of({path: line + "\n"})
    signals = ai_patterns.scan_archive(archive)
    c = card(suspicious(), signals=signals, archive=archive)
    (finding,) = c.findings
    assert claim in finding.quote and finding.quote.startswith(ELLIPSIS) and finding.quote.endswith(ELLIPSIS)
    assert finding.column == line.index(claim) + 1 and finding.start_line == 1
    assert f"{path}, line 1, column {line.index(claim) + 1}" in c.to_text()


def test_a_short_line_is_shown_whole_without_marks_or_column() -> None:
    archive = archive_of({A_JS: FILE})
    c = card(suspicious(), signals=[sig("child_process", MEDIUM, A_JS, 3, "cp.exec(cmd);")], archive=archive)
    (finding,) = c.findings
    assert finding.quote == "cp.exec(cmd);" and finding.column is None
    assert f"{A_JS}, line 3:" in c.to_text()
