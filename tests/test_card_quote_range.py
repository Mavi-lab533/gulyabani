"""Group 25a-fix, task 3: a card quote comes from the cited excerpt's own line range.

Claim: when a court finding cites an excerpt that holds no Stage 1 signal, the quote on the card is a line
inside that excerpt's line range (never a line of some other part of the file), and it is the file's own
text on that line. Code path: `xray_card.build_findings` -> `finding_from_excerpt` -> `verify_finding`.
Without a re-verifiable quote the finding is dropped and counted, never shown with another line's text.
"""

from __future__ import annotations

from gulyabani.models import Excerpt, GulyabaniGrimoire, Verdict
from tests.card_helpers import archive_for
from tests.court_helpers import archive_of, sig
from gulyabani.xray_card import build_findings

PATH = "extension/src/a.js"
FILE_LINES = [f"const filler{n} = {n};" for n in range(1, 31)]
FILE_LINES[9] = "const context_before = 1;"  # line 10
FILE_LINES[11] = "dangerous_call(payload);"  # line 12, no Stage 1 signal anywhere
FILE_LINES[13] = "const context_after = 2;"  # line 14
FILE_TEXT = "\n".join(FILE_LINES) + "\n"


def suspicious(*citations: int) -> Verdict:
    return Verdict("suspicious", 0.7, [], list(citations), "stage2")


def excerpt(start: int, end: int, **kw) -> Excerpt:  # type: ignore[no-untyped-def]
    text = "\n".join(FILE_LINES[start - 1:end])
    return Excerpt(1, PATH, start, end, text, **kw)


def test_an_excerpt_without_a_signal_is_quoted_from_inside_its_own_range() -> None:
    bundle = GulyabaniGrimoire(excerpts=[excerpt(10, 14)])
    distractor = sig("raw_ip", "medium", PATH, 3, FILE_LINES[2])  # a signal elsewhere in the same file
    found, left_out, unverified = build_findings(suspicious(1), bundle, [distractor], archive_of({PATH: FILE_TEXT}))
    # Group 27b: the card also lists the distractor Stage 1 signal (line 3), so the excerpt's finding is found
    # by its excerpt number instead of by `len(found) == 1`.
    assert (left_out, unverified) == (0, 0)
    excerpt_findings = [f for f in found if f.excerpt_number == 1]
    others = [f for f in found if f.excerpt_number is None]
    assert len(excerpt_findings) == 1
    assert [(f.start_line, f.quote) for f in others] == [(3, FILE_LINES[2])]  # the distractor signal itself
    finding = excerpt_findings[0]
    assert 10 <= finding.start_line <= finding.end_line <= 14
    assert finding.quote == FILE_LINES[finding.start_line - 1]


def test_selected_lines_that_are_not_next_to_each_other_stay_in_range() -> None:
    lines = [2, 9, 20]
    text = "\n".join(FILE_LINES[n - 1] for n in lines)
    bundle = GulyabaniGrimoire(excerpts=[Excerpt(1, PATH, 2, 20, text, shown_lines=lines)])
    found, _, unverified = build_findings(suspicious(1), bundle, [], archive_of({PATH: FILE_TEXT}))
    assert unverified == 0 and len(found) == 1
    assert found[0].start_line in lines and found[0].quote == FILE_LINES[found[0].start_line - 1]


def test_a_blank_first_line_does_not_shift_the_line_number() -> None:
    lines = FILE_LINES.copy()
    lines[9] = ""  # line 10 is blank
    bundle = GulyabaniGrimoire(excerpts=[Excerpt(1, PATH, 10, 12, "\n".join(lines[9:12]))])
    found, _, unverified = build_findings(suspicious(1), bundle, [], archive_of({PATH: "\n".join(lines) + "\n"}))
    assert unverified == 0 and len(found) == 1
    assert found[0].start_line == 11 and found[0].quote == lines[10]


def test_a_quote_that_is_not_on_the_cited_line_is_dropped_not_moved() -> None:
    bundle = GulyabaniGrimoire(excerpts=[excerpt(10, 14)])
    other = FILE_TEXT.replace("const context_before = 1;", "const something_else = 1;")
    found, _, unverified = build_findings(suspicious(1), bundle, [], archive_of({PATH: other}))
    assert found == [] and unverified == 1


def test_the_helper_archive_agrees_with_the_excerpt_lines() -> None:
    bundle = GulyabaniGrimoire(excerpts=[excerpt(10, 14)])
    found, _, unverified = build_findings(suspicious(1), bundle, [], archive_for([], bundle))
    assert unverified == 0 and 10 <= found[0].start_line <= 14
