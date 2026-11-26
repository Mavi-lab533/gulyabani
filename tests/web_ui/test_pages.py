"""Web UI spec, Requirements 1 to 4 (task 4.6): labels, notes, order and wording on the rendered pages.

Code path: gulyabani/web_ui/render.py (`render_list`, `list_rows`, `render_card`, `card_label`).
"""

from __future__ import annotations

import re

import pytest

from gulyabani.contract_card import CONTRACT_LABELS, NOT_LOOKED_AT, NOT_LOOKED_AT_CLOSING
from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.models import Finding, UnreadFile
from gulyabani.store import ContractCardRow, ScanRow
from gulyabani.web_ui import render
from tests.web_ui.helpers import Parsed, contract_card, extension_card

FORBIDDEN = re.compile(r"\b(safe|clean|secure|guaranteed)\b", re.IGNORECASE)
COURT_NOTE = "AI court skipped: no AI model is configured (LLM_PROVIDER is not set)"
CONTRACT_KINDS = [GateVerdict.FINDINGS, GateVerdict.NO_FINDINGS, GateVerdict.COULD_NOT_BE_CHECKED]


def page_label(markup: str) -> str:
    """The text of the label next to the verdict icon (the icon's own <title> is not part of it)."""
    labels = [data for data, stack in Parsed(markup).texts
              if any(s.startswith("p.verdict-line") for s in stack) and stack[-1] == "span.label"]
    assert len(labels) == 1
    return labels[0]


def card_text_label(text_card: str) -> str:
    line = next(line for line in text_card.splitlines() if line.startswith("Verdict: "))
    return line.removeprefix("Verdict: ")


def headings(markup: str, tag: str) -> list[str]:
    return [data.strip() for data, stack in Parsed(markup).texts if stack and stack[-1].split(".")[0] == tag]


def with_court(card, note: str | None):  # type: ignore[no-untyped-def]
    card.ai_court_note = note
    if note:
        card.skipped_checks.append(note)
    return card


# --- contract cards: every verdict, with and without the court ---------------------------------------------------


@pytest.mark.parametrize("kind", CONTRACT_KINDS)
@pytest.mark.parametrize("note", [None, COURT_NOTE])
def test_contract_label_equals_the_card_label(kind: str, note: str | None) -> None:
    card = with_court(contract_card(kind), note)
    markup = render.render_card(card)
    assert page_label(markup) == CONTRACT_LABELS[kind] == card_text_label(card.to_text())


@pytest.mark.parametrize("kind", CONTRACT_KINDS)
@pytest.mark.parametrize("note", [None, COURT_NOTE])
def test_contract_page_has_no_forbidden_word_outside_quotes(kind: str, note: str | None) -> None:
    markup = render.render_card(with_court(contract_card(kind), note))
    outside = Parsed(markup).text_outside("pre")
    assert FORBIDDEN.findall(outside) == []


@pytest.mark.parametrize("kind", CONTRACT_KINDS)
def test_contract_page_always_shows_what_this_check_did_not_look_at(kind: str) -> None:
    markup = render.render_card(contract_card(kind))
    assert "What this check did not look at" in headings(markup, "h2")
    text = Parsed(markup).all_text()
    for item in (*NOT_LOOKED_AT, NOT_LOOKED_AT_CLOSING):
        assert item in text


def test_court_note_is_shown_above_the_findings_and_named_in_the_limits() -> None:
    card = with_court(contract_card(GateVerdict.FINDINGS), COURT_NOTE)
    markup = render.render_card(card)
    assert markup.index("AI court skipped: no AI model is configured") < markup.index(">Findings</h2>")
    text = Parsed(markup).all_text()
    assert "Not reviewed by the AI court: no AI model is configured (LLM_PROVIDER is not set)" in text
    assert "Could not be checked: AI court skipped" not in text  # a skipped court is not a reason the rules failed


def test_no_court_note_means_no_court_line() -> None:
    markup = render.render_card(contract_card(GateVerdict.FINDINGS))
    assert "AI court skipped" not in markup
    assert "Not reviewed by the AI court" not in markup


def test_every_could_not_be_checked_reason_is_listed_and_not_behind_a_toggle() -> None:
    card = contract_card(GateVerdict.COULD_NOT_BE_CHECKED, reason="the file is not UTF-8 text")
    card.skipped_checks.append("Rule tx origin auth could not run (timeout)")
    parsed = Parsed(render.render_card(card))
    for reason in ("Could not be checked: the file is not UTF-8 text",
                   "Could not be checked: Rule tx origin auth could not run (timeout)"):
        assert reason in parsed.all_text()
        assert reason not in " ".join(parsed.text_inside("details"))


def test_no_findings_card_shows_its_rule_count_sentence() -> None:
    card = contract_card(GateVerdict.NO_FINDINGS)
    text = Parsed(render.render_card(card)).all_text()
    assert "No findings by these 2 rules. This is not a statement that the contract has no problems." in text


def test_contract_finding_shows_plain_words_place_quote_and_confidence() -> None:
    card = contract_card(GateVerdict.FINDINGS)
    parsed = Parsed(render.render_card(card))
    text = parsed.all_text()
    assert "Unchecked low-level call (unchecked_call)" in text
    assert "Severity: medium" in text and "Confidence: likely" in text
    assert "Vault.sol:7" in parsed.text_inside("code")
    assert parsed.text_inside("span.code") == ['    owner.call{value: amount}("");']
    assert parsed.text_inside("span.ln") == ["7"]


def test_contract_quote_keeps_its_whitespace_in_a_monospace_block() -> None:
    markup = render.render_card(contract_card(GateVerdict.FINDINGS))
    assert '<pre class="quote">' in markup
    assert '<span class="code">    owner.call{value: amount}(&quot;&quot;);</span>' in markup


# --- extension cards ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("verdict", ["clean", "suspicious", "malicious", "unscanned"])
def test_extension_label_equals_the_card_label(verdict: str) -> None:
    card = extension_card(verdict=verdict)
    assert page_label(render.render_card(card)) == card_text_label(card.to_text())


def test_extension_page_order_is_verdict_court_note_what_to_do_then_findings() -> None:
    card = extension_card(ai_court_note="AI court skipped: no_ai was requested")
    markup = render.render_card(card)
    order = [markup.index(s) for s in ('class="verdict-line"', "This extension looks suspicious.",
                                       "AI court skipped: no_ai was requested", ">What to do</h2>", ">Findings</h2>")]
    assert order == sorted(order)


def test_extension_page_shows_version_coverage_strength_and_cut_quote_mark() -> None:
    card = extension_card(quote="…const url = 'http://localhost:8080/beacon'…")
    text = Parsed(render.render_card(card)).all_text()
    assert "1.0.0" in text
    assert "Evidence coverage: 1 of 2 sensitive lines shown" in text
    assert "Evidence strength: medium" in text
    assert "…const url = 'http://localhost:8080/beacon'…" in text
    assert "extension/main.js:3" in text


def test_skipped_checks_unread_files_and_notes_are_shown() -> None:
    card = extension_card(
        skipped=["Malicious list: the check could not be completed"],
        unread=[UnreadFile("extension/big.js", "too_large", True)],
        notes=["A reviewer's accusation was checked and its quote is real"],
    )
    parsed = Parsed(render.render_card(card))
    text = parsed.all_text()
    assert "Could not be checked" in headings(render.render_card(card), "h2")
    assert "Malicious list: the check could not be completed" in text
    assert "extension/big.js" in parsed.text_inside("code") and "(too large to read)" in text
    assert "A reviewer's accusation was checked and its quote is real" in text


def test_a_finding_without_a_quote_is_unproven_not_a_finding() -> None:
    card = extension_card(unproven=["The Hunter said it steals tokens but cited nothing"])
    card.findings.append(Finding("extension/x.js", 9, 9, "   ", "high", "starts other programs", "child process"))
    markup = render.render_card(card)
    parsed = Parsed(markup)
    assert "Unproven" in headings(markup, "h2")
    unproven = markup[markup.index(">Unproven</h2>"):]
    assert "starts other programs (child process) at extension/x.js:9" in unproven
    assert "The Hunter said it steals tokens but cited nothing" in unproven
    assert parsed.text_inside("h3") == ["contacts an outside web address (external URL)"]


def test_extension_ui_text_has_no_forbidden_word() -> None:
    """With neutral card text, nothing on the page (text, attributes, class names) says a forbidden word."""
    card = extension_card(verdict="suspicious")
    card.malicious_list = None
    markup = render.render_card(card)
    assert FORBIDDEN.findall(markup) == []
    assert FORBIDDEN.findall(render.render_list(render.list_rows(
        [ScanRow(1, "demo.ext", "1.0.0", "suspicious", "2025-01-01T00:00:00+00:00")], []))) == []
    for fixed in (render.render_list([]), render.render_list_failed(), render.render_not_found(),
                  render.render_unreadable()):
        assert FORBIDDEN.findall(fixed) == []


# --- list page ---------------------------------------------------------------------------------------------------


def _rows() -> list[render.ListRow]:
    scans = [ScanRow(4, "a.one", "1.0.0", "unscanned", "2025-01-01T10:00:00+00:00"),
             ScanRow(3, "b.two", "2.0.0", "malicious", "2025-01-01T08:00:00+00:00"),
             ScanRow(2, "c.three", "1.0.0", "broken", "2025-01-01T06:00:00+00:00")]
    contracts = [ContractCardRow(9, "Vault.sol", None, GateVerdict.NO_FINDINGS, 0, "2025-01-01T09:00:00+00:00")]
    return render.list_rows(scans, contracts)


def test_list_merges_both_gates_newest_first() -> None:
    rows = _rows()
    assert [(r.gate, r.row_id) for r in rows] == [("extension", 4), ("contract", 9), ("extension", 3), ("extension", 2)]


def test_list_shows_gate_name_label_time_and_links() -> None:
    markup = render.render_list(_rows())
    parsed = Parsed(markup)
    assert [a.get("href") for t, a in parsed.tags if t == "a" and a.get("href", "").startswith("/ui/")] == [
        "/ui/extension/4", "/ui/contract/9", "/ui/extension/3", "/ui/extension/2"]
    labels = parsed.text_inside("span.label")
    assert labels == ["Could not be checked (unscanned)", "No findings by these rules", "Malicious",
                      "The stored card could not be read"]
    text = parsed.all_text()
    assert "Contract" in text and "Extension" in text and "a.one@1.0.0" in text and "2025-01-01T10:00:00+00:00" in text


def test_empty_list_says_so_and_has_no_table() -> None:
    markup = render.render_list([])
    assert "No scans are stored yet." in markup
    assert "<table" not in markup


def test_failed_list_says_it_could_not_load_and_has_no_table() -> None:
    markup = render.render_list_failed()
    assert "The scan history could not be loaded." in markup
    assert "<table" not in markup and "No scans are stored yet." not in markup


def test_list_says_when_it_is_cut_at_the_limit() -> None:
    markup = render.render_list(_rows(), cut_extensions=True, cut_contracts=False)
    assert "Only the newest 200 extension scans are shown; older ones are not listed." in markup
    assert "contract scans are shown" not in markup
    assert "Only the newest" not in render.render_list(_rows())
