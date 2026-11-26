"""Group 25b, Part A: the plain-words contract card.

Claims: every registered contract rule has a one-sentence `PLAIN_WORDS` text in conditional wording;
the card prints it under each finding with file:line and the verbatim quote; the card always has a
"What this check did not look at" section; "no findings" says how many rules ran; and no text that
Gulyabani writes contains "safe", "clean", "secure" or "guaranteed". Quotes from the scanned source
are data and are left out of the word scan.

Code paths: gulyabani/contract_card.py, gulyabani/contract_gate/rules/__init__.py,
gulyabani/contract_gate/correlation.py. Fake model replies only; no network.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from gulyabani import contract_card as cc
from gulyabani.contract_card import contract_card
from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.contract_gate.correlation import CORRELATION_PLAIN_WORDS, FILE_PAIRS, FUNCTION_PAIRS
from gulyabani.contract_gate.rules import RULES, plain_words_for
from gulyabani.contract_pipeline import build_contract_card
from gulyabani.models import XRayCard
from gulyabani.config import Settings
from tests.pipeline_helpers import ScriptedAdapter, llm_settings, scan_settings

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"
FORBIDDEN = re.compile(r"\b(safe|clean|secure|guaranteed)\b", re.IGNORECASE)
CONDITIONAL = re.compile(r"\b(could|may|might)\b", re.IGNORECASE)
CLAIMS_OF_HARM = re.compile(r"\b(attacked|stolen|drained|lost|hacked|exploited)\b", re.IGNORECASE)
SENTENCE_END = re.compile(r"[.!?](?:\s|$)")  # a dot inside "tx.origin" does not end a sentence
QUOTE_LINE = re.compile(r"^\s+line \d+: ")

NAME = "runner.sol"
FINDINGS_SOURCE = (
    "pragma solidity ^0.8.20;\n"
    "contract Runner {\n"
    "    uint256 public counter;\n"
    "    function run(address t, bytes calldata d) external {\n"
    "        counter = counter + 1;\n"
    "        (bool ok, ) = t.call(d);\n"
    '        require(ok, "call failed");\n'
    "    }\n"
    "}\n"
)
NO_FINDINGS_SOURCE = (FIXTURES / "tx_origin_safe.sol").read_text(encoding="utf-8")
UNREADABLE_SOURCE = "   \n"
SOURCES = {
    GateVerdict.FINDINGS: FINDINGS_SOURCE,
    GateVerdict.NO_FINDINGS: NO_FINDINGS_SOURCE,
    GateVerdict.COULD_NOT_BE_CHECKED: UNREADABLE_SOURCE,
}
NEUTRAL_NAME = "contract_under_test.sol"


def card_without_court(verdict: str) -> XRayCard:
    name = NAME if verdict == GateVerdict.FINDINGS else NEUTRAL_NAME
    return contract_card(SOURCES[verdict], name)


def card_with_court(verdict: str, tmp_path: Path, needle: str = "t.call(d)") -> XRayCard:
    name = NAME if verdict == GateVerdict.FINDINGS else NEUTRAL_NAME
    adapter = ScriptedAdapter(needle=needle)
    return build_contract_card(
        SOURCES[verdict], name, llm_settings(tmp_path), no_ai=False, adapter_factory=lambda s: adapter)


def all_cards(tmp_path: Path) -> list[tuple[str, str, XRayCard]]:
    out = []
    for verdict in SOURCES:
        out.append((verdict, "no court", card_without_court(verdict)))
        out.append((verdict, "court", card_with_court(verdict, tmp_path)))
    return out


def text_outside_quotes(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not QUOTE_LINE.match(line))


# ---- the field on every rule -------------------------------------------------------------------


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.RULE_ID)
def test_every_registered_rule_has_one_plain_words_sentence(rule):
    words = rule.PLAIN_WORDS
    assert isinstance(words, str) and words.strip() == words and words
    assert len(words) <= 200
    assert words.endswith(".") and len(SENTENCE_END.findall(words)) == 1, "one sentence only"
    assert CONDITIONAL.search(words), "conditional wording ('could', 'may', 'might')"
    assert not FORBIDDEN.search(words)
    assert not CLAIMS_OF_HARM.search(words), "must not claim that anything was attacked or lost"
    assert plain_words_for(rule.RULE_ID) == words


def test_every_correlated_finding_has_the_same_kind_of_plain_words():
    keys = {f"{a}+{b}" for a, b in [*FUNCTION_PAIRS, *FILE_PAIRS]} | {"randomness+payout"}
    assert set(CORRELATION_PLAIN_WORDS) == keys
    for key, words in CORRELATION_PLAIN_WORDS.items():
        assert 0 < len(words) <= 200 and len(SENTENCE_END.findall(words)) == 1 and words.endswith("."), key
        assert CONDITIONAL.search(words) and not FORBIDDEN.search(words), key
        assert not CLAIMS_OF_HARM.search(words), key
        assert plain_words_for("correlation:" + key) == words


def test_an_unknown_rule_id_has_no_plain_words():
    assert plain_words_for("no_such_rule") == "" and plain_words_for("correlation:nope") == ""


def test_the_ai_proposed_sentence_follows_the_same_rules():
    words = cc.AI_PROPOSED_PLAIN
    assert len(words) <= 200 and len(SENTENCE_END.findall(words)) == 1 and CONDITIONAL.search(words)
    assert not FORBIDDEN.search(words) and not CLAIMS_OF_HARM.search(words)


# ---- findings: plain words, then file:line, then the verbatim quote ----------------------------


@pytest.mark.parametrize("use_court", [False, True])
def test_a_finding_prints_plain_words_then_location_then_the_verbatim_quote(tmp_path, use_court):
    card = card_with_court(GateVerdict.FINDINGS, tmp_path) if use_court else card_without_court(GateVerdict.FINDINGS)
    lines = card.to_text().splitlines()
    (finding,) = [f for f in card.findings if f.technical == "arbitrary_external_call"]
    start = next(i for i, line in enumerate(lines) if "arbitrary_external_call;" in line)
    assert lines[start + 1] == f"     In plain words: {plain_words_for('arbitrary_external_call')}"
    assert (finding.start_line, finding.end_line) == (4, 6)
    assert lines[start + 2] == f"     Where: {NAME}:4-6"
    source = FINDINGS_SOURCE.splitlines()
    assert lines[start + 3] == f"       line 4: {source[3]}"


def test_a_multi_line_finding_shows_a_line_range():
    card = contract_card((FIXTURES / "reentrancy_weak.sol").read_text(encoding="utf-8"), "reentrancy_weak.sol")
    (finding,) = [f for f in card.findings if f.technical == "reentrancy"]
    assert finding.end_line > finding.start_line
    assert f"     Where: reentrancy_weak.sol:{finding.start_line}-{finding.end_line}" in card.to_text()


def test_an_ai_proposed_finding_gets_its_plain_words(tmp_path):
    card = card_with_court(GateVerdict.FINDINGS, tmp_path, needle="counter = counter + 1")
    assert any(f.technical == "ai_proposed" for f in card.findings)
    assert f"In plain words: {cc.AI_PROPOSED_PLAIN}" in card.to_text()


# ---- "What this check did not look at": always there, for every verdict -------------------------


def test_the_not_looked_at_section_is_in_every_card_with_and_without_the_court(tmp_path):
    for verdict, mode, card in all_cards(tmp_path):
        text = card.to_text()
        assert cc.NOT_LOOKED_AT_TITLE in text, (verdict, mode)
        for item in cc.NOT_LOOKED_AT:
            assert f"  - {item}" in text, (verdict, mode, item)
        assert cc.NOT_LOOKED_AT_CLOSING in text


def test_the_not_looked_at_wording_comes_from_the_docs():
    docs = (ROOT / "docs" / "what-it-does-not-cover.md").read_text(encoding="utf-8").lower()
    limits = (ROOT / "docs" / "contract-gate-limits.md").read_text(encoding="utf-8").lower()
    for phrase in ("key compromise", "infrastructure compromise", "signing-service abuse",
                   "delegation-based account takeover", "a stolen admin, deployer or signing key",
                   "a hacked server, ci system, front end, package registry account or rpc endpoint",
                   "a signing or custody service that is tricked or misused into signing"):
        assert phrase in docs, phrase
    assert "anything that lives in bytecode" in limits and "or in another file" in limits.replace("\n", " ")
    assert len(cc.NOT_LOOKED_AT) == 5


def test_every_reason_for_could_not_be_checked_is_listed_in_the_section(tmp_path):
    for card in (card_without_court(GateVerdict.COULD_NOT_BE_CHECKED),
                 card_with_court(GateVerdict.COULD_NOT_BE_CHECKED, tmp_path)):
        assert card.contract_verdict == GateVerdict.COULD_NOT_BE_CHECKED
        text = card.to_text()
        assert "Verdict: Could not be checked" in text
        section = text[text.index(cc.NOT_LOOKED_AT_TITLE):]
        assert "  - Could not be checked: file is empty" in section
        assert card.findings == []


def test_a_skipped_ai_court_is_named_in_the_card(tmp_path):
    card = build_contract_card(FINDINGS_SOURCE, NAME, llm_settings(tmp_path), no_ai=True)
    text = card.to_text()
    assert "AI court skipped" in text, "the card keeps its own note"
    section = text[text.index(cc.NOT_LOOKED_AT_TITLE):]
    (court_line,) = [line for line in section.splitlines() if "Not reviewed by the AI court" in line]
    assert court_line.startswith("  - Not reviewed by the AI court: ")
    assert "AI court skipped" not in court_line, "the reason is shown without the note's first words"
    assert "Could not be checked: AI court" not in section, "a skipped court is not a reason for 'could not be checked'"
    assert "Could not be checked:" not in section, "the rules ran, so nothing stopped them"


def test_a_missing_model_is_named_as_not_reviewed_and_not_as_could_not_be_checked(tmp_path):
    settings = scan_settings(tmp_path)  # no model configured
    card = build_contract_card(FINDINGS_SOURCE, NAME, settings, no_ai=False)
    assert card.contract_verdict == GateVerdict.FINDINGS
    section = card.to_text()[card.to_text().index(cc.NOT_LOOKED_AT_TITLE):]
    assert "  - Not reviewed by the AI court: no AI model is configured" in section
    assert "Could not be checked:" not in section


def test_a_reason_that_stopped_the_rules_stays_under_could_not_be_checked_next_to_the_court_line():
    card = build_contract_card(UNREADABLE_SOURCE, NEUTRAL_NAME, Settings(_env_file=None), no_ai=True)
    section = card.to_text()[card.to_text().index(cc.NOT_LOOKED_AT_TITLE):]
    assert "  - Could not be checked: file is empty" in section
    assert "  - Not reviewed by the AI court: " in section
    assert "Could not be checked: AI court" not in section


# ---- "no findings by these N rules" ---------------------------------------------------------------


def test_no_findings_says_how_many_rules_ran_and_that_it_is_not_a_statement_of_no_problems(tmp_path):
    expected = f"No findings by these {len(RULES)} rules. This is not a statement that the contract has no problems."
    for card in (card_without_court(GateVerdict.NO_FINDINGS), card_with_court(GateVerdict.NO_FINDINGS, tmp_path)):
        assert card.contract_verdict == GateVerdict.NO_FINDINGS
        assert expected in card.to_text().splitlines()
    assert len(RULES) == 14


def test_the_no_findings_sentence_is_only_on_a_no_findings_card(tmp_path):
    for verdict in (GateVerdict.FINDINGS, GateVerdict.COULD_NOT_BE_CHECKED):
        assert "No findings by these" not in card_without_court(verdict).to_text().replace(
            "Verdict: No findings by these rules", "")


# ---- the forbidden words -------------------------------------------------------------------------


def test_no_text_that_gulyabani_writes_uses_the_forbidden_words(tmp_path):
    for verdict, mode, card in all_cards(tmp_path):
        mine = text_outside_quotes(card.to_text())
        assert not FORBIDDEN.search(mine), (verdict, mode, FORBIDDEN.search(mine).group(0))
        for note in (*card.coverage_notes, card.plain_summary, card.what_to_do):
            assert not FORBIDDEN.search(note or ""), (verdict, mode, note)


def test_the_forbidden_word_scan_leaves_out_quotes_but_not_other_text():
    source = FINDINGS_SOURCE.replace("t.call(d);", "t.call(d); // this is safe")
    card = contract_card(source, NAME)
    text = card.to_text()
    assert "safe" in text, "the quote from the source is data and stays verbatim"
    assert not FORBIDDEN.search(text_outside_quotes(text))
    assert FORBIDDEN.search(text_outside_quotes(text + "This is safe.\n"))
