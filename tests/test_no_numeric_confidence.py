"""Task 24.5: human-facing card text shows no numeric confidence; plain evidence-strength words instead.

Code path: gulyabani/xray_card.py (evidence_strength, without_numeric_confidence, card_to_text) and
gulyabani/models.py (XRayCard.to_output_json labels the internal score). Synthetic data only.
"""

from __future__ import annotations

import json
import re

import pytest

from gulyabani.models import AgentResponse, MaliciousListInfo, Verdict
from gulyabani.xray_card import INTERNAL_SCORE_NOTE, render_card, without_numeric_confidence
from tests.court_helpers import archive_of, sig
from tests.judge_helpers import HIGH, MEDIUM, ex, grimoire_of

A_JS = "extension/src/a.js"
NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "2026-11-16T10:00:00+00:00", 60, False)
NUMBER_CONFIDENCE = re.compile(r"\d+(?:\.\d+)?\s*%|\bconfidence\b|\b0\.\d+\b", re.IGNORECASE)


def card(kind: str, **kw):  # type: ignore[no-untyped-def]
    verdict = Verdict(kind, 0.92 if kind != "unscanned" else 0.0, [], kw.pop("citations", []), "stage1")  # type: ignore[arg-type]
    return render_card("acme.tool", "Acme Tool", "1.2.3", verdict, malicious_list=NOT_LISTED,
                       unscanned_reason="Archive could not be read", **kw)


@pytest.mark.parametrize("kind", ["clean", "suspicious", "malicious", "unscanned"])
def test_card_text_has_no_numeric_confidence(kind: str) -> None:
    archive = archive_of({A_JS: "cp.exec(cmd);\n"})
    c = card(kind, signals=[sig("child_process", MEDIUM, A_JS, 1, "cp.exec(cmd);")], archive=archive)
    assert NUMBER_CONFIDENCE.search(c.to_text()) is None


@pytest.mark.parametrize(("severity", "word"), [(HIGH, "high"), (MEDIUM, "medium"), ("low", "low")])
def test_evidence_strength_is_a_plain_word_from_the_strongest_finding(severity: str, word: str) -> None:
    archive = archive_of({A_JS: "cp.exec(cmd);\n"})
    c = card("suspicious", signals=[sig("child_process", severity, A_JS, 1, "cp.exec(cmd);")], archive=archive)
    assert c.evidence_strength == word
    assert f"Evidence strength: {word}" in c.to_text()


def test_clean_and_could_not_be_checked_cards_have_no_evidence_strength() -> None:
    assert card("clean").evidence_strength is None
    assert card("unscanned").evidence_strength is None
    assert "Evidence strength" not in card("unscanned").to_text()


def test_the_json_keeps_the_internal_score_and_labels_it() -> None:
    data = json.loads(card("suspicious").to_output_json())
    assert data["verdict"]["confidence"] == 0.92
    assert data["internal_score_note"] == INTERNAL_SCORE_NOTE
    assert "not a probability" in INTERNAL_SCORE_NOTE


def test_numbers_of_confidence_in_ai_text_are_removed_but_quotes_stay() -> None:
    text = "I am 92% sure it is bad: `cp.exec(cmd);` (confidence 0.95)."
    out = without_numeric_confidence(text)
    assert "92%" not in out and "0.95" not in out and "`cp.exec(cmd);`" in out


def test_a_percent_sign_inside_a_quote_is_kept() -> None:
    assert without_numeric_confidence("It runs `x = 50% sure`.") == "It runs `x = 50% sure`."


def test_the_debate_summary_shows_no_numeric_confidence() -> None:
    excerpt = ex(1, path=A_JS, text="cp.exec(cmd);", severity=MEDIUM)
    bundle = grimoire_of(excerpt)
    hunter = AgentResponse("malicious", 0.97, ["I am 97% confident: `cp.exec(cmd);` runs a program."], [1])
    archive = archive_of({A_JS: "cp.exec(cmd);\n"})
    c = card("suspicious", citations=[1], bundle=bundle, hunter=hunter, archive=archive,
             signals=[sig("child_process", MEDIUM, A_JS, 1, "cp.exec(cmd);")])
    assert c.debate_summary is not None and "`cp.exec(cmd);`" in c.debate_summary
    assert NUMBER_CONFIDENCE.search(c.to_text()) is None


def test_unproven_claims_show_no_numeric_confidence() -> None:
    verdict = Verdict("unscanned", 0.0, ["Unproven: Hunter said malicious with no quoted evidence. Claim: 99% sure it steals keys"], [], "stage2")
    c = render_card("acme.tool", "Acme Tool", "1.2.3", verdict, malicious_list=NOT_LISTED)
    assert c.unproven_claims and "99%" not in c.to_text()
