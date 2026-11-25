"""Audit A1 (fixed in task 20.2): a verified accusation is never hidden.

Req 10.5: a verified accusation (an accuser cited the excerpt and its quote is proven) of
severity medium or high never gives "clean"; the verdict is at least "suspicious", also when
the score is below `suspicious_threshold` and when a defender cites the same excerpt. A weak
verified accusation (severity low) may stay "clean", but the X-Ray Card shows it in its notes
with the file, the line and the quote.

Code paths: gulyabani/court/judge.py (_judge_core, _serious_accusation) and
gulyabani/xray_card.py (render_card, weak_accusation_notes).

Synthetic, harmless data only. No AI, no network.
"""

from __future__ import annotations

import pytest

from gulyabani.court.judge import judge
from gulyabani.models import MaliciousListInfo
from gulyabani.xray_card import WEAK_ACCUSATION_NOTE, render_card
from tests.card_helpers import archive_for
from tests.court_helpers import SETTINGS
from tests.judge_helpers import HIGH, LOW, MEDIUM, agent, ex, grimoire_of

NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)


@pytest.mark.parametrize("severity", [MEDIUM, HIGH])
def test_a_verified_medium_or_high_accusation_below_the_threshold_is_suspicious(severity: str) -> None:
    # Not reachable: weight 2 * 0.2 = 0.4 or 3 * 0.2 = 0.6, both below suspicious_threshold 1.0.
    bundle = grimoire_of(ex(1, severity=severity, reach="not-reachable"))
    verdict = judge(bundle, agent("malicious", bundle, [1]), None, [], hard_proof=False, settings=SETTINGS)
    assert verdict.verdict == "suspicious"
    assert verdict.citations == [1]


def test_a_rebutted_medium_accusation_is_still_suspicious() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="not-reachable"))
    hunter, advocate = agent("malicious", bundle, [1]), agent("clean", bundle, [1])
    verdict = judge(bundle, hunter, advocate, [], hard_proof=False, settings=SETTINGS)
    assert verdict.verdict == "suspicious"


def test_an_unproven_medium_accusation_does_not_raise_the_verdict() -> None:
    # No quote: the claim is dropped as unproven and is never promoted (court rule).
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="not-reachable"))
    hunter = agent("malicious", bundle, [1], quoted=False)
    verdict = judge(bundle, hunter, None, [], hard_proof=False, settings=SETTINGS)
    assert verdict.verdict == "unscanned" and verdict.citations == []


def test_a_weak_low_accusation_may_stay_clean_but_is_shown_in_the_card_notes() -> None:
    excerpt = ex(1, severity=LOW, reach="indeterminate")  # weight 1 * 0.5 = 0.5
    bundle = grimoire_of(excerpt)
    hunter = agent("malicious", bundle, [1])
    verdict = judge(bundle, hunter, None, [], hard_proof=False, settings=SETTINGS)
    assert verdict.verdict == "clean" and verdict.citations == [1]

    # Task 24.1: the card re-verifies the quote against the file text, so the test gives it that text.
    card = render_card("acme.tool", "Tool", "1.0.0", verdict, hunter, None, bundle=bundle, malicious_list=NOT_LISTED,
                       archive=archive_for(bundle=bundle))
    expected = f'{WEAK_ACCUSATION_NOTE}: extension/src/a.js, line 1: "{excerpt.text}"'
    assert card.verdict.verdict == "clean"
    assert expected in card.notes
    assert f"Note: {expected}" in card.to_text()


def test_a_clean_card_without_accusations_has_no_weak_accusation_note() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    defender = agent("clean", bundle, [1])
    verdict = judge(bundle, defender, agent("clean", bundle, [1]), [], hard_proof=False, settings=SETTINGS)
    card = render_card("acme.tool", "Tool", "1.0.0", verdict, bundle=bundle, malicious_list=NOT_LISTED)
    assert verdict.verdict == "clean"
    assert not any(n.startswith(WEAK_ACCUSATION_NOTE) for n in card.notes)
