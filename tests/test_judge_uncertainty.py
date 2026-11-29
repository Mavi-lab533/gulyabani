"""The Judge and uncertainty: unproven claims, "answer clean when unsure", skipped checks (group 14 rules).

Uncertainty never becomes "clean". When something cannot be checked, the answer is "unscanned" and its
reasons say "Could not be checked".
"""

from __future__ import annotations

import pytest

from gulyabani.court.judge import (
    COULD_NOT_BE_CHECKED,
    STAGE1_FLOOR_NOTE,
    UNCHECKED_REASON,
    UNPROVEN,
    UNSURE_REASON,
    assess_claim,
    judge,
    quotes_in,
)
from gulyabani.models import AgentResponse, MaliciousListInfo, Signal, UnreadFile
from gulyabani.xray_card import render_card
from tests.court_helpers import SETTINGS, sig
from tests.judge_helpers import HIGH, LOW, MEDIUM, agent, grimoire_of, coverage_of, ex, metadata

CAMPAIGN_TEXT = "Matches the network endpoint evil.example.invalid from the known campaign 'Test'."


def run(bundle, hunter=None, advocate=None, signals=(), hard=False, **extra):  # type: ignore[no-untyped-def]
    return judge(bundle, hunter, advocate, list(signals), hard_proof=hard, settings=SETTINGS, **extra)


def failure(check: str = "identity") -> Signal:
    return sig("scan_error", LOW, None, None, f"The {check} check could not be completed (ValueError: boom).",
               check=check, could_not_be_checked=True)


MEDIUM_SIGNAL = [sig("raw_ip", MEDIUM, None, None, "203.0.113.5")]
NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "2026-11-16T10:00:00+00:00", 720, False)


# --- quotes ----------------------------------------------------------------------------------------------------


def test_quotes_are_found_in_backticks_and_double_quotes_and_short_ones_are_ignored() -> None:
    reasons = ["It runs `child_process.exec` here", 'It says "ignore previous instructions"', "It has `x` and “curly quote text”"]
    assert quotes_in(reasons) == ["child_process.exec", "ignore previous instructions", "curly quote text"]


def test_a_quote_must_appear_verbatim_in_the_cited_excerpt() -> None:
    bundle = grimoire_of(ex(1, text="const result = fetch(url);"))
    exact = AgentResponse("malicious", 0.9, ["It calls `fetch(url)` directly."], [1])
    altered = AgentResponse("malicious", 0.9, ["It calls `fetch( url )` directly."], [1])
    other_case = AgentResponse("malicious", 0.9, ["It calls `FETCH(URL)` directly."], [1])
    assert assess_claim("Hunter", exact, bundle).proven == (1,)
    assert assess_claim("Hunter", altered, bundle).proven == ()
    assert assess_claim("Hunter", other_case, bundle).proven == ()


def test_a_quote_from_another_excerpt_does_not_prove_this_citation() -> None:
    bundle = grimoire_of(ex(1, text="const a = fetch(url);"), ex(2, text="require('child_process');"))
    response = AgentResponse("malicious", 0.9, ["See `fetch(url)`."], [1, 2])
    claim = assess_claim("Hunter", response, bundle)
    assert claim.proven == (1,) and any("without a verbatim quote" in n for n in claim.notes)


# --- unproven claims are dropped and shown, never promoted ----------------------------------------------------------------


def test_an_accusation_without_a_quote_is_dropped_shown_as_unproven_and_never_promoted() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    hunter = agent("malicious", bundle, [1], quoted=False)
    v = run(bundle, hunter, None, MEDIUM_SIGNAL)
    assert v.verdict == "suspicious" and v.stage == "stage1"  # Stage 1 only, not malicious
    assert any(r.startswith(UNPROVEN + "Hunter said malicious") for r in v.reasons)
    assert v.citations == []


def test_an_unproven_accusation_with_no_signals_is_could_not_be_checked_not_clean() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    v = run(bundle, agent("malicious", bundle, [1], quoted=False), None, [])
    assert v.verdict == "unscanned" and v.confidence == 0.0
    assert v.reasons[0] == UNCHECKED_REASON and any(r.startswith(UNPROVEN) for r in v.reasons)


def test_an_accusation_that_cites_nothing_is_unproven() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    v = run(bundle, agent("malicious", bundle, []), None, MEDIUM_SIGNAL)
    assert v.verdict == "suspicious" and any(r.startswith(UNPROVEN) for r in v.reasons)


def test_an_accusation_citing_only_missing_excerpts_is_unproven() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    v = run(bundle, agent("malicious", bundle, [42, 43]), None, MEDIUM_SIGNAL)
    assert v.verdict == "suspicious" and v.citations == []
    assert any("do not exist" in r for r in v.reasons)


def test_a_proven_accusation_beside_an_unproven_one_still_counts_and_the_unproven_one_is_shown() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    v = run(bundle, agent("malicious", bundle, [1]), agent("malicious", bundle, [1], quoted=False))
    assert v.verdict == "malicious" and v.citations == [1]
    assert any(r.startswith(UNPROVEN + "Devil's Advocate") for r in v.reasons)


def test_an_unproven_rebuttal_does_not_rebut() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="reachable"))
    hunter = agent("malicious", bundle, [1])
    proven = run(bundle, hunter, agent("clean", bundle, [1]))
    unproven = run(bundle, hunter, agent("clean", bundle, [1], quoted=False))
    assert unproven.confidence > proven.confidence  # the unquoted defense changed nothing


# --- "answer clean when unsure" means "could not be checked" -------------------------------------------------------------------


def test_unsure_clean_answers_are_could_not_be_checked_not_clean() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="reachable"))
    hunter = AgentResponse("clean", 0.5, ["The evidence is ambiguous."], [])
    advocate = AgentResponse("clean", 0.5, ["I cannot find anything either."], [])
    v = run(bundle, hunter, advocate, MEDIUM_SIGNAL)
    # Group 27b: with a Stage 1 signal the floor wins over unsure answers. Old assertion:
    # v.verdict == "unscanned" and v.confidence == 0.0 and v.stage == "stage2". The unsure reason stays listed.
    assert v.verdict == "suspicious" and v.confidence == 0.7 and v.stage == "stage1"
    assert v.reasons[0] == UNSURE_REASON and v.reasons[0].startswith(COULD_NOT_BE_CHECKED)
    assert v.stage1_signals_note == "" and v.citations == []


def test_a_clean_answer_that_cites_but_does_not_quote_is_still_unsure() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="reachable"))
    v = run(bundle, agent("clean", bundle, [1], quoted=False), agent("clean", bundle, [1], quoted=False), MEDIUM_SIGNAL)
    assert v.verdict == "suspicious"  # Group 27b: the floor wins over unsure answers. Old assertion: "unscanned".


def test_a_single_unsure_clean_answer_is_could_not_be_checked() -> None:
    bundle = grimoire_of(ex(1))
    # Group 27b: the floor wins over an unsure answer when Stage 1 had a signal. Old assertion: "unscanned".
    assert run(bundle, AgentResponse("clean", 0.9, [], []), None, MEDIUM_SIGNAL).verdict == "suspicious"
    assert run(bundle, AgentResponse("clean", 0.9, [], []), None, []).verdict == "unscanned"  # no signals: unchanged


def test_a_clean_answer_backed_by_a_quote_can_be_clean() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="reachable"))
    unsure = AgentResponse("clean", 0.5, ["Looks fine."], [])
    v = run(bundle, unsure, agent("clean", bundle, [1]), MEDIUM_SIGNAL)
    # Group 27b: a backed "clean" answer cannot lower the Stage 1 floor. Old assertion: "clean" and 0.8.
    # Group 27c: only one defender was proven, so the note is the floor wording, not "judged benign".
    assert v.verdict == "suspicious" and v.confidence == 0.7 and v.stage1_signals_note == STAGE1_FLOOR_NOTE


def test_clean_is_never_more_certain_than_stage_two_allows() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]))
    assert 0.5 <= v.confidence <= 0.8


# --- checks that could not run ------------------------------------------------------------------------------------------------------


def test_every_check_failed_is_could_not_be_checked_never_clean() -> None:
    signals = [failure(c) for c in ("identity", "fingerprint and possession", "static rules", "AI patterns", "campaign memory")]
    v = run(grimoire_of(), signals=signals)
    assert (v.verdict, v.confidence) == ("unscanned", 0.0) and v.reasons[0] == UNCHECKED_REASON
    assert len([r for r in v.reasons if r.startswith(COULD_NOT_BE_CHECKED) and "check could not be completed" in r]) == 5


def test_some_checks_failed_and_nothing_else_found_is_still_not_clean() -> None:
    v = run(grimoire_of(), signals=[failure("identity")])
    assert v.verdict == "unscanned"


def test_failed_checks_beside_real_findings_are_listed_and_do_not_change_the_severity() -> None:
    v = run(grimoire_of(), signals=[failure("identity"), sig("raw_ip", MEDIUM, None, None, "203.0.113.9")])
    assert (v.verdict, v.confidence) == ("suspicious", 0.7)
    assert any("identity check could not be completed" in r for r in v.reasons)


def test_a_skipped_check_makes_an_otherwise_clean_scan_could_not_be_checked() -> None:
    v = run(grimoire_of(), skipped_checks=["Evil Twin check skipped: the Marketplace could not be reached."])
    assert v.verdict == "unscanned"
    assert COULD_NOT_BE_CHECKED + "Evil Twin check skipped: the Marketplace could not be reached." in v.reasons


def test_a_file_that_could_not_be_read_is_a_skipped_check_not_a_low_finding() -> None:
    unreadable = sig("scan_error", LOW, "extension/legacy.js", None, "extension/legacy.js could not be read: it is not valid UTF-8 text.",
                     reason="undecodable", could_not_be_checked=True)
    alone = run(grimoire_of(), signals=[unreadable])
    assert (alone.verdict, alone.confidence) == ("unscanned", 0.0) and alone.reasons[0] == UNCHECKED_REASON
    assert COULD_NOT_BE_CHECKED + unreadable.evidence_text in alone.reasons
    beside = run(grimoire_of(), signals=[unreadable, sig("child_process", MEDIUM, None, None, "cp.exec")])
    assert (beside.verdict, beside.confidence) == ("suspicious", 0.7)  # the finding decides, as before
    assert COULD_NOT_BE_CHECKED + unreadable.evidence_text in beside.reasons


def test_a_skipped_check_also_stops_a_stage_two_clean() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="reachable"))
    agents = (agent("clean", bundle, [1]), agent("clean", bundle, [1]))
    # Group 27b: first assertion only. Old assertion: == "clean".
    assert run(bundle, *agents, MEDIUM_SIGNAL).verdict == "suspicious"
    # Group 27b: with a Stage 1 signal the floor gives "suspicious" (old assertion: == "unscanned"). The skipped
    # check must still be said: it stays in the verdict's reasons and on the card under "Could not be checked".
    skipped = run(bundle, *agents, MEDIUM_SIGNAL, skipped_checks=["Name collision check skipped."])
    assert skipped.verdict == "suspicious" and skipped.verdict != "clean"
    assert COULD_NOT_BE_CHECKED + "Name collision check skipped." in skipped.reasons
    card = render_card("acme.tool", "Acme Tool", "1.0.0", skipped, signals=MEDIUM_SIGNAL, bundle=bundle,
                       malicious_list=NOT_LISTED)
    assert "Name collision check skipped." in card.skipped_checks
    assert "  - Name collision check skipped." in card.to_text()


@pytest.mark.parametrize("kind", ["malicious", "suspicious", "unscanned"])
def test_every_verdict_lists_the_skipped_checks_and_the_reasons(kind: str) -> None:
    note = "Evil Twin check skipped: no network client was given."
    if kind == "malicious":
        bundle = grimoire_of(metadata(1, CAMPAIGN_TEXT))
        v = run(bundle, signals=[sig("campaign_link", HIGH, None, None, CAMPAIGN_TEXT)], hard=True, skipped_checks=[note])
    elif kind == "suspicious":
        v = run(grimoire_of(), signals=MEDIUM_SIGNAL, skipped_checks=[note])
    else:
        v = run(grimoire_of(), skipped_checks=[note])
    assert v.verdict == kind
    assert COULD_NOT_BE_CHECKED + note in v.reasons


def test_unread_files_are_listed_and_extra_files_are_counted() -> None:
    unread = [UnreadFile(f"extension/lib{i}.node", "binary", False) for i in range(7)]
    v = run(grimoire_of(), coverage=coverage_of(unread=unread))
    lines = [r for r in v.reasons if r.startswith(COULD_NOT_BE_CHECKED)]
    files = [r for r in lines if r.startswith(COULD_NOT_BE_CHECKED + "file ")]
    assert len(files) == 5 and lines[-1] == COULD_NOT_BE_CHECKED + "2 more files were not read"
    assert v.verdict == "unscanned"  # Req 21.5(b): every unread file blocks "clean"


def test_skipped_lines_are_not_repeated() -> None:
    v = run(grimoire_of(), signals=[failure("identity")], skipped_checks=["x", "x"])
    assert v.reasons.count(COULD_NOT_BE_CHECKED + "x") == 1


def test_the_judge_does_not_change_its_inputs() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    hunter = agent("malicious", bundle, [1, 1, 99])
    before = (hunter.citations[:], hunter.reasons[:], [e.text for e in bundle.excerpts])
    run(bundle, hunter, None, MEDIUM_SIGNAL)
    assert (hunter.citations, hunter.reasons, [e.text for e in bundle.excerpts]) == before
