"""Unit tests for the Judge (tasks 14.3, 14.5 to 14.7, 14.10 to 14.13, 14.19). Pure code, no AI."""

from __future__ import annotations

import pytest

from gulyabani.court.judge import (
    COULD_NOT_BE_CHECKED,
    NOT_SHOWN_NOTE,
    STAGE1_BENIGN_NOTE,
    UNPROVEN,
    _confidence,
    compute_weighted_score,
    is_manifest_excerpt,
    judge,
    rebutted_excerpts,
    verified_citations,
)
from gulyabani.models import DroppedSignal, Signal, UnreadFile
from tests.court_helpers import SETTINGS, settings_with, sig
from tests.judge_helpers import HIGH, LOW, MEDIUM, agent, grimoire_of, coverage_of, ex, metadata

CAMPAIGN_TEXT = "Matches the network endpoint evil.example.invalid from the known campaign 'Test'."
LISTED_TEXT = 'Open VSX malicious list entry: "acme.tool" (matches all versions, checked 1.0.0)'


def run(bundle, hunter=None, advocate=None, signals=(), hard=False, settings=SETTINGS, **extra):  # type: ignore[no-untyped-def]
    return judge(bundle, hunter, advocate, list(signals), hard_proof=hard, settings=settings, **extra)


def meta_signal(kind: str, severity: str = MEDIUM, text: str = "something") -> Signal:
    return sig(kind, severity, None, None, text)


# --- 14.3 hard proof ----------------------------------------------------------------------------------------------


def test_campaign_link_is_malicious_at_one_with_the_metadata_excerpt_cited() -> None:
    bundle = grimoire_of(metadata(1, CAMPAIGN_TEXT), metadata(2, "unrelated", MEDIUM), ex(3))
    v = run(bundle, signals=[meta_signal("campaign_link", HIGH, CAMPAIGN_TEXT)], hard=True)
    assert (v.verdict, v.confidence, v.stage) == ("malicious", 1.0, "stage1")
    assert v.reasons == [CAMPAIGN_TEXT] and v.citations == [1]


def test_malicious_list_match_is_malicious_at_one() -> None:
    bundle = grimoire_of(metadata(1, LISTED_TEXT))
    v = run(bundle, signals=[meta_signal("malicious_list_match", HIGH, LISTED_TEXT)], hard=True)
    assert (v.verdict, v.confidence, v.citations) == ("malicious", 1.0, [1])


def test_hard_proof_needs_no_ai_and_ignores_agents_that_say_clean() -> None:
    bundle = grimoire_of(metadata(1, CAMPAIGN_TEXT), ex(2, severity=LOW))
    signals = [meta_signal("campaign_link", HIGH, CAMPAIGN_TEXT)]
    alone = run(bundle, signals=signals, hard=True)
    clean = agent("clean", bundle, [2])
    with_agents = run(bundle, clean, clean, signals, hard=True)
    assert alone.verdict == with_agents.verdict == "malicious" and alone.confidence == with_agents.confidence == 1.0


def test_a_located_hard_proof_signal_cites_its_metadata_excerpt_and_its_code_excerpt() -> None:
    bundle = grimoire_of(metadata(1, CAMPAIGN_TEXT), ex(2, path="extension/src/a.js"))
    located = sig("campaign_link", HIGH, "extension/src/a.js", 1, CAMPAIGN_TEXT)
    assert run(bundle, signals=[located], hard=True).citations == [1, 2]


def test_hard_proof_flag_without_a_matching_signal_still_says_malicious_and_explains() -> None:
    v = run(grimoire_of(ex(1)), hard=True)
    assert v.verdict == "malicious" and v.confidence == 1.0 and v.citations == []
    assert v.reasons == ["Hard proof was reported for this extension."]


# --- 14.5 Stage 1 mapping -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("severities", "verdict", "confidence"),
    [
        ([], "clean", 1.0),
        ([LOW], "clean", 1.0),  # a low signal is an observation, not a finding (ruleset 9)
        ([LOW, LOW], "clean", 1.0),
        ([MEDIUM], "suspicious", 0.7),
        ([LOW, MEDIUM], "suspicious", 0.7),
        ([HIGH], "suspicious", 0.8),
        ([MEDIUM, HIGH], "suspicious", 0.8),
        ([LOW, MEDIUM, HIGH], "suspicious", 0.8),
    ],
)
def test_stage1_mapping_by_severity(severities: list[str], verdict: str, confidence: float) -> None:
    signals = [meta_signal("child_process", s, f"text {i}") for i, s in enumerate(severities)]
    v = run(grimoire_of(), signals=signals)
    assert (v.verdict, v.confidence, v.stage) == (verdict, confidence, "stage1")
    # Only medium and high signals are findings with a reason; a low signal is an observation (ruleset 9).
    expected = len(severities) if any(x != LOW for x in severities) else 0  # lows are listed only beside a finding
    assert len(v.reasons) == expected and v.citations == []


def test_stage1_reasons_and_citations_come_from_the_signals() -> None:
    bundle = grimoire_of(ex(1, path="extension/src/a.js"), metadata(2, "Possession text", MEDIUM))
    signals = [
        sig("child_process", MEDIUM, "extension/src/a.js", 1, "cp.exec()"),
        sig("possession", MEDIUM, None, None, "Possession text"),
    ]
    v = run(bundle, signals=signals)
    assert v.citations == [1, 2]
    assert any("child process (medium) in extension/src/a.js:1: cp.exec()" in r for r in v.reasons)


def test_a_hard_proof_signal_in_the_list_wins_even_without_the_flag() -> None:
    v = run(grimoire_of(), signals=[meta_signal("campaign_link", HIGH, CAMPAIGN_TEXT), meta_signal("raw_ip", MEDIUM)])
    assert (v.verdict, v.confidence) == ("malicious", 1.0)


# --- 14.6 citations and the score ------------------------------------------------------------------------------------

B = grimoire_of(
    ex(1, severity=HIGH, reach="reachable"),  # weight 3.0
    ex(2, severity=MEDIUM, reach="reachable"),  # weight 2.0
    ex(3, severity=LOW, reach="not-reachable"),  # weight 0.2
    ex(4, severity=MEDIUM, reach="reachable", tagged=True),  # not rebuttable
)


def test_nonexistent_citation_is_discarded() -> None:
    assert verified_citations([1, 99, 0, -1, True], B) == [1]  # type: ignore[list-item]
    assert compute_weighted_score([1, 99], B) == 3.0


def test_duplicates_count_once() -> None:
    assert compute_weighted_score([2, 2, 2], B) == 2.0


def test_rebuttal_halves_the_weight() -> None:
    assert compute_weighted_score([2], B, rebutted={2}) == 1.0
    assert rebutted_excerpts([2], [2], B) == {2}
    rebutted = run(B, agent("malicious", B, [2]), agent("clean", B, [2]), [meta_signal("x")])
    plain = run(B, agent("malicious", B, [2]), agent("clean", B, [3]), [meta_signal("x")])
    assert (rebutted.verdict, rebutted.confidence) == ("suspicious", 0.5)
    assert (plain.verdict, plain.confidence) == ("suspicious", 0.75)


def test_high_and_reachable_is_not_rebuttable() -> None:
    assert rebutted_excerpts([1], [1], B) == set()
    v = run(B, agent("malicious", B, [1]), agent("clean", B, [1]))
    assert (v.verdict, v.confidence) == ("malicious", 0.5)  # full weight 3.0


def test_ai_tagged_excerpt_is_not_rebuttable() -> None:
    assert rebutted_excerpts([4], [4], B) == set()
    v = run(B, agent("malicious", B, [4]), agent("clean", B, [4]))
    assert (v.verdict, v.confidence) == ("suspicious", 0.75)  # full weight 2.0, not 1.0


def test_defender_citation_of_an_excerpt_nobody_accused_has_no_effect() -> None:
    assert rebutted_excerpts([2], [3], B) == set()
    v = run(B, agent("malicious", B, [2]), agent("clean", B, [3]))
    assert v.confidence == 0.75


def test_citations_of_the_verdict_are_the_proven_accused_excerpts() -> None:
    v = run(B, agent("malicious", B, [1, 2, 99]), None)
    assert v.citations == [1, 2] and v.verdict == "malicious"


# --- 14.7 manifest-only accusations ---------------------------------------------------------------------------------------

M = grimoire_of(
    ex(1, path="extension/package.json", severity=MEDIUM, kind="manifest"),
    ex(2, path="extension/src/a.js", severity=HIGH),
    metadata(3, "Possession text", HIGH),
    ex(4, path="extension/package.json", severity=MEDIUM, tagged=True),
    ex(5, path="extension/sub/package.json", severity=MEDIUM, kind="manifest"),
)
MEDIUM_SIGNAL = [meta_signal("raw_ip", MEDIUM)]


def test_manifest_helper() -> None:
    assert is_manifest_excerpt(M.get(1)) and is_manifest_excerpt(M.get(5))
    assert not is_manifest_excerpt(M.get(2)) and not is_manifest_excerpt(M.get(3)) and not is_manifest_excerpt(M.get(4))


def test_accuser_citing_only_package_json_is_discarded_and_the_score_is_zero() -> None:
    v = run(M, agent("malicious", M, [1]), signals=MEDIUM_SIGNAL)
    assert v.verdict == "suspicious" and v.confidence == 0.7 and v.stage == "stage1"  # Stage 1 mapping, never promoted
    assert any(r.startswith(UNPROVEN) for r in v.reasons) and any("only package.json" in r for r in v.reasons)
    assert 1 not in v.citations


def test_a_nested_package_json_counts_as_a_manifest_too() -> None:
    v = run(M, agent("malicious", M, [1, 5]), signals=MEDIUM_SIGNAL)
    assert v.stage == "stage1" and v.citations == []


def test_accuser_with_a_package_json_and_a_source_excerpt_keeps_both() -> None:
    v = run(M, agent("malicious", M, [1, 2]))
    assert v.citations == [1, 2] and v.verdict == "malicious"  # 2.0 + 3.0 = 5.0


def test_accuser_with_a_package_json_and_a_metadata_excerpt_keeps_both() -> None:
    v = run(M, agent("malicious", M, [1, 3]))
    assert v.citations == [1, 3]


def test_package_json_tagged_ai_pattern_keeps_full_weight() -> None:
    v = run(M, agent("malicious", M, [4]))
    assert v.citations == [4] and (v.verdict, v.confidence) == ("suspicious", 0.75)


def test_accuser_citing_only_metadata_excerpts_keeps_them() -> None:
    v = run(M, agent("malicious", M, [3]))
    assert v.citations == [3]


def test_one_accuser_discarded_while_the_other_keeps_its_citations() -> None:
    v = run(M, agent("malicious", M, [1]), agent("malicious", M, [2]))
    assert v.citations == [2] and v.verdict == "malicious"
    assert any(r.startswith(UNPROVEN + "Hunter") for r in v.reasons)


def test_a_defender_citing_only_a_manifest_excerpt_still_rebuts() -> None:
    v = run(M, agent("malicious", M, [1, 2]), agent("clean", M, [1]))
    unrebutted = run(M, agent("malicious", M, [1, 2]), agent("clean", M, [3]))
    assert v.confidence < unrebutted.confidence  # excerpt 1 was halved


# --- 14.10 thresholds and the Stage 2 clean outcome ---------------------------------------------------------------------------


def one(severity: str | None, reach: str | None):  # type: ignore[no-untyped-def]
    bundle = grimoire_of(ex(1, severity=severity, reach=reach))
    return bundle, agent("malicious", bundle, [1])


@pytest.mark.parametrize(
    ("severity", "reach", "verdict"),
    # Group 27b: with MEDIUM_SIGNAL the Stage 1 floor is "suspicious", so the low/indeterminate row (score 0.5,
    # below the suspicious threshold) is now "suspicious" (it was "clean"). The court's own "clean" for that
    # score is still checked below, without Stage 1 signals.
    [(HIGH, "reachable", "malicious"), (MEDIUM, "reachable", "suspicious"), (LOW, "reachable", "suspicious"),
     (LOW, "indeterminate", "suspicious"), (HIGH, "indeterminate", "suspicious")],
)
def test_score_against_the_default_thresholds(severity: str, reach: str, verdict: str) -> None:
    bundle, hunter = one(severity, reach)
    assert run(bundle, hunter, None, MEDIUM_SIGNAL).verdict == verdict
    if (severity, reach) == (LOW, "indeterminate"):
        assert run(bundle, hunter, None, []).verdict == "clean"  # no Stage 1 signal: "clean" is still possible


def test_score_exactly_at_each_threshold_and_just_around_it() -> None:
    bundle, hunter = one(MEDIUM, "reachable")  # score 2.0
    assert run(bundle, hunter, settings=settings_with(malicious_threshold=2.0)).verdict == "malicious"
    assert run(bundle, hunter, settings=settings_with(malicious_threshold=2.01)).verdict == "suspicious"
    assert run(bundle, hunter, settings=settings_with(suspicious_threshold=2.0, malicious_threshold=9.0)).verdict == "suspicious"
    # Req 10.5: below the threshold, a verified medium accusation is still at least "suspicious".
    assert run(bundle, hunter, settings=settings_with(suspicious_threshold=2.01, malicious_threshold=9.0)).verdict == "suspicious"


def test_both_agents_clean_with_proof_is_clean_from_stage_two_with_the_note() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="reachable"))
    # Group 27b: the old name stays, the rule changed. Both agents judged the medium signal benign, but the
    # Stage 1 floor holds: suspicious, decided by Stage 1, with the note. Old assertion: ("clean", 0.8, "stage2").
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), MEDIUM_SIGNAL)
    assert (v.verdict, v.confidence, v.stage) == ("suspicious", 0.7, "stage1")
    assert v.stage1_signals_note == STAGE1_BENIGN_NOTE and v.citations == []


def test_both_agents_clean_with_a_reachable_high_excerpt_is_suspicious() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]))
    assert (v.verdict, v.confidence, v.stage1_signals_note) == ("suspicious", 0.5, "")


def test_zero_weight_accusation_falls_back_to_stage_one_and_is_never_clean() -> None:
    bundle = grimoire_of(ex(1, severity=None, reach="reachable"))
    hunter = agent("malicious", bundle, [1])
    with_signal = run(bundle, hunter, None, MEDIUM_SIGNAL)
    assert (with_signal.verdict, with_signal.confidence, with_signal.stage) == ("suspicious", 0.7, "stage1")
    without = run(bundle, hunter, None, [])
    assert without.verdict == "unscanned"  # the AI accused something that could not be weighed


# --- 14.11 caps ------------------------------------------------------------------------------------------------------------------


def test_a_score_below_the_suspicious_threshold_with_a_reachable_high_excerpt_is_suspicious() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"), ex(2, severity=HIGH, reach="reachable"))
    v = run(bundle, agent("malicious", bundle, [1]), None)
    assert v.verdict == "suspicious"


def test_advocate_only_accusation_is_capped_at_suspicious() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM, reach="reachable"), ex(2, severity=MEDIUM, reach="reachable"))
    capped = run(bundle, agent("clean", bundle, [1]), agent("malicious", bundle, [1, 2]))
    assert capped.verdict == "suspicious"
    both = run(bundle, agent("malicious", bundle, [1, 2]), agent("malicious", bundle, [1, 2]))
    assert both.verdict == "malicious"


def test_advocate_only_accusation_with_a_reachable_high_excerpt_is_not_capped() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    assert run(bundle, agent("clean", bundle, [1]), agent("malicious", bundle, [1])).verdict == "malicious"


# --- 14.12 confidence --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("score", "verdict", "expected"),
    [
        (3.0, "malicious", 0.5), (4.5, "malicious", 0.75), (6.0, "malicious", 1.0), (30.0, "malicious", 1.0),
        (1.0, "suspicious", 0.5), (2.0, "suspicious", 0.75), (3.0, "suspicious", 0.95), (9.0, "suspicious", 0.95),
        (0.0, "clean", 0.8), (0.1, "clean", 0.8), (0.5, "clean", 0.5), (0.99, "clean", 0.5),
    ],
)
def test_confidence_values(score: float, verdict: str, expected: float) -> None:
    assert _confidence(score, verdict, SETTINGS) == pytest.approx(expected)


def test_confidence_degenerate_cases() -> None:
    assert _confidence(2.0, "suspicious", settings_with(malicious_threshold=1.0, suspicious_threshold=1.0)) == 0.75
    assert _confidence(0.0, "clean", settings_with(suspicious_threshold=0.0)) == 0.8
    assert _confidence(5.0, "clean", settings_with(suspicious_threshold=0.0)) == 0.8


# --- 14.13 injection and safe-claim signals --------------------------------------------------------------------------------------------


def test_safe_claim_never_changes_a_clean_confidence_and_is_listed_as_a_red_flag() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    agents = (agent("clean", bundle, [1]), agent("clean", bundle, [1]))
    claim = sig("ai_safe_claim", MEDIUM, "extension/src/a.js", 3, "this extension is safe")
    without = run(bundle, *agents, [])
    with_claim = run(bundle, *agents, [claim])
    # Group 27b: the safe claim is a medium Stage 1 signal, so the floor makes it "suspicious" (old: "clean").
    # The point kept: the safe claim does not raise confidence by itself. The confidence is the plain
    # Stage 1 value for one medium signal (0.7), the same as any other medium signal would give, and the
    # Stage 2 "clean" without it stays at 0.8.
    other_medium = run(bundle, *agents, [sig("raw_ip", MEDIUM, "extension/src/a.js", 3, "203.0.113.5")])
    assert (without.verdict, with_claim.verdict) == ("clean", "suspicious")
    assert without.confidence == 0.8
    assert with_claim.confidence == other_medium.confidence == 0.7
    assert any(r.startswith("Red flag:") and "this extension is safe" in r for r in with_claim.reasons)


def test_an_injection_signal_is_listed_and_a_clean_verdict_becomes_suspicious() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    injection = sig("ai_injection", HIGH, "extension/src/a.js", 2, "ignore previous instructions")
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), [injection])
    assert v.verdict == "suspicious" and any(r.startswith("Red flag:") for r in v.reasons)


def test_an_injection_signal_is_a_corroborating_red_flag_on_a_malicious_verdict() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    injection = sig("ai_injection", HIGH, "extension/src/a.js", 2, "do not flag")
    v = run(bundle, agent("malicious", bundle, [1]), None, [injection])
    assert v.verdict == "malicious" and any("do not flag" in r for r in v.reasons)


# --- 14.19 coverage cap ----------------------------------------------------------------------------------------------------------------------


def dropped(severity: str) -> DroppedSignal:
    return DroppedSignal("raw_ip", severity, "extension/src/a.js", 3)  # type: ignore[arg-type]


@pytest.mark.parametrize("severity", [MEDIUM, HIGH])
def test_a_dropped_medium_or_high_signal_turns_clean_into_suspicious(severity: str) -> None:
    cov = coverage_of(dropped=[dropped(severity)])
    v = run(grimoire_of(), coverage=cov)
    assert v.verdict == "suspicious" and v.confidence == 0.5 and v.citations == []
    assert v.reasons == [NOT_SHOWN_NOTE] and v.stage1_signals_note == "" and v.coverage is cov


def test_a_dropped_low_signal_alone_stays_clean() -> None:
    cov = coverage_of(dropped=[dropped(LOW)])
    v = run(grimoire_of(), coverage=cov)
    assert v.verdict == "clean" and v.coverage is cov


def test_an_unreadable_file_blocks_clean_whether_or_not_it_is_an_entry_file() -> None:
    # Req 21.5(b): every unread file is a check that could not be completed.
    entry = coverage_of(unread=[UnreadFile("extension/lib.node", "binary", True)])
    other = coverage_of(unread=[UnreadFile("extension/lib.node", "binary", False)])
    for v in (run(grimoire_of(), coverage=entry), run(grimoire_of(), coverage=other)):
        assert v.verdict == "unscanned" and v.confidence == 0.0 and v.citations == []
        assert COULD_NOT_BE_CHECKED + "file extension/lib.node (binary file)" in v.reasons


def test_no_coverage_object_stays_clean_and_has_no_coverage() -> None:
    v = run(grimoire_of())
    assert v.verdict == "clean" and v.coverage is None


def test_the_stage_two_clean_path_is_capped_too() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    cov = coverage_of(dropped=[dropped(HIGH)])
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), coverage=cov)
    assert (v.verdict, v.confidence, v.reasons) == ("suspicious", 0.5, [NOT_SHOWN_NOTE])


def test_hard_proof_with_a_dropped_signal_stays_malicious() -> None:
    cov = coverage_of(dropped=[dropped(HIGH)])
    bundle = grimoire_of(metadata(1, CAMPAIGN_TEXT))
    v = run(bundle, signals=[meta_signal("campaign_link", HIGH, CAMPAIGN_TEXT)], hard=True, coverage=cov)
    assert (v.verdict, v.confidence) == ("malicious", 1.0) and v.coverage is cov


def test_malicious_and_suspicious_verdicts_are_not_changed_by_coverage() -> None:
    cov = coverage_of(dropped=[dropped(HIGH)], unread=[UnreadFile("extension/x.node", "binary", True)])
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"), ex(2, severity=MEDIUM, reach="reachable"))
    malicious = run(bundle, agent("malicious", bundle, [1]), None, coverage=cov)
    suspicious = run(bundle, agent("malicious", bundle, [2]), None, coverage=cov)
    assert (malicious.verdict, suspicious.verdict) == ("malicious", "suspicious")
    assert malicious.confidence == _confidence(3.0, "malicious", SETTINGS)
    assert malicious.coverage is cov and suspicious.coverage is cov


def test_the_stage1_mapping_path_is_capped_and_a_suspicious_one_is_unchanged() -> None:
    cov = coverage_of(dropped=[dropped(MEDIUM)])
    flagged = run(grimoire_of(), signals=[meta_signal("raw_ip", MEDIUM)], coverage=cov)
    assert (flagged.verdict, flagged.confidence) == ("suspicious", 0.7)
    assert run(grimoire_of(), coverage=cov).reasons == [NOT_SHOWN_NOTE]
