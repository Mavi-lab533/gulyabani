"""The Stage 1 floor of the Extension Gate (Group 27b): AI answers may raise a verdict, never lower it.

Unit tests for the Judge and the card, one scripted-AI end-to-end scenario, and the cache version.
Synthetic data only. No real network and no live AI.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from gulyabani import store
from gulyabani.constants import RULESET_VERSION
from gulyabani.court.judge import COULD_NOT_BE_CHECKED, STAGE1_BENIGN_NOTE, STAGE1_FLOOR_NOTE, UNSURE_REASON, judge
from gulyabani.db import open_db, run_migrations
from gulyabani.models import AgentResponse, Excerpt, MaliciousListInfo, Verdict, XRayCard
from gulyabani.pipeline import decide_cache
from gulyabani.xray_card import render_card
from tests.card_helpers import archive_for
from tests.court_helpers import SETTINGS, sig
from tests.e2e import prepare
from tests.judge_helpers import HIGH, LOW, MEDIUM, agent, ex, grimoire_of, metadata

NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "2026-11-16T10:00:00+00:00", 720, False)
A_JS = "extension/src/a.js"
B_JS = "extension/src/b.js"
REWORDED = (
    "AI reviewers judged these Stage 1 signals benign. They stay listed because AI cannot lower deterministic checks."
)
FLOOR_WORDING = (
    "The AI court's result was lower than these Stage 1 checks. They stay listed because AI cannot lower deterministic checks."
)


def run(bundle, hunter=None, advocate=None, signals=(), **extra):  # type: ignore[no-untyped-def]
    return judge(bundle, hunter, advocate, list(signals), hard_proof=False, settings=SETTINGS, **extra)


# --- the Judge ---------------------------------------------------------------------------------------------------------


def test_the_note_has_the_reworded_text() -> None:
    assert STAGE1_BENIGN_NOTE == REWORDED


def test_both_agents_clean_on_a_signal_gives_suspicious_with_the_note() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    signal = sig("raw_ip", MEDIUM, None, None, "203.0.113.5")
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), [signal])
    assert (v.verdict, v.confidence, v.stage1_signals_note) == ("suspicious", 0.7, REWORDED)


def test_a_floor_win_keeps_the_court_citations_and_adds_the_stage_one_ones() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"), metadata(2, "203.0.113.5", MEDIUM))
    signal = sig("raw_ip", MEDIUM, None, None, "203.0.113.5")
    v = run(bundle, agent("malicious", bundle, [1]), None, [signal])  # a weak accusation: the court says clean
    assert v.verdict == "suspicious" and v.citations == [1, 2]
    assert any("raw ip (medium)" in r for r in v.reasons)
    # Group 27c: an agent accused, so the models did not judge the signals benign. Old assertion: == REWORDED.
    assert v.stage1_signals_note == FLOOR_WORDING


def test_the_benign_wording_needs_no_accuser_and_two_proven_defenders() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    signal = sig("raw_ip", MEDIUM, None, None, "203.0.113.5")
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), [signal])
    assert v.verdict == "suspicious" and v.stage1_signals_note == REWORDED


def test_the_other_wording_is_used_when_an_agent_accused() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    signal = sig("raw_ip", MEDIUM, None, None, "203.0.113.5")
    v = run(bundle, agent("malicious", bundle, [1]), agent("clean", bundle, [1]), [signal])
    assert v.verdict == "suspicious" and v.stage1_signals_note == FLOOR_WORDING
    assert STAGE1_FLOOR_NOTE == FLOOR_WORDING


def test_unsure_answers_with_a_signal_give_the_floor_not_could_not_be_checked() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM))
    unsure = AgentResponse("clean", 0.5, ["The evidence is ambiguous."], [])
    v = run(bundle, unsure, unsure, [sig("raw_ip", MEDIUM, None, None, "203.0.113.9")])
    assert (v.verdict, v.confidence) == ("suspicious", 0.7)
    assert v.reasons[0] == UNSURE_REASON  # the unsure court answer stays listed
    assert v.stage1_signals_note == ""  # the models did not judge the signal benign


def test_unsure_answers_with_a_signal_set_no_note_and_the_card_keeps_the_unsure_reason() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM))
    unsure = AgentResponse("clean", 0.5, ["The evidence is ambiguous."], [])
    signal = sig("raw_ip", MEDIUM, None, None, "203.0.113.5")
    v = run(bundle, unsure, unsure, [signal])
    assert v.verdict == "suspicious" and v.stage1_signals_note == ""
    card = card_of(v, [signal], bundle)
    assert UNSURE_REASON.removeprefix(COULD_NOT_BE_CHECKED) in card.skipped_checks
    assert REWORDED not in card.notes and FLOOR_WORDING not in card.notes


def test_unsure_answers_without_signals_are_still_could_not_be_checked() -> None:
    bundle = grimoire_of(ex(1, severity=MEDIUM))
    unsure = AgentResponse("clean", 0.5, ["The evidence is ambiguous."], [])
    v = run(bundle, unsure, unsure, [])
    assert v.verdict == "unscanned" and v.stage == "stage2"


def test_a_skipped_check_without_signals_is_not_lifted_by_the_floor() -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), [], skipped_checks=["A check was skipped."])
    assert v.verdict == "unscanned"


def test_failure_signals_are_not_a_floor() -> None:
    failure = sig("scan_error", LOW, None, None, "The identity check could not be completed.", could_not_be_checked=True)
    assert run(grimoire_of(), signals=[failure]).verdict == "unscanned"


def test_the_floor_uses_signals_not_excerpt_severities() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="indeterminate"))
    v = run(bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), [])
    assert v.verdict == "clean"  # no signal, no floor; excerpt severity alone does not make one


def test_the_floor_does_not_lower_a_malicious_court_result() -> None:
    bundle = grimoire_of(ex(1, severity=HIGH, reach="reachable"))
    v = run(bundle, agent("malicious", bundle, [1]), None, [sig("raw_ip", LOW, None, None, "10.0.0.1")])
    assert v.verdict == "malicious" and v.stage1_signals_note == ""


# --- the card ----------------------------------------------------------------------------------------------------------


RAW_IP = sig("raw_ip", MEDIUM, A_JS, 3, "const host = '203.0.113.5';")
CHILD = sig("child_process", MEDIUM, B_JS, 7, "cp.exec(cmd);")


def cited_excerpt() -> Excerpt:
    """Excerpt 1: line 3 of a.js, the line of the RAW_IP signal."""
    return Excerpt(1, A_JS, 3, 3, "const host = '203.0.113.5';", reachability="reachable",
                   stage1_severity=MEDIUM, kind="code")  # type: ignore[arg-type]


def card_of(verdict: Verdict, signals, bundle=None) -> XRayCard:  # type: ignore[no-untyped-def]
    return render_card("acme.tool", "Acme Tool", "1.0.0", verdict, bundle=bundle, signals=signals,
                       malicious_list=NOT_LISTED, archive=archive_for(signals, bundle))


def test_a_suspicious_card_shows_stage_one_signals_that_no_cited_excerpt_shows() -> None:
    bundle = grimoire_of(cited_excerpt())
    card = card_of(Verdict("suspicious", 0.7, [], [1], "stage1"), [RAW_IP, CHILD], bundle)
    assert [(f.file_path, f.start_line) for f in card.findings] == [(A_JS, 3), (B_JS, 7)]
    assert card.findings[0].excerpt_number == 1 and card.findings[1].excerpt_number is None


def test_a_signal_that_a_cited_excerpt_already_shows_is_listed_once() -> None:
    card = card_of(Verdict("suspicious", 0.7, [], [1], "stage1"), [RAW_IP], grimoire_of(cited_excerpt()))
    assert [(f.file_path, f.start_line) for f in card.findings] == [(A_JS, 3)]


@pytest.mark.parametrize("kind", ["clean", "unscanned"])
def test_clean_and_unscanned_cards_list_stage_one_signals_too(kind: str) -> None:
    card = card_of(Verdict(kind, 0.0, [], [], "stage1"), [RAW_IP, CHILD])  # type: ignore[arg-type]
    assert sorted(f.technical for f in card.findings) == ["child process", "raw IP address"]


def test_an_unscanned_verdict_next_to_signals_shows_them_and_never_says_clean() -> None:
    verdict = Verdict("unscanned", 0.0, ["Could not be checked: a check was skipped."], [], "stage1")
    card = card_of(verdict, [RAW_IP])
    assert card.verdict.verdict == "unscanned" and [f.technical for f in card.findings] == ["raw IP address"]
    assert "Verdict: Could not be checked (unscanned)" in card.to_text() and "Verdict: Clean" not in card.to_text()


def test_a_card_with_no_signals_has_no_findings() -> None:
    assert card_of(Verdict("unscanned", 0.0, [], [], "stage1"), []).findings == []


# --- end to end with a scripted AI -------------------------------------------------------------------------------------------


class BothCleanAdapter:
    """A fake AI: both agents answer "clean" and quote the first quotable line of the first excerpt."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def call(self, system_prompt: str, user_prompt: str, schema: dict[str, Any], max_tokens: int) -> dict[str, Any]:
        self.calls.append(user_prompt)
        lines = user_prompt.split("\n")
        for index, line in enumerate(lines):
            match = re.match(r"^\[#(\d+)\] ", line)
            if not match:
                continue
            for text in lines[index + 1:]:
                if not text:
                    break
                quote = text.strip()
                if len(quote) >= 10 and "`" not in quote:
                    return {"verdict": "clean", "confidence": 0.8, "reasons": [f"It only has `{quote}`."],
                            "citations": [int(match.group(1))]}
        raise AssertionError("The scripted AI found no excerpt to quote.")


def test_both_agents_clean_on_a_medium_signal_still_gives_suspicious_and_lists_the_signal(tmp_path: Path) -> None:
    adapter = BothCleanAdapter()
    run_ = prepare(tmp_path, "evil_twin", adapter=adapter)  # its strongest signal is a medium evil_twin signal
    card = run_.scan(no_ai=False)
    assert len(adapter.calls) == 2 and card.ai_unavailable is False
    assert card.verdict.verdict == "suspicious" and card.verdict.confidence == 0.7
    assert card.findings and any(f.technical == "evil twin" for f in card.findings)
    assert REWORDED in card.notes
    assert "Verdict: Suspicious" in card.to_text() and "Verdict: Clean" not in card.to_text()


# --- the cache version ---------------------------------------------------------------------------------------------------------


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "cache.db")
    run_migrations(connection)
    yield connection
    connection.close()


def test_the_ruleset_version_was_raised_for_the_floor() -> None:
    assert RULESET_VERSION == "11"  # "11" live-window review and audit triage, "10" independent set; "5" in Group 27b (the floor), "6" in Group 28b, "7" yaml-scan fix, "8" loopback and prose lines, "9" first measurement


def test_a_card_stored_under_the_older_ruleset_is_analysed_again(conn: sqlite3.Connection) -> None:
    vid, sha = "acme.tool@1.0.0", "a" * 64
    verdict = Verdict("clean", 0.8, [], [], "stage2")
    store.save_archive_hash(conn, vid, sha)
    store.save_verdict(conn, vid, verdict, SETTINGS, hard_proof=False)
    store.save_card(conn, vid, render_card("acme.tool", "Tool", "1.0.0", verdict, malicious_list=NOT_LISTED))
    assert decide_cache(conn, vid, sha, SETTINGS, hard_proof_now=False).reuse is True
    conn.execute("UPDATE verdicts SET ruleset_version = '4'")
    decision = decide_cache(conn, vid, sha, SETTINGS, hard_proof_now=False)
    assert (decision.reuse, decision.reason) == (False, "the rules changed")


def test_a_card_stored_under_ruleset_six_is_analysed_again(conn: sqlite3.Connection) -> None:
    vid, sha = "acme.tool@1.0.0", "b" * 64
    verdict = Verdict("clean", 0.8, [], [], "stage2")
    store.save_archive_hash(conn, vid, sha)
    store.save_verdict(conn, vid, verdict, SETTINGS, hard_proof=False)
    store.save_card(conn, vid, render_card("acme.tool", "Tool", "1.0.0", verdict, malicious_list=NOT_LISTED))
    conn.execute("UPDATE verdicts SET ruleset_version = '6'")
    decision = decide_cache(conn, vid, sha, SETTINGS, hard_proof_now=False)
    assert (decision.reuse, decision.reason) == (False, "the rules changed")


def test_a_rescan_replaces_a_version_four_verdict(tmp_path: Path) -> None:
    run_ = prepare(tmp_path, "possessed")
    run_.scan(no_ai=True)
    conn = run_.open()
    conn.execute("UPDATE verdicts SET ruleset_version = '4'")
    conn.commit()
    conn.close()
    run_.scan(no_ai=True)
    conn = run_.open()
    try:
        stored = store.load_verdict(conn, run_.vid)
    finally:
        conn.close()
    assert stored is not None and stored.ruleset_version == RULESET_VERSION
