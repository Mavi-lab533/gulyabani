"""Property tests for the Stage 1 floor (Group 27b). No AI, no network.

The comments below do not use the `Property N` numbering on purpose: `tests/test_property_coverage.py` checks that
exactly Properties 1 to 29 exist, and the plan has no number for these two.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.court.judge import judge, severity_rank, stage1_mapping
from gulyabani.models import MaliciousListInfo, Signal, Verdict
from gulyabani.xray_card import render_card
from tests.card_helpers import archive_for
from tests.strategies import st_coverage, st_judge_inputs, st_judge_settings

NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "2026-11-16T10:00:00+00:00", 720, False)
PATH = "extension/src/a.js"


# Feature: core-detection-pipeline, Group 27b floor property 1: Whatever the agents answered, the verdict
# is never below the Stage 1 floor. A floor of "suspicious" or "malicious" is kept; hard proof is malicious.
@settings(max_examples=100, deadline=None)
@given(inputs=st_judge_inputs(), config=st_judge_settings(), coverage=st.one_of(st.none(), st_coverage()),
       hard=st.booleans(), skipped=st.lists(st.text(max_size=20), max_size=2))
def test_the_verdict_is_never_below_the_stage_one_floor(inputs, config, coverage, hard, skipped) -> None:  # type: ignore[no-untyped-def]
    bundle, hunter, advocate, signals = inputs
    floor = stage1_mapping(signals, bundle, config, uncertain=False)
    verdict = judge(bundle, hunter, advocate, signals, hard_proof=hard, settings=config, coverage=coverage,
                    skipped_checks=skipped)
    if floor.verdict in ("suspicious", "malicious"):
        assert severity_rank(verdict.verdict) >= severity_rank(floor.verdict)
        assert verdict.verdict != "clean"
    # With no signal that makes a floor, the floor claims nothing, so an uncertain answer stays uncertain.
    if skipped and floor.verdict not in ("suspicious", "malicious") and not hard:
        assert verdict.verdict != "clean"


@st.composite
def st_located_signals(draw) -> list[Signal]:  # type: ignore[no-untyped-def]
    kinds = st.sampled_from(["raw_ip", "child_process", "external_url", "ai_safe_claim", "ai_injection", "possession"])
    severities = st.sampled_from(["high", "medium", "low"])
    count = draw(st.integers(1, 8))
    return [Signal(draw(kinds), draw(severities), PATH, n, f"host{n}") for n in range(1, count + 1)]  # type: ignore[arg-type]


# Feature: core-detection-pipeline, Group 27b floor property 2: Every real Stage 1 signal is on the card, under
# every verdict word, because an AI answer may not remove a deterministic finding from the card.
@settings(max_examples=100, deadline=None)
@given(signals=st_located_signals(), kind=st.sampled_from(["clean", "suspicious", "malicious", "unscanned"]))
def test_every_stage_one_signal_is_still_on_the_card(signals, kind) -> None:  # type: ignore[no-untyped-def]
    verdict = Verdict(kind, 0.0 if kind == "unscanned" else 0.7, [], [], "stage1")  # type: ignore[arg-type]
    card = render_card("acme.tool", "Acme Tool", "1.0.0", verdict, signals=signals, malicious_list=NOT_LISTED,
                       archive=archive_for(signals))
    shown = {f.quote for f in card.findings}
    assert {s.evidence_text for s in signals} <= shown
