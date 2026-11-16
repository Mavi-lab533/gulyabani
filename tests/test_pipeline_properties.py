"""Property test for the Stage 2 trigger (task 11.5)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.models import Signal
from gulyabani.pipeline import should_trigger_stage2
from tests.strategies import st_signal_list


def _expected(signals: list[Signal], no_ai: bool) -> bool:
    """The Req 16.2 to 16.4 rule written out independently of the implementation."""
    hard_proof = any(s.signal_type in ("campaign_link", "malicious_list_match") for s in signals)
    risky = any(s.severity in ("medium", "high") for s in signals)
    return risky and not hard_proof and not no_ai


# Feature: core-detection-pipeline, Property 18: Stage 2 trigger determinism. The same set
# of Filter signals always produces the same trigger outcome, which is true only when a
# medium or high signal exists, no hard proof exists, and --no-ai is not set.
@settings(max_examples=100)
@given(signals=st_signal_list(), no_ai=st.booleans(), seed=st.randoms())
def test_stage2_trigger_is_deterministic(signals: list[Signal], no_ai: bool, seed) -> None:
    outcome = should_trigger_stage2(signals, no_ai)
    assert outcome == should_trigger_stage2(list(signals), no_ai)
    shuffled = list(signals)
    seed.shuffle(shuffled)
    assert outcome == should_trigger_stage2(shuffled, no_ai)
    assert outcome == _expected(signals, no_ai)
