"""Unit tests for the Stage 2 trigger (task 11.4)."""

from __future__ import annotations

import itertools

import pytest

from gulyabani.models import Signal
from gulyabani.pipeline import has_hard_proof, should_trigger_stage2


def sig(signal_type: str, severity: str) -> Signal:
    return Signal(signal_type, severity, None, None, "x")  # type: ignore[arg-type]


LOW = sig("scan_error", "low")
MEDIUM = sig("child_process", "medium")
HIGH = sig("ai_injection", "high")
CAMPAIGN = sig("campaign_link", "high")
LISTED = sig("malicious_list_match", "high")


@pytest.mark.parametrize("no_ai", [False, True])
@pytest.mark.parametrize(
    "parts", [r for n in range(5) for r in itertools.combinations([LOW, MEDIUM, HIGH, CAMPAIGN, LISTED], n)]
)
def test_every_combination(parts: tuple[Signal, ...], no_ai: bool) -> None:
    risky = MEDIUM in parts or HIGH in parts
    proof = CAMPAIGN in parts or LISTED in parts
    assert should_trigger_stage2(list(parts), no_ai) == (risky and not proof and not no_ai)


def test_no_signals_does_not_trigger() -> None:
    assert should_trigger_stage2([], False) is False


def test_low_only_skips_stage2() -> None:
    assert should_trigger_stage2([LOW, LOW], False) is False


def test_medium_or_high_triggers() -> None:
    assert should_trigger_stage2([MEDIUM], False) is True
    assert should_trigger_stage2([LOW, HIGH], False) is True


def test_hard_proof_skips_stage2_even_with_other_risky_signals() -> None:
    assert should_trigger_stage2([HIGH, CAMPAIGN], False) is False
    assert should_trigger_stage2([MEDIUM, LISTED], False) is False


def test_no_ai_skips_stage2() -> None:
    assert should_trigger_stage2([HIGH], True) is False


def test_has_hard_proof() -> None:
    assert has_hard_proof([CAMPAIGN]) and has_hard_proof([LISTED])
    assert not has_hard_proof([HIGH, MEDIUM, LOW])
