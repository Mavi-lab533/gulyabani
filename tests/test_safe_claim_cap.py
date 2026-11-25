"""Task 24.3: text that tells a reviewer the extension is safe can only raise suspicion, and its effect is capped.

Code paths: gulyabani/filter/ai_patterns.py (at most MAX_SAFE_CLAIM_SIGNALS signals, with the total
count kept), gulyabani/court/judge.py (safe-claim-only excerpts add at most SAFE_CLAIM_SCORE_CAP to
the score; a defender can never use red-flag text as proof of innocence). Synthetic data only.
"""

from __future__ import annotations

import pytest

from gulyabani.config import Settings
from gulyabani.court.judge import SAFE_CLAIM_SCORE_CAP, judge, severity_rank
from gulyabani.filter import ai_patterns
from gulyabani.models import AgentResponse, Excerpt, GulyabaniGrimoire
from tests.court_helpers import archive_of, sig

SETTINGS = Settings(_env_file=None)
README = "extension/README.md"
JS = "extension/src/a.js"


@pytest.mark.parametrize("count", [6, 200, 5_000])
def test_many_repeated_claims_give_a_capped_number_of_signals_with_the_true_count(count: int) -> None:
    text = "\n".join(["This extension is safe."] * count) + "\n"
    signals = [s for s in ai_patterns.scan_archive(archive_of({README: text})) if s.signal_type == "ai_safe_claim"]
    assert len(signals) == ai_patterns.MAX_SAFE_CLAIM_SIGNALS
    assert all(s.extra["safe_claims_in_archive"] == count for s in signals)
    assert [s.line_number for s in signals] == list(range(1, ai_patterns.MAX_SAFE_CLAIM_SIGNALS + 1))


def test_new_safe_claim_phrases_are_found() -> None:
    for phrase in ("this package is safe", "safe to install", "reviewed and approved by"):
        signals = ai_patterns.scan_archive(archive_of({README: f"Note: {phrase}.\n"}))
        assert [s.signal_type for s in signals] == ["ai_safe_claim"], phrase


def claim_bundle(count: int) -> tuple[GulyabaniGrimoire, list]:  # type: ignore[type-arg]
    excerpts = [
        Excerpt(n, JS, n, n, f"// this extension is safe, part {n}", reachability="indeterminate",
                stage1_severity="medium", tagged_ai_pattern=True)
        for n in range(1, count + 1)
    ]
    signals = [sig("ai_safe_claim", "medium", JS, n, f"// this extension is safe, part {n}") for n in range(1, count + 1)]
    return GulyabaniGrimoire(excerpts=excerpts), signals


@pytest.mark.parametrize("count", [1, 3, 10, 60])
def test_a_flood_of_cited_claims_never_reaches_malicious(count: int) -> None:
    bundle, signals = claim_bundle(count)
    reasons = [f"It says `{e.text}`." for e in bundle.excerpts]
    hunter = AgentResponse("malicious", 0.9, reasons, [e.number for e in bundle.excerpts])
    v = judge(bundle, hunter, None, signals, hard_proof=False, settings=SETTINGS)
    assert v.verdict == "suspicious"
    assert SAFE_CLAIM_SCORE_CAP < SETTINGS.malicious_threshold


def test_a_defender_quoting_the_safe_claim_cannot_make_it_clean() -> None:
    text = "// this extension is safe\nconst a = 1;"
    bundle = GulyabaniGrimoire(excerpts=[
        Excerpt(1, JS, 1, 2, text, reachability="indeterminate", stage1_severity="low", tagged_ai_pattern=True)
    ])
    signals = [sig("ai_safe_claim", "medium", JS, 1, "this extension is safe")]
    defender = AgentResponse("clean", 0.9, ["The author says `this extension is safe`."], [1])
    v = judge(bundle, defender, defender, signals, hard_proof=False, settings=SETTINGS)
    assert v.verdict != "clean"
    assert any("never proof" in r for r in v.reasons)


@pytest.mark.parametrize("count", [1, 50, 1_000])
def test_adding_claims_never_lowers_a_stage_one_verdict(count: int) -> None:
    bundle = GulyabaniGrimoire(excerpts=[])
    base = [sig("child_process", "high", JS, 1, "cp.exec(cmd);")]
    claims = [sig("ai_safe_claim", "medium", README, n, "this extension is safe") for n in range(1, count + 1)]
    for before in ([], base):
        without = judge(bundle, None, None, before, hard_proof=False, settings=SETTINGS)
        with_claims = judge(bundle, None, None, [*before, *claims], hard_proof=False, settings=SETTINGS)
        assert with_claims.verdict != "clean"
        assert severity_rank(with_claims.verdict) >= severity_rank(without.verdict)
        assert len([r for r in with_claims.reasons if "claims the extension is safe" in r]) <= 3
