"""Pipeline orchestration. For now: the Stage 2 trigger rule (Req 16.2 to 16.5).

Later tasks add the rest of the orchestrator here.
"""

from __future__ import annotations

from collections.abc import Iterable

from gulyabani.models import Signal

# Req 16.2, 16.3: these signals are hard proof. The AI may not overturn them.
HARD_PROOF_SIGNAL_TYPES = frozenset({"campaign_link", "malicious_list_match"})
STAGE2_SEVERITIES = frozenset({"medium", "high"})


def has_hard_proof(signals: Iterable[Signal]) -> bool:
    """True if any signal is a campaign link or an Open VSX malicious-list match."""
    return any(s.signal_type in HARD_PROOF_SIGNAL_TYPES for s in signals)


def should_trigger_stage2(signals: Iterable[Signal], no_ai: bool) -> bool:
    """Whether Stage 2 (Hunter, Gulyabani, AI-assisted Judge) runs.

    True only when all of these hold: `no_ai` is false, at least one signal is
    medium or high, and there is no hard proof. Low-only signals and hard proof
    skip Stage 2. The result depends only on the severities, the hard-proof
    types and `no_ai`, so the same input always gives the same answer (Req 16.5).
    """
    if no_ai:
        return False
    items = list(signals)
    if has_hard_proof(items):
        return False
    return any(s.severity in STAGE2_SEVERITIES for s in items)
