"""Rule registry. Add a rule by creating a module and listing it here."""

from . import (
    rule_access_control,
    rule_ai_injection,
    rule_arbitrary_external_call,
    rule_arithmetic,
    rule_delegatecall,
    rule_denial_of_service,
    rule_fallback,
    rule_front_running,
    rule_oracle,
    rule_randomness,
    rule_reentrancy,
    rule_selfdestruct,
    rule_time_dependence,
    rule_tx_origin,
    rule_unchecked_call,
    rule_uninitialized_storage,
    rule_unlimited_approval,
)

RULES = [
    rule_access_control,
    rule_unlimited_approval,
    rule_reentrancy,
    rule_unchecked_call,
    rule_delegatecall,
    rule_tx_origin,
    rule_arithmetic,
    rule_randomness,
    rule_front_running,
    rule_selfdestruct,
    rule_oracle,
    rule_fallback,
    rule_arbitrary_external_call,  # Group 25a
    rule_ai_injection,  # Group 25a: text that talks to reviewers (a red flag, never trust)
    rule_denial_of_service,  # ruleset 11: a payment that must succeed can block everyone
    rule_uninitialized_storage,  # ruleset 12: pre-0.5 local struct that points at slot 0
    rule_time_dependence,  # ruleset 12: exact calendar time compared with block.timestamp
]


def plain_words_for(rule_id: str) -> str:
    """The one-sentence plain-words text for a finding's rule id, or "" when there is none.

    Covers every registered rule and every correlated finding ("correlation:<a>+<b>")."""
    from ..correlation import CORRELATION_PLAIN_WORDS, PREFIX

    for rule in RULES:
        if rule.RULE_ID == rule_id:
            return rule.PLAIN_WORDS
    if rule_id.startswith(PREFIX):
        return CORRELATION_PLAIN_WORDS.get(rule_id[len(PREFIX):], "")
    return ""
