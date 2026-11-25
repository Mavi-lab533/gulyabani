"""Rule registry. Add a rule by creating a module and listing it here."""

from . import (
    rule_access_control,
    rule_ai_injection,
    rule_arbitrary_external_call,
    rule_arithmetic,
    rule_delegatecall,
    rule_fallback,
    rule_front_running,
    rule_oracle,
    rule_randomness,
    rule_reentrancy,
    rule_selfdestruct,
    rule_tx_origin,
    rule_unchecked_call,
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
]
