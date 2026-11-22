"""Rule registry. Add a rule by creating a module and listing it here."""

from . import (
    rule_access_control,
    rule_delegatecall,
    rule_reentrancy,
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
]
