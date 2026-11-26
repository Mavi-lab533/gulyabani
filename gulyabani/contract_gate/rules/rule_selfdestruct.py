"""Rule 10 - selfdestruct that can be reached by the wrong caller.

CATCHES
  ``selfdestruct(...)`` (and the old name ``suicide(...)``) inside a function:
    - callable from outside with no access modifier and no caller comparison:
      anyone can destroy the contract and take its balance (high);
    - callable from outside with a modifier this rule cannot classify
      (medium, uncertain);
    - guarded by an access check: the owner can still destroy it (low,
      uncertain), which users of the contract should know;
    - inside an internal or private function (medium, uncertain): whoever
      calls that function decides.

MISSES (known limits)
  - selfdestruct inside inline assembly, or reached only through
    ``delegatecall`` to another contract.
  - Whether the guard itself is correct (a modifier trusted by its name).
  - Since the Cancun upgrade (EIP-6780) selfdestruct no longer removes the code
    of an existing contract; it still sends the balance. That does not make
    an open selfdestruct harmless.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import HIGH, LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ._common import access_state, statements_of

RULE_ID = "selfdestruct"
PLAIN_WORDS = (
    "A selfdestruct could let the contract be removed and its balance sent away, and the check on "
    "who may call it is missing, unclear or held by one account."
)
TITLE = "selfdestruct in the contract"

DESTRUCT = re.compile(r"\b(selfdestruct|suicide)\s*\(")


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        hits = [(s, e) for s, e in statements_of(ctx, fn) if DESTRUCT.search(masked[s:e])]
        if not hits:
            continue
        span = hits[0]
        if not fn.callable_from_outside():
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' is not callable from outside but destroys the contract. "
                "Whoever can reach it decides; check every caller.",
                MEDIUM, UNCERTAIN, [span]))
            continue
        state = access_state(ctx, fn)
        if state == "open":
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' can be called by anyone and destroys the contract, sending "
                "its balance to the chosen address.",
                HIGH, LIKELY, [span]))
        elif state == "unknown":
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' destroys the contract and uses modifier(s) this rule "
                "cannot confirm are access checks. Verify them by hand.",
                MEDIUM, UNCERTAIN, [span]))
        else:
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' lets a privileged caller destroy the contract and take its "
                "balance. Users should know this power exists.",
                LOW, UNCERTAIN, [span]))
    return findings
