"""Rule 3 - state is changed after an external call (reentrancy).

CATCHES
  In an externally callable function without a reentrancy-guard modifier: a
  low-level ``.call`` (with or without value) followed, later in the same
  function, by a write to a contract-level variable (assignment, +=, -=,
  delete, push/pop).

MISSES (known limits)
  - Cross-function and cross-contract reentrancy, and read-only reentrancy.
  - Calls made through interfaces (``token.transfer`` with hooks, ERC777,
    callbacks): only low-level ``.call`` is recognised.
  - ``.transfer`` / ``.send`` (2300 gas) are deliberately not treated as
    reentrancy vectors.
  - State written through an internal function called after the external call.
  - Local variables that shadow a state variable's name can cause a false
    alarm; variables inherited from another file are not known.
  - A guard implemented by hand (a boolean lock) is not recognised, so such a
    function is reported and a human must confirm.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import HIGH, LIKELY, Finding
from ..solidity_text import split_statements, variable_write_pattern

RULE_ID = "reentrancy"
PLAIN_WORDS = (
    "State is changed after an external call, so a called contract could re-enter this function "
    "before the update and may see or use old values."
)
TITLE = "State changed after an external call"

# Also the pre-0.7 spelling ``msg.sender.call.value(x)("")``.
LOW_LEVEL_CALL = re.compile(r"\.\s*call\s*(?:\{|\(|\.\s*(?:value|gas)\s*\()")


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    mutable = [n for n, k in ctx.state_vars.items() if k == "mutable"]
    if not mutable:
        return findings
    patterns = {n: variable_write_pattern(n) for n in mutable}

    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside():
            continue
        if any("reentran" in m for m in fn.modifiers):
            continue
        statements = split_statements(masked, fn.body_start, fn.body_end)
        call_span = None
        for s, e in statements:
            text = masked[s:e]
            if call_span is None:
                if LOW_LEVEL_CALL.search(text):
                    call_span = (s, e)
                continue
            for name, pattern in patterns.items():
                if pattern.search(text):
                    findings.append(ctx.finding(
                        RULE_ID, TITLE,
                        f"In '{fn.name}', the state variable '{name}' is written after "
                        "a low-level external call. A malicious receiver can re-enter "
                        "before this update. Update state first, then call.",
                        HIGH, LIKELY, [call_span, (s, e)]))
                    call_span = None
                    break
            if call_span is None:
                break
    return findings
