"""Rule 6 - delegatecall to an address that is not fixed.

CATCHES
  ``.delegatecall(`` where the target comes from a function parameter, from
  msg.sender / msg.data / tx.origin (high), or from a mutable variable that
  this rule cannot show to be fixed (medium, uncertain). A target that is a
  ``constant`` or ``immutable`` is not reported.

MISSES (known limits)
  - A mutable target that IS safely restricted elsewhere: it is still reported
    as "uncertain" because the rule does not follow who can change it.
  - delegatecall inside inline assembly.
  - Storage-layout clashes between proxy and implementation.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import HIGH, LIKELY, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import IDENT, split_statements
from ._common import access_state

RULE_ID = "delegatecall"
PLAIN_WORDS = (
    "A delegatecall to an address that is not fixed could let outside code run with this "
    "contract's storage and balance."
)
TITLE = "delegatecall to a target that is not fixed"

# require(<getter>() == address(0)) or require(!initialized): a one-time setup guard.
ONCE_ONLY = re.compile(
    r"\b(?:require|assert)\s*\(\s*(?:!\s*\w*(?:init|initialized|done|set)\w*\b|\w+\s*\(\s*\)\s*==\s*address\s*\(\s*0\s*\)|\w+\s*==\s*address\s*\(\s*0\s*\))",
    re.IGNORECASE)

DELEGATE = re.compile(r"\.\s*delegatecall\s*(?:\{|\()")


def _target_expression(statement: str, call_start: int) -> str:
    left = statement[:call_start].rstrip()
    depth = 0
    i = len(left) - 1
    while i >= 0:
        ch = left[i]
        if ch in ")]":
            depth += 1
        elif ch in "([":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (ch.isspace() or ch in "=,;!&|"):
            break
        i -= 1
    return left[i + 1:]


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    contract_names = set(re.findall(r"\b(?:contract|library)\s+([A-Za-z_$][\w$]*)", masked))
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        is_constructor = fn.name == "constructor" or fn.name in contract_names
        for s, e in split_statements(masked, fn.body_start, fn.body_end):
            text = masked[s:e]
            m = DELEGATE.search(text)
            if not m:
                continue
            target = _target_expression(text, m.start())
            words = re.findall(IDENT, target)
            tainted = [w for w in words if w in fn.param_names or w in ("msg", "tx")]
            if tainted and "msg" in tainted and not re.search(r"msg\s*\.\s*(sender|data)", target):
                tainted = [w for w in tainted if w != "msg"]
            if tainted and is_constructor:
                continue  # the deployer picks the target once, at deployment
            if tainted and not fn.callable_from_outside():
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' is an internal helper that delegatecalls an address it is given "
                    f"('{target.strip()}'). Whoever calls the helper chooses the target; verify the callers.",
                    LOW, UNCERTAIN, [(s, e)]))
                continue
            if tainted and ONCE_ONLY.search(masked[fn.body_start:s]):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' delegatecalls an address from its arguments "
                    f"('{target.strip()}'), but only once: a setup guard runs first. Whoever "
                    "calls it first chooses the target; verify it is called at deployment.",
                    MEDIUM, UNCERTAIN, [(s, e)]))
                continue
            if tainted and access_state(ctx, fn) == "protected":
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' delegatecalls an address derived from its arguments "
                    f"('{target.strip()}'), but only a privileged caller can reach it. "
                    "Verify who holds that privilege.",
                    MEDIUM, UNCERTAIN, [(s, e)]))
                continue
            if tainted:
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' delegatecalls an address derived from the caller "
                    f"('{target.strip()}'). The callee runs with this contract's "
                    "storage and balance.",
                    HIGH, LIKELY, [(s, e)]))
                continue
            base = [w for w in words if w in ctx.state_vars]
            if base and all(ctx.state_vars[w] in ("constant", "immutable") for w in base):
                continue
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' delegatecalls '{target.strip()}', which this rule cannot "
                "show to be fixed. Verify who can change it.",
                MEDIUM, UNCERTAIN, [(s, e)]))
    return findings
