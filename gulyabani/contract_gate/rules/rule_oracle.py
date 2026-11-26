"""Rule 11 - prices that one transaction can move, or that may be stale.

CATCHES
  1. A spot price computed from DEX pool reserves (``getReserves()`` and a
     division in the same function) or read from ``slot0()``. A flash loan can
     move such a price inside one transaction (medium).
  2. A Chainlink ``latestRoundData()`` call whose ``updatedAt`` value is
     dropped or never used afterwards: no freshness check, so a stalled feed
     is trusted (medium). The deprecated ``latestAnswer()`` is reported for the
     same reason.
  3. A share or price computed from ``balanceOf(address(this))``: someone can
     send tokens directly to change it (low, uncertain).

MISSES (known limits)
  - Whether the price answer is checked to be positive, or checked against
    ``answeredInRound``; sequencer-uptime checks on layer-2 networks.
  - Time-weighted prices that are still too short to resist manipulation.
  - Oracles with other interfaces, or a price taken from a parameter that the
    caller supplies.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import split_top_level
from ._common import statements_of

RULE_ID = "oracle"
PLAIN_WORDS = (
    "A price used here could be moved within one transaction or could be out of date, so decisions "
    "made on it may rest on a wrong value."
)
TITLE_SPOT = "Spot price can be moved inside one transaction"
TITLE_STALE = "Oracle answer is used without a freshness check"
TITLE_BALANCE = "Price or share derived from the contract's own token balance"

RESERVES = re.compile(r"\.\s*getReserves\s*\(")
SLOT0 = re.compile(r"\.\s*slot0\s*\(")
ROUND_DATA = re.compile(r"\.\s*latestRoundData\s*\(")
LATEST_ANSWER = re.compile(r"\.\s*latestAnswer\s*\(")
SELF_BALANCE = re.compile(r"\bbalanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)")
IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def _updated_at_missing(statement: str, rest: str) -> bool:
    eq = re.search(r"=(?![=>])", statement)
    left = statement[:eq.start()] if eq else ""
    open_idx = left.find("(")
    close_idx = left.rfind(")")
    if open_idx == -1 or close_idx <= open_idx:
        return True                       # result not destructured: cannot be using updatedAt
    parts = split_top_level(left[open_idx + 1:close_idx])
    if len(parts) < 4:
        return True
    words = IDENT_RE.findall(parts[3])
    names = [w for w in words if w not in ("uint256", "uint", "uint64", "uint80", "memory")]
    if not names:
        return True                       # the fourth value (updatedAt) is thrown away
    return not re.search(rf"\b{re.escape(names[-1])}\b", rest)


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        statements = statements_of(ctx, fn)
        has_division = any("/" in masked[s:e] for s, e in statements)
        for s, e in statements:
            text = masked[s:e]
            rest = masked[e:fn.body_end]

            if SLOT0.search(text):
                findings.append(ctx.finding(
                    RULE_ID, TITLE_SPOT,
                    f"'{fn.name}' reads slot0(), the current spot price of a pool. A flash "
                    "loan can move it inside one transaction.",
                    MEDIUM, LIKELY, [(s, e)]))
            elif RESERVES.search(text) and has_division:
                findings.append(ctx.finding(
                    RULE_ID, TITLE_SPOT,
                    f"'{fn.name}' reads pool reserves and divides to get a price. A flash "
                    "loan can move the reserves inside one transaction.",
                    MEDIUM, LIKELY, [(s, e)]))

            if ROUND_DATA.search(text) and _updated_at_missing(text, rest):
                findings.append(ctx.finding(
                    RULE_ID, TITLE_STALE,
                    f"'{fn.name}' calls latestRoundData() but never checks updatedAt, so a "
                    "stalled or halted feed is still trusted.",
                    MEDIUM, LIKELY, [(s, e)]))
            elif LATEST_ANSWER.search(text):
                findings.append(ctx.finding(
                    RULE_ID, TITLE_STALE,
                    f"'{fn.name}' uses latestAnswer(), which is deprecated and gives no "
                    "freshness information.",
                    MEDIUM, LIKELY, [(s, e)]))

            if SELF_BALANCE.search(text) and re.search(r"[/*]", text):
                findings.append(ctx.finding(
                    RULE_ID, TITLE_BALANCE,
                    f"'{fn.name}' computes a price or share from the contract's own token "
                    "balance. Tokens sent directly to the contract change the result "
                    "(a donation attack). Verify that the math accounts for this.",
                    LOW, UNCERTAIN, [(s, e)]))
    return findings
