"""Rule 17 - a decision that depends on an exact calendar time.

CATCHES
  A comparison of ``block.timestamp`` (or ``now``) with a fixed number of ten digits or more,
  which is a Unix time. A miner can move the block time by several seconds, so the moment when
  the condition changes is not exact. Medium, uncertain: for a sale or a lock that lasts weeks the
  shift is harmless, for a rule that must be exact it is not.

MISSES (known limits)
  - Deadlines kept in a variable or computed from ``block.timestamp + period``.
  - A comparison of the time with a value read from another contract.
  - Timestamps used as a source of randomness; the randomness rule looks at those.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import MEDIUM, UNCERTAIN, Finding
from ._common import statements_of

RULE_ID = "time_dependence"
PLAIN_WORDS = (
    "A decision depends on an exact calendar time, so a block time that a miner can shift by "
    "seconds may move the moment when it changes."
)
TITLE = "Exact calendar time compared with block.timestamp"

NOW = r"(?:block\s*\.\s*timestamp|\bnow\b)"
OP = r"(?:<=|>=|==|!=|<|>)"
UNIX = r"\d[\d_]{9,}"
COMPARE = re.compile(rf"{NOW}\s*{OP}\s*{UNIX}\b|\b{UNIX}\s*{OP}\s*{NOW}")


def scan(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    findings: List[Finding] = []
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        for s, e in statements_of(ctx, fn):
            if COMPARE.search(masked[s:e]):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' compares the block time with a fixed date. A miner can shift the "
                    "block time by several seconds, so the exact moment when this changes is not "
                    "fixed. That is harmless for a long period and wrong for a rule that must be exact.",
                    MEDIUM, UNCERTAIN, [(s, e)]))
                break
    return findings
