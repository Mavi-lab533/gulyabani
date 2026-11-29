"""Rule 8 - randomness taken from values the block producer can influence.

CATCHES
  A block value (``block.timestamp``, ``block.number``, ``block.difficulty``,
  ``block.prevrandao``, ``block.coinbase``, ``blockhash(...)``, ``now``) that
  is turned into a number with ``%`` or a hash, either in the same statement or
  after being stored in a variable first. A block value stored directly in a
  variable named like a seed or random number is reported as well.

  Plain time checks (``require(block.timestamp >= deadline)``) are NOT
  reported: they do not turn the block value into an outcome.

MISSES (known limits)
  - Weak randomness built from other sources (``msg.sender``, ``tx.gasprice``,
    the contract's own balance) or from a value passed in by the caller.
  - A block value that travels through several functions or through storage
    before it is used.
  - Commit-reveal schemes that are done correctly are not recognised either;
    a human has to decide whether the block value is only one ingredient.
"""

import re
from typing import Dict, List, Tuple

from ..context import ScanContext
from ..finding import HIGH, LIKELY, MEDIUM, Finding
from ..solidity_text import name_tokens
from ._common import assigned_name, statements_of

RULE_ID = "randomness"
PLAIN_WORDS = (
    "A random number built from block values could be influenced by whoever produces the block, "
    "so an outcome that depends on it may be predictable."
)
TITLE = "Randomness derived from block data"

BLOCK = re.compile(
    r"\bblock\s*\.\s*(?:timestamp|number|difficulty|prevrandao|coinbase|basefee|gaslimit)\b"
    r"|\bblockhash\s*\(|\bnow\b"
)
# A remainder by a big power of two or by type(uintN).max only wraps a counter (for example a 32-bit time
# stamp); it does not make a small random number.
TURNS_INTO_NUMBER = re.compile(
    r"%(?!\s*(?:2\s*\*\*\s*(?:1[6-9]|[2-9]\d|\d{3,})\b|type\s*\(\s*u?int\d+\s*\)\s*\.\s*max\b))"
    r"|\bkeccak256\s*\(|\bsha256\s*\(|\bsha3\s*\(")
RANDOM_TOKENS = {"random", "rand", "seed", "lucky", "winner", "lottery", "entropy", "dice"}


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        tainted: Dict[str, Tuple[int, int]] = {}
        for s, e in statements_of(ctx, fn):
            text = masked[s:e]
            name = assigned_name(text)
            has_source = bool(BLOCK.search(text))
            used = [v for v in tainted if re.search(rf"\b{re.escape(v)}\b", text)]

            if has_source and TURNS_INTO_NUMBER.search(text):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' turns a block value into a number. The block producer "
                    "(and anyone who can wait and choose when to send) can steer it.",
                    HIGH, LIKELY, [(s, e)]))
            elif used and TURNS_INTO_NUMBER.search(text):
                origin = tainted[used[0]]
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' stores a block value in '{used[0]}' and later turns it "
                    "into a number. The block producer can steer it.",
                    HIGH, LIKELY, [origin, (s, e)]))
            elif has_source and name and set(name_tokens(name)) & RANDOM_TOKENS:
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{name}' looks like a random value but is set from block data.",
                    MEDIUM, LIKELY, [(s, e)]))

            if name and (has_source or used):
                tainted[name] = tainted[used[0]] if used else (s, e)
    return findings
