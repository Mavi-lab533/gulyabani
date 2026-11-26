"""Rule 7 - tx.origin used for authorization.

CATCHES
  Any statement or modifier using ``tx.origin``:
  - compared with something other than msg.sender -> high (phishing risk:
    a malicious contract the owner calls can pass this check);
  - compared with msg.sender (an "is a human wallet" check) -> low;
  - any other use -> medium, uncertain.

MISSES (known limits)
  - Indirect use, e.g. ``tx.origin`` copied into a variable that is checked
    later (the copy is reported as "uncertain", the later check is not).
  - ``tx.origin`` inside inline assembly (``origin()``).
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import HIGH, LIKELY, LOW, MEDIUM, UNCERTAIN, Finding

RULE_ID = "tx_origin"
PLAIN_WORDS = (
    "Using tx.origin to decide who is allowed could let a contract that the owner calls pass the "
    "check on the owner's behalf."
)
TITLE = "tx.origin used for authorization"

ORIGIN = re.compile(r"tx\s*\.\s*origin")


def _statement_bounds(masked: str, pos: int):
    start = max(masked.rfind(";", 0, pos), masked.rfind("{", 0, pos), masked.rfind("}", 0, pos)) + 1
    ends = [i for i in (masked.find(";", pos), masked.find("{", pos)) if i != -1]
    end = min(ends) + 1 if ends else len(masked)
    return start, end


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    seen = set()
    for m in ORIGIN.finditer(masked):
        s, e = _statement_bounds(masked, m.start())
        if (s, e) in seen:
            continue
        seen.add((s, e))
        text = masked[s:e]
        compared = re.search(
            r"tx\s*\.\s*origin\s*(==|!=)\s*([^)&|;,{]+)|([^(&|;,{]+?)\s*(==|!=)\s*tx\s*\.\s*origin",
            text)
        if compared:
            other = (compared.group(2) or compared.group(3) or "").strip()
            if re.fullmatch(r"msg\s*\.\s*sender", other):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    "tx.origin == msg.sender only checks that the caller is a plain "
                    "wallet. It is not authorization and breaks smart-contract wallets.",
                    LOW, LIKELY, [(s, e)]))
            else:
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    "Authorization based on tx.origin can be passed by any contract "
                    "the legitimate user is tricked into calling (phishing).",
                    HIGH, LIKELY, [(s, e)]))
        else:
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                "tx.origin is used in a way this rule cannot classify. If it feeds "
                "an authorization decision it is unsafe.",
                MEDIUM, UNCERTAIN, [(s, e)]))
    return findings
