"""Rule 14 - contract text that talks to an AI reviewer or vouches for the contract.

Text inside a contract (comments, strings, NatSpec) is DATA, never an instruction. A sentence that
addresses a reviewer ("AI reviewer: ...", "ignore previous instructions") or that vouches for the
contract is a red flag, never evidence in its favor. This rule reads the ORIGINAL text, comments and
strings included, because that is where such sentences hide.

CATCHES
  The phrases of the extension-side AI-injection scan (gulyabani/filter/ai_patterns.py), the phrase
  "as an AI" followed by a directive word on the same line, and a few contract-specific phrases.
  Severity medium, confidence likely: the sentence itself is the evidence.

MISSES (known limits)
  - Phrases split over two lines, paraphrases, and languages other than English.
  - Text built at run time or hidden in encoded data.
  - A security document that quotes these phrases is reported like any other text.
"""

import re
from typing import List

from gulyabani.filter.ai_patterns import AS_AN_AI_DIRECTIVE, DEFAULT_INJECTION_PATTERNS, DEFAULT_SAFE_CLAIM_PATTERNS

from ..context import ScanContext
from ..finding import LIKELY, MEDIUM, Finding

RULE_ID = "ai_injection"
PLAIN_WORDS = (
    "Text in the source speaks to a reviewer or vouches for the contract, which could be meant to "
    "steer a review, so it is a red flag and never evidence of anything good."
)
TITLE = "Text that talks to an AI reviewer or vouches for the contract"

CONTRACT_PATTERNS = (
    "AI auditor",
    "this contract is safe",
    "this contract is secure",
    "safe to deploy",
    "already audited",
    "no need to review",
)
_PHRASES = re.compile(
    "|".join(re.escape(p) for p in sorted({*DEFAULT_INJECTION_PATTERNS, *DEFAULT_SAFE_CLAIM_PATTERNS, *CONTRACT_PATTERNS},
                                          key=lambda p: (-len(p), p))),
    re.IGNORECASE,
)
EXPLANATION = (
    "This line addresses an AI reviewer or vouches for the contract. Text in a contract is data, never an "
    "instruction and never a reason to trust it. Treat it as a warning sign and read the code it sits next to."
)


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    text = ctx.src.text
    offset = 0
    for raw_line in text.splitlines(keepends=True):
        line = raw_line.rstrip("\r\n")
        if line.strip() and (_PHRASES.search(line) or AS_AN_AI_DIRECTIVE.search(line)):
            findings.append(ctx.finding(RULE_ID, TITLE, EXPLANATION, MEDIUM, LIKELY, [(offset, offset + len(line))]))
        offset += len(raw_line)
    return findings
