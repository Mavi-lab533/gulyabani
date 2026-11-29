"""Rule 16 - an uninitialized local struct that points at storage slot 0.

CATCHES
  A local variable of a struct type that is declared with no ``memory`` or ``storage`` keyword
  and no value (``NameRecord newRecord;``) in a pre-0.5 contract. Before 0.5 such a variable
  is a storage pointer to slot 0, so writing to its members overwrites the first state
  variables of the contract. High, likely, when a member is assigned in the same function;
  medium, uncertain, when it is only declared.

MISSES (known limits)
  - Uninitialized local arrays and mappings (only structs declared in the same file are known).
  - A struct declared in another file or inherited from one.
  - Contracts with no pragma, or whose pragma also allows 0.5 or later (0.5 rejects the code).
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import HIGH, LIKELY, MEDIUM, UNCERTAIN, Finding
from .rule_arithmetic import pragma_is_before
from ._common import statements_of

RULE_ID = "uninitialized_storage"
PLAIN_WORDS = (
    "A local struct variable has no value and no data location, so before Solidity 0.5 it could "
    "point at the first storage slot and overwrite other variables."
)
TITLE = "Uninitialized local struct points at storage slot 0"

STRUCT = re.compile(r"\bstruct\s+([A-Za-z_$][\w$]*)\s*\{")


def scan(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    if not pragma_is_before(masked, 5):
        return []
    structs = set(STRUCT.findall(masked))
    if not structs:
        return []
    names = "|".join(re.escape(n) for n in sorted(structs))
    declaration = re.compile(rf"\s*(?:{names})\s+([A-Za-z_$][\w$]*)\s*;?\s*")
    findings: List[Finding] = []
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        spans = statements_of(ctx, fn)
        for s, e in spans:
            m = declaration.fullmatch(masked[s:e])
            if not m:
                continue
            var = m.group(1)
            member = re.compile(rf"(?<![\w.$]){re.escape(var)}\s*\.\s*[\w$]+\s*(?:=(?!=)|[-+*/]=)")
            written = any(member.search(masked[a:b]) for a, b in spans)
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"In '{fn.name}', '{var}' is a struct with no 'memory' or 'storage' keyword and no value. "
                "Before Solidity 0.5 it points at storage slot 0, so "
                + ("the assignment to its members overwrites the first state variables of the contract."
                   if written else "writing to its members would overwrite the first state variables."),
                HIGH if written else MEDIUM, LIKELY if written else UNCERTAIN, [(s, e)]))
            break
    return findings
