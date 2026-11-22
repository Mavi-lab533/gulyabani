"""Rule 4 - result of a low-level call is not checked.

CATCHES
  ``.call``, ``.delegatecall``, ``.staticcall`` or ``.send`` used as a bare
  statement (the success flag is thrown away), or whose success flag is stored
  in a variable that is never used afterwards in the function.

MISSES (known limits)
  - A flag that is used in a way that does not stop execution (for example
    stored but never acted on, yet mentioned later).
  - Inline assembly ``call(...)``.
  - ``.send`` on a user-defined object whose ``send`` method is not the
    address method: reported as "uncertain" for that reason.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import HIGH, LIKELY, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import IDENT, split_statements

RULE_ID = "unchecked_call"
TITLE = "Result of a low-level call is not checked"

CALL_RE = re.compile(r"\.\s*(call|delegatecall|staticcall|send)\s*(?:\{|\()")
HANDLED_START = re.compile(r"^\s*(require|assert|if|while|return|revert)\b")


def _first_assignment(text: str, call_pos: int):
    for m in re.finditer(r"=(?![=>])", text[:call_pos]):
        if m.start() > 0 and text[m.start() - 1] in "!<>=":
            continue
        return m.start()
    return None


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        statements = split_statements(masked, fn.body_start, fn.body_end)
        for index, (s, e) in enumerate(statements):
            text = masked[s:e]
            call = CALL_RE.search(text)
            if not call or HANDLED_START.match(text):
                continue
            kind = call.group(1)
            confidence = UNCERTAIN if kind == "send" else LIKELY
            assign = _first_assignment(text, call.start())
            if assign is None:
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"The success flag of .{kind}() is discarded. If the call fails, "
                    "execution continues as if it had worked.",
                    HIGH if kind != "send" else MEDIUM, confidence, [(s, e)]))
                continue
            left = text[:assign]
            names = [w for w in re.findall(IDENT, left)
                     if w not in ("bool", "bytes", "memory", "calldata", "payable")]
            if not names:
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"The result of .{kind}() is assigned to nothing, so success is never checked.",
                    HIGH, confidence, [(s, e)]))
                continue
            flag = names[0]
            rest = masked[e:fn.body_end]
            if not re.search(rf"\b{re.escape(flag)}\b", rest):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"The success flag '{flag}' from .{kind}() is never used afterwards.",
                    HIGH, confidence, [(s, e)]))
    return findings
