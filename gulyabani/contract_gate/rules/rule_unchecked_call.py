"""Rule 4 - result of a low-level call is not checked.

CATCHES
  ``.call`` (including the old ``.call.value(x)(data)`` spelling),
  ``.delegatecall``, ``.staticcall`` or ``.send`` used as a bare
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
from ..solidity_text import IDENT, split_statements, split_top_level

RULE_ID = "unchecked_call"
PLAIN_WORDS = (
    "The result of a low-level call is ignored, so a call that failed could go unnoticed and the "
    "contract may carry on as if it had worked."
)
TITLE = "Result of a low-level call is not checked"

# Also the pre-0.7 spelling: ``target.call.value(x)(data)`` and ``target.call.gas(g)(data)``.
CALL_RE = re.compile(r"\.\s*(call|delegatecall|staticcall|send)\s*(?:\{|\(|\.\s*(?:value|gas)\s*\()")
HANDLED_START = re.compile(r"^\s*(require|assert|if|while|return|revert)\b")


_TYPE_WORDS = ("bool", "bytes", "memory", "calldata", "payable")


def _flag_name(left: str):
    """Name that receives the success flag, or None when the flag is thrown away.

    The success flag is always the FIRST value returned by a low-level call:
      ``bool ok = ...``            -> ok
      ``(bool ok, bytes memory d) = ...`` -> ok
      ``(, bytes memory d) = ...``        -> None  (the flag is skipped)
      ``(bool, bytes memory d) = ...``    -> None  (typed, but never named)
    The data variable must never be mistaken for the flag.
    """
    head = left.strip()
    if head.startswith("(") and head.endswith(")"):
        first = split_top_level(head[1:-1])[0]
    else:
        first = head
    words = [w for w in re.findall(IDENT, first) if w not in _TYPE_WORDS]
    return words[-1] if words else None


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
            flag = _flag_name(text[:assign])
            if flag is None:
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"The success flag of .{kind}() is discarded. If the call fails, "
                    "execution continues as if it had worked.",
                    HIGH if kind != "send" else MEDIUM, confidence, [(s, e)]))
                continue
            rest = masked[e:fn.body_end]
            if not re.search(rf"\b{re.escape(flag)}\b", rest):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"The success flag '{flag}' from .{kind}() is never used afterwards.",
                    HIGH, confidence, [(s, e)]))
    return findings
