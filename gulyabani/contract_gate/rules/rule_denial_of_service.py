"""Rule 15 - denial of service through a payment that must succeed.

CATCHES
  1. ``require(x.send(...))``, ``assert(x.send(...))`` and the same with the call forms
     ``x.call{value: v}("")`` / ``x.call.value(v)("")``, where ``x`` is someone other than
     the caller. The function only continues when that receiver accepts the money, so one
     receiver that always refuses blocks the function for everyone (the classic auction and
     refund-loop bugs). Reported as medium, likely.
  2. A ``.transfer(...)`` to someone other than the caller inside a ``for`` or ``while``
     loop. ``transfer`` reverts when it fails, so one bad receiver stops the whole loop.
     Reported as medium, uncertain.

  3. A storage array that is cleared with ``x = new T[](0)``, ``delete x`` or ``x.length = 0`` while
     a function that can be called from outside makes it longer (``x.push(...)``, ``x.length += n``
     or ``x.length++``) with no access check. Clearing costs gas for every element, so an array that
     anyone can grow can become too large to clear within one block. Reported as medium,
     uncertain (ruleset 12).

  Receivers named like a fixed trusted address (owner, admin, treasury, wallet, beneficiary)
  are not reported, and neither is a payment to ``msg.sender`` (the caller only blocks
  themselves).

MISSES (known limits)
  - Loops whose only cost is gas: an unbounded array that is read, a large constant bound. Only
    failing payments and the clear-after-growth shape (3) are looked at.
  - A pull-payment pattern that is built by hand but still requires the push to succeed.
  - Payments made through an internal helper or an interface call.
  - A fixed receiver whose name does not look trusted is reported.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import LIKELY, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import find_matching
from ._common import access_state, statements_of

RULE_ID = "denial_of_service"
PLAIN_WORDS = (
    "A payment to another address has to succeed for this function to carry on, so one receiver "
    "that refuses the money could block the function for everyone."
)
TITLE = "A failing payment can block this function"
TITLE_CLEAR = "A storage array that anyone can grow is cleared in one transaction"

TRUSTED_RECEIVER = re.compile(r"(owner|admin|treasury|wallet|beneficiary|feerecipient|dev)", re.IGNORECASE)
CALLER = re.compile(
    r"^(?:payable\s*\(\s*)?(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\)|tx\s*\.\s*origin)\s*\)?$")
REQUIRED_PAYMENT = re.compile(
    r"\b(?:require|assert)\s*\(\s*(?P<target>[\w.\[\]()\s]+?)\s*\.\s*"
    r"(?:send\s*\(|call\s*\{|call\s*\.\s*(?:value|gas)\s*\()")
LOOP_START = re.compile(r"\b(?:for|while)\s*\(")
TRANSFER = re.compile(r"(?P<target>[\w.\[\]()]+?)\s*\.\s*transfer\s*\(")


def _is_other_party(target: str) -> bool:
    target = re.sub(r"\s+", "", target)
    if CALLER.match(target):
        return False
    return not TRUSTED_RECEIVER.search(target)


ARRAY_DECL = re.compile(r"\[\s*\]\s*(?:public|private|internal)?\s*([A-Za-z_$][\w$]*)\s*(?:;|=)")


def _storage_arrays(ctx: ScanContext) -> set:
    names = set(ARRAY_DECL.findall(ctx.src.masked))
    return {n for n in names if ctx.state_vars.get(n) == "mutable"}


def _clear_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    arrays = _storage_arrays(ctx)
    if not arrays:
        return []
    contract_names = set(re.findall(r"\b(?:contract|library)\s+([A-Za-z_$][\w$]*)", masked))
    out: List[Finding] = []
    for name in sorted(arrays):
        n = re.escape(name)
        grow = re.compile(rf"(?<![\w.$]){n}\s*\.\s*push\s*\(|(?<![\w.$]){n}\s*\.\s*length\s*(?:\+=|\+\+)")
        clear = re.compile(
            rf"(?<![\w.$]){n}\s*=\s*new\s+[\w.]+\s*\[\s*\]\s*\(\s*0\s*\)|\bdelete\s+{n}\s*;|"
            rf"(?<![\w.$]){n}\s*\.\s*length\s*=\s*0\b")
        growers = [f for f in ctx.functions
                   if f.has_body and f.callable_from_outside() and f.mutability not in ("view", "pure")
                   and access_state(ctx, f) == "open" and grow.search(masked[f.body_start:f.body_end])]
        if not growers:
            continue
        for fn in ctx.functions:
            if not fn.has_body or not fn.callable_from_outside() or fn.mutability in ("view", "pure"):
                continue
            if fn.name == "constructor" or fn.name in contract_names:
                continue  # runs once at deployment, before anyone can grow the array
            hit = next(((s, e) for s, e in statements_of(ctx, fn) if clear.search(masked[s:e])), None)
            if hit is None:
                continue
            out.append(ctx.finding(
                RULE_ID, TITLE_CLEAR,
                f"'{fn.name}' clears the storage array '{name}', which costs gas for every element, "
                f"and '{growers[0].name}' lets anyone make it longer. Once it is long enough, "
                "clearing can need more gas than one block holds and the clear can never succeed.",
                MEDIUM, UNCERTAIN, [hit]))
            break
    return out


def _loop_blocks(masked: str, start: int, end: int):
    """(block_start, block_end) of every for/while body inside masked[start:end]."""
    for m in LOOP_START.finditer(masked, start, end):
        close = find_matching(masked, m.end() - 1)
        if close == -1:
            continue
        j = close + 1
        while j < end and masked[j].isspace():
            j += 1
        if j < end and masked[j] == "{":
            block_end = find_matching(masked, j)
            if block_end != -1:
                yield j, block_end


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside():
            continue
        statements = statements_of(ctx, fn)
        reported = False
        for s, e in statements:
            for m in REQUIRED_PAYMENT.finditer(masked[s:e]):
                if _is_other_party(m.group("target")):
                    findings.append(ctx.finding(
                        RULE_ID, TITLE,
                        f"In '{fn.name}', the function only continues if the payment to "
                        f"'{m.group('target').strip()}' succeeds. A receiver that always "
                        "refuses the money can block this function for everyone. Let "
                        "receivers withdraw their own money instead of pushing it to them.",
                        MEDIUM, LIKELY, [(s, e)]))
                    reported = True
                    break
            if reported:
                break
        if reported:
            continue
        for b_start, b_end in _loop_blocks(masked, fn.body_start, fn.body_end):
            hit = None
            for m in TRANSFER.finditer(masked, b_start, b_end):
                if _is_other_party(m.group("target")):
                    hit = m
                    break
            if hit is None:
                continue
            span = next(((s, e) for s, e in statements if s <= hit.start() < e), (hit.start(), hit.end()))
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"In '{fn.name}', a loop pays '{hit.group('target').strip()}' with transfer, "
                "which reverts when it fails. One receiver that refuses the money stops the "
                "whole loop.",
                MEDIUM, UNCERTAIN, [span]))
            break
    findings.extend(_clear_findings(ctx))
    return findings
