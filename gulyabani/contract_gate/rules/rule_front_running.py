"""Rule 9 - trades and rewards that an observer can jump ahead of.

CATCHES
  1. A swap whose minimum output is the literal 0 (``swapExact...(in, 0, ...)``
     or ``amountOutMinimum: 0``): any price is accepted, so the trade can be
     sandwiched.
  2. A swap whose deadline is ``block.timestamp``: the deadline protects
     nothing, because it is always "now" when the transaction is mined.
  3. A function that pays out when a hash comparison succeeds (a "guess the
     answer" reward). The answer is visible in the pending transaction, so
     someone else can copy it and pay more gas. Reported as uncertain. The hash can be
     ``keccak256``, ``sha3`` or ``sha256`` (ruleset 12 added the last two).
  4. ``approve(spender, value)`` that overwrites the allowance with no zero check, in a file
     that offers no ``increaseAllowance`` / ``increaseApproval``: the spender can spend the old
     and the new allowance by reordering. Reported as low, uncertain: this is a trait of the ERC-20
     standard itself and widely used token code has it (ruleset 12; medium until 2026-11-29).
  5. A payout of a plain state variable (``x.transfer(price)``) when another function that
     can be called from outside writes that variable: whoever sends first decides which amount
     is paid. Reported as medium, uncertain (ruleset 12).

MISSES (known limits)
  - A minimum output that is non-zero but absurdly low, or computed from a
    spot price that can be moved in the same transaction.
  - Ordering problems that are not trades, hash rewards, allowance overwrites or a payout of a
    state variable changed elsewhere: auctions, price updates, mint ordering.
  - Swaps through routers with other argument layouts.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import find_matching, split_top_level, variable_write_pattern
from ._common import statements_of

RULE_ID = "front_running"
PLAIN_WORDS = (
    "A trade or reward could be jumped ahead of by someone who sees the pending transaction, for "
    "example when any price is accepted or the answer to a reward can be copied."
)
TITLE_MIN = "Swap accepts any price (minimum output is 0)"
TITLE_DEADLINE = "Swap deadline is block.timestamp"
TITLE_REWARD = "Reward paid for a hash answer that can be copied"
TITLE_ALLOWANCE = "Allowance is overwritten without a zero check"
TITLE_PAYOUT = "Payout amount can be changed by another transaction"

SWAP_CALL = re.compile(
    r"\.\s*(swapExact\w+|swapTokensForExact\w+|swapETHForExact\w+)\s*(?:\{[^}]*\})?\s*\(")
STRUCT_MIN_ZERO = re.compile(r"\bamountOutMinimum\s*:\s*0\b")
STRUCT_DEADLINE = re.compile(r"\bdeadline\s*:\s*block\s*\.\s*timestamp\b")
HASH_COMPARE = re.compile(r"(?:==|!=)[^;]*\b(?:keccak256|sha3|sha256)\s*\(|\b(?:keccak256|sha3|sha256)\s*\([^;]*(?:==|!=)")
PAYOUT = re.compile(
    r"\.\s*(?:transfer|send)\s*\(|\.\s*call\s*\{\s*value|\.\s*call\s*\.\s*value|"
    r"\b(?:safeTransfer|safeTransferFrom)\s*\("
)


ALLOWANCE_WRITE = re.compile(r"\b[\w$]+\s*\[\s*msg\s*\.\s*sender\s*\]\s*\[[^\]]+\]\s*=(?!=)\s*([\w$]+)\s*;")
ZERO_CHECK = re.compile(r"==\s*0\b|\b0\s*==")
INCREASE = re.compile(r"\bfunction\s+(?:increaseAllowance|increaseApproval)\b")
STATE_PAYOUT = re.compile(r"\.\s*(?:transfer|send)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)")


def _allowance_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    if INCREASE.search(masked):
        return []
    out: List[Finding] = []
    for fn in ctx.functions:
        if fn.name != "approve" or not fn.has_body or not fn.callable_from_outside():
            continue
        spans = statements_of(ctx, fn)
        write = next(((s, e) for s, e in spans if ALLOWANCE_WRITE.search(masked[s:e])), None)
        if write is None or any(ZERO_CHECK.search(masked[s:e]) for s, e in spans):
            continue
        out.append(ctx.finding(
            RULE_ID, TITLE_ALLOWANCE,
            "'approve' replaces the allowance with the new value. A spender who sees the change "
            "coming can spend the old allowance first and the new one after it. The usual "
            "remedy is to require a zero allowance first, or to offer increaseAllowance and "
            "decreaseAllowance.",
            LOW, UNCERTAIN, [write]))
    return out


def _payout_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    out: List[Finding] = []
    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside() or fn.mutability in ("view", "pure"):
            continue
        for s, e in statements_of(ctx, fn):
            m = STATE_PAYOUT.search(masked[s:e])
            if not m or ctx.state_vars.get(m.group(1)) != "mutable":
                continue
            name = m.group(1)
            writers = [g for g in ctx.functions
                       if g is not fn and g.has_body and g.callable_from_outside()
                       and variable_write_pattern(name).search(masked[g.body_start:g.body_end])]
            if not writers:
                continue
            out.append(ctx.finding(
                RULE_ID, TITLE_PAYOUT,
                f"'{fn.name}' pays out '{name}', and '{writers[0].name}' can change '{name}'. "
                "Which amount is paid depends on which transaction is mined first, and a sender "
                "who sees the change coming can jump ahead of it.",
                MEDIUM, UNCERTAIN, [(s, e)]))
            break
    return out


def _min_arg_index(name: str) -> int:
    return 0 if "ETHForTokens" in name else 1


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        spans = statements_of(ctx, fn)

        for s, e in spans:
            text = masked[s:e]
            zero_min = STRUCT_MIN_ZERO.search(text) is not None
            now_deadline = STRUCT_DEADLINE.search(text) is not None
            for m in SWAP_CALL.finditer(text):
                close = find_matching(text, m.end() - 1)
                if close == -1:
                    continue
                args = [a.strip() for a in split_top_level(text[m.end():close])]
                idx = _min_arg_index(m.group(1))
                if m.group(1).startswith("swapExact") and idx < len(args) and args[idx] == "0":
                    zero_min = True
                if args and re.fullmatch(r"block\s*\.\s*timestamp", args[-1]):
                    now_deadline = True
            if zero_min:
                findings.append(ctx.finding(
                    RULE_ID, TITLE_MIN,
                    f"'{fn.name}' swaps with a minimum output of 0, so it accepts any "
                    "price. A bot can move the price just before the trade and back "
                    "right after (a sandwich) and keep the difference.",
                    MEDIUM, LIKELY, [(s, e)]))
            if now_deadline:
                findings.append(ctx.finding(
                    RULE_ID, TITLE_DEADLINE,
                    f"'{fn.name}' passes block.timestamp as the deadline. That value is "
                    "always satisfied when the transaction is mined, so a delayed "
                    "transaction is never rejected.",
                    LOW, LIKELY, [(s, e)]))

        if fn.callable_from_outside() and fn.mutability not in ("view", "pure"):
            compare = [(s, e) for s, e in spans if HASH_COMPARE.search(masked[s:e])]
            payout = [(s, e) for s, e in spans if PAYOUT.search(masked[s:e])]
            if compare and payout:
                findings.append(ctx.finding(
                    RULE_ID, TITLE_REWARD,
                    f"'{fn.name}' pays out when a hash comparison succeeds. The answer is "
                    "visible in the pending transaction, so another sender can copy it "
                    "with higher gas and take the reward. Verify whether the reward is "
                    "bound to the sender.",
                    MEDIUM, UNCERTAIN, [compare[0], payout[0]]))
    findings.extend(_allowance_findings(ctx))
    findings.extend(_payout_findings(ctx))
    return findings
