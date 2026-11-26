"""Correlation layer: weak signals that become a stronger finding together.

A single rule often fires on something that is legitimate on its own. Two rules
firing in the SAME function (or, for contract-wide pairs, in the same file)
describe a known attack shape and deserve a finding of their own. A correlated
finding is built only from findings that already exist: it quotes the evidence
of both members, never adds new claims, and never lowers anything.

The confidence of a correlated finding is ``likely`` only when every member is
``likely``; if any member is ``uncertain`` the combination is ``uncertain``.
"""

import re
from typing import Dict, List, Sequence, Tuple

from .context import ScanContext
from .finding import HIGH, LIKELY, MEDIUM, UNCERTAIN, Finding

PREFIX = "correlation:"

PAYOUT = re.compile(
    r"\.\s*(?:transfer|send)\s*\(|\.\s*call\s*\{\s*value|\.\s*call\s*\.\s*value|"
    r"\b(?:safeTransfer|safeTransferFrom)\s*\("
)

# (rule_a, rule_b) -> (name, severity, explanation). Same function.
FUNCTION_PAIRS: Dict[Tuple[str, str], Tuple[str, str, str]] = {
    ("reentrancy", "unchecked_call"): (
        "reentrancy_with_unchecked_call", HIGH,
        "The same function lets a callee re-enter it AND ignores whether the call "
        "worked, so a failed or hostile call leaves the accounting wrong."),
    ("access_control", "selfdestruct"): (
        "open_destruction_path", HIGH,
        "A sensitive function with no caller check also reaches selfdestruct: the "
        "contract can be destroyed and emptied by whoever calls it."),
    ("access_control", "delegatecall"): (
        "open_delegatecall", HIGH,
        "A sensitive function with no caller check runs a delegatecall to a target "
        "that is not fixed: the callee runs with this contract's storage and balance."),
    ("access_control", "arithmetic"): (
        "sensitive_function_unchecked_math", MEDIUM,
        "A sensitive function with no caller check also does arithmetic that can wrap "
        "or truncate silently."),
    ("oracle", "front_running"): (
        "manipulable_price_unprotected_trade", HIGH,
        "A trade that accepts any price is made on a price that one transaction can "
        "move: both halves of a price-manipulation attack are in the same function."),
}

# Pairs checked over the whole file instead of one function.
FILE_PAIRS: Dict[Tuple[str, str], Tuple[str, str, str]] = {
    ("delegatecall", "selfdestruct"): (
        "delegatecall_and_selfdestruct", HIGH,
        "The file contains a delegatecall to a target that is not fixed and a "
        "selfdestruct. If the delegatecall target can reach the selfdestruct, the "
        "contract can be destroyed through it."),
    ("arbitrary_external_call", "unlimited_approval"): (
        "approvals_spendable_through_arbitrary_call", HIGH,
        "The file grants unlimited or permanent approvals and also has an external "
        "call whose target or data the caller chooses. Whoever makes that call can "
        "spend what was approved."),
}


# One plain sentence per combination, keyed by the part of the rule id after PREFIX.
# Conditional wording only: a combination is a pattern in the text, not an observed event.
CORRELATION_PLAIN_WORDS: Dict[str, str] = {
    "reentrancy+unchecked_call": (
        "A function could be re-entered by a called contract and also ignores whether a call worked, "
        "so its bookkeeping may end up wrong."),
    "access_control+selfdestruct": (
        "A sensitive function with no caller check also reaches selfdestruct, so the contract "
        "could be removed by whoever calls it."),
    "access_control+delegatecall": (
        "A sensitive function with no caller check also runs a delegatecall to a target that is not "
        "fixed, which could let outside code run with this contract's storage."),
    "access_control+arithmetic": (
        "A sensitive function with no caller check also does arithmetic that may wrap or cut off "
        "digits without an error."),
    "oracle+front_running": (
        "A trade that accepts any price may rest on a price that one transaction could move, "
        "so both parts of a price-manipulation pattern are present."),
    "randomness+payout": (
        "A value that the block producer could influence may decide who is paid, so the outcome "
        "may be predictable."),
    "delegatecall+selfdestruct": (
        "The file has a delegatecall to a target that is not fixed and a selfdestruct, so the "
        "contract could be removed through the delegatecall if the two are connected."),
    "arbitrary_external_call+unlimited_approval": (
        "The file grants unlimited or permanent approvals and has a call whose target or data the "
        "caller chooses, which could let that caller spend what was approved."),
}


def _function_ranges(ctx: ScanContext):
    ranges = []
    for fn in ctx.functions:
        if fn.has_body:
            ranges.append((fn.name, fn.start, ctx.src.line_of(fn.start), ctx.src.line_of(fn.body_end)))
    return ranges


def _owner_function(ranges, line: int):
    best = None
    for name, start, first, last in ranges:
        if first <= line <= last and (best is None or first >= best[2]):
            best = (name, start, first, last)
    return best


def _combine(rule_id, title_name, severity, explanation, members: Sequence[Finding]) -> Finding:
    seen = set()
    evidence = []
    for m in members:
        for item in m.evidence:
            if item not in seen:
                seen.add(item)
                evidence.append(item)
    evidence.sort(key=lambda it: it[0])
    all_likely = all(m.confidence == LIKELY for m in members)
    return Finding(
        file=members[0].file, line=evidence[0][0], rule_id=PREFIX + rule_id,
        title=title_name, explanation=explanation, severity=severity,
        confidence=LIKELY if all_likely else UNCERTAIN, evidence=tuple(evidence),
    )


def _title(name: str) -> str:
    return "Combined signals: " + name.replace("_", " ")


def correlate(ctx: ScanContext, findings: Sequence[Finding]) -> List[Finding]:
    """Return NEW findings built from existing ones. The input is not changed."""
    base = [f for f in findings if not f.rule_id.startswith(PREFIX)]
    ranges = _function_ranges(ctx)
    by_function: Dict[int, Dict[str, Finding]] = {}
    function_name: Dict[int, str] = {}
    for f in base:
        owner = _owner_function(ranges, f.line)
        if owner is None:
            continue
        slot = by_function.setdefault(owner[1], {})
        slot.setdefault(f.rule_id, f)
        function_name[owner[1]] = owner[0]

    out: List[Finding] = []
    masked = ctx.src.masked
    for start, rules in sorted(by_function.items()):
        for (a, b), (name, severity, text) in FUNCTION_PAIRS.items():
            if a in rules and b in rules:
                out.append(_combine(f"{a}+{b}", _title(name), severity,
                                    f"In '{function_name[start]}': {text}", [rules[a], rules[b]]))
        if "randomness" in rules:
            fn = next(f for f in ctx.functions if f.start == start)
            if PAYOUT.search(masked[fn.body_start:fn.body_end]):
                out.append(_combine(
                    "randomness+payout", _title("block randomness decides a payout"), HIGH,
                    f"In '{function_name[start]}': a value that can be steered by the block "
                    "producer decides who is paid.", [rules["randomness"]]))

    present = {}
    for f in base:
        present.setdefault(f.rule_id, f)
    for (a, b), (name, severity, text) in FILE_PAIRS.items():
        if a in present and b in present:
            out.append(_combine(f"{a}+{b}", _title(name), severity, text,
                                [present[a], present[b]]))
    return out
