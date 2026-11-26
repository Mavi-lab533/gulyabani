"""Rule 12 - fallback and receive functions that do more than they should.

CATCHES
  In ``fallback``, ``receive`` and the old unnamed ``function() payable``:
    - ``selfdestruct`` with no access check: anyone who sends ether or any call
      destroys the contract (high);
    - a low-level ``.call`` that forwards ``msg.data``: arbitrary forwarding
      (medium, uncertain);
    - a ``delegatecall`` (low, uncertain): normal for proxies, but whoever can
      change the target controls the contract;
    - ether sent onward with ``.transfer``, ``.send`` or ``.call{value}``
      (medium, uncertain): ether can be redirected or the call can fail;
    - a write to a contract variable (low, uncertain): ``transfer`` and
      ``send`` forward only 2300 gas, so plain transfers may fail.
  Also: a contract that can receive ether through a payable function but has no
  way to send ether out (locked ether, medium, uncertain).

MISSES (known limits)
  - Ether-locking analysis is per contract by text; inherited withdrawal
    functions in other files make this an "uncertain" finding on purpose.
  - Fallback functions that call internal helpers which do the dangerous part.
  - Assembly inside fallback.
"""

import re
from typing import List, Tuple

from ..context import ScanContext
from ..finding import HIGH, LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import (
    IDENT, Function, find_matching, split_statements, variable_write_pattern,
)
from ._common import access_state, statements_of

RULE_ID = "fallback"
PLAIN_WORDS = (
    "A fallback or receive function may do more than accept plain payments, for example forward "
    "calls or send ether on, or the contract could take in ether it has no way to send out."
)
TITLE = "fallback/receive does more than accept ether"
TITLE_LOCKED = "Contract can receive ether but has no way to send it out"

CALL_FORWARD = re.compile(r"\.\s*call\s*(?:\{[^}]*\})?\s*\(\s*msg\s*\.\s*data\b")
DELEGATE = re.compile(r"\.\s*delegatecall\s*\(")
SEND_VALUE = re.compile(r"\.\s*(?:transfer|send)\s*\(|\.\s*call\s*\{\s*value|\.\s*call\s*\.\s*value")
DESTRUCT = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
ETHER_OUT = re.compile(
    r"\.\s*(?:transfer|send)\s*\(|\.\s*call\s*\{\s*value|\.\s*call\s*\.\s*value|"
    r"\b(?:selfdestruct|suicide)\s*\(|\bsendValue\s*\(|\bsafeTransferETH\s*\("
)
OLD_FALLBACK = re.compile(r"\bfunction\s*\(\s*\)")


def _old_fallbacks(ctx: ScanContext) -> List[Function]:
    masked = ctx.src.masked
    result = []
    for m in OLD_FALLBACK.finditer(masked):
        j = m.end()
        while j < len(masked) and masked[j] not in "{;":
            j += 1
        if j >= len(masked) or masked[j] != "{":
            continue
        end = find_matching(masked, j)
        if end == -1:
            continue
        header = masked[m.end():j]
        result.append(Function(
            name="fallback", params="", header=header, start=m.start(),
            body_start=j + 1, body_end=end, visibility="external",
            mutability="payable" if "payable" in header else "",
            modifiers=[], param_names=[]))
    return result


def _receivers(ctx: ScanContext) -> List[Function]:
    named = [f for f in ctx.functions if f.name in ("fallback", "receive") and f.has_body]
    return named + _old_fallbacks(ctx)


def _contracts(ctx: ScanContext) -> List[Tuple[str, int, int]]:
    masked = ctx.src.masked
    out = []
    for m in re.finditer(r"(?<![\w$])(abstract\s+)?contract\s+(" + IDENT + r")[^{;]*\{", masked):
        if m.group(1):
            continue
        close = find_matching(masked, m.end() - 1)
        if close != -1:
            out.append((m.group(2), m.end(), close))
    return out


def _receiver_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    findings: List[Finding] = []
    state_vars = [v for v, kind in ctx.state_vars.items() if kind == "mutable"]
    for fn in _receivers(ctx):
        spans = split_statements(masked, fn.body_start, fn.body_end)
        for s, e in spans:
            text = masked[s:e]
            if DESTRUCT.search(text) and access_state(ctx, fn) == "open":
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' destroys the contract and anyone can trigger it by "
                    "sending ether or any call.", HIGH, LIKELY, [(s, e)]))
            elif CALL_FORWARD.search(text):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' forwards msg.data with a low-level call. Whoever can "
                    "reach it can make this contract call anything. Verify the target is "
                    "fixed and the caller is restricted.", MEDIUM, UNCERTAIN, [(s, e)]))
            elif DELEGATE.search(text):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' uses delegatecall. That is normal for a proxy, but "
                    "whoever can change the target controls this contract's storage.",
                    LOW, UNCERTAIN, [(s, e)]))
            elif SEND_VALUE.search(text):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' sends ether onward when it receives ether. The "
                    "destination can redirect it or make the call fail.",
                    MEDIUM, UNCERTAIN, [(s, e)]))
            elif any(variable_write_pattern(v).search(text) for v in state_vars):
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' writes contract state. transfer() and send() forward "
                    "only 2300 gas, which is not enough for a storage write, so such "
                    "transfers to this contract may fail.", LOW, UNCERTAIN, [(s, e)]))
    return findings


def _locked_ether_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    findings: List[Finding] = []
    for name, start, end in _contracts(ctx):
        body = masked[start:end]
        payable = [
            f for f in ctx.functions
            if f.has_body and start <= f.start <= end and f.name != "constructor"
            and f.mutability == "payable" and f.callable_from_outside()
        ] + [f for f in _old_fallbacks(ctx) if start <= f.start <= end and f.mutability == "payable"]
        if not payable or ETHER_OUT.search(body):
            continue
        fn = payable[0]
        findings.append(ctx.finding(
            RULE_ID, TITLE_LOCKED,
            f"Contract '{name}' accepts ether through '{fn.name}' but contains no way to "
            "send ether out (no transfer, send, call with value or selfdestruct). Ether "
            "sent here may be stuck forever. If a parent contract in another file "
            "provides a withdrawal, verify it.",
            MEDIUM, UNCERTAIN, [(fn.start, fn.body_start)]))
    return findings


def scan(ctx: ScanContext) -> List[Finding]:
    return _receiver_findings(ctx) + _locked_ether_findings(ctx)
