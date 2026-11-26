"""Rule 13 - arbitrary external call.

CLASS
  A function that makes an external call (``call``, ``delegatecall``, ``staticcall`` or a low-level
  helper such as ``functionCall``) where the call TARGET and/or the CALL DATA come from the caller
  (function parameters, ``msg.data``, or storage that anyone can write), with no sufficient
  restriction: no access-control modifier or caller check, no allowlist check on the target, and no
  check of the function selector. If the contract can hold token approvals or balances, whoever
  calls such a function can make the contract spend them.

SEVERITY
  high, likely       target AND data come from the caller, nothing restricts them, and the file
                     shows that the contract can hold balances or approvals.
  medium, uncertain  the same shape, but the file shows no sign of balances or approvals; or the
                     function has a modifier this rule cannot confirm is an access check.
  low, uncertain     only the call data comes from the caller and the target is fixed (constant,
                     immutable, or storage that only a restricted function writes, such as an
                     admin-set router); or a staticcall, which cannot move funds by itself.
  Not reported       access control, an allowlist check on the target, a selector check, a call to
                     the contract itself (self-multicall), a call whose data is empty, a call whose
                     selector is fixed in the code, or a call to ``msg.sender``.

MISSES (known limits)
  - Calls made inside internal functions that receive the caller's values from another function,
    and calls or checks inherited from contracts in other files.
  - Calls made only in inline assembly.
  - A target validated in a different function (for example a registry checked at deposit time).
  - Checks the rule does not recognize by shape (it looks for a require/if that indexes or compares
    the target, or that compares a selector).
  - Storage written by a restricted function that is itself reachable through the arbitrary call.
"""

import re
from typing import List, Optional, Sequence, Set, Tuple

from ..context import ScanContext
from ..finding import HIGH, LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import IDENT, Function, find_matching, split_top_level, variable_write_pattern
from ._common import access_state, statements_of
from .rule_access_control import NON_ACCESS_MODIFIERS
from .rule_delegatecall import _target_expression

RULE_ID = "arbitrary_external_call"
PLAIN_WORDS = (
    "An external function could let the caller choose which address is called and with what data, "
    "which may let the contract act on the caller's behalf, for example where it holds approvals."
)
TITLE = "External call with a caller-chosen target or call data"

LOW_LEVEL = re.compile(r"\.\s*(call|delegatecall|staticcall)\s*(\{|\()")
HELPER = re.compile(r"\b(functionCallWithValue|functionCall|functionDelegateCall|functionStaticCall)\s*\(")
FIXED_SELECTOR = re.compile(r"^\s*abi\s*\.\s*(encodeWithSelector|encodeWithSignature|encodeCall)\s*\(")
EMPTY_DATA = re.compile(r'^\s*(?:""|\'\'|new\s+bytes\s*\(\s*0\s*\)|bytes\s*\(\s*""\s*\))\s*$')
MSG_DATA = re.compile(r"\bmsg\s*\.\s*data\b")
CHECK_HEAD = re.compile(r"\s*(?:require|assert|if|revert)\b")
ALLOW_CALL = re.compile(r"\b\w*(?:allow|white|trust|approv|valid|regist|support|permit|known)\w*\s*\(", re.IGNORECASE)
SELECTOR_CHECK = re.compile(r"\bselector\b|\bbytes4\s*\(|\bmsg\s*\.\s*sig\b|\[\s*:\s*4\s*\]")
ZERO_AFTER = re.compile(r"(?:address\(0\)|0(?![\w.]))")  # on whitespace-free text
ZERO_BEFORE = re.compile(r"(?:address\(0\)|(?<![\w.])0)$")
SELF_TARGET = re.compile(r"^(?:address\s*\(\s*this\s*\)|this)$")
CAST = re.compile(r"^\s*(?:payable|address)\s*\((.*)\)\s*$", re.DOTALL)
VALUE_SIGNS = re.compile(
    r"\bpayable\b|\breceive\s*\(|\bfallback\s*\(|\b(?:safeT|t)ransferFrom\s*\(|\bbalanceOf\s*\(|"
    r"\baddress\s*\(\s*this\s*\)\s*\.\s*balance|\b(?:safeApprove|forceApprove|approve)\s*\(|"
    r"\bIERC(?:20|721|1155)\b|\.\s*transfer\s*\(|\bsafeTransfer\s*\(|\bvalue\s*:"
)


def _strip_casts(expr: str) -> str:
    expr = expr.strip()
    while True:
        m = CAST.match(expr)
        if not m or find_matching(expr, expr.index("(")) != len(expr) - 1:
            return expr
        expr = m.group(1).strip()


def _base_words(expr: str) -> Set[str]:
    """Identifiers of an expression, ignoring what is inside index brackets."""
    previous = None
    while previous != expr:
        previous, expr = expr, re.sub(r"\[[^\[\]]*\]", "", expr)
    return set(re.findall(IDENT, expr))


def _left_names(left: str) -> List[str]:
    """Names declared or assigned on the left of '=' (tuples included)."""
    left = left.strip().strip("()")
    names = []
    for part in split_top_level(left):
        words = re.findall(IDENT, re.sub(r"\[[^\]]*\]", "", part))
        if words and words[-1] not in ("memory", "calldata", "storage"):
            names.append(words[-1])
    return names


def _assignment(statement: str) -> Tuple[List[str], str]:
    for m in re.finditer(r"=(?![=>])", statement):
        if m.start() > 0 and statement[m.start() - 1] in "!<>=+-*/%|&^":
            continue
        return _left_names(statement[:m.start()]), statement[m.end():]
    return [], ""


def _caller_writable(ctx: ScanContext) -> Set[str]:
    """Mutable state variables written by a function that anyone can call."""
    masked = ctx.src.masked
    mutable = [n for n, kind in ctx.state_vars.items() if kind == "mutable"]
    found: Set[str] = set()
    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside() or fn.name == "constructor":
            continue
        if fn.mutability in ("view", "pure") or access_state(ctx, fn) != "open":
            continue
        body = masked[fn.body_start:fn.body_end]
        found.update(n for n in mutable if variable_write_pattern(n).search(body))
    return found


def _tainted(ctx: ScanContext, fn: Function, statements: Sequence[Tuple[int, int]]) -> Set[str]:
    """Parameters, plus local names assigned from them (in statement order)."""
    masked = ctx.src.masked
    tainted = set(fn.param_names)
    for s, e in statements:
        names, right = _assignment(masked[s:e])
        if names and (_base_words(right) & tainted or MSG_DATA.search(right)):
            tainted.update(names)
    return tainted


class _Call:
    def __init__(self, kind: str, target: str, data: str):
        self.kind, self.target, self.data = kind, target, data


def _args_after(text: str, open_idx: int) -> Optional[List[str]]:
    close = find_matching(text, open_idx)
    return None if close == -1 else split_top_level(text[open_idx + 1:close])


def _find_calls(text: str) -> List[_Call]:
    calls: List[_Call] = []
    for m in LOW_LEVEL.finditer(text):
        open_idx = m.end() - 1
        if m.group(2) == "{":
            close = find_matching(text, open_idx)
            nxt = re.compile(r"\s*\(").match(text, close + 1) if close != -1 else None
            if not nxt:
                continue
            open_idx = nxt.end() - 1
        args = _args_after(text, open_idx)
        if args is not None:
            calls.append(_Call(m.group(1), _target_expression(text, m.start()), args[0] if args else ""))
    for m in HELPER.finditer(text):
        args = _args_after(text, m.end() - 1)
        if not args:
            continue
        kind = "delegatecall" if "Delegate" in m.group(1) else "staticcall" if "Static" in m.group(1) else "call"
        before = text[:m.start()].rstrip()
        if before.endswith("."):
            receiver = _target_expression(text, len(before) - 1)
            if re.fullmatch(r"\w*Address\w*", receiver.strip()) and len(args) >= 2:
                calls.append(_Call(kind, args[0], args[1]))  # Address.functionCall(target, data)
            else:
                calls.append(_Call(kind, receiver, args[0]))  # target.functionCall(data)
        elif len(args) >= 2:
            calls.append(_Call(kind, args[0], args[1]))  # functionCall(target, data)
    return calls


def _controlled(expr: str, tainted: Set[str], writable: Set[str]) -> bool:
    return bool(_base_words(expr) & (tainted | writable))


def _data_controlled(data: str, tainted: Set[str], writable: Set[str]) -> bool:
    if EMPTY_DATA.match(data):
        return False
    m = FIXED_SELECTOR.match(data)
    if m:
        args = _args_after(data, m.end() - 1) or [""]
        return _controlled(args[0], tainted, writable)  # only a caller-chosen selector counts
    return bool(MSG_DATA.search(data)) or _controlled(data, tainted, writable)


def _compares(check: str, target: str) -> bool:
    """True when the (whitespace-free) check compares the target with something other than zero."""
    t = re.escape(target)
    for m in re.finditer(rf"(?<![\w.$]){t}(?:==|!=)", check):
        if not ZERO_AFTER.match(check[m.end():]):
            return True
    for m in re.finditer(rf"(?:==|!=){t}(?![\w$(\[.])", check):
        if not ZERO_BEFORE.search(check[:m.start()]):
            return True
    return False


def _target_checked(checks: Sequence[str], target: str) -> bool:
    t = re.sub(r"\s+", "", target)
    for raw in checks:
        check = re.sub(r"\s+", "", raw)
        if f"[{t}]" in check or _compares(check, t):
            return True
        if ALLOW_CALL.search(raw) and re.search(rf"(?<![\w.$]){re.escape(t)}(?![\w$])", check):
            return True
    return False


def _selector_checked(checks: Sequence[str], data_words: Set[str]) -> bool:
    return any(SELECTOR_CHECK.search(c) and (_base_words(c) & data_words or "msg" in c) for c in checks)


def _assess(ctx: ScanContext, fn: Function, call: _Call, checks: Sequence[str], tainted: Set[str],
            writable: Set[str], holds_value: bool) -> Optional[Tuple[str, str, str]]:
    """(severity, confidence, reason) or None when the call is not this class or is restricted."""
    target = _strip_casts(call.target)
    if SELF_TARGET.match(target) or re.match(r"^msg\s*\.\s*sender$", target):
        return None
    data_ctrl = _data_controlled(call.data, tainted, writable)
    if not data_ctrl:
        return None  # empty data or a selector fixed in the code
    target_ctrl = _controlled(target, tainted, writable)
    if _target_checked(checks, target) or _selector_checked(checks, _base_words(call.data) & (tainted | writable)):
        return None
    if call.kind == "staticcall":
        return LOW, UNCERTAIN, ("it is a staticcall, which cannot change state by itself, but its result may be "
                                "trusted later")
    if not target_ctrl:
        if call.kind == "delegatecall":
            return None  # forwarding to a fixed implementation (a proxy); the delegatecall rule covers the rest
        return LOW, UNCERTAIN, (f"the target '{target}' is fixed or set only by a restricted function, but the "
                                "call data comes from the caller and runs with this contract's identity")
    unknown = [m for m in fn.modifiers if m not in NON_ACCESS_MODIFIERS]
    if unknown:
        return MEDIUM, UNCERTAIN, f"it uses modifier(s) {unknown} that this rule cannot confirm are access checks"
    if not holds_value:
        return MEDIUM, UNCERTAIN, ("this file shows no sign that the contract holds balances or approvals; if "
                                   "users approve tokens to it, they can be spent through this call")
    return HIGH, LIKELY, "nothing restricts the target, the call data or the caller, and the contract can hold value"


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    writable = _caller_writable(ctx)
    holds_value = bool(VALUE_SIGNS.search(masked))
    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside() or fn.name == "constructor":
            continue
        if fn.mutability in ("view", "pure") or access_state(ctx, fn) == "protected":
            continue
        statements = statements_of(ctx, fn)
        tainted = _tainted(ctx, fn, statements)
        for index, (s, e) in enumerate(statements):
            s += len(masked[s:e]) - len(masked[s:e].lstrip())  # skip blank space and comments before the statement
            text = masked[s:e]
            checks = [masked[a:b] for a, b in statements[:index + 1] if CHECK_HEAD.match(masked[a:b])]
            for call in _find_calls(text):
                verdict = _assess(ctx, fn, call, checks, tainted, writable, holds_value)
                if verdict is None:
                    continue
                severity, confidence, reason = verdict
                findings.append(ctx.finding(
                    RULE_ID, TITLE,
                    f"'{fn.name}' makes a {call.kind} whose target or call data the caller chooses: {reason}.",
                    severity, confidence, [(fn.start, fn.body_start - 1), (s, e)]))
                break
    return findings
