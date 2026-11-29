"""Rule 11 - unlimited or non-expiring authorization.

CATCHES
  - approve / safeApprove / forceApprove / increaseAllowance called with a
    maximum-value amount: ``type(uint256).max``, ``uint256(-1)``,
    ``~uint256(0)``, ``2**256-1``, an all-f hex literal, or a name that the
    same file assigns one of those values to.
  - setApprovalForAll(operator, true) calls (permanent operator approval).
  - Signature-based authorization functions (permit / authorize / delegate...
    with signature parameters) that have no deadline/expiry/nonce parameter,
    or declare a deadline/expiry parameter that the body never uses.

MISSES (known limits)
  - A maximum value built at run time or imported from another file.
  - A deadline that is used but compared wrongly.
  - Approvals made through assembly, or through an interface call whose name
    is not in the list above.
  - This rule works on Solidity source. Wallet-level delegation (account-level
    authorizations set outside any contract) is a
    different mechanism and is NOT detectable from contract source.
"""

import re
from typing import List, Set

from ..context import ScanContext
from ..finding import HIGH, LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import IDENT, extend_receiver, find_matching, name_tokens, split_top_level

RULE_ID = "unlimited_approval"
PLAIN_WORDS = (
    "An approval with no upper limit or no expiry could let the approved party spend more than "
    "intended, or for longer than intended."
)
TITLE = "Unlimited or non-expiring authorization"

APPROVE_NAMES = r"(?:approve|safeApprove|forceApprove|increaseAllowance|safeIncreaseAllowance)"
_MAX_LITERALS = [
    r"type\s*\(\s*uint(?:256)?\s*\)\s*\.\s*max",
    r"uint(?:256)?\s*\(\s*-\s*1\s*\)",
    r"~\s*uint(?:256)?\s*\(\s*0\s*\)",
    r"2\s*\*\*\s*256\s*-\s*1",
    r"0x[fF]{64}",
    r"0x[fF_]{64,}",
]
MAX_RE = re.compile(r"^(?:" + "|".join(_MAX_LITERALS) + r")$")
SIGNATURE_PARAMS = re.compile(r"\b(uint8\s+v|bytes32\s+r|bytes32\s+s|signature|sig)\b")
EXPIRY_NAMES = ("deadline", "expiry", "expiration", "validuntil", "validbefore", "nonce")


def _is_max(expr: str, max_names: Set[str]) -> bool:
    cleaned = re.sub(r"\s+", " ", expr.strip())
    compact = re.sub(r"\s+", "", expr.strip())
    return bool(MAX_RE.match(cleaned) or MAX_RE.match(compact) or compact in max_names)


def _max_names(masked: str) -> Set[str]:
    names: Set[str] = set()
    for m in re.finditer(rf"\b({IDENT})\s*=\s*([^;]+);", masked):
        value = re.sub(r"\s+", "", m.group(2))
        if MAX_RE.match(value):
            names.add(m.group(1))
    return names


def _call_spans(masked: str, name_pattern: str):
    for m in re.finditer(rf"\b({name_pattern})\s*\(", masked):
        before = masked[max(0, m.start() - 12):m.start()]
        if re.search(r"\bfunction\s+$", before):
            continue  # a declaration, not a call
        close = find_matching(masked, m.end() - 1)
        if close != -1:
            yield m, close


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    max_names = _max_names(masked)

    for m, close in _call_spans(masked, APPROVE_NAMES):
        args = split_top_level(masked[m.end():close])
        if len(args) >= 2 and _is_max(args[1], max_names):
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"{m.group(1)} grants an unlimited amount; if the spender is ever "
                "compromised the whole balance can be drained.",
                HIGH, LIKELY, [(extend_receiver(masked, m.start()), close + 1)]))

    for m, close in _call_spans(masked, "setApprovalForAll"):
        args = split_top_level(masked[m.end():close])
        if len(args) != 2:
            continue
        flag = args[1].strip()
        if flag == "true":
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                "setApprovalForAll(..., true) gives an operator permanent control "
                "of every token; check that a revoke path exists.",
                MEDIUM, LIKELY, [(extend_receiver(masked, m.start()), close + 1)]))
        elif flag != "false":
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                "setApprovalForAll is called with a value this rule cannot resolve; "
                "verify it can never be true for an untrusted operator.",
                LOW, UNCERTAIN, [(extend_receiver(masked, m.start()), close + 1)]))

    for fn in ctx.functions:
        tokens = name_tokens(fn.name)
        if not fn.has_body or not fn.callable_from_outside():
            continue
        if not any(t in ("permit", "authorize", "authorise", "delegate") for t in tokens):
            continue
        if not SIGNATURE_PARAMS.search(fn.params):
            continue
        lowered = [p.lower() for p in fn.param_names]
        expiry = [p for p in fn.param_names if any(k in p.lower() for k in EXPIRY_NAMES)]
        span = (fn.start, fn.body_start - 1)
        if not expiry and re.search(r"\bbytes(?:32)?\s+(?:calldata\s+|memory\s+)?(?:args|packed|encoded)\b", fn.params):
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' takes its arguments packed in one value, so a deadline or nonce "
                "could be inside it. This rule cannot unpack it; verify the unpacked arguments.",
                LOW, UNCERTAIN, [span]))
            continue
        if not expiry:
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' accepts a signed authorization but has no deadline, "
                "expiry or nonce parameter, so a signature can be replayed forever.",
                HIGH, LIKELY, [span]))
            continue
        body = masked[fn.body_start:fn.body_end]
        unused = [p for p in expiry if not re.search(rf"\b{re.escape(p)}\b", body)]
        if unused:
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' declares {unused} but never uses it, so the limit is "
                "not enforced.",
                HIGH, LIKELY, [span]))
    return findings
