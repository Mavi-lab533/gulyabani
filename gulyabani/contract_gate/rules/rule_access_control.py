"""Rule 2 - sensitive function without a caller check.

CATCHES
  An externally callable function whose name marks it as sensitive (withdraw,
  mint, pause, upgrade, set-owner/fee/price/..., selfdestruct-like names) and
  that has neither an access modifier nor a caller comparison in its body.
  Comments and strings are ignored, and ``msg.sender != address(0)`` is not
  treated as an access check.

  An externally callable function that assigns ``msg.sender`` to an owner-like
  variable (owner, admin, governor, controller, manager, operator, minter)
  without any caller check lets anyone take over the contract. This covers the
  old "wrong constructor name" bug, where the intended constructor became an
  ordinary public function (ruleset 11). The legacy constructor (a function named
  like its contract) and functions with an initializer-style modifier are skipped.

  A function that acts for someone (it has an ``owner``, ``from`` or ``receiver``
  parameter) and hands the caller, directly or through a typed local, to an
  internal ``_function`` is caller-bound: the check lives in the internal
  function (ERC-4626 ``mint`` and ``withdraw``). That is a low observation, not
  a high finding (ruleset 11). A bare ``_mint(msg.sender, amount)`` with no such
  parameter is still reported.

MISSES (known limits)
  - A caller-bound shape that is imitated: the same lines in a function whose
    internal helper does not check anything look the same here.
  - Sensitive functions whose names do not look sensitive (e.g. ``run``).
  - Protection that lives in a called function we cannot see (inherited
    contracts in other files): such functions are reported as "uncertain"
    only when they carry an unknown modifier; otherwise a finding is raised.
  - A modifier named like an access check that does not actually check.
  - Access control done through assembly.
"""

import re
from typing import List

from ..context import ScanContext
from ..finding import HIGH, LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import IDENT, name_tokens, split_statements

RULE_ID = "access_control"
PLAIN_WORDS = (
    "A function that looks sensitive, such as one that moves funds or changes settings, may be "
    "callable by anyone, because no check on the caller was found."
)
TITLE = "Sensitive function without a caller check"

SENSITIVE_TOKENS = {
    "withdraw", "mint", "burn", "pause", "unpause", "upgrade", "kill",
    "rescue", "sweep", "drain", "destroy", "selfdestruct", "ownership",
}
SET_VERBS = {"set", "change", "update", "new", "replace"}
SET_TARGETS = {
    "owner", "admin", "fee", "price", "implementation", "treasury", "oracle",
    "minter", "operator", "signer", "pauser", "guardian", "fees", "rate",
}
# Modifiers that are known NOT to be access control.
NON_ACCESS_MODIFIERS = {
    "nonreentrant", "noreentrant", "whennotpaused", "whenpaused", "initializer",
    "reinitializer", "lock", "virtual", "override", "payable",
}
ACCESS_MODIFIER = re.compile(
    r"^(only\w*|auth\w*|restricted|requiresauth|isowner|isadmin|ownable\w*|"
    r"whitelisted|onlywhitelisted|authorized)$"
)
ACCESS_CALLS = re.compile(
    r"\b(_checkOwner|_checkRole|_onlyOwner|_authorize\w*|hasRole|isOwner|"
    r"isAdmin|isAuthorized|onlyRole|_requireOwner|_requireCallerIs\w*)\s*\("
)


def _is_sensitive(name: str) -> bool:
    tokens = name_tokens(name)
    if any(t in SENSITIVE_TOKENS for t in tokens):
        return True
    return len(tokens) >= 2 and tokens[0] in SET_VERBS and any(t in SET_TARGETS for t in tokens[1:])


def _has_caller_check(statement: str) -> bool:
    head = statement.lstrip()
    if not re.match(r"(require|assert|if|revert)\b", head):
        return bool(ACCESS_CALLS.search(statement))
    if ACCESS_CALLS.search(statement):
        return True
    sender = r"(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))"
    zero_core = r"(?:address\s*\(\s*(?:0|this)\s*\)|0)"
    for m in re.finditer(rf"{sender}\s*(?:==|!=)\s*", statement):
        if not re.match(zero_core + r"(?![\w.])", statement[m.end():]):
            return True
    for m in re.finditer(rf"(?:==|!=)\s*{sender}", statement):
        before = statement[:m.start()].rstrip()
        if not re.search(r"(?<![\w.])" + zero_core + r"$", before):
            return True
    if re.search(rf"\[\s*{sender}\s*\]", statement) and not re.search(r"[<>]=?", statement):
        return True   # allow-list style: require(isAllowed[msg.sender])
    return False


OWNER_ASSIGNMENT = re.compile(
    r"(?<![\w.])(?!(?:address|payable|uint\d*|bool|bytes\d*|memory|storage)\s)"
    r"(\w*(?:owner|admin|governor|controller|manager|operator|minter)\w*)\s*=\s*"
    r"(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))\s*;", re.IGNORECASE)
INITIALIZER_STYLE = re.compile(r"^(initializer|reinitializer|onlyinitializing)$")
CONTRACT_NAME = re.compile(r"\b(?:contract|library)\s+([A-Za-z_$][\w$]*)")


def _takes_ownership(ctx, fn, body: str, contract_names) -> bool:
    """The function writes msg.sender into an owner-like state variable and is not a constructor."""
    # Before 0.5 a function with exactly the contract's name (same case) is the constructor.
    if fn.name == "constructor" or fn.name in contract_names:
        return False
    if any(INITIALIZER_STYLE.match(m.lower()) for m in fn.modifiers) or fn.name == "initialize":
        return False
    for m in OWNER_ASSIGNMENT.finditer(body):
        declared_here = re.search(r"\b(?:address|payable)\s*(?:payable\s*)?$", body[:m.start()].rstrip() + " ")
        if declared_here:
            continue
        return True
    return False


ON_BEHALF_PARAMETERS = {"owner", "from", "receiver"}
_CALLER = r"(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\))"


def _caller_bound(fn, body: str) -> bool:
    """The function acts for someone and passes the caller to an internal (underscore) function."""
    if not ON_BEHALF_PARAMETERS & {p.lower() for p in fn.param_names}:
        return False
    if re.search(rf"\b_\w+\s*\([^;]*{_CALLER}", body):
        return True
    for m in re.finditer(rf"\baddress(?:\s+payable)?\s+(\w+)\s*=\s*{_CALLER}\s*;", body):
        if re.search(rf"\b_\w+\s*\([^;]*\b{re.escape(m.group(1))}\b", body[m.end():]):
            return True
    return False


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    masked = ctx.src.masked
    contract_names = set(CONTRACT_NAME.findall(masked))
    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside():
            continue
        if fn.mutability in ("view", "pure"):
            continue
        takeover = _takes_ownership(ctx, fn, masked[fn.body_start:fn.body_end], contract_names)
        if not takeover and not _is_sensitive(fn.name):
            continue
        if any(ACCESS_MODIFIER.match(m) for m in fn.modifiers):
            continue
        unknown = [m for m in fn.modifiers if m not in NON_ACCESS_MODIFIERS]
        statements = split_statements(masked, fn.body_start, fn.body_end)
        if any(_has_caller_check(masked[s:e]) for s, e in statements):
            continue

        header_span = (fn.start, fn.body_start - 1)
        body = masked[fn.body_start:fn.body_end]
        if unknown:
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' is sensitive and uses modifier(s) {unknown} that this rule "
                "cannot confirm are access checks. Verify them by hand.",
                MEDIUM, UNCERTAIN, [header_span]))
        elif re.search(r"\[\s*(msg\s*\.\s*sender|_msgSender\s*\(\s*\))\s*\]", body):
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' has no caller check, but it appears to use per-caller "
                "accounting (an index by msg.sender). That can be a legitimate user "
                "function; verify the accounting is enforced.",
                LOW, UNCERTAIN, [header_span]))
        elif _caller_bound(fn, body):
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' has no caller comparison, but it passes the caller to an "
                "internal function, which is where the check usually lives. Verify that "
                "the internal function enforces it.",
                LOW, UNCERTAIN, [header_span]))
        elif takeover:
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' stores msg.sender as the owner or admin and nothing checks "
                "who calls it, so anyone can take over the contract. If this was meant to "
                "be the constructor, the name no longer matches.",
                HIGH, LIKELY, [header_span]))
        else:
            findings.append(ctx.finding(
                RULE_ID, TITLE,
                f"'{fn.name}' is a sensitive function that anyone can call: no access "
                "modifier and no comparison of msg.sender in its body.",
                HIGH, LIKELY, [header_span]))
    return findings
