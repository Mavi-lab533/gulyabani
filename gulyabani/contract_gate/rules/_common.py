"""Helpers shared by several rules (not a rule itself)."""

import re
from typing import List, Optional, Tuple

from ..context import ScanContext
from ..solidity_text import Function, split_statements
from .rule_access_control import ACCESS_MODIFIER, NON_ACCESS_MODIFIERS, _has_caller_check

NUMERIC_OR_UNIT = re.compile(
    r"\d[\d_]*(?:e\d+)?|0x[0-9a-fA-F_]+|wei|gwei|ether|seconds|minutes|hours|days|weeks"
)


def statements_of(ctx: ScanContext, fn: Function) -> List[Tuple[int, int]]:
    if not fn.has_body:
        return []
    return split_statements(ctx.src.masked, fn.body_start, fn.body_end)


def access_state(ctx: ScanContext, fn: Function) -> str:
    """'protected' | 'unknown' | 'open' for a function.

    protected: an access modifier or a msg.sender comparison is present.
    unknown:   a modifier this code cannot classify is present.
    open:      neither of the above.
    """
    if any(ACCESS_MODIFIER.match(m) for m in fn.modifiers):
        return "protected"
    masked = ctx.src.masked
    for s, e in statements_of(ctx, fn):
        if _has_caller_check(masked[s:e]):
            return "protected"
    if [m for m in fn.modifiers if m not in NON_ACCESS_MODIFIERS]:
        return "unknown"
    return "open"


def function_at(ctx: ScanContext, offset: int) -> Optional[Function]:
    for fn in ctx.functions:
        if fn.has_body and fn.body_start <= offset <= fn.body_end:
            return fn
    return None


def assigned_name(statement: str) -> Optional[str]:
    """Name written by 'type name = ...' or 'name = ...' (None if no assignment)."""
    for m in re.finditer(r"=(?![=>])", statement):
        if m.start() > 0 and statement[m.start() - 1] in "!<>=+-*/%|&^":
            continue
        left = re.sub(r"\[[^\]]*\]", "", statement[:m.start()])
        words = re.findall(r"[A-Za-z_$][A-Za-z0-9_$]*", left)
        return words[-1] if words else None
    return None
