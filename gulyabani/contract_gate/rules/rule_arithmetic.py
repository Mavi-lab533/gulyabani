"""Rule 7 - arithmetic that can overflow, underflow or silently truncate.

CATCHES
  1. Raw arithmetic (+, -, *, +=, -=, *=) in a contract whose ``pragma
     solidity`` cannot be compiled with 0.8 or later, when the file does not use
     SafeMath. Before 0.8 the language wraps around silently.
  2. ``unchecked { ... }`` blocks that contain arithmetic other than a plain
     counter increment. Reported as uncertain. It is medium only when nothing
     in the function suggests the bounds are proven: no comparison guard
     (require / assert / if) above or inside the block, and the function can
     be called from outside and can change state. A block in a pure or view
     function, in an internal or private function (its callers own the bounds), or
     one with a comparison guard in the same function, is a low observation
     (ruleset 11).
  2b. Raw multiplication in a pre-0.8 file that has SafeMath: an externally callable function
     that multiplies two non-literal values with ``*`` instead of ``.mul`` and has no
     ``c / a == b`` check. The author had SafeMath and did not use it on this line.
     Reported as medium, uncertain (ruleset 12).
  2c. ``array.length--`` or ``array.length -= n`` on a storage array before 0.6, in a function
     that can be called from outside and that does not check ``length > 0`` first. The length
     wraps below zero, and the array then covers all of storage (ruleset 12).
  3. Explicit narrowing casts such as ``uint8(x)`` or ``uint128(x)`` of a
     non-literal value. Since 0.8 these cut the high bits without any error.

MISSES (known limits)
  - A pragma range such as ``>=0.6.0 <0.9.0`` that also allows 0.8: it is not
    treated as "before 0.8".
  - Any file that mentions ``SafeMath``: raw arithmetic next to SafeMath calls
    is examined only for a raw ``*`` (see 2b); raw ``+`` and ``-`` there are not reported.
  - An unchecked block that follows a comparison guard which does not actually
    bound the arithmetic: any comparison above or inside the block lowers it to
    low, so a harmless-looking guard can hide a real overflow. The guard is not
    checked against the arithmetic. Overflow hidden in an internal or private
    function is also only a low observation.
  - Overflow that happens inside a called library or an inherited contract in
    another file; precision loss from division before multiplication; assembly.
"""

import re
from typing import List, Optional, Tuple

from ..context import ScanContext
from ..finding import LIKELY, LOW, MEDIUM, UNCERTAIN, Finding
from ..solidity_text import find_matching, split_statements
from ._common import NUMERIC_OR_UNIT, function_at, statements_of

RULE_ID = "arithmetic"
PLAIN_WORDS = (
    "Some arithmetic could wrap around or cut off high digits without an error, so a calculated "
    "amount may differ from what the author intended."
)
TITLE_OLD = "Unchecked arithmetic in a pre-0.8 contract"
TITLE_UNCHECKED = "Arithmetic inside an unchecked block"
TITLE_CAST = "Narrowing cast can silently truncate"
TITLE_BYPASS = "Raw multiplication next to SafeMath"
TITLE_LENGTH = "Array length can be decreased below zero"

PRAGMA = re.compile(r"pragma\s+solidity\s+([^;]+);")
VERSION = re.compile(r"(\^|~|>=|<=|>|<|=)?\s*0*(\d+)\.(\d+)(?:\.(\d+))?")
BINARY = re.compile(r"(?<=[\w\)\]])\s*(?<![+\-*/<>=!&|^%])([+\-*])(?![+\-*=])\s*(?=[\w\(])")
COMPOUND = re.compile(r"(?<![+\-*/<>=!&|^%])([+\-*])=(?!=)")
CAST = re.compile(r"\b(u?int)(\d+)\s*\(")
SKIP_START = re.compile(r"^\s*(for|while|emit|event|pragma|import|using)\b")
MAX_EVIDENCE = 3


def _satisfies(op: str, version: Tuple[int, int, int], cand: Tuple[int, int, int]) -> bool:
    if op in ("^", "~"):
        return cand >= version and cand < (version[0], version[1] + 1, 0)
    if op == ">=":
        return cand >= version
    if op == ">":
        return cand > version
    if op == "<":
        return cand < version
    if op == "<=":
        return cand <= version
    return cand == version


def pragma_is_before_08(masked: str) -> Optional[bool]:
    """True when no 0.8.x compiler satisfies the pragma; None when there is no pragma."""
    m = PRAGMA.search(masked)
    if not m:
        return None
    comps = []
    for v in VERSION.finditer(m.group(1)):
        comps.append((v.group(1) or "=", (int(v.group(2)), int(v.group(3)), int(v.group(4) or 0))))
    if not comps:
        return None
    for cand in ((0, 8, 0), (0, 8, 30)):
        if all(_satisfies(op, ver, cand) for op, ver in comps):
            return False
    return True


def pragma_is_before(masked: str, minor: int) -> Optional[bool]:
    """True when no 0.<minor>.x or later compiler satisfies the pragma; None when there is no pragma."""
    m = PRAGMA.search(masked)
    if not m:
        return None
    comps = []
    for v in VERSION.finditer(m.group(1)):
        comps.append((v.group(1) or "=", (int(v.group(2)), int(v.group(3)), int(v.group(4) or 0))))
    if not comps:
        return None
    for later in range(minor, 9):
        for patch in (0, 30):
            if all(_satisfies(op, ver, (0, later, patch)) for op, ver in comps):
                return False
    return True


def _operand_is_literal(token: str) -> bool:
    return bool(NUMERIC_OR_UNIT.fullmatch(token))


def _is_counter_step(text: str) -> bool:
    return bool(re.search(r"(\+\+|\+=\s*1\b)", text)) and not BINARY.search(text.replace("++", ""))


def has_real_arithmetic(text: str) -> bool:
    """True when the statement does arithmetic on something that is not just literals."""
    if SKIP_START.match(text):
        return False
    for m in COMPOUND.finditer(text):
        right = re.match(r"\s*([\w$]+)", text[m.end():])
        if m.group(1) == "+" and right and right.group(1) == "1":
            continue
        return True
    for m in BINARY.finditer(text):
        left = re.search(r"([\w$]+)\s*$", text[:m.start()])
        right = re.match(r"\s*([\w$]+)", text[m.end():])
        lt = left.group(1) if left else ""
        rt = right.group(1) if right else ""
        if _operand_is_literal(lt) and _operand_is_literal(rt):
            continue
        return True
    return False


def _old_pragma_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    if SAFE_MATH.search(masked):
        return []
    out: List[Finding] = []
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        spans = [(s, e) for s, e in statements_of(ctx, fn) if has_real_arithmetic(masked[s:e])]
        if not spans:
            continue
        outside = fn.callable_from_outside()
        out.append(ctx.finding(
            RULE_ID, TITLE_OLD,
            f"'{fn.name}' does raw arithmetic and the pragma only allows compilers before "
            "0.8, where overflow and underflow wrap around silently. Use SafeMath or "
            "compile with 0.8 or later.",
            MEDIUM if outside else LOW, LIKELY if outside else UNCERTAIN,
            spans[:MAX_EVIDENCE]))
    return out


_GUARD = re.compile(r"\b(?:require|assert|if)\s*\([^;{}]*?(?:<=?|>=?)")


def _bounds_look_proven(ctx: ScanContext, block_start: int, block_end: int) -> bool:
    """True when the enclosing function is pure/view, internal/private, or compares values."""
    fn = function_at(ctx, block_start)
    if fn is None:
        return False
    if fn.mutability in ("pure", "view") or not fn.callable_from_outside():
        return True
    return bool(_GUARD.search(ctx.src.masked[fn.body_start:block_end]))


SAFE_MATH = re.compile(r"\b\w*SafeMath\b")  # SafeMath, LowGasSafeMath, ...
STAR = re.compile(r"(?<=[\w)\]])\s*(?<!\*)\*(?![*=])\s*(?=[\w(])")
MUL_CHECK = re.compile(r"[\w$\]\)]\s*/\s*[\w$\(]+\s*==")


def _safemath_bypass_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    if not SAFE_MATH.search(masked):
        return []
    out: List[Finding] = []
    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside() or fn.mutability in ("view", "pure"):
            continue
        spans = statements_of(ctx, fn)
        if any(MUL_CHECK.search(masked[s:e]) for s, e in spans):
            continue
        for s, e in spans:
            text = masked[s:e]
            if SKIP_START.match(text) or ".mul(" in text:
                continue
            hit = False
            for m in STAR.finditer(text):
                left = re.search(r"([\w$]+)\s*\)*\s*$", text[:m.start()])
                right = re.match(r"\s*\(*\s*([\w$]+)", text[m.end():])
                lt = left.group(1) if left else ""
                rt = right.group(1) if right else ""
                if _operand_is_literal(lt) or _operand_is_literal(rt):
                    continue
                hit = True
                break
            if hit:
                out.append(ctx.finding(
                    RULE_ID, TITLE_BYPASS,
                    f"'{fn.name}' multiplies with a raw '*' although this file has SafeMath and the "
                    "pragma allows only compilers before 0.8. The product can wrap around silently. "
                    "Use .mul(...) here.",
                    MEDIUM, UNCERTAIN, [(s, e)]))
                break
    return out


LENGTH_DOWN = re.compile(r"(?<![\w.$])([A-Za-z_$][\w$]*)\s*\.\s*length\s*(?:--|-=)")


def _length_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    out: List[Finding] = []
    for fn in ctx.functions:
        if not fn.has_body or not fn.callable_from_outside() or fn.mutability in ("view", "pure"):
            continue
        spans = statements_of(ctx, fn)
        for s, e in spans:
            m = LENGTH_DOWN.search(masked[s:e])
            if not m or m.group(1) not in ctx.state_vars:
                continue
            name = re.escape(m.group(1))
            guard = re.compile(
                rf"\b(?:require|assert|if)\s*\([^;{{}}]*(?:\b{name}\s*\.\s*length\s*(?:>\s*0\b|>=\s*1\b|!=\s*0\b)"
                rf"|\b(?:0\s*<|1\s*<=|0\s*!=)\s*{name}\s*\.\s*length\b)")
            if any(guard.search(masked[a:b]) for a, b in spans):
                continue
            out.append(ctx.finding(
                RULE_ID, TITLE_LENGTH,
                f"'{fn.name}' lowers the length of '{m.group(1)}' without checking that it is above "
                "zero. Before 0.6 the length wraps below zero, and the array then reaches every "
                "storage slot, so a later write can overwrite any variable. A check such as "
                "'0 <= length' is always true and proves nothing.",
                MEDIUM, LIKELY, [(s, e)]))
            break
    return out


def _unchecked_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    out: List[Finding] = []
    for m in re.finditer(r"\bunchecked\s*\{", masked):
        open_idx = m.end() - 1
        close_idx = find_matching(masked, open_idx)
        if close_idx == -1:
            continue
        spans = [(s, e) for s, e in split_statements(masked, open_idx + 1, close_idx)
                 if has_real_arithmetic(masked[s:e]) and not _is_counter_step(masked[s:e])]
        if spans:
            proven = _bounds_look_proven(ctx, m.start(), close_idx)
            out.append(ctx.finding(
                RULE_ID, TITLE_UNCHECKED,
                "Arithmetic inside 'unchecked' skips the overflow checks. It is safe only "
                "if the bounds are proven just above; verify that by hand."
                + (" A comparison guard, or a pure, view or internal function, suggests the "
                   "bounds are checked, so this is only an observation." if proven else ""),
                LOW if proven else MEDIUM, UNCERTAIN, spans[:MAX_EVIDENCE]))
    return out


def _cast_findings(ctx: ScanContext) -> List[Finding]:
    masked = ctx.src.masked
    out: List[Finding] = []
    for fn in ctx.functions:
        if not fn.has_body:
            continue
        spans = []
        for s, e in statements_of(ctx, fn):
            text = masked[s:e]
            for m in CAST.finditer(text):
                bits = int(m.group(2))
                if bits % 8 or bits < 8 or bits >= 256 or bits == 160:
                    continue
                close = find_matching(text, m.end() - 1)
                if close == -1:
                    continue
                arg = text[m.end():close].strip()
                if re.fullmatch(r"(0x[0-9a-fA-F_]+|\d[\d_]*)", arg) or arg.startswith("type("):
                    continue
                spans.append((s, e))
                break
        if spans:
            out.append(ctx.finding(
                RULE_ID, TITLE_CAST,
                f"'{fn.name}' casts a value to a smaller integer type. If the value does "
                "not fit, the high bits are dropped without any error. Check the range or "
                "use a safe-cast helper.",
                LOW, UNCERTAIN, spans[:MAX_EVIDENCE]))
    return out


def scan(ctx: ScanContext) -> List[Finding]:
    findings: List[Finding] = []
    if pragma_is_before_08(ctx.src.masked):
        findings.extend(_old_pragma_findings(ctx))
        findings.extend(_safemath_bypass_findings(ctx))
    if pragma_is_before(ctx.src.masked, 6):
        findings.extend(_length_findings(ctx))
    findings.extend(_unchecked_findings(ctx))
    findings.extend(_cast_findings(ctx))
    return findings
