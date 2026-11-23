"""Small, dependency-free helpers for reading Solidity as text.

Nothing here executes or compiles code. The helpers work on a *masked* copy of
the source in which comments and string-literal contents are blanked out
(same length, same line breaks), so words inside comments or strings can never
count as code. Evidence quotes are always taken from the original text.
"""

import bisect
import re
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"


def mask(text: str) -> str:
    """Blank out comments and string contents. Output length == input length."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
        elif c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:j]))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                if text[j] == "\\":
                    # An escaped line break is part of the string. A Windows line break
                    # is two characters (CR LF), so skip both, not just the CR.
                    j += 3 if text[j + 1:j + 3] == "\r\n" else 2
                else:
                    j += 1
            j = min(j, n)
            closed = j < n and text[j] == c
            inner_end = j
            # Keep line breaks (an escaped one can sit inside the string) so line numbers stay right.
            out.append(c + "".join("\n" if ch == "\n" else " " for ch in text[i + 1:inner_end]))
            if closed:
                out.append(c)
                j += 1
            i = j
        else:
            out.append(c)
            i += 1
    result = "".join(out)
    assert len(result) == len(text)
    return result


class Source:
    """Original text + masked text + offset/line helpers."""

    def __init__(self, text: str):
        self.text = text
        self.masked = mask(text)
        self._starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line_of(self, offset: int) -> int:
        return bisect.bisect_right(self._starts, offset)

    def quote(self, start: int, end: int) -> str:
        return self.text[start:end].strip()


def find_matching(masked: str, open_idx: int) -> int:
    """Index of the bracket that closes the one at open_idx, or -1."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    open_ch = masked[open_idx]
    close_ch = pairs[open_ch]
    depth = 0
    for i in range(open_idx, len(masked)):
        ch = masked[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return -1


def balanced(masked: str) -> bool:
    stack: List[str] = []
    pairs = {")": "(", "}": "{", "]": "["}
    for ch in masked:
        if ch in "({[":
            stack.append(ch)
        elif ch in ")}]":
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack


def split_top_level(text: str, sep: str = ",") -> List[str]:
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def name_tokens(name: str) -> List[str]:
    """camelCase / snake_case -> lowercase word tokens ('skillUp' -> skill, up)."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    return [t.lower() for t in re.split(r"[\s_$]+", spaced) if t]


# ---------------------------------------------------------------- functions

_FUNC_KEYWORDS = {
    "external", "public", "internal", "private", "view", "pure", "payable",
    "virtual", "override", "constant",
}


@dataclass
class Function:
    name: str
    params: str
    header: str
    start: int            # offset of the word "function"
    body_start: int       # offset just after "{"  (-1 when there is no body)
    body_end: int         # offset of the closing "}" (-1 when no body)
    visibility: str       # external | public | internal | private
    mutability: str       # view | pure | payable | ""
    modifiers: List[str]  # names only, lowercase
    param_names: List[str]

    @property
    def has_body(self) -> bool:
        return self.body_start >= 0

    def callable_from_outside(self) -> bool:
        return self.visibility in ("external", "public")


def _strip_returns(header: str) -> str:
    m = re.search(r"\breturns\s*\(", header)
    if not m:
        return header
    close = find_matching(header, m.end() - 1)
    if close == -1:
        return header[: m.start()]
    return header[: m.start()] + " " + header[close + 1:]


def _parse_header(header: str) -> Tuple[str, str, List[str]]:
    header = _strip_returns(header)
    visibility, mutability, mods = "public", "", []   # old default: public
    pos = 0
    while pos < len(header):
        m = re.compile(IDENT).search(header, pos)
        if not m:
            break
        word = m.group(0)
        pos = m.end()
        # skip an argument list directly after the word
        look = re.compile(r"\s*\(").match(header, pos)
        if look:
            close = find_matching(header, look.end() - 1)
            pos = len(header) if close == -1 else close + 1
        low = word.lower()
        if low in ("external", "public", "internal", "private"):
            visibility = low
        elif low in ("view", "pure", "payable"):
            mutability = low
        elif low in _FUNC_KEYWORDS:
            continue
        else:
            mods.append(low)
    return visibility, mutability, mods


def parse_params(params: str) -> List[str]:
    names = []
    for part in split_top_level(params):
        words = re.findall(IDENT, part)
        if len(words) >= 2 and words[-1] not in ("memory", "calldata", "storage", "payable"):
            names.append(words[-1])
    return names


def _parse_one(masked: str, name: str, start: int, open_paren: int, default_visibility: str):
    close_paren = find_matching(masked, open_paren)
    if close_paren == -1:
        return None
    j = close_paren + 1
    while j < len(masked) and masked[j] not in "{;":
        j += 1
    if j >= len(masked):
        return None
    header = masked[close_paren + 1:j]
    vis, mut, mods = _parse_header(header)
    if not re.search(r"\b(external|public|internal|private)\b", header):
        vis = default_visibility
    params = masked[open_paren + 1:close_paren]
    if masked[j] == ";":
        body_start = body_end = -1
    else:
        body_end = find_matching(masked, j)
        if body_end == -1:
            return None
        body_start = j + 1
    return Function(
        name=name, params=params, header=header, start=start,
        body_start=body_start, body_end=body_end, visibility=vis,
        mutability=mut, modifiers=mods, param_names=parse_params(params),
    )


def find_functions(src: Source) -> List[Function]:
    """Functions, constructors, fallback/receive and modifiers (as internal)."""
    masked = src.masked
    result: List[Function] = []
    for m in re.finditer(r"\bfunction\s+(" + IDENT + r")\s*\(", masked):
        fn = _parse_one(masked, m.group(1), m.start(), m.end() - 1, "public")
        if fn:
            result.append(fn)
    for m in re.finditer(r"\b(fallback|receive|constructor)\s*\(", masked):
        default = "internal" if m.group(1) == "constructor" else "external"
        fn = _parse_one(masked, m.group(1), m.start(), m.end() - 1, default)
        if fn:
            result.append(fn)
    for m in re.finditer(r"\bmodifier\s+(" + IDENT + r")\s*(\(|\{)", masked):
        if m.group(2) == "(":
            fn = _parse_one(masked, m.group(1), m.start(), m.end() - 1, "internal")
        else:
            end = find_matching(masked, m.end() - 1)
            fn = None if end == -1 else Function(
                m.group(1), "", "", m.start(), m.end(), end, "internal", "", [], [])
        if fn:
            fn.visibility = "internal"
            result.append(fn)
    result.sort(key=lambda f: f.start)
    return result


def extend_receiver(masked: str, start: int) -> int:
    """Move a call's start back over its receiver: 'token.' in token.approve(...)."""
    m = re.search(r"([\w$\]\[]+(?:\s*\.\s*[\w$\]\[]+)*\s*\.\s*)$", masked[:start])
    return m.start() if m else start


# --------------------------------------------------------------- statements

_BLOCK_WORDS = {"else", "do", "unchecked", "try", "catch", "assembly", "returns"}


def split_statements(masked: str, start: int, end: int) -> List[Tuple[int, int]]:
    """Statement spans (start, end) inside masked[start:end].

    Statements end at ';' (paren depth 0) or at a block brace. A '{' that
    follows an identifier (call options such as .call{value: x}(...)) does not
    split the statement.
    """
    spans: List[Tuple[int, int]] = []
    depth = 0
    cur = start
    i = start
    while i < end:
        ch = masked[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth == 0 and ch == ";":
            if masked[cur:i].strip():
                spans.append((cur, i + 1))
            cur = i + 1
        elif depth == 0 and ch == "{":
            before = masked[cur:i].rstrip()
            last_word = re.search(r"(" + IDENT + r")$", before)
            is_call_options = (
                bool(last_word)
                and last_word.group(1) not in _BLOCK_WORDS
                and not before.endswith(")")
            )
            if is_call_options:
                close = find_matching(masked, i)
                if close != -1:
                    i = close
            else:
                if before.strip():
                    spans.append((cur, i))
                cur = i + 1
        elif depth == 0 and ch == "}":
            if masked[cur:i].strip():
                spans.append((cur, i))
            cur = i + 1
        i += 1
    if masked[cur:end].strip():
        spans.append((cur, end))
    return spans


# ------------------------------------------------------------ state variables

_NON_VAR_STARTS = (
    "function", "event", "error", "using", "modifier", "constructor", "receive",
    "fallback", "enum", "struct", "emit", "pragma", "import", "return",
)


def find_state_variables(src: Source) -> Dict[str, str]:
    """name -> 'mutable' | 'constant' | 'immutable' for contract-level variables."""
    masked = src.masked
    variables: Dict[str, str] = {}
    for cm in re.finditer(
        r"\b(?:abstract\s+)?(contract|library|interface)\s+(" + IDENT + r")[^{;]*\{", masked
    ):
        open_idx = cm.end() - 1
        close_idx = find_matching(masked, open_idx)
        if close_idx == -1:
            continue
        depth = 0
        chunk_start = open_idx + 1
        i = open_idx + 1
        while i < close_idx:
            ch = masked[i]
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif depth == 0 and ch == "{":
                end = find_matching(masked, i)
                if end == -1:
                    break
                i = end
                chunk_start = i + 1
            elif depth == 0 and ch == ";":
                decl = masked[chunk_start:i].strip()
                chunk_start = i + 1
                _record_variable(decl, variables)
            i += 1
    return variables


def _record_variable(decl: str, variables: Dict[str, str]) -> None:
    if not decl:
        return
    first = re.match(IDENT, decl)
    if first and first.group(0) in _NON_VAR_STARTS:
        return
    cleaned = decl.replace("=>", "->")
    left = cleaned.split("=")[0]
    words = re.findall(IDENT, left)
    if len(words) < 2:
        return
    name = words[-1]
    kind = "mutable"
    if "constant" in words:
        kind = "constant"
    elif "immutable" in words:
        kind = "immutable"
    variables[name] = kind


def variable_write_pattern(name: str) -> "re.Pattern[str]":
    nested = r"\[(?:[^\[\]]|\[[^\]]*\])*\]"
    return re.compile(
        rf"(?<![\w.$]){re.escape(name)}\b(?:\s*{nested})*(?:\s*\.\s*\w+(?:\s*{nested})*)*"
        r"\s*(?:=(?![=>])|[-+*/%|&^]=|<<=|>>=|\+\+|--)"
        rf"|\bdelete\s+{re.escape(name)}\b"
        rf"|(?<![\w.$]){re.escape(name)}\s*\.\s*(?:push|pop)\s*\("
    )
