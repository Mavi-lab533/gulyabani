"""Read-only line view over decoded text (Requirement 19).

Minified ("dense") JavaScript often puts a whole program on one physical line,
which makes line-number citations useless. For dense JS/TS files this module
splits each physical line into "virtual lines" at `;`, `{` and `}` that sit in
plain code (not inside strings, comments, templates or regex literals).

Rules that keep this safe:
- The view never changes the text. `restore(view)` gives back the exact input.
- When the tokenizer cannot decide what a character means, it stops splitting
  for the rest of that physical line. It loses precision, never characters.
- State resets on every physical line, so constructs spanning lines are not
  followed (documented in docs/what-it-does-not-cover.md).
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from pathlib import PurePosixPath

from gulyabani.constants import DENSE_AVG_LINE, DENSE_FIRST_LINES, DENSE_LONG_LINE

VIRTUAL_LINE_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"})

# After these characters a "/" starts a regex literal.
REGEX_AFTER_OPS = frozenset("(,=:[!&|?;+-*%<>~^{")
# After these words a "/" starts a regex literal.
REGEX_AFTER_WORDS = frozenset(
    {
        "return", "typeof", "instanceof", "in", "of", "new", "delete",
        "void", "throw", "case", "do", "else", "yield", "await",
    }
)
SPLIT_CHARS = frozenset(";{}")


@dataclass(frozen=True)
class VirtualLine:
    number: int  # 1-based, over the whole entry
    text: str  # exact substring of one physical line ("" for an empty line)
    physical_line: int  # 1-based
    start_col: int  # 1-based code-point column of text[0] in the physical line
    end_col: int  # inclusive; start_col - 1 for an empty line


@dataclass(frozen=True)
class TextView:
    path: str
    dense: bool  # Req 19.2
    virtual: bool  # True only for dense JS/TS entries (Req 19.3)
    lines: tuple[VirtualLine, ...]  # one per physical line when virtual is False
    breaks: tuple[str, ...]  # break of each physical line: "\n", "\r\n" or ""


# --- Physical lines and the dense test (task 3.8) -------------------------


def physical_lines(text: str) -> list[tuple[str, str]]:
    """Split at "\\n" into (content, break) pairs.

    "\\r\\n" is one break. A lone "\\r", U+2028 and U+2029 are ordinary
    characters. A final line without a break has break "". Empty text has no lines.
    """
    result: list[tuple[str, str]] = []
    start = 0
    while start < len(text):
        newline = text.find("\n", start)
        if newline < 0:
            result.append((text[start:], ""))
            break
        if newline > start and text[newline - 1] == "\r":
            result.append((text[start : newline - 1], "\r\n"))
        else:
            result.append((text[start:newline], "\n"))
        start = newline + 1
    return result


def is_dense(contents: list[str]) -> bool:
    """True if the file looks minified. Lengths are code points; integer math only."""
    lens = [len(c) for c in contents if len(c) > 0]
    if not lens:
        return False
    return max(lens[:DENSE_FIRST_LINES]) > DENSE_LONG_LINE or sum(lens) > DENSE_AVG_LINE * len(lens)


# --- Tokenizer (tasks 3.9-3.11) -------------------------------------------

Prev = tuple[str, str] | None  # (kind, value): kind is "op", "word", "literal_end", "regex_end"


def regex_or_division(prev: Prev) -> str | None:
    """Decide what a "/" means from the previous significant token.

    Returns "regex", "division", or None when the table cannot decide.
    """
    if prev is None:
        return None
    kind, value = prev
    if kind in ("literal_end", "regex_end"):
        return "division"
    if kind == "word":
        return "regex" if value in REGEX_AFTER_WORDS else "division"
    if value in REGEX_AFTER_OPS:
        return "regex"
    if value == "]":
        return "division"
    return None  # ")", "}" and any other character


def _is_word_char(c: str) -> bool:
    return c.isalnum() or c in "_$"


def _find_quote_end(s: str, i: int, quote: str) -> int:
    """Index of the unescaped closing quote after s[i], or -1."""
    j = i + 1
    while j < len(s):
        if s[j] == "\\":
            j += 2
        elif s[j] == quote:
            return j
        else:
            j += 1
    return -1


def _find_template_end(s: str, i: int) -> int:
    """Index of the closing backtick, or -1 if unclosed or "${" comes first."""
    j = i + 1
    while j < len(s):
        c = s[j]
        if c == "\\":
            j += 2
        elif c == "`":
            return j
        elif c == "$" and s[j + 1 : j + 2] == "{":
            return -1
        else:
            j += 1
    return -1


def _find_regex_end(s: str, i: int) -> int:
    """Index just past the regex literal starting at s[i] (flags included), or -1."""
    j = i + 1
    in_class = False
    while j < len(s):
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == "[":
            in_class = True
        elif c == "]":
            in_class = False
        elif c == "/" and not in_class:
            j += 1
            while j < len(s) and s[j].isascii() and s[j].isalpha():
                j += 1
            return j
        j += 1
    return -1


def tokenize_line(content: str) -> list[int]:
    """End offsets (exclusive, ascending) of the virtual lines of one physical line.

    The last offset equals len(content) when content is not empty; "" gives [].
    """
    s, n = content, len(content)
    i = 0
    ends: list[int] = []
    prev: Prev = None
    while i < n:
        c = s[i]
        if c in "'\"":
            j = _find_quote_end(s, i, c)
            if j < 0:
                break
            prev, i = ("literal_end", c), j + 1
        elif c == "`":
            j = _find_template_end(s, i)
            if j < 0:
                break
            prev, i = ("literal_end", "`"), j + 1
        elif c == "/" and s[i + 1 : i + 2] == "/":
            break  # line comment: the rest of the line is one virtual line
        elif c == "/" and s[i + 1 : i + 2] == "*":
            j = s.find("*/", i + 2)
            if j < 0:
                break
            i = j + 2  # comments do not change prev
        elif c == "/":
            kind = regex_or_division(prev)
            if kind is None:
                break
            if kind == "regex":
                j = _find_regex_end(s, i)
                if j < 0:
                    break
                prev, i = ("regex_end", "/"), j
            else:
                prev, i = ("op", "/"), i + 1
        elif c in SPLIT_CHARS:
            i += 1
            ends.append(i)
            prev = ("op", c)
        elif c.isspace():
            i += 1
        elif _is_word_char(c):
            j = i + 1
            while j < n and _is_word_char(s[j]):
                j += 1
            prev, i = ("word", s[i:j]), j
        else:
            prev, i = ("op", c), i + 1
    if n and (not ends or ends[-1] != n):
        ends.append(n)
    return ends


# --- Views, restore and mapping (task 3.12) --------------------------------


def _uses_virtual_lines(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in VIRTUAL_LINE_EXTENSIONS


def build_view(path: str, text: str) -> TextView:
    """Build the line view of one decoded text entry. Same text, same view."""
    physical = physical_lines(text)
    contents = [content for content, _ in physical]
    dense = is_dense(contents)
    virtual = dense and _uses_virtual_lines(path)
    lines: list[VirtualLine] = []
    for p, content in enumerate(contents, start=1):
        ends = tokenize_line(content) if virtual else ([len(content)] if content else [])
        if not ends:
            lines.append(VirtualLine(len(lines) + 1, "", p, 1, 0))
            continue
        start = 0
        for end in ends:
            lines.append(VirtualLine(len(lines) + 1, content[start:end], p, start + 1, end))
            start = end
    return TextView(path, dense, virtual, tuple(lines), tuple(b for _, b in physical))


def restore(view: TextView) -> str:
    """Rebuild the exact original text from the view."""
    parts: list[str] = []
    lines = view.lines
    for index, line in enumerate(lines):
        parts.append(line.text)
        is_last_of_physical = index + 1 == len(lines) or lines[index + 1].physical_line != line.physical_line
        if is_last_of_physical:
            parts.append(view.breaks[line.physical_line - 1])
    return "".join(parts)


def to_virtual(view: TextView, physical_line: int, col: int) -> tuple[int, int]:
    """Map a physical (line, column) to a virtual (line, column). 1-based.

    Raises ValueError for positions that have no character (such as line breaks).
    """
    if not view.virtual:
        return physical_line, col
    key = (physical_line, col)
    index = bisect.bisect_right(view.lines, key, key=lambda v: (v.physical_line, v.start_col)) - 1
    if index >= 0:
        v = view.lines[index]
        if v.physical_line == physical_line and v.start_col <= col <= v.end_col:
            return v.number, col - v.start_col + 1
    raise ValueError(f"No character at physical line {physical_line}, column {col}.")


def to_physical(view: TextView, virtual_line: int, col: int) -> tuple[int, int]:
    """Map a virtual (line, column) to a physical (line, column). 1-based."""
    if not view.virtual:
        return virtual_line, col
    if not 1 <= virtual_line <= len(view.lines):
        raise ValueError(f"No virtual line {virtual_line}.")
    v = view.lines[virtual_line - 1]
    if not 1 <= col <= len(v.text):
        raise ValueError(f"No character at virtual line {virtual_line}, column {col}.")
    return v.physical_line, v.start_col + col - 1
