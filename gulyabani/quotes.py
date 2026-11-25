"""The one place where quotes are shortened (task 24.2).

Rules (steering: honesty rules, rule 3):

- A quote that was shortened ends with `…` when its end was cut, and starts with `…` when its
  beginning was cut. A cut quote never looks like the whole line.
- Every limit counts the marks too: the result is never longer than `limit` characters.
- A text that fits is returned unchanged, with no marks.

Everything is pure text work. Nothing is executed and nothing touches the network or the disk.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

ELLIPSIS = "\u2026"
DEFAULT_QUOTE_CHARS = 160  # the longest quote shown on a card
DEFAULT_CONTEXT_BEFORE = 40  # characters of the line kept before a match when the line is cut


@dataclass(frozen=True)
class Clipped:
    """A quote and where it came from: `text[start:end]` of the source, plus the marks."""

    quote: str
    start: int
    end: int
    cut_start: bool
    cut_end: bool


def clip_head(text: str, limit: int) -> str:
    """The start of `text`, at most `limit` characters; a cut text ends with `…`."""
    if limit < 1:
        return ""
    if len(text) <= limit:
        return text
    return text[: limit - 1] + ELLIPSIS


def clip_from(text: str, begin: int, limit: int) -> str:
    """`text` from offset `begin`, at most `limit` characters with the marks.

    A leading `…` shows that the text starts after the first character; a trailing `…` shows that
    more characters follow.
    """
    if limit < 1:
        return ""
    begin = min(max(begin, 0), len(text))
    lead = ELLIPSIS if begin > 0 else ""
    rest = text[begin:]
    room = limit - len(lead)
    if len(rest) <= room:
        return lead + rest
    return lead + rest[: max(0, room - 1)] + ELLIPSIS


def clip_span(text: str, begin: int, width: int) -> str:
    """`width` characters of `text` from offset `begin`, with a `…` on each side that was cut.

    The marks are added on top of `width` (used for dense-file excerpt lines, Req 19.7).
    """
    begin = min(max(begin, 0), len(text))
    part = text[begin : begin + max(0, width)]
    return (ELLIPSIS if begin > 0 else "") + part + (ELLIPSIS if begin + width < len(text) else "")


def clip_first_line(text: str, limit: int = DEFAULT_QUOTE_CHARS) -> str:
    """The first non-empty line of `text`, cut to `limit`; more lines after it also end the quote with `…`.

    Spaces and tabs around the line are trimmed. That removes no content, so the result is still an
    exact piece of the line.
    """
    lines = [line.strip() for line in text.strip().splitlines()]
    if not lines:
        return ""
    first, more = lines[0], len(lines) > 1
    if len(first) > limit:
        return clip_head(first, limit)
    return first + ELLIPSIS if more else first


def clip_window(
    text: str, start: int, end: int, limit: int = DEFAULT_QUOTE_CHARS, before: int = DEFAULT_CONTEXT_BEFORE
) -> Clipped:
    """A window of one line around the match `text[start:end]`, at most `limit` characters.

    A line that fits is returned whole. A longer line is cut around the match: up to `before`
    characters of context come first, then the match and what follows. `…` marks the side or sides
    that were cut. The window always contains the first character of the match.
    """
    size = len(text)
    if size <= limit:
        return Clipped(text, 0, size, False, False)
    first = min(max(start, 0), size - 1)
    begin = max(0, first - max(0, min(before, limit // 2)))
    lead = 1 if begin > 0 else 0
    if size - begin + lead <= limit:  # the rest of the line fits: no mark at the end
        return Clipped((ELLIPSIS if lead else "") + text[begin:], begin, size, bool(lead), False)
    width = limit - lead - 1
    stop = begin + width
    return Clipped((ELLIPSIS if lead else "") + text[begin:stop] + ELLIPSIS, begin, stop, bool(lead), True)


_INVISIBLE_SHOWN = re.compile(r"<U\+([0-9A-F]{4,6})>")


def show_invisible(text: str) -> str:
    """Characters you cannot see (except tabs) written as <U+XXXX>, so a quote never hides them."""
    return "".join(c if (c == "\t" or c.isprintable()) else f"<U+{ord(c):04X}>" for c in text)


def unshow_invisible(text: str) -> str:
    """The reverse of `show_invisible`: <U+XXXX> back to the character (used to find a quote in the file)."""
    return _INVISIBLE_SHOWN.sub(lambda m: chr(int(m.group(1), 16)), text)


def strip_marks(quote: str) -> str:
    """The quote without its leading and trailing cut marks.

    Only the `…` character is a cut mark. A source line that really ends in `...` keeps those dots.
    """
    core = quote.strip()
    if core.startswith(ELLIPSIS):
        core = core[len(ELLIPSIS):]
    if core.endswith(ELLIPSIS):
        core = core[: -len(ELLIPSIS)]
    return core


def appears_in(quote: str, line: str) -> int:
    """The offset of the quote (without its marks) inside `line`, or -1 when it is not there."""
    core = strip_marks(quote)
    if not core:
        return -1
    return line.find(core)


def is_marked_as_cut(quote: str, source: str) -> bool:
    """True when `quote` is the whole `source`, or when every cut side carries a mark."""
    core = strip_marks(quote)
    if not core:
        return False  # a quote with no content proves nothing
    offset = source.find(core)
    if offset < 0:
        return False
    cut_start, cut_end = offset > 0, offset + len(core) < len(source)
    return (not cut_start or quote.strip().startswith(ELLIPSIS)) and (
        not cut_end or quote.strip().endswith(ELLIPSIS)
    )
