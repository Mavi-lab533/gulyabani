"""The exact text of a GulyabaniGrimoire (Requirement 21.1).

`render_grimoire` is what is counted against `evidence_bundle_max_chars` and what the
AI reviewers read. The stored `file_path` of an excerpt is never changed; only the
label and the header show shortened names.
"""

from __future__ import annotations

from gulyabani.constants import NAME_CLIP
from gulyabani.models import GulyabaniGrimoire, Excerpt

METADATA_PATH = "<metadata>"
LABEL_SEPARATOR_CHARS = 1  # the newline after the label line
TRAILER_CHARS = 2  # the newline that ends the text plus the blank line


def short_name(path: str, limit: int = NAME_CLIP) -> str:
    """The path shortened to `limit` code points: the first limit-1 plus `…` (gulyabani/quotes.py)."""
    from gulyabani.quotes import clip_head

    return clip_head(path, limit)


def location(excerpt: Excerpt) -> str:
    if excerpt.file_path == METADATA_PATH:
        return "metadata"
    return f"lines {excerpt.start_line}-{excerpt.end_line}"


def label_line(excerpt: Excerpt, number: int | None = None) -> str:
    """`[#N] kind short_path location`. `number` overrides the excerpt's own number."""
    n = excerpt.number if number is None else number
    return f"[#{n}] {excerpt.kind} {short_name(excerpt.file_path)} {location(excerpt)}"


def excerpt_cost(excerpt: Excerpt, number: int) -> int:
    """Characters this excerpt adds to the rendered bundle when it gets `number`."""
    return len(label_line(excerpt, number)) + LABEL_SEPARATOR_CHARS + len(excerpt.text) + TRAILER_CHARS


def render_excerpt(excerpt: Excerpt) -> str:
    return f"{label_line(excerpt)}\n{excerpt.text}\n\n"


def render_grimoire(bundle: GulyabaniGrimoire) -> str:
    """The header, then each excerpt as a label line, its text and a blank line."""
    return bundle.header + "".join(render_excerpt(e) for e in bundle.excerpts)
