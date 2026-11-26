"""Card in, HTML out, for the read-only web UI (spec web-ui, tasks 3 and 4).

Every value that comes from a card or the history is untrusted text. The rules are structural:

- `text(value)` is the one escape point: it writes invisible and control characters as `<U+XXXX>`
  (as the card does) and then HTML-escapes the result.
- Markup is built only by `el()`. A child that is a plain `str` (or any non-`Html` value) is always
  passed through `text()`. Only an `Html` value, which this module makes from fixed strings, is kept.
  Joining an `Html` value with a plain string gives a plain string, so it is escaped again, never kept.
- Attribute values are fixed strings from this module. `el()` refuses any attribute value outside a
  small character set, every `on...` handler, `style`, and any link that does not start with "/" or "#".
  Links to a detail page are built from an integer id only.

Pure functions: nothing here reads the database or fetches anything.

Known limits (also listed in docs/what-it-does-not-cover.md):
- The page shows quotes as the stored card holds them. The card re-checked them when it was made;
  the UI does not read the extension or contract again.
"""

from __future__ import annotations

import html
import re
from collections.abc import Sequence
from dataclasses import dataclass

from gulyabani.contract_card import (
    CONTRACT_LABELS,
    COURT_NOT_REVIEWED,
    NOT_LOOKED_AT,
    NOT_LOOKED_AT_CLOSING,
    NOT_LOOKED_AT_TITLE,
    _court_reason,
    plain_words_of,
)
from gulyabani.contract_gate import Verdict as GateVerdict
from gulyabani.court.render import METADATA_PATH
from gulyabani.models import Finding, XRayCard
from gulyabani.quotes import show_invisible
from gulyabani.store import ContractCardRow, ScanRow
from gulyabani.xray_card import (
    AI_UNAVAILABLE_NOTICE,
    CHAIN_HEADER,
    UNREAD_TEXT,
    VERDICT_LABELS,
    coverage_lines,
    evidence_strength_line,
    malicious_list_line,
)

CSS_PATH = "/ui/static/ui.css"
JS_PATH = "/ui/static/ui.js"
LIST_PATH = "/ui"
LIST_LIMIT = 200

UNREADABLE_LABEL = "The stored card could not be read"
NO_SCANS = "No scans are stored yet. Run gulyabani scan or gulyabani scan-contract, then reload this page."
HISTORY_FAILED = "The scan history could not be loaded. Nothing below means there are no scans."
CARD_UNREADABLE = "The stored card could not be read, so nothing from it is shown."
NOT_FOUND = "There is no stored scan with this id."
UNPROVEN_INTRO = "These claims have no quote from the files, so they are not counted as findings."
NO_FINDINGS_LISTED = "No findings are listed on this card."


class Html(str):
    """Markup made by this module from fixed strings and escaped text."""

    __slots__ = ()


def text(value: object) -> Html:
    """The one escape point: invisible and control characters as <U+XXXX>, then HTML-escaped."""
    if value is None:
        return Html("")
    return Html(html.escape(show_invisible(str(value)), quote=True))


# --- the markup builder --------------------------------------------------------------------------------------

_TAG = re.compile(r"^[a-z][a-z0-9]*\Z")
_ATTR_NAME = re.compile(r"^[a-zA-Z][a-zA-Z-]*\Z")
_ATTR_VALUE = re.compile(r"^[A-Za-z0-9 /_#:.=,-]*\Z")
_VOID = frozenset({"meta", "link", "input", "br"})
_LINK_ATTRS = frozenset({"href", "src"})


def _attr(name: str, value: str | int) -> Html:
    name = name.rstrip("_").replace("_", "-")
    value = str(value)
    if not _ATTR_NAME.match(name) or name.lower().startswith("on") or name.lower() == "style":
        raise ValueError(f"Attribute {name!r} is not allowed.")
    if not _ATTR_VALUE.match(value):
        raise ValueError(f"The value of attribute {name!r} is not a fixed, plain value.")
    if name in _LINK_ATTRS and (not value.startswith(("/", "#")) or value.startswith("//") or ":" in value):
        raise ValueError("Only same-origin paths and #anchors may be linked.")
    return Html(f' {name}="{value}"')


def _part(child: object) -> str:
    return child if isinstance(child, Html) else text(child)


def frag(*children: object) -> Html:
    """Several children side by side, each escaped unless it is already `Html`."""
    return Html("".join(_part(c) for c in children if c is not None))


def el(tag: str, *children: object, **attrs: str | int) -> Html:
    """One element. Plain-string children are escaped; attribute values must be fixed plain values."""
    if not _TAG.match(tag) or tag in ("script", "style") and children:
        raise ValueError(f"Element {tag!r} is not allowed here.")
    opening = Html(f"<{tag}{''.join(_attr(k, v) for k, v in attrs.items())}>")
    if tag in _VOID:
        return opening
    return Html(f"{opening}{frag(*children)}</{tag}>")


def detail_href(gate: str, row_id: int) -> str:
    """The link to one detail page, built from an integer id only."""
    kind = "contract" if gate == "contract" else "extension"
    return f"/ui/{kind}/{int(row_id)}"


# --- verdict shapes --------------------------------------------------------------------------------------------

_SHAPES: dict[str, tuple[str, tuple[Html, ...]]] = {
    "circle_check": ("Circle with a check mark", (
        el("circle", cx=8, cy=8, r="6.5"), el("path", d="M5 8.5l2 2 4-4.5"))),
    "triangle": ("Triangle with an exclamation mark", (
        el("polygon", points="8,1.5 15,14.5 1,14.5"), el("path", d="M8 6v4"), el("circle", cx=8, cy=12, r="0.6"))),
    "octagon_cross": ("Octagon with a cross", (
        el("polygon", points="5,1 11,1 15,5 15,11 11,15 5,15 1,11 1,5"), el("path", d="M5.5 5.5l5 5M10.5 5.5l-5 5"))),
    "dashed_question": ("Dashed circle with a question mark", (
        el("circle", cx=8, cy=8, r="6.5", class_="dashed"),
        el("path", d="M6.2 6.4a1.8 1.8 0 1 1 2.6 1.6c-.6.3-.8.7-.8 1.3"), el("circle", cx=8, cy="11.6", r="0.6"))),
    "dashed": ("Dashed circle", (el("circle", cx=8, cy=8, r="6.5", class_="dashed"),)),
}
EXTENSION_SHAPES = {
    "clean": ("circle_check", "ok"),
    "suspicious": ("triangle", "warn"),
    "malicious": ("octagon_cross", "bad"),
    "unscanned": ("dashed_question", "unknown"),
}
CONTRACT_SHAPES = {
    GateVerdict.FINDINGS: ("triangle", "warn"),
    GateVerdict.NO_FINDINGS: ("dashed", "unknown"),  # never the check mark: it must not read as good
    GateVerdict.COULD_NOT_BE_CHECKED: ("dashed_question", "unknown"),
}
UNKNOWN_SHAPE = ("dashed_question", "unknown")


def icon(shape: str, tone: str) -> Html:
    """An inline SVG shape with a <title>, so the shape has a text equivalent. Color never stands alone."""
    title, parts = _SHAPES[shape]
    tone = tone if tone in ("ok", "warn", "bad", "unknown") else "unknown"
    return el("svg", el("title", title), *parts, class_=f"icon tone-{tone}", viewBox="0 0 16 16", role="img",
              width=20, height=20)


def verdict_badge(label: str, shape: tuple[str, str]) -> Html:
    return el("span", icon(*shape), " ", el("span", label, class_="label"), class_="verdict")


def card_label(card: XRayCard) -> str:
    """The verdict label exactly as the card writes it (the same words as the text card)."""
    if card.subject_kind == "contract":
        return CONTRACT_LABELS.get(card.contract_verdict or "", "Could not be checked")
    return VERDICT_LABELS.get(card.verdict.verdict, VERDICT_LABELS["unscanned"])


def card_shape(card: XRayCard) -> tuple[str, str]:
    if card.subject_kind == "contract":
        return CONTRACT_SHAPES.get(card.contract_verdict or "", UNKNOWN_SHAPE)
    return EXTENSION_SHAPES.get(card.verdict.verdict, UNKNOWN_SHAPE)


# --- page frame ------------------------------------------------------------------------------------------------


def page(title: str, *body: object) -> Html:
    """A whole page: same-origin stylesheet and script only, skip link first, then the main content."""
    head = el(
        "head",
        el("meta", charset="utf-8"),
        el("meta", name="viewport", content="width=device-width, initial-scale=1"),
        el("title", title),
        el("link", rel="stylesheet", href=CSS_PATH),
        el("script", src=JS_PATH, defer="defer"),
    )
    header = el("header", el("span", "Gulyabani", class_="brand"), el("nav", el("a", "All scans", href=LIST_PATH)))
    content = el("body", el("a", "Skip to main content", href="#main", class_="skip"), header,
                 el("main", *body, id="main", tabindex="-1"))
    return Html("<!doctype html>\n" + el("html", head, content, lang="en") + "\n")


def message_page(title: str, sentence: str) -> Html:
    return page(f"Gulyabani: {title}", el("h1", title), el("p", sentence, class_="message"))


def section(heading: str, *parts: object, sid: str) -> Html:
    return el("section", el("h2", heading, id=sid), *parts, aria_labelledby=sid)


def bullets(items: Sequence[object]) -> Html:
    return el("ul", *(el("li", item) for item in items))


# --- list page (task 4.1) --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class ListRow:
    gate: str
    row_id: int
    name: str
    label: str
    shape: tuple[str, str]
    scanned_at: str


def list_rows(scans: Sequence[ScanRow], contracts: Sequence[ContractCardRow]) -> list[ListRow]:
    """Extension and contract rows in one list, newest first (by the stored ISO time, then id)."""
    rows = [
        ListRow("extension", s.id, f"{s.extension_id}@{s.version}", VERDICT_LABELS.get(s.verdict, UNREADABLE_LABEL),
                EXTENSION_SHAPES.get(s.verdict, UNKNOWN_SHAPE), s.scanned_at)
        for s in scans
    ] + [
        ListRow("contract", c.id, c.source_name, CONTRACT_LABELS.get(c.contract_verdict, "Could not be checked"),
                CONTRACT_SHAPES.get(c.contract_verdict, UNKNOWN_SHAPE), c.scanned_at)
        for c in contracts
    ]
    return sorted(rows, key=lambda r: (r.scanned_at, r.row_id), reverse=True)


def _cut_sentences(cut_extensions: bool, cut_contracts: bool) -> list[Html]:
    out = []
    if cut_extensions:
        out.append(el("p", f"Only the newest {LIST_LIMIT} extension scans are shown; older ones are not listed.",
                      class_="note"))
    if cut_contracts:
        out.append(el("p", f"Only the newest {LIST_LIMIT} contract scans are shown; older ones are not listed.",
                      class_="note"))
    return out


def _list_row(row: ListRow) -> Html:
    gate = "Contract" if row.gate == "contract" else "Extension"
    return el(
        "tr",
        el("td", gate),
        el("td", el("a", row.name, href=detail_href(row.gate, row.row_id))),
        el("td", verdict_badge(row.label, row.shape)),
        el("td", el("time", row.scanned_at)),
    )


def render_list(rows: Sequence[ListRow], *, cut_extensions: bool = False, cut_contracts: bool = False) -> Html:
    """The scans list. No rows: one sentence and no table."""
    if not rows:
        return page("Gulyabani: scans", el("h1", "Scans"), el("p", NO_SCANS, class_="message"))
    head = el("thead", el("tr", *(el("th", name, scope="col") for name in ("Gate", "Name", "Verdict", "Scanned"))))
    table = el("table", el("caption", "Stored scans, newest first"), head, el("tbody", *map(_list_row, rows)),
               id="scans")
    return page("Gulyabani: scans", el("h1", "Scans"), *_cut_sentences(cut_extensions, cut_contracts), table)


def render_list_failed() -> Html:
    return message_page("Scans", HISTORY_FAILED)


# --- detail page (tasks 4.2 to 4.5) ----------------------------------------------------------------------------


def location(f: Finding) -> str:
    """`file:line` or `file:start-end`; a place label or "registry data" when the evidence is not a line."""
    if f.location_label:
        return f.location_label
    if f.file_path == METADATA_PATH:
        return "registry data"
    start = f.physical_line or f.start_line
    end = f.end_line if f.physical_line is None else start
    where = f"{f.file_path}:{start}" if end == start else f"{f.file_path}:{start}-{end}"
    return where + (f", column {f.column}" if f.column else "")


def has_quote(f: Finding) -> bool:
    return bool(f.quote.strip())


def _quote_block(f: Finding) -> Html:
    """The verbatim quote, one element per line, each with its line number. Whitespace kept by CSS."""
    lines = f.quote.split("\n")
    if len(f.line_numbers) == len(lines):
        numbers: list[int | None] = list(f.line_numbers)
    elif f.file_path == METADATA_PATH or f.location_label:
        numbers = [None] * len(lines)
    else:
        first = f.physical_line or f.start_line
        numbers = [first + i for i in range(len(lines))]
    rows = [
        el("span", el("span", "" if n is None else n, class_="ln"), el("span", line, class_="code"), class_="qline")
        for n, line in zip(numbers, lines)
    ]
    return el("pre", *rows, class_="quote")


def _finding_item(f: Finding, gate: str) -> Html:
    parts: list[object] = [el("h3", f.phrase, " (", f.technical, ")")]
    plain = plain_words_of(f.technical) if gate == "contract" else ""
    if plain:
        parts.append(el("p", "In plain words: ", plain))
    facts = [el("li", "Severity: ", f.severity or "not set")]
    if gate == "contract":
        facts.append(el("li", "Confidence: ", f.confidence or "not set"))
    facts.append(el("li", "Where: ", el("code", location(f))))
    parts.append(el("ul", *facts, class_="facts"))
    parts.append(el("details", el("summary", "Evidence"), _quote_block(f), open="open"))
    return el("li", *parts, class_="finding")


def _findings_section(card: XRayCard, sid: str) -> Html:
    shown = [f for f in card.findings if has_quote(f)]
    if not shown:
        return section("Findings", el("p", NO_FINDINGS_LISTED), sid=sid)
    return section("Findings", el("ol", *(_finding_item(f, card.gate) for f in shown), class_="findings"), sid=sid)


def _unproven_section(card: XRayCard, sid: str) -> Html | None:
    no_quote = [f"{f.phrase} ({f.technical}) at {location(f)}" for f in card.findings if not has_quote(f)]
    claims = [*no_quote, *card.unproven_claims]
    if not claims:
        return None
    return section("Unproven", el("p", UNPROVEN_INTRO), bullets(claims), sid=sid)


def _verdict_section(card: XRayCard, sid: str) -> Html:
    parts: list[object] = [el("p", verdict_badge(card_label(card), card_shape(card)), class_="verdict-line"),
                           el("p", card.plain_summary, class_="summary")]
    if card.gate == "contract":
        parts += [el("p", note) for note in card.coverage_notes if note.startswith("No findings by these")]
    else:
        strength = evidence_strength_line(card)
        if strength:
            parts.append(el("p", strength))
    if card.ai_court_note:
        parts.append(el("p", card.ai_court_note, class_="court-note"))
    if card.ai_unavailable:
        parts.append(el("p", "Notice: ", AI_UNAVAILABLE_NOTICE, class_="court-note"))
    return section("Verdict", *parts, sid=sid)


def _not_looked_at_section(card: XRayCard, sid: str) -> Html:
    """Contract cards: the fixed limits, then every reason the check could not be completed (never collapsed)."""
    items: list[object] = list(NOT_LOOKED_AT)
    items += [f"Could not be checked: {item}" for item in card.skipped_checks if item != card.ai_court_note]
    if card.ai_court_note:
        items.append(f"{COURT_NOT_REVIEWED}: {_court_reason(card.ai_court_note)}")
    title = NOT_LOOKED_AT_TITLE.rstrip(":")
    return section(title, bullets(items), el("p", NOT_LOOKED_AT_CLOSING), sid=sid)


def _extension_checks(card: XRayCard, prefix: str) -> list[Html]:
    out = []
    if card.skipped_checks:
        out.append(section("Could not be checked", bullets(card.skipped_checks), sid=f"{prefix}skipped"))
    coverage = card.verdict.coverage
    checks = [*coverage_lines(coverage)[:1], malicious_list_line(card.malicious_list)]
    out.append(section("Checks", bullets(checks), sid=f"{prefix}checks"))
    if coverage is not None and coverage.unread_files:
        unread = [frag(el("code", u.path), " (", UNREAD_TEXT.get(u.reason, u.reason), ")")
                  for u in sorted(coverage.unread_files, key=lambda u: u.path)]
        out.append(section("Files that were not read", bullets(unread), sid=f"{prefix}unread"))
    return out


def _about(card: XRayCard, sid: str) -> Html:
    if card.gate == "contract":
        facts = [("Name", card.display_name), ("Subject", "Solidity contract (source text only)")]
    else:
        facts = [("Name", card.display_name), ("Extension", card.extension_id), ("Version", card.version)]
    pairs = [frag(el("dt", key), el("dd", value)) for key, value in facts]
    return section("About this scan", el("dl", *pairs), sid=sid)


def _extras(card: XRayCard, prefix: str) -> list[Html]:
    out: list[Html] = []
    if card.gate == "contract":
        others = [n for n in card.coverage_notes if not n.startswith("No findings by these")]
        if others:
            out.append(section("Coverage", bullets(others), sid=f"{prefix}coverage"))
    if card.notes:
        out.append(section("Notes", bullets(card.notes), sid=f"{prefix}notes"))
    if card.debate_summary:
        title = "Court summary" if card.gate == "contract" else "Debate summary"
        lines = [el("p", line) for line in card.debate_summary.split("\n")]
        out.append(el("details", el("summary", title), *lines, class_="more"))
    if card.chain_references:
        refs = [frag(el("code", f"{r.file_path} line {r.line}"), ": ", el("code", r.quote)) for r in card.chain_references]
        out.append(el("details", el("summary", CHAIN_HEADER), bullets(refs), class_="more"))
    return out


def card_body(card: XRayCard, prefix: str = "") -> list[Html]:
    """The detail sections in the spec's order: verdict, court note, what to do, findings, notes."""
    parts: list[Html | None] = [_verdict_section(card, f"{prefix}verdict")]
    if card.what_to_do:
        parts.append(section("What to do", el("p", card.what_to_do), sid=f"{prefix}todo"))
    parts.append(_findings_section(card, f"{prefix}findings"))
    parts.append(_unproven_section(card, f"{prefix}unproven"))
    if card.gate == "contract":
        parts.append(_not_looked_at_section(card, f"{prefix}not-looked-at"))
    else:
        parts += _extension_checks(card, prefix)
    parts += _extras(card, prefix)
    parts.append(_about(card, f"{prefix}about"))
    return [p for p in parts if p is not None]


def render_card(card: XRayCard) -> Html:
    """One X-Ray Card as a page. The name is the heading; the verdict comes right after it."""
    body: list[object] = [el("h1", card.display_name or "Unnamed scan"), *card_body(card)]
    if card.attached_contract is not None:
        attached = card_body(card.attached_contract, "attached-")
        body.append(el("section", el("h2", "Attached contract (Contract Gate, the source you supplied)",
                                     id="attached"), *attached, aria_labelledby="attached", class_="attached"))
    return page("Gulyabani: X-Ray Card", *body)


def render_unreadable() -> Html:
    return message_page("X-Ray Card", CARD_UNREADABLE)


def render_not_found() -> Html:
    return message_page("Not found", NOT_FOUND)
