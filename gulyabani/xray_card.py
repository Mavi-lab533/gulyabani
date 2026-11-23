"""The X-Ray Card: a plain-language safety label for one extension version (Requirement 12, 21.6).

The card is built from the Judge's verdict and shows only what it can back up:

- A finding is shown only with a place (file and line) and a verbatim quote. A finding without
  evidence is not shown; a note says that some were left out.
- A claim the Judge dropped for lack of evidence is shown as "unproven", never as a finding.
- A check that did not run is listed as "could not be checked". A card never says "clean" when
  a check was skipped: such a card is shown as "could not be checked".
- The Open VSX malicious-list result is shown with its source and the age of the saved copy. A
  "not on the list" answer from an out-of-date copy is a skipped check ("could not be checked"); a
  match found in an old copy still counts.

Everything here is pure text work. Nothing is executed and nothing touches the network.

Known limits (also listed in docs/what-it-does-not-cover.md):
- The quote of a code finding is one line of the excerpt, cut to 160 characters with `…`; a
  cut quote is no longer exactly verbatim. When the excerpt has more code lines, the quote
  also ends with `…`.
- A "clean" card shows weak verified accusations (Req 10.5) as notes, not as findings.
- The everyday phrase table covers the signal types of Stage 1. A type that is not in it is
  shown by its technical name only.
- At most 10 findings are printed; the JSON form carries all of them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import replace

from gulyabani.constants import NAME_CLIP
from gulyabani.court.judge import (
    COULD_NOT_BE_CHECKED,
    INJECTION_CAP_REASON,
    NOT_SHOWN_NOTE,
    UNCHECKED_REASON,
    UNPROVEN,
    quotes_in,
)
from gulyabani.court.render import METADATA_PATH, short_name
from gulyabani.models import (
    AgentResponse,
    Coverage,
    GulyabaniGrimoire,
    Excerpt,
    Finding,
    MaliciousListInfo,
    Signal,
    UnreadFile,
    Verdict,
    XRayCard,
)

STALE_LIST_LINE = "Open VSX malicious list: the malicious list copy is out of date."
AI_UNAVAILABLE_NOTICE = "AI unavailable \u2014 Stage 1 only"
UNTRUSTED_ADVICE = "Treat this extension as untrusted until a human reviews it."
WEAK_ACCUSATION_NOTE = (
    "A reviewer's accusation was checked and its quote is real, but it is too weak to change the verdict"
)
MAX_FINDINGS_SHOWN = 10
MAX_QUOTE_CHARS = 160
MAX_REASON_CHARS = 300

VERDICT_LABELS = {
    "clean": "Clean",
    "suspicious": "Suspicious",
    "malicious": "Malicious",
    "unscanned": "Could not be checked (unscanned)",
}
WHAT_TO_DO = {
    "malicious": "Do not install this extension. If it is already installed, remove it.",
    "suspicious": "Proceed with caution and review the flagged lines before you install this extension.",
}
UNREAD_TEXT = {"binary": "binary file", "too_large": "too large to read", "undecodable": "could not be decoded"}
FAILURE_TEXT = "the check could not be completed"
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, None: 3}
_RED_FLAG_TYPES = ("ai_injection", "ai_safe_claim")
_NOT_A_FINDING = ("scan_error",)
_FILE_LINE = re.compile(r"^(?:file |\d+ more files)")

# signal type -> (what it does in everyday words, technical name)
PHRASES: dict[str, tuple[str, str]] = {
    "child_process": ("starts other programs on your computer", "child process"),
    "external_url": ("contacts an outside web address", "external URL"),
    "raw_ip": ("connects straight to a numbered internet address", "raw IP address"),
    "tunnel_service": ("talks to a temporary tunnel or request-catching service", "tunnel service"),
    "encoded_blob": ("hides a large block of encoded data", "encoded blob"),
    "invisible_unicode": ("contains characters you cannot see", "invisible Unicode"),
    "credential_path": ("mentions files where passwords or keys are kept", "credential path"),
    "theme_with_code": ("is a theme or pack that also runs code", "theme with code"),
    "ai_injection": ("contains text that tries to give orders to an AI reviewer", "AI injection"),
    "ai_safe_claim": ("says by itself that it is safe", "AI safe claim"),
    "evil_twin": ("looks like a copy of a different, real extension", "evil twin"),
    "publisher_change": ("was published by a different account than the last version", "publisher change"),
    "trusted_publishing_dropped": ("lost its secure automatic publishing", "trusted publishing dropped"),
    "possession": ("gained new powers compared with the last version", "possession"),
    "name_collision": ("has a name very close to a popular extension", "name collision"),
    "github_owner_mismatch": ("points to a code repository owned by someone else", "GitHub owner mismatch"),
    "low_version_number": ("is a brand-new first release", "low version number"),
    "campaign_link": ("is linked to a known malicious campaign", "campaign link"),
    "malicious_list_match": ("is on the Open VSX list of malicious extensions", "malicious list match"),
}
GENERIC_PHRASE = ("has code that was flagged for review", "flagged code")


def phrase_for(signal_type: str) -> tuple[str, str]:
    """(everyday words, technical name) for a signal type."""
    return PHRASES.get(signal_type, (f"was flagged as {signal_type.replace('_', ' ')}", signal_type.replace("_", " ")))


# --- findings: evidence only ----------------------------------------------------------------------------------------


def one_line(text: str) -> str:
    """The text with every line break replaced by a space, so a field stays on one line."""
    return " ".join(text.splitlines())


def _clip_quote(text: str) -> str:
    """One line of evidence. Anything left out is marked with `…`, so a cut quote never looks complete.

    A multi-line text keeps its first line and ends with `…`. A line longer than MAX_QUOTE_CHARS is cut and
    ends with `…`.
    """
    lines = text.strip().splitlines()
    if not lines:
        return ""
    first, more = lines[0].strip(), len(lines) > 1
    if len(first) > MAX_QUOTE_CHARS:
        return first[: MAX_QUOTE_CHARS - 1] + "\u2026"
    return first + "\u2026" if more else first


def _is_failure(signal: Signal) -> bool:
    return bool(signal.extra.get("could_not_be_checked")) or signal.signal_type in _NOT_A_FINDING


def finding_from_signal(signal: Signal) -> Finding | None:
    """A finding from a Stage 1 signal, or None when it has no quote to show."""
    quote = signal.evidence_text.strip()
    if not quote or _is_failure(signal):
        return None
    located = bool(signal.file_path and signal.line_number)
    phrase, technical = phrase_for(signal.signal_type)
    return Finding(
        file_path=signal.file_path if located else METADATA_PATH,  # type: ignore[arg-type]
        start_line=signal.line_number if located else 0,  # type: ignore[arg-type]
        end_line=signal.line_number if located else 0,  # type: ignore[arg-type]
        quote=_clip_quote(quote), severity=signal.severity, phrase=phrase, technical=technical,
    )


def quote_lines(excerpt: Excerpt) -> list[str]:
    """The lines of the excerpt that are code, not labels added by the bundle builder."""
    lines = (line.strip() for line in excerpt.text.split("\n"))
    return [t for t in lines if t and t != "added in this version" and not t.startswith("[dense file]")]


def first_quote_line(excerpt: Excerpt) -> str:
    """The first line of the excerpt that is code, not a label added by the bundle builder."""
    lines = quote_lines(excerpt)
    return lines[0] if lines else ""


def _signal_for_excerpt(excerpt: Excerpt, signals: Sequence[Signal]) -> Signal | None:
    """The most severe real signal that sits in the excerpt (same file and line range, or same metadata text)."""
    found = [
        s for s in signals
        if not _is_failure(s) and (
            (s.file_path == excerpt.file_path and s.line_number and excerpt.start_line <= s.line_number <= excerpt.end_line)
            or (excerpt.file_path == METADATA_PATH and s.evidence_text.strip() == excerpt.text.strip())
        )
    ]
    return min(found, key=lambda s: (_SEVERITY_ORDER[s.severity], s.signal_type), default=None)


def finding_from_excerpt(excerpt: Excerpt, signals: Sequence[Signal]) -> Finding | None:
    """A finding from a cited excerpt: its first code line as the quote, or None when there is none.

    When the excerpt has more code lines, the quote ends with `…` so it never looks complete.
    """
    lines = quote_lines(excerpt)
    if not lines:
        return None
    quote = "\n".join(lines)  # _clip_quote keeps the first line and marks the rest with "…"
    signal = _signal_for_excerpt(excerpt, signals)
    phrase, technical = phrase_for(signal.signal_type) if signal else GENERIC_PHRASE
    return Finding(
        file_path=excerpt.file_path, start_line=excerpt.start_line, end_line=excerpt.end_line,
        quote=_clip_quote(quote), severity=excerpt.stage1_severity or (signal.severity if signal else None),
        phrase=phrase, technical=technical, excerpt_number=excerpt.number,
    )


def build_findings(
    verdict: Verdict, bundle: GulyabaniGrimoire | None, signals: Sequence[Signal]
) -> tuple[list[Finding], int]:
    """(findings, how many were left out for lack of evidence).

    Malicious and suspicious verdicts show the cited excerpts; without citations they show the
    signals. A clean verdict shows only red-flag signals. An unscanned verdict shows none.
    """
    if verdict.verdict == "unscanned":
        return [], 0
    real = sorted(
        (s for s in signals if not _is_failure(s)),
        key=lambda s: (_SEVERITY_ORDER[s.severity], s.signal_type, s.file_path or "", s.line_number or 0),
    )
    found: list[Finding | None]
    if verdict.verdict in ("malicious", "suspicious") and verdict.citations and bundle is not None:
        found = [
            finding_from_excerpt(e, real) if (e := bundle.get(n)) is not None else None for n in verdict.citations
        ]
    elif verdict.verdict == "clean":
        found = [finding_from_signal(s) for s in real if s.signal_type in _RED_FLAG_TYPES]
    else:
        found = [finding_from_signal(s) for s in real]
    shown: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()
    for f in found:
        if f is not None and f.quote and (f.file_path, f.start_line, f.quote) not in seen:
            seen.add((f.file_path, f.start_line, f.quote))
            shown.append(f)
    return shown, sum(1 for f in found if f is None or not f.quote)


def weak_accusation_notes(verdict: Verdict, bundle: GulyabaniGrimoire | None, signals: Sequence[Signal]) -> list[str]:
    """One note per verified accusation of a "clean" verdict (Req 10.5), with file, line and quote.

    Such accusations are too weak to change the verdict, but they are never hidden from the user.
    """
    if verdict.verdict != "clean" or not verdict.citations or bundle is None:
        return []
    real = [s for s in signals if not _is_failure(s)]
    notes = []
    for number in verdict.citations:
        excerpt = bundle.get(number)
        found = finding_from_excerpt(excerpt, real) if excerpt is not None else None
        if found is not None:
            notes.append(f'{WEAK_ACCUSATION_NOTE}: {_where(found)}: "{found.quote}"')
    return list(dict.fromkeys(notes))


# --- skipped checks ----------------------------------------------------------------------------------------------------


def malicious_list_skip_line(info: MaliciousListInfo | None) -> str | None:
    """A skipped-check line when the malicious-list check did not run or could not be completed."""
    if info is None:
        return "Open VSX malicious list: the check was not run."
    if info.status == "not_checked":
        return "Open VSX malicious list: " + (info.note or "the check could not be completed.")
    if info.status == "not_listed" and info.stale:
        # A "not on the list" answer from an out-of-date copy is not a clean answer. A match in an old
        # copy is still a finding, so "listed" is not affected. (Deliberate deviation from Req 17.5.)
        return STALE_LIST_LINE
    return None


def _skipped_from_reasons(reasons: Iterable[str]) -> list[str]:
    """`Could not be checked` lines of the verdict, without the prefix and without unread-file lines."""
    lines = []
    for reason in reasons:
        if reason.startswith(COULD_NOT_BE_CHECKED):
            text = reason[len(COULD_NOT_BE_CHECKED):]
            if not _FILE_LINE.match(text) and reason != UNCHECKED_REASON:
                lines.append(text)
    return lines


def _guard(verdict: Verdict, skipped: Sequence[str]) -> Verdict:
    """Never print "clean" when a check was skipped or degraded: show "could not be checked" instead."""
    if verdict.verdict != "clean" or not skipped:
        return verdict
    return replace(verdict, verdict="unscanned", confidence=0.0, reasons=[UNCHECKED_REASON, *verdict.reasons],
                   citations=[], stage1_signals_note="")


# --- summary, advice, debate ---------------------------------------------------------------------------------------------


def _where(f: Finding) -> str:
    return "registry data" if f.file_path == METADATA_PATH else f"{f.file_path}, line {f.start_line}"


def _summary_suspicious(verdict: Verdict, findings: Sequence[Finding], omitted: int) -> str:
    lead = (
        "This extension shows signs of being malicious."
        if verdict.verdict == "malicious" else "This extension looks suspicious."
    )
    if verdict.reasons and verdict.reasons[0] == NOT_SHOWN_NOTE:
        return "Some parts of this extension could not be shown to the reviewers, so it cannot be called clean."
    if not findings:
        extra = " Some findings could not be shown with evidence, so they are not listed." if omitted else ""
        return f"{lead}{extra} See the notes below."
    parts: list[tuple[str, str]] = []  # (everyday words, technical detail)
    for f in findings:
        if all(f.phrase != phrase for phrase, _ in parts):
            parts.append((f.phrase, f"{f.technical}, {_where(f)}"))
        if len(parts) == 2:
            break
    described = " and ".join(f"{phrase} ({tech})" for phrase, tech in parts)
    return f"{lead} It {described}."


def _unread_summary(unread: Sequence[UnreadFile]) -> str:
    """'<file> could not be read (<reason>)', plus how many more files were not read."""
    first = sorted(unread, key=lambda u: u.path)[0]
    text = f"{short_name(first.path, NAME_CLIP)} could not be read ({UNREAD_TEXT[first.reason]})"
    more = len(unread) - 1
    return text + (f", and {more} more file{'' if more == 1 else 's'} could not be read" if more else "")


def build_summary(
    verdict: Verdict, findings: Sequence[Finding], omitted: int, unscanned_reason: str | None,
    skipped: Sequence[str],
) -> str:
    """One to three plain sentences: what the verdict means and why, everyday words first."""
    kind = verdict.verdict
    if kind == "unscanned":
        why = unscanned_reason
        first = verdict.reasons[0] if verdict.reasons else UNCHECKED_REASON
        if not why and first == UNCHECKED_REASON and skipped:
            # The general sentence says nothing useful. Name the first check that did not run.
            why = skipped[0].removeprefix("Open VSX malicious list: ")
        if not why and first == UNCHECKED_REASON and verdict.coverage is not None and verdict.coverage.unread_files:
            why = _unread_summary(verdict.coverage.unread_files)  # Req 21.5(b)
        if not why:
            why = first[len(COULD_NOT_BE_CHECKED):] if first.startswith(COULD_NOT_BE_CHECKED) else first
        if not why.strip():
            why = "some checks could not be completed"
        return f"We could not check this extension: {why.strip().rstrip('.')}. {UNTRUSTED_ADVICE}"
    if kind == "clean":
        text = "Nothing suspicious was found in the parts of this extension that were read."
        if verdict.coverage is not None and verdict.coverage.unread_files:
            text += " Some files were not read, so this is not a guarantee."
        else:
            text += " This is not a guarantee."
        return text
    return _summary_suspicious(verdict, findings, omitted)


def backed_argument(response: AgentResponse, bundle: GulyabaniGrimoire | None) -> str | None:
    """The first reason that holds a verbatim quote from an excerpt the agent cited, or None."""
    if bundle is None:
        return None
    cited = [e.text for n in response.citations if (e := bundle.get(n)) is not None]
    for reason in response.reasons:
        if any(q in text for q in quotes_in([reason]) for text in cited):
            return reason if len(reason) <= MAX_REASON_CHARS else reason[: MAX_REASON_CHARS - 1] + "\u2026"
    return None


def _argue(role: str, response: AgentResponse, bundle: GulyabaniGrimoire | None) -> str:
    stance = "argued the extension is malicious" if response.verdict == "malicious" else "argued the extension is clean"
    backed = backed_argument(response, bundle)
    if backed is None:
        return f"{role} {stance}, but gave no argument backed by a quote from the evidence (unproven)."
    return f"{role} {stance}: {backed}"


def build_debate_summary(
    hunter: AgentResponse | None, advocate: AgentResponse | None, bundle: GulyabaniGrimoire | None
) -> str | None:
    """The Hunter's main argument and the Devil's Advocate's counter-argument, by role name (Req 12.4)."""
    parts = []
    if hunter is not None:
        parts.append(_argue("Hunter", hunter, bundle))
    if advocate is not None:
        parts.append(_argue("Devil's Advocate", advocate, bundle))
    return " ".join(parts) if parts else None


# --- the card ---------------------------------------------------------------------------------------------------------------


def render_card(
    extension_id: str,
    display_name: str,
    version: str,
    verdict: Verdict,
    hunter: AgentResponse | None = None,
    advocate: AgentResponse | None = None,
    ai_unavailable: bool = False,
    *,
    bundle: GulyabaniGrimoire | None = None,
    signals: Sequence[Signal] = (),
    skipped_checks: Sequence[str] = (),
    malicious_list: MaliciousListInfo | None = None,
    unscanned_reason: str | None = None,
) -> XRayCard:
    """Build the card from the Judge's verdict.

    `skipped_checks` are the checks that did not run earlier (for example the Stage 1 notes). A
    clean verdict with any skipped check, or with no malicious-list result, is shown as "could
    not be checked". `malicious_list=None` means the check was not run.
    """
    explicit = list(skipped_checks)
    list_line = malicious_list_skip_line(malicious_list)
    if list_line:
        explicit.append(list_line)
    verdict = _guard(verdict, explicit)
    findings, omitted = build_findings(verdict, bundle, signals)
    skipped = list(dict.fromkeys([*explicit, *_skipped_from_reasons(verdict.reasons)]))
    notes: list[str] = []
    if omitted:
        notes.append(f"{omitted} finding(s) were left out because they had no cited evidence.")
    if len(findings) > MAX_FINDINGS_SHOWN:
        notes.append(f"{len(findings) - MAX_FINDINGS_SHOWN} more finding(s) are in the JSON output.")
    if verdict.stage1_signals_note:
        notes.append(verdict.stage1_signals_note)
    notes += [r for r in verdict.reasons if r in (NOT_SHOWN_NOTE, INJECTION_CAP_REASON)]
    notes += weak_accusation_notes(verdict, bundle, signals)
    return XRayCard(
        extension_id=extension_id, display_name=display_name, version=version, verdict=verdict,
        plain_summary=build_summary(verdict, findings, omitted, unscanned_reason, skipped),
        what_to_do=WHAT_TO_DO.get(verdict.verdict),
        debate_summary=build_debate_summary(hunter, advocate, bundle),
        ai_unavailable=ai_unavailable,
        findings=findings,
        unproven_claims=[r[len(UNPROVEN):] for r in verdict.reasons if r.startswith(UNPROVEN)],
        skipped_checks=skipped,
        malicious_list=malicious_list,
        notes=notes,
    )


# --- plain text ----------------------------------------------------------------------------------------------------------------


def coverage_lines(coverage: Coverage | None) -> list[str]:
    """`Evidence coverage` and `Files not read` lines (Req 21.6). Nothing when there is no coverage object."""
    if coverage is None:
        return []
    if coverage.stage1_only:
        first = "Evidence coverage: not applicable (Stage 1 only)"
    else:
        first = f"Evidence coverage: {coverage.sensitive_lines_shown} of {coverage.sensitive_lines_total} sensitive lines shown"
    unread = sorted(coverage.unread_files, key=lambda u: u.path)
    names = "; ".join(f"{short_name(u.path, NAME_CLIP)} ({UNREAD_TEXT[u.reason]})" for u in unread)
    return [first, f"Files not read: {names or 'none'}"]


def _age_text(seconds: int | None) -> str:
    if seconds is None:
        return "age unknown"
    if seconds < 60:
        return "saved just now"
    for unit, size in (("day", 86_400), ("hour", 3_600), ("minute", 60)):
        if seconds >= size:
            count = seconds // size
            return f"saved {count} {unit}{'' if count == 1 else 's'} ago"
    return "age unknown"  # pragma: no cover


def malicious_list_line(info: MaliciousListInfo | None) -> str:
    """The `Malicious list:` line: result, then the source and the age of the saved copy."""
    if info is None:
        return "Malicious list: could not be checked (the check was not run)"
    if info.status == "not_checked":
        return f"Malicious list: could not be checked ({info.note or 'no saved copy of the list'})"
    result = f'on the Open VSX malicious list (entry "{info.entry}")' if info.status == "listed" else "not on the Open VSX malicious list"
    stale = "; the copy is out of date" if info.stale else ""
    return f"Malicious list: {result} (copy {_age_text(info.age_seconds)}{stale}; source {info.source or 'unknown'})"


def _finding_line(index: int, f: Finding) -> str:
    return f'  {index}. {f.phrase} ({f.technical}) at {_where(f)}: "{f.quote}"'


def card_to_text(card: XRayCard) -> str:
    """Each top-level field on its own labelled line; lists have a header line and indented items."""
    if card.subject_kind == "contract":
        from gulyabani.contract_card import contract_card_to_text

        return contract_card_to_text(card)
    v = card.verdict
    lines = [
        f"Name: {card.display_name}",
        f"Extension: {card.extension_id}",
        f"Version: {card.version}",
        f"Verdict: {VERDICT_LABELS[v.verdict]}",
        f"Summary: {card.plain_summary}",
        *coverage_lines(v.coverage),
        malicious_list_line(card.malicious_list),
    ]
    if card.findings:
        lines.append("Findings (each with its evidence):")
        lines += [_finding_line(i, f) for i, f in enumerate(card.findings[:MAX_FINDINGS_SHOWN], 1)]
    if card.unproven_claims:
        lines.append("Unproven claims (dropped, not counted as findings):")
        lines += [f"  - {claim}" for claim in card.unproven_claims]
    if card.skipped_checks:
        lines.append("Could not be checked:")
        lines += [f"  - {item}" for item in card.skipped_checks]
    if card.ai_unavailable:
        lines.append(f"Notice: {AI_UNAVAILABLE_NOTICE}")
    for note in card.notes:
        lines.append(f"Note: {note}")
    if card.what_to_do:
        lines.append(f"What to do: {card.what_to_do}")
    if card.debate_summary:
        lines.append(f"Debate summary: {card.debate_summary}")
    return "\n".join(one_line(line) for line in lines) + "\n"
