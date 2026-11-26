"""Turn a Contract Gate scan into an X-Ray Card.

The card never says "clean". Three outcomes are possible:

- findings: a card with one finding per rule hit, each with its rule, severity, confidence, line
  number and the verbatim source lines.
- no findings: labelled "No findings by these rules", with coverage lines that say only these
  rule types were checked and that this is a source pattern scanner, not protocol security.
- could not be checked: a card that says so, with the reason.

The card model has no contract fields, so it carries `subject_kind="contract"`. The Verdict
inside the card must use the extension vocabulary; it is mapped so that it can never read as safe:
findings -> "suspicious", everything else -> "unscanned". The real outcome is in `contract_verdict`.

Pure text work: nothing is compiled, executed or fetched.

Known limits (also listed in docs/what-it-does-not-cover.md and docs/contract-gate-limits.md):
- The rules are text patterns. The list of rule types that do not exist yet is in
  docs/contract-gate-limits.md.
- Evidence lines are kept whole, so a very long source line makes a long card line.
"""

from __future__ import annotations

from gulyabani.contract_gate import Finding as GateFinding
from gulyabani.contract_gate import ScanResult, Verdict as GateVerdict, scan_file, scan_text
from gulyabani.contract_gate.rules import plain_words_for
from gulyabani.models import Finding, Verdict, XRayCard
from gulyabani.xray_card import one_line

CONTRACT_LABELS = {
    GateVerdict.FINDINGS: "Findings by these rules",
    GateVerdict.NO_FINDINGS: "No findings by these rules",
    GateVerdict.COULD_NOT_BE_CHECKED: "Could not be checked",
}
SCANNER_NOTE = (
    "This is a source pattern scanner, not protocol security. It reads text only: it does not "
    "compile, run or test the contract."
)
MORE_RULES_NOTE = "Rule types that are not written yet are not covered. See docs/contract-gate-limits.md."
WHAT_TO_DO = {
    GateVerdict.FINDINGS: "Read the flagged lines and have a person who knows Solidity review them before you use this contract.",
    GateVerdict.NO_FINDINGS: "Do not rely on this result alone. Have a person review the contract before you use it.",
    GateVerdict.COULD_NOT_BE_CHECKED: "Fix the problem named above, then scan again. Until then, nothing is known about this contract.",
}
SUMMARIES = {
    GateVerdict.FINDINGS: "{count} thing(s) in this contract match known risky patterns. Each one is listed below with the lines that triggered it.",
    GateVerdict.NO_FINDINGS: "The rules that ran found nothing to flag. This is not a guarantee: only the listed rule types were checked, and a contract can have problems they do not look for.",
    GateVerdict.COULD_NOT_BE_CHECKED: "This contract could not be checked: {reason}.",
}


# "What this check did not look at": wording taken from docs/what-it-does-not-cover.md
# ("What source-level scanning cannot see") and docs/contract-gate-limits.md. No new limits here.
NOT_LOOKED_AT_TITLE = "What this check did not look at:"
NOT_LOOKED_AT = (
    "Key compromise: a stolen admin, deployer or signing key.",
    "Infrastructure compromise: a hacked server, CI system, front end, package registry account or RPC endpoint.",
    "Signing-service abuse: a signing or custody service that is tricked or misused into signing.",
    "Delegation-based account takeover: an account that delegated control (for example an "
    "account-level authorization set outside any contract) to an attacker.",
    "Code that is not in the scanned source: anything that lives in bytecode or in another file.",
)
NOT_LOOKED_AT_CLOSING = "A contract whose source raises nothing can still be part of any of these."
AI_PROPOSED_ID = "ai_proposed"
AI_PROPOSED_PLAIN = (
    "A reviewing model pointed at this line and quoted it though the rules did not flag it, "
    "so it may or may not matter and a person could look at it."
)
NO_FINDINGS_SENTENCE = "No findings by these {count} rules. This is not a statement that the contract has no problems."


COURT_NOT_REVIEWED = "Not reviewed by the AI court"
_COURT_PREFIXES = ("AI court skipped: ", "AI court not run: ")


def _court_reason(note: str) -> str:
    """The reason in an AI court note, without the "AI court skipped: " or "AI court not run: " start."""
    for prefix in _COURT_PREFIXES:
        if note.startswith(prefix):
            return one_line(note[len(prefix):])
    return one_line(note)


def plain_words_of(technical: str) -> str:
    """The plain-words sentence for a finding's rule id ("" when none is known)."""
    if technical == AI_PROPOSED_ID:
        return AI_PROPOSED_PLAIN
    return plain_words_for(technical)


def _rule_title(rule_id: str) -> str:
    return rule_id.replace("_", " ")


def _verbatim(number: int, text: str, source_lines: list[str]) -> str:
    """The whole source line, exactly as written. The gate trims indentation and a trailing brace from
    its evidence, so the line is taken from the source. If the gate's text is not inside that line,
    the gate's own text is kept."""
    if 1 <= number <= len(source_lines) and text.strip() in source_lines[number - 1]:
        return source_lines[number - 1]
    return text


def _card_finding(f: GateFinding, source_lines: list[str]) -> Finding:
    """One Contract Gate finding as a card finding. The quote is the evidence lines, as in the source."""
    numbers = [n for n, _ in f.evidence]
    texts = [_verbatim(n, t, source_lines) for n, t in f.evidence]
    return Finding(
        file_path=f.file,
        start_line=min(numbers, default=f.line),
        end_line=max(numbers, default=f.line),
        quote="\n".join(texts),
        severity=f.severity,  # type: ignore[arg-type]  # the Contract Gate uses the same three words
        phrase=f.title,
        technical=f.rule_id,
        confidence=f.confidence,
        line_numbers=numbers,
    )


def _coverage_notes(result: ScanResult) -> list[str]:
    ran = ", ".join(_rule_title(r) for r in result.rules_run) or "none"
    notes = [f"Only these rule types were checked: {ran}.", SCANNER_NOTE, MORE_RULES_NOTE]
    if result.verdict == GateVerdict.NO_FINDINGS:
        notes.insert(0, NO_FINDINGS_SENTENCE.format(count=len(result.rules_run)))
    return notes


def _skipped(result: ScanResult) -> list[str]:
    items = [f"Rule {_rule_title(rule)} could not run ({reason})" for rule, reason in result.rules_failed]
    if result.verdict == GateVerdict.COULD_NOT_BE_CHECKED and result.reason:
        items.insert(0, result.reason)
    return items


def card_from_result(result: ScanResult, source_name: str, source_text: str = "") -> XRayCard:
    """Build the card for a finished Contract Gate scan. `source_text` lets evidence be quoted whole."""
    source_lines = source_text.splitlines()
    findings = [_card_finding(f, source_lines) for f in result.findings]
    kind = result.verdict
    summary = SUMMARIES[kind].format(count=len(findings), reason=result.reason or "unknown reason")
    reasons = [f"{f.technical} at line {f.start_line}" for f in findings] or [CONTRACT_LABELS[kind]]
    return XRayCard(
        extension_id="",
        display_name=source_name,
        version="",
        verdict=Verdict(
            verdict="suspicious" if kind == GateVerdict.FINDINGS else "unscanned",
            confidence=0.0,
            reasons=reasons,
            citations=[],
            stage="stage1",
        ),
        plain_summary=summary,
        what_to_do=WHAT_TO_DO[kind],
        debate_summary=None,
        findings=findings,
        skipped_checks=_skipped(result),
        subject_kind="contract",
        contract_verdict=kind,
        coverage_notes=_coverage_notes(result),
    )


def contract_card(source_text: str, source_name: str) -> XRayCard:
    """Scan Solidity source text and return its X-Ray Card."""
    return card_from_result(scan_text(source_text, source_name), source_name, source_text)


def contract_card_from_file(path: str) -> XRayCard:
    """Read one file as text only and return its card. An unreadable file gives a "could not be checked" card."""
    result = scan_file(path)
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read() if result.findings else ""
    except (OSError, UnicodeDecodeError):
        text = ""
    return card_from_result(result, path, text)


def _location(f: Finding) -> str:
    where = str(f.start_line) if f.end_line == f.start_line else f"{f.start_line}-{f.end_line}"
    return f"{one_line(f.file_path)}:{where}"


def _finding_lines(index: int, f: Finding) -> list[str]:
    """One finding: title, plain-words sentence, file:line, then the verbatim quote."""
    head = (
        f"  {index}. {one_line(f.phrase)} ({one_line(f.technical)}; severity {f.severity}; "
        f"confidence {f.confidence})"
    )
    lines = [head]
    plain = plain_words_of(f.technical)
    if plain:
        lines.append(f"     In plain words: {plain}")
    lines.append(f"     Where: {_location(f)}")
    texts = f.quote.split("\n")
    numbers = f.line_numbers if len(f.line_numbers) == len(texts) else [f.start_line] * len(texts)
    return lines + [f"       line {n}: {one_line(t)}" for n, t in zip(numbers, texts)]


def _not_looked_at_lines(card: XRayCard) -> list[str]:
    """The fixed limits, then every reason the check could not be completed."""
    lines = [NOT_LOOKED_AT_TITLE, *(f"  - {item}" for item in NOT_LOOKED_AT)]
    # A skipped AI court is not a reason for "Could not be checked": the rules ran without it.
    reasons = [item for item in card.skipped_checks if item != card.ai_court_note]
    lines += [f"  - Could not be checked: {one_line(item)}" for item in reasons]
    if card.ai_court_note:
        lines.append(f"  - {COURT_NOT_REVIEWED}: {_court_reason(card.ai_court_note)}")
    lines.append(f"  {NOT_LOOKED_AT_CLOSING}")
    return lines


def contract_card_to_text(card: XRayCard) -> str:
    """Plain text for a contract card. No Extension or Version lines: they do not apply."""
    label = CONTRACT_LABELS.get(card.contract_verdict or "", "Could not be checked")
    lines = [
        f"Name: {one_line(card.display_name)}",
        "Subject: Solidity contract (source text only)",
        f"Verdict: {label}",
        f"Summary: {card.plain_summary}",
        *(note if note.startswith("No findings by these") else f"Coverage: {note}" for note in card.coverage_notes),
    ]
    if card.ai_court_note:
        lines.append(one_line(card.ai_court_note))
    if card.findings:
        lines.append("Findings (each with its evidence):")
        for i, finding in enumerate(card.findings, 1):
            lines += _finding_lines(i, finding)
    lines += _not_looked_at_lines(card)
    lines += [f"Note: {one_line(note)}" for note in card.notes]
    if card.what_to_do:
        lines.append(f"What to do: {card.what_to_do}")
    if card.debate_summary:
        lines.append(f"Court summary: {one_line(card.debate_summary)}")
    return "\n".join(lines) + "\n"
