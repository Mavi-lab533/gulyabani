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
    return [f"Only these rule types were checked: {ran}.", SCANNER_NOTE, MORE_RULES_NOTE]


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


def _finding_lines(index: int, f: Finding) -> list[str]:
    head = (
        f"  {index}. {one_line(f.phrase)} ({one_line(f.technical)}; severity {f.severity}; "
        f"confidence {f.confidence}) at line {f.start_line}:"
    )
    texts = f.quote.split("\n")
    numbers = f.line_numbers if len(f.line_numbers) == len(texts) else [f.start_line] * len(texts)
    return [head, *(f"       line {n}: {one_line(t)}" for n, t in zip(numbers, texts))]


def contract_card_to_text(card: XRayCard) -> str:
    """Plain text for a contract card. No Extension or Version lines: they do not apply."""
    label = CONTRACT_LABELS.get(card.contract_verdict or "", "Could not be checked")
    lines = [
        f"Name: {one_line(card.display_name)}",
        "Subject: Solidity contract (source text only)",
        f"Verdict: {label}",
        f"Summary: {card.plain_summary}",
        *(f"Coverage: {note}" for note in card.coverage_notes),
    ]
    if card.ai_court_note:
        lines.append(one_line(card.ai_court_note))
    if card.findings:
        lines.append("Findings (each with its evidence):")
        for i, finding in enumerate(card.findings, 1):
            lines += _finding_lines(i, finding)
    if card.skipped_checks:
        lines.append("Could not be checked:")
        lines += [f"  - {one_line(item)}" for item in card.skipped_checks]
    lines += [f"Note: {one_line(note)}" for note in card.notes]
    if card.what_to_do:
        lines.append(f"What to do: {card.what_to_do}")
    if card.debate_summary:
        lines.append(f"Court summary: {one_line(card.debate_summary)}")
    return "\n".join(lines) + "\n"
