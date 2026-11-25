"""The contract Judge: deterministic code that decides what the AI court may change (task 25a.3).

No I/O, no AI, no randomness. The same inputs always give the same ruling.

The floor is the deterministic Contract Gate result. The AI side can only escalate:
- A Hunter claim counts only when it cites an excerpt that exists and carries a verbatim quote (8 or more
  characters, in backticks or double quotes) that is inside that excerpt AND on one line of the source.
  A claim without such a quote is dropped and counted as unproven.
- A proven claim on an evidence line of a rule finding raises that finding's severity by one step
  (low -> medium -> high). High stays high. A contract card is never "malicious".
- A proven claim on any other line adds an `ai_proposed` finding (low, uncertain) with that line as its
  verbatim quote.
- The Devil's Advocate can only rebut: a proven rebuttal citing the same excerpt stops the escalation or
  the addition for that excerpt. It can never lower or remove anything. An excerpt that holds text talking
  to reviewers (a red flag) can never be rebutted, and a defender quoting such text proves nothing.

No free text from the AI reaches the card: findings get fixed phrases, and the notes are fixed sentences
with numbers counted here.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, replace

from gulyabani.court.judge import assess_claim, quotes_in
from gulyabani.models import AgentResponse, Finding, GulyabaniGrimoire

STEP_UP = {"low": "medium", "medium": "high", "high": "high"}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
AI_PROPOSED = "ai_proposed"
AI_PROPOSED_PHRASE = "The AI Hunter pointed at this line and quoted it; the rules did not flag it. A person must review it"


@dataclass
class ContractRuling:
    findings: list[Finding]
    raised: list[int] = field(default_factory=list)  # indexes of rule findings whose severity went up
    proposed: int = 0
    proven_claims: int = 0
    proven_rebuttals: int = 0
    notes: list[str] = field(default_factory=list)


def _lines_with(quote: str, excerpt_start: int, excerpt_end: int, source_lines: Sequence[str]) -> list[int]:
    """Source lines inside the excerpt range that contain the quote."""
    end = min(excerpt_end, len(source_lines))
    return [n for n in range(max(1, excerpt_start), end + 1) if quote in source_lines[n - 1]]


def _proposal(file_path: str, line: int, source_lines: Sequence[str]) -> Finding:
    return Finding(
        file_path=file_path, start_line=line, end_line=line, quote=source_lines[line - 1],
        severity="low", phrase=AI_PROPOSED_PHRASE, technical=AI_PROPOSED, confidence="uncertain",
        line_numbers=[line],
    )


def judge_contract(
    bundle: GulyabaniGrimoire,
    shows: dict[int, list[int]],
    findings: Sequence[Finding],
    source_lines: Sequence[str],
    hunter: AgentResponse | None,
    advocate: AgentResponse | None,
    red_flags: Sequence[str] = (),
) -> ContractRuling:
    """Apply the proven Hunter claims to the rule findings. Pure: the inputs are not changed."""
    result = list(findings)
    ruling = ContractRuling(result)
    if hunter is None or hunter.verdict != "malicious":
        ruling.notes.append("Court: the Hunter made no accusation, so nothing was changed.")
        return ruling
    claim = assess_claim("Hunter", hunter, bundle, red_flags)
    ruling.proven_claims = len(claim.proven)
    if not claim.proven:
        ruling.notes.append("Court: the Hunter's claim had no verbatim quote from an excerpt it cited, so it was dropped.")
    rebutted: set[int] = set()
    if advocate is not None and advocate.verdict == "clean":
        defence = assess_claim("Devil's Advocate", advocate, bundle, red_flags)
        rebutted = {n for n in defence.proven if not bundle.get(n).tagged_ai_pattern}  # type: ignore[union-attr]
        ruling.proven_rebuttals = len(rebutted)
    quotes = quotes_in(hunter.reasons)
    seen_lines: set[int] = set()
    for number in claim.proven:
        if number in rebutted:
            continue
        excerpt = bundle.get(number)
        assert excerpt is not None  # assess_claim keeps only existing excerpts
        lines = sorted({n for q in quotes if q in excerpt.text
                        for n in _lines_with(q, excerpt.start_line, excerpt.end_line, source_lines)})
        for line in lines:
            hit = [i for i in shows.get(number, []) if line in (result[i].line_numbers or [result[i].start_line])]
            for index in hit:
                if index not in ruling.raised:
                    ruling.raised.append(index)
                    result[index] = replace(result[index], severity=STEP_UP[result[index].severity or "low"])  # type: ignore[arg-type]
            on_evidence = any(line in (f.line_numbers or [f.start_line]) for f in result)
            if not hit and line not in seen_lines and not on_evidence:
                seen_lines.add(line)
                result.append(_proposal(excerpt.file_path, line, source_lines))
                ruling.proposed += 1
    if ruling.proven_rebuttals:
        ruling.notes.append(
            f"Court: the Devil's Advocate quoted code for {ruling.proven_rebuttals} excerpt(s); nothing in them "
            "was raised. A rebuttal never lowers or removes a finding."
        )
    return ruling


def never_lower(before: Sequence[Finding], after: Sequence[Finding]) -> bool:
    """True when every finding in `before` is still in `after` at the same place with an equal or higher severity."""
    if len(after) < len(before):
        return False
    for old, new in zip(before, after):
        same_place = (old.file_path, old.start_line, old.technical, old.quote) == (
            new.file_path, new.start_line, new.technical, new.quote)
        if not same_place or SEVERITY_RANK[new.severity or "low"] < SEVERITY_RANK[old.severity or "low"]:
            return False
    return True
