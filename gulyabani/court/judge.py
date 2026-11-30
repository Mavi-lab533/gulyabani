"""The Judge: a pure, deterministic function that makes the final verdict (Requirement 10).

No I/O, no AI, no randomness. The same inputs always give the same verdict. The AI agents
only argue; the Judge checks every claim before it counts.

Rules this module enforces (steering rules 5 to 9 and the court rules):
- A hard-proof match (campaign link, Open VSX malicious list) is confirmed here, whatever
  the agents say, and needs no AI.
- A citation must name an excerpt that exists in the bundle.
- A claim must carry a verbatim quote from the excerpt it cites. A claim without one is
  dropped and shown as "Unproven". It is never promoted to a verdict.
- An accuser that cites only `package.json` (the manifest) is dropped.
- Uncertainty is never "clean". When nothing could be proven, or checks could not run,
  the verdict is "unscanned" and its reasons say "Could not be checked".
- Every verdict lists the checks that could not run, and why.
- A verified accusation of medium or high severity is never "clean" (Req 10.5). A "clean"
  verdict keeps its weak verified accusations in `citations`, so the card can show them.
- A file that could not be read (too large, undecodable, binary) is a check that could not
  run, entry file or not (Req 21.5b): "clean" becomes "could not be checked".

Known limits (also listed in docs/what-it-does-not-cover.md):
- A quote of 8 or more characters that appears anywhere in the cited excerpt is accepted.
  A short or common quote proves little; a person must still read the excerpt.
- Only text in backticks or double quotes counts as a quote.
- "Clean" needs at least one defender claim that is backed by a quote. A bare "clean" from
  the AI is treated as unsure.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, replace

from gulyabani.config import Settings
from gulyabani.constants import COVERAGE_CAP_CONFIDENCE
from gulyabani.court.windows import DENSE_LABEL, DIFF_NOTE, cap_text, shown_range
from gulyabani.models import (
    AgentResponse,
    Coverage,
    GulyabaniGrimoire,
    Excerpt,
    Severity,
    Signal,
    UnreadFile,
    Verdict,
)
from gulyabani.pipeline import HARD_PROOF_SIGNAL_TYPES

SEVERITY_WEIGHT: dict[Severity | None, float] = {"high": 3.0, "medium": 2.0, "low": 1.0, None: 0.0}
REACHABILITY_WEIGHT: dict[str | None, float] = {
    "reachable": 1.0, "indeterminate": 0.5, "not-reachable": 0.2, None: 0.5,
}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

NOT_SHOWN_NOTE = "Some evidence was not shown to reviewers."
STAGE1_BENIGN_NOTE = (
    "AI reviewers judged these Stage 1 signals benign. They stay listed because AI cannot lower deterministic checks."
)
STAGE1_FLOOR_NOTE = (
    "The AI court's result was lower than these Stage 1 checks. "
    "They stay listed because AI cannot lower deterministic checks."
)
COULD_NOT_BE_CHECKED = "Could not be checked: "
UNPROVEN = "Unproven: "
RED_FLAG = "Red flag: "
UNSURE_REASON = (
    COULD_NOT_BE_CHECKED + "the reviewers did not back their answer with a quote from the evidence, "
    "so the extension cannot be called clean."
)
UNCHECKED_REASON = (
    COULD_NOT_BE_CHECKED + "no check found a problem, but some checks could not run, "
    "so the extension cannot be called clean."
)
INJECTION_CAP_REASON = "Text in the extension talks to the AI reviewers, so it cannot be called clean."

RED_FLAG_TYPES = ("ai_injection", "ai_safe_claim")
# Task 24.3: the most that excerpts holding only safe claims can add to the accusation score. It is the
# weight of one medium, reachable excerpt, below the default malicious threshold (3.0).
SAFE_CLAIM_SCORE_CAP = 2.0
MIN_QUOTE_CHARS = 8
MAX_REASON_CHARS = 300
MAX_MAIN_REASONS = 5
MAX_RED_FLAGS = 3
MAX_UNREAD_LISTED = 5
MIN_CONFIDENCE, MAX_CLEAN_CONFIDENCE, MAX_SUSPICIOUS_CONFIDENCE = 0.5, 0.8, 0.95

_QUOTE = re.compile(r"`([^`\n]+)`|\"([^\"\n]+)\"|\u201c([^\u201d\n]+)\u201d")
_UNREAD_TEXT = {"binary": "binary file", "too_large": "too large to read", "undecodable": "could not be decoded"}
_RANK = {"unscanned": -1, "clean": 0, "suspicious": 1, "malicious": 2}


def severity_rank(verdict: str) -> int:
    """clean < suspicious < malicious. `unscanned` ranks lowest: it claims nothing."""
    return _RANK[verdict]


# --- citations, quotes, weights -------------------------------------------------------------------------


def _clip(text: str) -> str:
    from gulyabani.quotes import clip_head

    return clip_head(text, MAX_REASON_CHARS)


def is_manifest_excerpt(excerpt: Excerpt) -> bool:
    """A `package.json` excerpt at any depth. Metadata and AI-tagged excerpts never count as manifest."""
    if excerpt.file_path == "<metadata>" or excerpt.tagged_ai_pattern:
        return False
    return excerpt.file_path.replace("\\", "/").rsplit("/", 1)[-1] == "package.json"


def verified_citations(citations: Iterable[int], bundle: GulyabaniGrimoire) -> list[int]:
    """Unique cited numbers that exist in the bundle, in the order given. The rest are discarded."""
    seen: list[int] = []
    for number in citations:
        if isinstance(number, int) and not isinstance(number, bool) and bundle.get(number) and number not in seen:
            seen.append(number)
    return seen


def quotes_in(reasons: Iterable[str]) -> list[str]:
    """Text in backticks or double quotes with at least MIN_QUOTE_CHARS characters."""
    found: list[str] = []
    for reason in reasons:
        for groups in _QUOTE.findall(reason):
            quote = next(g for g in groups if g).strip()
            if len(quote) >= MIN_QUOTE_CHARS:
                found.append(quote)
    return found


def excerpt_weight(excerpt: Excerpt) -> float:
    return SEVERITY_WEIGHT[excerpt.stage1_severity] * REACHABILITY_WEIGHT[excerpt.reachability]


def is_rebuttable(excerpt: Excerpt) -> bool:
    """High and reachable excerpts, and excerpts tagged with an AI pattern, cannot be rebutted (Req 10.5, 9.7)."""
    high_reachable = excerpt.stage1_severity == "high" and excerpt.reachability == "reachable"
    return not (high_reachable or excerpt.tagged_ai_pattern)


def compute_weighted_score(citations: Iterable[int], bundle: GulyabaniGrimoire, rebutted: Collection[int] = ()) -> float:
    """The accusation score: each existing excerpt counts once; a rebutted one counts half."""
    score = 0.0
    for number in verified_citations(citations, bundle):
        weight = excerpt_weight(bundle.get(number))  # type: ignore[arg-type]
        score += weight * 0.5 if number in rebutted else weight
    return score


def red_flag_texts(signals: Iterable[Signal]) -> list[str]:
    """The evidence text of every `ai_injection` and `ai_safe_claim` signal, lower case, without cut marks."""
    from gulyabani.quotes import strip_marks

    return [strip_marks(s.evidence_text).lower() for s in signals if s.signal_type in RED_FLAG_TYPES and s.evidence_text.strip()]


def safe_claim_only_excerpts(numbers: Iterable[int], bundle: GulyabaniGrimoire, signals: Sequence[Signal]) -> set[int]:
    """Excerpts whose only located signals are `ai_safe_claim` signals (at least one)."""
    found: set[int] = set()
    for number in numbers:
        excerpt = bundle.get(number)
        span = shown_range(excerpt) if excerpt is not None else None
        if excerpt is None or span is None:
            continue
        inside = [s for s in signals if s.file_path == excerpt.file_path and s.line_number
                  and span[0] <= s.line_number <= span[1]]
        if inside and all(s.signal_type == "ai_safe_claim" for s in inside):
            found.add(number)
    return found


def capped_score(
    accused: Sequence[int], bundle: GulyabaniGrimoire, rebutted: Collection[int], signals: Sequence[Signal]
) -> float:
    """The accusation score, with excerpts that hold only safe claims adding at most SAFE_CLAIM_SCORE_CAP.

    Safe claims are red flags and may raise suspicion, but many of them cannot flood the score into
    "malicious" (task 24.3). SAFE_CLAIM_SCORE_CAP is below the default malicious threshold.
    """
    claims = safe_claim_only_excerpts(accused, bundle, signals)
    rest = [n for n in accused if n not in claims]
    return compute_weighted_score(rest, bundle, rebutted) + min(
        SAFE_CLAIM_SCORE_CAP, compute_weighted_score(sorted(claims), bundle, rebutted)
    )


def rebutted_excerpts(accused: Iterable[int], defender_citations: Iterable[int], bundle: GulyabaniGrimoire) -> set[int]:
    """Accused excerpts that a defender also cites and that may be rebutted."""
    wanted = set(defender_citations)
    return {n for n in accused if n in wanted and (e := bundle.get(n)) is not None and is_rebuttable(e)}


# --- assessing one agent's claim ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Claim:
    """One agent's answer after the Judge checked its citations and quotes."""

    role: str
    response: AgentResponse
    proven: tuple[int, ...]  # citations that exist, are allowed, and are backed by a verbatim quote
    notes: tuple[str, ...]  # lines for citations or claims that were dropped

    @property
    def accuses(self) -> bool:
        return self.response.verdict == "malicious"


def _is_red_flag_quote(quote: str, red_flags: Sequence[str]) -> bool:
    """True when the quote is (part of) text that talks to reviewers or claims the extension is safe."""
    q = quote.strip().lower()
    return any(t and (q in t or t in q) for t in red_flags)


def assess_claim(
    role: str, response: AgentResponse, bundle: GulyabaniGrimoire, red_flags: Sequence[str] = ()
) -> Claim:
    """Keep only the citations that exist, that pass the manifest rule (accusers), and that carry a quote.

    A defender ("clean") never proves anything with red-flag text: a quote of text that talks to the
    reviewers or claims the extension is safe (`red_flags`) does not count (rule 8, task 24.3).
    """
    existing = verified_citations(response.citations, bundle)
    notes: list[str] = []
    if len(existing) < len(set(response.citations)):
        notes.append(f"{role} cited excerpts that do not exist; those citations were discarded.")
    if response.verdict == "malicious" and existing and all(
        is_manifest_excerpt(bundle.get(n)) for n in existing  # type: ignore[arg-type]
    ):
        notes.append(f"{role} cited only package.json, which is not enough to accuse; the claim was dropped.")
        existing = []
    quotes = quotes_in(response.reasons)
    if response.verdict == "clean" and red_flags:
        kept = [q for q in quotes if not _is_red_flag_quote(q, red_flags)]
        if len(kept) < len(quotes):
            notes.append(
                f"{role} quoted text from the extension that talks to the reviewers or claims it is safe; "
                "such text is never proof of innocence, so it was not counted."
            )
        quotes = kept
    proven = [n for n in existing if any(q in _code_text(bundle.get(n).text) for q in quotes)]  # type: ignore[union-attr]
    lost = [n for n in existing if n not in proven]
    if lost:
        notes.append(f"{role} cited excerpts {lost} without a verbatim quote from them; those citations were dropped.")
    if not proven:
        first = _clip(response.reasons[0]) if response.reasons else "(no reason given)"
        notes.insert(0, f"{UNPROVEN}{role} said {response.verdict} with no quoted evidence. Claim: {first}")
    return Claim(role, response, tuple(proven), tuple(notes))


_DENSE_LABEL_START = DENSE_LABEL.split("{", 1)[0]


def _code_text(text: str) -> str:
    """The excerpt text without the labels the bundle builder adds, so a label is never a "verbatim quote"."""
    return "\n".join(
        line for line in text.split("\n") if line.strip() != DIFF_NOTE and not line.strip().startswith(_DENSE_LABEL_START)
    )


# --- confidence --------------------------------------------------------------------------------------------------


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _confidence_clean(score: float, suspicious_threshold: float) -> float:
    if suspicious_threshold == 0:
        return MAX_CLEAN_CONFIDENCE
    return _clamp(1.0 - score / suspicious_threshold, MIN_CONFIDENCE, MAX_CLEAN_CONFIDENCE)


def _confidence(score: float, verdict: str, settings: Settings) -> float:
    """Evidence-strength score in [0, 1]. Not a probability (Req 10.5)."""
    t_m, t_s = settings.malicious_threshold, settings.suspicious_threshold
    if verdict == "malicious":
        return _clamp(score / (2.0 * t_m), MIN_CONFIDENCE, 1.0) if t_m else 1.0
    if verdict == "suspicious":
        if t_m == t_s:
            return 0.75
        return _clamp(0.5 + 0.5 * (score - t_s) / (t_m - t_s), MIN_CONFIDENCE, MAX_SUSPICIOUS_CONFIDENCE)
    return _confidence_clean(score, t_s)


# --- signals as reasons and citations --------------------------------------------------------------------------------


def _signal_sort_key(signal: Signal) -> tuple[int, str, str, int]:
    return (SEVERITY_ORDER[signal.severity], signal.signal_type, signal.file_path or "", signal.line_number or 0)


def _signal_reason(signal: Signal) -> str:
    where = f" in {signal.file_path}:{signal.line_number}" if signal.file_path and signal.line_number else ""
    return _clip(f"{signal.signal_type.replace('_', ' ')} ({signal.severity}){where}: {signal.evidence_text}")


def excerpt_numbers_for(signal: Signal, bundle: GulyabaniGrimoire, excerpt_max_chars: int = 800) -> list[int]:
    """Numbers of the excerpts that show this signal: its metadata excerpt, or the excerpts holding its line."""
    found: list[int] = []
    wanted = cap_text(signal.evidence_text, excerpt_max_chars)
    for e in bundle.excerpts:
        if e.file_path == "<metadata>" and e.text == wanted and e.stage1_severity == signal.severity:
            found.append(e.number)
        elif signal.file_path and signal.line_number and e.file_path == signal.file_path:
            span = shown_range(e)
            if span and span[0] <= signal.line_number <= span[1]:
                found.append(e.number)
    return sorted(set(found))


def _is_failure(signal: Signal) -> bool:
    return bool(signal.extra.get("could_not_be_checked"))


def _has_hard_proof(signals: Iterable[Signal]) -> bool:
    return any(s.signal_type in HARD_PROOF_SIGNAL_TYPES for s in signals)


def _signals_verdict(
    kind: str, confidence: float, signals: Sequence[Signal], bundle: GulyabaniGrimoire, settings: Settings,
    extra_reasons: Sequence[str] = (), stage: str = "stage1",
) -> Verdict:
    chosen = sorted(signals, key=_signal_sort_key)[:MAX_MAIN_REASONS]
    citations = sorted({n for s in chosen for n in excerpt_numbers_for(s, bundle, settings.excerpt_max_chars)})
    reasons = [_signal_reason(s) for s in chosen] + list(extra_reasons)
    return Verdict(kind, confidence, reasons, citations, stage)  # type: ignore[arg-type]


def stage1_mapping(
    signals: Sequence[Signal], bundle: GulyabaniGrimoire, settings: Settings, *, uncertain: bool = False,
    extra_reasons: Sequence[str] = (),
) -> Verdict:
    """Map Stage 1 signals to a verdict (Req 10.6), never to "clean" when something could not be checked.

    `uncertain` is True when the caller knows a check could not run. A signal that records a failed
    check is not a finding: it only makes the answer uncertain.
    """
    real = [s for s in signals if not _is_failure(s)]
    failed = len(real) != len(signals)
    hard = [s for s in real if s.signal_type in HARD_PROOF_SIGNAL_TYPES]
    if hard:
        return _signals_verdict("malicious", 1.0, hard, bundle, settings, extra_reasons)
    severities = {s.severity for s in real}
    # Low signals are observations (a link, an address in a private range, an encoded picture). They stay on the
    # card, but they are not a finding: only a medium or high signal makes a verdict "suspicious". A low signal
    # alone starts no AI review either (Req 16.4), so the floor must not turn it into a verdict.
    for level, confidence in (("high", 0.8), ("medium", 0.7)):
        if level in severities:
            return _signals_verdict("suspicious", confidence, real, bundle, settings, extra_reasons)
    if failed or uncertain:
        return Verdict("unscanned", 0.0, [UNCHECKED_REASON, *extra_reasons], [], "stage1")
    return Verdict("clean", 1.0, list(extra_reasons), [], "stage1")


# --- the core ----------------------------------------------------------------------------------------------------------


def _hard_proof_verdict(signals: Sequence[Signal], bundle: GulyabaniGrimoire, settings: Settings) -> Verdict:
    proof = sorted((s for s in signals if s.signal_type in HARD_PROOF_SIGNAL_TYPES), key=_signal_sort_key)
    citations = sorted({n for s in proof for n in excerpt_numbers_for(s, bundle, settings.excerpt_max_chars)})
    reasons = [s.evidence_text for s in proof[:MAX_MAIN_REASONS]] or ["Hard proof was reported for this extension."]
    return Verdict("malicious", 1.0, reasons, citations, "stage1")


def _merge_reasons(claims: Iterable[Claim]) -> list[str]:
    """Reasons of the claims that were proven, without repeats, accusers first."""
    ordered = sorted((c for c in claims if c.proven), key=lambda c: not c.accuses)
    merged: list[str] = []
    for claim in ordered:
        for reason in claim.response.reasons:
            if reason not in merged:
                merged.append(_clip(reason))
    return merged[:MAX_MAIN_REASONS]


def _serious_accusation(accused: Iterable[int], bundle: GulyabaniGrimoire) -> bool:
    """True when a verified accused excerpt has severity medium or high (Req 10.5), rebutted or not."""
    return any((e := bundle.get(n)) is not None and e.stage1_severity in ("medium", "high") for n in accused)


def _reachable_high(excerpts: Iterable[Excerpt]) -> bool:
    return any(e.reachability == "reachable" and e.stage1_severity == "high" for e in excerpts)


def _judge_core(
    bundle: GulyabaniGrimoire,
    hunter: AgentResponse | None,
    advocate: AgentResponse | None,
    signals: Sequence[Signal],
    *,
    hard_proof: bool,
    settings: Settings,
    uncertain: bool,
) -> Verdict:
    if hard_proof:
        return _hard_proof_verdict(signals, bundle, settings)
    pairs = [(role, r) for role, r in (("Hunter", hunter), ("Devil's Advocate", advocate)) if r is not None]
    if not pairs:
        return stage1_mapping(signals, bundle, settings, uncertain=uncertain)
    claims = [assess_claim(role, r, bundle, red_flag_texts(signals)) for role, r in pairs]
    notes = [line for c in claims for line in c.notes]
    accusers = [c for c in claims if c.accuses]
    defenders = [c for c in claims if not c.accuses]

    if not accusers:
        if not any(c.proven for c in defenders):
            return Verdict("unscanned", 0.0, [UNSURE_REASON, *notes], [], "stage2")
        base = "suspicious" if _reachable_high(bundle.excerpts) else "clean"
        return Verdict(
            base, _confidence(0.0, base, settings), [*_merge_reasons(defenders), *notes], [], "stage2",
            STAGE1_BENIGN_NOTE if base == "clean" else "",
        )

    proven_accusers = [c for c in accusers if c.proven]
    accused = sorted({n for c in proven_accusers for n in c.proven})
    defender_cites = {n for c in defenders for n in c.proven}
    rebutted = rebutted_excerpts(accused, defender_cites, bundle)
    score = capped_score(accused, bundle, rebutted, signals)
    if score == 0:
        # Nothing proven, or only excerpts without weight: use Stage 1 and never promote the claim.
        # The AI accused something the Judge could not weigh, so "clean" is not allowed either.
        return stage1_mapping(signals, bundle, settings, uncertain=True, extra_reasons=notes)

    if score >= settings.malicious_threshold:
        base = "malicious"
    elif score >= settings.suspicious_threshold:
        base = "suspicious"
    else:
        base = "clean"
    if base == "clean" and _serious_accusation(accused, bundle):
        base = "suspicious"  # Req 10.5: a verified medium or high accusation is never "clean"
    if base == "clean" and _reachable_high(bundle.excerpts):
        base = "suspicious"
    if hunter is not None and hunter.verdict == "clean" and base == "malicious":
        accused_reachable_high = any(
            (e := bundle.get(n)) is not None and e.reachability == "reachable" and e.stage1_severity == "high"
            for n in accused
        )
        if not accused_reachable_high:  # only the Devil's Advocate accused (Req 10.9)
            base = "suspicious"
    return Verdict(
        base, _confidence(score, base, settings), [*_merge_reasons(claims), *notes], accused, "stage2"
    )


# --- caps and extra lines --------------------------------------------------------------------------------------------------


def _apply_coverage_cap(v: Verdict, coverage: Coverage | None, *, hard_proof: bool) -> Verdict:
    """A clean verdict becomes suspicious when a medium or high signal was not shown (Req 21.5a).

    Unread files (Req 21.5b) are handled as an uncertain run in `judge`: "clean" becomes "could not be checked".
    """
    if hard_proof or coverage is None or v.verdict != "clean":
        return v
    if not any(s.severity in ("medium", "high") for s in coverage.signals_dropped):
        return v
    return replace(v, verdict="suspicious", confidence=COVERAGE_CAP_CONFIDENCE, reasons=[NOT_SHOWN_NOTE],
                   citations=[], stage1_signals_note="")


def _apply_injection_cap(
    v: Verdict, signals: Sequence[Signal], bundle: GulyabaniGrimoire, settings: Settings
) -> Verdict:
    """Text that talks to the AI reviewers is a red flag, never a reason to clear (rule 8).

    The capped verdict cites the excerpts that show the injection text, not the citations of the
    clean verdict it replaces (audit A6). When no excerpt shows it, the citation list is empty and
    the card shows the injection signal itself, with its file, line and quote.
    """
    injections = [s for s in signals if s.signal_type == "ai_injection"]
    if v.verdict != "clean" or not injections:
        return v
    cited = sorted({n for s in injections for n in excerpt_numbers_for(s, bundle, settings.excerpt_max_chars)})
    return replace(v, verdict="suspicious", confidence=COVERAGE_CAP_CONFIDENCE,
                   reasons=[INJECTION_CAP_REASON, *v.reasons], citations=cited, stage1_signals_note="")


def _apply_uncertainty_cap(v: Verdict, uncertain: bool) -> Verdict:
    """Never "clean" when a check could not run: the answer is "could not be checked"."""
    if v.verdict != "clean" or not uncertain:
        return v
    return Verdict("unscanned", 0.0, [UNCHECKED_REASON], [], v.stage)


def _both_defenders_proven(
    hunter: AgentResponse | None, advocate: AgentResponse | None, bundle: GulyabaniGrimoire, signals: Sequence[Signal]
) -> bool:
    """True only when both agents answered and neither accused, and each backed its "clean" with a proven quote."""
    if hunter is None or advocate is None:
        return False
    flags = red_flag_texts(signals)
    claims = [assess_claim(role, r, bundle, flags) for role, r in (("Hunter", hunter), ("Devil's Advocate", advocate))]
    return all(not c.accuses and c.proven for c in claims)


def _apply_stage1_floor(
    v: Verdict, signals: Sequence[Signal], bundle: GulyabaniGrimoire, settings: Settings, *, benign: bool,
    court_verdict: str,
) -> Verdict:
    """The deterministic floor (Group 27b): the AI court may raise a verdict, never lower it below Stage 1.

    The floor is the Stage 1 mapping of the signals alone (`uncertain=False`). When it is more severe than
    the court's verdict (`unscanned` < `clean` < `suspicious` < `malicious`), it wins: the court's reasons
    and citations are kept and the Stage 1 reasons and citations are added. The note (Group 27c) says
    "judged benign" only when `benign` is true (no agent accused and both defenders were proven). When the
    court itself returned "clean" or "suspicious" (`court_verdict`), it says the court's result was lower
    than the Stage 1 checks. For unsure answers or an "unscanned" court result no note is set.
    Hard proof is not touched here: it is already decided by `_judge_core`.
    """
    floor = stage1_mapping(signals, bundle, settings, uncertain=False)
    # The floor only ever raises to "suspicious" or "malicious". A floor of "clean" or "unscanned" claims
    # nothing, so it must never replace "could not be checked" (honesty rule 1).
    if severity_rank(floor.verdict) < severity_rank("suspicious") or severity_rank(floor.verdict) <= severity_rank(v.verdict):
        return v
    reasons = [*v.reasons, *(r for r in floor.reasons if r not in v.reasons)]
    citations = sorted({*v.citations, *floor.citations})
    if benign:
        note = STAGE1_BENIGN_NOTE
    elif court_verdict in ("clean", "suspicious"):
        note = STAGE1_FLOOR_NOTE
    else:
        note = ""  # unsure answers or "unscanned": the card already says why, under "Could not be checked"
    return Verdict(floor.verdict, floor.confidence, reasons, citations, "stage1", note)  # type: ignore[arg-type]


def red_flag_lines(signals: Sequence[Signal]) -> list[str]:
    """`ai_injection` and `ai_safe_claim` signals as red flags. They never raise confidence (Req 18.4, 18.5)."""
    lines: list[str] = []
    for kind, label in (("ai_injection", "text that talks to AI reviewers"), ("ai_safe_claim", "text that claims the extension is safe")):
        chosen = sorted((s for s in signals if s.signal_type == kind), key=_signal_sort_key)[:MAX_RED_FLAGS]
        lines += [_clip(f"{RED_FLAG}{label}: {s.evidence_text}") for s in chosen]
    return lines


def skipped_check_lines(
    signals: Sequence[Signal], skipped_checks: Sequence[str], coverage: Coverage | None
) -> list[str]:
    """Every check that could not run, and why: failed checks, skipped checks, unread files."""
    lines = [COULD_NOT_BE_CHECKED + s.evidence_text for s in signals if _is_failure(s)]
    lines += [COULD_NOT_BE_CHECKED + note for note in skipped_checks]
    if coverage is not None:
        unread: list[UnreadFile] = coverage.unread_files
        lines += [
            f"{COULD_NOT_BE_CHECKED}file {u.path} ({_UNREAD_TEXT[u.reason]})" for u in unread[:MAX_UNREAD_LISTED]
        ]
        if len(unread) > MAX_UNREAD_LISTED:
            lines.append(f"{COULD_NOT_BE_CHECKED}{len(unread) - MAX_UNREAD_LISTED} more files were not read")
    return list(dict.fromkeys(lines))


def judge(
    bundle: GulyabaniGrimoire,
    hunter: AgentResponse | None,
    advocate: AgentResponse | None,
    signals: Sequence[Signal],
    *,
    hard_proof: bool,
    settings: Settings,
    coverage: Coverage | None = None,
    skipped_checks: Sequence[str] = (),
) -> Verdict:
    """The final verdict. Pure: it changes none of its inputs and calls nothing.

    `skipped_checks` are plain sentences for checks that could not run (for example the notes of
    the Stage 1 coordinator, or "AI review: ..."). They make "clean" impossible and are listed in
    the verdict's reasons, together with failed checks and unread files.
    """
    # Req 21.5(b): every unread file (entry file or not) is a check that could not be completed.
    unread = coverage is not None and bool(coverage.unread_files)
    uncertain = bool(skipped_checks) or any(_is_failure(s) for s in signals) or unread
    core = _judge_core(
        bundle, hunter, advocate, signals, hard_proof=hard_proof, settings=settings, uncertain=uncertain
    )
    capped = _apply_coverage_cap(
        _apply_injection_cap(core, signals, bundle, settings), coverage, hard_proof=hard_proof
    )
    capped = _apply_uncertainty_cap(capped, uncertain)
    benign = not hard_proof and _both_defenders_proven(hunter, advocate, bundle, signals)
    capped = _apply_stage1_floor(capped, signals, bundle, settings, benign=benign, court_verdict=core.verdict)
    extra = [r for r in red_flag_lines(signals) if r not in capped.reasons]
    skipped = skipped_check_lines(signals, skipped_checks, coverage)
    return replace(capped, reasons=[*capped.reasons, *extra, *skipped], coverage=coverage)
