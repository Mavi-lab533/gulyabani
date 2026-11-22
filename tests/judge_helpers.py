"""Builders for Judge and court tests. Synthetic data only."""

from __future__ import annotations

from typing import Any

from gulyabani.models import AgentResponse, Coverage, GulyabaniGrimoire, Excerpt, UnreadFile

HIGH, MEDIUM, LOW = "high", "medium", "low"


def ex(
    number: int,
    path: str = "extension/src/a.js",
    text: str | None = None,
    severity: str | None = None,
    reach: str | None = "reachable",
    tagged: bool = False,
    kind: str = "code",
) -> Excerpt:
    """An excerpt whose text is long enough to quote."""
    body = text if text is not None else f"fetch(url{number}); // excerpt number {number}"
    return Excerpt(
        number, path, 1, 1, body, reachability=reach,  # type: ignore[arg-type]
        stage1_severity=severity, tagged_ai_pattern=tagged, kind=kind,  # type: ignore[arg-type]
    )


def metadata(number: int, text: str, severity: str = HIGH) -> Excerpt:
    return Excerpt(number, "<metadata>", 0, 0, text, stage1_severity=severity, kind="metadata")  # type: ignore[arg-type]


def grimoire_of(*excerpts: Excerpt, coverage: Coverage | None = None) -> GulyabaniGrimoire:
    return GulyabaniGrimoire(excerpts=list(excerpts), coverage=coverage)


def quote(excerpt: Excerpt) -> str:
    """A verbatim quote from the excerpt, as the agents are told to write it."""
    return excerpt.text[:14].strip()


def agent(
    verdict: str, bundle: GulyabaniGrimoire, cites: list[int], *, quoted: bool = True, confidence: float = 0.9,
    reasons: list[str] | None = None,
) -> AgentResponse:
    """An agent answer. With `quoted=True` every cited existing excerpt is quoted in a reason."""
    if reasons is None:
        reasons = []
        for number in cites:
            found = bundle.get(number)
            if quoted and found is not None:
                reasons.append(f"The excerpt shows `{quote(found)}` which matters.")
            else:
                reasons.append(f"Excerpt {number} looks {'bad' if verdict == 'malicious' else 'fine'}.")
        if not cites:
            reasons.append("The evidence is ambiguous.")
    return AgentResponse(verdict, confidence, reasons, list(cites))  # type: ignore[arg-type]


def coverage_of(
    dropped: list[Any] | None = None, unread: list[UnreadFile] | None = None, stage1_only: bool = False
) -> Coverage:
    return Coverage(1000, 10, 5, dropped or [], unread or [], stage1_only)
