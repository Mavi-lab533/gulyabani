"""Stage 2 orchestration: the Hunter, the Devil's Advocate and the Judge (Requirements 8, 9, 10).

`run_court` skips the AI when hard proof exists or when there is no evidence to show. If the AI
step fails or the data-boundary check refuses a prompt, it does not stop the scan: the Judge
gets only the Stage 1 signals plus a line saying the AI review could not be done, so the result
is never "clean" because of a failure.

The heavy imports are inside the function on purpose: `gulyabani.ai_adapter` loads its prompt
texts from `gulyabani.court.prompts`, so importing them here at the top would create a cycle.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from gulyabani.models import AgentResponse, Verdict

if TYPE_CHECKING:
    from gulyabani.config import Settings
    from gulyabani.court.agent_schema import ModelAdapter
    from gulyabani.models import GulyabaniGrimoire, Signal


@dataclass
class CourtResult:
    """What the court produced. `ai_unavailable` is True when Stage 2 was tried and failed."""

    verdict: Verdict
    hunter: AgentResponse | None = None
    advocate: AgentResponse | None = None
    ai_unavailable: bool = False
    failure_reason: str | None = None  # plain words, never an error text or a key


def describe_failure(error: Exception) -> str:
    """A short plain-language reason for an AI step failure."""
    from gulyabani.ai_adapter import AIAdapterProviderError, AIAdapterSchemaError, AIAdapterTimeoutError, BoundaryError

    if isinstance(error, AIAdapterTimeoutError):
        return "the AI did not answer in time"
    if isinstance(error, AIAdapterSchemaError):
        return "the AI did not give an answer in the required format"
    if isinstance(error, AIAdapterProviderError):
        return "the AI service failed"
    if isinstance(error, BoundaryError):
        return "the data-marker safety check refused to send the evidence"
    return "the AI step failed"


def run_court(
    bundle: GulyabaniGrimoire,
    signals: Sequence[Signal],
    adapter: ModelAdapter,
    settings: Settings,
    *,
    skipped_checks: Sequence[str] = (),
) -> CourtResult:
    """Run Stage 2 and return the verdict.

    - Hard proof (campaign link or malicious-list match): the Judge confirms it, no AI is called.
    - Empty evidence (an empty bundle that was never meant for the AI): no AI is called.
    - Otherwise: Hunter, then Devil's Advocate with the Hunter's answer, then the Judge.
    - A timeout, a format failure, a provider failure or a refused boundary check falls back to
      Stage 1 with `ai_unavailable=True`, and the coverage says `stage1_only`.

    `AIAdapterConfigError` is not caught: a missing provider or model is a setup error that
    must be reported, not hidden.
    """
    from gulyabani.ai_adapter import AIAdapterProviderError, AIAdapterSchemaError, AIAdapterTimeoutError, BoundaryError
    from gulyabani.court.devils_advocate import run_advocate
    from gulyabani.court.hunter import run_hunter
    from gulyabani.court.judge import judge
    from gulyabani.pipeline import has_hard_proof
    from gulyabani.sensitive_lines import without_bundle

    coverage = bundle.coverage
    stage1_coverage = without_bundle(coverage) if coverage is not None else None
    hard_proof = has_hard_proof(signals)
    no_evidence = not bundle.excerpts and coverage is not None and coverage.stage1_only
    if hard_proof or no_evidence:
        verdict = judge(bundle, None, None, signals, hard_proof=hard_proof, settings=settings,
                        coverage=stage1_coverage, skipped_checks=skipped_checks)
        return CourtResult(verdict)
    try:
        hunter = run_hunter(bundle, adapter, settings)
        advocate = run_advocate(bundle, hunter, adapter, settings)
    except (AIAdapterTimeoutError, AIAdapterSchemaError, AIAdapterProviderError, BoundaryError) as error:
        reason = describe_failure(error)
        verdict = judge(
            bundle, None, None, signals, hard_proof=False, settings=settings, coverage=stage1_coverage,
            skipped_checks=[*skipped_checks, f"AI review: {reason}."],
        )
        return CourtResult(verdict, ai_unavailable=True, failure_reason=reason)
    verdict = judge(bundle, hunter, advocate, signals, hard_proof=False, settings=settings,
                    coverage=coverage, skipped_checks=skipped_checks)
    return CourtResult(verdict, hunter, advocate)
