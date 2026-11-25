"""The AI court for contracts (task 25a.3): Hunter proposes, Devil's Advocate rebuts, the Judge decides.

Both agents get only the rendered GulyabaniGrimoire of the contract (source lines around the rule
findings), wrapped between nonce markers like every extension prompt. All model access goes through the
one adapter. The deterministic `judge_contract` decides what changes; the AI can only escalate.

An AI failure never stops the scan and never lowers anything: the card keeps the rule findings and says
"AI court skipped: the AI call failed (...)".
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

from gulyabani.models import AgentResponse, Finding

if TYPE_CHECKING:
    from gulyabani.config import Settings
    from gulyabani.contract_evidence import ContractGrimoire
    from gulyabani.court.agent_schema import ModelAdapter

HUNTER_LABEL = "HUNTER RESPONSE (model output, also untrusted)"


@dataclass
class ContractCourtResult:
    findings: list[Finding]
    notes: list[str] = field(default_factory=list)
    summary: str | None = None  # fixed sentence with counts; never AI free text
    hunter: AgentResponse | None = None
    advocate: AgentResponse | None = None
    failure_reason: str | None = None  # set when the AI step failed


def _system(name: str) -> str:
    from gulyabani.ai_adapter import SYSTEM_PROMPT_PREFIX
    from gulyabani.court.prompts import load_prompt

    return SYSTEM_PROMPT_PREFIX + "\n\n" + load_prompt(name)


def hunter_prompt(bundle_text: str, nonce: str) -> str:
    from gulyabani.ai_adapter import build_untrusted_prompt
    from gulyabani.court.prompts import load_prompt

    return build_untrusted_prompt(nonce, [("", bundle_text)], load_prompt("contract_hunter_instruction"))


def advocate_prompt(bundle_text: str, hunter: AgentResponse, nonce: str) -> str:
    from gulyabani.ai_adapter import build_untrusted_prompt
    from gulyabani.court.prompts import load_prompt

    hunter_text = json.dumps(asdict(hunter), sort_keys=True, ensure_ascii=False)
    return build_untrusted_prompt(
        nonce, [("BUNDLE", bundle_text), (HUNTER_LABEL, hunter_text)], load_prompt("contract_advocate_instruction")
    )


def _summary(proven: int, rebuttals: int, raised: int, proposed: int) -> str:
    return (
        f"Hunter: {proven} cited excerpt(s) backed by a verbatim quote. Devil's Advocate: {rebuttals} "
        f"rebuttal(s) backed by a verbatim quote. Judge: raised the severity of {raised} finding(s) and added "
        f"{proposed} AI-proposed finding(s). No finding was lowered or removed."
    )


def run_contract_court(
    evidence: ContractGrimoire,
    findings: list[Finding],
    source_text: str,
    red_flags: list[str],
    adapter: ModelAdapter,
    settings: Settings,
) -> ContractCourtResult:
    """Run the Hunter, then (only when it accuses) the Devil's Advocate, then the deterministic Judge."""
    from gulyabani.ai_adapter import (
        AIAdapterProviderError,
        AIAdapterSchemaError,
        AIAdapterTimeoutError,
        BoundaryError,
        new_nonce,
    )
    from gulyabani.court import describe_failure
    from gulyabani.court.agent_schema import agent_schema, to_agent_response
    from gulyabani.court.contract_judge import judge_contract
    from gulyabani.court.render import render_grimoire

    bundle_text = render_grimoire(evidence.grimoire)
    schema = agent_schema(settings)
    try:
        hunter = to_agent_response(adapter.call(
            _system("contract_hunter_system"), hunter_prompt(bundle_text, new_nonce()), schema, settings.llm_max_tokens))
        advocate = None
        if hunter.verdict == "malicious":
            advocate = to_agent_response(adapter.call(
                _system("contract_advocate_system"), advocate_prompt(bundle_text, hunter, new_nonce()), schema,
                settings.llm_max_tokens))
    except (AIAdapterTimeoutError, AIAdapterSchemaError, AIAdapterProviderError, BoundaryError) as error:
        return ContractCourtResult(list(findings), failure_reason=describe_failure(error))
    ruling = judge_contract(evidence.grimoire, evidence.shows, findings, source_text.splitlines(), hunter, advocate,
                            red_flags)
    notes = list(ruling.notes)
    if evidence.not_shown:
        notes.append(f"Court: {evidence.not_shown} finding(s) did not fit the evidence budget and were not shown to the AI court.")
    return ContractCourtResult(
        ruling.findings, notes,
        _summary(ruling.proven_claims, ruling.proven_rebuttals, len(ruling.raised), ruling.proposed),
        hunter, advocate,
    )
