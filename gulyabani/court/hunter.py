"""The Hunter: argues that the extension is malicious, citing the evidence bundle (Requirement 8).

The Hunter never sees anything but the rendered bundle, wrapped between nonce markers
(Requirement 22). All model access goes through the adapter. Its prompt texts are in
`gulyabani/court/prompts/`. Whatever it says is only an argument: the Judge checks every
citation and every quote before it counts.
"""

from __future__ import annotations

from gulyabani.ai_adapter import SYSTEM_PROMPT_PREFIX, build_untrusted_prompt, new_nonce
from gulyabani.config import Settings
from gulyabani.court.agent_schema import ModelAdapter, agent_schema, to_agent_response
from gulyabani.court.prompts import load_prompt
from gulyabani.court.render import render_bundle
from gulyabani.models import AgentResponse, EvidenceBundle


def hunter_system_prompt() -> str:
    return SYSTEM_PROMPT_PREFIX + "\n\n" + load_prompt("hunter_system")


def hunter_user_prompt(bundle: EvidenceBundle, nonce: str) -> str:
    """The wrapped user prompt: the rendered bundle (plain text, not JSON), neutralised."""
    return build_untrusted_prompt(nonce, [("", render_bundle(bundle))], load_prompt("hunter_instruction"))


def run_hunter(bundle: EvidenceBundle, adapter: ModelAdapter, settings: Settings) -> AgentResponse:
    """One Hunter call with a fresh nonce.

    AI adapter errors and `BoundaryError` are not caught here; the court handles them.
    """
    prompt = hunter_user_prompt(bundle, new_nonce())
    reply = adapter.call(hunter_system_prompt(), prompt, agent_schema(settings), settings.llm_max_tokens)
    return to_agent_response(reply)
