"""The Devil's Advocate: argues against the Hunter (Requirement 9).

It gets the bundle and the Hunter's full answer inside one wrapped block with its own nonce.
Both are untrusted data: the Hunter's answer is model output and may repeat hostile text.
The role instruction stays outside the markers. It flips with the Hunter's verdict.
"""

from __future__ import annotations

import json
from dataclasses import asdict

from gulyabani.ai_adapter import SYSTEM_PROMPT_PREFIX, build_untrusted_prompt, new_nonce
from gulyabani.config import Settings
from gulyabani.court.agent_schema import ModelAdapter, agent_schema, to_agent_response
from gulyabani.court.prompts import load_prompt
from gulyabani.court.render import render_grimoire
from gulyabani.models import AgentResponse, GulyabaniGrimoire

BUNDLE_LABEL = "BUNDLE"
HUNTER_LABEL = "HUNTER RESPONSE (model output, also untrusted)"


def advocate_system_prompt() -> str:
    return SYSTEM_PROMPT_PREFIX + "\n\n" + load_prompt("advocate_system")


def role_instruction(hunter: AgentResponse) -> str:
    """Refute a malicious claim, or look for malice behind a clean one."""
    name = "advocate_refute_instruction" if hunter.verdict == "malicious" else "advocate_find_malice_instruction"
    return load_prompt(name)


def advocate_user_prompt(bundle: GulyabaniGrimoire, hunter: AgentResponse, nonce: str) -> str:
    hunter_text = json.dumps(asdict(hunter), sort_keys=True, ensure_ascii=False)
    return build_untrusted_prompt(
        nonce,
        [(BUNDLE_LABEL, render_grimoire(bundle)), (HUNTER_LABEL, hunter_text)],
        role_instruction(hunter),
    )


def run_advocate(
    bundle: GulyabaniGrimoire, hunter: AgentResponse, adapter: ModelAdapter, settings: Settings
) -> AgentResponse:
    """One Devil's Advocate call with its own fresh nonce (never the Hunter's)."""
    prompt = advocate_user_prompt(bundle, hunter, new_nonce())
    reply = adapter.call(advocate_system_prompt(), prompt, agent_schema(settings), settings.llm_max_tokens)
    return to_agent_response(reply)
