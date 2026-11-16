"""The reply format shared by the Hunter and the Devil's Advocate (Requirements 8.1, 9.2)."""

from __future__ import annotations

from typing import Any, Protocol

from gulyabani.config import Settings
from gulyabani.models import AgentResponse


class ModelAdapter(Protocol):
    """What the agents need from the AI gateway. `AIAdapter` and the test `ReplayAdapter` both fit."""

    def call(self, system_prompt: str, user_prompt: str, schema: dict[str, Any], max_tokens: int) -> dict[str, Any]: ...


def agent_schema(settings: Settings) -> dict[str, Any]:
    """The strict JSON Schema of an agent reply. Item counts come from the settings."""
    return {
        "type": "object",
        "required": ["verdict", "confidence", "reasons", "citations"],
        "properties": {
            "verdict": {"type": "string", "enum": ["malicious", "clean"]},
            "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
            "reasons": {"type": "array", "items": {"type": "string"}, "maxItems": settings.hunter_max_reasons},
            "citations": {
                "type": "array",
                "items": {"type": "integer"},
                "maxItems": settings.hunter_max_citations,
            },
        },
        "additionalProperties": False,
    }


def to_agent_response(data: dict[str, Any]) -> AgentResponse:
    """Build the response object from a dict that the adapter already checked against the schema."""
    return AgentResponse(
        verdict=data["verdict"],
        confidence=float(data["confidence"]),
        reasons=list(data["reasons"]),
        citations=list(data["citations"]),
    )
