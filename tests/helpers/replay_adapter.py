"""Test doubles for the AI. No network, no real model, no real key.

`ReplayAdapter` stands in for `AIAdapter` in court tests: it returns canned JSON from
`tests/fixtures/ai/*.json` and records every call. `FakeProvider` stands in for the
provider SDK inside a real `AIAdapter`, so the adapter's own logic is tested.
"""

from __future__ import annotations

import copy
import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import jsonschema

from gulyabani.ai_adapter import AIAdapterSchemaError, ProviderRequest, cap_strings
from gulyabani.config import Settings

FIXTURES = Path(__file__).parent.parent / "fixtures" / "ai"


def load_fixture(name: str) -> dict[str, Any]:
    """A canned reply from `tests/fixtures/ai/<name>.json`."""
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


class ReplayAdapter:
    """Returns the next canned reply for each `call`, or raises the next canned error.

    `replies` items are dicts (returned, after the same schema check and length caps the real
    adapter applies), fixture names (loaded from disk), or exceptions (raised). When the list
    runs out the last item repeats.
    """

    def __init__(self, replies: list[dict[str, Any] | str | BaseException], max_chars: int = 300) -> None:
        if not replies:
            raise ValueError("ReplayAdapter needs at least one reply.")
        self.replies = list(replies)
        self.max_chars = max_chars
        self.calls: list[dict[str, Any]] = []

    def call(self, system_prompt: str, user_prompt: str, schema: dict[str, Any], max_tokens: int) -> dict[str, Any]:
        self.calls.append(
            {"system_prompt": system_prompt, "user_prompt": user_prompt, "schema": schema, "max_tokens": max_tokens}
        )
        reply = self.replies[min(len(self.calls), len(self.replies)) - 1]
        if isinstance(reply, BaseException):
            raise reply
        data = load_fixture(reply) if isinstance(reply, str) else copy.deepcopy(reply)
        try:
            jsonschema.validate(data, schema)
        except jsonschema.ValidationError:
            raise AIAdapterSchemaError("The canned reply does not match the schema.") from None
        return cap_strings(data, schema, self.max_chars)  # type: ignore[no-any-return]


class FakeProvider:
    """A scripted provider callable. Outputs are replies (text) or exceptions, used in order.

    The last output repeats. `delay_s` makes each call wait (for timeout tests); the wait ends
    early when `release` is set.
    """

    def __init__(self, outputs: list[str | BaseException], delay_s: float = 0.0) -> None:
        self.outputs = list(outputs)
        self.delay_s = delay_s
        self.requests: list[ProviderRequest] = []
        self.release = threading.Event()

    def __call__(self, request: ProviderRequest) -> str:
        self.requests.append(request)
        if self.delay_s:
            self.release.wait(self.delay_s)
        output = self.outputs[min(len(self.requests), len(self.outputs)) - 1]
        if isinstance(output, BaseException):
            raise output
        return output

    def factory(self) -> Callable[[Settings], FakeProvider]:
        return lambda settings: self

    @property
    def calls(self) -> int:
        return len(self.requests)


AGENT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["verdict", "confidence", "reasons", "citations"],
    "properties": {
        "verdict": {"type": "string", "enum": ["malicious", "clean"]},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "reasons": {"type": "array", "items": {"type": "string"}, "maxItems": 5},
        "citations": {"type": "array", "items": {"type": "integer"}, "maxItems": 10},
    },
    "additionalProperties": False,
}


def fake_settings(**changes: Any) -> Settings:
    """Settings that select the fake provider. The key is a made-up value, never a real one."""
    values: dict[str, Any] = {"llm_provider": "fake", "llm_model": "fake-model", "llm_api_key": "sk-test-not-a-real-key-12345"}
    return Settings(_env_file=None, **{**values, **changes})

