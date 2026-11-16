"""Property tests for the AI adapter (tasks 13.6, 13.7, 13.13). The AI is always a fake."""

from __future__ import annotations

import json
import re
from typing import Any

import jsonschema
from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.ai_adapter import (
    AIAdapter,
    AIAdapterSchemaError,
    begin_marker,
    build_untrusted_prompt,
    count_markers,
    end_marker,
    neutralise,
)
from tests.helpers.replay_adapter import AGENT_SCHEMA, FakeProvider, fake_settings
from tests.strategies import st_marker_lookalike_text

_valid_reply = st.fixed_dictionaries(
    {
        "verdict": st.sampled_from(["malicious", "clean"]),
        "confidence": st.floats(min_value=0, max_value=1, allow_nan=False),
        "reasons": st.lists(st.text(max_size=400), max_size=5),
        "citations": st.lists(st.integers(-5, 50), max_size=10),
    }
).map(json.dumps)
_garbage = st.one_of(
    st.text(max_size=60),
    st.just("{}"),
    st.just("[]"),
    st.just('{"verdict": "maybe", "confidence": 2, "reasons": [], "citations": []}'),
    st.builds(lambda d: json.dumps({**json.loads(d), "extra": 1}), _valid_reply),
)


def run(outputs: list[str], retries: int, cap: int) -> dict[str, Any] | None:
    provider = FakeProvider(outputs)
    ai = AIAdapter(
        fake_settings(llm_max_retries=retries, ai_response_max_chars=cap), providers={"fake": provider.factory()}
    )
    try:
        return ai.call("system", "user", AGENT_SCHEMA, 100)
    except AIAdapterSchemaError:
        return None


# Feature: core-detection-pipeline, Property 14: Adapter returns schema-valid dicts. Any call
# that returns without raising passes jsonschema.validate.
@settings(max_examples=100, deadline=None)
@given(outputs=st.lists(st.one_of(_valid_reply, _garbage), min_size=1, max_size=5), retries=st.integers(1, 4))
def test_returned_dicts_are_schema_valid(outputs: list[str], retries: int) -> None:
    result = run(outputs, retries, 10_000)
    if result is not None:
        jsonschema.validate(result, AGENT_SCHEMA)
        assert isinstance(result, dict)


def non_enum_strings(value: Any, schema: dict[str, Any]) -> list[str]:
    """Every string in `value` that the schema does not fix with an enumeration."""
    if isinstance(value, str):
        return [] if "enum" in schema else [value]
    if isinstance(value, list):
        return [s for v in value for s in non_enum_strings(v, schema.get("items", {}))]
    if isinstance(value, dict):
        props = schema.get("properties", {})
        return [s for k, v in value.items() for s in non_enum_strings(v, props.get(k, {}))]
    return []


# Feature: core-detection-pipeline, Property 15: Adapter enforces string length caps. Every
# non-enum string in a returned dict has length at most ai_response_max_chars.
@settings(max_examples=100, deadline=None)
@given(reply=_valid_reply, cap=st.integers(1, 50))
def test_returned_strings_respect_the_cap(reply: str, cap: int) -> None:
    result = run([reply], 1, cap)
    assert result is not None
    assert all(len(s) <= cap for s in non_enum_strings(result, AGENT_SCHEMA))
    assert result["verdict"] in ("malicious", "clean")  # the enum value is never cut


_NONCE = st.text(alphabet="0123456789abcdef", min_size=24, max_size=40)
_MARKER_LINE = re.compile(r"--- (BEGIN|END) UNTRUSTED EXTENSION DATA ([0-9a-f]+) ---")


# Feature: core-detection-pipeline, Property 29: Untrusted-data boundary integrity. For any
# bundle text and Hunter response text, the prompt holds exactly one BEGIN and one END marker,
# they are the real markers with the call's nonce in order, and neutralise is idempotent.
@settings(max_examples=100, deadline=None)
@given(bundle=st_marker_lookalike_text(), hunter=st_marker_lookalike_text(), nonce=_NONCE, with_real=st.booleans())
def test_boundary_integrity(bundle: str, hunter: str, nonce: str, with_real: bool) -> None:
    if with_real:
        bundle += "\n" + begin_marker(nonce) + "\n" + end_marker(nonce)
    prompt = build_untrusted_prompt(
        nonce, [("BUNDLE", bundle), ("HUNTER RESPONSE (model output, also untrusted)", hunter)], "Reply in JSON."
    )
    assert count_markers(prompt) == ["BEGIN", "END"]
    assert [(m.group(1), m.group(2)) for m in _MARKER_LINE.finditer(prompt)] == [("BEGIN", nonce), ("END", nonce)]
    assert prompt.startswith(begin_marker(nonce))
    assert prompt.index(begin_marker(nonce)) < prompt.index(end_marker(nonce))
    for text in (bundle, hunter):
        assert neutralise(neutralise(text)) == neutralise(text)
