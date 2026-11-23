"""Tests for the AI adapter (tasks 13.1 to 13.4 and 13.10). The AI is always a fake."""

from __future__ import annotations

import json
import logging
import re

import pytest

from gulyabani import ai_adapter
from gulyabani.ai_adapter import (
    AIAdapter,
    AIAdapterConfigError,
    AIAdapterProviderError,
    AIAdapterSchemaError,
    AIAdapterTimeoutError,
    build_untrusted_prompt,
    cap_strings,
    new_nonce,
)
from tests.helpers.replay_adapter import AGENT_SCHEMA, FakeProvider, ReplayAdapter, fake_settings, load_fixture

VALID = json.dumps(load_fixture("hunter_malicious"))
KEY = "sk-test-not-a-real-key-12345"


def adapter(provider: FakeProvider, **settings: object) -> AIAdapter:
    return AIAdapter(fake_settings(**settings), providers={"fake": provider.factory()})


def ask(adapter_: AIAdapter, max_tokens: int = 100) -> dict:
    return adapter_.call("system text", "user text", AGENT_SCHEMA, max_tokens)


# --- 13.1 skeleton ---------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [0, -1, 32_769, True, "100", None, 1.5])
def test_max_tokens_outside_the_range_is_refused(bad: object) -> None:
    provider = FakeProvider([VALID])
    with pytest.raises(ValueError):
        adapter(provider).call("s", "u", AGENT_SCHEMA, bad)  # type: ignore[arg-type]
    assert provider.calls == 0


@pytest.mark.parametrize("good", [1, 32_768])
def test_max_tokens_at_the_limits_is_accepted(good: int) -> None:
    provider = FakeProvider([VALID])
    ask(adapter(provider), good)
    assert provider.requests[0].max_tokens == good


def test_dispatch_picks_the_provider_by_name_ignoring_case() -> None:
    first, second = FakeProvider([VALID]), FakeProvider([VALID])
    providers = {"fake": first.factory(), "other": second.factory()}
    AIAdapter(fake_settings(llm_provider="OTHER"), providers=providers).call("s", "u", AGENT_SCHEMA, 10)
    assert (first.calls, second.calls) == (0, 1)


def test_missing_or_unknown_provider_and_missing_model_are_config_errors() -> None:
    provider = FakeProvider([VALID])
    with pytest.raises(AIAdapterConfigError, match="LLM_PROVIDER is not set"):
        adapter(provider, llm_provider="").call("s", "u", AGENT_SCHEMA, 10)
    with pytest.raises(AIAdapterConfigError, match="LLM_MODEL is not set"):
        adapter(provider, llm_model="").call("s", "u", AGENT_SCHEMA, 10)
    with pytest.raises(AIAdapterConfigError, match="'nope' is not supported. Use one of: fake"):
        adapter(provider, llm_provider="nope").call("s", "u", AGENT_SCHEMA, 10)
    assert provider.calls == 0


def test_the_real_providers_are_blocked_in_tests() -> None:
    assert set(ai_adapter.DEFAULT_PROVIDERS) == {"openai", "anthropic"}
    for name in ("openai", "anthropic"):
        with pytest.raises(AssertionError, match="real"):
            AIAdapter(fake_settings(llm_provider=name)).call("s", "u", AGENT_SCHEMA, 10)


def test_the_request_carries_the_model_timeout_prompts_and_the_schema() -> None:
    provider = FakeProvider([VALID])
    ask(adapter(provider, llm_timeout_s=7), 55)
    [request] = provider.requests
    assert (request.model, request.timeout_s, request.max_tokens) == ("fake-model", 7, 55)
    assert request.user_prompt == "user text"
    assert request.system_prompt.startswith("system text")
    assert '"required"' in request.system_prompt and "JSON Schema" in request.system_prompt


def test_provider_failure_is_a_plain_error_and_the_key_never_leaks(caplog: pytest.LogCaptureFixture) -> None:
    provider = FakeProvider([RuntimeError(f"401 unauthorized for key {KEY}")])
    with caplog.at_level(logging.DEBUG, logger="gulyabani"):
        with pytest.raises(AIAdapterProviderError) as caught:
            ask(adapter(provider))
    assert KEY not in str(caught.value) and "[REDACTED]" in str(caught.value)
    assert caught.value.__cause__ is None and caught.value.__suppress_context__
    assert KEY not in caplog.text


def test_key_is_not_in_logs_on_success_or_schema_failure(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG, logger="gulyabani"):
        ask(adapter(FakeProvider([VALID])))
        with pytest.raises(AIAdapterSchemaError) as caught:
            ask(adapter(FakeProvider(["nope"]), llm_max_retries=1))
    assert KEY not in caplog.text and KEY not in str(caught.value)


def test_replay_adapter_double_validates_and_records() -> None:
    replay = ReplayAdapter(["hunter_malicious", RuntimeError("boom")])
    first = replay.call("s", "u", AGENT_SCHEMA, 10)
    assert first["verdict"] == "malicious" and replay.calls[0]["user_prompt"] == "u"
    with pytest.raises(RuntimeError):
        replay.call("s", "u", AGENT_SCHEMA, 10)
    with pytest.raises(AIAdapterSchemaError):
        ReplayAdapter([{"verdict": "maybe"}]).call("s", "u", AGENT_SCHEMA, 10)


# --- 13.2 validation and retries -----------------------------------------------------------------------


def test_valid_first_try_makes_one_call() -> None:
    provider = FakeProvider([VALID])
    assert ask(adapter(provider))["verdict"] == "malicious"
    assert provider.calls == 1


def test_valid_after_a_retry() -> None:
    provider = FakeProvider(["this is not json", VALID])
    assert ask(adapter(provider))["confidence"] == 0.9
    assert provider.calls == 2


def test_a_reply_in_a_code_fence_is_accepted() -> None:
    assert ask(adapter(FakeProvider([f"```json\n{VALID}\n```"])))["verdict"] == "malicious"


@pytest.mark.parametrize("reply", ["not json at all", "[1, 2]", '{"verdict": "maybe"}', "", '{"verdict": "clean"}'])
def test_invalid_replies_each_time_raise_the_schema_error_without_data(reply: str) -> None:
    provider = FakeProvider([reply])
    with pytest.raises(AIAdapterSchemaError, match="after 4 attempts"):
        ask(adapter(provider, llm_max_retries=3))
    assert provider.calls == 4


@pytest.mark.parametrize("retries", [1, 2, 10])
def test_retry_count_is_respected(retries: int) -> None:
    provider = FakeProvider(["bad"])
    with pytest.raises(AIAdapterSchemaError):
        ask(adapter(provider, llm_max_retries=retries))
    assert provider.calls == retries + 1


def test_extra_properties_are_schema_errors() -> None:
    reply = json.dumps({**json.loads(VALID), "extra": 1})
    with pytest.raises(AIAdapterSchemaError):
        ask(adapter(FakeProvider([reply]), llm_max_retries=1))


def test_an_invalid_schema_is_a_programming_error_not_an_ai_error() -> None:
    from jsonschema import SchemaError

    with pytest.raises(SchemaError):
        adapter(FakeProvider([VALID])).call("s", "u", {"type": "nonsense"}, 10)


# --- 13.3 timeout ------------------------------------------------------------------------------------------


def test_a_slow_provider_raises_the_timeout_error_and_is_not_retried() -> None:
    provider = FakeProvider([VALID], delay_s=5)
    try:
        with pytest.raises(AIAdapterTimeoutError, match="within 1 seconds"):
            ask(adapter(provider, llm_timeout_s=1, llm_max_retries=3))
        assert provider.calls == 1
    finally:
        provider.release.set()


def test_a_provider_timeout_exception_is_a_timeout_error() -> None:
    with pytest.raises(AIAdapterTimeoutError):
        ask(adapter(FakeProvider([TimeoutError("slow")])))


# --- 13.4 length caps -----------------------------------------------------------------------------------------


def test_long_reason_is_truncated_and_enum_is_untouched() -> None:
    reply = json.dumps({**json.loads(VALID), "reasons": ["r" * 50, "short"]})
    result = ask(adapter(FakeProvider([reply]), ai_response_max_chars=10))
    assert result["reasons"] == ["r" * 9 + "\u2026", "short"]  # a cut string ends with "…"
    assert result["verdict"] == "malicious"  # longer than 10, but fixed by the enum


def test_nested_array_and_object_strings_are_truncated() -> None:
    schema = {
        "type": "object",
        "properties": {
            "mode": {"enum": ["a-very-long-fixed-value"]},
            "notes": {"type": "array", "items": {"type": "array", "items": {"type": "string"}}},
            "inner": {"type": "object", "properties": {"text": {"type": "string"}}},
        },
    }
    data = {
        "mode": "a-very-long-fixed-value",
        "notes": [["x" * 30], ["y" * 30, "z"]],
        "inner": {"text": "t" * 30},
        "free": "f" * 30,
    }
    result = cap_strings(data, schema, 5)
    assert result == {
        "mode": "a-very-long-fixed-value",
        "notes": [["xxxx\u2026"], ["yyyy\u2026", "z"]],
        "inner": {"text": "tttt\u2026"},
        "free": "ffff\u2026",
    }


def test_const_and_any_of_enum_values_are_kept_and_numbers_untouched() -> None:
    schema = {"properties": {"a": {"const": "long-constant"}, "b": {"anyOf": [{"enum": ["long-choice"]}, {"type": "string"}]}}}
    data = {"a": "long-constant", "b": "long-choice", "n": 123456789}
    assert cap_strings(data, schema, 3) == data
    assert cap_strings({"b": "other-value"}, schema, 3) == {"b": "ot\u2026"}


def test_property_names_are_not_cut() -> None:
    assert cap_strings({"long_property_name": "abcdef"}, {}, 3) == {"long_property_name": "ab\u2026"}


# --- 13.10 nonce ------------------------------------------------------------------------------------------------


def test_nonce_is_32_lowercase_hex_characters_and_at_least_96_bits() -> None:
    nonce = new_nonce()
    assert re.fullmatch(r"[0-9a-f]{32}", nonce)
    assert len(nonce) * 4 >= 96


def test_nonce_uses_secrets_and_not_random(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int] = []

    def fake_token_hex(size: int) -> str:
        seen.append(size)
        return "ab" * size

    monkeypatch.setattr(ai_adapter.secrets, "token_hex", fake_token_hex)
    assert new_nonce() == "ab" * 16 and seen == [16]
    assert "random" not in vars(ai_adapter)


def test_a_thousand_nonces_are_all_different() -> None:
    assert len({new_nonce() for _ in range(1000)}) == 1000


def test_two_agent_prompts_in_one_scan_and_two_scans_use_different_nonces() -> None:
    hunter_nonce, advocate_nonce, next_scan_nonce = new_nonce(), new_nonce(), new_nonce()
    prompts = [build_untrusted_prompt(n, [("", "bundle")], "go") for n in (hunter_nonce, advocate_nonce, next_scan_nonce)]
    assert len({hunter_nonce, advocate_nonce, next_scan_nonce}) == 3
    assert len(set(prompts)) == 3


def test_retries_inside_one_call_reuse_the_nonce_and_the_next_call_gets_a_new_one() -> None:
    provider = FakeProvider(["not json", VALID])
    ai = adapter(provider)
    first_prompt = build_untrusted_prompt(new_nonce(), [("", "bundle")], "go")
    ai.call("s", first_prompt, AGENT_SCHEMA, 10)
    assert [r.user_prompt for r in provider.requests] == [first_prompt, first_prompt]
    second_prompt = build_untrusted_prompt(new_nonce(), [("", "bundle")], "go")
    ai.call("s", second_prompt, AGENT_SCHEMA, 10)
    assert provider.requests[-1].user_prompt == second_prompt != first_prompt
