"""Rate limits in the AI adapter: our own pacing and waiting out "too many requests" (HTTP 429).

Code path: gulyabani/ai_adapter.py (RequestPacer, RateLimited, backoff_delay, AIAdapter._ask).
Fake providers, a fake clock and a fake sleep only; nothing waits and nothing reaches the network.
"""

from __future__ import annotations

import pytest

from gulyabani import ai_adapter as ai
from gulyabani.ai_adapter import (
    AIAdapter,
    AIAdapterProviderError,
    RateLimited,
    RequestPacer,
    backoff_delay,
    retry_after_seconds,
)
from gulyabani.config import Settings

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


def settings(**extra):
    return Settings(_env_file=None, llm_provider="fake", llm_model="m", **extra)


def adapter_for(replies, clock: FakeClock, per_minute: int = 0, **extra) -> tuple[AIAdapter, list[int]]:
    """An adapter whose provider plays `replies` in order: a string is a reply, an exception is raised."""
    calls: list[int] = []
    queue = list(replies)

    def factory(_settings):
        def provider(_request):
            calls.append(1)
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        return provider

    s = settings(llm_requests_per_minute=per_minute, **extra)
    pacer = RequestPacer(per_minute, clock.clock, clock.sleep)
    return AIAdapter(s, {"fake": factory}, pacer=pacer, sleep=clock.sleep), calls


# ---- the pacer -------------------------------------------------------------------------------------------


def test_a_pacer_of_zero_never_waits():
    clock = FakeClock()
    pacer = RequestPacer(0, clock.clock, clock.sleep)
    assert [pacer.wait() for _ in range(50)] == [0.0] * 50
    assert clock.slept == []


def test_calls_inside_the_limit_start_at_once_and_the_next_one_waits_for_the_window():
    clock = FakeClock()
    pacer = RequestPacer(3, clock.clock, clock.sleep)
    assert [pacer.wait() for _ in range(3)] == [0.0, 0.0, 0.0]
    waited = pacer.wait()  # the fourth must wait until the first is 60 s old
    assert waited == pytest.approx(60.0, abs=0.1)
    assert sum(clock.slept) == pytest.approx(60.0, abs=0.1)


def test_no_more_than_the_limit_start_in_any_sixty_seconds():
    clock = FakeClock()
    pacer = RequestPacer(10, clock.clock, clock.sleep)
    starts = []
    for _ in range(35):
        pacer.wait()
        starts.append(clock.now)
    for i, t in enumerate(starts):
        assert sum(1 for u in starts if t <= u < t + 60.0) <= 10, f"window at call {i}"


def test_the_shared_pacer_is_one_object_per_provider_address_and_limit():
    a = ai.shared_pacer(settings(llm_requests_per_minute=8))
    b = ai.shared_pacer(settings(llm_requests_per_minute=8))
    c = ai.shared_pacer(settings(llm_requests_per_minute=9))
    assert a is b and a is not c


# ---- waiting out "too many requests" ---------------------------------------------------------------------


def test_a_rate_limited_call_waits_and_then_succeeds_without_using_a_format_retry():
    clock = FakeClock()
    adapter, calls = adapter_for([RateLimited(), RateLimited(), '{"ok": true}'], clock, llm_max_retries=1)
    assert adapter.call("s", "u", SCHEMA, 100) == {"ok": True}
    assert len(calls) == 3
    assert clock.slept == [5.0, 10.0]  # no Retry-After given: 5 s, then 10 s


def test_the_wait_the_provider_asks_for_is_used():
    clock = FakeClock()
    adapter, _ = adapter_for([RateLimited(12.0), '{"ok": true}'], clock)
    adapter.call("s", "u", SCHEMA, 100)
    assert clock.slept == [12.0]


def test_giving_up_after_the_allowed_waits_raises_a_provider_error_with_no_key_in_it():
    clock = FakeClock()
    adapter, calls = adapter_for([RateLimited()] * 5, clock, llm_rate_limit_retries=2)
    with pytest.raises(AIAdapterProviderError, match="too many requests"):
        adapter.call("s", "u", SCHEMA, 100)
    assert len(calls) == 3  # the first try and two retries


def test_zero_rate_limit_retries_means_the_first_429_fails_the_call():
    clock = FakeClock()
    adapter, calls = adapter_for([RateLimited(), '{"ok": true}'], clock, llm_rate_limit_retries=0)
    with pytest.raises(AIAdapterProviderError):
        adapter.call("s", "u", SCHEMA, 100)
    assert len(calls) == 1 and clock.slept == []


def test_a_bad_format_reply_after_a_rate_limit_still_uses_the_format_retries():
    clock = FakeClock()
    adapter, calls = adapter_for([RateLimited(), "not json", '{"ok": true}'], clock, llm_max_retries=1)
    assert adapter.call("s", "u", SCHEMA, 100) == {"ok": True}
    assert len(calls) == 3


def test_other_provider_errors_are_not_retried():
    clock = FakeClock()
    adapter, calls = adapter_for([RuntimeError("boom"), '{"ok": true}'], clock)
    with pytest.raises(AIAdapterProviderError):
        adapter.call("s", "u", SCHEMA, 100)
    assert len(calls) == 1


def test_pacing_spaces_the_calls_an_adapter_makes():
    clock = FakeClock()
    adapter, calls = adapter_for(['{"ok": true}'] * 5, clock, per_minute=2)
    for _ in range(5):
        adapter.call("s", "u", SCHEMA, 100)
    assert len(calls) == 5
    assert sum(clock.slept) >= 120.0  # calls 3 and 5 each had to wait for a window


# ---- the helpers -----------------------------------------------------------------------------------------


def test_backoff_doubles_from_five_seconds_and_stops_at_sixty():
    assert [backoff_delay(None, n) for n in range(1, 7)] == [5.0, 10.0, 20.0, 40.0, 60.0, 60.0]


def test_backoff_follows_retry_after_but_keeps_it_between_one_and_sixty_seconds():
    assert backoff_delay(0.2, 1) == 1.0
    assert backoff_delay(30.0, 1) == 30.0
    assert backoff_delay(900.0, 1) == 60.0


class _Response:
    def __init__(self, headers):
        self.headers = headers


class _Error(Exception):
    def __init__(self, headers):
        self.response = _Response(headers)


def test_retry_after_is_read_from_the_error_response_and_junk_is_ignored():
    assert retry_after_seconds(_Error({"retry-after": "7"})) == 7.0
    assert retry_after_seconds(_Error({"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"})) is None
    assert retry_after_seconds(_Error({})) is None
    assert retry_after_seconds(RuntimeError("no response")) is None
    assert retry_after_seconds(_Error({"retry-after": "-3"})) is None


def test_the_new_settings_have_safe_defaults_and_limits():
    s = Settings(_env_file=None)
    assert s.llm_requests_per_minute == 0 and s.llm_rate_limit_retries == 6
    with pytest.raises(ValueError):
        Settings(_env_file=None, llm_requests_per_minute=-1)
    with pytest.raises(ValueError):
        Settings(_env_file=None, llm_rate_limit_retries=21)
