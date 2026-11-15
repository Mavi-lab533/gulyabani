"""Helpers for ingester tests. No real network: MockTransport and a fake resolver."""

from __future__ import annotations

from collections.abc import Callable

import httpx

from gulyabani.config import Settings
from gulyabani.ingester import SafeHttp

PUBLIC_IP = "8.8.8.8"  # never contacted; MockTransport answers every request


def fake_resolver(overrides: dict[str, list[str]] | None = None) -> Callable[[str], list[str]]:
    """Every host resolves to PUBLIC_IP unless listed in `overrides`."""
    table = overrides or {}

    def resolve(host: str) -> list[str]:
        return table.get(host, [PUBLIC_IP])

    return resolve


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"network_max_retries": 5, "network_timeout_s": 30}
    values.update(overrides)
    return Settings(_env_file=None, **values)


class Recorder:
    """Wraps a handler and remembers every request URL."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.handler = handler
        self.urls: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        return self.handler(request)


def make_http(
    handler: Callable[[httpx.Request], httpx.Response],
    resolver_overrides: dict[str, list[str]] | None = None,
    **settings: object,
) -> tuple[SafeHttp, Recorder, list[float]]:
    recorder = Recorder(handler)
    sleeps: list[float] = []
    http = SafeHttp(
        make_settings(**settings),
        transport=httpx.MockTransport(recorder),
        resolver=fake_resolver(resolver_overrides),
        sleep=sleeps.append,
    )
    return http, recorder, sleeps
