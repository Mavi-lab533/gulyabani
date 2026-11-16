"""Tests for `POST /scan` (tasks 18.1 and 18.2). The pipeline is a stub; no network, no real AI."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from gulyabani import api
from gulyabani.config import Settings
from gulyabani.ingester import IngestError
from gulyabani.models import MaliciousListInfo, Verdict, XRayCard
from gulyabani.pipeline import (
    ChecksumMismatch,
    ConfigError,
    DatabaseFailure,
    ExtensionNotFound,
    MigrationFailure,
    NetworkProblem,
    PipelineError,
    VersionProblem,
)
from gulyabani.xray_card import render_card
from tests.court_helpers import sig

KEY = "sk-fake-secret-value-12345"
NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)


def make_card(summary: str | None = None) -> XRayCard:
    card = render_card(
        "acme.tool", "Tool", "1.2.3", Verdict("suspicious", 0.7, [], [], "stage1"),
        signals=[sig("raw_ip", "medium", "extension/a.js", 3, "const h = '203.0.113.5';")], malicious_list=NOT_LISTED,
    )
    if summary is not None:
        card.plain_summary = summary
    return card


class Stub:
    def __init__(self, result: XRayCard | Exception | None = None) -> None:
        self.result = result if result is not None else make_card()
        self.calls: list[tuple[Any, ...]] = []

    def __call__(self, extension_id: str, version: str | None, no_ai: bool, settings: Settings) -> XRayCard:
        self.calls.append((extension_id, version, no_ai))
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(api, "load_settings", lambda: Settings(_env_file=None))
    for name in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    return TestClient(api.app)


def use(monkeypatch: pytest.MonkeyPatch, stub: Stub) -> Stub:
    monkeypatch.setattr(api, "run_scan", stub)
    return stub


# --- 18.1 / 18.2 success -----------------------------------------------------------------------------------------


def test_success_returns_the_card_json_exactly(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    card = make_card()
    use(monkeypatch, Stub(card))
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == 200 and response.headers["content-type"] == "application/json"
    assert response.text == card.to_json() and XRayCard.from_json(response.text) == card


def test_defaults_and_options_are_passed_through(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    stub = use(monkeypatch, Stub())
    client.post("/scan", json={"extension_id": "acme.tool"})
    client.post("/scan", json={"extension_id": "acme.tool", "version": "2.0.1-beta.1", "no_ai": True})
    client.post("/scan", json={"extension_id": "acme.tool", "version": None, "no_ai": False})
    assert stub.calls == [("acme.tool", None, False), ("acme.tool", "2.0.1-beta.1", True), ("acme.tool", None, False)]


def test_a_verdict_of_malicious_is_still_http_200(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    card = render_card("acme.tool", "Tool", "1", Verdict("malicious", 1.0, [], [], "stage1"), malicious_list=NOT_LISTED)
    use(monkeypatch, Stub(card))
    assert client.post("/scan", json={"extension_id": "acme.tool"}).status_code == 200


# --- validation: 422 ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["nodot", "a.b.c", "a." + "x" * 129, "a b.c", "a.b/c", "../x.y", "", "a.b\n", "a.b;rm"])
def test_an_invalid_id_is_422_with_a_plain_message_and_no_scan(client: TestClient, monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    stub = use(monkeypatch, Stub())
    response = client.post("/scan", json={"extension_id": bad})
    assert response.status_code == 422 and stub.calls == []
    message = response.json()["error"]
    assert message.startswith("The request is not valid.") and "extension_id" in message and "<namespace>.<name>" in message
    assert "Traceback" not in message and "Value error" not in message


@pytest.mark.parametrize("bad", ["1.2", "v1.2.3", "latest", "01.2.3"])
def test_an_invalid_version_is_422(client: TestClient, monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    stub = use(monkeypatch, Stub())
    response = client.post("/scan", json={"extension_id": "acme.tool", "version": bad})
    assert response.status_code == 422 and stub.calls == [] and "semver" in response.json()["error"]


@pytest.mark.parametrize(
    "body",
    [{}, {"version": "1.0.0"}, {"extension_id": 5}, {"extension_id": "a.b", "no_ai": "maybe"},
     {"extension_id": "a.b", "extra": 1}, ["a.b"]],
)
def test_a_malformed_body_is_422(client: TestClient, monkeypatch: pytest.MonkeyPatch, body: Any) -> None:
    stub = use(monkeypatch, Stub())
    response = client.post("/scan", json=body)
    assert response.status_code == 422 and stub.calls == [] and set(response.json()) == {"error"}


def test_a_body_that_is_not_json_is_422(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, Stub())
    response = client.post("/scan", content=b"not json", headers={"content-type": "application/json"})
    assert response.status_code == 422 and "error" in response.json()


def test_the_value_that_was_sent_is_not_echoed(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, Stub())
    response = client.post("/scan", json={"extension_id": f"leak-{KEY}", "no_ai": KEY})
    assert response.status_code == 422 and KEY not in response.text


def test_only_post_is_allowed(client: TestClient) -> None:
    assert client.get("/scan").status_code == 405


# --- errors --------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (ExtensionNotFound("Extension acme.tool was not found on Open VSX. Check the spelling of the extension ID (namespace.name)."), 404),
        (VersionProblem("Version 9.9.9 is not published for this extension. Use --version with a published version such as 1.2.3."), 404),
        (ConfigError("LLM_PROVIDER is not set. Set it to use the AI review, or run with --no-ai."), 400),
        (ChecksumMismatch("Archive hash mismatch: expected a, got b. Nothing was analyzed. Try again later."), 502),
        (NetworkProblem("Could not get the extension from Open VSX: HTTP 503. Check your internet connection and try again."), 502),
        (DatabaseFailure("Could not open or create the database file at x: boom."), 500),
        (MigrationFailure("Migration 002_coverage.py failed and was rolled back: boom The scan was not run."), 500),
        (PipelineError("The scan failed."), 500),
    ],
)
def test_each_pipeline_error_is_a_plain_json_error_with_a_fitting_status(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, error: PipelineError, status: int
) -> None:
    use(monkeypatch, Stub(error))
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == status and response.json() == {"error": str(error)}
    assert "Traceback" not in response.text


def test_an_unknown_extension_gives_a_readable_error(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from gulyabani.pipeline import map_exception
    from gulyabani.ingester import ExtensionNotFoundError

    use(monkeypatch, Stub(map_exception(ExtensionNotFoundError("Extension acme.tool was not found on Open VSX."))))
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == 404 and "was not found on Open VSX" in response.json()["error"]


def test_a_low_level_error_is_mapped(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, Stub(IngestError("Request failed with HTTP 500.", 500)))
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == 502 and "Could not get the extension from Open VSX" in response.json()["error"]


def test_an_unexpected_error_shows_only_its_type(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    use(monkeypatch, Stub(RuntimeError(f"boom with {KEY}")))
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == 500
    assert response.json() == {"error": "The scan failed unexpectedly (RuntimeError)."} and KEY not in response.text


# --- no secrets in responses ---------------------------------------------------------------------------------------------------


def test_a_secret_in_an_error_message_is_masked(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEY", KEY)
    use(monkeypatch, Stub(NetworkProblem(f"The provider answered 401 for key {KEY}.")))
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert KEY not in response.text and "[REDACTED]" in response.json()["error"]


def test_a_secret_in_the_card_is_masked(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEY", KEY)
    monkeypatch.setattr(api, "load_settings", lambda: Settings(_env_file=None))
    use(monkeypatch, Stub(make_card(summary=f"Leaked {KEY} here.")))
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == 200 and KEY not in response.text and "[REDACTED]" in response.text
    assert XRayCard.from_json(response.text).plain_summary == "Leaked [REDACTED] here."


def test_a_bad_setting_is_reported_without_its_value(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api, "load_settings", lambda: Settings(_env_file=None, llm_max_tokens=0))  # raises
    use(monkeypatch, Stub())
    response = client.post("/scan", json={"extension_id": "acme.tool"})
    assert response.status_code == 500 and "LLM_MAX_TOKENS" in response.json()["error"]
