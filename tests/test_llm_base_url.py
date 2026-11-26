"""Group 28a: optional LLM_BASE_URL and LLM_JSON_MODE for the "openai" provider.

A fake `openai` module stands in for the client library: no real client is built and nothing touches the
network. Every URL here is a made-up name; nothing is looked up.
"""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from gulyabani import cli
from gulyabani.ai_adapter import (
    OPENAI_DEFAULT_BASE_URL,
    AIAdapter,
    AIAdapterProviderError,
    ProviderRequest,
    _openai_provider,
    openai_base_url,
)
from gulyabani.config import Settings, check_llm_base_url
from tests.helpers.replay_adapter import AGENT_SCHEMA

KEY = "sk-test-not-a-real-key-28a-0001"
GOOD_URL = "https://llm.example.com/v1"
REPLY = '{"verdict": "clean", "confidence": 0.5, "reasons": ["x"], "citations": []}'
# The real "openai" wrapper, used only together with the `fake_openai` fixture below (conftest blocks the
# default provider table, so this is passed explicitly).
WITH_FAKE_MODULE = {"openai": _openai_provider}


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)


def settings(**changes: Any) -> Settings:
    values: dict[str, Any] = {"llm_provider": "openai", "llm_model": "test-model", "llm_api_key": KEY}
    return Settings(_env_file=None, **{**values, **changes})


class FakeOpenAI:
    """Records how the client was built and what it was asked. Never contacts anything."""

    built: list[dict[str, Any]] = []
    asked: list[dict[str, Any]] = []
    fail_with: BaseException | None = None

    def __init__(self, **kwargs: Any) -> None:
        FakeOpenAI.built.append(kwargs)
        self.chat = types.SimpleNamespace(completions=types.SimpleNamespace(create=self._create))

    def _create(self, **kwargs: Any) -> Any:
        FakeOpenAI.asked.append(kwargs)
        if FakeOpenAI.fail_with is not None:
            raise FakeOpenAI.fail_with
        message = types.SimpleNamespace(content=REPLY)
        return types.SimpleNamespace(choices=[types.SimpleNamespace(message=message)])


@pytest.fixture
def fake_openai(monkeypatch: pytest.MonkeyPatch) -> type[FakeOpenAI]:
    module = types.ModuleType("openai")
    module.OpenAI = FakeOpenAI  # type: ignore[attr-defined]
    module.APITimeoutError = type("APITimeoutError", (Exception,), {})  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "openai", module)
    FakeOpenAI.built, FakeOpenAI.asked, FakeOpenAI.fail_with = [], [], None
    return FakeOpenAI


def ask(config: Settings) -> str:
    request = ProviderRequest("test-model", "system", "user", 100, 5)
    return _openai_provider(config)(request)


# --- base URL --------------------------------------------------------------------------------------------------


def test_the_default_base_url_is_passed_explicitly(fake_openai: type[FakeOpenAI]) -> None:
    assert ask(settings()) == REPLY
    assert fake_openai.built[0]["base_url"] == OPENAI_DEFAULT_BASE_URL == "https://api.openai.com/v1"
    assert fake_openai.built[0]["max_retries"] == 0 and fake_openai.built[0]["timeout"] == 5


def test_a_configured_base_url_is_passed(fake_openai: type[FakeOpenAI]) -> None:
    ask(settings(llm_base_url=GOOD_URL))
    assert fake_openai.built[0]["base_url"] == GOOD_URL


def test_openai_base_url_from_the_environment_is_not_used(
    fake_openai: type[FakeOpenAI], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_BASE_URL", "https://other.example.com/v1")
    ask(settings())
    assert fake_openai.built[0]["base_url"] == OPENAI_DEFAULT_BASE_URL


def test_the_setting_is_read_from_llm_base_url_and_trimmed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_BASE_URL", f"  {GOOD_URL}  ")
    loaded = Settings(_env_file=None)
    assert loaded.llm_base_url == GOOD_URL and openai_base_url(loaded) == GOOD_URL


def test_defaults_are_empty_base_url_and_json_mode_on() -> None:
    loaded = Settings(_env_file=None)
    assert loaded.llm_base_url == "" and loaded.llm_json_mode is True


# --- the URL check ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("url", [
    "https://api.example.com/v1", "https://api.example.com:8443/v1", "https://8.8.8.8/v1",
    "https://[2606:4700::1111]/v1",
])
def test_public_https_urls_are_accepted(url: str) -> None:
    check_llm_base_url(url)
    assert settings(llm_base_url=url).llm_base_url == url


@pytest.mark.parametrize(("url", "words"), [
    ("http://api.example.com/v1", "must start with https://"),
    ("ftp://api.example.com/v1", "must start with https://"),
    ("api.example.com/v1", "must start with https://"),
    ("https://user:pass@api.example.com/v1", "user name or password"),
    ("https://user@api.example.com/v1", "user name or password"),
    ("https://localhost/v1", "this computer or a local network name"),
    ("https://LOCALHOST:8000/v1", "this computer or a local network name"),
    ("https://printer.local/v1", "this computer or a local network name"),
    ("https://llm.corp.internal/v1", "this computer or a local network name"),
    ("https://127.0.0.1/v1", "private, loopback or link-local"),
    ("https://10.1.2.3/v1", "private, loopback or link-local"),
    ("https://192.168.0.5/v1", "private, loopback or link-local"),
    ("https://172.16.0.1/v1", "private, loopback or link-local"),
    ("https://169.254.169.254/latest", "private, loopback or link-local"),
    ("https://[::1]/v1", "private, loopback or link-local"),
    ("https://[fe80::1]/v1", "private, loopback or link-local"),
    ("https://[::ffff:127.0.0.1]/v1", "private, loopback or link-local"),
    ("https://0.0.0.0/v1", "private, loopback or link-local"),
    ("https://2130706433/v1", "not a valid name or address"),
    ("https:///v1", "no host name"),
    ("https://api.example.com:notaport/v1", "not a valid URL"),
])
def test_unsafe_urls_are_refused_with_a_plain_message(url: str, words: str) -> None:
    with pytest.raises(ValueError, match=words):
        check_llm_base_url(url)
    with pytest.raises(ValidationError) as info:
        settings(llm_base_url=url)
    assert words in str(info.value)


@pytest.mark.parametrize("provider", ["anthropic", "fake", ""])
def test_a_base_url_with_another_provider_is_refused(provider: str) -> None:
    with pytest.raises(ValidationError) as info:
        settings(llm_provider=provider, llm_base_url=GOOD_URL)
    assert "LLM_BASE_URL can only be used with LLM_PROVIDER=openai" in str(info.value)


def test_another_provider_without_a_base_url_is_fine() -> None:
    assert settings(llm_provider="anthropic").llm_base_url == ""


def test_the_provider_name_is_matched_ignoring_case() -> None:
    assert settings(llm_provider="OpenAI", llm_base_url=GOOD_URL).llm_base_url == GOOD_URL


# --- JSON mode --------------------------------------------------------------------------------------------------


def test_json_mode_on_sends_response_format(fake_openai: type[FakeOpenAI]) -> None:
    ask(settings())
    assert fake_openai.asked[0]["response_format"] == {"type": "json_object"}


def test_json_mode_off_leaves_out_response_format(fake_openai: type[FakeOpenAI]) -> None:
    ask(settings(llm_json_mode=False))
    assert "response_format" not in fake_openai.asked[0]
    assert fake_openai.asked[0]["max_tokens"] == 100 and len(fake_openai.asked[0]["messages"]) == 2


@pytest.mark.parametrize(("text", "value"), [("false", False), ("0", False), ("off", False), ("true", True)])
def test_json_mode_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch, text: str, value: bool) -> None:
    monkeypatch.setenv("LLM_JSON_MODE", text)
    assert Settings(_env_file=None).llm_json_mode is value


def test_json_mode_off_still_checks_the_schema(fake_openai: type[FakeOpenAI]) -> None:
    adapter = AIAdapter(settings(llm_json_mode=False, llm_max_retries=1), providers=WITH_FAKE_MODULE)
    result = adapter.call("s", "u", AGENT_SCHEMA, 100)
    assert result["verdict"] == "clean"
    assert all("response_format" not in asked for asked in fake_openai.asked)


# --- the key never shows ------------------------------------------------------------------------------------------


def test_a_provider_failure_never_shows_the_key(fake_openai: type[FakeOpenAI]) -> None:
    fake_openai.fail_with = RuntimeError(f"server refused key {KEY} at {GOOD_URL}")
    adapter = AIAdapter(settings(llm_base_url=GOOD_URL, llm_max_retries=1), providers=WITH_FAKE_MODULE)
    with pytest.raises(AIAdapterProviderError) as info:
        adapter.call("s", "u", AGENT_SCHEMA, 100)
    assert KEY not in str(info.value)


def test_a_settings_error_never_shows_the_key_or_the_url() -> None:
    url = f"https://user:{KEY}@api.example.com/v1"
    with pytest.raises(ValidationError) as info:
        settings(llm_base_url=url)
    assert KEY not in cli._settings_problem(info.value)
    assert url not in cli._settings_problem(info.value)


# --- the command line -------------------------------------------------------------------------------------------


def never_scan(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("A scan started although the settings were refused.")


def run_cli(monkeypatch: pytest.MonkeyPatch, args: list[str], **env: str) -> Any:
    """Settings from the environment only (never from a .env file), and no scan may start."""
    monkeypatch.setattr(cli, "load_settings", lambda: Settings(_env_file=None))
    monkeypatch.setattr(cli, "run_scan", never_scan)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return CliRunner().invoke(cli.app, args)


@pytest.mark.parametrize("command", ["scan", "scan-contract"])
@pytest.mark.parametrize("url", ["http://api.example.com/v1", f"https://user:{KEY}@api.example.com/v1"])
def test_a_bad_base_url_exits_with_code_2_and_a_plain_message(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, command: str, url: str
) -> None:
    source = tmp_path / "Token.sol"
    source.write_text("pragma solidity ^0.8.0;\ncontract Token {}\n", encoding="utf-8")  # harmless text, never run
    args = ["scan", "acme.tool", "--no-ai"] if command == "scan" else ["scan-contract", str(source), "--no-ai"]
    result = run_cli(monkeypatch, args, LLM_PROVIDER="openai", LLM_API_KEY=KEY, LLM_BASE_URL=url)
    assert result.exit_code == 2
    assert "LLM_BASE_URL" in result.output and "Check your environment or .env file" in result.output
    assert KEY not in result.output and url not in result.output


def test_a_base_url_with_another_provider_exits_with_code_2(monkeypatch: pytest.MonkeyPatch) -> None:
    result = run_cli(monkeypatch, ["scan", "acme.tool", "--no-ai"], LLM_PROVIDER="anthropic", LLM_BASE_URL=GOOD_URL)
    assert result.exit_code == 2
    assert "LLM_BASE_URL can only be used with LLM_PROVIDER=openai" in result.output


def test_other_bad_settings_still_exit_with_code_1(monkeypatch: pytest.MonkeyPatch) -> None:
    result = run_cli(monkeypatch, ["scan", "acme.tool", "--no-ai"], LLM_MAX_TOKENS="0")
    assert result.exit_code == 1 and "LLM_MAX_TOKENS" in result.output


def test_env_example_documents_both_new_settings() -> None:
    text = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    assert "# LLM_BASE_URL=\n" in text and "# LLM_JSON_MODE=true\n" in text
