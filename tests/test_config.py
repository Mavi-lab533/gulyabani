"""Unit tests for config.py."""

import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from gulyabani.config import REDACTED, RedactingFilter, Settings, redact_secrets

ENV_EXAMPLE = Path(__file__).resolve().parent.parent / ".env.example"
FAKE_KEY = "sk-fake-test-key-123456"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove any real Gulyabani variables so tests see only what they set."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)


def load(**overrides: object) -> Settings:
    return Settings(_env_file=None, **overrides)


def test_defaults_load_with_no_environment() -> None:
    s = load()
    assert s.openvsx_api_url == "https://open-vsx.org/api"
    assert s.database_path.endswith("gulyabani.db")
    assert s.llm_provider == "" and s.llm_model == ""
    assert s.llm_api_key.get_secret_value() == ""
    assert s.malicious_threshold == 3.0 and s.suspicious_threshold == 1.0
    assert s.evidence_bundle_max_chars == 8000 and s.excerpt_max_chars == 800
    assert s.llm_max_tokens == 1024 and s.llm_timeout_s == 60
    assert s.llm_max_retries == 3 and s.ai_response_max_chars == 300


def test_environment_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_MAX_TOKENS", "2048")
    monkeypatch.setenv("LLM_API_KEY", FAKE_KEY)
    monkeypatch.setenv("NETWORK_TIMEOUT_S", "7")
    s = load()
    assert s.llm_max_tokens == 2048
    assert s.network_timeout_s == 7
    assert s.llm_api_key.get_secret_value() == FAKE_KEY
    assert FAKE_KEY not in repr(s)


@pytest.mark.parametrize(
    ("name", "bad"),
    [
        ("llm_max_tokens", 0),
        ("llm_max_tokens", 32769),
        ("llm_max_retries", 0),
        ("llm_max_retries", 11),
        ("llm_timeout_s", 0),
        ("llm_timeout_s", 301),
        ("ai_response_max_chars", 0),
        ("ai_response_max_chars", 10001),
    ],
)
def test_out_of_range_rejected(name: str, bad: int) -> None:
    with pytest.raises(ValidationError):
        load(**{name: bad})


@pytest.mark.parametrize(
    ("name", "good"),
    [
        ("llm_max_tokens", 1),
        ("llm_max_tokens", 32768),
        ("llm_max_retries", 10),
        ("llm_timeout_s", 300),
        ("ai_response_max_chars", 10000),
    ],
)
def test_range_edges_accepted(name: str, good: int) -> None:
    assert getattr(load(**{name: good}), name) == good


def test_max_text_file_bytes_default_and_override(monkeypatch: pytest.MonkeyPatch) -> None:
    assert load().max_text_file_bytes == 5_242_880
    monkeypatch.setenv("MAX_TEXT_FILE_BYTES", "1024")
    assert load().max_text_file_bytes == 1024


def test_max_text_file_bytes_zero_rejected() -> None:
    with pytest.raises(ValidationError):
        load(max_text_file_bytes=0)
    assert load(max_text_file_bytes=1).max_text_file_bytes == 1


def test_max_unpacked_size_default_override_and_minimum(monkeypatch: pytest.MonkeyPatch) -> None:
    assert load().max_unpacked_size_mb == 500
    monkeypatch.setenv("MAX_UNPACKED_SIZE_MB", "100")
    assert load().max_unpacked_size_mb == 100
    with pytest.raises(ValidationError):
        load(max_unpacked_size_mb=0)


def test_bundle_limit_below_header_rejected_with_plain_message() -> None:
    with pytest.raises(ValidationError) as info:
        load(evidence_bundle_max_chars=1199)
    assert "EVIDENCE_BUNDLE_MAX_CHARS must be at least 1200" in str(info.value)


@pytest.mark.parametrize("good", [1200, 8000])
def test_bundle_limit_at_or_above_header_accepted(good: int) -> None:
    assert load(evidence_bundle_max_chars=good).evidence_bundle_max_chars == good


def test_bundle_limit_default_is_8000() -> None:
    assert load().evidence_bundle_max_chars == 8000


def test_env_example_lists_every_setting() -> None:
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    for name in Settings.model_fields:
        assert f"{name.upper()}=" in text, name


def test_env_example_has_no_real_key_value() -> None:
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        if line.startswith("LLM_API_KEY="):
            assert line.strip() == "LLM_API_KEY="


def test_redact_api_key_from_text() -> None:
    s = load(llm_api_key=FAKE_KEY)
    out = redact_secrets(f"calling with key {FAKE_KEY} now", s, environ={})
    assert FAKE_KEY not in out
    assert REDACTED in out


def test_redact_secret_named_env_values() -> None:
    s = load()
    env = {"GITHUB_TOKEN": "ghp_faketoken", "my_password": "hunter2x", "HOME": "/home/u"}
    out = redact_secrets("a ghp_faketoken b hunter2x c /home/u", s, environ=env)
    assert "ghp_faketoken" not in out
    assert "hunter2x" not in out
    assert "/home/u" in out


def test_logging_filter_masks_key(caplog: pytest.LogCaptureFixture) -> None:
    s = load(llm_api_key=FAKE_KEY)
    logger = logging.getLogger("gulyabani.test_redaction")
    redacting = RedactingFilter(s)
    logger.addFilter(redacting)
    try:
        with caplog.at_level(logging.INFO, logger=logger.name):
            logger.info("key is %s", FAKE_KEY)
    finally:
        logger.removeFilter(redacting)
    assert FAKE_KEY not in caplog.text
    assert REDACTED in caplog.text
