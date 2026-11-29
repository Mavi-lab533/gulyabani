"""Settings read from environment variables, plus secret redaction for logs.

With the defaults below, `gulyabani scan <id> --no-ai` needs no configuration.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationInfo, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from gulyabani.constants import HEADER_MAX_CHARS

SECRET_NAME_PARTS = ("KEY", "TOKEN", "SECRET", "PASSWORD")
REDACTED = "[REDACTED]"
# Secret values shorter than this are never masked, by `redact_secrets` here and by `scrub.scrub`.
MIN_SECRET_CHARS = 8


class Settings(BaseSettings):
    # Optional with documented defaults
    openvsx_api_url: str = "https://open-vsx.org/api"
    marketplace_api_url: str = "https://marketplace.visualstudio.com/_apis/public/gallery"
    database_path: str = str(Path.home() / ".gulyabani" / "gulyabani.db")

    # Needed only for Stage 2. Checked when Stage 2 starts, not at startup.
    llm_provider: str = ""
    llm_api_key: SecretStr = SecretStr("")
    llm_model: str = ""
    # Group 28a: an OpenAI-compatible server at another address (LLM_PROVIDER=openai only). Empty means
    # the OpenAI default. Checked when the settings are loaded (no DNS lookup, no network).
    llm_base_url: str = ""
    # Group 28a: ask the "openai" provider for JSON mode (`response_format`). Some compatible servers
    # reject it; when off, the reply is still parsed and checked against the schema as before.
    llm_json_mode: bool = True

    # Verdict thresholds (tuned on training data later)
    malicious_threshold: float = 3.0
    suspicious_threshold: float = 1.0

    max_archive_size_mb: int = 50
    network_timeout_s: int = 30
    network_max_retries: int = 5
    fingerprint_divergence_threshold: float = 0.25
    evidence_bundle_max_chars: int = 8000
    excerpt_max_chars: int = 800
    name_similarity_threshold: float = 0.85
    popular_extensions_max: int = 1000
    min_blob_decoded_bytes: int = 512
    malicious_list_max_age_s: int = 3600
    llm_max_tokens: int = Field(default=1024, ge=1, le=32768)
    llm_timeout_s: int = Field(default=60, ge=1, le=300)
    llm_max_retries: int = Field(default=3, ge=1, le=10)
    # Rate limits: calls per minute we allow ourselves (0 = no pacing), and how many times a provider
    # answer of "too many requests" is waited out before the call is given up.
    llm_requests_per_minute: int = Field(default=0, ge=0, le=600)
    llm_rate_limit_retries: int = Field(default=6, ge=0, le=20)
    ai_response_max_chars: int = Field(default=300, ge=1, le=10000)
    hunter_max_reasons: int = 5
    hunter_max_citations: int = 10
    # Text entries larger than this stay as bytes, are not scanned, and are
    # reported as unread with reason "too_large" (Req 21.4).
    max_text_file_bytes: int = Field(default=5_242_880, ge=1)
    # Archives whose files add up to more than this once unpacked are not read
    # and are reported as too large to scan ("zip bomb" guard).
    max_unpacked_size_mb: int = Field(default=500, ge=1)

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("evidence_bundle_max_chars")
    @classmethod
    def _bundle_fits_header(cls, value: int) -> int:
        # The header reserves HEADER_MAX_CHARS, so a smaller limit could never be met.
        if value < HEADER_MAX_CHARS:
            raise ValueError(
                f"EVIDENCE_BUNDLE_MAX_CHARS must be at least {HEADER_MAX_CHARS} "
                f"(the reserved header size), but it is {value}."
            )
        return value

    @field_validator("llm_base_url")
    @classmethod
    def _base_url_is_allowed(cls, value: str, info: ValidationInfo) -> str:
        url = value.strip()
        if not url:
            return ""
        provider = str(info.data.get("llm_provider", "")).strip().lower()
        if provider != "openai":
            raise ValueError("LLM_BASE_URL can only be used with LLM_PROVIDER=openai. Remove it or set LLM_PROVIDER=openai.")
        check_llm_base_url(url)
        return url


def check_llm_base_url(url: str) -> None:
    """Refuse a base URL that is not https or that points at a local or private address (Group 28a).

    Pure text check: no DNS lookup and no network. A public-looking name that resolves to a private
    address is not caught here. The messages never repeat the URL, because it could hold a secret.
    """
    try:
        parts = urlsplit(url)
        parts.port  # raises ValueError for a port that is not a number
    except ValueError:
        raise ValueError("LLM_BASE_URL is not a valid URL.") from None
    if parts.scheme.lower() != "https":
        raise ValueError("LLM_BASE_URL must start with https://.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("LLM_BASE_URL must not contain a user name or password. Put the key in LLM_API_KEY.")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise ValueError("LLM_BASE_URL has no host name.")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError("LLM_BASE_URL must not point at this computer or a local network name.")
    _check_ip_literal(host)


def _check_ip_literal(host: str) -> None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if all(c in "0123456789." for c in host) or host.startswith("0x"):
            raise ValueError("LLM_BASE_URL has a host that is not a valid name or address.") from None
        return
    mapped = getattr(address, "ipv4_mapped", None)
    for candidate in (address, mapped):
        if candidate is not None and (
            candidate.is_private or candidate.is_loopback or candidate.is_link_local or candidate.is_unspecified
        ):
            raise ValueError("LLM_BASE_URL must not point at a private, loopback or link-local address.")


def _secret_values(settings: Settings, environ: Mapping[str, str]) -> list[str]:
    values = [settings.llm_api_key.get_secret_value()]
    for name, value in environ.items():
        if any(part in name.upper() for part in SECRET_NAME_PARTS):
            values.append(value)
    # Same rule as gulyabani/scrub.py (audit A10): a value shorter than MIN_SECRET_CHARS is not masked,
    # because masking it would also blank out ordinary words in evidence and messages.
    # Longest first, so a secret that contains another is masked whole.
    return sorted({v for v in values if len(v) >= MIN_SECRET_CHARS}, key=len, reverse=True)


def redact_secrets(
    text: str, settings: Settings, environ: Mapping[str, str] | None = None
) -> str:
    """Replace the API key and any secret-looking env var value with [REDACTED]."""
    env = os.environ if environ is None else environ
    for value in _secret_values(settings, env):
        text = text.replace(value, REDACTED)
    return text


class RedactingFilter(logging.Filter):
    """Logging filter that masks secrets in every record before it is written."""

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_secrets(record.getMessage(), self.settings)
        record.args = None
        return True
