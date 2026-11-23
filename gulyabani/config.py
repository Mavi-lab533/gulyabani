"""Settings read from environment variables, plus secret redaction for logs.

With the defaults below, `gulyabani scan <id> --no-ai` needs no configuration.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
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
