"""Masking of secret values in anything that is printed or returned (Requirement 15.6).

Used by the command line and the API. A value is masked when it is the LLM key or the value of an
environment variable whose name contains KEY, TOKEN, SECRET or PASSWORD.

Known limits (also listed in docs/what-it-does-not-cover.md):
- Values shorter than 8 characters are not masked (a short value would also hide ordinary text).
- A secret kept under another variable name is not known to the scrubber.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

from gulyabani.config import MIN_SECRET_CHARS, REDACTED, SECRET_NAME_PARTS, Settings

__all__ = ["MIN_SECRET_CHARS", "REDACTED", "scrub", "secret_values"]


def secret_values(settings: Settings | None, environ: Mapping[str, str]) -> list[str]:
    """Values to mask: the LLM key and secret-looking environment values, longest first."""
    values = [settings.llm_api_key.get_secret_value()] if settings is not None else []
    values += [v for k, v in environ.items() if any(p in k.upper() for p in SECRET_NAME_PARTS)]
    return sorted({v for v in values if len(v) >= MIN_SECRET_CHARS}, key=len, reverse=True)


def scrub(text: str, settings: Settings | None = None, environ: Mapping[str, str] | None = None) -> str:
    """Replace secret values with [REDACTED]."""
    for value in secret_values(settings, os.environ if environ is None else environ):
        text = text.replace(value, REDACTED)
    return text
