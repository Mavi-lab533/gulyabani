"""A10: `config.redact_secrets` and `scrub.scrub` disagree on short secret values.

Documented rule (gulyabani/scrub.py docstring and MIN_SECRET_CHARS, gulyabani/cli.py docstring,
docs/what-it-does-not-cover.md line 195): values shorter than 8 characters are not masked.
`config._secret_values` (gulyabani/config.py:74) keeps every non-empty value, so
`redact_secrets` masks even a 1-character value.
"""

from __future__ import annotations

import pytest

from gulyabani.config import Settings, redact_secrets
from gulyabani.scrub import scrub

SETTINGS = Settings(_env_file=None)


@pytest.mark.xfail(strict=True, reason="A10: claim not yet fixed")
@pytest.mark.parametrize("value", ["x", "abcdefg"])
def test_redact_secrets_ignores_values_shorter_than_eight_characters(value: str) -> None:
    text = f"plain {value} text"
    environ = {"MY_TOKEN": value}
    assert scrub(text, SETTINGS, environ) == text  # documented rule
    assert redact_secrets(text, SETTINGS, environ) == scrub(text, SETTINGS, environ)
