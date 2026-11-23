"""A10 (fixed in task 21.5): `config.redact_secrets` and `scrub.scrub` use the same rule.

Documented rule (gulyabani/scrub.py docstring, gulyabani/cli.py docstring,
docs/what-it-does-not-cover.md): values shorter than 8 characters are not masked, so common
short words are never blanked out of evidence. Both functions now read MIN_SECRET_CHARS from
gulyabani/config.py.
"""

from __future__ import annotations

import pytest

from gulyabani import config, scrub as scrub_module
from gulyabani.config import REDACTED, Settings, redact_secrets
from gulyabani.scrub import scrub

SETTINGS = Settings(_env_file=None)


@pytest.mark.parametrize("value", ["x", "abcdefg"])
def test_redact_secrets_ignores_values_shorter_than_eight_characters(value: str) -> None:
    text = f"plain {value} text"
    environ = {"MY_TOKEN": value}
    assert scrub(text, SETTINGS, environ) == text  # documented rule
    assert redact_secrets(text, SETTINGS, environ) == scrub(text, SETTINGS, environ)


@pytest.mark.parametrize("value", ["abcdefgh", "a-much-longer-fake-secret"])
def test_values_of_eight_or_more_characters_are_masked_by_both(value: str) -> None:
    text = f"plain {value} text"
    environ = {"MY_TOKEN": value}
    assert redact_secrets(text, SETTINGS, environ) == scrub(text, SETTINGS, environ) == f"plain {REDACTED} text"


def test_a_short_api_key_is_not_masked_either() -> None:
    settings = Settings(_env_file=None, llm_api_key="short")
    assert redact_secrets("a short word", settings, {}) == scrub("a short word", settings, {}) == "a short word"


def test_both_modules_share_one_minimum_and_one_replacement() -> None:
    assert scrub_module.MIN_SECRET_CHARS is config.MIN_SECRET_CHARS == 8
    assert scrub_module.REDACTED is config.REDACTED
