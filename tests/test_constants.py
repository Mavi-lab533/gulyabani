"""Every fixed constant equals its stated value (Requirements 19-22)."""

import pytest

from gulyabani import constants

EXPECTED = {
    "DENSE_FIRST_LINES": 50,
    "DENSE_LONG_LINE": 1000,
    "DENSE_AVG_LINE": 300,
    "DENSE_WINDOW_LINES": 5,
    "DENSE_LINE_CLIP": 240,
    "MAX_DIFF_EXCERPTS": 3,
    "MAX_LOCATIONS_PER_CLASS": 3,
    "MAX_LOCATIONS_TOTAL": 15,
    "HEADER_MAX_CHARS": 1200,
    "NAME_CLIP": 60,
    "LARGEST_FILES_LISTED": 25,
    "COVERAGE_CAP_CONFIDENCE": 0.5,
    "NONCE_BYTES": 16,
}


@pytest.mark.parametrize(("name", "value"), EXPECTED.items())
def test_constant_value(name: str, value: float) -> None:
    assert getattr(constants, name) == value


def test_ruleset_version_is_11() -> None:
    # Text, because verdicts.ruleset_version is a TEXT column.
    assert constants.RULESET_VERSION == "11"  # raised after the live-window review and the audit triage (docs/ruleset-11-changes.md); "10" after the independent set (docs/ruleset-10-changes.md); "9" first measurement (docs/ruleset-9-changes.md); "8" loopback and `// ` prose lines, "7" yaml-scan fix, "6" Group 28b, "5" Group 27b


def test_nonce_is_at_least_96_bits() -> None:
    assert constants.NONCE_BYTES * 8 >= 96


def test_patterns_module_is_importable() -> None:
    import gulyabani.patterns  # noqa: F401
