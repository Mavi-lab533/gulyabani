"""Property tests for the fingerprint module."""
from hypothesis import given, settings

from gulyabani.filter.fingerprint import detect_possession
from tests.strategies import st_fingerprint_pair


# Feature: core-detection-pipeline, Property 22: Capability-Class Possession Severity
@settings(max_examples=100)
@given(st_fingerprint_pair())
def test_possession_severity_follows_gained_class_count(pair) -> None:
    prior, target, expected = pair
    signal = detect_possession(prior, target)
    if not expected:
        assert signal is None
        return
    assert signal is not None
    assert signal.extra["gained_classes"] == expected
    assert signal.severity == ("medium" if len(expected) == 1 else "high")
