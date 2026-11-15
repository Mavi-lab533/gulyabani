"""Property tests for version_diff.py."""
from hypothesis import given, settings

from gulyabani.version_diff import compute_added_lines
from tests.strategies import st_archive_pair


# Feature: core-detection-pipeline, Property 26: Unchanged and Moved Lines Are Not Added
@settings(max_examples=100)
@given(st_archive_pair())
def test_unchanged_and_moved_lines_are_not_added(pair) -> None:
    original, variant = pair
    assert compute_added_lines(original, original) == []
    assert compute_added_lines(variant, original) == []
    assert compute_added_lines(original, variant) == []
