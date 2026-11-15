"""Property tests for archive_reader.py."""

from hypothesis import given, settings

from gulyabani.archive_reader import read_archive
from tests.strategies import st_vsix_bytes


def _as_bytes(content: str | bytes) -> bytes:
    return content.encode("utf-8") if isinstance(content, str) else content


# Feature: core-detection-pipeline, Property 5: Archive reading idempotence
@settings(max_examples=100)
@given(st_vsix_bytes())
def test_reading_the_same_archive_twice_is_identical(raw: bytes) -> None:
    first, second = read_archive(raw), read_archive(raw)
    assert list(first.entries) == list(second.entries)
    for path in first.entries:
        assert _as_bytes(first.entries[path].content) == _as_bytes(second.entries[path].content)
        assert type(first.entries[path].content) is type(second.entries[path].content)
    assert first == second
