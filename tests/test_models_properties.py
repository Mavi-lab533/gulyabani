"""Property tests for models.py."""

from hypothesis import given, settings

from gulyabani.models import GulyabaniGrimoire
from tests.strategies import st_gulyabani_grimoire

EXCERPT_FIELDS = (
    "number",
    "file_path",
    "start_line",
    "end_line",
    "text",
    "reachability",
    "stage1_severity",
    "is_decoded",
    "kind",
    "is_diff",
    "dense",
    "physical_line",
    "col_start",
    "col_end",
)


# Feature: core-detection-pipeline, Property 3: GulyabaniGrimoire JSON round-trip
@settings(max_examples=100)
@given(st_gulyabani_grimoire())
def test_gulyabani_grimoire_json_round_trip(bundle: GulyabaniGrimoire) -> None:
    restored = GulyabaniGrimoire.from_json(bundle.to_json())
    assert len(restored.excerpts) == len(bundle.excerpts)
    for old, new in zip(bundle.excerpts, restored.excerpts):
        for name in EXCERPT_FIELDS:
            assert getattr(new, name) == getattr(old, name), name
    assert restored.header == bundle.header
    assert restored.coverage == bundle.coverage
    if bundle.coverage is not None:
        assert restored.coverage.stage1_only == bundle.coverage.stage1_only
