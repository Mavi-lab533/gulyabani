"""Property tests for models.py."""

from hypothesis import given, settings

from gulyabani.models import EvidenceBundle
from tests.strategies import st_evidence_bundle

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


# Feature: core-detection-pipeline, Property 3: Evidence Bundle JSON round-trip
@settings(max_examples=100)
@given(st_evidence_bundle())
def test_evidence_bundle_json_round_trip(bundle: EvidenceBundle) -> None:
    restored = EvidenceBundle.from_json(bundle.to_json())
    assert len(restored.excerpts) == len(bundle.excerpts)
    for old, new in zip(bundle.excerpts, restored.excerpts):
        for name in EXCERPT_FIELDS:
            assert getattr(new, name) == getattr(old, name), name
    assert restored.header == bundle.header
    assert restored.coverage == bundle.coverage
    if bundle.coverage is not None:
        assert restored.coverage.stage1_only == bundle.coverage.stage1_only
