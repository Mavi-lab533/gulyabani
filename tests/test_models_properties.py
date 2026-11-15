"""Property tests for models.py."""

from hypothesis import given, settings

from gulyabani.models import EvidenceBundle
from tests.strategies import st_evidence_bundle


# Feature: core-detection-pipeline, Property 3: Evidence Bundle JSON round-trip
@settings(max_examples=100)
@given(st_evidence_bundle())
def test_evidence_bundle_json_round_trip(bundle: EvidenceBundle) -> None:
    restored = EvidenceBundle.from_json(bundle.to_json())
    assert len(restored.excerpts) == len(bundle.excerpts)
    for old, new in zip(bundle.excerpts, restored.excerpts):
        assert new.number == old.number
        assert new.file_path == old.file_path
        assert new.start_line == old.start_line
        assert new.end_line == old.end_line
        assert new.text == old.text
        assert new.reachability == old.reachability
        assert new.stage1_severity == old.stage1_severity
        assert new.is_decoded == old.is_decoded
