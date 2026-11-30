import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import review_pack  # noqa: E402


def row(sample_id, verdict, kind="extension"):
    return {"record": "sample", "kind": kind, "sample_id": sample_id, "verdict": verdict, "path": "samples/x.vsix",
            "file_sha256": "ab" * 32, "timestamp_utc": "2026-12-01T10:00:00Z",
            "findings": [{"rule_id": "raw_ip", "severity": "medium"}]}


def test_only_flagged_extensions_are_picked():
    rows = [{"record": "run"}, row("a", "suspicious"), row("b", "malicious"), row("c", "could_not_be_checked"),
            row("d", "error"), row("e", "findings", kind="contract"), row("f", "clean")]
    assert [r["sample_id"] for r in review_pack.flagged_samples(rows)] == ["a", "b"]


def test_names_are_safe_for_a_file_system():
    assert review_pack.safe_name("live:foo/bar baz@1.0") == "live_foo_bar_baz_1.0"
    assert review_pack.safe_name("///") == "sample"


def test_sheet_holds_the_evidence_the_checklist_and_the_four_outcomes():
    text = review_pack.render_pack(row("live:x", "suspicious"), "CARD TEXT")
    for needle in ("live:x", "suspicious", "raw_ip (medium)", "CARD TEXT", "Never run the extension",
                   "confirmed malicious", "suspicious, not confirmed", "false alarm", "expected behaviour"):
        assert needle in text
