"""Regression tests for the Kiro CLI audit findings fixed on 2026-11-30 (docs/kiro-cli-audit.md, triage)."""

from __future__ import annotations

import json

import pytest

from gulyabani.court.judge import _code_text
from gulyabani.court.windows import DENSE_LABEL, DIFF_NOTE
from gulyabani.filter.campaign_memory import EVIDENCE_MAX_CHARS, _signal
from gulyabani.malicious_list import parse_malicious_list
from gulyabani.ingester import IngestError


def test_empty_malicious_list_is_not_a_valid_copy() -> None:
    with pytest.raises(IngestError):
        parse_malicious_list(json.dumps({"malicious": []}).encode())
    with pytest.raises(IngestError):
        parse_malicious_list(json.dumps({"malicious": ["  ", ""]}).encode())


def test_a_normal_malicious_list_still_parses() -> None:
    assert parse_malicious_list(json.dumps({"malicious": ["a.b", " c.d "]}).encode()) == ["a.b", "c.d"]


def test_labels_added_by_the_bundle_builder_are_not_code() -> None:
    text = DIFF_NOTE + "\n" + DENSE_LABEL.format(line=3, start=1, end=40) + "\nrequire('child_process').exec(cmd)"
    code = _code_text(text)
    assert "added in this version" not in code
    assert "[dense file]" not in code
    assert "child_process" in code


def test_campaign_evidence_cut_is_marked() -> None:
    long_value = "x" * (EVIDENCE_MAX_CHARS + 50)
    signal = _signal("a.js", 1, long_value, "endpoint", "campaign")
    assert len(signal.evidence_text) <= EVIDENCE_MAX_CHARS
    assert signal.evidence_text.endswith("…")
