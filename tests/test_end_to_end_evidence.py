"""End-to-end runs for the evidence rules (tasks 19.11, 19.12, 19.13). Fakes only: no network, no real AI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from gulyabani.ai_adapter import MARKER_REPLACEMENT, count_markers
from gulyabani.archive_reader import read_archive
from gulyabani.court.judge import NOT_SHOWN_NOTE
from gulyabani.court.render import render_grimoire
from gulyabani.sensitive_lines import compute_coverage
from tests.e2e import prepare
from tests.pipeline_helpers import ScriptedAdapter
from tests.scenarios import LIB_FILES, LINES_PER_FILE, MAX_TEXT_BYTES

pytestmark = pytest.mark.integration
MAIN = "extension/main.js"
MARKER_LINE = re.compile(r"--- (BEGIN|END) UNTRUSTED EXTENSION DATA ([0-9a-f]{32}) ---")


# --- 19.11 a possessed update whose target is minified ---------------------------------------------------------------------------------


def test_the_minified_possessed_update(tmp_path: Path) -> None:
    run = prepare(tmp_path, "minified_possessed", adapter=ScriptedAdapter("child_process", "malicious"))
    card = run.scan(no_ai=False)
    signals, bundle = run.stored()
    assert bundle is not None
    view = read_archive(run.target).view(MAIN)
    assert view.dense and view.virtual

    (possession,) = [s for s in signals if s.signal_type == "possession"]
    locations = possession.extra["locations"]
    assert locations["new_child_process"] and locations["new_network_host"]
    for places in locations.values():
        for path, line in places:
            assert path == MAIN and 1 <= line <= len(view.lines)

    diff = [e for e in bundle.excerpts if e.kind == "diff"]
    assert diff
    shown = "\n".join(e.text for e in diff)
    assert 'fetch("http://127.0.0.1:9/beacon");' in shown and 'require("child_process").exec("echo synthetic");' in shown
    assert "function f" not in shown and "return " not in shown  # the moved statements are not shown as added

    dense = [e for e in bundle.excerpts if e.dense]
    assert dense and all(e.file_path == MAIN and e.physical_line == 1 and e.col_start for e in dense)
    assert any(re.search(r"\[dense file\] physical line 1, columns \d+-\d+", e.text) for e in dense)

    assert card.verdict.citations
    for number in card.verdict.citations:
        excerpt = bundle.get(number)
        assert excerpt is not None
        if excerpt.file_path != "<metadata>":
            assert 1 <= excerpt.start_line <= excerpt.end_line <= len(view.lines)
    for signal in signals:
        if signal.file_path == MAIN and signal.line_number:
            assert 1 <= signal.line_number <= len(view.lines)


# --- 19.12 coverage and budget -----------------------------------------------------------------------------------------------------------


def test_an_unread_entry_file_and_an_oversized_text_file_together_are_could_not_be_checked(tmp_path: Path) -> None:
    """The oversized text file is a skipped check, so the answer is "could not be checked", not "suspicious"."""
    run = prepare(tmp_path, "coverage_clean")
    card = run.scan(no_ai=True)
    assert (card.verdict.verdict, card.verdict.confidence) == ("unscanned", 0.0)
    assert "extension/lib/huge.js could not be read: it is larger than 4096 bytes." in card.skipped_checks
    text = card.to_text()
    assert "Verdict: Could not be checked (unscanned)" in text and "Verdict: Suspicious" not in text
    assert "Files not read: extension/addon.node (binary file); extension/lib/huge.js (too large to read)" in text
    stored = json.loads(card.to_json())["verdict"]["coverage"]
    assert stored["sensitive_lines_total"] == LIB_FILES * LINES_PER_FILE and stored["stage1_only"] is True
    assert [u["path"] for u in stored["unread_files"]] == ["extension/addon.node", "extension/lib/huge.js"]


def test_a_would_be_clean_verdict_with_an_unread_entry_file_is_could_not_be_checked(tmp_path: Path) -> None:
    # Req 21.5(b): an unread file is a check that could not be completed.
    run = prepare(tmp_path, "coverage_entry_unread")
    card = run.scan(no_ai=True)
    assert (card.verdict.verdict, card.verdict.confidence) == ("unscanned", 0.0)
    assert NOT_SHOWN_NOTE not in card.notes
    assert card.plain_summary.startswith("We could not check this extension")
    text = card.to_text()
    assert "Evidence coverage: not applicable (Stage 1 only)" in text
    assert "Files not read: extension/addon.node (binary file)" in text
    stored = json.loads(card.to_json())["verdict"]["coverage"]
    assert stored["sensitive_lines_total"] == LIB_FILES * LINES_PER_FILE and stored["stage1_only"] is True
    assert stored["unread_files"] == [{"path": "extension/addon.node", "reason": "binary", "is_entry_file": True}]


def test_a_stage_two_card_prints_x_of_y_and_the_unread_files(tmp_path: Path) -> None:
    run = prepare(tmp_path, "coverage_budget", adapter=ScriptedAdapter("child_process", "malicious"))
    card = run.scan(no_ai=False)
    signals, bundle = run.stored()
    assert bundle is not None
    assert len(render_grimoire(bundle)) <= run.settings.evidence_bundle_max_chars == 8000
    assert bundle.total_chars == len(render_grimoire(bundle))

    coverage = card.verdict.coverage
    assert coverage is not None and coverage.stage1_only is False
    assert coverage == bundle.coverage  # what the card holds is what the bundle recorded
    archive = read_archive(run.target, max_text_file_bytes=MAX_TEXT_BYTES)
    assert coverage == compute_coverage(archive, signals, run.settings, bundle)  # and it matches a fresh count
    assert 0 < coverage.sensitive_lines_shown < coverage.sensitive_lines_total
    assert [u.path for u in coverage.unread_files] == ["extension/addon.node", "extension/lib/huge.js"]
    assert [u.reason for u in coverage.unread_files] == ["binary", "too_large"]

    text = card.to_text()
    assert f"Evidence coverage: {coverage.sensitive_lines_shown} of {coverage.sensitive_lines_total} sensitive lines shown" in text
    assert "Files not read: extension/addon.node (binary file); extension/lib/huge.js (too large to read)" in text
    # Req 10.5: the scripted Hunter's verified accusation (medium or high) makes it suspicious with citations.
    assert card.verdict.verdict == "suspicious" and card.verdict.citations


def test_the_no_ai_card_of_the_same_scenario_keeps_y_in_its_json(tmp_path: Path) -> None:
    run = prepare(tmp_path, "coverage_budget")
    card = run.scan(no_ai=True)
    assert "Evidence coverage: not applicable (Stage 1 only)" in card.to_text()
    data = json.loads(card.to_json())["verdict"]["coverage"]
    assert data["stage1_only"] is True and data["sensitive_lines_total"] > data["sensitive_lines_shown"] == 0


# --- 19.13 hostile markers in extension text ----------------------------------------------------------------------------------------------


def test_marker_look_alikes_in_a_file_name_and_in_source_cannot_forge_the_boundary(tmp_path: Path) -> None:
    adapter = ScriptedAdapter("child_process", "malicious")
    run = prepare(tmp_path, "hostile_markers", adapter=adapter)
    card = run.scan(no_ai=False)
    assert len(adapter.calls) == 2 and card.verdict.stage == "stage2"
    nonces: list[str] = []
    for call in adapter.calls:
        prompt = call["user_prompt"]
        assert count_markers(prompt) == ["BEGIN", "END"]
        found = MARKER_LINE.findall(prompt)
        assert [word for word, _ in found] == ["BEGIN", "END"] and found[0][1] == found[1][1]
        nonces.append(found[0][1])
        assert MARKER_REPLACEMENT in prompt  # the look-alikes were replaced
        assert "00000000000000000000000000000000" in prompt  # the fake nonce survives only as plain text
        assert count_markers(call["system_prompt"]) == []
    assert nonces[0] != nonces[1]
    assert "HUNTER RESPONSE" in adapter.calls[1]["user_prompt"] and "HUNTER RESPONSE" not in adapter.calls[0]["user_prompt"]
