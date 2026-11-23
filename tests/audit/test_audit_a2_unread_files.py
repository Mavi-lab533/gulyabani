"""Audit A2 (fixed in task 20.3): every unread file counts toward coverage.

Req 21.5(b): any unread file (too_large, undecodable, binary; image and font files are never
unread), whether or not it is an entry file, is a check that could not be completed. A
would-be "clean" verdict becomes "unscanned" ("could not be checked") on the Stage 1 and the
Stage 2 path, and the card lists the file name and the reason.

Code paths: gulyabani/court/judge.py (judge, _apply_coverage_cap), gulyabani/sensitive_lines.py
(compute_coverage) and gulyabani/xray_card.py (build_summary, coverage_lines).

Synthetic, harmless data only: the "binary" files are a few made-up bytes that are never run.
No AI, no network.
"""

from __future__ import annotations

import pytest

from gulyabani.court.judge import COULD_NOT_BE_CHECKED, judge
from gulyabani.models import MaliciousListInfo, UnreadFile
from gulyabani.sensitive_lines import compute_coverage
from gulyabani.xray_card import render_card
from tests.court_helpers import MAIN, SETTINGS, archive_of
from tests.judge_helpers import LOW, agent, coverage_of, ex, grimoire_of

NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)
EXE = "extension/bin/helper.exe"
FAKE_EXE_BYTES = b"MZ\x00\x01harmless test bytes\x00\xff"
REASON_TEXT = {"binary": "binary file", "too_large": "too large to read", "undecodable": "could not be decoded"}


def test_an_unreferenced_binary_in_a_first_version_is_could_not_be_checked() -> None:
    archive = archive_of({MAIN: "const x = 1;\n", EXE: FAKE_EXE_BYTES, "extension/media/icon.png": b"\x89PNG\x00\x01"})
    coverage = compute_coverage(archive, [], SETTINGS)
    assert coverage.unread_files == [UnreadFile(EXE, "binary", False)]  # the image is not listed

    verdict = judge(grimoire_of(), None, None, [], hard_proof=False, settings=SETTINGS, coverage=coverage)
    assert verdict.verdict == "unscanned"
    assert COULD_NOT_BE_CHECKED + f"file {EXE} (binary file)" in verdict.reasons

    text = render_card("acme.tool", "Tool", "1.0.0", verdict, malicious_list=NOT_LISTED).to_text()
    assert "Verdict: Could not be checked" in text
    assert f"Files not read: {EXE} (binary file)" in text
    assert f"{EXE} could not be read (binary file)" in text  # the summary names the file
    assert "Verdict: Clean" not in text


@pytest.mark.parametrize("reason", ["binary", "too_large", "undecodable"])
@pytest.mark.parametrize("is_entry", [True, False])
def test_any_unread_file_blocks_clean_on_the_stage1_path(reason: str, is_entry: bool) -> None:
    coverage = coverage_of(unread=[UnreadFile("extension/lib/file.bin", reason, is_entry)])  # type: ignore[arg-type]
    verdict = judge(grimoire_of(), None, None, [], hard_proof=False, settings=SETTINGS, coverage=coverage)
    assert verdict.verdict == "unscanned"
    assert COULD_NOT_BE_CHECKED + f"file extension/lib/file.bin ({REASON_TEXT[reason]})" in verdict.reasons


@pytest.mark.parametrize("is_entry", [True, False])
def test_any_unread_file_blocks_clean_on_the_stage2_path(is_entry: bool) -> None:
    bundle = grimoire_of(ex(1, severity=LOW, reach="indeterminate"))
    coverage = coverage_of(unread=[UnreadFile("extension/lib/addon.node", "binary", is_entry)])
    verdict = judge(
        bundle, agent("clean", bundle, [1]), agent("clean", bundle, [1]), [],
        hard_proof=False, settings=SETTINGS, coverage=coverage,
    )
    assert verdict.verdict == "unscanned"


def test_images_and_fonts_alone_do_not_block_clean() -> None:
    archive = archive_of({
        MAIN: "const x = 1;\n", "extension/media/icon.png": b"\x89PNG\x00\x01", "extension/fonts/a.woff": b"wOFF\x00\x01",
    })
    coverage = compute_coverage(archive, [], SETTINGS)
    assert coverage.unread_files == []
    verdict = judge(grimoire_of(), None, None, [], hard_proof=False, settings=SETTINGS, coverage=coverage)
    assert verdict.verdict == "clean"
