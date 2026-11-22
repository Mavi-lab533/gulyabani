"""Property tests for the X-Ray Card (tasks 15.4, 15.7, 15.11). No AI, no network."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.models import MaliciousListInfo, XRayCard
from gulyabani.xray_card import render_card
from tests.strategies import (
    st_judge_grimoire,
    st_malicious_list_info,
    st_signal_list,
    st_verdict,
    st_xray_card,
)

NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 60)


# Feature: core-detection-pipeline, Property 17: What-To-Do present for non-clean verdicts.
# For malicious or suspicious verdicts, what_to_do is not None and not empty.
@settings(max_examples=100, deadline=None)
@given(
    v=st_verdict(kinds=("malicious", "suspicious")),
    skipped=st.lists(st.text(min_size=1, max_size=30), max_size=2),
    info=st.one_of(st.none(), st_malicious_list_info()),
    signals=st_signal_list(),
)
def test_what_to_do_is_present_for_malicious_and_suspicious(v, skipped, info, signals) -> None:  # type: ignore[no-untyped-def]
    card = render_card("a.b", "A", "1.0.0", v, signals=signals, skipped_checks=skipped, malicious_list=info)
    assert card.what_to_do is not None and card.what_to_do.strip() != ""


# Feature: core-detection-pipeline, Property 16: X-Ray Card JSON round-trip. Serializing a card to
# JSON and deserializing it gives a structurally identical card, including the coverage object
# (with sensitive_lines_total and stage1_only) and the malicious-list result.
@settings(max_examples=100, deadline=None)
@given(card=st_xray_card())
def test_card_json_round_trip(card: XRayCard) -> None:
    again = XRayCard.from_json(card.to_json())
    assert again == card
    assert again.to_json() == card.to_json()
    if card.verdict.coverage is not None:
        assert again.verdict.coverage == card.verdict.coverage
        assert again.verdict.coverage.sensitive_lines_total == card.verdict.coverage.sensitive_lines_total


# Rendered cards also survive the round trip, and their text is the same before and after.
@settings(max_examples=100, deadline=None)
@given(v=st_verdict(), signals=st_signal_list(), info=st.one_of(st.none(), st_malicious_list_info()))
def test_rendered_card_round_trip(v, signals, info) -> None:  # type: ignore[no-untyped-def]
    card = render_card("a.b", "A", "1.0.0", v, signals=signals, malicious_list=info)
    again = XRayCard.from_json(card.to_json())
    assert again == card and again.to_text() == card.to_text()


# Core principle: a card never says "clean" when a check was skipped or the malicious-list check
# did not give a result. Such a card says "could not be checked".
@settings(max_examples=100, deadline=None)
@given(
    v=st_verdict(kinds=("clean",)),
    skipped=st.lists(st.text(min_size=1, max_size=30), max_size=2),
    info=st.one_of(st.none(), st_malicious_list_info()),
)
def test_a_card_is_never_clean_when_a_check_did_not_run(v, skipped, info) -> None:  # type: ignore[no-untyped-def]
    card = render_card("a.b", "A", "1.0.0", v, skipped_checks=skipped, malicious_list=info)
    out_of_date = info is not None and info.status == "not_listed" and info.stale
    did_not_run = bool(skipped) or info is None or info.status == "not_checked" or out_of_date
    if did_not_run:
        assert card.verdict.verdict == "unscanned"
        assert "Verdict: Clean" not in card.to_text() and card.skipped_checks
    else:
        assert card.verdict.verdict == "clean"


# Every finding on a card carries evidence: a quote, and a place (file and line, or registry data).
@settings(max_examples=100, deadline=None)
@given(bundle=st_judge_grimoire(), v=st_verdict(kinds=("malicious", "suspicious", "clean")), signals=st_signal_list())
def test_every_finding_has_a_quote_and_a_place(bundle, v, signals) -> None:  # type: ignore[no-untyped-def]
    card = render_card("a.b", "A", "1.0.0", v, bundle=bundle, signals=signals, malicious_list=NOT_LISTED)
    for f in card.findings:
        assert f.quote.strip()
        if f.file_path == "<metadata>":
            assert (f.start_line, f.end_line) == (0, 0)
        else:
            assert 1 <= f.start_line <= f.end_line or f.start_line == f.end_line >= 1
    text = card.to_text()
    assert "\n\n" not in text and text.endswith("\n")
