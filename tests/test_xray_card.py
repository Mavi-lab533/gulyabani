"""Tests for the X-Ray Card (tasks 15.1 to 15.3, 15.5, 15.6, 15.8, 15.10 to 15.12). No AI, no network."""

from __future__ import annotations

import json
import re

import pytest

from gulyabani.court.judge import COULD_NOT_BE_CHECKED, NOT_SHOWN_NOTE, UNPROVEN
from gulyabani.models import (
    AgentResponse,
    Coverage,
    DroppedSignal,
    MaliciousListInfo,
    UnreadFile,
    Verdict,
    XRayCard,
)
from gulyabani.xray_card import (
    AI_UNAVAILABLE_NOTICE,
    UNTRUSTED_ADVICE,
    VERDICT_LABELS,
    build_findings,
    card_to_text,
    coverage_lines,
    malicious_list_line,
    render_card,
)
from tests.card_helpers import archive_for
from tests.court_helpers import sig
from tests.judge_helpers import HIGH, LOW, MEDIUM, grimoire_of, coverage_of, ex

SOURCE = "https://raw.githubusercontent.com/open-vsx/publish-extensions/master/extension-control/extensions.json"
NOT_LISTED = MaliciousListInfo("not_listed", SOURCE, "2026-11-16T10:00:00+00:00", 720, False)
A_JS = "extension/src/a.js"
SENTENCE_END = re.compile(r"[.!?](?:\s|$)")


def verdict(kind: str, reasons: list[str] | None = None, citations: list[int] | None = None, **kw) -> Verdict:  # type: ignore[no-untyped-def]
    return Verdict(kind, 0.7 if kind != "unscanned" else 0.0, reasons or [], citations or [], kw.pop("stage", "stage1"), **kw)  # type: ignore[arg-type]


def card(v: Verdict, hunter=None, advocate=None, **kw) -> XRayCard:  # type: ignore[no-untyped-def]
    kw.setdefault("malicious_list", NOT_LISTED)
    # Task 24.1: the card re-verifies quotes against the file text, so the test gives it that text.
    kw.setdefault("archive", archive_for(kw.get("signals", ()), kw.get("bundle")))
    return render_card("acme.tool", "Acme Tool", "1.2.3", v, hunter, advocate, **kw)


RAW_IP = sig("raw_ip", MEDIUM, A_JS, 3, "const host = '203.0.113.5';")
CHILD = sig("child_process", MEDIUM, A_JS, 7, "cp.exec(cmd);")


def sentences(text: str) -> int:
    return len(SENTENCE_END.findall(text))


# --- 15.1 core --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["clean", "suspicious", "malicious", "unscanned"])
def test_each_verdict_label_is_printed_in_plain_english(kind: str) -> None:
    v = verdict(kind)
    text = card(v, signals=[RAW_IP], unscanned_reason="Archive could not be read").to_text()
    assert f"Verdict: {VERDICT_LABELS[kind]}\n" in text
    assert "Name: Acme Tool\n" in text and "Extension: acme.tool\n" in text and "Version: 1.2.3\n" in text


@pytest.mark.parametrize("kind", ["clean", "suspicious", "malicious", "unscanned"])
def test_the_summary_is_one_to_three_sentences(kind: str) -> None:
    c = card(verdict(kind), signals=[RAW_IP, CHILD], unscanned_reason="Archive could not be read")
    assert 1 <= sentences(c.plain_summary) <= 3 and "\n" not in c.plain_summary


def test_everyday_words_come_before_the_technical_term_and_the_line_is_cited() -> None:
    c = card(verdict("suspicious"), signals=[RAW_IP])
    assert c.plain_summary.index("connects straight to a numbered internet address") < c.plain_summary.index("raw IP address")
    assert "extension/src/a.js, line 3" in c.plain_summary
    finding = c.findings[0]
    assert (finding.file_path, finding.start_line, finding.quote) == (A_JS, 3, "const host = '203.0.113.5';")
    line = next(ln for ln in c.to_text().splitlines() if "numbered internet address" in ln and ln.startswith("  1."))
    assert line.index("connects straight") < line.index("raw IP address") and 'extension/src/a.js, line 3: "const host' in line


def test_a_malicious_summary_leads_with_the_strong_wording() -> None:
    assert card(verdict("malicious"), signals=[CHILD]).plain_summary.startswith("This extension shows signs of being malicious.")
    assert card(verdict("suspicious"), signals=[CHILD]).plain_summary.startswith("This extension looks suspicious.")


def test_the_summary_names_at_most_two_kinds_of_behavior() -> None:
    signals = [RAW_IP, CHILD, sig("tunnel_service", MEDIUM, A_JS, 9, "x.ngrok.io")]
    summary = card(verdict("suspicious"), signals=signals).plain_summary
    assert summary.count("(") == 2


def test_findings_from_cited_excerpts_use_their_code_line_as_the_quote() -> None:
    bundle = grimoire_of(
        ex(1, path=A_JS, text="[dense file] physical line 1, columns 5-9\nfetch(evilUrl);\nlet x;", severity=MEDIUM),
        ex(2, path="extension/src/b.js", text="added in this version\ncp.exec(cmd);", severity=HIGH),
    )
    c = card(verdict("suspicious", citations=[1, 2]), bundle=bundle, signals=[RAW_IP])
    # Task 24.1: each quote is one verified line of the file, cited at that line. Excerpt 1's quote is its
    # first code line, which is the whole of line 1, so it has no mark (it was "fetch(evilUrl);…"). Excerpt 2
    # moved to b.js: two different texts cannot both be line 1 of a.js.
    # Group 27b: the uncited RAW_IP Stage 1 signal is listed too, after the two cited excerpts.
    assert [f.quote for f in c.findings] == ["fetch(evilUrl);", "cp.exec(cmd);", "const host = '203.0.113.5';"]
    assert [(f.start_line, f.end_line) for f in c.findings] == [(1, 1), (1, 1), (3, 3)]
    assert [f.excerpt_number for f in c.findings] == [1, 2, None]
    assert (c.findings[2].file_path, c.findings[2].technical) == (A_JS, "raw IP address")
    assert all(f.phrase and f.technical for f in c.findings)


def test_a_cited_metadata_excerpt_is_shown_as_registry_data() -> None:
    from tests.judge_helpers import metadata

    bundle = grimoire_of(metadata(1, "Published by 'a'; the previous version was published by 'b'.", MEDIUM))
    publisher = sig("publisher_change", MEDIUM, None, None, "Published by 'a'; the previous version was published by 'b'.")
    c = card(verdict("suspicious", citations=[1]), bundle=bundle, signals=[publisher])
    f = c.findings[0]
    assert (f.file_path, f.start_line, f.end_line) == ("<metadata>", 0, 0) and "different account" in f.phrase
    assert "at registry data:" in c.to_text()


# --- evidence is required ---------------------------------------------------------------------------------------------


def test_a_signal_without_a_quote_is_not_shown_and_a_note_says_so() -> None:
    c = card(verdict("suspicious"), signals=[RAW_IP, sig("raw_ip", MEDIUM, A_JS, 9, "   ")])
    assert len(c.findings) == 1
    assert any("1 finding(s) were left out because they had no cited evidence" in n for n in c.notes)


def test_a_cited_excerpt_with_no_code_line_or_no_excerpt_is_not_shown() -> None:
    bundle = grimoire_of(ex(1, path=A_JS, text="added in this version\n[dense file] physical line 1, columns 1-2"))
    c = card(verdict("suspicious", citations=[1, 99]), bundle=bundle)
    assert c.findings == [] and any("2 finding(s) were left out" in n for n in c.notes)


def test_failed_check_signals_are_never_findings() -> None:
    failure = sig("scan_error", LOW, None, None, "The identity check could not be completed.", could_not_be_checked=True)
    assert card(verdict("suspicious"), signals=[failure, RAW_IP]).findings[0].technical == "raw IP address"


def test_every_shown_finding_has_a_place_and_a_quote() -> None:
    c = card(verdict("malicious"), signals=[RAW_IP, CHILD, sig("possession", HIGH, None, None, "New in this version: starts other programs.")])
    for f in c.findings:
        assert f.quote.strip() and (f.file_path == "<metadata>" or (f.start_line >= 1 and f.end_line >= f.start_line))


def test_a_clean_card_shows_only_red_flag_findings_and_an_unscanned_card_none() -> None:
    # Group 27b: the old name stays, the rule changed. Every real Stage 1 signal is listed under every verdict
    # word, so an AI answer cannot hide a deterministic check. Old assertions: only ["AI safe claim"] for a
    # clean card, and [] for an unscanned card.
    claim = sig("ai_safe_claim", MEDIUM, A_JS, 2, "this extension is safe")
    clean = card(verdict("clean"), signals=[RAW_IP, claim])
    assert [f.technical for f in clean.findings] == ["AI safe claim", "raw IP address"]
    unscanned = card(verdict("unscanned"), signals=[RAW_IP, claim])
    assert [f.technical for f in unscanned.findings] == ["AI safe claim", "raw IP address"]


def test_at_most_ten_findings_are_printed_and_the_json_keeps_all() -> None:
    signals = [sig("raw_ip", MEDIUM, A_JS, n, f"host{n}") for n in range(1, 13)]
    c = card(verdict("suspicious"), signals=signals)
    assert len(c.findings) == 12 and any("2 more finding(s)" in n for n in c.notes)
    assert sum(1 for ln in c.to_text().splitlines() if re.match(r"  \d+\. ", ln)) == 10
    assert len(json.loads(c.to_json())["findings"]) == 12


def test_unproven_claims_are_listed_apart_from_findings() -> None:
    v = verdict("suspicious", reasons=[UNPROVEN + "Hunter said malicious with no quoted evidence. Claim: bad."])
    c = card(v, signals=[RAW_IP])
    assert c.unproven_claims == ["Hunter said malicious with no quoted evidence. Claim: bad."]
    text = c.to_text()
    assert "Unproven claims (dropped, not counted as findings):" in text
    assert all("Hunter said" not in f.quote for f in c.findings)


def test_build_findings_for_an_unscanned_verdict_is_empty() -> None:
    # Task 24.1: build_findings also returns how many quotes could not be re-verified.
    # Group 27b: the old name stays, the rule changed. An unscanned verdict next to Stage 1 signals still lists
    # them (old assertion: ([], 0, 0) for [RAW_IP]). Without the archive the quote cannot be re-verified, so it is
    # counted; with it the signal is shown. With no signals at all the list is empty.
    assert build_findings(verdict("unscanned"), None, []) == ([], 0, 0)
    assert build_findings(verdict("unscanned"), None, [RAW_IP]) == ([], 0, 1)
    found, left_out, unverified = build_findings(verdict("unscanned"), None, [RAW_IP], archive_for([RAW_IP], None))
    assert [f.technical for f in found] == ["raw IP address"] and (left_out, unverified) == (0, 0)


def test_a_cut_quote_always_ends_with_an_ellipsis() -> None:
    long_line = "x" * 300
    multi = sig("raw_ip", MEDIUM, A_JS, 4, "first line\nsecond line")
    short = sig("raw_ip", MEDIUM, A_JS, 5, "whole line")
    exact = sig("raw_ip", MEDIUM, A_JS, 6, "y" * 160)
    c = card(verdict("suspicious"), signals=[sig("raw_ip", MEDIUM, A_JS, 3, long_line), multi, short, exact])
    quotes = {f.start_line: f.quote for f in c.findings}
    assert quotes[3] == "x" * 159 + "\u2026" and len(quotes[3]) == 160
    # Task 24.1: a quote is one verified line of the file. Line 4 of the file is exactly "first line", so
    # the quote is that whole line and carries no mark (it was "first line…" when the evidence was quoted).
    assert quotes[4] == "first line" and quotes[5] == "whole line" and quotes[6] == "y" * 160


def test_a_cut_excerpt_quote_is_marked_too() -> None:
    bundle = grimoire_of(ex(1, path=A_JS, text="z" * 400 + "\nsecond", severity=MEDIUM))
    quote = card(verdict("suspicious", citations=[1]), bundle=bundle).findings[0].quote
    assert quote.endswith("\u2026") and len(quote) == 160


# --- 15.2 unscanned ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reason", ["Archive too large to scan (over 50 MB)", "Archive could not be read", "No readable source files found"]
)
def test_unscanned_cards_say_why_and_advise_distrust(reason: str) -> None:
    c = card(verdict("unscanned", reasons=[reason]), unscanned_reason=reason)
    assert reason in c.plain_summary and UNTRUSTED_ADVICE in c.plain_summary
    assert c.verdict.verdict == "unscanned" and c.what_to_do is None and c.findings == []
    assert "Evidence coverage" not in c.to_text() and "Files not read" not in c.to_text()
    assert not any(word in c.plain_summary.lower() for word in ("clean", "malicious"))


def test_a_judge_unscanned_verdict_explains_itself_from_its_first_reason() -> None:
    v = verdict("unscanned", reasons=[COULD_NOT_BE_CHECKED + "the reviewers did not back their answer with a quote."])
    c = card(v)
    assert "the reviewers did not back their answer with a quote" in c.plain_summary and UNTRUSTED_ADVICE in c.plain_summary


# --- 15.3 what to do -----------------------------------------------------------------------------------------------------


def test_what_to_do_per_verdict() -> None:
    assert "Do not install this extension" in card(verdict("malicious"), signals=[CHILD]).what_to_do  # type: ignore[operator]
    assert "Proceed with caution and review the flagged lines" in card(verdict("suspicious"), signals=[CHILD]).what_to_do  # type: ignore[operator]
    assert card(verdict("clean")).what_to_do is None and card(verdict("unscanned")).what_to_do is None


# --- 15.5 debate, AI-unavailable notice, Stage 1 note -------------------------------------------------------------------------


def test_the_debate_summary_names_both_roles_and_shows_backed_arguments() -> None:
    bundle = grimoire_of(ex(1, path=A_JS, text="cp.exec(cmd); // run it", severity=HIGH))
    hunter = AgentResponse("malicious", 0.9, ["It runs `cp.exec(cmd)` on input."], [1])
    advocate = AgentResponse("clean", 0.5, ["It is probably fine."], [1])
    c = card(verdict("malicious", stage="stage2", citations=[1]), hunter, advocate, bundle=bundle)
    assert c.debate_summary is not None
    assert "Hunter argued the extension is malicious: It runs `cp.exec(cmd)` on input." in c.debate_summary
    assert "Devil's Advocate argued the extension is clean, but gave no argument backed by a quote" in c.debate_summary
    assert "Debate summary: Hunter argued" in c.to_text()


def test_the_debate_is_absent_for_stage_one_cards() -> None:
    c = card(verdict("suspicious"), signals=[CHILD])
    assert c.debate_summary is None and "Debate summary" not in c.to_text()


def test_without_a_bundle_every_argument_is_unproven() -> None:
    hunter = AgentResponse("malicious", 0.9, ["It runs `cp.exec(cmd)`."], [1])
    assert "(unproven)" in card(verdict("suspicious"), hunter).debate_summary  # type: ignore[operator]


def test_ai_unavailable_notice_and_the_stage_one_note() -> None:
    c = card(verdict("suspicious", stage1_signals_note="Stage 1 signals reviewed and judged benign by AI agents."),
             ai_unavailable=True, signals=[CHILD])
    text = c.to_text()
    assert c.ai_unavailable and f"Notice: {AI_UNAVAILABLE_NOTICE}\n" in text
    assert AI_UNAVAILABLE_NOTICE == "AI unavailable \u2014 Stage 1 only"
    assert "Note: Stage 1 signals reviewed and judged benign by AI agents.\n" in text
    assert "Notice:" not in card(verdict("suspicious"), signals=[CHILD]).to_text()


# --- skipped checks and the malicious list ---------------------------------------------------------------------------------------


def test_a_clean_verdict_with_a_skipped_check_is_shown_as_could_not_be_checked() -> None:
    c = card(verdict("clean"), skipped_checks=["Evil Twin check skipped: no network client was given."])
    assert c.verdict.verdict == "unscanned" and c.verdict.confidence == 0.0
    assert "Verdict: Could not be checked (unscanned)" in c.to_text() and "Verdict: Clean" not in c.to_text()
    assert "Evil Twin check skipped: no network client was given." in c.skipped_checks
    assert "Could not be checked:\n  - Evil Twin check skipped" in c.to_text()
    assert c.what_to_do is None and UNTRUSTED_ADVICE in c.plain_summary


STALE = MaliciousListInfo("not_listed", SOURCE, "t", 7200, True)
STALE_LINE = "Open VSX malicious list: the malicious list copy is out of date."


def test_a_not_listed_answer_from_an_out_of_date_copy_is_could_not_be_checked() -> None:
    c = card(verdict("clean"), malicious_list=STALE)
    assert c.verdict.verdict == "unscanned" and c.verdict.confidence == 0.0
    assert c.skipped_checks == [STALE_LINE]
    assert "the malicious list copy is out of date" in c.plain_summary and UNTRUSTED_ADVICE in c.plain_summary
    text = c.to_text()
    assert "Verdict: Could not be checked (unscanned)" in text and "Verdict: Clean" not in text
    assert f"  - {STALE_LINE}" in text and "the copy is out of date" in text  # the list line and the reason
    assert c.what_to_do is None and c.findings == []


def test_a_fresh_copy_is_still_clean() -> None:
    fresh = MaliciousListInfo("not_listed", SOURCE, "t", 7200, False)
    assert card(verdict("clean"), malicious_list=fresh).verdict.verdict == "clean"


def test_a_match_found_in_an_old_copy_still_counts() -> None:
    old_match = MaliciousListInfo("listed", SOURCE, "t", 7200, True, entry="acme.tool")
    c = card(verdict("malicious", ["Open VSX malicious list entry"]), malicious_list=old_match)
    assert c.verdict.verdict == "malicious" and c.skipped_checks == []
    assert 'on the Open VSX malicious list (entry "acme.tool")' in c.to_text()


def test_an_out_of_date_copy_beside_real_findings_is_listed_and_does_not_change_the_verdict() -> None:
    c = card(verdict("suspicious"), signals=[CHILD], malicious_list=STALE)
    assert c.verdict.verdict == "suspicious" and c.skipped_checks == [STALE_LINE]


def test_skipped_checks_are_listed_on_non_clean_cards_too() -> None:
    c = card(verdict("suspicious"), signals=[CHILD], skipped_checks=["Name collision check skipped."])
    assert c.verdict.verdict == "suspicious" and c.skipped_checks == ["Name collision check skipped."]
    m = card(verdict("malicious"), signals=[CHILD], skipped_checks=["x"])
    assert m.verdict.verdict == "malicious" and m.skipped_checks == ["x"]


def test_skipped_check_lines_of_the_verdict_are_carried_over_without_the_prefix() -> None:
    v = verdict("suspicious", reasons=[COULD_NOT_BE_CHECKED + "AI review: the AI did not answer in time.",
                                       COULD_NOT_BE_CHECKED + "file extension/x.node (binary file)"])
    c = card(v, signals=[CHILD])
    assert c.skipped_checks == ["AI review: the AI did not answer in time."]  # unread files have their own line


def test_all_checks_failed_is_could_not_be_checked() -> None:
    failures = [sig("scan_error", LOW, None, None, f"The check {i} could not be completed.", could_not_be_checked=True) for i in range(5)]
    from gulyabani.court.judge import judge
    from tests.court_helpers import SETTINGS

    v = judge(grimoire_of(), None, None, failures, hard_proof=False, settings=SETTINGS)
    c = card(v, signals=failures)
    assert c.verdict.verdict == "unscanned" and c.findings == []
    assert len(c.skipped_checks) == 5 and "Verdict: Could not be checked (unscanned)" in c.to_text()


def test_malicious_list_line_shows_result_source_and_age() -> None:
    line = malicious_list_line(NOT_LISTED)
    assert line == f"Malicious list: not on the Open VSX malicious list (copy saved 12 minutes ago; source {SOURCE})"
    listed = MaliciousListInfo("listed", SOURCE, "t", 3 * 3600, True, entry="acme.tool")
    assert malicious_list_line(listed) == (
        'Malicious list: on the Open VSX malicious list (entry "acme.tool") '
        f"(copy saved 3 hours ago; the copy is out of date; source {SOURCE})"
    )
    assert "saved just now" in malicious_list_line(MaliciousListInfo("not_listed", SOURCE, "t", 5))
    assert "saved 1 day ago" in malicious_list_line(MaliciousListInfo("not_listed", SOURCE, "t", 90_000))
    assert "age unknown" in malicious_list_line(MaliciousListInfo("not_listed", SOURCE, "t", None))


def test_a_malicious_list_that_was_not_checked_is_could_not_be_checked_and_blocks_clean() -> None:
    info = MaliciousListInfo("not_checked", SOURCE, None, None, note="no cached copy and fetch failed")
    c = card(verdict("clean"), malicious_list=info)
    assert c.verdict.verdict == "unscanned"
    assert c.skipped_checks == ["Open VSX malicious list: no cached copy and fetch failed"]
    assert "Malicious list: could not be checked (no cached copy and fetch failed)" in c.to_text()


def test_a_missing_malicious_list_result_means_the_check_was_not_run() -> None:
    c = render_card("acme.tool", "Acme", "1.0.0", verdict("clean"))
    assert c.verdict.verdict == "unscanned" and c.malicious_list is None
    assert "Malicious list: could not be checked (the check was not run)" in c.to_text()
    assert c.skipped_checks == ["Open VSX malicious list: the check was not run."]


def test_a_listed_extension_is_malicious_on_the_card_with_hard_proof_citations() -> None:
    text = 'Open VSX malicious list entry: "acme.tool" (matches all versions, checked 1.2.3)'
    from tests.judge_helpers import metadata

    bundle = grimoire_of(metadata(1, text))
    hard = sig("malicious_list_match", HIGH, None, None, text)
    info = MaliciousListInfo("listed", SOURCE, "t", 60, entry="acme.tool")
    c = card(verdict("malicious", [text], [1]), bundle=bundle, signals=[hard], malicious_list=info)
    assert c.verdict.verdict == "malicious" and c.findings[0].quote == text
    assert 'on the Open VSX malicious list (entry "acme.tool")' in c.to_text()


# --- 15.6 JSON ---------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["clean", "suspicious", "malicious", "unscanned"])
def test_round_trip_for_each_verdict(kind: str) -> None:
    original = card(verdict(kind, citations=[1]), signals=[RAW_IP], unscanned_reason="Archive could not be read")
    again = XRayCard.from_json(original.to_json())
    assert again == original and again.to_text() == original.to_text()


def test_the_json_is_a_structured_object() -> None:
    data = json.loads(card(verdict("suspicious"), signals=[RAW_IP]).to_json())
    assert {"extension_id", "display_name", "version", "verdict", "plain_summary", "what_to_do", "findings",
            "skipped_checks", "malicious_list", "unproven_claims", "debate_summary", "ai_unavailable"} <= set(data)
    assert data["verdict"]["verdict"] == "suspicious" and data["malicious_list"]["status"] == "not_listed"


def test_a_card_without_the_new_optional_parts_still_loads() -> None:
    minimal = {
        "extension_id": "a.b", "display_name": "A", "version": "1", "plain_summary": "s", "what_to_do": None,
        "debate_summary": None,
        "verdict": {"verdict": "clean", "confidence": 1.0, "reasons": [], "citations": [], "stage": "stage1"},
    }
    loaded = XRayCard.from_json(json.dumps(minimal))
    assert loaded.findings == [] and loaded.malicious_list is None and loaded.verdict.coverage is None


# --- 15.8 text ----------------------------------------------------------------------------------------------------------------------


def test_every_labelled_line_is_present_one_field_per_line() -> None:
    bundle = grimoire_of(ex(1, path=A_JS, text="cp.exec(cmd);", severity=HIGH))
    hunter = AgentResponse("malicious", 0.9, ["It runs `cp.exec(cmd)`."], [1])
    c = card(verdict("malicious", stage="stage2", citations=[1], coverage=coverage_of()), hunter, None, bundle=bundle,
             signals=[CHILD], skipped_checks=["Name collision check skipped."], ai_unavailable=True)
    lines = c.to_text().splitlines()
    for label in ("Name: ", "Extension: ", "Version: ", "Verdict: ", "Summary: ", "Evidence coverage: ", "Files not read: ",
                  "Malicious list: ", "Findings (each with its evidence):", "Could not be checked:", "Notice: ",
                  "What to do: ", "Debate summary: "):
        assert sum(1 for ln in lines if ln.startswith(label)) == 1, label
    assert c.to_text().endswith("\n") and "\n\n" not in c.to_text()


def test_the_debate_section_is_omitted_when_absent() -> None:
    assert "Debate summary:" not in card(verdict("clean")).to_text()


def test_the_text_is_what_card_to_text_returns() -> None:
    c = card(verdict("clean"))
    assert c.to_text() == card_to_text(c)


# --- 15.10 coverage lines -----------------------------------------------------------------------------------------------------


def cov(total: int, shown: int, unread: list[UnreadFile] | None = None, stage1_only: bool = False) -> Coverage:
    return Coverage(100, total, shown, [], unread or [], stage1_only)


@pytest.mark.parametrize(("total", "shown"), [(0, 0), (12, 3), (7, 7), (5, 0)])
def test_coverage_line_x_of_y(total: int, shown: int) -> None:
    assert coverage_lines(cov(total, shown))[0] == f"Evidence coverage: {shown} of {total} sensitive lines shown"


def test_stage_one_only_prints_not_applicable_and_not_y() -> None:
    lines = coverage_lines(cov(12, 0, stage1_only=True))
    assert lines[0] == "Evidence coverage: not applicable (Stage 1 only)" and "12" not in lines[0]


def test_unread_files_are_sorted_shortened_and_given_plain_reasons() -> None:
    long_path = "extension/" + "d" * 80 + ".js"
    unread = [
        UnreadFile("extension/z.node", "binary", False),
        UnreadFile(long_path, "too_large", True),
        UnreadFile("extension/a.js", "undecodable", False),
    ]
    line = coverage_lines(cov(1, 1, unread))[1]
    short = "extension/" + "d" * 49 + "\u2026"
    assert len(short) == 60
    assert line == (
        "Files not read: extension/a.js (could not be decoded); "
        f"{short} (too large to read); extension/z.node (binary file)"
    )


def test_no_unread_files_prints_none() -> None:
    assert coverage_lines(cov(3, 3))[1] == "Files not read: none"


def test_no_coverage_object_prints_neither_line() -> None:
    assert coverage_lines(None) == []
    text = card(verdict("suspicious"), signals=[CHILD]).to_text()
    assert "Evidence coverage" not in text and "Files not read" not in text


def test_the_coverage_lines_come_right_after_the_summary() -> None:
    lines = card(verdict("clean", coverage=cov(4, 2))).to_text().splitlines()
    assert lines[4].startswith("Summary: ") and lines[5].startswith("Evidence coverage: ") and lines[6].startswith("Files not read: ")


# --- 15.11 coverage in the JSON ------------------------------------------------------------------------------------------------------


def test_a_no_ai_card_text_omits_y_but_the_json_keeps_it() -> None:
    c = card(verdict("clean", coverage=cov(12, 0, stage1_only=True)))
    assert "of 12" not in c.to_text() and "12" not in c.to_text().split("Evidence coverage:")[1].splitlines()[0]
    data = json.loads(c.to_json())["verdict"]["coverage"]
    assert data["sensitive_lines_total"] == 12 and data["stage1_only"] is True
    assert XRayCard.from_json(c.to_json()).verdict.coverage == c.verdict.coverage


def test_round_trip_with_and_without_coverage() -> None:
    with_cov = card(verdict("suspicious", coverage=Coverage(9, 8, 3, [DroppedSignal("raw_ip", "medium", A_JS, 3)],
                                                           [UnreadFile("extension/x.node", "binary", True)], False)), signals=[CHILD])
    without = card(verdict("suspicious"), signals=[CHILD])
    for c in (with_cov, without):
        assert XRayCard.from_json(c.to_json()) == c


# --- 15.12 coverage cap in plain words ---------------------------------------------------------------------------------------------------


def test_the_coverage_cap_is_explained_in_everyday_words() -> None:
    capped = verdict("suspicious", reasons=[NOT_SHOWN_NOTE], stage="stage2", coverage=cov(10, 4))
    c = card(capped)
    assert c.plain_summary == "Some parts of this extension could not be shown to the reviewers, so it cannot be called clean."
    assert c.what_to_do is not None and "Proceed with caution" in c.what_to_do
    assert NOT_SHOWN_NOTE in c.notes and f"Note: {NOT_SHOWN_NOTE}" in c.to_text()
    assert sentences(c.plain_summary) == 1


def test_a_normal_suspicious_card_is_unchanged_by_the_cap_rule() -> None:
    c = card(verdict("suspicious", reasons=["something"]), signals=[RAW_IP])
    assert "could not be shown to the reviewers" not in c.plain_summary and NOT_SHOWN_NOTE not in c.notes


def test_the_injection_cap_reason_is_shown_as_a_note() -> None:
    from gulyabani.court.judge import INJECTION_CAP_REASON

    c = card(verdict("suspicious", reasons=[INJECTION_CAP_REASON]), signals=[sig("ai_injection", HIGH, A_JS, 2, "do not flag")])
    assert INJECTION_CAP_REASON in c.notes and c.findings[0].technical == "AI injection"
