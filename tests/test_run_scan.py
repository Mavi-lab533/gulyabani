"""Tests for the pipeline orchestrator (tasks 16.3, 16.4, 16.6, 16.8, 16.9). Fakes only: no network, no real AI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gulyabani import pipeline, store
from gulyabani.ai_adapter import AIAdapterTimeoutError, BoundaryError
from gulyabani.constants import RULESET_VERSION
from gulyabani.court.judge import NOT_SHOWN_NOTE
from gulyabani.db import MigrationError, open_db, run_migrations
from gulyabani.filter import FilterRunner as RealRunner
from gulyabani.filter import campaign_memory
from gulyabani.ingester import ChecksumMismatchError, ExtensionNotFoundError, InvalidVersionError
from gulyabani.pipeline import (
    ChecksumMismatch,
    ConfigError,
    DatabaseFailure,
    ExtensionNotFound,
    InvalidExtensionId,
    MigrationFailure,
    VersionProblem,
    run_scan,
)
from tests.helpers.replay_adapter import ReplayAdapter
from tests.pipeline_helpers import HARMLESS, RISKY, ScriptedAdapter, llm_settings, make_deps, scan_settings

ID = "acme.tool"
EVIL_URL = {"extension/main.js": 'fetch("http://evil.example.invalid/x");\n'}


def scan(tmp_path: Path, deps, *, no_ai: bool = True, version: str | None = None, settings=None):  # type: ignore[no-untyped-def]
    return run_scan(ID, version, no_ai, settings or scan_settings(tmp_path), deps=deps)


# --- 16.3 Stage 1 flow -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("no_ai", [True, False])
def test_a_benign_archive_is_clean_and_never_touches_the_ai(tmp_path: Path, no_ai: bool) -> None:
    card = scan(tmp_path, make_deps(HARMLESS), no_ai=no_ai)
    assert (card.verdict.verdict, card.verdict.confidence) == ("clean", 1.0)
    assert card.skipped_checks == [] and card.findings == []
    assert card.malicious_list is not None and card.malicious_list.status == "not_listed"
    assert card.malicious_list.source and card.malicious_list.age_seconds is not None


def test_a_medium_signal_gives_suspicious_at_stage_one(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY))
    assert (card.verdict.verdict, card.verdict.confidence, card.verdict.stage) == ("suspicious", 0.7, "stage1")
    assert card.what_to_do and any(f.technical == "child process" for f in card.findings)
    assert all(f.quote and f.start_line >= 1 for f in card.findings)


def test_a_low_only_scan_skips_stage_two_even_with_the_ai_allowed(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(EVIL_URL), no_ai=False)
    assert (card.verdict.verdict, card.verdict.confidence) == ("clean", 1.0)  # a low signal is an observation (ruleset 9)
    assert card.debate_summary is None and card.ai_unavailable is False


def test_hard_proof_from_the_malicious_list_is_malicious_without_the_ai(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY, listed=[ID]), no_ai=False)  # the AI factory would fail the test
    assert (card.verdict.verdict, card.verdict.confidence) == ("malicious", 1.0)
    assert card.malicious_list is not None and card.malicious_list.status == "listed"
    assert card.findings and card.findings[0].file_path == "<metadata>"
    assert "Do not install" in (card.what_to_do or "")


def test_a_campaign_link_is_hard_proof_too(tmp_path: Path) -> None:
    settings = scan_settings(tmp_path)
    conn = open_db(settings.database_path)
    run_migrations(conn)
    campaign_memory.add(conn, "endpoint", "evil.example.invalid", "Test Campaign")
    conn.close()
    card = scan(tmp_path, make_deps(EVIL_URL), no_ai=False, settings=settings)
    assert (card.verdict.verdict, card.verdict.confidence) == ("malicious", 1.0)
    assert any("Test Campaign" in f.quote for f in card.findings)


def test_the_pipeline_refreshes_the_malicious_list_and_shows_its_source_and_age(tmp_path: Path) -> None:
    log: list[str] = []
    card = scan(tmp_path, make_deps(HARMLESS, log=log))
    assert any("extension-control/extensions.json" in url for url in log)
    assert "source https://raw.githubusercontent.com" in card.to_text() and "copy saved" in card.to_text()


@pytest.mark.parametrize(
    ("deps_args", "reason"),
    [
        ({"target": None, "too_large": True}, "Archive too large to scan (over 50 MB)"),
        ({"target": b"this is not a zip file"}, "Archive could not be read"),
        ({"target": {"extension/lib.node": b"\x00\x01"}}, "No readable source files found"),
    ],
)
def test_unreadable_archives_are_unscanned_with_the_reason_and_no_coverage(
    tmp_path: Path, deps_args: dict, reason: str  # type: ignore[type-arg]
) -> None:
    card = scan(tmp_path, make_deps(**deps_args), no_ai=False)
    assert card.verdict.verdict == "unscanned" and card.verdict.coverage is None and card.findings == []
    assert reason in card.plain_summary and "untrusted until a human reviews it" in card.plain_summary
    assert "Evidence coverage" not in card.to_text() and card.what_to_do is None


def test_an_unreadable_archive_on_the_malicious_list_is_still_malicious(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(b"not a zip", listed=[ID]))
    assert (card.verdict.verdict, card.verdict.confidence) == ("malicious", 1.0)


def test_the_ai_is_never_created_with_no_ai_and_no_llm_variables_are_needed(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY), no_ai=True)  # forbidden_adapter would raise if it were created
    assert card.verdict.verdict == "suspicious" and card.debate_summary is None


# --- skipped checks: never clean -------------------------------------------------------------------------------------------


def test_an_unreachable_malicious_list_with_no_saved_copy_is_could_not_be_checked(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(HARMLESS, list_fails=True))
    assert card.malicious_list is not None and card.malicious_list.status == "not_checked"
    assert card.verdict.verdict == "unscanned" and "Verdict: Could not be checked (unscanned)" in card.to_text()
    assert any("malicious list" in s for s in card.skipped_checks)


def test_a_skipped_evil_twin_check_is_carried_onto_the_card_and_blocks_clean(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(HARMLESS, verified=False, marketplace_status=500))
    assert card.verdict.verdict == "unscanned"
    assert any(s.startswith("Evil Twin check skipped") for s in card.skipped_checks)


def test_skipped_checks_are_listed_beside_real_findings(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY, verified=False, marketplace_status=500))
    assert card.verdict.verdict == "suspicious"
    assert any(s.startswith("Evil Twin check skipped") for s in card.skipped_checks)
    assert any(r.startswith("Could not be checked: Evil Twin check skipped") for r in card.verdict.reasons)


def test_when_every_check_fails_the_result_is_could_not_be_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(context: object) -> list:  # type: ignore[type-arg]
        raise RuntimeError("boom")

    names = ["identity", "fingerprint and possession", "static rules", "AI patterns", "campaign memory"]
    monkeypatch.setattr(
        pipeline, "FilterRunner",
        lambda settings, conn, http=None: RealRunner(settings, conn, http=http, checks=[(n, boom) for n in names]),
    )
    card = scan(tmp_path, make_deps(RISKY))
    assert card.verdict.verdict == "unscanned" and card.findings == []
    assert "Verdict: Could not be checked (unscanned)" in card.to_text()
    assert sum("check could not be completed" in s for s in card.skipped_checks) == 5


# --- 16.4 Stage 2 --------------------------------------------------------------------------------------------------------------


def test_the_debate_path_runs_both_agents_and_shows_the_debate(tmp_path: Path) -> None:
    adapter = ScriptedAdapter()
    card = scan(tmp_path, make_deps(RISKY, adapter=adapter), no_ai=False, settings=llm_settings(tmp_path))
    assert len(adapter.calls) == 2 and card.verdict.stage == "stage2" and card.verdict.verdict == "suspicious"
    assert card.debate_summary and "Hunter argued the extension is malicious" in card.debate_summary
    assert "Devil's Advocate" in card.debate_summary and card.ai_unavailable is False
    assert card.verdict.citations and card.findings


@pytest.mark.parametrize("error", [AIAdapterTimeoutError("slow"), BoundaryError("refused")])
def test_an_ai_failure_falls_back_to_stage_one_without_failing(tmp_path: Path, error: Exception) -> None:
    card = scan(tmp_path, make_deps(RISKY, adapter=ReplayAdapter([error])), no_ai=False, settings=llm_settings(tmp_path))
    assert card.ai_unavailable is True and card.verdict.verdict == "suspicious" and card.verdict.stage == "stage1"
    assert card.verdict.coverage is not None and card.verdict.coverage.stage1_only is True
    assert "Notice: AI unavailable \u2014 Stage 1 only" in card.to_text()
    assert any("AI review" in s for s in card.skipped_checks)


def test_hard_proof_skips_stage_two(tmp_path: Path) -> None:
    adapter = ScriptedAdapter()
    card = scan(tmp_path, make_deps(RISKY, listed=[ID], adapter=adapter), no_ai=False, settings=llm_settings(tmp_path))
    assert adapter.calls == [] and card.verdict.verdict == "malicious" and card.debate_summary is None


def test_stage_two_with_a_missing_llm_variable_skips_the_court_with_a_note_naming_it(tmp_path: Path) -> None:
    # Changed in task 24.7: a missing model setting no longer stops the scan with ConfigError. The AI court
    # is skipped, the card says so and names the variables, and the result is never "clean".
    card = scan(tmp_path, make_deps(RISKY, adapter=ScriptedAdapter()), no_ai=False)
    assert card.ai_court_note is not None and "LLM_PROVIDER" in card.ai_court_note
    assert card.verdict.verdict == "suspicious" and card.ai_unavailable is True


def test_an_unknown_llm_provider_is_still_a_config_error(tmp_path: Path) -> None:
    deps = make_deps(RISKY)
    deps.adapter_factory = pipeline._default_adapter  # the real adapter, which checks the provider name
    with pytest.raises(ConfigError, match="'nope' is not supported"):
        scan(tmp_path, deps, no_ai=False, settings=scan_settings(
            tmp_path, llm_provider="nope", llm_model="fake-model", llm_api_key="sk-test-not-a-real-key-12345"))


def test_a_check_the_caller_could_not_run_makes_clean_impossible_even_with_a_stored_clean_card(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    runs = counting_runner(monkeypatch)
    deps = make_deps(HARMLESS)
    assert scan(tmp_path, deps).verdict.verdict == "clean"
    note = "version diff skipped: no earlier version available"
    second = run_scan(ID, None, True, scan_settings(tmp_path), deps=deps, extra_skipped=[note])
    assert len(runs) == 2 and second.verdict.verdict == "unscanned" and note in second.skipped_checks


def test_a_no_ai_result_is_not_reused_by_a_scan_with_the_ai_on(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = counting_runner(monkeypatch)
    adapter = ScriptedAdapter()
    deps = make_deps(RISKY, adapter=adapter)
    scan(tmp_path, deps, no_ai=True, settings=llm_settings(tmp_path))
    second = scan(tmp_path, deps, no_ai=False, settings=llm_settings(tmp_path))
    assert len(runs) == 2 and len(adapter.calls) == 2 and second.ai_court_note is None


def test_the_llm_variables_are_not_checked_when_stage_two_does_not_run(tmp_path: Path) -> None:
    assert scan(tmp_path, make_deps(HARMLESS), no_ai=False).verdict.verdict == "clean"
    assert scan(tmp_path, make_deps(RISKY), no_ai=True).verdict.verdict == "suspicious"


# --- 16.8 coverage ---------------------------------------------------------------------------------------------------------------


def test_a_no_ai_card_has_stage1_only_coverage_and_keeps_y_in_its_json(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY))
    cov = card.verdict.coverage
    assert cov is not None and cov.stage1_only is True and cov.sensitive_lines_total == 2 and cov.sensitive_lines_shown == 0
    assert "Evidence coverage: not applicable (Stage 1 only)" in card.to_text()
    assert json.loads(card.to_json())["verdict"]["coverage"]["sensitive_lines_total"] == 2


def test_a_stage_two_run_has_stage1_only_false_and_the_shown_lines_from_the_bundle(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY, adapter=ScriptedAdapter()), no_ai=False, settings=llm_settings(tmp_path))
    cov = card.verdict.coverage
    assert cov is not None and cov.stage1_only is False and cov.sensitive_lines_shown == cov.sensitive_lines_total == 2
    assert "Evidence coverage: 2 of 2 sensitive lines shown" in card.to_text()


def test_hard_proof_attaches_a_coverage_object(tmp_path: Path) -> None:
    card = scan(tmp_path, make_deps(RISKY, listed=[ID]), no_ai=False)
    assert card.verdict.verdict == "malicious" and card.verdict.confidence == 1.0
    assert card.verdict.coverage is not None and card.verdict.coverage.stage1_only is True


def test_an_unreadable_entry_file_makes_a_would_be_clean_verdict_could_not_be_checked(tmp_path: Path) -> None:
    # Req 21.5(b): an unread file is a check that could not be completed.
    files = {"extension/README.md": "A readme.", "extension/addon.node": b"\x00\x01\x02"}
    manifest = {"name": "tool", "publisher": "acme", "version": "1.0.0", "main": "./addon.node"}
    card = scan(tmp_path, make_deps(files, manifest=manifest))
    assert card.verdict.verdict == "unscanned" and card.verdict.confidence == 0.0
    assert NOT_SHOWN_NOTE not in card.notes
    assert "extension/addon.node (binary file)" in card.to_text()


def test_the_prior_archive_reaches_the_bundle_builder(tmp_path: Path) -> None:
    settings = llm_settings(tmp_path)
    deps = make_deps(RISKY, prior={"extension/main.js": "console.log(1);\n"}, adapter=ScriptedAdapter())
    scan(tmp_path, deps, no_ai=False, settings=settings)
    conn = open_db(settings.database_path)
    try:
        bundle = store.load_grimoire(conn, "acme.tool@1.0.0")
    finally:
        conn.close()
    assert bundle is not None and any(e.kind == "diff" for e in bundle.excerpts)
    assert "New files:" in bundle.header


# --- persistence and the cache (16.1, 16.2, 16.9) -----------------------------------------------------------------------------------


def counting_runner(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    runs: list[int] = []

    class Counting(RealRunner):
        def __call__(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            runs.append(1)
            return super().__call__(*args, **kwargs)

    monkeypatch.setattr(pipeline, "FilterRunner", Counting)
    return runs


def test_everything_is_saved_under_the_version_key(tmp_path: Path) -> None:
    settings = llm_settings(tmp_path)
    card = scan(tmp_path, make_deps(RISKY, adapter=ScriptedAdapter()), no_ai=False, settings=settings)
    conn = open_db(settings.database_path)
    try:
        vid = "acme.tool@1.0.0"
        assert store.load_card(conn, vid) == card
        stored = store.load_verdict(conn, vid)
        assert stored is not None and stored.ruleset_version == RULESET_VERSION == "9"  # raised for the first measurement (was "8" for loopback and prose lines)
        assert stored.verdict.coverage == card.verdict.coverage
        assert [s.signal_type for s in store.load_signals(conn, vid)] and store.load_grimoire(conn, vid) is not None
        assert store.load_archive_hash(conn, vid) is not None
    finally:
        conn.close()


def test_a_second_scan_of_an_unchanged_version_reuses_the_stored_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = counting_runner(monkeypatch)
    deps = make_deps(RISKY)
    first = scan(tmp_path, deps)
    second = scan(tmp_path, deps)
    assert len(runs) == 1
    assert second.verdict == first.verdict and second.findings == first.findings
    assert second.malicious_list is not None  # the card is rebuilt with a fresh malicious-list result


def test_a_changed_threshold_forces_a_new_analysis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = counting_runner(monkeypatch)
    deps = make_deps(RISKY)
    scan(tmp_path, deps)
    scan(tmp_path, deps, settings=scan_settings(tmp_path, suspicious_threshold=1.5))
    assert len(runs) == 2


def test_an_old_ruleset_version_is_not_reused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = counting_runner(monkeypatch)
    deps = make_deps(RISKY)
    settings = scan_settings(tmp_path)
    scan(tmp_path, deps, settings=settings)
    conn = open_db(settings.database_path)
    conn.execute("UPDATE verdicts SET ruleset_version = '1'")
    conn.close()
    scan(tmp_path, deps, settings=settings)
    assert len(runs) == 2


def test_new_hard_proof_overrides_the_cached_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = counting_runner(monkeypatch)
    settings = scan_settings(tmp_path)
    deps = make_deps(EVIL_URL)
    first = scan(tmp_path, deps, settings=settings)
    assert first.verdict.verdict == "clean" and first.verdict.confidence == 1.0  # low signal only (ruleset 9)
    conn = open_db(settings.database_path)
    campaign_memory.add(conn, "endpoint", "evil.example.invalid", "Test Campaign")
    conn.close()
    second = scan(tmp_path, deps, settings=settings)
    assert len(runs) == 2 and (second.verdict.verdict, second.verdict.confidence) == ("malicious", 1.0)


def test_a_fully_unchecked_result_is_never_reused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = counting_runner(monkeypatch)
    settings = scan_settings(tmp_path)
    scan(tmp_path, make_deps(HARMLESS, list_fails=True), settings=settings)
    scan(tmp_path, make_deps(HARMLESS, list_fails=True), settings=settings)
    assert len(runs) == 2


def test_a_cached_clean_result_is_shown_as_could_not_be_checked_if_the_list_is_gone(tmp_path: Path) -> None:
    settings = scan_settings(tmp_path)
    assert scan(tmp_path, make_deps(HARMLESS), settings=settings).verdict.verdict == "clean"
    conn = open_db(settings.database_path)
    conn.execute("DELETE FROM malicious_list_cache")
    conn.close()
    again = scan(tmp_path, make_deps(HARMLESS, list_fails=True), settings=settings)
    assert again.verdict.verdict == "unscanned"


# --- 16.6 errors ---------------------------------------------------------------------------------------------------------------------


def failing_deps(error: Exception):  # type: ignore[no-untyped-def]
    deps = make_deps(HARMLESS)

    def ingest(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        raise error

    deps.ingest = ingest
    return deps


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        (ExtensionNotFoundError("Extension acme.tool was not found on Open VSX."), ExtensionNotFound),
        (ChecksumMismatchError("Archive hash mismatch: expected a, got b."), ChecksumMismatch),
        (InvalidVersionError("'x' is not a valid semver version (like 1.2.3)."), VersionProblem),
    ],
)
def test_ingest_failures_become_plain_errors(tmp_path: Path, error: Exception, kind: type) -> None:
    with pytest.raises(kind) as caught:
        scan(tmp_path, failing_deps(error))
    assert "Traceback" not in str(caught.value)


def test_a_bad_extension_id_is_refused_before_anything_runs(tmp_path: Path) -> None:
    with pytest.raises(InvalidExtensionId):
        run_scan("nodot", None, True, scan_settings(tmp_path), deps=make_deps(HARMLESS))


def test_an_unusable_database_path_is_a_database_failure(tmp_path: Path) -> None:
    blocker = tmp_path / "file.txt"
    blocker.write_text("x")
    with pytest.raises(DatabaseFailure, match="database"):
        run_scan(ID, None, True, scan_settings(tmp_path, database_path=str(blocker / "x.db")), deps=make_deps(HARMLESS))


def test_a_failed_migration_is_reported_and_nothing_is_scanned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(conn: object) -> int:
        raise MigrationError("Migration 002_coverage.py failed and was rolled back: boom")

    monkeypatch.setattr(pipeline, "run_migrations", broken)
    calls: list[tuple] = []  # type: ignore[type-arg]
    with pytest.raises(MigrationFailure, match="002_coverage.py"):
        scan(tmp_path, make_deps(HARMLESS, ingest_calls=calls))
    assert calls == []
