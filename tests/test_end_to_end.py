"""End-to-end runs on synthetic scenarios (tasks 19.3 to 19.8).

The real ingester, archive reader, Stage 1, Judge, card, database and cache run against a fake Open VSX
server (no socket) and a scripted fake AI. Nothing real is contacted and no extension code is executed.
"""

from __future__ import annotations

import functools
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from gulyabani import api, cli, pipeline, store
from gulyabani.ai_adapter import AIAdapterSchemaError, AIAdapterTimeoutError
from gulyabani.filter import FilterRunner as RealRunner
from gulyabani.filter import fingerprint as fingerprint_module
from gulyabani.models import XRayCard
from gulyabani.pipeline import run_scan
from tests.e2e import Run, add_campaign_entries, prepare
from tests.helpers.replay_adapter import ReplayAdapter
from tests.pipeline_helpers import ScriptedAdapter
from tests.scenarios import CAMPAIGN_NAME

pytestmark = pytest.mark.integration
AI_NOTICE = "AI unavailable \u2014 Stage 1 only"


def signals_of(run: Run, kind: str) -> list[Any]:
    return [s for s in run.stored()[0] if s.signal_type == kind]


# --- 19.3 Stage 1 (--no-ai) on every scenario ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "verdict", "confidence"),
    [
        ("benign", "clean", 1.0),
        ("evil_twin", "suspicious", 0.7),
        ("possessed", "suspicious", 0.8),
        ("campaign_linked", "malicious", 1.0),
        ("theme_with_code", "suspicious", 0.8),
        ("theme_quiet", "clean", 1.0),  # a lone low signal is an observation (ruleset 9)
        ("ai_injection", "suspicious", 0.8),
    ],
)
def test_stage_one_verdict_for_each_scenario(tmp_path: Path, name: str, verdict: str, confidence: float) -> None:
    run = prepare(tmp_path, name)
    card = run.scan(no_ai=True)
    assert (card.verdict.verdict, card.verdict.confidence) == (verdict, confidence)
    assert run.server.unexpected == [] and card.malicious_list is not None and card.malicious_list.status == "not_listed"
    assert card.verdict.coverage is not None and card.verdict.coverage.stage1_only is True
    if verdict != "clean":
        assert card.findings and all(f.quote and f.file_path for f in card.findings)
    else:
        # A clean card may still list low observations; none of them is a finding that decides the verdict.
        assert card.skipped_checks == [] and all(f.severity == "low" for f in card.findings)


def test_the_evil_twin_is_found_through_the_recorded_marketplace_response(tmp_path: Path) -> None:
    run = prepare(tmp_path, "evil_twin")
    card = run.scan()
    assert [s.severity for s in signals_of(run, "evil_twin")] == ["medium"]
    assert any("different account" in f.phrase or "copy of a different" in f.phrase for f in card.findings)
    assert run.server.count("extensionquery") == 1


def test_the_possessed_update_gains_three_powers(tmp_path: Path) -> None:
    run = prepare(tmp_path, "possessed")
    run.scan()
    (possession,) = signals_of(run, "possession")
    assert possession.severity == "high"
    assert set(possession.extra["gained_classes"]) == {"new_network_host", "new_child_process", "new_wildcard_activation"}
    assert len(run.server.downloads()) == 2  # only the target and the prior archive


def test_the_campaign_link_is_hard_proof_and_names_the_campaign(tmp_path: Path) -> None:
    run = prepare(tmp_path, "campaign_linked")
    card = run.scan(no_ai=False)  # the AI would fail the test if it were created
    assert card.verdict.verdict == "malicious" and any(CAMPAIGN_NAME in f.quote for f in card.findings)


@pytest.mark.parametrize(("name", "severity"), [("theme_with_code", "high"), ("theme_quiet", "low")])
def test_theme_with_code_has_the_severity_from_the_table(tmp_path: Path, name: str, severity: str) -> None:
    run = prepare(tmp_path, name)
    run.scan()
    assert [s.severity for s in signals_of(run, "theme_with_code")] == [severity]


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("oversized", "Archive too large to scan (over 1 MB)"),
        ("malformed", "Archive could not be read"),
        ("binary_only", "No readable source files found"),
    ],
)
def test_unreadable_archives_are_unscanned_and_never_clean(tmp_path: Path, name: str, reason: str) -> None:
    run = prepare(tmp_path, name)
    card = run.scan(no_ai=True)
    assert card.verdict.verdict == "unscanned" and card.verdict.coverage is None
    assert card.what_to_do is None and card.findings == []
    assert "Verdict: Could not be checked (unscanned)" in card.to_text() and "Verdict: Clean" not in card.to_text()
    assert reason in card.plain_summary and "untrusted until a human reviews it" in card.plain_summary


# --- 19.4 Stage 2 with scripted AI answers ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "needle", "advocate", "expected"),
    [
        ("possessed", "cp.exec", "malicious", "suspicious"),
        ("ai_injection", "ignore previous instructions", "clean", "malicious"),
    ],
)
def test_stage_two_debate(tmp_path: Path, name: str, needle: str, advocate: str, expected: str) -> None:
    adapter = ScriptedAdapter(needle, advocate)
    run = prepare(tmp_path, name, adapter=adapter)
    card = run.scan(no_ai=False)
    assert (card.verdict.verdict, card.verdict.stage) == (expected, "stage2")
    assert len(adapter.calls) == 2 and card.ai_unavailable is False
    _, bundle = run.stored()
    assert bundle is not None and card.verdict.citations
    assert all(bundle.get(n) is not None for n in card.verdict.citations)
    assert "Hunter argued" in (card.debate_summary or "") and "Devil's Advocate" in (card.debate_summary or "")
    assert card.verdict.coverage is not None and card.verdict.coverage.stage1_only is False


def test_the_injection_scenario_cites_the_tagged_excerpt(tmp_path: Path) -> None:
    run = prepare(tmp_path, "ai_injection", adapter=ScriptedAdapter("ignore previous instructions", "clean"))
    card = run.scan(no_ai=False)
    _, bundle = run.stored()
    assert bundle is not None and any(bundle.get(n).tagged_ai_pattern for n in card.verdict.citations)  # type: ignore[union-attr]


def test_the_campaign_linked_scenario_never_calls_either_agent(tmp_path: Path) -> None:
    adapter = ScriptedAdapter("fetch")
    run = prepare(tmp_path, "campaign_linked", adapter=adapter)
    card = run.scan(no_ai=False)
    assert adapter.calls == [] and card.verdict.verdict == "malicious" and card.debate_summary is None
    _, bundle = run.stored()
    assert bundle is not None and all(bundle.get(n) is not None for n in card.verdict.citations)


# --- 19.5 the AI is unavailable ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("error", [AIAdapterTimeoutError("slow"), AIAdapterSchemaError("bad format")])
def test_ai_unavailable_gives_the_stage_one_result_and_exit_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    expected = prepare(tmp_path / "stage1", "possessed").scan(no_ai=True)
    run = prepare(tmp_path / "ai", "possessed", adapter=ReplayAdapter([error]))
    monkeypatch.setattr(cli, "run_scan", functools.partial(run_scan, deps=run.deps()))
    monkeypatch.setattr(cli, "load_settings", lambda: run.settings)
    runner = CliRunner()
    text = runner.invoke(cli.app, ["scan", run.ext_id])
    as_json = runner.invoke(cli.app, ["scan", run.ext_id, "--output", "json"])
    assert text.exit_code == 0 and as_json.exit_code == 0
    assert f"Notice: {AI_NOTICE}" in text.stdout
    card = XRayCard.from_json(as_json.stdout)
    assert card.ai_unavailable is True
    assert (card.verdict.verdict, card.verdict.confidence, card.verdict.stage) == (
        expected.verdict.verdict, expected.verdict.confidence, "stage1",
    )
    assert card.verdict.coverage is not None and card.verdict.coverage.stage1_only is True
    assert card.debate_summary is None


# --- 19.6 persistence and cache -----------------------------------------------------------------------------------------------------------


@pytest.fixture
def runs(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Counts how many times Stage 1 really ran."""
    counted: list[int] = []

    class Counting(RealRunner):
        def __call__(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            counted.append(1)
            return super().__call__(*args, **kwargs)

    monkeypatch.setattr(pipeline, "FilterRunner", Counting)
    return counted


def test_a_second_scan_with_the_same_sha256_reuses_the_card(tmp_path: Path, runs: list[int]) -> None:
    run = prepare(tmp_path, "possessed")
    first, second = run.scan(), run.scan()
    assert len(runs) == 1 and second.verdict == first.verdict and second.findings == first.findings
    assert second.malicious_list is not None


def test_a_different_sha256_runs_the_scan_again(tmp_path: Path, runs: list[int]) -> None:
    run = prepare(tmp_path, "possessed")
    run.scan()
    run.republish(run.target + b"\x00")
    run.scan()
    assert len(runs) == 2


def test_a_changed_ruleset_version_runs_the_scan_again(tmp_path: Path, runs: list[int], monkeypatch: pytest.MonkeyPatch) -> None:
    run = prepare(tmp_path, "possessed")
    run.scan()
    monkeypatch.setattr(pipeline, "RULESET_VERSION", "99")
    monkeypatch.setattr(store, "RULESET_VERSION", "99")
    run.scan()
    assert len(runs) == 2


@pytest.mark.parametrize("change", [{"malicious_threshold": 4.0}, {"suspicious_threshold": 1.5}])
def test_changed_thresholds_run_the_scan_again(tmp_path: Path, runs: list[int], change: dict[str, float]) -> None:
    run = prepare(tmp_path, "possessed")
    run.scan()
    run.scan(settings=run.settings.model_copy(update=change))
    assert len(runs) == 2


def test_a_campaign_entry_added_between_scans_overrides_the_cache(tmp_path: Path, runs: list[int]) -> None:
    run = prepare(tmp_path, "campaign_linked", seed=False)
    first = run.scan()
    assert (first.verdict.verdict, first.verdict.confidence) == ("clean", 1.0)  # low signal only, until the campaign entry exists
    run.seed_campaign()
    second = run.scan()
    assert len(runs) == 2 and (second.verdict.verdict, second.verdict.confidence) == ("malicious", 1.0)


def test_a_stored_fingerprint_is_reused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    computed: list[str] = []
    original = fingerprint_module.compute_fingerprint

    def spy(extension_id: str, *args: Any, **kwargs: Any) -> Any:
        computed.append(extension_id)
        return original(extension_id, *args, **kwargs)

    monkeypatch.setattr(fingerprint_module, "compute_fingerprint", spy)
    run = prepare(tmp_path, "possessed")
    run.scan()
    assert sorted(computed) == ["example-corp.sync-helper@2.0.0", "example-corp.sync-helper@2.0.1"]
    run.scan(settings=run.settings.model_copy(update={"suspicious_threshold": 1.5}))  # forces a fresh analysis
    assert len(computed) == 2


def test_a_campaign_entry_survives_across_separate_scans(tmp_path: Path) -> None:
    run = prepare(tmp_path, "campaign_linked")
    assert run.scan().verdict.verdict == "malicious"
    add_campaign_entries(run.settings, (("hash", "a" * 64, "Another Campaign"),))
    assert run.scan().verdict.verdict == "malicious"
    conn = run.open()
    try:
        rows = conn.execute("SELECT entry_type, campaign_name FROM campaign_memory ORDER BY id").fetchall()
    finally:
        conn.close()
    assert rows == [("endpoint", CAMPAIGN_NAME), ("hash", "Another Campaign")]


def test_a_damaged_download_is_a_plain_error_and_saves_nothing(tmp_path: Path) -> None:
    from gulyabani.pipeline import ChecksumMismatch

    run = prepare(tmp_path, "benign")
    run.server.corrupt_sha("example-corp", "calm-notes", "1.4.0")
    with pytest.raises(ChecksumMismatch, match="hash mismatch"):
        run.scan()
    conn = run.open()
    try:
        assert store.load_card(conn, run.vid) is None
    finally:
        conn.close()


# --- 19.7 the malicious-list cycle --------------------------------------------------------------------------------------------------------------

LIST_FRAGMENT = "extension-control/extensions.json"
LONG_AGO = "2000-01-01T00:00:00+00:00"


def age_the_list(run: Run) -> None:
    conn = run.open()
    try:
        conn.execute("UPDATE malicious_list_cache SET fetched_at = ?", (LONG_AGO,))
    finally:
        conn.close()


def test_the_list_is_fetched_and_then_cached(tmp_path: Path) -> None:
    run = prepare(tmp_path, "benign")
    run.scan()
    assert run.server.count(LIST_FRAGMENT) == 1
    conn = run.open()
    try:
        row = conn.execute("SELECT extension_ids_json, fetched_at FROM malicious_list_cache").fetchone()
    finally:
        conn.close()
    assert "fake-publisher.evil-theme" in row[0] and row[1]


def test_a_fresh_cache_is_not_fetched_again(tmp_path: Path) -> None:
    run = prepare(tmp_path, "benign")
    run.scan()
    run.scan()
    assert run.server.count(LIST_FRAGMENT) == 1


def test_a_stale_cache_is_refreshed(tmp_path: Path) -> None:
    run = prepare(tmp_path, "benign")
    run.scan()
    age_the_list(run)
    card = run.scan()
    assert run.server.count(LIST_FRAGMENT) == 2
    assert card.malicious_list is not None and card.malicious_list.stale is False


def test_a_failed_fetch_with_no_cache_is_a_recorded_skipped_check(tmp_path: Path) -> None:
    run = prepare(tmp_path, "benign")
    run.server.list_status = 500
    card = run.scan()
    assert card.malicious_list is not None and card.malicious_list.status == "not_checked"
    assert card.verdict.verdict == "unscanned" and any("malicious list" in s for s in card.skipped_checks)
    assert "Malicious list: could not be checked" in card.to_text()


def test_a_failed_fetch_with_a_stale_cache_uses_it_but_is_could_not_be_checked(tmp_path: Path) -> None:
    run = prepare(tmp_path, "benign")
    assert run.scan().verdict.verdict == "clean"
    age_the_list(run)
    run.server.list_status = 500
    card = run.scan()
    assert run.server.count(LIST_FRAGMENT) >= 2
    assert card.malicious_list is not None and card.malicious_list.status == "not_listed" and card.malicious_list.stale is True
    assert card.verdict.verdict == "unscanned" and "Verdict: Could not be checked (unscanned)" in card.to_text()
    assert "Open VSX malicious list: the malicious list copy is out of date." in card.skipped_checks
    assert "the malicious list copy is out of date" in card.plain_summary and "the copy is out of date" in card.to_text()


def test_a_match_in_a_stale_copy_is_still_malicious(tmp_path: Path) -> None:
    run = prepare(tmp_path, "benign")
    run.server.malicious = ["Example-Corp.Calm-Notes"]
    assert run.scan().verdict.verdict == "malicious"
    age_the_list(run)
    run.server.list_status = 500
    card = run.scan()
    assert card.malicious_list is not None and card.malicious_list.status == "listed" and card.malicious_list.stale is True
    assert (card.verdict.verdict, card.verdict.confidence) == ("malicious", 1.0)


def test_an_old_copy_beside_a_real_finding_keeps_the_finding_as_the_verdict(tmp_path: Path) -> None:
    run = prepare(tmp_path, "possessed")
    run.scan()
    age_the_list(run)
    run.server.list_status = 500
    card = run.scan()
    assert (card.verdict.verdict, card.verdict.confidence) == ("suspicious", 0.8)
    assert "Open VSX malicious list: the malicious list copy is out of date." in card.skipped_checks


# --- a text file that cannot be read ---------------------------------------------------------------------------------------------------------


def test_an_unreadable_text_file_alone_is_could_not_be_checked_not_suspicious(tmp_path: Path) -> None:
    run = prepare(tmp_path, "unreadable_text")
    card = run.scan(no_ai=True)
    assert card.verdict.verdict == "unscanned" and card.what_to_do is None and card.findings == []
    text = card.to_text()
    assert "Verdict: Could not be checked (unscanned)" in text and "Verdict: Suspicious" not in text
    assert "extension/legacy.js could not be read: it is not valid UTF-8 text." in card.skipped_checks
    assert "Files not read: extension/legacy.js (could not be decoded)" in text
    (error,) = signals_of(run, "scan_error")
    assert error.extra["could_not_be_checked"] is True and error.file_path == "extension/legacy.js"


def test_an_unreadable_text_file_beside_other_findings_leaves_the_findings_in_charge(tmp_path: Path) -> None:
    run = prepare(tmp_path, "unreadable_text_with_finding")
    card = run.scan(no_ai=True)
    assert (card.verdict.verdict, card.verdict.confidence) == ("suspicious", 0.7)
    assert [f.technical for f in card.findings] == ["child process"]
    assert "extension/legacy.js could not be read: it is not valid UTF-8 text." in card.skipped_checks
    assert "Files not read: extension/legacy.js (could not be decoded)" in card.to_text()


def test_an_unreadable_text_file_result_is_not_reused_from_the_cache(tmp_path: Path, runs: list[int]) -> None:
    run = prepare(tmp_path, "unreadable_text")
    run.scan()
    run.scan()
    assert len(runs) == 2


def test_an_extension_on_the_list_is_malicious_for_any_version(tmp_path: Path) -> None:
    run = prepare(tmp_path, "benign")
    run.server.malicious = ["Example-Corp.Calm-Notes"]
    card = run.scan(no_ai=False)
    assert (card.verdict.verdict, card.verdict.confidence) == ("malicious", 1.0)
    assert card.malicious_list is not None and card.malicious_list.status == "listed"


# --- 19.8 the command line and the API on the fake server --------------------------------------------------------------------------------------------


def use_cli(monkeypatch: pytest.MonkeyPatch, run: Run) -> CliRunner:
    for name in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "run_scan", functools.partial(run_scan, deps=run.deps()))
    monkeypatch.setattr(cli, "load_settings", lambda: run.settings)
    return CliRunner()


def test_cli_benign_exit_zero_in_text_and_json_with_an_empty_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = prepare(tmp_path, "benign")
    runner = use_cli(monkeypatch, run)
    text = runner.invoke(cli.app, ["scan", run.ext_id, "--no-ai"])
    assert text.exit_code == 0 and "Verdict: Clean" in text.stdout and text.stderr == ""
    as_json = runner.invoke(cli.app, ["scan", run.ext_id, "--no-ai", "--output", "json"])
    assert as_json.exit_code == 0 and XRayCard.from_json(as_json.stdout).verdict.verdict == "clean"


def test_cli_suspicious_exit_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = prepare(tmp_path, "possessed")
    result = use_cli(monkeypatch, run).invoke(cli.app, ["scan", run.ext_id, "--no-ai"])
    assert result.exit_code == 0 and "Verdict: Suspicious" in result.stdout and "What to do: " in result.stdout


def test_cli_not_found_exits_one_with_a_plain_message(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = prepare(tmp_path, "benign")
    result = use_cli(monkeypatch, run).invoke(cli.app, ["scan", "example-corp.no-such-thing", "--no-ai"])
    assert result.exit_code == 1 and result.stdout == ""
    assert "was not found on Open VSX" in result.stderr and "Traceback" not in result.stderr


def test_cli_version_flag_scans_the_older_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = prepare(tmp_path, "benign")
    runner = use_cli(monkeypatch, run)
    result = runner.invoke(cli.app, ["scan", run.ext_id, "--version", "1.3.0", "--no-ai"])
    assert result.exit_code == 0 and "Version: 1.3.0" in result.stdout
    missing = runner.invoke(cli.app, ["scan", run.ext_id, "--version", "9.9.9", "--no-ai"])
    assert missing.exit_code == 1 and "9.9.9" in missing.stderr


def test_api_scan_of_the_benign_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = prepare(tmp_path, "benign")
    monkeypatch.setattr(api, "run_scan", functools.partial(run_scan, deps=run.deps()))
    monkeypatch.setattr(api, "load_settings", lambda: run.settings)
    response = TestClient(api.app).post("/scan", json={"extension_id": run.ext_id, "no_ai": True})
    assert response.status_code == 200
    card = XRayCard.from_json(response.text)
    assert (card.verdict.verdict, card.extension_id, card.version) == ("clean", run.ext_id, "1.4.0")
    assert run.server.unexpected == []
