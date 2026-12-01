"""Tests for the offline measurement harness, `scripts/measure.py` and `scripts/measure_summary.py` (Group 29).

Claims: the manifest hash is recorded, a missing file is an error and the run continues, an error is never
recorded as clean, the API key never reaches the output file, the summary prints raw counts with their
denominators, and unlabelled samples are never counted. Code path: `scripts/measure.py`,
`scripts/measure_summary.py`. The tests use a fake AI provider only and make no network request.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from gulyabani.config import Settings
from scripts import measure, measure_summary
from tests.conftest import make_vsix

FAKE_KEY = "sk-fake-key-0123456789abcdef"
CLOCK = lambda: datetime(2025, 1, 2, 3, 4, 5, tzinfo=UTC)  # noqa: E731
CONTRACT = (
    "pragma solidity ^0.8.20;\n"
    "contract Runner {\n"
    "    function run(address t, bytes calldata d) external {\n"
    "        (bool ok, ) = t.call(d);\n"
    '        require(ok, "call failed");\n'
    "    }\n"
    "}\n"
)
MANIFEST_JSON = {"publisher": "acme", "name": "tool", "version": "1.0.0"}


def settings_for(tmp_path: Path, **changes: Any) -> Settings:
    return Settings(_env_file=None, database_path=str(tmp_path / "user.db"), **changes)


def ai_settings(tmp_path: Path) -> Settings:
    return settings_for(tmp_path, llm_provider="fake", llm_api_key=FAKE_KEY, llm_model="fake-model")


def entry(sample_id: str, kind: str, path: str, label: str) -> dict[str, str]:
    return {"id": sample_id, "kind": kind, "path": path, "label": label, "reason": f"reason for {sample_id}"}


def write_manifest(tmp_path: Path, entries: list[dict[str, str]]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"format": 1, "samples": entries}), encoding="utf-8")
    return path


def write_contract(tmp_path: Path, name: str = "runner.sol") -> Path:
    path = tmp_path / name
    path.write_text(CONTRACT, encoding="utf-8")
    return path


def read_lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def run(tmp_path: Path, entries: list[dict[str, str]], settings: Settings | None = None, **kwargs: Any) -> list[dict[str, Any]]:
    manifest = write_manifest(tmp_path, entries)
    target = measure.run_harness(manifest, tmp_path / "out", settings or settings_for(tmp_path), clock=CLOCK, **kwargs)
    return read_lines(target)


def garbage_provider(calls: list[str]):  # type: ignore[no-untyped-def]
    """A fake AI client that always answers with text that is not JSON."""
    def factory(settings: Settings):  # type: ignore[no-untyped-def]
        def call(request: Any) -> str:
            calls.append(request.model)
            return "this is not json"
        return call
    return factory


# --- manifest ---------------------------------------------------------------------------------------------------


def test_the_manifest_hash_is_recorded_in_the_header_and_in_every_sample(tmp_path: Path) -> None:
    path = write_contract(tmp_path)
    manifest = write_manifest(tmp_path, [entry("c1", "contract", str(path), "known_bad"),
                                         entry("c2", "contract", str(path), "unlabelled")])
    expected = hashlib.sha256(manifest.read_bytes()).hexdigest()
    lines = read_lines(measure.run_harness(manifest, tmp_path / "out", settings_for(tmp_path), clock=CLOCK))
    assert lines[0]["record"] == "run" and lines[0]["manifest_sha256"] == expected
    assert [line["manifest_sha256"] for line in lines[1:]] == [expected, expected]


def test_changing_the_manifest_changes_the_recorded_hash(tmp_path: Path) -> None:
    path = write_contract(tmp_path)
    first = run(tmp_path, [entry("c1", "contract", str(path), "known_bad")])
    (tmp_path / "out" / measure.run_file_name(CLOCK(), False)).unlink()
    second = run(tmp_path, [entry("c1", "contract", str(path), "known_good")])
    assert first[0]["manifest_sha256"] != second[0]["manifest_sha256"]


@pytest.mark.parametrize("data", [
    [], {"format": 2, "samples": []}, {"format": 1}, {"format": 1, "samples": [{"id": "a"}]},
    {"format": 1, "samples": [entry("a", "contract", "x.sol", "maybe")]},
    {"format": 1, "samples": [entry("a", "page", "x.sol", "known_bad")]},
    {"format": 1, "samples": [entry("a", "contract", "x.sol", "known_bad")] * 2},
])
def test_a_bad_manifest_is_refused_before_anything_is_written(tmp_path: Path, data: Any) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(measure.ManifestError):
        measure.run_harness(manifest, tmp_path / "out", settings_for(tmp_path), clock=CLOCK)
    assert not (tmp_path / "out").exists() or not list((tmp_path / "out").iterdir())


def test_a_run_never_overwrites_an_earlier_result_file(tmp_path: Path) -> None:
    manifest = write_manifest(tmp_path, [])
    measure.run_harness(manifest, tmp_path / "out", settings_for(tmp_path), clock=CLOCK)
    with pytest.raises(FileExistsError):
        measure.run_harness(manifest, tmp_path / "out", settings_for(tmp_path), clock=CLOCK)


# --- missing files and errors -----------------------------------------------------------------------------------


def test_a_missing_file_is_an_error_and_the_run_continues(tmp_path: Path) -> None:
    present = write_contract(tmp_path)
    lines = run(tmp_path, [entry("gone", "contract", str(tmp_path / "nope.sol"), "known_bad"),
                           entry("here", "contract", str(present), "known_bad")])
    gone, here = lines[1], lines[2]
    assert gone["verdict"] == "error" and "not found" in gone["error"] and gone["file_sha256"] is None
    assert here["verdict"] == "findings" and here["error"] is None
    assert here["file_sha256"] == hashlib.sha256(present.read_bytes()).hexdigest()


def test_a_missing_extension_file_is_an_error(tmp_path: Path) -> None:
    lines = run(tmp_path, [entry("x", "extension", str(tmp_path / "nope.vsix"), "known_bad")])
    assert lines[1]["verdict"] == "error" and lines[1]["ai_court_ran"] is False


def test_an_unreadable_archive_is_an_error_never_clean(tmp_path: Path) -> None:
    bad = tmp_path / "bad.vsix"
    bad.write_bytes(b"PK\x03\x04 not a real zip")
    lines = run(tmp_path, [entry("bad", "extension", str(bad), "known_good")])
    assert lines[1]["verdict"] == "error" and lines[1]["error"]


def test_a_scan_that_raises_is_an_error_never_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write_contract(tmp_path)

    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("the scan blew up")
    monkeypatch.setattr(measure, "scan_contract_path", boom)
    lines = run(tmp_path, [entry("c1", "contract", str(path), "known_good")])
    assert lines[1]["verdict"] == "error" and "RuntimeError" in lines[1]["error"]
    assert lines[1]["findings"] == []


def test_an_offline_extension_scan_is_never_recorded_as_clean(tmp_path: Path) -> None:
    vsix = tmp_path / "tool.vsix"
    vsix.write_bytes(make_vsix({"extension/package.json": json.dumps(MANIFEST_JSON),
                                "extension/main.js": "console.log('hello');\n"}))
    lines = run(tmp_path, [entry("e1", "extension", str(vsix), "known_good")])
    assert lines[1]["verdict"] == "could_not_be_checked" and lines[1]["skipped_checks"]
    assert lines[1]["ruleset_version"] and lines[1]["error"] is None


def test_a_risky_extension_records_rule_ids_and_severities(tmp_path: Path) -> None:
    vsix = tmp_path / "tool.vsix"
    vsix.write_bytes(make_vsix({"extension/package.json": json.dumps(MANIFEST_JSON),
                                "extension/main.js": 'const cp = require("child_process");\ncp.exec("curl " + userInput);\n'}))
    record = run(tmp_path, [entry("e1", "extension", str(vsix), "known_bad")])[1]
    assert record["verdict"] == "suspicious"
    assert record["findings"] and all(f["rule_id"] and f["severity"] for f in record["findings"])


# --- fields -----------------------------------------------------------------------------------------------------


def test_the_ai_court_is_off_by_default_and_its_fields_are_null(tmp_path: Path) -> None:
    path = write_contract(tmp_path)
    calls: list[str] = []
    record = run(tmp_path, [entry("c1", "contract", str(path), "known_bad")], ai_settings(tmp_path),
                 providers={"fake": garbage_provider(calls)})[1]
    assert calls == []
    assert record["ai_enabled"] is False and record["ai_court_ran"] is False
    assert record["provider"] is None and record["model"] is None and record["base_url_host"] is None
    assert record["ai_retry_count"] is None and record["token_usage"] is None
    assert record["timestamp_utc"] == "2025-01-02T03:04:05Z" and record["duration_ms"] >= 0


def test_with_the_ai_on_retries_are_counted_and_tokens_stay_null(tmp_path: Path) -> None:
    path = write_contract(tmp_path)
    calls: list[str] = []
    settings = ai_settings(tmp_path)
    record = run(tmp_path, [entry("c1", "contract", str(path), "known_bad")], settings, ai=True,
                 providers={"fake": garbage_provider(calls)})[1]
    assert record["ai_enabled"] is True and record["provider"] == "fake" and record["model"] == "fake-model"
    assert record["ai_provider_attempts"] == len(calls) > 0
    assert record["ai_retry_count"] == len(calls) - 1  # one failed call: every attempt after the first is a retry
    assert record["ai_court_ran"] is False and "AI court skipped" in record["ai_court_note"]
    assert record["token_usage"] is None
    assert record["verdict"] == "findings"  # an AI failure falls back to the rule result


def test_the_base_url_host_is_recorded_without_path_or_key(tmp_path: Path) -> None:
    settings = settings_for(tmp_path, llm_provider="openai", llm_api_key=FAKE_KEY, llm_model="m",
                            llm_base_url="https://llm.example.com/v1/secret-path?token=abc")
    assert measure.base_url_host(settings) == "llm.example.com"
    assert measure.base_url_host(settings_for(tmp_path, llm_provider="openai")) == "api.openai.com"
    assert measure.base_url_host(ai_settings(tmp_path)) is None


def test_token_usage_is_recorded_only_when_the_adapter_exposes_it() -> None:
    class WithTokens:
        token_usage = {"input": 3, "output": 4}

    assert measure.token_usage_of(WithTokens()) == {"input": 3, "output": 4}
    assert measure.token_usage_of(object()) is None


# --- secrets ----------------------------------------------------------------------------------------------------


def test_the_api_key_appears_nowhere_in_the_output_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEY", FAKE_KEY)
    monkeypatch.setenv("SOME_SERVICE_TOKEN", "token-value-0123456789")
    path = write_contract(tmp_path)

    def leaking_provider(settings: Settings):  # type: ignore[no-untyped-def]
        def call(request: Any) -> str:
            raise RuntimeError(f"provider rejected key {FAKE_KEY}")
        return call

    def leaking_scan(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError(f"unexpected failure with {FAKE_KEY} and token-value-0123456789")

    manifest = write_manifest(tmp_path, [entry("c1", "contract", str(path), "known_bad"),
                                         entry("c2", "contract", str(tmp_path / f"{FAKE_KEY}.sol"), "known_bad")])
    settings = ai_settings(tmp_path)
    target = measure.run_harness(manifest, tmp_path / "out", settings, ai=True, clock=CLOCK,
                                 providers={"fake": leaking_provider})
    monkeypatch.setattr(measure, "scan_contract_path", leaking_scan)
    (tmp_path / "out2").mkdir()
    second = measure.run_harness(manifest, tmp_path / "out2", settings, ai=True, clock=CLOCK,
                                 providers={"fake": leaking_provider})
    for file in (target, second):
        text = file.read_text(encoding="utf-8")
        assert FAKE_KEY not in text and "token-value-0123456789" not in text
    assert any(r["verdict"] == "error" and "[REDACTED]" in r["error"] for r in read_lines(second)[1:])


# --- summary ----------------------------------------------------------------------------------------------------


def record(sample_id: str, label: str, verdict: str) -> dict[str, Any]:
    return {"record": "sample", "sample_id": sample_id, "label": label, "verdict": verdict}


def test_the_summary_prints_raw_counts_with_denominators() -> None:
    samples = [record("a", "known_bad", "malicious"), record("b", "known_bad", "findings"),
               record("c", "known_bad", "could_not_be_checked"), record("d", "known_bad", "error"),
               record("e", "known_good", "clean"), record("f", "known_good", "suspicious")]
    text = "\n".join(measure_summary.summarize({"record": "run", "manifest_sha256": "abc"}, samples, "run.jsonl"))
    assert "known_bad: 4 samples, 2 flagged" in text
    assert "known_good: 2 samples, 1 flagged" in text
    assert "could_not_be_checked: 1, error: 1" in text
    assert "Manifest SHA-256: abc" in text
    assert "%" not in text


def test_unlabelled_samples_are_listed_but_never_counted() -> None:
    samples = [record("a", "known_bad", "malicious"), record("u1", "unlabelled", "malicious"),
               record("u2", "unlabelled", "suspicious")]
    lines = measure_summary.summarize(None, samples, "run.jsonl")
    text = "\n".join(lines)
    assert "known_bad: 1 samples, 1 flagged" in text
    assert "known_good: 0 samples, 0 flagged" in text
    assert "unlabelled: 2 samples listed, not counted" in text
    assert "  u1: malicious" in lines and "  u2: suspicious" in lines


def test_the_summary_reads_a_real_result_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write_contract(tmp_path)
    lines = run(tmp_path, [entry("c1", "contract", str(path), "known_bad"),
                           entry("c2", "contract", str(tmp_path / "nope.sol"), "known_bad"),
                           entry("c3", "contract", str(path), "unlabelled")])
    assert len(lines) == 4
    (result_file,) = (tmp_path / "out").iterdir()
    assert measure_summary.main([str(result_file)]) == 0
    out = capsys.readouterr().out
    assert "known_bad: 2 samples, 1 flagged" in out and "error: 1" in out and "unlabelled: 1 samples listed" in out


def test_the_summary_refuses_a_file_that_is_not_json_lines(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.jsonl"
    bad.write_text("not json\n", encoding="utf-8")
    assert measure_summary.main([str(bad)]) == 1
    assert "not valid JSON" in capsys.readouterr().err


# --- malicious-list fields and the flagged definition (Group 29b) -----------------------------------------------


def _vsix(tmp_path: Path) -> Path:
    vsix = tmp_path / "tool.vsix"
    vsix.write_bytes(make_vsix({"extension/package.json": json.dumps(MANIFEST_JSON),
                                "extension/main.js": "console.log('hello');\n"}))
    return vsix


def test_a_present_malicious_list_copy_is_recorded_as_used_with_its_save_time(tmp_path: Path) -> None:
    from gulyabani.db import open_db, run_migrations
    from gulyabani.malicious_list import store_list

    conn = open_db(str(tmp_path / "user.db"))
    run_migrations(conn)
    store_list(conn, ["other.thing"], datetime(2025, 1, 1, 12, 30, 0, tzinfo=UTC))
    conn.close()
    record = run(tmp_path, [entry("e1", "extension", str(_vsix(tmp_path)), "known_good")])[1]
    assert record["malicious_list_used"] is True
    assert record["malicious_list_saved_at"] == "2025-01-01T12:30:00Z"


def test_a_missing_malicious_list_copy_is_recorded_as_not_used_and_never_as_not_listed(tmp_path: Path) -> None:
    record = run(tmp_path, [entry("e1", "extension", str(_vsix(tmp_path)), "known_good")])[1]
    assert record["malicious_list_used"] is False
    assert record["malicious_list_saved_at"] is None
    assert record["malicious_list_status"] != "not_listed"


def test_contract_samples_have_null_malicious_list_fields(tmp_path: Path) -> None:
    record = run(tmp_path, [entry("c1", "contract", str(write_contract(tmp_path)), "known_bad")])[1]
    assert record["malicious_list_used"] is None and record["malicious_list_saved_at"] is None


def test_the_summary_header_defines_flagged_and_prints_no_percentages() -> None:
    lines = measure_summary.summarize(None, [record("a", "known_bad", "malicious")], "run.jsonl")
    assert lines[0] == measure_summary.FLAGGED_DEFINITION
    assert "malicious or suspicious (extension) or findings (contract)" in lines[0]
    assert "could_not_be_checked and error are counted separately" in lines[0]
    assert "%" not in "\n".join(lines)
    assert measure_summary.FLAGGED_VERDICTS == {"malicious", "suspicious", "findings"}


def test_the_courts_reasons_are_written_only_when_the_court_ran(tmp_path: Path) -> None:
    from gulyabani.models import Verdict, XRayCard

    settings = ai_settings(tmp_path)
    verdict = Verdict("suspicious", 0.7, [f"It reads a key and sends it. {FAKE_KEY}"], [1], "stage2")
    card = XRayCard("acme.tool", "Tool", "1.0.0", verdict, "summary", "check it", "Hunter and advocate agreed.")
    fields = measure._card_fields(card, "extension", settings, measure.AICounter(), [], True)
    assert fields["ai_court_ran"] is True
    assert fields["court_verdict_stage"] == "stage2" and fields["court_confidence"] == 0.7
    assert len(fields["court_reasons"]) == 1 and "It reads a key" in fields["court_reasons"][0]
    assert FAKE_KEY not in fields["court_reasons"][0]  # the key never reaches the file
    assert fields["court_debate_summary"] == "Hunter and advocate agreed."
    skipped = XRayCard("acme.tool", "Tool", "1.0.0", verdict, "summary", None, None, ai_court_note="AI court skipped: x")
    assert "court_reasons" not in measure._card_fields(skipped, "extension", settings, measure.AICounter(), [], True)
    path = write_contract(tmp_path)
    record = run(tmp_path, [entry("c1", "contract", str(path), "known_bad")], settings, providers={"fake": garbage_provider([])})[1]
    assert record["court_reasons"] is None and record["court_confidence"] is None  # court off: null, key present
