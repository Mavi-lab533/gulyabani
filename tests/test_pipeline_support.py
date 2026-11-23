"""Tests for the cache decision, the LLM settings check and the plain-language errors (16.2, 16.5, 16.6, 16.9)."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from gulyabani import store
from gulyabani.ai_adapter import AIAdapterConfigError
from gulyabani.db import DatabaseError, MigrationError, open_db, run_migrations
from gulyabani.ingester import (
    BlockedAddressError,
    ChecksumMismatchError,
    ExtensionNotFoundError,
    IngestError,
    InvalidVersionError,
    VersionNotFoundError,
)
from gulyabani.models import MaliciousListInfo, Verdict
from gulyabani.pipeline import (
    ChecksumMismatch,
    ConfigError,
    DatabaseFailure,
    ExtensionNotFound,
    InvalidExtensionId,
    MigrationFailure,
    NetworkProblem,
    PipelineError,
    VersionProblem,
    decide_cache,
    map_exception,
    split_extension_id,
    validate_llm_settings,
)
from gulyabani.xray_card import render_card
from tests.court_helpers import SETTINGS, settings_with

VID = "acme.tool@1.0.0"
SHA = "a" * 64
LISTED_NOT = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "t", 5)


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "cache.db")
    run_migrations(connection)
    yield connection
    connection.close()


def stored(conn: sqlite3.Connection, kind: str = "suspicious", confidence: float = 0.7, settings=SETTINGS, hard_proof=False, **card_options):  # type: ignore[no-untyped-def]
    verdict = Verdict(kind, confidence, ["reason"], [], "stage1")  # type: ignore[arg-type]
    store.save_archive_hash(conn, VID, SHA)
    store.save_verdict(conn, VID, verdict, settings, hard_proof=hard_proof)
    card = render_card("acme.tool", "Tool", "1.0.0", verdict, malicious_list=LISTED_NOT, **card_options)
    store.save_card(conn, VID, card)


# --- 16.2 cache decision ---------------------------------------------------------------------------------------------


def test_everything_unchanged_reuses_the_stored_result(conn: sqlite3.Connection) -> None:
    stored(conn)
    decision = decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False)
    assert decision.reuse is True and decision.stored is not None and decision.card is not None


def test_nothing_stored_does_not_reuse(conn: sqlite3.Connection) -> None:
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False).reuse is False


def test_a_changed_archive_hash_is_not_reused(conn: sqlite3.Connection) -> None:
    stored(conn)
    decision = decide_cache(conn, VID, "b" * 64, SETTINGS, hard_proof_now=False)
    assert (decision.reuse, decision.reason) == (False, "the archive changed")


def test_a_changed_ruleset_version_is_not_reused(conn: sqlite3.Connection) -> None:
    stored(conn)
    conn.execute("UPDATE verdicts SET ruleset_version = '1'")
    decision = decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False)
    assert (decision.reuse, decision.reason) == (False, "the rules changed")


@pytest.mark.parametrize("change", [{"malicious_threshold": 4.0}, {"suspicious_threshold": 2.0}])
def test_a_changed_threshold_is_not_reused(conn: sqlite3.Connection, change: dict[str, float]) -> None:
    stored(conn)
    decision = decide_cache(conn, VID, SHA, settings_with(**change), hard_proof_now=False)
    assert (decision.reuse, decision.reason) == (False, "the thresholds changed")


def test_new_hard_proof_overrides_the_cache(conn: sqlite3.Connection) -> None:
    stored(conn, "clean", 1.0)
    decision = decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=True)
    assert (decision.reuse, decision.reason) == (False, "new hard proof was found")


def test_hard_proof_that_the_stored_verdict_already_had_does_not_force_a_rerun(conn: sqlite3.Connection) -> None:
    # The stored hard-proof flag decides, not "malicious with confidence 1.0" (audit A5).
    stored(conn, "malicious", 1.0, hard_proof=True)
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=True).reuse is True


def test_a_stored_result_that_was_not_fully_checked_is_never_reused(conn: sqlite3.Connection) -> None:
    stored(conn, "unscanned", 0.0)
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False).reason == "the stored result was not fully checked"
    stored(conn, "suspicious", 0.7, skipped_checks=["Name collision check skipped."])
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False).reuse is False
    stored(conn, "suspicious", 0.7, ai_unavailable=True)
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False).reuse is False


def test_a_missing_card_is_not_reused(conn: sqlite3.Connection) -> None:
    stored(conn)
    conn.execute("DELETE FROM xray_cards")
    assert decide_cache(conn, VID, SHA, SETTINGS, hard_proof_now=False).reason == "the stored card is missing"


# --- 16.5 LLM settings -----------------------------------------------------------------------------------------------


def llm(**changes: str):  # type: ignore[no-untyped-def]
    values = {"llm_provider": "fake", "llm_model": "m", "llm_api_key": "sk-test-not-a-real-key-12345"}
    return settings_with(**{**values, **changes})


def test_all_llm_variables_present_passes() -> None:
    validate_llm_settings(llm())


@pytest.mark.parametrize(
    ("field", "variable"),
    [("llm_provider", "LLM_PROVIDER"), ("llm_model", "LLM_MODEL"), ("llm_api_key", "LLM_API_KEY")],
)
def test_each_missing_variable_is_named_and_the_key_value_is_never_shown(field: str, variable: str) -> None:
    with pytest.raises(ConfigError) as caught:
        validate_llm_settings(llm(**{field: "  "}))
    assert variable in str(caught.value) and "sk-test" not in str(caught.value)
    assert "--no-ai" in str(caught.value)


def test_all_missing_are_named_together() -> None:
    with pytest.raises(ConfigError) as caught:
        validate_llm_settings(settings_with())
    assert all(v in str(caught.value) for v in ("LLM_PROVIDER", "LLM_API_KEY", "LLM_MODEL"))


# --- 16.6 plain-language errors --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "kind", "words"),
    [
        (IngestError("Request to https://open-vsx.org/api/a/b failed with HTTP 503.", 503), NetworkProblem, ("HTTP 503", "internet connection")),
        (BlockedAddressError("Refusing to fetch http://x: host resolves to 10.0.0.1."), NetworkProblem, ("Refusing",)),
        (ExtensionNotFoundError("Extension a.b was not found on Open VSX."), ExtensionNotFound, ("was not found", "spelling")),
        (ChecksumMismatchError("Archive hash mismatch: expected a, got b."), ChecksumMismatch, ("hash mismatch", "Nothing was analyzed")),
        (VersionNotFoundError("Version 9.9.9 is not published for this extension."), VersionProblem, ("9.9.9", "--version")),
        (InvalidVersionError("'x' is not a valid semver version (like 1.2.3)."), VersionProblem, ("semver", "--version")),
        (DatabaseError("Could not open or create the database file at x: boom."), DatabaseFailure, ("database",)),
        (MigrationError("Migration 002_coverage.py failed and was rolled back: boom"), MigrationFailure, ("002_coverage.py", "was not run")),
        (sqlite3.OperationalError("disk full"), DatabaseFailure, ("disk full", "DATABASE_PATH")),
        (AIAdapterConfigError("LLM_PROVIDER is not set."), ConfigError, ("LLM_PROVIDER",)),
    ],
)
def test_error_messages_are_plain_and_have_no_traceback(error: Exception, kind: type, words: tuple[str, ...]) -> None:
    mapped = map_exception(error)
    assert type(mapped) is kind and isinstance(mapped, PipelineError)
    message = str(mapped)
    assert all(w in message for w in words)
    assert "Traceback" not in message and 'File "' not in message and "\n" not in message


def test_a_pipeline_error_passes_through_unchanged() -> None:
    error = ConfigError("x")
    assert map_exception(error) is error


def test_an_unknown_error_gets_a_plain_message() -> None:
    assert str(map_exception(ValueError("odd"))) == "odd"
    assert str(map_exception(ValueError(""))) == "The scan failed."


@pytest.mark.parametrize("bad", ["", "nodot", "a.b.c", "a." + "x" * 129, "a b.c", "../etc.passwd", "a.b/c"])
def test_a_bad_extension_id_is_refused_in_plain_words(bad: str) -> None:
    with pytest.raises(InvalidExtensionId, match="namespace>.<name>"):
        split_extension_id(bad)


def test_a_good_extension_id_is_split() -> None:
    assert split_extension_id("redhat.vscode-yaml") == ("redhat", "vscode-yaml")


def test_a_trailing_newline_is_not_part_of_a_valid_id() -> None:
    with pytest.raises(InvalidExtensionId):
        split_extension_id("a.b\n")
