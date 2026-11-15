"""Tests for the Stage 1 identity signals (tasks 4.1 to 4.3). No network."""

from __future__ import annotations

import json
from pathlib import Path

from gulyabani.filter.identity import (
    TRUSTED_PUBLISHING_TEXT,
    github_owner,
    github_owner_mismatch,
    low_version_signal,
    manifest_repository_url,
    name_collision,
    publisher_change,
    trusted_publishing_dropped,
)
from gulyabani.filter.popular import PopularExtension
from gulyabani.ingester import (
    ExtensionMeta,
    IngestResult,
    VersionRecord,
    parse_extension_meta,
)

FIXTURE = Path(__file__).parent / "fixtures" / "openvsx_extension.json"


def make_meta(
    version: str = "1.0.0",
    publisher: str | None = "alice",
    verified: bool = False,
    trusted: bool = False,
    namespace: str = "acme",
    repository: str | None = None,
) -> ExtensionMeta:
    return ExtensionMeta(
        namespace=namespace,
        name="tool",
        version=version,
        display_name="Tool",
        description="A tool",
        verified=verified,
        published_by=publisher,
        published_with_trusted_publishing=trusted,
        timestamp="2026-01-01T00:00:00Z",
        repository=repository,
        download_url=None,
        sha256_url=None,
        all_versions={},
    )


def make_result(target: ExtensionMeta, prior: ExtensionMeta | None) -> IngestResult:
    target_record = VersionRecord(target.version, target, None, None)
    prior_record = VersionRecord(prior.version, prior, None, None) if prior else None
    return IngestResult(target, target_record, prior_record)


# --- 4.7 name_collision ---------------------------------------------------

POPULAR = [
    PopularExtension("popco.prettier-like", "Prettier Code Formatter", "Formats your code nicely", 9000),
    PopularExtension("bigco.python-tools", "Python Tools", "Lint and run python", 8000),
]


def collide(namespace="evil", name="x", display="Prettier Code Formatter", desc="", popular=POPULAR):
    return name_collision(namespace, name, display, desc, "mallory", popular, 0.85)


def test_near_identical_name_from_another_publisher() -> None:
    signal = collide(display="Prettier - Code Formatter")
    assert signal is not None
    assert (signal.signal_type, signal.severity) == ("name_collision", "medium")
    assert "popco" in signal.evidence_text and "mallory" in signal.evidence_text
    assert signal.extra["similar_to"] == "popco.prettier-like"


def test_same_publisher_is_not_a_collision() -> None:
    assert collide(namespace="popco", name="other") is None
    assert collide(namespace="PopCo", name="prettier-like") is None


def test_below_threshold_name_is_quiet() -> None:
    assert collide(display="Totally Unrelated Painter") is None


def test_empty_cache_is_quiet() -> None:
    assert collide(popular=[]) is None


def test_namespace_lookalike_is_caught() -> None:
    signal = collide(namespace="bigco-", display="Something Else Entirely")
    assert signal is not None and signal.extra["field"] == "namespace"


def test_description_match_is_caught() -> None:
    signal = collide(display="Zzz", desc="Formats your code nicely")
    assert signal is not None and signal.extra["field"] == "description"


def test_threshold_is_respected() -> None:
    assert name_collision("evil", "x", "Prettier Code Formatters", "", None, POPULAR, 1.0) is None
    assert name_collision("evil", "x", "Prettier Code Formatter", "", None, POPULAR, 1.0) is not None


# --- 4.1 publisher_change -------------------------------------------------


def test_publisher_change_for_different_accounts() -> None:
    result = make_result(make_meta("2.0.0", "mallory"), make_meta("1.0.0", "alice"))
    signal = publisher_change(result)
    assert signal is not None
    assert (signal.signal_type, signal.severity) == ("publisher_change", "medium")
    assert signal.file_path is None and signal.line_number is None
    assert "mallory" in signal.evidence_text and "alice" in signal.evidence_text


def test_publisher_change_ignores_case_and_spaces() -> None:
    result = make_result(make_meta("2.0.0", " Alice "), make_meta("1.0.0", "alice"))
    assert publisher_change(result) is None


def test_publisher_change_skipped_for_verified_namespace() -> None:
    result = make_result(
        make_meta("2.0.0", "mallory", verified=True), make_meta("1.0.0", "alice", verified=True)
    )
    assert publisher_change(result) is None


def test_publisher_change_without_prior_version() -> None:
    assert publisher_change(make_result(make_meta(), None)) is None


def test_publisher_change_with_missing_publisher_name() -> None:
    result = make_result(make_meta("2.0.0", None), make_meta("1.0.0", "alice"))
    assert publisher_change(result) is None


# --- 4.1 trusted_publishing_dropped ---------------------------------------


def test_trusted_publishing_dropped_unverified_namespace() -> None:
    result = make_result(make_meta("2.0.0", trusted=False), make_meta("1.0.0", trusted=True))
    signal = trusted_publishing_dropped(result)
    assert signal is not None
    assert (signal.signal_type, signal.severity) == ("trusted_publishing_dropped", "medium")
    assert signal.evidence_text == TRUSTED_PUBLISHING_TEXT
    assert signal.file_path is None


def test_trusted_publishing_dropped_verified_namespace_too() -> None:
    result = make_result(
        make_meta("2.0.0", verified=True, trusted=False),
        make_meta("1.0.0", verified=True, trusted=True),
    )
    assert trusted_publishing_dropped(result) is not None


def test_trusted_publishing_kept_or_never_used() -> None:
    kept = make_result(make_meta("2.0.0", trusted=True), make_meta("1.0.0", trusted=True))
    never = make_result(make_meta("2.0.0", trusted=False), make_meta("1.0.0", trusted=False))
    gained = make_result(make_meta("2.0.0", trusted=True), make_meta("1.0.0", trusted=False))
    assert trusted_publishing_dropped(kept) is None
    assert trusted_publishing_dropped(never) is None
    assert trusted_publishing_dropped(gained) is None


def test_trusted_publishing_without_prior_version() -> None:
    assert trusted_publishing_dropped(make_result(make_meta(trusted=False), None)) is None


# --- 4.2 github_owner_mismatch --------------------------------------------


def test_fixture_gives_one_low_github_owner_mismatch() -> None:
    meta = parse_extension_meta(json.loads(FIXTURE.read_text(encoding="utf-8")))
    assert meta.namespace == "redhat"
    assert meta.published_by == "rhdevelopers-ci"
    signal = github_owner_mismatch(meta.namespace, meta.repository)
    assert signal is not None
    assert (signal.signal_type, signal.severity) == ("github_owner_mismatch", "low")
    assert "redhat-developer" in signal.evidence_text
    # Alone this check never produces medium or high signals.
    result = make_result(meta, None)
    others = [publisher_change(result), trusted_publishing_dropped(result)]
    assert all(s is None for s in others)


def test_github_owner_matching_namespace_is_quiet() -> None:
    assert github_owner_mismatch("Acme", "https://github.com/acme/tool.git") is None


def test_non_github_repository_is_ignored() -> None:
    assert github_owner_mismatch("acme", "https://gitlab.com/other/tool") is None
    assert github_owner_mismatch("acme", None) is None


def test_manifest_repository_is_used_when_api_has_none() -> None:
    manifest = {"repository": {"type": "git", "url": "git+https://github.com/other/tool.git"}}
    signal = github_owner_mismatch("acme", None, manifest)
    assert signal is not None and "other" in signal.evidence_text
    assert manifest_repository_url({"repository": "https://github.com/x/y"}) is not None
    assert manifest_repository_url({"repository": 5}) is None
    assert manifest_repository_url(None) is None


def test_github_owner_parses_ssh_and_https_forms() -> None:
    assert github_owner("git@github.com:Owner/repo.git") == "Owner"
    assert github_owner("https://github.com/owner/repo") == "owner"
    assert github_owner("") is None


# --- 4.3 low version number -----------------------------------------------


def test_low_version_alone_is_low_signal() -> None:
    signal = low_version_signal("0.0.1", has_history=False)
    assert signal is not None
    assert (signal.signal_type, signal.severity) == ("low_version_number", "low")


def test_low_version_upper_bound() -> None:
    assert low_version_signal("0.0.999", has_history=False) is not None
    assert low_version_signal("0.0.1000", has_history=False) is None


def test_low_version_with_history_or_other_version() -> None:
    assert low_version_signal("0.0.1", has_history=True) is None
    assert low_version_signal("0.1.0", has_history=False) is None
    assert low_version_signal("1.0.1", has_history=False) is None
