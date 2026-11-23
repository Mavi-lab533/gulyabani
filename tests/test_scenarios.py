"""Tests for the scenario builders and the fake Open VSX server (tasks 19.1, 19.2). No network."""

from __future__ import annotations

import hashlib
import io
import json
import re
import time
import zipfile

import httpx
import pytest

from gulyabani.archive_reader import ArchiveReadError, MANIFEST_PATH, read_archive
from gulyabani.malicious_list import MALICIOUS_LIST_URL
from tests.conftest import FIXED_ZIP_TIME, make_vsix
from tests.helpers.fake_openvsx import MARKETPLACE_URL, FakeOpenVsx, recorded_marketplace
from tests.scenarios import (
    API,
    SCENARIOS,
    benign,
    extension_id,
    make_metadata,
    malformed,
    oversized,
    possessed,
)

URL_IN_TEXT = re.compile(r"https?://([A-Za-z0-9.\[\]:_-]+)")
HARMLESS_HOSTS = ("localhost", "127.0.0.1", "example.invalid")
UNREADABLE = {"malformed"}


# --- 19.1 builders ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_builder_returns_metadata_and_archives_that_open_or_fail_as_intended(name: str) -> None:
    metadata, target, prior = SCENARIOS[name].builder()
    assert isinstance(metadata, dict) and isinstance(target, bytes) and (prior is None or isinstance(prior, bytes))
    for raw in (target, prior):
        if raw is None:
            continue
        if name in UNREADABLE:
            with pytest.raises(ArchiveReadError):
                read_archive(raw)
        else:
            archive = read_archive(raw, max_unpacked_bytes=10**9)
            assert MANIFEST_PATH in archive.entries


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_all_urls_in_the_archives_are_harmless(name: str) -> None:
    _, target, prior = SCENARIOS[name].builder()
    for raw in (target, prior):
        if raw is None or name in UNREADABLE:
            continue
        archive = read_archive(raw, max_unpacked_bytes=10**9)
        for entry in archive.entries.values():
            text = entry.content if isinstance(entry.content, str) else ""
            for host in URL_IN_TEXT.findall(text):
                assert host.split(":")[0] in HARMLESS_HOSTS or host.endswith(".example.invalid") or host.startswith("github.com"), host


def test_metadata_is_the_recorded_fixture_with_the_identity_changed() -> None:
    metadata, _, _ = benign()
    assert (metadata["namespace"], metadata["name"], metadata["version"]) == ("example-corp", "calm-notes", "1.4.0")
    assert metadata["files"]["download"].endswith("example-corp.calm-notes-1.4.0.vsix")
    assert set(metadata["allVersions"]) == {"latest", "1.4.0", "1.3.0"}
    assert metadata["verified"] is True and "description" in metadata and "tags" in metadata  # fixture fields survive
    assert extension_id(metadata) == "example-corp.calm-notes"


def test_the_possessed_prior_is_clean_and_the_target_gains_powers() -> None:
    _, target, prior = possessed()
    assert prior is not None
    before, after = read_archive(prior), read_archive(target)
    assert "child_process" not in before.entries["extension/main.js"].content
    assert "child_process" in after.entries["extension/main.js"].content


def test_scenarios_that_need_a_prior_have_one_and_the_others_do_not() -> None:
    assert benign()[2] is not None and possessed()[2] is not None and SCENARIOS["minified_possessed"].builder()[2] is not None
    assert SCENARIOS["evil_twin"].builder()[2] is None and SCENARIOS["campaign_linked"].builder()[2] is None


def test_make_vsix_gives_the_same_bytes_when_the_clock_moves(monkeypatch: pytest.MonkeyPatch) -> None:
    # The flaky failure: two archives built across a clock tick had different entry times.
    files = {"extension/package.json": "{}", "extension/a.js": "x = 1;\n", "extension/lib/": ""}
    monkeypatch.setattr(time, "time", lambda: 1_700_000_000.0)
    first = make_vsix(files)
    monkeypatch.setattr(time, "time", lambda: 1_800_000_000.0)
    assert make_vsix(files) == first
    with zipfile.ZipFile(io.BytesIO(first)) as archive:
        assert {info.date_time for info in archive.infolist()} == {FIXED_ZIP_TIME}
        assert archive.read("extension/a.js") == b"x = 1;\n"
        assert archive.getinfo("extension/a.js").compress_type == zipfile.ZIP_DEFLATED


def test_the_oversized_archive_is_over_one_megabyte_and_the_malformed_one_is_not_a_zip() -> None:
    assert len(oversized()[1]) > 1024 * 1024
    assert oversized()[1] == oversized()[1]  # the content is deterministic
    with pytest.raises(ArchiveReadError) as caught:
        read_archive(malformed()[1])
    assert caught.value.kind == "not_a_zip"


def test_the_minified_target_is_one_dense_line() -> None:
    _, target, prior = SCENARIOS["minified_possessed"].builder()
    archive = read_archive(target)
    text = archive.entries["extension/main.js"].content
    assert text.count("\n") == 1 and len(text) > 1000
    view = archive.view("extension/main.js")
    assert view.dense and view.virtual and len(view.lines) > 100
    assert not read_archive(prior).view("extension/main.js").dense  # type: ignore[arg-type]


def test_the_coverage_scenario_has_the_pieces_the_task_asks_for() -> None:
    _, target, _ = SCENARIOS["coverage_budget"].builder()
    archive = read_archive(target, max_text_file_bytes=4096)
    assert not archive.entries["extension/lib/huge.js"].is_text  # too large, kept as bytes
    assert not archive.entries["extension/addon.node"].is_text
    assert sum(1 for p in archive.entries if p.startswith("extension/lib/part")) == 5
    clean = read_archive(SCENARIOS["coverage_clean"].builder()[1], max_text_file_bytes=4096)
    assert not clean.entries["extension/lib/huge.js"].is_text  # the oversized file is part of this scenario too
    assert "extension/lib/run.js" not in clean.entries  # but nothing that fires a rule
    entry_only = read_archive(SCENARIOS["coverage_entry_unread"].builder()[1], max_text_file_bytes=4096)
    assert "extension/lib/huge.js" not in entry_only.entries and "extension/lib/run.js" not in entry_only.entries
    assert not entry_only.entries["extension/addon.node"].is_text


def test_the_hostile_scenario_has_look_alikes_in_a_file_name_and_in_source() -> None:
    archive = read_archive(SCENARIOS["hostile_markers"].builder()[1])
    names = " ".join(archive.entries)
    assert "BEGIN UNTRUSTED EXTENSION DATA" in names and "END\u200bUNTRUSTED" in names
    assert "BEGIN UNTRUSTED EXTENSION DATA" in archive.entries["extension/main.js"].content


# --- 19.2 the fake server ----------------------------------------------------------------------------------------------


def served() -> tuple[FakeOpenVsx, httpx.Client, bytes, bytes]:
    metadata, target, prior = benign()
    server = FakeOpenVsx()
    server.publish(metadata, target, prior)
    server.marketplace["redhat.vscode-yaml"] = recorded_marketplace()
    assert prior is not None
    return server, httpx.Client(transport=httpx.MockTransport(server.handle)), target, prior


def test_expected_urls_return_the_data() -> None:
    server, client, target, prior = served()
    base = f"{API}/example-corp/calm-notes"
    latest = client.get(base).json()
    assert latest["version"] == "1.4.0" and latest["namespace"] == "example-corp"
    assert client.get(f"{base}/1.3.0").json()["version"] == "1.3.0"
    assert client.get(f"{base}/1.4.0/file/example-corp.calm-notes-1.4.0.vsix").content == target
    assert client.get(f"{base}/1.3.0/file/example-corp.calm-notes-1.3.0.vsix").content == prior
    sha = client.get(f"{base}/1.4.0/file/example-corp.calm-notes-1.4.0.sha256").text
    assert sha.split()[0] == hashlib.sha256(target).hexdigest()
    assert client.get(f"{API}/-/search?sortBy=downloadCount&size=5").json() == {"extensions": []}
    listed = client.get(MALICIOUS_LIST_URL).json()["malicious"]
    assert "fake-publisher.evil-theme" in listed
    twin = client.post(f"{MARKETPLACE_URL}/extensionquery", json={"filters": [{"criteria": [{"filterType": 7, "value": "redhat.vscode-yaml"}]}]})
    assert twin.json()["results"][0]["extensions"][0]["extensionName"] == "vscode-yaml"
    none = client.post(f"{MARKETPLACE_URL}/extensionquery", json={"filters": [{"criteria": [{"filterType": 7, "value": "other.thing"}]}]})
    assert none.json() == {"results": [{"extensions": []}]}
    assert server.unexpected == [] and server.count(".vsix") == 2


def test_an_unknown_extension_or_version_is_a_404_not_an_unexpected_url() -> None:
    server, client, _, _ = served()
    assert client.get(f"{API}/nobody/nothing").status_code == 404
    assert client.get(f"{API}/example-corp/calm-notes/9.9.9").status_code == 404
    assert server.unexpected == []


@pytest.mark.parametrize(
    "url",
    ["https://evil.example.invalid/x", "https://open-vsx.org/other/path", f"{API}/a/b/c/d/e/f", f"{API}/example-corp/calm-notes/1.4.0/file/other.vsix"],
)
def test_an_unexpected_url_fails_the_test(url: str) -> None:
    server, client, _, _ = served()
    with pytest.raises(AssertionError, match="unexpected request"):
        client.get(url)
    assert server.unexpected and url in server.unexpected[0]


def test_a_post_to_an_unplanned_address_fails() -> None:
    server, client, _, _ = served()
    with pytest.raises(AssertionError):
        client.post(f"{API}/example-corp/calm-notes", json={})
    assert server.unexpected


def test_the_malicious_list_can_be_made_to_fail_and_a_sha_can_be_damaged() -> None:
    server, client, _, _ = served()
    server.list_status = 500
    assert client.get(MALICIOUS_LIST_URL).status_code == 500
    server.corrupt_sha("example-corp", "calm-notes", "1.4.0")
    assert client.get(f"{API}/example-corp/calm-notes/1.4.0/file/example-corp.calm-notes-1.4.0.sha256").text.startswith("0" * 64)


def test_the_fake_serves_the_real_ingest_and_keeps_every_request_in_its_log() -> None:
    from gulyabani.ingester import ingest
    from tests.pipeline_helpers import scan_settings
    from pathlib import Path

    server = FakeOpenVsx()
    metadata, target, prior = benign()
    server.publish(metadata, target, prior)
    settings = scan_settings(Path("."))
    http = server.http_factory()(settings)
    try:
        result = ingest("example-corp", "calm-notes", None, settings, http)
    finally:
        http.close()
    assert result.target.version == "1.4.0" and result.prior is not None and result.prior.version == "1.3.0"
    assert result.target.raw_bytes == target and len(server.downloads()) == 2
    assert server.unexpected == []
    json.dumps(server.requests)  # the log is plain data
    assert make_metadata("a", "b", "1.0.0")["allVersions"]["latest"].startswith(API)
