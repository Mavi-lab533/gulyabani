"""Tests for the live window collector, `scripts/live_window.py` (Group E).

Claims: archives are saved as bytes and checked against the published SHA-256, nothing is opened or run, every
extension that is not saved is recorded with a reason, a second run saves only what is new, a dry run changes
nothing, and a freeze writes a manifest the harness accepts and refuses to be repeated or to hide a changed file.
No real network: the HTTP client is served by httpx.MockTransport. Synthetic bytes only.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from gulyabani.config import Settings
from scripts import live_window, measure
from tests.http_helpers import make_http

API = "https://open-vsx.org/api"
NOT_A_ZIP = b"this is not a zip file; the collector must never open it"
NOW = datetime(2026, 11, 29, 20, 0, 0, tzinfo=UTC)


class Registry:
    """A fake Open VSX. `items` is newest first. Each item: namespace, name, version, timestamp, and options."""

    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self.bodies: dict[str, bytes] = {}
        self.broken_hash: set[str] = set()
        self.failing: set[str] = set()
        self.requested: list[str] = []

    def add(self, namespace: str, name: str, version: str, timestamp: str, body: bytes = NOT_A_ZIP, **extra: Any) -> None:
        item = {"namespace": namespace, "name": name, "version": version, "timestamp": timestamp, **extra}
        self.items.insert(0, item)
        self.bodies[f"{namespace}.{name}-{version}"] = body

    def _entry(self, item: dict[str, Any]) -> dict[str, Any]:
        ns, name, ver = item["namespace"], item["name"], item["version"]
        base = item.get("host", "https://open-vsx.org") + f"/api/{ns}/{name}/{ver}/file/{ns}.{name}-{ver}"
        return {
            "namespace": ns, "name": name, "version": ver, "timestamp": item["timestamp"],
            "files": {"download": base + ".vsix", "sha256": f"https://open-vsx.org/api/{ns}/{name}/{ver}/file/{ns}.{name}-{ver}.sha256"},
        }

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.requested.append(url)
        if request.url.path == "/api/-/search":
            offset = int(request.url.params.get("offset", "0"))
            size = int(request.url.params.get("size", "100"))
            page = self.items[offset: offset + size]
            return httpx.Response(200, json={"extensions": [self._entry(i) for i in page], "offset": offset})
        key = request.url.path.rsplit("/", 1)[-1].rsplit(".", 1)[0]
        if key in self.failing:
            return httpx.Response(404)
        body = self.bodies.get(key)
        if body is None:
            return httpx.Response(404)
        if url.endswith(".sha256"):
            digest = hashlib.sha256(b"something else" if key in self.broken_hash else body).hexdigest()
            return httpx.Response(200, content=f"{digest}  {key}.vsix\n".encode())
        return httpx.Response(200, content=body)


def run(registry: Registry, folder: Path, **options: Any):
    http, _, _ = make_http(registry)
    settings = options.pop("settings", Settings(_env_file=None))
    values = {"limit": 50, "page_size": 100, "max_pages": 5, "dry_run": False, "delay_s": 0.0, "clock": lambda: NOW,
              "sleep": lambda _s: None}
    values.update(options)
    try:
        return live_window.collect(folder, settings, http, **values)
    finally:
        http.close()


def sample_registry() -> Registry:
    registry = Registry()
    registry.add("acme", "one", "1.0.0", "2026-11-29T08:00:00.000000Z")
    registry.add("acme", "two", "0.2.0", "2026-11-29T09:00:00.000000Z", b"second archive")
    registry.add("zed", "three", "3.1.4", "2026-11-29T10:00:00.000000Z", b"third archive")
    return registry


def test_archives_are_saved_as_bytes_and_logged_with_their_hash(tmp_path: Path) -> None:
    registry = sample_registry()
    result = run(registry, tmp_path)
    assert (result.saved, result.skipped) == (3, 0)
    assert (tmp_path / "acme.one-1.0.0.vsix").read_bytes() == NOT_A_ZIP  # saved, never opened
    log = live_window.read_log(tmp_path / live_window.LOG_NAME)
    assert log.window_start_utc == "2026-11-29T20:00:00Z"
    by_id = {r["id"]: r for r in log.saved}
    assert by_id["acme.one@1.0.0"]["sha256"] == hashlib.sha256(NOT_A_ZIP).hexdigest()
    assert by_id["zed.three@3.1.4"]["published_utc"] == "2026-11-29T10:00:00.000000Z"
    assert not list(tmp_path.glob("*.part"))


def test_a_second_run_saves_only_what_is_new(tmp_path: Path) -> None:
    registry = sample_registry()
    run(registry, tmp_path)
    again = run(registry, tmp_path)
    assert again.saved == 0 and again.stopped_because == "reached versions that were already collected"
    registry.add("new", "tool", "0.0.1", "2026-11-29T11:00:00.000000Z", b"fresh")
    third = run(registry, tmp_path)
    assert third.saved == 1 and (tmp_path / "new.tool-0.0.1.vsix").read_bytes() == b"fresh"
    assert len(live_window.read_log(tmp_path / live_window.LOG_NAME).saved) == 4


def test_the_limit_is_respected_and_the_newest_come_first(tmp_path: Path) -> None:
    result = run(sample_registry(), tmp_path, limit=2)
    assert result.saved == 2 and "limit of 2" in result.stopped_because
    assert sorted(p.name for p in tmp_path.glob("*.vsix")) == ["acme.two-0.2.0.vsix", "zed.three-3.1.4.vsix"]


def test_a_hash_mismatch_is_recorded_and_the_file_is_not_kept(tmp_path: Path) -> None:
    registry = sample_registry()
    registry.broken_hash.add("acme.two-0.2.0")
    result = run(registry, tmp_path)
    assert (result.saved, result.skipped) == (2, 1)
    assert not (tmp_path / "acme.two-0.2.0.vsix").exists()
    (skipped,) = live_window.read_log(tmp_path / live_window.LOG_NAME).skipped
    assert (skipped["id"], skipped["reason"]) == ("acme.two@0.2.0", "hash_mismatch")


def test_an_archive_over_the_size_limit_is_recorded_as_too_large(tmp_path: Path) -> None:
    registry = Registry()
    registry.add("big", "one", "1.0.0", "2026-11-29T08:00:00.000000Z", b"x" * (1024 * 1024 + 1))
    result = run(registry, tmp_path, settings=Settings(_env_file=None, max_archive_size_mb=1))
    assert result.skipped == 1
    assert live_window.read_log(tmp_path / live_window.LOG_NAME).skipped[0]["reason"] == "too_large"
    assert not list(tmp_path.glob("*.vsix"))


@pytest.mark.parametrize("name", ["../evil", "a/b", "a b", "", ".hidden"])
def test_an_unsafe_name_is_recorded_and_nothing_is_written_outside_the_folder(tmp_path: Path, name: str) -> None:
    registry = Registry()
    registry.add("acme", name, "1.0.0", "2026-11-29T08:00:00.000000Z")
    folder = tmp_path / "live"
    result = run(registry, folder)
    assert result.saved == 0
    assert [r["reason"] for r in live_window.read_log(folder / live_window.LOG_NAME).skipped] == ["unsafe_name"]
    assert not list(tmp_path.rglob("*.vsix"))


def test_a_download_from_another_host_is_not_followed(tmp_path: Path) -> None:
    registry = Registry()
    registry.add("acme", "one", "1.0.0", "2026-11-29T08:00:00.000000Z", host="https://elsewhere.example.invalid")
    result = run(registry, tmp_path)
    assert result.saved == 0
    assert live_window.read_log(tmp_path / live_window.LOG_NAME).skipped[0]["reason"] == "download_host_differs_from_api_host"
    assert not any("elsewhere" in url for url in registry.requested)


def test_a_download_error_is_tried_again_on_the_next_run(tmp_path: Path) -> None:
    registry = sample_registry()
    registry.failing.add("acme.two-0.2.0")
    first = run(registry, tmp_path)
    assert (first.saved, first.skipped) == (2, 1)
    registry.failing.clear()
    second = run(registry, tmp_path, limit=50)
    assert second.saved == 1 and (tmp_path / "acme.two-0.2.0.vsix").exists()


def test_a_dry_run_changes_nothing(tmp_path: Path) -> None:
    folder = tmp_path / "live"
    result = run(sample_registry(), folder, dry_run=True)
    assert result.saved == 3
    assert not folder.exists()


def test_a_broken_log_stops_the_run_without_changing_it(tmp_path: Path) -> None:
    log = tmp_path / live_window.LOG_NAME
    log.write_text('{"type": "header"}\nnot json\n', encoding="utf-8")
    with pytest.raises(live_window.WindowError):
        run(sample_registry(), tmp_path)
    assert log.read_text(encoding="utf-8") == '{"type": "header"}\nnot json\n'


# --- freeze ---------------------------------------------------------------------------------------------------------


def test_freeze_writes_a_manifest_the_harness_accepts(tmp_path: Path) -> None:
    run(sample_registry(), tmp_path)
    manifest = tmp_path / "manifest.json"
    count, digest = live_window.freeze(tmp_path, manifest, clock=lambda: NOW)
    assert count == 3 and digest == hashlib.sha256(manifest.read_bytes()).hexdigest()
    samples, harness_digest = measure.load_manifest(manifest)
    assert harness_digest == digest
    assert {s.label for s in samples} == {"unlabelled"} and {s.kind for s in samples} == {"extension"}
    assert [s.id for s in samples] == ["live:acme.one@1.0.0", "live:acme.two@0.2.0", "live:zed.three@3.1.4"]
    assert all(Path(s.path).name.endswith(".vsix") for s in samples)
    assert json.loads(manifest.read_text(encoding="utf-8"))["window_start_utc"] == "2026-11-29T20:00:00Z"


def test_freeze_keeps_at_most_n_per_namespace_and_lists_the_rest(tmp_path: Path) -> None:
    registry = Registry()
    for number in range(7):
        registry.add("crowd", f"tool{number}", "1.0.0", f"2026-11-29T0{number}:00:00.000000Z", f"body{number}".encode())
    registry.add("solo", "one", "1.0.0", "2026-11-29T09:00:00.000000Z", b"solo")
    run(registry, tmp_path)
    manifest = tmp_path / "manifest.json"
    count, _ = live_window.freeze(tmp_path, manifest, max_per_namespace=3)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert count == 4 and data["max_per_namespace"] == 3
    assert [s["id"] for s in data["samples"]] == [
        "live:crowd.tool0@1.0.0", "live:crowd.tool1@1.0.0", "live:crowd.tool2@1.0.0", "live:solo.one@1.0.0",
    ]  # the three earliest published of the crowd, and the single one
    assert [e["id"] for e in data["excluded"]] == [f"live:crowd.tool{n}@1.0.0" for n in (3, 4, 5, 6)]
    assert all(e["reason"] == "namespace cap of 3" for e in data["excluded"])
    assert len(measure.load_manifest(manifest)[0]) == 4  # the harness reads the manifest with the extra keys


def test_a_frozen_set_is_never_overwritten(tmp_path: Path) -> None:
    run(sample_registry(), tmp_path)
    manifest = tmp_path / "manifest.json"
    live_window.freeze(tmp_path, manifest)
    before = manifest.read_bytes()
    with pytest.raises(live_window.WindowError):
        live_window.freeze(tmp_path, manifest)
    assert manifest.read_bytes() == before


def test_freeze_refuses_when_a_saved_file_changed_or_is_missing(tmp_path: Path) -> None:
    run(sample_registry(), tmp_path)
    (tmp_path / "acme.one-1.0.0.vsix").write_bytes(b"changed")
    with pytest.raises(live_window.WindowError, match="no longer matches"):
        live_window.freeze(tmp_path, tmp_path / "m.json")
    (tmp_path / "acme.one-1.0.0.vsix").unlink()
    with pytest.raises(live_window.WindowError, match="missing"):
        live_window.freeze(tmp_path, tmp_path / "m.json")
    assert not (tmp_path / "m.json").exists()


def test_freeze_refuses_an_empty_window(tmp_path: Path) -> None:
    with pytest.raises(live_window.WindowError, match="nothing is saved"):
        live_window.freeze(tmp_path, tmp_path / "m.json")


def test_the_safe_file_name_rules() -> None:
    assert live_window.safe_file_name("acme", "tool", "1.0.0-beta.1") == "acme.tool-1.0.0-beta.1.vsix"
    for bad in [("..", "x", "1"), ("a", "b/c", "1"), ("a", "b", "../1"), ("a", "b", "1/2"), ("a", "b..c", "1")]:
        assert live_window.safe_file_name(*bad) is None


# --- the index: list now, download later -----------------------------------------------------------------------------


def index(registry: Registry, index_path: Path, **options: Any):
    http, _, _ = make_http(registry)
    values = {"limit": 500, "page_size": 100, "max_pages": 5, "clock": lambda: NOW}
    values.update(options)
    try:
        return live_window.index_new(index_path, Settings(_env_file=None), http, **values)
    finally:
        http.close()


def fetch(registry: Registry, index_path: Path, folder: Path, **options: Any):
    http, _, _ = make_http(registry)
    values = {"limit": 50, "delay_s": 0.0, "clock": lambda: NOW, "sleep": lambda _s: None}
    values.update(options)
    try:
        return live_window.fetch_from_index(index_path, folder, Settings(_env_file=None), http, **values)
    finally:
        http.close()


def test_indexing_lists_new_versions_and_downloads_nothing(tmp_path: Path) -> None:
    registry = sample_registry()
    path = tmp_path / "index.jsonl"
    result = index(registry, path)
    assert result.saved == 3
    assert not any(url.endswith((".vsix", ".sha256")) for url in registry.requested)  # list only
    records, newest = live_window.read_index(path)
    assert set(records) == {"acme.one@1.0.0", "acme.two@0.2.0", "zed.three@3.1.4"} and newest == "2026-11-29T10:00:00.000000Z"
    assert records["zed.three@3.1.4"]["first_seen_utc"] == "2026-11-29T20:00:00Z"
    assert json.loads(path.read_text(encoding="utf-8").splitlines()[0])["type"] == "index_header"


def test_a_second_indexing_run_adds_only_the_new_versions(tmp_path: Path) -> None:
    registry = sample_registry()
    path = tmp_path / "index.jsonl"
    index(registry, path)
    assert index(registry, path).saved == 0
    registry.add("new", "tool", "0.0.1", "2026-11-29T11:00:00.000000Z")
    again = index(registry, path)
    assert again.saved == 1 and again.stopped_because == "reached versions that are already in the index"
    assert len(live_window.read_index(path)[0]) == 4


def test_a_new_version_of_an_indexed_extension_is_its_own_record(tmp_path: Path) -> None:
    registry = Registry()
    registry.add("acme", "one", "1.0.0", "2026-11-29T08:00:00.000000Z")
    path = tmp_path / "index.jsonl"
    index(registry, path)
    registry.items.clear()  # search shows only the latest version of each extension
    registry.add("acme", "one", "1.0.1", "2026-11-29T09:00:00.000000Z")
    index(registry, path)
    assert set(live_window.read_index(path)[0]) == {"acme.one@1.0.0", "acme.one@1.0.1"}


def test_fetching_from_the_index_downloads_what_the_log_lacks(tmp_path: Path) -> None:
    registry = sample_registry()
    path = tmp_path / "index.jsonl"
    index(registry, path)
    folder = tmp_path / "live"
    result = fetch(registry, path, folder)
    assert (result.saved, result.skipped) == (3, 0)
    assert (folder / "acme.one-1.0.0.vsix").read_bytes() == NOT_A_ZIP
    log = live_window.read_log(folder / live_window.LOG_NAME)
    assert log.window_start_utc == "2026-11-29T20:00:00Z" and len(log.saved) == 3
    again = fetch(registry, path, folder)
    assert (again.saved, again.already_seen) == (0, 3)


def test_fetching_skips_what_a_direct_collection_already_saved(tmp_path: Path) -> None:
    registry = sample_registry()
    folder = tmp_path / "live"
    run(registry, folder)
    path = tmp_path / "index.jsonl"
    index(registry, path)
    registry.requested.clear()
    assert fetch(registry, path, folder).saved == 0
    assert not any(url.endswith(".vsix") for url in registry.requested)


def test_an_index_record_is_checked_again_before_anything_is_downloaded(tmp_path: Path) -> None:
    path = tmp_path / "index.jsonl"
    good = {"id": "ok.one@1.0.0", "namespace": "ok", "name": "one", "version": "1.0.0",
            "published_utc": "2026-11-29T08:00:00Z",
            "download_url": "https://open-vsx.org/api/ok/one/1.0.0/file/ok.one-1.0.0.vsix",
            "sha256_url": "https://open-vsx.org/api/ok/one/1.0.0/file/ok.one-1.0.0.sha256"}
    records = [
        good,
        {**good, "id": "bad.name@1.0.0", "namespace": "bad", "name": "../evil"},
        {**good, "id": "other.host@1.0.0", "namespace": "other", "name": "host",
         "download_url": "https://elsewhere.example.invalid/x.vsix"},
        {"id": "broken@1.0.0", "namespace": "broken"},
    ]
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    registry = Registry()
    registry.bodies["ok.one-1.0.0"] = NOT_A_ZIP
    folder = tmp_path / "live"
    result = fetch(registry, path, folder)
    assert (result.saved, result.skipped, result.malformed) == (1, 2, 1)
    reasons = {r["id"]: r["reason"] for r in live_window.read_log(folder / live_window.LOG_NAME).skipped}
    # the log id is rebuilt from the checked fields, not copied from the record
    assert reasons == {"bad.../evil@1.0.0": "unsafe_name", "other.host@1.0.0": "download_host_differs_from_api_host"}
    assert not any("elsewhere" in url for url in registry.requested)
    assert [p.name for p in folder.glob("*.vsix")] == ["ok.one-1.0.0.vsix"]


def test_an_empty_or_broken_index_stops_the_fetch_without_changing_anything(tmp_path: Path) -> None:
    folder = tmp_path / "live"
    with pytest.raises(live_window.WindowError, match="no versions"):
        fetch(Registry(), tmp_path / "missing.jsonl", folder)
    broken = tmp_path / "broken.jsonl"
    broken.write_text("not json\n", encoding="utf-8")
    with pytest.raises(live_window.WindowError):
        fetch(Registry(), broken, folder)
    with pytest.raises(live_window.WindowError):
        index(Registry(), broken)
    assert broken.read_text(encoding="utf-8") == "not json\n" and not folder.exists()


def test_the_index_path_ends_in_a_manifest_the_harness_accepts(tmp_path: Path) -> None:
    registry = sample_registry()
    path = tmp_path / "index.jsonl"
    index(registry, path)
    folder = tmp_path / "live"
    fetch(registry, path, folder)
    live_window.freeze(folder, tmp_path / "m.json", clock=lambda: NOW)
    assert len(measure.load_manifest(tmp_path / "m.json")[0]) == 3
