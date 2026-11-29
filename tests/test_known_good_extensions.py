"""Tests for scripts/kg.py. No network: resolving and saving are replaced by fakes."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import known_good_extensions as kg  # noqa: E402
import measure  # noqa: E402
from gulyabani.ingester import ExtensionMeta, ExtensionNotFoundError  # noqa: E402

NOW = datetime(2026, 11, 29, 15, 0, 0, tzinfo=UTC)
LIST = ("alpha.one", "beta.two", "gamma.three")


def clock() -> datetime:
    return NOW


def meta(namespace: str, name: str) -> ExtensionMeta:
    return ExtensionMeta(
        namespace=namespace, name=name, version="1.0.0", display_name="", description="", verified=True,
        published_by=None, published_with_trusted_publishing=False, timestamp="2026-11-01T00:00:00Z",
        repository=None, download_url="https://example.test/x.vsix", sha256_url="https://example.test/x.sha256",
        all_versions={},
    )


def make_fakes(folder: Path, missing: tuple[str, ...] = (), too_large: tuple[str, ...] = ()):
    def resolve(namespace: str, name: str) -> ExtensionMeta:
        if f"{namespace}.{name}" in missing:
            raise ExtensionNotFoundError("not found", status_code=404)
        return meta(namespace, name)

    def save(m: ExtensionMeta, now: datetime) -> dict:
        ident = f"{m.namespace}.{m.name}@{m.version}"
        base = {"id": ident, "extension": f"{m.namespace}.{m.name}", "version": m.version,
                "published_utc": m.timestamp}
        if f"{m.namespace}.{m.name}" in too_large:
            return {**base, "type": "skipped", "reason": "too_large", "recorded_utc": "t"}
        raw = f"archive of {ident}".encode()
        file_name = f"{m.namespace}.{m.name}-{m.version}.vsix"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / file_name).write_bytes(raw)
        return {**base, "type": "sample", "file": file_name, "sha256": hashlib.sha256(raw).hexdigest(),
                "size_bytes": len(raw), "downloaded_utc": "t"}

    return resolve, save


def test_fetch_saves_all_and_logs_everything(tmp_path: Path) -> None:
    folder = tmp_path / "good"
    resolve, save = make_fakes(folder)
    saved, failed = kg.fetch_all(folder, resolve, save, LIST, clock)
    assert (saved, failed) == (3, 0)
    records = kg.read_log(folder / kg.LOG_NAME)
    assert records[0]["type"] == "header" and records[0]["extensions"] == list(LIST)
    assert [r["type"] for r in records[1:]] == ["sample"] * 3


def test_missing_and_large_extensions_are_recorded_not_replaced(tmp_path: Path) -> None:
    folder = tmp_path / "good"
    resolve, save = make_fakes(folder, missing=("beta.two",), too_large=("gamma.three",))
    saved, failed = kg.fetch_all(folder, resolve, save, LIST, clock)
    assert (saved, failed) == (1, 2)
    manifest = tmp_path / "m.json"
    kg.freeze(folder, manifest, clock)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert [s["id"] for s in data["samples"]] == ["known-good:alpha.one@1.0.0"]
    assert {e["id"] for e in data["excluded"]} == {"known-good:beta.two", "known-good:gamma.three"}


def test_fetch_runs_once(tmp_path: Path) -> None:
    folder = tmp_path / "good"
    resolve, save = make_fakes(folder)
    kg.fetch_all(folder, resolve, save, LIST, clock)
    with pytest.raises(kg.SetError, match="fetched once"):
        kg.fetch_all(folder, resolve, save, LIST, clock)


def test_freeze_is_accepted_by_the_measurement_harness(tmp_path: Path) -> None:
    folder = tmp_path / "good"
    resolve, save = make_fakes(folder)
    kg.fetch_all(folder, resolve, save, LIST, clock)
    manifest = tmp_path / "m.json"
    count, digest = kg.freeze(folder, manifest, clock)
    assert count == 3 and len(digest) == 64
    loaded = measure.load_manifest(manifest)
    assert loaded is not None
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert {s["label"] for s in data["samples"]} == {"known_good"}
    assert {s["kind"] for s in data["samples"]} == {"extension"}


def test_freeze_not_repeated(tmp_path: Path) -> None:
    folder = tmp_path / "good"
    resolve, save = make_fakes(folder)
    kg.fetch_all(folder, resolve, save, LIST, clock)
    manifest = tmp_path / "m.json"
    kg.freeze(folder, manifest, clock)
    with pytest.raises(kg.SetError, match="never changed"):
        kg.freeze(folder, manifest, clock)


def test_freeze_refuses_a_changed_file(tmp_path: Path) -> None:
    folder = tmp_path / "good"
    resolve, save = make_fakes(folder)
    kg.fetch_all(folder, resolve, save, LIST, clock)
    (folder / "alpha.one-1.0.0.vsix").write_bytes(b"tampered")
    with pytest.raises(kg.SetError, match="no longer matches"):
        kg.freeze(folder, tmp_path / "m.json", clock)


def test_freeze_needs_a_log(tmp_path: Path) -> None:
    with pytest.raises(kg.SetError, match="nothing is fetched"):
        kg.freeze(tmp_path / "empty", tmp_path / "m.json", clock)


def test_the_fixed_list_is_ten_distinct_names() -> None:
    assert len(kg.KNOWN_GOOD_EXTENSIONS) == 10
    assert len({e.casefold() for e in kg.KNOWN_GOOD_EXTENSIONS}) == 10
    assert "redhat.vscode-yaml" not in kg.KNOWN_GOOD_EXTENSIONS


def test_the_held_out_set_is_ten_new_extensions_and_shares_none_with_the_development_set() -> None:
    held = kg.HELD_OUT_EXTENSIONS
    assert len(held) == 10 and len(set(held)) == 10
    lowered = {e.lower() for e in held}
    assert lowered.isdisjoint({e.lower() for e in kg.KNOWN_GOOD_EXTENSIONS})
    assert "redhat.vscode-yaml" not in lowered  # used while developing the rules


def test_the_held_out_set_has_its_own_folder_and_manifest() -> None:
    assert kg.HELD_OUT_DIR != kg.DEFAULT_DIR
    assert kg.HELD_OUT_MANIFEST != kg.DEFAULT_MANIFEST
