"""Tests for the contract sample collector, `scripts/contract_samples.py` (Group D).

Claims: both sets are saved as bytes from allowed hosts only, a name inside the archive that does not fit the strict
pattern is never written, a file that is missing at the release tag is recorded as failed and never replaced, fetch
runs once, and a freeze writes a manifest the harness accepts, refuses to be repeated and refuses to hide a changed
file. No real network: the fetch function is replaced by a fake. Synthetic bytes only.
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from scripts import contract_samples as cs
from scripts import measure

NOW = datetime(2026, 11, 29, 20, 0, 0, tzinfo=UTC)
COMMIT = "a" * 40
TAG = "v5.7.0"
SOURCE = b"pragma solidity ^0.4.24; contract C {}\n"


def make_zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class FakeNetwork:
    def __init__(self, missing: tuple[str, ...] = ()) -> None:
        self.requested: list[str] = []
        self.missing = missing
        self.zip = make_zip({
            f"smartbugs-curated-{COMMIT}/dataset/reentrancy/dao.sol": SOURCE,
            f"smartbugs-curated-{COMMIT}/dataset/access_control/wallet.sol": SOURCE + b"// two\n",
            f"smartbugs-curated-{COMMIT}/dataset/reentrancy/../../evil.sol": b"must not be written",
            f"smartbugs-curated-{COMMIT}/dataset/Bad Category/x.sol": b"must not be written",
            f"smartbugs-curated-{COMMIT}/README.md": b"not a contract",
        })

    def __call__(self, url: str, max_bytes: int) -> bytes:
        self.requested.append(url)
        if url.endswith("/commits/main"):
            return json.dumps({"sha": COMMIT}).encode()
        if url.endswith("/releases/latest"):
            return json.dumps({"tag_name": TAG}).encode()
        if url.startswith("https://codeload.github.com/"):
            return self.zip
        if url.startswith("https://raw.githubusercontent.com/"):
            path = url.split(f"/{TAG}/contracts/", 1)[1]
            if path in self.missing:
                raise cs.SampleError("raw.githubusercontent.com answered HTTP 404")
            return b"// SPDX-License-Identifier: MIT\n" + path.encode() + b"\n"
        raise AssertionError(f"unexpected url {url}")


def fetched(tmp_path: Path, missing: tuple[str, ...] = ()) -> tuple[Path, FakeNetwork]:
    folder = tmp_path / "contracts"
    network = FakeNetwork(missing)
    cs.fetch_all(folder, network, lambda: NOW)
    return folder, network


def test_fetch_saves_both_sets_and_records_the_pins(tmp_path: Path) -> None:
    folder, _ = fetched(tmp_path)
    header, saved, failed = cs.read_log(folder)
    assert header["smartbugs_commit"] == COMMIT and header["openzeppelin_tag"] == TAG
    assert failed == []
    ids = {record["id"] for record in saved}
    assert {"sb:reentrancy/dao.sol", "sb:access_control/wallet.sol"} <= ids
    assert {f"oz:{path}" for path in cs.OPENZEPPELIN_FILES} <= ids
    assert len(saved) == 2 + len(cs.OPENZEPPELIN_FILES)
    for record in saved:
        assert hashlib.sha256((folder / record["file"]).read_bytes()).hexdigest() == record["sha256"]


def test_names_that_do_not_fit_the_pattern_are_never_written(tmp_path: Path) -> None:
    folder, _ = fetched(tmp_path)
    assert not (tmp_path / "evil.sol").exists()
    assert not (folder / "evil.sol").exists()
    assert sorted(p.name for p in (folder / "smartbugs").iterdir()) == ["access_control__wallet.sol", "reentrancy__dao.sol"]


def test_only_allowed_https_hosts_are_read() -> None:
    with pytest.raises(cs.SampleError, match="not an allowed host"):
        cs.https_fetch("https://example.com/file.sol", 100)
    with pytest.raises(cs.SampleError, match="not an allowed host"):
        cs.https_fetch("http://raw.githubusercontent.com/file.sol", 100)


def test_a_file_missing_at_the_tag_is_failed_and_never_replaced(tmp_path: Path) -> None:
    folder, _ = fetched(tmp_path, missing=("utils/Create2.sol",))
    _, saved, failed = cs.read_log(folder)
    assert [record["id"] for record in failed] == ["oz:utils/Create2.sol"]
    assert "404" in failed[0]["error"]
    assert "oz:utils/Create2.sol" not in {record["id"] for record in saved}
    assert len(saved) == 2 + len(cs.OPENZEPPELIN_FILES) - 1


def test_fetch_runs_once(tmp_path: Path) -> None:
    folder, network = fetched(tmp_path)
    count = len(network.requested)
    with pytest.raises(cs.SampleError, match="fetched once"):
        cs.fetch_all(folder, network, lambda: NOW)
    assert len(network.requested) == count


def test_a_bad_commit_or_tag_answer_stops_the_run(tmp_path: Path) -> None:
    def bad_commit(url: str, max_bytes: int) -> bytes:
        return b'{"sha": "not-a-commit"}'

    with pytest.raises(cs.SampleError, match="commit"):
        cs.fetch_all(tmp_path / "a", bad_commit, lambda: NOW)

    def bad_tag(url: str, max_bytes: int) -> bytes:
        return json.dumps({"sha": COMMIT, "tag_name": "../evil"}).encode()

    with pytest.raises(cs.SampleError, match="tag"):
        cs.fetch_all(tmp_path / "b", bad_tag, lambda: NOW)


def test_freeze_writes_a_manifest_the_harness_accepts(tmp_path: Path) -> None:
    folder, _ = fetched(tmp_path, missing=("utils/Create2.sol",))
    manifest = tmp_path / "contracts-manifest.json"
    count, digest = cs.freeze(folder, manifest, lambda: NOW)
    samples, harness_digest = measure.load_manifest(manifest)
    assert count == len(samples) == 2 + len(cs.OPENZEPPELIN_FILES) - 1
    assert digest == harness_digest
    by_id = {sample.id: sample for sample in samples}
    assert by_id["sb:reentrancy/dao.sol"].label == "known_bad"
    assert by_id["oz:token/ERC20/ERC20.sol"].label == "known_good"
    assert all(sample.kind == "contract" for sample in samples)
    assert COMMIT in by_id["sb:reentrancy/dao.sol"].reason and TAG in by_id["oz:token/ERC20/ERC20.sol"].reason
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert data["excluded"] == [{"id": "oz:utils/Create2.sol", "reason": "raw.githubusercontent.com answered HTTP 404"}]


def test_freeze_is_never_repeated(tmp_path: Path) -> None:
    folder, _ = fetched(tmp_path)
    manifest = tmp_path / "contracts-manifest.json"
    cs.freeze(folder, manifest, lambda: NOW)
    with pytest.raises(cs.SampleError, match="already exists"):
        cs.freeze(folder, manifest, lambda: NOW)


def test_freeze_refuses_a_changed_file(tmp_path: Path) -> None:
    folder, _ = fetched(tmp_path)
    (folder / "smartbugs" / "reentrancy__dao.sol").write_bytes(b"changed after the fetch")
    with pytest.raises(cs.SampleError, match="no longer matches"):
        cs.freeze(folder, tmp_path / "contracts-manifest.json", lambda: NOW)
    assert not (tmp_path / "contracts-manifest.json").exists()


def test_freeze_needs_a_log(tmp_path: Path) -> None:
    with pytest.raises(cs.SampleError, match="run fetch first"):
        cs.freeze(tmp_path / "empty", tmp_path / "m.json", lambda: NOW)
