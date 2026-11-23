"""Tests for the behavior fingerprint (tasks 5.1 to 5.3). Synthetic archives only, no network."""

from __future__ import annotations

import base64
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from gulyabani.archive_reader import read_archive
from gulyabani.db import open_db, run_migrations
from gulyabani.filter import fingerprint as fp_module
from gulyabani.filter.fingerprint import (
    FingerprintError,
    blob_decoded_size,
    compute_fingerprint,
    ensure_version_rows,
    extract_endpoints,
    extract_file_paths,
    find_child_process_calls,
    fingerprint_for_version,
    has_encoded_blob,
    has_eval_chain,
    load_fingerprint,
    split_version_id,
    store_fingerprint,
)
from gulyabani.models import ArchiveContents, Fingerprint
from tests.conftest import make_vsix

VID = "acme.tool@1.0.0"
MANIFEST = "extension/package.json"


def archive_of(files: dict[str, str | bytes], manifest: dict | None = None) -> ArchiveContents:
    all_files: dict[str, str | bytes] = {MANIFEST: json.dumps(manifest or {"name": "tool"})}
    all_files.update(files)
    return read_archive(make_vsix(all_files))


def fingerprint_of(files: dict[str, str | bytes], **kwargs) -> Fingerprint:
    return compute_fingerprint(VID, archive_of(files, kwargs.pop("manifest", None)), **kwargs)


# --- 5.1 endpoints ------------------------------------------------------------------


def test_endpoints_from_urls_and_ips() -> None:
    text = (
        'fetch("https://Api.Example.invalid:8443/x"); ws("wss://user:pw@sock.example.invalid/");'
        ' const ip = "10.1.2.3"; http://localhost:3000/a ftp://files.example.invalid.'
    )
    assert extract_endpoints(text) == [
        "10.1.2.3",
        "api.example.invalid",
        "files.example.invalid",
        "localhost",
        "sock.example.invalid",
    ]


def test_endpoints_ipv6_in_brackets_and_dedup() -> None:
    text = "http://[::1]:80/ http://127.0.0.1/ 127.0.0.1"
    assert extract_endpoints(text) == ["127.0.0.1", "::1"]


def test_endpoints_skip_runtime_built_hosts_and_bad_octets() -> None:
    assert extract_endpoints("`http://${host}/x` 999.1.1.1 1.2.3 1.2.3.4.5") == []


def test_endpoints_empty_text() -> None:
    assert extract_endpoints("") == []


# --- 5.1 file paths -----------------------------------------------------------------


def test_file_paths_from_string_literals() -> None:
    text = (
        "a('/etc/passwd'); b(\"~/.ssh/id_rsa\"); c('C:\\\\Users\\\\x'); d(`/tmp/a`); "
        "e('~'); f('hello world'); g('/'); h('//cdn'); i('relative/path')"
    )
    assert extract_file_paths(text) == ["/etc/passwd", "/tmp/a", "C:\\Users\\x", "~", "~/.ssh/id_rsa"]


def test_file_paths_ignore_overlong_values() -> None:
    assert extract_file_paths("x('/" + "a" * 300 + "')") == []


# --- 5.1 child_process --------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("const { exec } = require('child_process'); exec('ls');", ["exec"]),
        ("const { exec: run } = require(\"node:child_process\"); run('ls');", ["exec"]),
        ("import { spawn as go } from 'child_process'; go('ls');", ["spawn"]),
        ("const cp = require('child_process'); cp.execFile('a'); cp.fork('b');", ["execFile", "fork"]),
        ("import * as cp from 'child_process'; cp.spawnSync('a');", ["spawn"]),
        ("const { execSync } = require('child_process'); execSync('ls');", ["exec"]),
        ("import { spawnSync as go } from 'child_process'; go('ls');", ["spawn"]),
        ("require('child_process').exec('ls')", ["exec"]),
        ("import cp from 'node:child_process'; cp . exec ('x')", ["exec"]),
    ],
)
def test_child_process_calls_found(source: str, expected: list[str]) -> None:
    assert find_child_process_calls(source) == expected


@pytest.mark.parametrize(
    "source",
    [
        "const m = /a/.exec('abc'); re.exec(s); spawn('x');",  # no child_process import
        "const { exec } = require('child_process'); re.exec('abc');",  # imported, but never called
        "const cp = require('child_process'); other.exec('a');",  # a different object
        "const { exec } = require('child_process'); obj.exec('a');",
        "// mentions child_process only in a comment",
    ],
)
def test_child_process_not_reported(source: str) -> None:
    assert find_child_process_calls(source) == []


def test_child_process_in_minified_code() -> None:
    source = 'var e=require("child_process");e.exec("whoami");'
    assert find_child_process_calls(source) == ["exec"]


# --- 5.1 fingerprint ----------------------------------------------------------------


def test_fingerprint_all_fields_populated() -> None:
    code = (
        "const cp = require('child_process');\n"
        "cp.exec('ls'); fetch('https://api.example.invalid/x'); read('/etc/hosts');\n"
    )
    fp = fingerprint_of(
        {"extension/out/main.js": code},
        manifest={"activationEvents": ["onStartupFinished", "onCommand:x"]},
        published_with_trusted_publishing=True,
    )
    assert fp.extension_id == VID
    assert fp.network_refs == ["api.example.invalid"]
    assert fp.file_path_refs == ["/etc/hosts"]
    assert fp.child_process_calls == ["extension/out/main.js:exec"]
    assert fp.activation_events == ["onStartupFinished", "onCommand:x"]
    assert fp.published_with_trusted_publishing is True
    assert fp.has_obfuscation is False
    assert fp.has_native_binary is False


def test_fingerprint_of_empty_archive() -> None:
    fp = fingerprint_of({})
    assert fp == Fingerprint(VID, [], [], [], [], False, False, False)


def test_identical_archive_gives_identical_fingerprint() -> None:
    files = {"extension/a.js": "fetch('http://b.example.invalid')", "extension/b.js": "x('/tmp/y')"}
    assert fingerprint_of(files) == fingerprint_of(dict(reversed(list(files.items()))))


def test_only_executable_code_is_scanned() -> None:
    fp = fingerprint_of(
        {
            "extension/README.md": "see https://docs.example.invalid and /etc/passwd",
            "extension/data.json": '{"u": "https://json.example.invalid"}',
            "extension/a.py": "requests.get('https://py.example.invalid')",
        },
        manifest={"homepage": "https://home.example.invalid"},
    )
    assert fp.network_refs == ["py.example.invalid"]
    assert fp.file_path_refs == []


def test_child_process_only_checked_in_script_files() -> None:
    code = "import child_process\nchild_process.exec('x')"
    assert fingerprint_of({"extension/a.py": code}).child_process_calls == []


def test_activation_events_ignore_non_strings_and_duplicates() -> None:
    fp = fingerprint_of({}, manifest={"activationEvents": ["*", 5, None, "*", "onView:a"]})
    assert fp.activation_events == ["*", "onView:a"]


@pytest.mark.parametrize("value", [None, "onStartupFinished", {"a": 1}])
def test_activation_events_wrong_type_gives_empty_list(value: object) -> None:
    assert fingerprint_of({}, manifest={"activationEvents": value}).activation_events == []


def test_manifest_with_byte_order_mark_is_read() -> None:
    raw = make_vsix({MANIFEST: "\ufeff" + json.dumps({"activationEvents": ["*"]})})
    fp = compute_fingerprint(VID, read_archive(raw))
    assert fp.activation_events == ["*"]


def test_missing_manifest_raises() -> None:
    archive = ArchiveContents(entries={}, raw_bytes=b"", size_bytes=0)
    with pytest.raises(FingerprintError, match="package.json"):
        compute_fingerprint(VID, archive)


@pytest.mark.parametrize("manifest_text", ["not json", "[1, 2]"])
def test_bad_manifest_raises(manifest_text: str) -> None:
    from gulyabani.models import ArchiveEntry

    archive = ArchiveContents(
        entries={MANIFEST: ArchiveEntry(MANIFEST, manifest_text)}, raw_bytes=b"", size_bytes=0
    )
    with pytest.raises(FingerprintError):
        compute_fingerprint(VID, archive)


def test_unreadable_source_file_adds_nothing() -> None:
    """Limit: a .js file that is not UTF-8 stays bytes and is not fingerprinted."""
    fp = fingerprint_of({"extension/bad.js": b"\xff\xfefetch('http://hidden.example.invalid')"})
    assert fp.network_refs == []


def test_dense_single_line_file_is_fingerprinted() -> None:
    code = "var a=require('child_process');" + "x=1;" * 50_000 + "a.spawn('x');fetch('http://q.example.invalid')"
    fp = fingerprint_of({"extension/dist/bundle.js": code})
    assert fp.child_process_calls == ["extension/dist/bundle.js:spawn"]
    assert fp.network_refs == ["q.example.invalid"]


# --- 5.2 obfuscation ----------------------------------------------------------------


def test_blob_decoded_size_formulas() -> None:
    assert blob_decoded_size("A" * 100) == 100 // 2  # only hex digits: hex
    assert blob_decoded_size("g" * 100) == 75  # base64
    assert blob_decoded_size("g" * 98 + "==") == 73


def test_base64_blob_at_and_below_threshold() -> None:
    # Req 5.2: the decoded size must EXCEED the threshold (audit A12, same rule as static_rules).
    alphabet = "ghijklmnopqrstuvwxyz"
    assert has_encoded_blob((alphabet * 40)[:684], 512) is True  # 684 * 3 // 4 == 513
    assert has_encoded_blob((alphabet * 40)[:683], 512) is False  # 683 * 3 // 4 == 512: exactly at the threshold
    assert has_encoded_blob((alphabet * 40)[:682], 512) is False  # 511


def test_hex_blob_at_and_below_threshold() -> None:
    digits = "0123456789abcdef"
    assert has_encoded_blob((digits * 70)[:1026], 512) is True  # 513 bytes
    assert has_encoded_blob((digits * 70)[:1024], 512) is False  # 512 bytes: exactly at the threshold
    assert has_encoded_blob((digits * 70)[:1022], 512) is False


def test_hex_is_measured_as_hex_not_base64() -> None:
    """700 hex digits decode to 350 bytes; the base64 formula would say 525."""
    assert has_encoded_blob(("0123456789abcdef" * 50)[:700], 512) is False


def test_short_run_is_never_a_blob() -> None:
    assert has_encoded_blob("a1b2c3d4" * 7, 0) is False  # 56 characters
    assert has_encoded_blob("a1b2c3d4" * 8, 0) is True  # 64 characters, threshold 0


def test_threshold_is_configurable() -> None:
    run = "ghijklmnop" * 10
    assert has_encoded_blob(run, 512) is False
    assert has_encoded_blob(run, 70) is True


def test_banner_of_repeated_characters_is_not_a_blob() -> None:
    assert has_encoded_blob("/" * 2000, 512) is False
    assert has_encoded_blob("a" * 2000, 512) is False


def test_blob_broken_by_other_characters_is_not_contiguous() -> None:
    text = ("ghijklmnop" * 40 + " ") * 2  # two 400-character runs, each decodes to 300 bytes
    assert has_encoded_blob(text, 512) is False


def test_real_base64_payload_sets_flag() -> None:
    payload = base64.b64encode(bytes(range(256)) * 4).decode()
    fp = fingerprint_of({"extension/a.js": f"eval(atob('{payload}'))"})
    assert fp.has_obfuscation is True


def test_blob_in_markdown_is_ignored() -> None:
    payload = base64.b64encode(bytes(range(256)) * 4).decode()
    assert fingerprint_of({"extension/README.md": payload}).has_obfuscation is False


def test_embedded_image_counts_as_blob() -> None:
    """Limit: legitimate embedded data looks the same as a hidden payload."""
    payload = base64.b64encode(bytes(range(256)) * 4).decode()
    fp = fingerprint_of({"extension/a.js": f"const img = 'data:image/png;base64,{payload}';"})
    assert fp.has_obfuscation is True


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("eval(eval(x))", True),
        ("eval (  eval(x) )", True),
        ("eval(atob(x), eval(y))", True),
        ("eval(a + (b * eval(c)))", True),
        ("eval(\"eval('x')\")", True),
        ("eval(`eval(x)`)", True),
        ("eval(x)", False),
        ("eval(a); eval(b);", False),
        ("eval(a);\neval(b)", False),
        ("window.eval(a); other.eval(b)", False),
        ("scope.$eval(scope.$eval(x))", False),
        ("myeval(myeval(x))", False),
        ("eval(a, ':('); eval(b)", False),  # an unbalanced bracket in a string is ignored
        ("f(eval(a)); g(eval(b))", False),
        ("'eval(eval(x))'", False),  # only inside a string, never called
        ("", False),
    ],
)
def test_eval_chain(source: str, expected: bool) -> None:
    assert has_eval_chain(source) is expected


def test_eval_chain_unterminated_string_does_not_hang() -> None:
    assert has_eval_chain("eval(a, 'oops\n eval(b)") is True  # the newline ends the string


def test_eval_chain_sets_flag_for_script_files_only() -> None:
    assert fingerprint_of({"extension/a.js": "eval(eval(x))"}).has_obfuscation is True
    assert fingerprint_of({"extension/a.py": "eval(eval(x))"}).has_obfuscation is False


def test_eval_chain_long_input_is_linear() -> None:
    assert has_eval_chain("eval(" * 20_000 + ")" * 20_000) is True
    assert has_eval_chain("(" * 100_000 + "eval(x)") is False


@pytest.mark.parametrize("ext", [".node", ".exe", ".dll", ".so", ".dylib", ".wasm", ".NODE"])
def test_native_binary_extensions(ext: str) -> None:
    assert fingerprint_of({f"extension/bin/thing{ext}": b"\x00\x01"}).has_native_binary is True


@pytest.mark.parametrize("name", ["a.png", "a.jpg", "a.svg", "a.ico", "a.woff", "a.woff2", "a.ttf", "a.js", "node"])
def test_images_fonts_and_others_are_not_native(name: str) -> None:
    assert fingerprint_of({f"extension/{name}": b"\x00\x01"}).has_native_binary is False


# --- 5.3 storage --------------------------------------------------------------------


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = open_db(tmp_path / "fp.db")
    run_migrations(connection)
    yield connection
    connection.close()


def sample_fp(version_id: str = VID, **overrides) -> Fingerprint:
    base = dict(
        extension_id=version_id,
        network_refs=["a.example.invalid"],
        file_path_refs=["/tmp/x"],
        child_process_calls=["extension/a.js:exec"],
        activation_events=["*"],
        has_obfuscation=True,
        has_native_binary=False,
        published_with_trusted_publishing=True,
    )
    base.update(overrides)
    return Fingerprint(**base)


def test_split_version_id() -> None:
    assert split_version_id("acme.tool@1.2.3-beta.1") == ("acme.tool", "1.2.3-beta.1")


@pytest.mark.parametrize("bad", ["", "acme.tool", "@1.0.0", "acme@1.0.0", "a.b@1@2", "a.b @1"])
def test_split_version_id_rejects_bad_ids(bad: str) -> None:
    with pytest.raises(FingerprintError):
        split_version_id(bad)


def test_store_and_load_round_trip(conn: sqlite3.Connection) -> None:
    fp = sample_fp()
    store_fingerprint(conn, VID, fp)
    assert load_fingerprint(conn, VID) == fp


def test_store_creates_parent_rows(conn: sqlite3.Connection) -> None:
    store_fingerprint(conn, VID, sample_fp())
    assert conn.execute("SELECT id FROM extensions").fetchall() == [("acme.tool",)]
    row = conn.execute("SELECT extension_id, semver FROM extension_versions WHERE id=?", (VID,)).fetchone()
    assert row == ("acme.tool", "1.0.0")


def test_existing_rows_are_not_overwritten(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO extensions (id, display_name, fetched_at) VALUES ('acme.tool', 'Keep me', 't')"
    )
    ensure_version_rows(conn, VID)
    ensure_version_rows(conn, VID)
    assert conn.execute("SELECT display_name FROM extensions").fetchall() == [("Keep me",)]
    assert conn.execute("SELECT COUNT(*) FROM extension_versions").fetchone() == (1,)


def test_storing_again_replaces(conn: sqlite3.Connection) -> None:
    store_fingerprint(conn, VID, sample_fp(has_obfuscation=True))
    store_fingerprint(conn, VID, sample_fp(has_obfuscation=False))
    assert load_fingerprint(conn, VID).has_obfuscation is False  # type: ignore[union-attr]
    assert conn.execute("SELECT COUNT(*) FROM fingerprints").fetchone() == (1,)


def test_load_missing_returns_none(conn: sqlite3.Connection) -> None:
    assert load_fingerprint(conn, VID) is None


def test_load_unreadable_row_returns_none(conn: sqlite3.Connection) -> None:
    ensure_version_rows(conn, VID)
    # Named columns: migration 004 added two more (archive_sha256, min_blob_decoded_bytes).
    conn.execute(
        "INSERT INTO fingerprints (version_id, fingerprint_json, computed_at) VALUES (?, ?, 't')", (VID, "{not json")
    )
    assert load_fingerprint(conn, VID) is None
    conn.execute("UPDATE fingerprints SET fingerprint_json = '{\"extension_id\": \"x\"}'")
    assert load_fingerprint(conn, VID) is None


def test_failed_store_leaves_nothing(conn: sqlite3.Connection) -> None:
    with pytest.raises(FingerprintError):
        store_fingerprint(conn, "bad id", sample_fp())
    assert conn.execute("SELECT COUNT(*) FROM extensions").fetchone() == (0,)
    assert conn.execute("SELECT COUNT(*) FROM fingerprints").fetchone() == (0,)


def test_store_rolls_back_when_the_write_fails(conn: sqlite3.Connection, monkeypatch) -> None:
    monkeypatch.setattr(fp_module, "asdict", lambda _fp: {"x": object()})  # not JSON-serializable
    with pytest.raises(TypeError):
        store_fingerprint(conn, VID, sample_fp())
    assert conn.execute("SELECT COUNT(*) FROM extension_versions").fetchone() == (0,)


def test_computed_fingerprint_is_stored_then_reused(conn: sqlite3.Connection, monkeypatch) -> None:
    archive = archive_of({"extension/a.js": "fetch('http://a.example.invalid')"})
    first = fingerprint_for_version(conn, VID, archive)
    assert first.reused is False and first.fingerprint is not None
    assert load_fingerprint(conn, VID) == first.fingerprint

    calls: list[str] = []
    real = fp_module.compute_fingerprint
    monkeypatch.setattr(
        fp_module, "compute_fingerprint", lambda *a, **k: calls.append("x") or real(*a, **k)
    )
    second = fingerprint_for_version(conn, VID, archive)
    assert calls == []  # the stored fingerprint was used, not recomputed
    assert second.reused is True
    assert second.fingerprint == first.fingerprint


def test_failed_computation_stores_nothing_and_excludes_version(
    conn: sqlite3.Connection, caplog: pytest.LogCaptureFixture
) -> None:
    broken = ArchiveContents(entries={}, raw_bytes=b"", size_bytes=0)  # no manifest
    result = fingerprint_for_version(conn, VID, broken)
    assert result.fingerprint is None
    assert result.excluded_from_possession is True
    assert result.error and "package.json" in result.error
    assert "Fingerprint failed" in caplog.text
    assert conn.execute("SELECT COUNT(*) FROM fingerprints").fetchone() == (0,)


def test_unexpected_error_is_wrapped(monkeypatch) -> None:
    def boom(_text: str) -> list[str]:
        raise RuntimeError("boom")

    monkeypatch.setattr(fp_module, "extract_endpoints", boom)
    with pytest.raises(FingerprintError, match="RuntimeError"):
        fingerprint_of({"extension/a.js": "x"})
