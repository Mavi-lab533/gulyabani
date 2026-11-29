"""Preservation tests for defect 1: binary, known-extension and packaging entries must not change.

Code paths: gulyabani/archive_reader.py (`_decode`, `unread_reason`, `unscanned_reason`),
gulyabani/sensitive_lines.py (`unread_files`), gulyabani/filter/static_rules.py (`scan_archive`, `_scan_error`),
gulyabani/pipeline.py (`run_scan`), gulyabani/xray_card.py ("Files not read").

These tests describe behavior that is correct today and must stay correct after the fix. They pass on the
unfixed code and carry no xfail mark:
- `.exe`, `.dll`, `.node`, `.wasm`, `.so`, `.dylib` entries and entries with a NUL byte stay bytes, are labelled
  `binary` ("binary file"), and make the verdict "Could not be checked", never clean (Req 2.2, 2.4, 3.4).
- Known text extensions still decode (also with a NUL byte), and still give `too_large` or `undecodable`
  with a `scan_error` signal (Req 3.1, 3.5).
- Images, fonts and packaging files stay out of the unread list (Req 3.2, 3.3).

Synthetic, harmless data only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.archive_reader import (
    IMAGE_FONT_EXTENSIONS,
    TEXT_EXTENSIONS,
    unread_reason,
    unscanned_reason,
)
from gulyabani.filter import static_rules
from gulyabani.pipeline import run_scan
from gulyabani.sensitive_lines import unread_files
from tests.court_helpers import archive_of, settings_with
from tests.pipeline_helpers import HARMLESS, make_deps, scan_settings

SMALL_CAP = 64
NATIVE_EXTENSIONS = [".exe", ".dll", ".node", ".wasm", ".so", ".dylib"]
PLAIN_BYTES = b"harmless test bytes, plain ASCII only\n"


def entry_of(path: str, data: bytes, cap: int = 5_242_880):  # type: ignore[no-untyped-def]
    archive = archive_of({path: data}, max_text_file_bytes=cap)
    return archive, archive.entries[path]


def scan_error_paths(path: str, data: bytes, cap: int) -> list[str]:
    archive = archive_of({path: data}, max_text_file_bytes=cap)
    signals = static_rules.scan_archive(archive, settings_with(max_text_file_bytes=cap))
    return [
        s.file_path or "" for s in signals
        if s.signal_type == "scan_error" and s.extra.get("could_not_be_checked") is True
    ]


def full_scan(tmp_path: Path, extra: dict[str, str | bytes]):  # type: ignore[no-untyped-def]
    files = {**HARMLESS, **extra}
    return run_scan("acme.tool", None, True, scan_settings(tmp_path), deps=make_deps(files))


# --- binary stays unread (explicit request: .exe, .dll, .node, .wasm, plus .so, .dylib) -------------------------


@pytest.mark.parametrize("ext", NATIVE_EXTENSIONS)
def test_a_native_extension_stays_bytes_and_is_labelled_binary(ext: str) -> None:
    path = f"extension/lib/x{ext}"
    archive, entry = entry_of(path, PLAIN_BYTES)
    assert not entry.is_text and isinstance(entry.content, bytes)
    assert unread_reason(path, entry) == "binary"
    listed = unread_files(archive, settings_with(), set())
    assert [(u.path, u.reason) for u in listed] == [(path, "binary")]


@pytest.mark.parametrize("ext", NATIVE_EXTENSIONS)
def test_a_native_extension_makes_a_full_scan_could_not_be_checked_never_clean(tmp_path: Path, ext: str) -> None:
    path = f"extension/lib/x{ext}"
    card = full_scan(tmp_path, {path: PLAIN_BYTES})
    assert card.verdict.verdict == "unscanned"
    assert card.verdict.verdict != "clean"
    text = card.to_text()
    assert "Verdict: Could not be checked (unscanned)" in text
    assert f"Files not read: {path} (binary file)" in text
    assert json.loads(card.to_output_json())["verdict"]["verdict"] == "could_not_be_checked"
    assert [(u.path, u.reason) for u in card.verdict.coverage.unread_files] == [(path, "binary")]  # type: ignore[union-attr]


# --- NUL stays unread ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["extension/data.bin", "extension/blob"])
def test_a_nul_file_without_a_text_extension_stays_bytes_and_is_labelled_binary(path: str) -> None:
    archive, entry = entry_of(path, b"\x00\x01")
    assert not entry.is_text and isinstance(entry.content, bytes)
    assert unread_reason(path, entry) == "binary"
    assert [(u.path, u.reason) for u in unread_files(archive, settings_with(), set())] == [(path, "binary")]


@pytest.mark.parametrize("path", ["extension/data.bin", "extension/blob"])
def test_a_nul_file_makes_a_full_scan_could_not_be_checked_never_clean(tmp_path: Path, path: str) -> None:
    card = full_scan(tmp_path, {path: b"\x00\x01"})
    assert card.verdict.verdict == "unscanned"
    text = card.to_text()
    assert "Verdict: Could not be checked (unscanned)" in text
    assert f"Files not read: {path} (binary file)" in text
    assert json.loads(card.to_output_json())["verdict"]["verdict"] == "could_not_be_checked"


@pytest.mark.parametrize("path", ["extension/lib/x.dll", "extension/blob"])
def test_an_archive_with_only_binary_files_still_has_no_readable_source(tmp_path: Path, path: str) -> None:
    data = b"\x00\x01" if path.endswith("blob") else PLAIN_BYTES
    archive = archive_of({path: data})
    assert unscanned_reason(False, None, archive) == "No readable source files found"
    card = run_scan("acme.tool", None, True, scan_settings(tmp_path), deps=make_deps({path: data}))
    assert card.verdict.verdict == "unscanned" and card.verdict.coverage is None and card.findings == []
    assert "No readable source files found" in card.plain_summary


# --- known text extensions (3.1, 3.5) -------------------------------------------------------------------------------


def test_a_known_text_extension_with_a_nul_byte_still_decodes_as_text() -> None:
    path = "extension/a.js"
    archive, entry = entry_of(path, b"var x = 1;\x00\n")
    assert entry.is_text and isinstance(entry.content, str)
    assert unread_reason(path, entry) is None
    assert unread_files(archive, settings_with(), set()) == []


def test_a_known_text_file_over_the_cap_is_too_large_with_a_scan_error() -> None:
    path = "extension/a.js"
    data = b"a" * (SMALL_CAP + 1)
    _, entry = entry_of(path, data, SMALL_CAP)
    assert not entry.is_text
    assert unread_reason(path, entry, SMALL_CAP) == "too_large"
    assert scan_error_paths(path, data, SMALL_CAP) == [path]


def test_a_known_text_file_that_is_not_utf8_is_undecodable_with_a_scan_error() -> None:
    path = "extension/a.js"
    _, entry = entry_of(path, b"caf\xe9")
    assert not entry.is_text
    assert unread_reason(path, entry) == "undecodable"
    assert scan_error_paths(path, b"caf\xe9", 5_242_880) == [path]


CARD_CAP = 300  # above the size of the small test manifest, so only the extra file is unread


@pytest.mark.parametrize(
    ("data", "label"), [(b"a" * (CARD_CAP + 1), "too large to read"), (b"caf\xe9", "could not be decoded")]
)
def test_an_unread_known_text_file_keeps_its_card_label(tmp_path: Path, data: bytes, label: str) -> None:
    path = "extension/lib/big.js"
    settings = scan_settings(tmp_path, max_text_file_bytes=CARD_CAP)
    deps = make_deps({**HARMLESS, path: data})
    card = run_scan("acme.tool", None, True, settings, deps=deps)
    assert card.verdict.verdict == "unscanned"
    assert f"Files not read: {path} ({label})" in card.to_text()


# --- images, fonts, packaging files (3.2, 3.3) ---------------------------------------------------------------------


@pytest.mark.parametrize("ext", sorted(IMAGE_FONT_EXTENSIONS))
def test_an_image_or_font_stays_bytes_and_is_not_unread(ext: str) -> None:
    path = f"extension/media/a{ext}"
    archive, entry = entry_of(path, PLAIN_BYTES)
    assert not entry.is_text and isinstance(entry.content, bytes)
    assert unread_reason(path, entry) is None
    assert unread_files(archive, settings_with(), set()) == []


def test_an_archive_with_an_image_and_a_script_is_still_clean_with_nothing_unread(tmp_path: Path) -> None:
    # Real file headers: plain text under an image or font name is a `disguised_file` signal (archive_shape.py).
    png = b"\x89PNG\r\n\x1a\n" + b"\x00\x01"
    woff2 = b"wOF2" + b"\x00\x01"
    card = full_scan(tmp_path, {"extension/media/logo.png": png, "extension/media/f.woff2": woff2})
    assert card.verdict.verdict == "clean"
    assert "Files not read: none" in card.to_text()


def test_packaging_files_are_left_out_of_the_unread_list_and_the_unread_check() -> None:
    files: dict[str, str | bytes] = {
        "extension.vsixmanifest": b"<PackageManifest />",
        "[Content_Types].xml": b"<Types />",
    }
    archive = archive_of(files)
    assert unread_files(archive, settings_with(), set()) == []
    assert unscanned_reason(False, None, archive) is None


def test_a_packaging_file_does_not_stop_a_harmless_extension_from_being_clean(tmp_path: Path) -> None:
    card = full_scan(tmp_path, {"extension.vsixmanifest": b"<PackageManifest />"})
    assert card.verdict.verdict == "clean"
    assert "Files not read: none" in card.to_text()


# --- property: NUL bytes with a non-text, non-image extension are always binary -----------------------------------

NON_TEXT_SUFFIXES = ["", ".dat", ".bin", ".cfg", ".lock", ".orig", ".exe", ".dll", ".node", ".wasm", ".so", ".dylib"]
nul_names = st.builds(
    lambda stem, dot, suffix: f"extension/{'.' if dot else ''}{stem}{suffix}",
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=8),
    st.booleans(),
    st.sampled_from(NON_TEXT_SUFFIXES),
)
nul_bytes = st.builds(
    lambda head, tail: head + b"\x00" + tail, st.binary(max_size=30), st.binary(max_size=30)
)


# Feature: core-detection-pipeline, Property 3
@settings(max_examples=100, deadline=None)
@given(path=nul_names, data=nul_bytes)
def test_arbitrary_bytes_with_a_nul_and_a_non_text_extension_are_always_binary(path: str, data: bytes) -> None:
    """**Validates: Requirements 2.2, 3.4**"""
    assert not (set(NON_TEXT_SUFFIXES) & (TEXT_EXTENSIONS | IMAGE_FONT_EXTENSIONS))
    archive, entry = entry_of(path, data)
    assert not entry.is_text and isinstance(entry.content, bytes)
    assert unread_reason(path, entry) == "binary"
    assert [(u.path, u.reason) for u in unread_files(archive, settings_with(), set())] == [(path, "binary")]


# --- symbolic links stay raw bytes (never decoded, never scanned as text) -------------------------------------------


def test_a_symlink_entry_with_no_extension_and_a_plain_text_target_stays_bytes() -> None:
    import io
    import zipfile

    from gulyabani.archive_reader import read_archive

    target = b"../../../home/user/.ssh/id_rsa"  # plain UTF-8 text, no NUL byte
    link = zipfile.ZipInfo("extension/data")
    link.create_system = 3
    link.external_attr = 0o120777 << 16
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("extension/package.json", json.dumps({"name": "tool", "publisher": "acme", "version": "1.0.0"}))
        zf.writestr(link, target)
    archive = read_archive(buffer.getvalue())
    entry = archive.entries["extension/data"]
    assert entry.content == target and isinstance(entry.content, bytes)
    assert not entry.is_text
    assert [p.kind for p in archive.problems] == ["symlink"]
    assert unread_reason("extension/data", entry) == "undecodable"  # the same label as before the change
