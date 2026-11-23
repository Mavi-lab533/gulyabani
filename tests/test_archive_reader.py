"""Unit tests for archive_reader.py and the lazy views on ArchiveContents."""

from __future__ import annotations

import builtins
import hashlib
import io
import os
import tempfile
import zipfile

import pytest

from gulyabani.archive_reader import (
    IMAGE_FONT_EXTENSIONS,
    MANIFEST_PATH,
    TEXT_EXTENSIONS,
    ArchiveReadError,
    read_archive,
    unread_reason,
    unscanned_reason,
)
from gulyabani.models import ArchiveEntry, NotFound
from tests.conftest import fixed_zip_entry, make_vsix

MANIFEST = '{"name": "demo", "version": "1.0.0"}'


def vsix(extra: dict[str, str | bytes]) -> bytes:
    return make_vsix({MANIFEST_PATH: MANIFEST, **extra})


# --- 3.1 text/binary split and accessor -----------------------------------


@pytest.mark.parametrize("ext", sorted(TEXT_EXTENSIONS))
def test_text_extensions_are_decoded(ext: str) -> None:
    path = f"extension/file{ext}"
    contents = read_archive(vsix({path: "héllo"}))
    assert contents.entries[path].content == "héllo"


@pytest.mark.parametrize("ext", [".node", ".png", ".wasm", ".bin", ""])
def test_other_extensions_stay_bytes(ext: str) -> None:
    path = f"extension/file{ext}"
    contents = read_archive(vsix({path: b"\x00\x01text"}))
    assert contents.entries[path].content == b"\x00\x01text"


def test_extension_check_ignores_case() -> None:
    contents = read_archive(vsix({"extension/MAIN.JS": "x"}))
    assert contents.entries["extension/MAIN.JS"].content == "x"


def test_accessor_text_binary_and_not_found() -> None:
    contents = read_archive(vsix({"extension/a.js": "x", "extension/b.node": b"\x7fELF"}))
    text = contents.get("extension/a.js")
    binary = contents.get("extension/b.node")
    assert isinstance(text, ArchiveEntry) and text.is_text
    assert isinstance(binary, ArchiveEntry) and not binary.is_text
    assert contents.get("extension/missing.js") is NotFound
    assert not NotFound


def test_undecodable_text_file_kept_as_bytes() -> None:
    bad = b"var x = '\xff\xfe';"
    contents = read_archive(vsix({"extension/bad.js": bad}))
    assert contents.entries["extension/bad.js"].content == bad


def test_directories_are_skipped_and_sizes_recorded() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:  # fixed entry times: same bytes on every run
        archive.writestr(fixed_zip_entry(MANIFEST_PATH, zipfile.ZIP_STORED), MANIFEST)
        archive.writestr(fixed_zip_entry("extension/dir/", zipfile.ZIP_STORED), "")
    raw = buffer.getvalue()
    contents = read_archive(raw)
    assert list(contents.entries) == [MANIFEST_PATH]
    assert contents.raw_bytes == raw and contents.size_bytes == len(raw)


# --- 3.2 structured errors -------------------------------------------------


def record_reads(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    names: list[str] = []
    real_read = zipfile.ZipFile.read

    def spy(self, name, pwd=None):
        names.append(name if isinstance(name, str) else name.filename)
        return real_read(self, name, pwd)

    monkeypatch.setattr(zipfile.ZipFile, "read", spy)
    return names


def test_random_bytes_not_a_zip(monkeypatch: pytest.MonkeyPatch) -> None:
    reads = record_reads(monkeypatch)
    with pytest.raises(ArchiveReadError) as info:
        read_archive(os.urandom(256) + b"not a zip")
    assert info.value.kind == "not_a_zip"
    assert "ZIP" in info.value.description
    assert reads == []


def test_zip_without_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = make_vsix({"extension/a.js": "x", "extension/b.js": "y"})
    reads = record_reads(monkeypatch)
    with pytest.raises(ArchiveReadError) as info:
        read_archive(raw)
    assert info.value.kind == "manifest_missing"
    assert reads == [MANIFEST_PATH]


@pytest.mark.parametrize("manifest", ["{not json", "[1, 2]", b"\xff\xfe"])
def test_zip_with_invalid_manifest(monkeypatch: pytest.MonkeyPatch, manifest) -> None:
    raw = make_vsix({MANIFEST_PATH: manifest, "extension/a.js": "x"})
    reads = record_reads(monkeypatch)
    with pytest.raises(ArchiveReadError) as info:
        read_archive(raw)
    assert info.value.kind == "manifest_unparseable"
    assert reads == [MANIFEST_PATH]


def test_corrupted_entry_is_not_a_zip() -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:  # fixed entry times
        archive.writestr(fixed_zip_entry(MANIFEST_PATH, zipfile.ZIP_STORED), MANIFEST)
        archive.writestr(fixed_zip_entry("extension/a.js", zipfile.ZIP_STORED), "x" * 2000)
    raw = bytearray(buffer.getvalue())
    # Change one stored byte of a.js; its CRC check then fails on read.
    raw[raw.find(b"x" * 2000) + 100] = ord("y")
    with pytest.raises(ArchiveReadError) as info:
        read_archive(bytes(raw))
    assert info.value.kind == "not_a_zip"


# --- 3.3 never touches disk, repeatable ------------------------------------


def test_reading_never_touches_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = vsix({"extension/a.js": "x", "extension/b.node": b"\x00"})

    def forbidden(*args, **kwargs):
        raise AssertionError("read_archive must not touch the file system")

    for target, name in [
        (builtins, "open"),
        (io, "open"),
        (os, "open"),
        (tempfile, "mkstemp"),
        (tempfile, "mkdtemp"),
        (tempfile, "NamedTemporaryFile"),
        (tempfile, "TemporaryFile"),
        (tempfile, "SpooledTemporaryFile"),
        (zipfile.ZipFile, "extract"),
        (zipfile.ZipFile, "extractall"),
    ]:
        monkeypatch.setattr(target, name, forbidden)
    contents = read_archive(raw)
    assert set(contents.entries) == {MANIFEST_PATH, "extension/a.js", "extension/b.node"}


def test_reading_twice_gives_identical_results() -> None:
    raw = vsix({"extension/a.js": "x;y", "extension/b.node": b"\x00\x01"})
    first, second = read_archive(raw), read_archive(raw)
    assert len(first.entries) == len(second.entries)
    assert list(first.entries) == list(second.entries)
    for path in first.entries:
        a, b = first.entries[path].content, second.entries[path].content
        as_bytes = lambda c: c.encode("utf-8") if isinstance(c, str) else c  # noqa: E731
        assert as_bytes(a) == as_bytes(b)
    assert first == second


# --- unpacked-size cap ("zip bomb" guard) ---------------------------------


def test_zip_bomb_over_cap_is_too_large_and_nothing_is_unpacked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 5 MB of zeros compresses to a few KB: small download, big once unpacked.
    raw = vsix({"extension/bomb.js": b"\x00" * (5 * 1024 * 1024)})
    assert len(raw) < 100_000
    reads = record_reads(monkeypatch)
    with pytest.raises(ArchiveReadError) as info:
        read_archive(raw, max_unpacked_bytes=1024 * 1024)
    assert info.value.kind == "too_large"
    assert reads == []
    reason = unscanned_reason(False, info.value, None)
    assert reason == "Archive too large to scan (too big once unpacked)"
    assert "clean" not in reason.lower()


def test_unpacked_total_at_the_cap_is_read() -> None:
    files = {MANIFEST_PATH: MANIFEST, "extension/a.js": "x" * 100}
    total = len(MANIFEST) + 100
    contents = read_archive(make_vsix(files), max_unpacked_bytes=total)
    assert contents.entries["extension/a.js"].content == "x" * 100
    with pytest.raises(ArchiveReadError) as info:
        read_archive(make_vsix(files), max_unpacked_bytes=total - 1)
    assert info.value.kind == "too_large"


def test_default_cap_is_500_mb() -> None:
    from gulyabani.archive_reader import DEFAULT_MAX_UNPACKED_BYTES
    from gulyabani.config import Settings

    assert DEFAULT_MAX_UNPACKED_BYTES == 500 * 1024 * 1024
    assert Settings(_env_file=None).max_unpacked_size_mb * 1024 * 1024 == DEFAULT_MAX_UNPACKED_BYTES


# --- 3.5 unscanned reasons -------------------------------------------------


def test_reason_too_large() -> None:
    assert unscanned_reason(True, None, None) == "Archive too large to scan (over 50 MB)"
    assert "over 10 MB" in unscanned_reason(True, None, None, max_archive_size_mb=10)


def test_reason_read_error() -> None:
    error = ArchiveReadError("not_a_zip", "broken")
    assert unscanned_reason(False, error, None) == "Archive could not be read"


def test_reason_only_binary_entries() -> None:
    contents = read_archive(
        vsix({"extension/a.node": b"\x00", "extension/icon.png": b"\x89PNG", "extension.vsixmanifest": b"<x/>"})
    )
    assert unscanned_reason(False, None, contents) == "No readable source files found"


def test_reason_only_undecodable_source() -> None:
    contents = read_archive(vsix({"extension/main.js": b"\xff\xfe\xfd"}))
    assert unscanned_reason(False, None, contents) == "No readable source files found"


def test_normal_archive_has_no_reason() -> None:
    contents = read_archive(vsix({"extension/main.js": "x", "extension/a.node": b"\x00"}))
    assert unscanned_reason(False, None, contents) is None


def test_manifest_only_extension_pack_has_no_reason() -> None:
    contents = read_archive(vsix({"extension/icon.png": b"\x89PNG"}))
    assert unscanned_reason(False, None, contents) is None


# --- 3.7 size limit and unread reasons -------------------------------------


def test_entry_of_exactly_the_limit_is_decoded() -> None:
    contents = read_archive(vsix({"extension/a.js": "x" * 100}), max_text_file_bytes=100)
    entry = contents.entries["extension/a.js"]
    assert entry.content == "x" * 100
    assert unread_reason("extension/a.js", entry, 100) is None


def test_entry_over_the_limit_stays_bytes() -> None:
    contents = read_archive(vsix({"extension/a.js": "x" * 101}), max_text_file_bytes=100)
    entry = contents.entries["extension/a.js"]
    assert entry.content == b"x" * 101
    assert unread_reason("extension/a.js", entry, 100) == "too_large"


def test_limit_counts_bytes_not_characters() -> None:
    contents = read_archive(vsix({"extension/a.js": "é" * 60}), max_text_file_bytes=100)
    assert contents.entries["extension/a.js"].content == "é".encode() * 60


def test_unread_reasons() -> None:
    assert unread_reason("extension/a.js", ArchiveEntry("extension/a.js", b"\xff")) == "undecodable"
    assert unread_reason("extension/a.node", ArchiveEntry("extension/a.node", b"\x00")) == "binary"
    assert unread_reason("extension/a.js", ArchiveEntry("extension/a.js", "ok")) is None


@pytest.mark.parametrize("ext", sorted(IMAGE_FONT_EXTENSIONS))
def test_images_and_fonts_are_never_reported(ext: str) -> None:
    path = f"extension/asset{ext}"
    assert unread_reason(path, ArchiveEntry(path, b"\x00")) is None


# --- 3.13 lazy views and immutability --------------------------------------


def dense_js() -> str:
    return "var a=1;" * 200 + "\nfunction f(){return 2}\n"


def digest(content: str | bytes) -> str:
    data = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(data).hexdigest()


def test_views_never_change_bytes_or_hashes() -> None:
    raw = vsix({"extension/min.js": dense_js(), "extension/a.node": b"\x00\x01"})
    contents = read_archive(raw)
    before_raw = hashlib.sha256(contents.raw_bytes).hexdigest()
    before = {p: digest(e.content) for p, e in contents.entries.items()}
    for path in contents.entries:
        contents.view(path)
    assert hashlib.sha256(contents.raw_bytes).hexdigest() == before_raw
    assert {p: digest(e.content) for p, e in contents.entries.items()} == before
    assert contents.size_bytes == len(raw)


def test_view_is_built_once_and_cached() -> None:
    contents = read_archive(vsix({"extension/min.js": dense_js()}))
    assert contents.views == {}
    first = contents.view("extension/min.js")
    assert first is contents.view("extension/min.js")
    assert first.virtual is True
    assert set(contents.views) == {"extension/min.js"}


def test_two_reads_give_equal_views() -> None:
    raw = vsix({"extension/min.js": dense_js()})
    assert read_archive(raw).view("extension/min.js") == read_archive(raw).view("extension/min.js")


def test_bytes_and_missing_entries_have_no_view() -> None:
    contents = read_archive(vsix({"extension/a.node": b"\x00"}))
    assert contents.view("extension/a.node") is None
    assert contents.view("extension/missing.js") is None
    assert "extension/a.node" not in contents.views
