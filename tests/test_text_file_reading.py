"""Bug condition tests for defect 1: plain text files with an unknown name are reported as "binary file".

Code paths: gulyabani/archive_reader.py (`_decode`, `unread_reason`), gulyabani/filter/static_rules.py
(`scan_archive`, `_scan_error`), gulyabani/pipeline.py (`run_scan`), gulyabani/xray_card.py ("Files not read").

Counterexamples on the unfixed code (the reason each test is marked xfail, strict):
- `unread_reason("extension/DCO", ...)` returns `binary`, and the entry stays bytes (TFR-1, TFR-2, TFR-5, TFR-6).
- `extension/LICENSE` with `b"caf\\xe9"` returns `binary`, not `undecodable`, and no `scan_error` signal (TFR-3).
- `extension/notes.dat` over the size cap returns `binary`, not `too_large`, and no `scan_error` signal (TFR-4).
- A harmless script plus `extension/DCO` gives "Could not be checked" with the file under "Files not read" (TFR-5).

Each xfail mark is removed in the same change that fixes the bug. Synthetic, harmless data only.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.archive_reader import (
    IMAGE_FONT_EXTENSIONS,
    TEXT_EXTENSIONS,
    unread_reason,
)
from gulyabani.filter import static_rules
from gulyabani.pipeline import run_scan
from tests.court_helpers import archive_of, settings_with
from tests.pipeline_helpers import HARMLESS, make_deps, scan_settings

SMALL_CAP = 64
NATIVE = {".exe", ".dll", ".node", ".wasm", ".so", ".dylib"}


def reason_of(path: str, data: bytes, cap: int = 5_242_880) -> str | None:
    archive = archive_of({path: data}, max_text_file_bytes=cap)
    return unread_reason(path, archive.entries[path], cap)


def scan_error_paths(path: str, data: bytes, cap: int) -> list[str]:
    archive = archive_of({path: data}, max_text_file_bytes=cap)
    signals = static_rules.scan_archive(archive, settings_with(max_text_file_bytes=cap))
    return [
        s.file_path or "" for s in signals
        if s.signal_type == "scan_error" and s.extra.get("could_not_be_checked") is True
    ]


def test_tfr_1_a_file_with_no_extension_is_read_as_text() -> None:
    path = "extension/DCO"
    archive = archive_of({path: b"Developer Certificate of Origin\n"})
    assert archive.entries[path].is_text
    assert unread_reason(path, archive.entries[path]) is None


def test_tfr_2_a_dotfile_is_read_as_text() -> None:
    path = "extension/.prettierignore"
    archive = archive_of({path: b"dist\n"})
    assert archive.entries[path].is_text
    assert unread_reason(path, archive.entries[path]) is None


def test_tfr_3_invalid_utf8_with_an_unknown_name_is_undecodable_and_raises_scan_error() -> None:
    path = "extension/LICENSE"
    assert reason_of(path, b"caf\xe9") == "undecodable"
    assert scan_error_paths(path, b"caf\xe9", 5_242_880) == [path]


def test_tfr_4_an_oversized_file_with_an_unknown_name_is_too_large_and_raises_scan_error() -> None:
    path = "extension/notes.dat"
    data = b"a" * (SMALL_CAP + 1)
    assert reason_of(path, data, SMALL_CAP) == "too_large"
    assert scan_error_paths(path, data, SMALL_CAP) == [path]


def test_tfr_5_a_harmless_script_plus_a_plain_text_file_is_clean_with_nothing_unread(tmp_path) -> None:
    files = {**HARMLESS, "extension/DCO": b"Developer Certificate of Origin\n"}
    card = run_scan("acme.tool", None, True, scan_settings(tmp_path), deps=make_deps(files))
    assert card.verdict.verdict == "clean"
    assert "Files not read: none" in card.to_text()


KNOWN_EXTENSIONS = TEXT_EXTENSIONS | IMAGE_FONT_EXTENSIONS | NATIVE
UNKNOWN_SUFFIXES = ["", ".dat", ".cfg", ".lock", ".license", ".ignore", ".orig", ".conf"]
names = st.builds(
    lambda stem, dot, suffix: f"extension/{'.' if dot else ''}{stem}{suffix}",
    st.text(alphabet="abcdefghijklmnopqrstuvwxyz", min_size=1, max_size=8),
    st.booleans(),
    st.sampled_from(UNKNOWN_SUFFIXES),
).filter(lambda p: p != "extension/package.json")
texts = st.text(
    alphabet=st.characters(blacklist_characters="\x00", blacklist_categories=("Cs",)), max_size=60
)


# Feature: core-detection-pipeline, Property 1
@settings(max_examples=100, deadline=None)
@given(path=names, text=texts)
def test_tfr_6_nul_free_utf8_text_under_the_cap_with_an_unknown_name_is_always_read(path: str, text: str) -> None:
    """**Validates: Requirements 2.1, 2.5**"""
    archive = archive_of({path: text.encode("utf-8")})
    entry = archive.entries[path]
    assert entry.is_text
    assert unread_reason(path, entry) is None
