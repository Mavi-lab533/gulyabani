"""Task 24.4: SVG files, disguised files, duplicate entries, unsafe names and symbolic links.

Code paths: gulyabani/archive_reader.py (read_archive keeps every duplicate copy and records entry
problems) and gulyabani/filter/archive_shape.py (signals with evidence). Nothing is rendered,
extracted, followed or run: every file is read as bytes or text in memory. The byte samples are
harmless headers only (a few magic bytes and zeros), never a working program.
"""

from __future__ import annotations

import io
import json
import struct
import warnings
import zipfile

from gulyabani.archive_reader import MANIFEST_PATH, read_archive
from gulyabani.config import Settings
from gulyabani.filter import archive_shape, static_rules
from gulyabani.models import MaliciousListInfo, Verdict
from gulyabani.xray_card import render_card
from tests.court_helpers import archive_of

SETTINGS = Settings(_env_file=None)
MANIFEST = json.dumps({"name": "demo", "publisher": "acme", "version": "1.0.0", "main": "./main.js"})
NOT_LISTED = MaliciousListInfo("not_listed", "https://example.invalid/list.json", "2026-11-16T10:00:00+00:00", 60, False)


def fake_pe_header() -> bytes:
    """64 bytes of DOS header pointing at a "PE\\0\\0" marker, then zeros. Not a program."""
    header = bytearray(b"MZ" + b"\x00" * 62)
    header[0x3C:0x40] = struct.pack("<I", 64)
    return bytes(header) + b"PE\x00\x00" + b"\x00" * 16


def kinds(signals) -> list[str]:  # type: ignore[no-untyped-def]
    return [s.signal_type for s in signals]


def zip_bytes(entries: list[tuple[zipfile.ZipInfo | str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about duplicate names; that is the point here
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(MANIFEST_PATH, MANIFEST)
            for info, data in entries:
                archive.writestr(info, data)
    return buffer.getvalue()


# --- SVG ------------------------------------------------------------------------------------------------------


def test_an_svg_is_read_as_text() -> None:
    archive = archive_of({"extension/icon.svg": "<svg></svg>"})
    assert archive.entries["extension/icon.svg"].is_text


def test_script_in_an_svg_is_flagged_with_line_and_quote() -> None:
    svg = '<svg xmlns="http://www.w3.org/2000/svg">\n  <script>fetch("http://localhost:1")</script>\n</svg>\n'
    signals = archive_shape.scan_archive(archive_of({"extension/icon.svg": svg}))
    (signal,) = [s for s in signals if s.signal_type == "svg_active_content"]
    assert (signal.file_path, signal.line_number, signal.severity) == ("extension/icon.svg", 2, "medium")
    assert "<script>" in signal.evidence_text and signal.extra["what"] == "script element"


def test_a_javascript_url_and_an_event_handler_in_an_svg_are_flagged() -> None:
    svg = '<svg>\n<a href="javascript:alert(1)">x</a>\n<rect onload="go()"/>\n</svg>\n'
    signals = [s for s in archive_shape.scan_archive(archive_of({"extension/a.svg": svg})) if s.signal_type == "svg_active_content"]
    assert [(s.line_number, s.extra["what"]) for s in signals] == [(2, "javascript: URL"), (3, "event handler")]


def test_an_external_reference_in_an_svg_is_a_low_signal() -> None:
    svg = '<svg>\n<image href="https://cdn.example.invalid/x.png"/>\n</svg>\n'
    (signal,) = [s for s in archive_shape.scan_archive(archive_of({"extension/a.svg": svg})) if s.signal_type == "svg_active_content"]
    assert (signal.line_number, signal.severity, signal.extra["what"]) == (2, "low", "external reference")


def test_a_plain_svg_gives_no_signal() -> None:
    svg = '<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>\n'
    assert archive_shape.scan_archive(archive_of({"extension/a.svg": svg})) == []


# --- disguised files ------------------------------------------------------------------------------------------


def test_a_windows_program_named_as_a_png_is_flagged_with_name_and_type() -> None:
    signals = archive_shape.scan_archive(archive_of({"extension/logo.png": fake_pe_header()}))
    (signal,) = signals
    assert (signal.signal_type, signal.severity, signal.file_path, signal.line_number) == (
        "disguised_file", "high", "extension/logo.png", None,
    )
    assert signal.extra["detected"] == "Windows program (PE)" and signal.extra["byte_evidence"].startswith("4D 5A")
    assert "extension/logo.png" in signal.evidence_text and "Windows program (PE)" in signal.evidence_text


def test_a_linux_program_named_as_a_font_is_flagged() -> None:
    (signal,) = archive_shape.scan_archive(archive_of({"extension/a.woff": b"\x7fELF" + b"\x00" * 12}))
    assert signal.extra["detected"] == "Linux program (ELF)" and signal.severity == "high"


def test_a_macos_program_named_as_text_is_flagged() -> None:
    (signal,) = archive_shape.scan_archive(archive_of({"extension/notes.txt": b"\xcf\xfa\xed\xfe" + b"\x00" * 12}))
    assert signal.extra["detected"] == "macOS program (Mach-O)"


def test_a_shell_script_named_as_an_image_is_flagged() -> None:
    (signal,) = archive_shape.scan_archive(archive_of({"extension/pic.png": b"#!/bin/sh\necho localhost\n"}))
    assert (signal.severity, signal.extra["detected"]) == ("medium", "script (starts with #!)")


def test_text_named_as_an_image_is_flagged() -> None:
    (signal,) = archive_shape.scan_archive(archive_of({"extension/pic.png": b"const a = require('fs');\n"}))
    assert signal.extra["detected"] == "plain text, not an image"


def test_files_that_match_their_names_are_not_flagged() -> None:
    files = {
        "extension/logo.png": b"\x89PNG\r\n\x1a\n" + b"\x00" * 8,
        "extension/bin/tool.exe": fake_pe_header(),
        "extension/run.sh": "#!/bin/sh\necho hi\n",
        "extension/main.js": "#!/usr/bin/env node\nconsole.log(1);\n",
    }
    assert archive_shape.scan_archive(archive_of(files)) == []


def test_a_disguised_file_is_shown_on_the_card_with_its_bytes() -> None:
    archive = archive_of({"extension/logo.png": fake_pe_header()})
    signals = archive_shape.scan_archive(archive)
    card = render_card("acme.demo", "Demo", "1.0.0", Verdict("suspicious", 0.7, [], [], "stage1"),
                       signals=signals, archive=archive, malicious_list=NOT_LISTED)
    (finding,) = card.findings
    assert finding.file_path == "extension/logo.png" and finding.quote.startswith("4D 5A")
    assert "extension/logo.png, first bytes" in card.to_text()


# --- duplicate entries ----------------------------------------------------------------------------------------


def test_every_copy_of_a_duplicate_entry_is_read_and_flagged() -> None:
    raw = zip_bytes([
        ("extension/main.js", b'require("child_process").exec("x");\n'),
        ("extension/main.js", b"console.log('second copy');\n"),
    ])
    archive = read_archive(raw)
    assert archive.entries["extension/main.js"].content == "console.log('second copy');\n"
    assert archive.entries["extension/main.duplicate-1.js"].content == 'require("child_process").exec("x");\n'
    (dup,) = [s for s in archive_shape.scan_archive(archive) if s.signal_type == "duplicate_entry"]
    assert '"extension/main.js"' in dup.evidence_text and '"extension/main.duplicate-1.js"' in dup.evidence_text
    found = static_rules.scan_archive(archive, SETTINGS)
    assert any(s.signal_type == "child_process" and s.file_path == "extension/main.duplicate-1.js" for s in found)


# --- unsafe names and symbolic links ---------------------------------------------------------------------------


def test_unsafe_names_are_flagged_and_read_only_as_data() -> None:
    raw = zip_bytes([
        ("extension/../../evil.js", b"console.log(1);\n"),
        ("/etc/evil.txt", b"x\n"),
        ("C:/Windows/evil.txt", b"x\n"),
    ])
    archive = read_archive(raw)
    signals = [s for s in archive_shape.scan_archive(archive) if s.signal_type == "unsafe_archive_path"]
    reasons = sorted(s.extra["reason"] for s in signals)
    assert reasons == sorted(["absolute path", "climbs out of its folder (../)", "Windows drive path"])
    assert all(s.severity == "high" and "never extracted" in s.evidence_text for s in signals)


def test_a_symbolic_link_entry_is_flagged_and_never_followed() -> None:
    link = zipfile.ZipInfo("extension/data")
    link.create_system = 3
    link.external_attr = (0o120777 << 16)
    archive = read_archive(zip_bytes([(link, b"../../../home/user/.ssh/id_rsa")]))
    (signal,) = [s for s in archive_shape.scan_archive(archive) if s.signal_type == "symlink_entry"]
    assert '"extension/data"' in signal.evidence_text and "../../../home/user/.ssh/id_rsa" in signal.evidence_text
    assert archive.entries["extension/data"].content == b"../../../home/user/.ssh/id_rsa"  # the link text only
