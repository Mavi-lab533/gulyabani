"""Static rules over dense (minified) files: virtual and physical lines (task 6.11)."""

from __future__ import annotations

import json
from typing import Any

from gulyabani.archive_reader import MANIFEST_PATH, read_archive
from gulyabani.config import Settings
from gulyabani.filter.static_rules import scan_archive
from gulyabani.models import Signal
from tests.conftest import make_vsix

SETTINGS = Settings(_env_file=None)
MIN_JS = "extension/dist/min.js"
EVIL = "http://evil.example.invalid/x"
PAD = "var a=1;" * 300  # 2,400 characters, 300 virtual lines


def scan(files: dict[str, str | bytes]) -> list[Signal]:
    archive = read_archive(make_vsix({MANIFEST_PATH: json.dumps({"name": "x"}), **files}))
    return scan_archive(archive, SETTINGS)


def only(signals: list[Signal], signal_type: str) -> Signal:
    (signal,) = [s for s in signals if s.signal_type == signal_type]
    return signal


def dense_extra(signal: Signal) -> dict[str, Any]:
    return {k: signal.extra[k] for k in ("dense", "physical_line", "col_start", "col_end")}


def test_url_in_the_middle_of_a_minified_line_uses_virtual_line_and_physical_columns() -> None:
    text = PAD + f'fetch("{EVIL}");' + "var b=2;" * 3
    signal = only(scan({MIN_JS: text}), "external_url")
    start = text.index("http://")
    assert signal.line_number == 301  # virtual line
    assert signal.evidence_text == "\u2026" + EVIL + '");'  # starts at the hit column; task 24.2: "…" marks the cut
    assert dense_extra(signal) == {
        "dense": True,
        "physical_line": 1,
        "col_start": start + 1,
        "col_end": start + len(EVIL),
    }


def test_hit_far_to_the_right_is_still_shown() -> None:
    text = "var s=1;" + "a=1," * 2000 + f'x("{EVIL}");'  # one long statement, hit at column > 8,000
    signal = only(scan({MIN_JS: text}), "external_url")
    assert signal.evidence_text == "\u2026" + EVIL + '");'  # task 24.2: "…" marks the cut start
    assert signal.extra["col_start"] == text.index("http://") + 1


def test_dense_json_reports_physical_line_and_columns() -> None:
    host = "abc.ngrok.invalid"
    line2 = '{"k":"' + "x" * 600 + f" https://{host}/p " + "y" * 600 + '"}'
    signal = only(scan({"extension/data.json": '{"a":1}\n' + line2 + "\n"}), "tunnel_service")
    start = line2.index(host)
    assert signal.line_number == 2  # physical line: JSON is never split
    assert dense_extra(signal) == {
        "dense": True,
        "physical_line": 2,
        "col_start": start + 1,
        "col_end": start + len(host),
    }


def test_dense_python_uses_physical_lines() -> None:
    line2 = "x = 1; " * 200 + f'u = "{EVIL}"'
    signal = only(scan({"extension/a.py": "# header\n" + line2 + "\n"}), "external_url")
    assert signal.line_number == 2
    assert signal.extra["physical_line"] == 2
    assert signal.extra["col_start"] == line2.index("http://") + 1


def test_invisible_unicode_on_a_virtual_line() -> None:
    text = PAD + "var z\u200b=1;" + PAD
    signal = only(scan({MIN_JS: text}), "invisible_unicode")
    assert signal.line_number == 301
    assert signal.evidence_text == "\u2026<U+200B>=1;"  # starts at the hit column; task 24.2: "…" marks the cut
    assert signal.extra["col_start"] == text.index("\u200b") + 1


def test_child_process_on_a_virtual_line() -> None:
    text = 'const cp=require("child_process");' + PAD + 'cp.exec("x");'
    signal = only(scan({MIN_JS: text}), "child_process")
    assert signal.line_number == 302
    assert signal.evidence_text == 'cp.exec("x");'
    assert signal.extra["physical_line"] == 1
    assert signal.extra["col_start"] == text.index("cp.exec") + 1


def test_credential_path_on_a_virtual_line() -> None:
    text = PAD + 'read("~/.ssh/id_rsa");' + PAD
    signal = only(scan({MIN_JS: text}), "credential_path")
    assert signal.line_number == 301
    assert signal.extra["col_start"] == text.index('"~/.ssh') + 1


def test_raw_ip_on_a_virtual_line() -> None:
    text = PAD + 'connect("203.0.113.9");' + PAD
    signal = only(scan({MIN_JS: text}), "raw_ip")
    assert signal.line_number == 301
    assert signal.extra["col_start"] == text.index("203.") + 1


def test_url_in_a_comment_of_a_dense_file_is_ignored() -> None:
    assert [s for s in scan({MIN_JS: PAD + f"// {EVIL}"}) if s.signal_type == "external_url"] == []


def test_bom_at_offset_zero_of_a_dense_file_is_allowed() -> None:
    signals = scan({MIN_JS: "\ufeff" + PAD})
    assert [s for s in signals if s.signal_type == "invisible_unicode"] == []


def test_bom_inside_a_dense_file_is_flagged() -> None:
    signals = scan({MIN_JS: PAD + "\ufeff" + PAD})
    signal = only(signals, "invisible_unicode")
    assert signal.extra["col_start"] == len(PAD) + 1


def test_non_dense_files_have_no_dense_fields() -> None:
    signal = only(scan({MIN_JS: f'var a = "{EVIL}";\n'}), "external_url")
    assert signal.line_number == 1
    assert "dense" not in signal.extra
    assert "physical_line" not in signal.extra


def test_large_dense_file_scans_without_error() -> None:
    text = "var a=1;" * 40_000 + f'fetch("{EVIL}");'
    signal = only(scan({MIN_JS: text}), "external_url")
    assert signal.line_number == 40_001


def test_dense_scan_is_deterministic() -> None:
    files = {MIN_JS: PAD + f'fetch("{EVIL}");' + 'read("~/.ssh/id_rsa");'}
    assert scan(files) == scan(files)
