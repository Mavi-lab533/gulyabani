"""Tests for the sensitive-line scan and the coverage object (tasks 12.22 and 12.24)."""

from __future__ import annotations

import pytest

from gulyabani.models import Coverage, GulyabaniGrimoire, Excerpt
from gulyabani.sensitive_lines import SensitiveLine, compute_coverage, line_match, line_tier, scan
from tests.court_helpers import MAIN, SETTINGS, archive_of, settings_with, sig

OTHER = "extension/src/other.js"


def scan_files(files: dict[str, str | bytes], signals=(), reachable=frozenset()):  # type: ignore[no-untyped-def]
    return scan(archive_of(files), list(signals), set(reachable))


def as_tuples(found: list[SensitiveLine]) -> list[tuple[str, int, int, bool]]:
    return [(s.path, s.line, s.tier, s.is_entry_file) for s in found]


# --- tiers (12.22) -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    ["cp.spawn(x)", "child_process", "exec(x)", "execFile(x)", "fork(x)", "eval(x)", "new Function(x)", "Function(x)"],
)
def test_tier_1_patterns(line: str) -> None:
    assert line_tier(line) == 1


@pytest.mark.parametrize(
    "line",
    [
        "http.request(o)", "https.request(o)", "http.get(u)", "https.get(u)", "fetch(u)", "new XMLHttpRequest()",
        "new WebSocket(u)", "net.connect(p)", "dgram.createSocket()", "fs.writeFile(p)", "fs.appendFile(p)",
        "createWriteStream(p)", "fs.unlink(p)", "fs.rename(a, b)", "fs.copyFile(a, b)",
    ],
)
def test_tier_2_patterns(line: str) -> None:
    assert line_tier(line) == 2


@pytest.mark.parametrize(
    "line",
    [
        "process.env.HOME", "vscode.env.machineId", "vscode.env.sessionId", "vscode.env.clipboard",
        "vscode.env.openExternal(u)", "fs.readFile(p)", "createReadStream(p)", "fs.readdir(p)",
    ],
)
def test_tier_3_patterns(line: str) -> None:
    assert line_tier(line) == 3


def test_line_matching_tiers_two_and_three_takes_tier_two() -> None:
    assert line_tier("fetch(process.env.URL)") == 2
    assert line_tier("exec(process.env.CMD)") == 1


def test_plain_code_is_not_sensitive() -> None:
    assert line_tier("const a = 1 + 2;") is None


def test_file_system_exemption_for_the_extension_folder() -> None:
    assert line_tier('fs.writeFile(path.join(__dirname, "x"), d)') is None
    assert line_tier("fs.readFile(extensionPath + x)") is None
    assert line_tier("fs.writeFile(extensionUri.fsPath, d)") is None
    assert line_tier("fs.writeFile(p, d)") == 2


def test_network_call_on_an_exempt_line_is_still_sensitive() -> None:
    assert line_tier("fetch(extensionPath)") == 2
    assert line_tier("spawn(__dirname)") == 1


def test_comment_text_is_not_excluded() -> None:
    assert scan_files({MAIN: "// fetch(x) is used later\n"}) == [SensitiveLine(MAIN, 1, 2, False, 4, 9)]


def test_the_match_column_is_the_first_match_of_the_lowest_tier() -> None:
    assert line_match("a = fetch(x); exec(y);") == (1, 15, 18)
    assert line_match("process.env.X; fetch(u);") == (2, 16, 21)
    assert line_match("let a;") is None


# --- the scan (12.22) -------------------------------------------------------------------------------


def test_unflagged_code_file_is_still_scanned() -> None:
    found = scan_files({MAIN: "let a;\nprocess.env.X;\n"})
    assert as_tuples(found) == [(MAIN, 2, 3, False)]


def test_only_executable_code_files_are_scanned() -> None:
    assert scan_files({"extension/README.md": "fetch(x)\n", "extension/data.json": '{"a": "exec("}\n'}) == []
    assert len(scan_files({"extension/run.py": "x = 1\nexec(y)\n", "extension/run.sh": "curl x\n"})) == 1


def test_signal_lines_are_tier_four_and_pattern_lines_keep_their_tier() -> None:
    signals = [sig(path=MAIN, line=1), sig(path=MAIN, line=2, signal_type="a"), sig(path=MAIN, line=2, signal_type="b")]
    found = scan_files({MAIN: "let a;\nfetch(x);\nlet b;\n"}, signals)
    assert as_tuples(found) == [(MAIN, 2, 2, False), (MAIN, 1, 4, False)]


def test_a_line_with_two_signals_is_listed_once() -> None:
    signals = [sig(path=MAIN, line=1, signal_type="a"), sig(path=MAIN, line=1, signal_type="b")]
    assert len(scan_files({MAIN: "let a;\n"}, signals)) == 1


def test_signals_in_non_code_files_and_metadata_signals_add_nothing() -> None:
    signals = [sig(path="extension/README.md", line=1), sig(path=None, line=None), sig(path=MAIN, line=None)]
    assert scan_files({"extension/README.md": "x\n", MAIN: "let a;\n"}, signals) == []


def test_entry_files_come_first_then_tier_then_path_then_line() -> None:
    files = {
        MAIN: "process.env.A;\n",  # tier 3, entry
        OTHER: "exec(x);\nfetch(y);\nexec(z);\n",  # tiers 1, 2, 1
        "extension/src/aaa.js": "exec(q);\n",  # tier 1, sorts before OTHER
    }
    found = scan_files(files, reachable={MAIN})
    assert as_tuples(found) == [
        (MAIN, 1, 3, True),
        ("extension/src/aaa.js", 1, 1, False),
        (OTHER, 1, 1, False),
        (OTHER, 3, 1, False),
        (OTHER, 2, 2, False),
    ]


def test_dense_file_uses_virtual_lines() -> None:
    text = "".join(f"var v{i}=1;" for i in range(200)) + "fetch(u);" + "var z=2;"
    archive = archive_of({MAIN: text})
    view = archive.view(MAIN)
    assert view.dense and view.virtual
    expected = next(line.number for line in view.lines if "fetch(" in line.text)
    assert as_tuples(scan(archive, [], set())) == [(MAIN, expected, 2, False)]


def test_scanning_is_deterministic() -> None:
    files = {MAIN: "fetch(a);\nexec(b);\n", OTHER: "process.env.X;\n"}
    assert scan_files(files) == scan_files(files)


# --- coverage (12.24) ----------------------------------------------------------------------------------


def grimoire_of(*excerpts: Excerpt) -> GulyabaniGrimoire:
    return GulyabaniGrimoire(excerpts=list(excerpts))


def test_without_a_bundle_totals_and_unread_files_are_filled_and_stage1_only_is_true() -> None:
    archive = archive_of({MAIN: "fetch(a);\nexec(b);\n", "extension/lib.node": b"\x00"})
    coverage = compute_coverage(archive, [sig(path=None, line=None)], SETTINGS)
    assert coverage.stage1_only is True
    assert coverage.sensitive_lines_total == 2 and coverage.sensitive_lines_shown == 0
    assert coverage.signals_dropped == []
    assert [u.path for u in coverage.unread_files] == ["extension/lib.node"]
    assert coverage.code_bytes_total == len("fetch(a);\nexec(b);\n")


def test_code_bytes_count_every_executable_file_including_unread_ones() -> None:
    archive = archive_of(
        {MAIN: "é" * 10, "extension/run.py": "x = 1", "extension/big.js": b"z" * 50, "extension/a.md": "ignored"}
    )
    assert compute_coverage(archive, [], SETTINGS).code_bytes_total == 20 + 5 + 50


def test_zero_sensitive_lines() -> None:
    coverage = compute_coverage(archive_of({MAIN: "let a;\n"}), [], SETTINGS, grimoire_of())
    assert (coverage.sensitive_lines_total, coverage.sensitive_lines_shown) == (0, 0)
    assert coverage.stage1_only is False


def test_a_line_that_belongs_to_two_signals_is_counted_once() -> None:
    archive = archive_of({MAIN: "fetch(a);\nlet b;\n"})
    signals = [sig(path=MAIN, line=1, signal_type="a"), sig(path=MAIN, line=1, signal_type="b")]
    shown = grimoire_of(Excerpt(1, MAIN, 1, 2, "fetch(a);\nlet b;"))
    coverage = compute_coverage(archive, signals, SETTINGS, shown)
    assert (coverage.sensitive_lines_total, coverage.sensitive_lines_shown) == (1, 1)
    assert coverage.signals_dropped == []


def test_a_line_cut_by_truncation_is_not_counted_as_shown() -> None:
    archive = archive_of({MAIN: "fetch(a);\nfetch(b);\n"})
    cut = grimoire_of(Excerpt(1, MAIN, 1, 2, "fetch(a);\nfetch(b[…truncated]"))
    coverage = compute_coverage(archive, [], SETTINGS, cut)
    assert (coverage.sensitive_lines_total, coverage.sensitive_lines_shown) == (2, 1)


def test_a_dropped_medium_signal_is_listed_and_a_shown_one_is_not() -> None:
    archive = archive_of({MAIN: "let a;\nlet b;\nlet c;\n"})
    signals = [
        sig("raw_ip", "medium", MAIN, 3),
        sig("child_process", "high", MAIN, 1),
        sig("external_url", "low", MAIN, 2),
    ]
    shown = grimoire_of(Excerpt(1, MAIN, 2, 2, "let b;"))
    dropped = compute_coverage(archive, signals, SETTINGS, shown).signals_dropped
    assert [(d.signal_type, d.severity, d.file_path, d.line_number) for d in dropped] == [
        ("child_process", "high", MAIN, 1),
        ("raw_ip", "medium", MAIN, 3),
    ]


def test_a_metadata_signal_without_an_admitted_excerpt_is_listed() -> None:
    archive = archive_of({MAIN: "let a;\n"})
    meta = sig("evil_twin", "medium", None, None, "Copy of a real extension.")
    nothing = compute_coverage(archive, [meta], SETTINGS, grimoire_of())
    assert [d.signal_type for d in nothing.signals_dropped] == ["evil_twin"]
    admitted = grimoire_of(Excerpt(1, "<metadata>", 0, 0, "Copy of a real extension.", stage1_severity="medium", kind="metadata"))
    assert compute_coverage(archive, [meta], SETTINGS, admitted).signals_dropped == []


def test_unread_files_with_reasons_and_the_entry_file_flag() -> None:
    files = {
        MAIN: 'require("../lib.node");',
        "extension/lib.node": b"\x00\x01",
        "extension/bad.js": b"\xff\xfe\x00",
        "extension/huge.js": "a" * 60,
        "extension/logo.png": b"\x89PNG",
        "extension/extension.vsixmanifest": b"<xml/>",
    }
    archive = archive_of(files, max_text_file_bytes=45)
    coverage = compute_coverage(archive, [], settings_with(max_text_file_bytes=45))
    assert [(u.path, u.reason, u.is_entry_file) for u in coverage.unread_files] == [
        ("extension/bad.js", "undecodable", False),
        ("extension/huge.js", "too_large", False),
        ("extension/lib.node", "binary", True),
    ]
