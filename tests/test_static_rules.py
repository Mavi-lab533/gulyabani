"""Tests for the Stage 1 static rules (tasks 6.1 to 6.9). Synthetic archives only."""

from __future__ import annotations

import json
from typing import Any

import pytest

from gulyabani.archive_reader import MANIFEST_PATH, read_archive
from gulyabani.config import Settings
from gulyabani.filter.static_rules import (
    DEFAULT_CREDENTIAL_PATTERNS,
    DEFAULT_TUNNEL_PATTERNS,
    comment_spans,
    scan_archive,
)
from gulyabani.models import Signal
from tests.conftest import make_vsix

SETTINGS = Settings(_env_file=None)
JS = "extension/src/main.js"
EVIL = "http://evil.example.invalid/x"


def scan(
    files: dict[str, str | bytes],
    manifest: dict[str, Any] | None = None,
    settings: Settings = SETTINGS,
    **kwargs: Any,
) -> list[Signal]:
    contents = {MANIFEST_PATH: json.dumps(manifest or {"name": "x"}), **files}
    archive = read_archive(make_vsix(contents), max_text_file_bytes=settings.max_text_file_bytes)
    return scan_archive(archive, settings, **kwargs)


def of_type(signals: list[Signal], signal_type: str) -> list[Signal]:
    return [s for s in signals if s.signal_type == signal_type]


# --- 6.1 scaffold and evidence format -------------------------------------------------


def test_evidence_is_cut_to_200_characters() -> None:
    line = f'var u = "http://evil.example.invalid/{"a" * 400}";'
    (signal,) = of_type(scan({JS: line}), "external_url")
    assert len(signal.evidence_text) == 200
    # Task 24.2: the text starts after column 1, so it begins with "…" (it was cut at the start).
    assert signal.evidence_text.startswith("\u2026http://evil.example.invalid/")
    assert signal.evidence_text.endswith("\u2026")


def test_signal_has_path_line_type_and_severity() -> None:
    (signal,) = of_type(scan({JS: f'a();\nvar u = "{EVIL}";'}), "external_url")
    assert (signal.file_path, signal.line_number, signal.severity) == (JS, 2, "low")
    # From the hit column to the end of the line; task 24.2: "…" marks the cut start.
    assert signal.evidence_text == "\u2026" + EVIL + '";'


def test_undecodable_file_gives_a_skipped_check_and_scanning_continues() -> None:
    signals = scan({"extension/bad.js": b"var a;\xff\xfe", JS: f'var u = "{EVIL}";'})
    (error,) = of_type(signals, "scan_error")
    assert (error.severity, error.file_path, error.line_number) == ("low", "extension/bad.js", None)
    assert error.evidence_text == "extension/bad.js could not be read: it is not valid UTF-8 text."
    assert error.extra == {"reason": "undecodable", "could_not_be_checked": True}  # a skipped check, not a finding
    assert len(of_type(signals, "external_url")) == 1  # the other file was still scanned


def test_oversized_text_file_gives_a_skipped_check() -> None:
    small = Settings(_env_file=None, max_text_file_bytes=50)
    signals = scan({JS: "a" * 200}, settings=small)
    (error,) = of_type(signals, "scan_error")
    assert error.extra["reason"] == "too_large" and error.extra["could_not_be_checked"] is True
    assert error.evidence_text == f"{JS} could not be read: it is larger than 50 bytes."


def test_binary_and_image_files_give_no_scan_error() -> None:
    assert scan({"extension/a.node": b"\x00\x01", "extension/i.png": b"\x89PNG"}) == []


def test_identical_input_gives_identical_signals() -> None:
    files = {JS: f'var u = "{EVIL}"; // http://x.example.invalid\nconst p = "~/.ssh/id_rsa";'}
    assert scan(files) == scan(files)


def test_signals_come_in_path_then_line_order() -> None:
    files = {"extension/b.js": f'x;\ny = "{EVIL}";', "extension/a.js": f'z = "{EVIL}";'}
    paths = [(s.file_path, s.line_number) for s in scan(files)]
    assert paths == [("extension/a.js", 1), ("extension/b.js", 2)]


def test_clean_extension_gives_no_signals() -> None:
    assert scan({JS: "function activate() { return 1 + 1; }\n"}) == []


# --- 6.2 invisible Unicode ------------------------------------------------------------


# U+00A0 (no-break space) was removed from this list on purpose: it is no longer flagged (yaml-scan false-alarm fix).
# tests/test_stage1_false_alarms.py pins the new behavior.
# Ruleset 9: a bidirectional override is medium (Trojan Source); a lone zero-width or control character is low.
# A run of 8 or more hidden characters is medium again: tests/test_ruleset9.py.
@pytest.mark.parametrize("char", ["\u200b", "\u202e", "\u2060", "\u200d", "\x00", "\x1b"])
def test_invisible_characters_are_flagged(char: str) -> None:
    (signal,) = of_type(scan({JS: f"var a{char}b = 1;"}), "invisible_unicode")
    assert signal.severity == ("medium" if char == "\u202e" else "low")
    assert (signal.file_path, signal.line_number) == (JS, 1)
    assert f"<U+{ord(char):04X}>" in signal.evidence_text
    assert signal.extra["codepoints"] == [f"U+{ord(char):04X}"]


def test_bom_at_offset_zero_is_allowed() -> None:
    assert of_type(scan({JS: "\ufeffvar a = 1;\n"}), "invisible_unicode") == []


def test_bom_later_in_file_is_flagged() -> None:
    signals = scan({JS: "var a = 1;\n\ufeffvar b = 2;\n"})
    (signal,) = of_type(signals, "invisible_unicode")
    assert signal.line_number == 2  # even at the start of line 2


def test_second_bom_at_start_is_flagged() -> None:
    (signal,) = of_type(scan({JS: "\ufeff\ufeffvar a;"}), "invisible_unicode")
    assert signal.line_number == 1


def test_tab_cr_lf_and_space_are_clean() -> None:
    assert scan({JS: "a\t=\r\n  1;\rb\n"}) == []


def test_plain_unicode_text_is_clean() -> None:
    assert scan({"extension/README.md": "Merhaba dünya, 你好, ñ, é, 🙂\n"}) == []


def test_invisible_rule_applies_to_every_text_file() -> None:
    signals = scan({"extension/README.md": "hello\u200bworld", "extension/a.json": '{"a":"\u202e"}'})
    assert {s.file_path for s in of_type(signals, "invisible_unicode")} == {
        "extension/README.md",
        "extension/a.json",
    }


def test_one_invisible_signal_per_line_counts_all_hits() -> None:
    (signal,) = of_type(scan({JS: "a\u200b\u200c\u200b"}), "invisible_unicode")
    assert signal.extra["matches_on_line"] == 3
    assert signal.extra["codepoints"] == ["U+200B", "U+200C"]


# --- 6.3 encoded blobs ------------------------------------------------------------------

DATA = bytes(range(256)) * 4


def b64(size: int) -> str:
    import base64

    return base64.b64encode(DATA[:size]).decode()


def test_large_base64_blob_is_flagged() -> None:
    (signal,) = of_type(scan({JS: f'var d = "{b64(700)}";'}), "encoded_blob")
    assert signal.severity == "low"
    assert signal.extra["decoded_bytes"] > 512


def test_short_blob_decoding_to_under_512_bytes_is_not_flagged() -> None:
    assert of_type(scan({JS: f'var d = "{b64(48)}";'}), "encoded_blob") == []  # 64 characters
    assert of_type(scan({JS: f'var d = "{b64(300)}";'}), "encoded_blob") == []


def test_hex_blob_is_flagged() -> None:
    (signal,) = of_type(scan({JS: f'var d = "{DATA[:600].hex()}";'}), "encoded_blob")
    assert signal.extra["decoded_bytes"] == 600


def test_blob_threshold_is_exclusive() -> None:
    assert of_type(scan({JS: DATA[:512].hex()}), "encoded_blob") == []  # exactly 512
    assert len(of_type(scan({JS: DATA[:513].hex()}), "encoded_blob")) == 1


def test_blob_threshold_follows_settings() -> None:
    low = Settings(_env_file=None, min_blob_decoded_bytes=100)
    assert len(of_type(scan({JS: f'"{b64(300)}"'}, settings=low), "encoded_blob")) == 1


def test_banner_line_is_not_a_blob() -> None:
    assert of_type(scan({JS: "// " + "=" * 1500}), "encoded_blob") == []


def test_blob_rule_applies_to_every_text_file() -> None:
    assert len(of_type(scan({"extension/data.json": f'{{"k":"{b64(700)}"}}'}), "encoded_blob")) == 1


# --- 6.4 external URLs ------------------------------------------------------------------


def test_url_in_code_is_flagged_low() -> None:
    (signal,) = of_type(scan({JS: f'fetch("{EVIL}");'}), "external_url")
    assert signal.severity == "low"
    assert signal.extra["host"] == "evil.example.invalid"


def test_url_with_port_and_path_reports_host_only() -> None:
    (signal,) = of_type(scan({JS: 'x = "https://evil.example.invalid:8443/a?b=1";'}), "external_url")
    assert signal.extra["host"] == "evil.example.invalid"


@pytest.mark.parametrize(
    "line",
    [
        f"// call {EVIL}",
        f"/* {EVIL} */",
        f"var a = 1; // {EVIL}",
        f"/**\n * docs {EVIL}\n */",
    ],
)
def test_url_in_js_comment_is_ignored(line: str) -> None:
    assert of_type(scan({JS: line}), "external_url") == []


def test_url_after_closed_block_comment_on_same_line_is_flagged() -> None:
    assert len(of_type(scan({JS: f'/* note */ fetch("{EVIL}");'}), "external_url")) == 1


def test_comment_markers_inside_strings_do_not_hide_urls() -> None:
    assert len(of_type(scan({JS: f'var s = "//"; fetch("{EVIL}");'}), "external_url")) == 1


def test_url_in_readme_is_ignored() -> None:
    assert of_type(scan({"extension/README.md": f"See {EVIL}"}), "external_url") == []


def test_url_in_manifest_metadata_is_ignored() -> None:
    manifest = {"name": "x", "bugs": {"url": EVIL}, "funding": EVIL}
    assert of_type(scan({}, manifest=manifest), "external_url") == []


@pytest.mark.parametrize(
    "host",
    ["github.com", "raw.githubusercontent.com", "microsoft.com", "visualstudio.com", "open-vsx.org", "npmjs.com"],
)
def test_allowlisted_host_is_ignored(host: str) -> None:
    assert of_type(scan({JS: f'fetch("https://{host}/a/b");'}), "external_url") == []


def test_allowlist_is_exact_not_suffix() -> None:
    signals = scan({JS: 'fetch("https://api.github.com/x"); fetch("https://github.com.evil.invalid/");'})
    assert len(of_type(signals, "external_url")) == 1  # one line, first hit
    assert of_type(signals, "external_url")[0].extra["matches_on_line"] == 2


def test_manifest_repository_and_homepage_hosts_are_ignored() -> None:
    manifest = {
        "name": "x",
        "repository": {"type": "git", "url": "git+https://git.example.invalid/a/b.git"},
        "homepage": "https://home.example.invalid/x",
    }
    code = 'a("https://git.example.invalid/a"); b("https://home.example.invalid/");'
    assert of_type(scan({JS: code}, manifest=manifest), "external_url") == []


def test_manifest_repository_given_as_string_is_ignored() -> None:
    manifest = {"name": "x", "repository": "https://git.example.invalid/a/b"}
    assert of_type(scan({JS: 'a("https://git.example.invalid/");'}, manifest=manifest), "external_url") == []


def test_extra_allowed_hosts_are_ignored() -> None:
    signals = scan({JS: f'fetch("{EVIL}");'}, extra_allowed_hosts=["evil.example.invalid"])
    assert of_type(signals, "external_url") == []


def test_url_rule_covers_python_shell_and_powershell() -> None:
    files = {
        "extension/a.py": f'import x\nu = "{EVIL}"  # {EVIL}\n',
        "extension/a.sh": f"curl {EVIL}\n",
        "extension/a.ps1": f'iwr "{EVIL}"\n',
    }
    assert {s.file_path for s in of_type(scan(files), "external_url")} == set(files)


def test_python_shell_and_powershell_comments_are_ignored() -> None:
    files = {
        "extension/a.py": f"# {EVIL}\n",
        "extension/a.sh": f"# {EVIL}\necho $# done\n",
        "extension/a.ps1": f"# {EVIL}\n<# {EVIL}\n{EVIL} #>\n",
    }
    assert of_type(scan(files), "external_url") == []


def test_hash_inside_a_python_string_is_not_a_comment() -> None:
    assert len(of_type(scan({"extension/a.py": f'u = "#{EVIL}"\n'}), "external_url")) == 1


def test_url_with_ip_host_is_a_raw_ip_not_an_external_url() -> None:
    signals = scan({JS: 'fetch("http://203.0.113.9:8080/x");'})
    assert of_type(signals, "external_url") == []
    assert len(of_type(signals, "raw_ip")) == 1


def test_url_in_json_file_is_not_executable_code() -> None:
    assert of_type(scan({"extension/data.json": f'{{"u":"{EVIL}"}}'}), "external_url") == []


def test_url_with_runtime_host_is_skipped() -> None:
    assert of_type(scan({JS: "fetch(`http://${host}/x`);"}), "external_url") == []


# --- 6.5 raw IP addresses ----------------------------------------------------------------


def test_ipv4_literal_is_flagged_medium() -> None:
    (signal,) = of_type(scan({JS: 'connect("203.0.113.9", 4444);'}), "raw_ip")
    assert signal.severity == "medium"
    assert signal.extra["address"] == "203.0.113.9"


@pytest.mark.parametrize("address", ["2001:db8::1", "::1", "fe80::1", "2001:db8:0:0:0:0:0:1"])
def test_ipv6_literal_is_flagged(address: str) -> None:
    (signal,) = of_type(scan({JS: f'connect("{address}");'}), "raw_ip")
    assert signal.extra["address"] == address


def test_bracketed_ipv6_in_url_is_flagged() -> None:
    assert len(of_type(scan({JS: 'fetch("http://[2001:db8::1]:80/");'}), "raw_ip")) == 1


def test_ip_in_comment_is_ignored() -> None:
    assert of_type(scan({JS: "// 203.0.113.9\n/* ::1 */"}), "raw_ip") == []


@pytest.mark.parametrize(
    "text",
    ['v = "1.2.3";', 'v = "10.0.19041.0";', 'v = "999.1.1.1";', 't = "12:30:45";', "x = Foo::bar;", 'a = "1.2.3.4.5";'],
)
def test_version_numbers_and_similar_text_are_not_ips(text: str) -> None:
    assert of_type(scan({JS: text}), "raw_ip") == []


def test_ip_rule_ignores_non_executable_files() -> None:
    assert of_type(scan({"extension/README.md": "server 203.0.113.9"}), "raw_ip") == []


# --- 6.6 tunnel services ---------------------------------------------------------------------


@pytest.mark.parametrize("pattern", DEFAULT_TUNNEL_PATTERNS)
def test_each_default_tunnel_pattern_is_flagged(pattern: str) -> None:
    host = pattern if "." in pattern else f"abc.{pattern}.invalid"
    (signal,) = of_type(scan({JS: f'fetch("https://{host}/p");'}), "tunnel_service")
    assert signal.severity == "medium"
    assert signal.extra["pattern"] == pattern


def test_tunnel_rule_applies_to_every_text_file() -> None:
    files = {"extension/README.md": "send to https://x.ngrok.invalid", "extension/a.json": '{"u":"a.serveo.net"}'}
    assert {s.file_path for s in of_type(scan(files), "tunnel_service")} == set(files)


def test_tunnel_rule_is_case_insensitive() -> None:
    assert len(of_type(scan({JS: 'x = "https://ABC.NGROK.invalid"'}), "tunnel_service")) == 1


def test_custom_tunnel_list_replaces_the_default() -> None:
    code = 'a("https://x.evil-relay.invalid"); b("https://x.ngrok.invalid");'
    (signal,) = of_type(scan({JS: code}, tunnel_patterns=["evil-relay"]), "tunnel_service")
    assert signal.extra["pattern"] == "evil-relay"
    assert signal.extra["matches_on_line"] == 1


def test_unrelated_host_is_not_flagged() -> None:
    assert of_type(scan({JS: 'fetch("https://example.invalid/x");'}), "tunnel_service") == []


def test_plain_word_in_prose_is_not_a_host() -> None:
    assert of_type(scan({"extension/README.md": "Do not use ngrok or pipedream here."}), "tunnel_service") == []


# --- 6.7 theme with code -----------------------------------------------------------------------

THEME = {"name": "t", "categories": ["Themes"]}


def test_pure_theme_without_code_gives_no_signal() -> None:
    assert scan({"extension/themes/a.json": "{}"}, manifest=THEME) == []


def test_theme_with_activate_is_low() -> None:
    (signal,) = of_type(scan({JS: "exports.activate = activate;"}, manifest=THEME), "theme_with_code")
    assert signal.severity == "low"
    assert (signal.file_path, signal.line_number) == (JS, 1)
    assert signal.extra["has_outbound_network"] is False


def test_theme_with_activate_and_url_is_high() -> None:
    code = f'exports.activate = () => fetch("{EVIL}");'
    (signal,) = of_type(scan({JS: code}, manifest=THEME), "theme_with_code")
    assert signal.severity == "high"
    assert signal.extra["has_outbound_network"] is True


def test_theme_with_activate_and_raw_ip_is_high() -> None:
    code = 'exports.activate = () => connect("203.0.113.9");'
    assert of_type(scan({JS: code}, manifest=THEME), "theme_with_code")[0].severity == "high"


def test_allowlisted_url_does_not_make_a_theme_high() -> None:
    code = 'exports.activate = () => fetch("https://github.com/a");'
    assert of_type(scan({JS: code}, manifest=THEME), "theme_with_code")[0].severity == "low"


def test_network_call_in_another_file_counts() -> None:
    files = {JS: "exports.activate = 1;", "extension/src/net.js": f'f("{EVIL}");'}
    assert of_type(scan(files, manifest=THEME), "theme_with_code")[0].severity == "high"


def test_mixed_categories_give_no_signal() -> None:
    manifest = {"name": "t", "categories": ["Themes", "Programming Languages"]}
    assert of_type(scan({JS: "exports.activate = 1;"}, manifest=manifest), "theme_with_code") == []


def test_non_theme_extension_gives_no_signal() -> None:
    manifest = {"name": "t", "categories": ["Linters"]}
    assert of_type(scan({JS: "exports.activate = 1;"}, manifest=manifest), "theme_with_code") == []


def test_missing_categories_give_no_signal() -> None:
    assert of_type(scan({JS: "exports.activate = 1;"}), "theme_with_code") == []


@pytest.mark.parametrize("category", ["Keymaps", "Language Packs", "Snippets", "themes"])
def test_every_theme_like_category_counts(category: str) -> None:
    manifest = {"name": "t", "categories": [category]}
    assert len(of_type(scan({JS: "exports.activate = 1;"}, manifest=manifest), "theme_with_code")) == 1


@pytest.mark.parametrize(
    "code",
    [
        "export function activate(ctx) {}",
        "export async function activate(ctx) {}",
        "export const activate = () => {};",
        "module.exports = { activate, deactivate };",
        "export { activate };",
        'exports["activate"] = activate;',
        'Object.defineProperty(exports, "activate", { value: 1 });',
        "vscode.commands.registerCommand('a.b', () => {});",
        "context.subscriptions.push(d);",
        "vscode.window.showInformationMessage('hi');",
    ],
)
def test_activation_forms_are_recognised(code: str) -> None:
    assert len(of_type(scan({JS: code}, manifest=THEME), "theme_with_code")) == 1


def test_activate_mentioned_in_a_comment_is_ignored() -> None:
    assert of_type(scan({JS: "// exports.activate = activate;"}, manifest=THEME), "theme_with_code") == []


def test_typescript_declaration_files_are_ignored() -> None:
    files = {"extension/types/a.d.ts": "export function activate(): void;"}
    assert of_type(scan(files, manifest=THEME), "theme_with_code") == []


def test_theme_signal_cites_activate_line_and_records_manifest_line() -> None:
    manifest_text = '{\n  "name": "t",\n  "categories": ["Themes"]\n}'
    archive = read_archive(make_vsix({MANIFEST_PATH: manifest_text, JS: "var a;\n\nexports.activate = a;"}))
    (signal,) = of_type(scan_archive(archive, SETTINGS), "theme_with_code")
    assert signal.line_number == 3
    assert signal.extra["manifest_line"] == 3


# --- 6.8 child_process ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "const { spawn } = require('child_process');\nspawn('ls');",
        "const { exec } = require('child_process');\nexec('ls');",
        "const { execFile } = require('node:child_process');\nexecFile('ls');",
        "const { fork } = require('child_process');\nfork('a.js');",
        "const cp = require('child_process');\ncp.spawn('ls');",
        "import { exec as run } from 'child_process';\nrun('ls');",
        "import * as cp from 'child_process';\ncp.execFile('ls');",
        "const { exec: run } = require('child_process');\nrun('ls');",
        "require('child_process').exec('ls');\n",
        "const { execSync } = require('child_process');\nexecSync('ls');",
    ],
)
def test_each_child_process_form_is_flagged(code: str) -> None:
    (signal,) = of_type(scan({JS: code}), "child_process")
    assert signal.severity == "low"  # ruleset 9: a call is a capability; medium needs a shell or download marker
    assert signal.extra["function"] in {"spawn", "exec", "execFile", "fork"}


def test_child_process_signal_cites_the_call_line() -> None:
    code = "const cp = require('child_process');\n\nfunction go() {\n  cp.exec('ls');\n}\n"
    (signal,) = of_type(scan({JS: code}), "child_process")
    assert signal.line_number == 4
    # Task 24.2: the line starts with two spaces before the hit, so the evidence begins with "…".
    assert signal.evidence_text == "\u2026cp.exec('ls');"


def test_similarly_named_functions_are_not_flagged() -> None:
    code = "function exec(a) { return a; }\nexec(1);\nconst m = /a/.exec('a');\nspawn(2);\n"
    assert of_type(scan({JS: code}), "child_process") == []


def test_require_without_a_call_is_not_flagged() -> None:
    assert of_type(scan({JS: "const cp = require('child_process');"}), "child_process") == []


def test_comment_mentions_are_ignored() -> None:
    code = "// const cp = require('child_process'); cp.exec('x');\n/* require('child_process').spawn('y') */\n"
    assert of_type(scan({JS: code}), "child_process") == []


def test_child_process_in_python_is_not_checked() -> None:
    code = "const { exec } = require('child_process'); exec('a')"
    assert of_type(scan({"extension/a.py": code}), "child_process") == []


def test_two_calls_on_one_line_give_one_signal() -> None:
    code = "const cp = require('child_process');\ncp.exec('a'); cp.spawn('b');"
    (signal,) = of_type(scan({JS: code}), "child_process")
    assert signal.extra["matches_on_line"] == 2


# --- 6.9 credential paths ---------------------------------------------------------------------------


@pytest.mark.parametrize("pattern", DEFAULT_CREDENTIAL_PATTERNS)
def test_each_default_credential_pattern_is_flagged(pattern: str) -> None:
    (signal,) = of_type(scan({JS: f'const p = "/home/u/{pattern}";'}), "credential_path")
    assert signal.severity == "low"
    assert signal.extra["pattern"] == pattern


@pytest.mark.parametrize("quote", ["'", '"', "`"])
def test_every_quote_style_counts(quote: str) -> None:
    code = f"const p = {quote}~/.aws/credentials{quote};"
    assert len(of_type(scan({JS: code}), "credential_path")) == 1


def test_pattern_outside_a_string_literal_is_not_flagged() -> None:
    code = "// reads .ssh/id_rsa\nconst c = document.Cookies;\nkeychain.read();"
    assert of_type(scan({JS: code}), "credential_path") == []


def test_windows_backslash_paths_match() -> None:
    code = r'const p = "C:\\Users\\me\\.ssh\\id_rsa";'
    assert len(of_type(scan({JS: code}), "credential_path")) == 1


def test_custom_credential_list_replaces_the_default() -> None:
    code = 'a("wallet.dat"); b("~/.ssh/id_rsa");'
    (signal,) = of_type(scan({JS: code}, credential_patterns=["wallet.dat"]), "credential_path")
    assert signal.extra["pattern"] == "wallet.dat"


def test_unterminated_quotes_do_not_hang_or_flag() -> None:
    code = "don't it's " * 20000 + "Cookies"
    assert of_type(scan({"extension/README.md": code}), "credential_path") == []


def test_credential_rule_reads_every_text_file() -> None:
    assert len(of_type(scan({"extension/a.json": '{"p": "~/.config/x"}'}), "credential_path")) == 1


# --- comment scanner ---------------------------------------------------------------------------------


def test_comment_spans_for_each_language() -> None:
    assert comment_spans("a // b\nc", ".js") == [(2, 6)]
    assert comment_spans("a /* b */ c", ".ts") == [(2, 9)]
    assert comment_spans("a /* open\nb", ".js") == [(2, 11)]
    assert comment_spans("a # b\nc", ".py") == [(2, 5)]
    assert comment_spans("a #b", ".sh") == [(2, 4)]
    assert comment_spans("a$#b", ".sh") == []
    assert comment_spans("<# b #> c", ".ps1") == [(0, 7)]
    assert comment_spans("a // b", ".json") == []


def test_comment_scanner_skips_markers_inside_strings() -> None:
    assert comment_spans("'// x' + \"/* y */\" + `// z`", ".js") == []
