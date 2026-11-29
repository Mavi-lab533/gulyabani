"""Integration tests for the text file reading fix and the wallet word match fix, through the full scan.

Code paths: gulyabani/archive_reader.py (`_decode`, `unread_reason`), gulyabani/filter/static_rules.py
(`scan_archive`, `_scan_error`), gulyabani/filter/chain_refs.py (`SECRET_WORDS`, `wallet_secret_signals`),
gulyabani/pipeline.py (`run_scan`), gulyabani/xray_card.py ("Files not read").

Claims checked on in-memory archives (synthetic, harmless data, no network, no AI):
- A harmless script plus plain text files with unknown names (`DCO`, `.prettierignore`) is clean and lists no
  unread file. "Clean" here means only that nothing was found in the parts that were read (Req 2.1, 2.5).
- The same archive plus `blob.dll` is "Could not be checked" with `blob.dll` listed as "binary file" (Req 2.2, 2.4).
- The same archive plus an invalid UTF-8 file with an unknown name is "Could not be checked", listed as
  "could not be decoded", and raises a `scan_error` signal (Req 2.3, 2.4).
- `TSPrivateKeyword` with a localhost `raw_ip` signal raises no `wallet_secret_with_outbound`, while
  `walletPrivateKey` in the same file shape does (Req 2.6, 2.7, 3.7).
"""

from __future__ import annotations

import json
from pathlib import Path

from gulyabani.filter import static_rules
from gulyabani.filter.chain_refs import WALLET_THEFT_TYPE, wallet_secret_signals
from gulyabani.pipeline import run_scan
from tests.court_helpers import archive_of, settings_with
from tests.pipeline_helpers import HARMLESS, make_deps, scan_settings

PLAIN_TEXT_FILES: dict[str, str | bytes] = {
    "extension/DCO": b"Developer Certificate of Origin\n",
    "extension/.prettierignore": b"dist\n",
}
JS = "extension/main.js"


def full_scan(tmp_path: Path, extra: dict[str, str | bytes]):  # type: ignore[no-untyped-def]
    files = {**HARMLESS, **PLAIN_TEXT_FILES, **extra}
    return run_scan("acme.tool", None, True, scan_settings(tmp_path), deps=make_deps(files))


def test_plain_text_files_with_unknown_names_are_read_and_the_scan_is_clean(tmp_path: Path) -> None:
    card = full_scan(tmp_path, {})
    assert card.verdict.verdict == "clean"
    assert "Files not read: none" in card.to_text()
    assert card.verdict.coverage.unread_files == []  # type: ignore[union-attr]
    assert json.loads(card.to_output_json())["verdict"]["verdict"] == "clean"


def test_a_dll_next_to_plain_text_files_makes_the_scan_could_not_be_checked(tmp_path: Path) -> None:
    card = full_scan(tmp_path, {"extension/blob.dll": b"harmless test bytes, plain ASCII only\n"})
    assert card.verdict.verdict == "unscanned"
    text = card.to_text()
    assert "Verdict: Could not be checked (unscanned)" in text
    assert "Files not read: extension/blob.dll (binary file)" in text
    assert "extension/DCO" not in text.split("Files not read:", 1)[1].splitlines()[0]
    assert [(u.path, u.reason) for u in card.verdict.coverage.unread_files] == [  # type: ignore[union-attr]
        ("extension/blob.dll", "binary")
    ]
    assert json.loads(card.to_output_json())["verdict"]["verdict"] == "could_not_be_checked"


def test_an_invalid_utf8_file_with_an_unknown_name_makes_the_scan_could_not_be_checked(tmp_path: Path) -> None:
    path = "extension/LICENSE"
    data = b"caf\xe9"
    card = full_scan(tmp_path, {path: data})
    assert card.verdict.verdict == "unscanned"
    text = card.to_text()
    assert "Verdict: Could not be checked (unscanned)" in text
    assert f"Files not read: {path} (could not be decoded)" in text
    assert [(u.path, u.reason) for u in card.verdict.coverage.unread_files] == [  # type: ignore[union-attr]
        (path, "undecodable")
    ]
    assert json.loads(card.to_output_json())["verdict"]["verdict"] == "could_not_be_checked"
    # The scan_error signal comes from the static rules on the same archive.
    archive = archive_of({**HARMLESS, **PLAIN_TEXT_FILES, path: data})
    signals = static_rules.scan_archive(archive, settings_with())
    errors = [s for s in signals if s.signal_type == "scan_error" and s.extra.get("could_not_be_checked") is True]
    assert [s.file_path for s in errors] == [path]
    assert errors[0].extra["reason"] == "undecodable"


def test_an_identifier_with_an_outbound_ip_raises_no_wallet_signal_but_a_whole_word_does() -> None:
    outbound = 'connect("203.0.113.9", 4444);'  # routable: a loopback address no longer counts as outbound
    identifier = archive_of({JS: f"kind: SyntaxKind.TSPrivateKeyword,\n{outbound}\n"})
    whole_word = archive_of({JS: f"const walletPrivateKey = load();\n{outbound}\n"})

    identifier_signals = static_rules.scan_archive(identifier, settings_with())
    assert any(s.signal_type == "raw_ip" for s in identifier_signals)  # the outbound half is present
    wallet = [s for s in wallet_secret_signals(identifier, identifier_signals) if s.signal_type == WALLET_THEFT_TYPE]
    assert wallet == []

    whole_signals = static_rules.scan_archive(whole_word, settings_with())
    assert any(s.signal_type == "raw_ip" for s in whole_signals)
    raised = [s for s in wallet_secret_signals(whole_word, whole_signals) if s.signal_type == WALLET_THEFT_TYPE]
    assert [(s.severity, s.file_path, s.line_number) for s in raised] == [("high", JS, 1)]
