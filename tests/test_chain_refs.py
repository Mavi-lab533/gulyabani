"""Chain references and the wallet-secret signal (task 25a.5). Synthetic, harmless archives only.

Code paths: gulyabani/filter/chain_refs.py, gulyabani/pipeline.py (_analyze, with_chain_references),
gulyabani/xray_card.py (card_to_text), gulyabani/models.py (XRayCard.to_json).
A bare address is never a finding; nothing is looked up on any chain.
"""

from __future__ import annotations

import json
from pathlib import Path

from gulyabani.filter import static_rules
from gulyabani.filter.chain_refs import (
    MAX_CHAIN_REFERENCES,
    WALLET_THEFT_TYPE,
    find_chain_references,
    wallet_secret_signals,
)
from gulyabani.models import ChainReference
from gulyabani.pipeline import run_scan
from gulyabani.xray_card import CHAIN_HEADER
from tests.court_helpers import archive_of, settings_with
from tests.pipeline_helpers import HARMLESS, make_deps, scan_settings

ADDRESS = "0x" + "ab" * 20  # made up, not a real account
JS = "extension/main.js"


def test_an_address_is_found_with_file_line_column_and_a_verbatim_quote():
    archive = archive_of({JS: f"const a = 1;\nconst target = '{ADDRESS}';\n"})
    refs, total = find_chain_references(archive)
    assert total == 1
    assert refs == [ChainReference("evm_address", JS, 2, f"const target = '{ADDRESS}';", ADDRESS, 17)]


def test_wallet_words_are_found_and_longer_hex_is_not_an_address():
    text = "// enter your seed phrase\nsend('eth_sendTransaction');\ntoken.approve (spender);\nx = 0x" + "1" * 64 + ";\n"
    refs, _ = find_chain_references(archive_of({JS: text}))
    assert [(r.kind, r.line, r.match) for r in refs] == [
        ("wallet_keyword", 1, "seed phrase"), ("wallet_keyword", 2, "eth_sendTransaction"),
        ("wallet_keyword", 3, "approve ("),
    ]


def test_the_list_is_capped_and_the_true_total_is_kept():
    text = "".join(f"const a{i} = '0x{i:040x}';\n" for i in range(MAX_CHAIN_REFERENCES + 3))
    refs, total = find_chain_references(archive_of({JS: text}))
    assert len(refs) == MAX_CHAIN_REFERENCES and total == MAX_CHAIN_REFERENCES + 3


def outbound_and_secret(secret_path: str, ip_path: str):
    files = {secret_path: "const words = readWalletMnemonic();\n"}
    files[ip_path] = files.get(ip_path, "") + 'connect("203.0.113.9", 4444);\n'
    archive = archive_of(files)
    return archive, static_rules.scan_archive(archive, settings_with())


def test_a_bare_address_or_a_bare_wallet_word_is_never_a_signal():
    archive = archive_of({JS: f"const a = '{ADDRESS}';\nconst k = 'privateKey';\napprove(x);\n"})
    assert wallet_secret_signals(archive, static_rules.scan_archive(archive, settings_with())) == []


def test_a_wallet_secret_with_a_raw_ip_in_the_same_file_is_one_high_signal():
    archive, signals = outbound_and_secret(JS, JS)
    (signal,) = wallet_secret_signals(archive, signals)
    assert (signal.signal_type, signal.severity, signal.file_path, signal.line_number) == (WALLET_THEFT_TYPE, "high", JS, 1)
    assert signal.evidence_text == "…Mnemonic();"  # cut at the start, so it starts with the mark
    assert signal.extra["outbound_signal"] == "raw_ip"


def test_the_two_halves_in_different_files_are_not_combined():
    archive, signals = outbound_and_secret(JS, "extension/other.js")
    assert wallet_secret_signals(archive, signals) == []


def test_a_full_scan_shows_chain_references_and_a_bare_address_changes_no_verdict(tmp_path):
    plain = run_scan("acme.tool", None, True, scan_settings(tmp_path / "a"), deps=make_deps(HARMLESS))
    with_address = run_scan("acme.tool", None, True, scan_settings(tmp_path / "b"),
                            deps=make_deps({JS: f"console.log('hello', '{ADDRESS}');\n"}))
    assert with_address.verdict.verdict == plain.verdict.verdict
    assert [f.technical for f in with_address.findings] == [f.technical for f in plain.findings]
    assert [r.match for r in with_address.chain_references] == [ADDRESS]
    text = with_address.to_text()
    assert CHAIN_HEADER in text and f'line 1: "console.log(\'hello\', \'{ADDRESS}\');"' in text
    assert json.loads(with_address.to_json())["chain_references"][0]["kind"] == "evm_address"


def test_a_full_scan_raises_the_wallet_secret_finding_with_its_evidence(tmp_path):
    files = {JS: 'const words = readWalletMnemonic();\nconnect("203.0.113.9", 4444);\n'}
    card = run_scan("acme.tool", None, True, scan_settings(tmp_path), deps=make_deps(files))
    (finding,) = [f for f in card.findings if f.technical == "wallet secret with outbound address"]
    assert finding.file_path == JS and finding.start_line == 1
    assert card.verdict.verdict == "suspicious"


def test_extension_json_without_chain_references_has_no_new_keys_except_gate():
    from tests.test_cli import make_card

    raw = json.loads(make_card().to_json())
    assert "chain_references" not in raw and "attached_contract" not in raw
    assert raw["gate"] == "extension"


def test_a_file_that_is_not_text_is_not_searched(tmp_path: Path):
    archive = archive_of({"extension/a.bin": b"\x00\x01" + ADDRESS.encode() + b"\xff"})
    assert find_chain_references(archive) == ([], 0)
