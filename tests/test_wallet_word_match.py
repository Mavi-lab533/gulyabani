"""Bug condition tests for defect 2: the wallet-secret match fires inside identifiers.

Code paths: gulyabani/filter/chain_refs.py (`SECRET_WORDS`, `find_chain_references`, `wallet_secret_signals`).

Counterexamples on the unfixed code (the reason each test is marked xfail, strict):
- `SECRET_WORDS.search("kind: SyntaxKind.TSPrivateKeyword,")` returns a match on "PrivateKey" (WWM-1, WWM-4).
- A file with `TSPrivateKeyword` and a localhost `raw_ip` signal lists a `wallet_keyword` reference and raises
  a high `wallet_secret_with_outbound` signal (WWM-2).
- `prefix + marker + suffix` with a lowercase suffix, for example `mnemonics`, is matched (WWM-3).

Each xfail mark is removed in the same change that fixes the bug. Synthetic, harmless data only.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.filter import static_rules
from gulyabani.filter.chain_refs import (
    SECRET_WORDS,
    WALLET_THEFT_TYPE,
    find_chain_references,
    wallet_secret_signals,
)
from tests.court_helpers import archive_of, settings_with

JS = "extension/main.js"
MARKERS = [
    "privatekey", "PrivateKey", "private_key", "private key", "private-key",
    "seed phrase", "seedphrase", "mnemonic", "keystore", "Keystore",
]


def test_wwm_1_secret_words_does_not_match_a_typescript_keyword() -> None:
    assert SECRET_WORDS.search("kind: SyntaxKind.TSPrivateKeyword,") is None


def test_wwm_2_an_identifier_is_not_quoted_and_raises_no_wallet_signal() -> None:
    text = "kind: SyntaxKind.TSPrivateKeyword,\nconnect(\"127.0.0.1\", 4444);\n"
    archive = archive_of({JS: text})
    signals = static_rules.scan_archive(archive, settings_with())
    assert any(s.signal_type == "raw_ip" for s in signals)  # the outbound half is present
    assert [s for s in wallet_secret_signals(archive, signals) if s.signal_type == WALLET_THEFT_TYPE] == []
    references, _ = find_chain_references(archive)
    assert [r for r in references if r.kind == "wallet_keyword"] == []


# Feature: core-detection-pipeline, Property 2
@settings(max_examples=100, deadline=None)
@given(
    prefix=st.sampled_from(["", "TS", "kind: ", "x = ", "my"]),
    marker=st.sampled_from(MARKERS),
    suffix=st.builds(
        lambda head, tail: head + tail,
        st.sampled_from(list("abcdefghijklmnopqrstuvwxyz0123456789")),
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", max_size=5),
    ),
)
def test_wwm_3_a_marker_followed_by_a_lowercase_letter_or_digit_is_never_matched(
    prefix: str, marker: str, suffix: str
) -> None:
    """**Validates: Requirements 2.6**"""
    assert SECRET_WORDS.search(prefix + marker + suffix) is None


@pytest.mark.parametrize(
    "line", ["TSPrivateKeyword", "PrivateKeyword", "mnemonics", "keystores"]
)
def test_wwm_4_these_lines_do_not_match(line: str) -> None:
    assert SECRET_WORDS.search(line) is None


# --- preservation tests (Req 3.7, 3.8): these pass on the unfixed code and carry no xfail mark ----------------------

ADDRESS = "0x" + "ab" * 20  # made up, not a real account
OUTBOUND_LINES = {
    "raw_ip": 'connect("203.0.113.9", 4444);',
    "tunnel_service": 'fetch("https://abc.ngrok.invalid/p");',
}
WHOLE_WORD_LINES = [
    "private key", "private_key", "private-key", "privateKey", "PRIVATE_KEY", "walletPrivateKey",
    "MY_PRIVATE_KEY", "seed phrase", "seed_phrase", "mnemonic", "keystore",
    "const walletPrivateKey = load();", "MY_PRIVATE_KEY=abc",
]


@pytest.mark.parametrize("line", WHOLE_WORD_LINES)
def test_a_whole_word_marker_matches_and_is_quoted_verbatim(line: str) -> None:
    assert SECRET_WORDS.search(line) is not None
    references, total = find_chain_references(archive_of({JS: line + "\n"}))
    assert total == 1
    assert [(r.kind, r.file_path, r.line, r.quote) for r in references] == [("wallet_keyword", JS, 1, line)]


@pytest.mark.parametrize("outbound", sorted(OUTBOUND_LINES))
@pytest.mark.parametrize("line", ["wallet private key", "const walletPrivateKey = load();", "WALLET_PRIVATE_KEY=abc", "seed phrase"])
def test_a_whole_word_marker_with_an_outbound_signal_raises_exactly_one_high_signal(outbound: str, line: str) -> None:
    archive = archive_of({JS: f"{line}\n{OUTBOUND_LINES[outbound]}\n"})
    signals = static_rules.scan_archive(archive, settings_with())
    assert any(s.signal_type == outbound for s in signals)  # the outbound half is present
    raised = [s for s in wallet_secret_signals(archive, signals) if s.signal_type == WALLET_THEFT_TYPE]
    assert [(s.severity, s.file_path, s.line_number) for s in raised] == [("high", JS, 1)]


@pytest.mark.parametrize(
    "text",
    ["const k = 'privateKey';", "const words = readMnemonic();", f"const a = '{ADDRESS}';", "approve(x);"],
)
def test_a_bare_marker_a_bare_address_or_approve_alone_raises_nothing(text: str) -> None:
    archive = archive_of({JS: text + "\n"})
    signals = static_rules.scan_archive(archive, settings_with())
    assert wallet_secret_signals(archive, signals) == []


def test_other_chain_references_are_still_listed() -> None:
    text = (
        f"const a = '{ADDRESS}';\n"
        "send('eth_sendTransaction');\n"
        "c.setApprovalForAll(op, true);\n"
        "t.approve(spender, 1);\n"
    )
    references, total = find_chain_references(archive_of({JS: text}))
    assert total == 4
    assert [(r.kind, r.line, r.match) for r in references] == [
        ("evm_address", 1, ADDRESS),
        ("wallet_keyword", 2, "eth_sendTransaction"),
        ("wallet_keyword", 3, "setApprovalForAll"),
        ("wallet_keyword", 4, "approve("),
    ]


SEPARATORS = [" ", "=", "(", "'", '"', "_", "-", ".", ":", ";", ",", "["]
lower_text = st.text(alphabet="abcdefghijklmnopqrstuvwxyz", max_size=4)


# Feature: core-detection-pipeline, Property 4
@settings(max_examples=100, deadline=None)
@given(
    prefix=st.one_of(st.just(""), st.builds(lambda t, s: t + s, lower_text, st.sampled_from(SEPARATORS))),
    marker=st.sampled_from(MARKERS),
    suffix=st.one_of(st.just(""), st.builds(lambda s, t: s + t, st.sampled_from(SEPARATORS), lower_text)),
)
def test_a_marker_with_a_non_letter_separator_around_it_is_always_matched(
    prefix: str, marker: str, suffix: str
) -> None:
    """**Validates: Requirements 3.7**"""
    assert SECRET_WORDS.search(prefix + marker + suffix) is not None
