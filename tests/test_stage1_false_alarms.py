"""Tests for the three Stage 1 false alarms found by scanning a real, well-known extension.

Spec: .kiro/specs/yaml-scan-false-alarms/ (bugfix.md, design.md). Synthetic, harmless data only.

Bug condition (Property 1), each one failed on the code before the fix:
- `0.0.0.0` raised `raw_ip` (and so `wallet_secret_with_outbound`). Requirements 2.1, 2.2.
- U+00A0 alone raised `invisible_unicode`; with another invisible character it was listed in the
  hits and the codepoints. Requirements 2.3, 2.4.
- An extension that is itself on the popular list got a `name_collision` against a different popular
  entry. Requirement 2.5.

Preservation (Property 2), each one passes before and after the fix: every other address, every
other invisible character and every extension that is not on the popular list is judged as before.
Requirements 3.1 to 3.8.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from gulyabani.archive_reader import MANIFEST_PATH, read_archive
from gulyabani.config import Settings
from gulyabani.constants import RULESET_VERSION
from gulyabani.filter import static_rules
from gulyabani.filter.chain_refs import WALLET_THEFT_TYPE, wallet_secret_signals
from gulyabani.filter.identity import name_collision
from gulyabani.filter.popular import PopularExtension
from gulyabani.filter.static_rules import invisible_hits, ip_hits, render_invisible, scan_archive
from gulyabani.models import Signal
from tests.conftest import make_vsix

SETTINGS = Settings(_env_file=None)
JS = "extension/src/main.js"


def scan(files: dict[str, str | bytes]) -> list[Signal]:
    contents = {MANIFEST_PATH: json.dumps({"name": "x"}), **files}
    return scan_archive(read_archive(make_vsix(contents), max_text_file_bytes=SETTINGS.max_text_file_bytes), SETTINGS)


def of_type(signals: list[Signal], signal_type: str) -> list[Signal]:
    return [s for s in signals if s.signal_type == signal_type]


def wallet_signals(text: str) -> list[Signal]:
    archive = read_archive(
        make_vsix({MANIFEST_PATH: json.dumps({"name": "x"}), JS: text}),
        max_text_file_bytes=SETTINGS.max_text_file_bytes,
    )
    signals = scan_archive(archive, SETTINGS)
    return [s for s in wallet_secret_signals(archive, signals) if s.signal_type == WALLET_THEFT_TYPE]


# --- Property 1, defect 1: 0.0.0.0 is not an outbound address (Req 2.1, 2.2) ------------------------------------


def test_the_unspecified_address_is_not_a_raw_ip() -> None:
    """Counterexample before the fix: a `raw_ip` signal with address == "0.0.0.0"."""
    assert of_type(scan({JS: 's.ip = "0.0.0.0";'}), "raw_ip") == []


def test_a_wallet_word_with_only_the_unspecified_address_raises_no_wallet_signal() -> None:
    """Counterexample before the fix: a high `wallet_secret_with_outbound` caused only by 0.0.0.0."""
    assert wallet_signals('const walletPrivateKey = load();\nserver.listen(8080, "0.0.0.0");\n') == []


def test_a_mixed_line_reports_only_the_real_address() -> None:
    signals = of_type(scan({JS: 'a = "0.0.0.0 and 203.0.113.9";'}), "raw_ip")
    assert [s.extra["address"] for s in signals] == ["203.0.113.9"]
    assert [h.extra["address"] for h in ip_hits("0.0.0.0 and 203.0.113.9")] == ["203.0.113.9"]


# --- Property 2, defect 1: every other address is still reported (Req 3.1, 3.2, 3.3) ----------------------------


@pytest.mark.parametrize("address", ["203.0.113.9", "127.0.0.1", "192.168.1.1", "255.255.255.255", "1.0.0.0", "0.0.0.1"])
def test_every_other_ipv4_address_is_still_reported(address: str) -> None:
    (signal,) = of_type(scan({JS: f'connect("{address}", 4444);'}), "raw_ip")
    assert signal.extra["address"] == address


def test_ipv6_literals_are_still_reported_and_a_bare_double_colon_is_still_skipped() -> None:
    assert [h.extra["address"] for h in ip_hits('connect("2001:db8::1");')] == ["2001:db8::1"]
    assert [h.extra["address"] for h in ip_hits('connect("::1");')] == ["::1"]
    assert ip_hits("x = Foo::bar; y = ::;") == []


@pytest.mark.parametrize("address", ["203.0.113.9", "10.0.0.5"])
def test_a_wallet_word_with_a_real_address_still_raises_the_wallet_signal(address: str) -> None:
    (signal,) = wallet_signals(f'const walletPrivateKey = load();\nsend("{address}");\n')
    assert signal.severity == "high" and signal.extra["outbound_signal"] == "raw_ip"


def test_a_wallet_word_with_a_tunnel_host_still_raises_the_wallet_signal() -> None:
    (signal,) = wallet_signals('const walletPrivateKey = load();\nsend("https://abc.ngrok.invalid/x");\n')
    assert signal.extra["outbound_signal"] == "tunnel_service"


# Feature: core-detection-pipeline, Property 2
@settings(max_examples=100, deadline=None)
@given(octets=st.tuples(*[st.integers(0, 255)] * 4).filter(lambda o: o != (0, 0, 0, 0)))
def test_every_ipv4_literal_except_the_unspecified_one_is_reported(octets: tuple[int, int, int, int]) -> None:
    """**Validates: Requirements 3.1**"""
    address = ".".join(str(n) for n in octets)
    assert [h.extra["address"] for h in ip_hits(f'connect("{address}");')] == [address]


# --- Property 1, defect 2: U+00A0 is visible (Req 2.3, 2.4) -----------------------------------------------------


def test_a_no_break_space_alone_raises_no_invisible_unicode_signal() -> None:
    """Counterexample before the fix: `invisible_unicode` with codepoints == ["U+00A0"]."""
    assert of_type(scan({JS: "var a b = 1;"}), "invisible_unicode") == []
    assert invisible_hits("var a b = 1;", 1) == []


def test_a_no_break_space_next_to_a_zero_width_space_names_only_the_zero_width_space() -> None:
    (signal,) = of_type(scan({JS: "var a ​b = 1;"}), "invisible_unicode")
    assert signal.extra["codepoints"] == ["U+200B"]
    assert "<U+00A0>" not in signal.evidence_text
    assert signal.evidence_text == "…<U+200B>b = 1;"  # the text starts at the first flagged character


def test_the_no_break_space_is_rendered_as_the_space_it_is() -> None:
    assert render_invisible("var a ​b", 0) == "var a <U+200B>b"


# --- Property 2, defect 2: every other invisible character is still flagged (Req 3.4, 3.5) ---------------------

# U+FE0F is not listed: Python counts it as printable (category Mn), so it was never flagged.
INVISIBLE = ["​", "‍", "‮", "⁠", "\U000e0041", "\x00", "\x1b", "　", " "]


@pytest.mark.parametrize("char", INVISIBLE)
def test_every_other_invisible_character_is_still_flagged(char: str) -> None:
    (signal,) = of_type(scan({JS: f"var a{char}b = 1;"}), "invisible_unicode")
    assert signal.severity == ("medium" if char == "\u202e" else "low")  # ruleset 9, see tests/test_ruleset9.py
    assert signal.extra["codepoints"] == [f"U+{ord(char):04X}"]
    assert f"<U+{ord(char):04X}>" in signal.evidence_text


def test_a_byte_order_mark_is_ignored_at_the_start_of_a_file_and_flagged_anywhere_else() -> None:
    assert of_type(scan({JS: "﻿var a = 1;\n"}), "invisible_unicode") == []
    (signal,) = of_type(scan({JS: "var a = 1;\nvar b﻿ = 2;\n"}), "invisible_unicode")
    assert signal.line_number == 2 and signal.extra["codepoints"] == ["U+FEFF"]


# Feature: core-detection-pipeline, Property 2
@settings(max_examples=100, deadline=None)
@given(chars=st.lists(st.sampled_from(INVISIBLE + [" "]), max_size=8))
def test_the_hits_name_exactly_the_invisible_characters_that_are_not_the_no_break_space(chars: list[str]) -> None:
    """**Validates: Requirements 2.3, 2.4, 3.4**"""
    line = "a" + "a".join(chars) + "a"
    expected = [f"U+{ord(c):04X}" for c in chars if c != " "]
    assert [h.extra["codepoint"] for h in invisible_hits(line, 1)] == expected


# --- Property 1, defect 3: an extension on the popular list is not compared with the others (Req 2.5) -----------

POPULAR = [
    PopularExtension("redhat.vscode-yaml", "YAML", "YAML language support", 9000),
    PopularExtension("other.yaml-support", "YAML Language Support", "YAML language support", 5000),
]


def collide(namespace: str, name: str, display: str, desc: str, popular: list[PopularExtension] = POPULAR) -> Any:
    return name_collision(namespace, name, display, desc, "someone", popular, 0.85)


def test_an_extension_on_the_popular_list_is_not_compared_with_another_popular_one() -> None:
    """Counterexample before the fix: a `name_collision` whose `similar_to` is `other.yaml-support`."""
    assert collide("redhat", "vscode-yaml", "YAML", "YAML language support by a publisher") is None


@pytest.mark.parametrize("namespace, name", [("RedHat", "VSCode-YAML"), ("REDHAT", "vscode-yaml")])
def test_the_popular_id_comparison_ignores_letter_case(namespace: str, name: str) -> None:
    assert collide(namespace, name, "YAML", "YAML language support by a publisher") is None


def test_the_exemption_is_decided_by_the_id_only() -> None:
    """The same display name and description, an id that is not on the list: still a collision."""
    signal = collide("evil", "yaml-tools", "YAML", "YAML language support by a publisher")
    assert signal is not None and signal.signal_type == "name_collision"
    assert collide("redhat-", "vscode-yaml-2", "YAML", "YAML language support by a publisher") is not None


# --- Property 2, defect 3: the other behavior of name_collision is unchanged (Req 3.6, 3.7) ------------------------


def test_an_empty_popular_list_is_quiet() -> None:
    assert collide("evil", "x", "YAML", "YAML language support", popular=[]) is None


def test_the_same_namespace_is_still_not_compared() -> None:
    assert collide("other", "something-else", "YAML Language Support", "YAML language support") is not None
    assert collide("other", "something-else", "YAML Language Support", "YAML language support", popular=POPULAR[1:]) is None


def _reference(namespace: str, name: str, display: str, popular: list[PopularExtension]) -> str | None:
    """The old rule for an id that is not on the list: best match by display name only, same namespace skipped."""
    from rapidfuzz import fuzz

    best: tuple[float, str] | None = None
    for entry in popular:
        if entry.namespace.casefold() == namespace.casefold():
            continue
        score = fuzz.token_set_ratio(display, entry.display_name) / 100
        if score >= 0.85 and (best is None or score > best[0]):
            best = (score, entry.id)
    return best[1] if best else None


# Feature: core-detection-pipeline, Property 2
@settings(max_examples=100, deadline=None)
@given(
    display=st.sampled_from(["YAML", "YAML Language Support", "Totally Unrelated Painter", "Python Tools"]),
    namespace=st.sampled_from(["evil", "other", "bigco", "Redhat-"]),
    name=st.sampled_from(["x", "yaml-tools", "python-tool"]),
)
def test_an_id_that_is_not_on_the_list_gives_the_same_answer_as_the_old_rule(display: str, namespace: str, name: str) -> None:
    """**Validates: Requirements 3.6**. The description and namespace are blank, so only the display name decides."""
    popular = POPULAR + [PopularExtension("bigco.python-tools", "Python Tools", "", 8000)]
    result = name_collision(namespace, name, display, "", "someone", popular, 0.85)
    expected = _reference(namespace, name, display, popular)
    assert (result.extra["similar_to"] if result else None) == expected


# --- the ruleset version (Req 2.6) -------------------------------------------------------------------------------


def test_the_ruleset_version_was_raised_for_the_false_alarm_fix() -> None:
    assert int(RULESET_VERSION) >= 7  # "7" is this change; "8" added the loopback and prose-line exemptions


def test_the_filter_module_exposes_the_exempt_address_as_a_named_constant() -> None:
    assert static_rules.UNSPECIFIED_IPV4 == "0.0.0.0"


# --- round 3: loopback addresses and `// ` prose lines (found on the same real scan) --------------------------------
#
# Counterexamples before the change:
# - a file that mentions `PRIVATE KEY` and listens on "127.0.0.1" raised a high `wallet_secret_with_outbound`;
# - the line `// HTTP step 12.1.1.3` raised `raw_ip` when an earlier stray backtick had fooled the comment scanner.


@pytest.mark.parametrize("address", ["127.0.0.1", "127.1.2.3", "::1"])
def test_a_loopback_address_alone_does_not_make_a_wallet_signal(address: str) -> None:
    text = f'const walletPrivateKey = load();\nserver.listen(8080, "{address}");\n'
    assert wallet_signals(text) == []
    (raw,) = of_type(scan({JS: text}), "raw_ip")
    assert raw.extra["address"] == address and raw.extra["loopback_only"] is True  # still reported, and marked


def test_a_loopback_address_next_to_a_real_one_keeps_the_wallet_signal() -> None:
    same_line = 'const walletPrivateKey = load();\nconnect("127.0.0.1"); send("203.0.113.9");\n'
    later_line = 'const walletPrivateKey = load();\nconnect("127.0.0.1");\nsend("203.0.113.9");\n'
    for text in (same_line, later_line):
        (signal,) = wallet_signals(text)
        assert signal.severity == "high"


def test_a_real_address_line_is_not_marked_loopback_only() -> None:
    (raw,) = of_type(scan({JS: 'connect("203.0.113.9");'}), "raw_ip")
    assert "loopback_only" not in raw.extra


def test_the_tunnel_half_of_the_wallet_rule_is_unchanged_by_a_loopback_line() -> None:
    text = 'const walletPrivateKey = load();\nconnect("127.0.0.1");\nsend("https://abc.ngrok.invalid/x");\n'
    (signal,) = wallet_signals(text)
    assert signal.extra["outbound_signal"] == "tunnel_service"


# A regex literal holding a backtick opens a "template" for the comment scanner, which then runs to the next backtick.
LOST_SCANNER = "const a = 1;\nconst r = /`/;\n// HTTP step 12.1.1.3\nconst s = `y`;\n"


def test_an_address_in_a_prose_comment_line_is_not_reported_even_when_the_scanner_lost_track() -> None:
    assert of_type(scan({JS: LOST_SCANNER}), "raw_ip") == []


def test_a_protocol_relative_address_at_the_start_of_a_line_is_still_reported() -> None:
    text = "const t = `\n//203.0.113.9/payload\n`;\n"
    assert [s.extra["address"] for s in of_type(scan({JS: text}), "raw_ip")] == ["203.0.113.9"]


def test_an_address_before_a_trailing_comment_is_still_reported() -> None:
    (signal,) = of_type(scan({JS: 'connect("203.0.113.9"); // 12.1.1.3\n'}), "raw_ip")
    assert signal.extra["address"] == "203.0.113.9" and signal.extra["matches_on_line"] == 1
