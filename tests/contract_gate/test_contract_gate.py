"""Tests for the Contract Gate. No network, no real contract code is executed:
Solidity files are only read as text."""

import os

import pytest

from gulyabani.contract_gate import Verdict, scan_directory, scan_file, scan_text
from gulyabani.contract_gate import scanner as scanner_module
from gulyabani.contract_gate.solidity_text import mask, name_tokens

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def scan_fixture(name):
    return scan_file(os.path.join(FIXTURES, name))


def rule_hits(result, rule_id):
    return [f for f in result.findings if f.rule_id == rule_id]


# ---- every weak fixture must be caught, every safe fixture must stay quiet --

WEAK = [
    ("access_control_weak.sol", "access_control", 2),
    ("unlimited_approval_weak.sol", "unlimited_approval", 7),
    ("unlimited_approval_unused_deadline.sol", "unlimited_approval", 1),
    ("reentrancy_weak.sol", "reentrancy", 1),
    ("unchecked_call_weak.sol", "unchecked_call", 3),
    ("delegatecall_weak.sol", "delegatecall", 1),
    ("tx_origin_weak.sol", "tx_origin", 2),
]

SAFE = [
    ("access_control_safe.sol", "access_control"),
    ("unlimited_approval_safe.sol", "unlimited_approval"),
    ("reentrancy_safe.sol", "reentrancy"),
    ("unchecked_call_safe.sol", "unchecked_call"),
    ("delegatecall_safe.sol", "delegatecall"),
    ("tx_origin_safe.sol", "tx_origin"),
]


@pytest.mark.parametrize("name,rule,expected", WEAK)
def test_weak_fixture_is_caught(name, rule, expected):
    result = scan_fixture(name)
    hits = rule_hits(result, rule)
    assert len(hits) == expected, [(f.line, f.title) for f in hits]
    assert result.verdict == Verdict.FINDINGS
    assert all(f.confidence == "likely" for f in hits)


@pytest.mark.parametrize("name,rule", SAFE)
def test_safe_fixture_raises_nothing_for_its_rule(name, rule):
    result = scan_fixture(name)
    assert rule_hits(result, rule) == []
    assert result.rules_failed == []


# ---- regressions: tricks and false alarms found in review --------------------

def test_msg_sender_not_equal_zero_is_not_an_access_check():
    hits = rule_hits(scan_fixture("access_control_evasions.sol"), "access_control")
    assert sorted(f.line for f in hits) == [7, 13]
    assert all(f.severity == "high" for f in hits)


def test_comment_and_string_words_do_not_count():
    text = 'contract A { function mint(uint256 a) external { /* onlyOwner */ string memory s = "require(msg.sender == o)"; } }'
    assert len(rule_hits(scan_text(text), "access_control")) == 1


def test_substring_in_name_is_not_sensitive():
    assert rule_hits(scan_text("contract A { uint x; function skillUp() external { x = 1; } }"),
                     "access_control") == []
    assert name_tokens("skillUp") == ["skill", "up"]
    assert name_tokens("killSwitch") == ["kill", "switch"]


def test_uncertain_cases_are_reported_as_uncertain_not_dropped():
    hits = rule_hits(scan_fixture("access_control_uncertain.sol"), "access_control")
    assert len(hits) == 2
    assert all(f.confidence == "uncertain" for f in hits)
    assert {f.severity for f in hits} == {"low", "medium"}


def test_delegatecall_mutable_target_is_uncertain():
    hits = rule_hits(scan_fixture("delegatecall_uncertain.sol"), "delegatecall")
    assert len(hits) == 2
    assert all(f.confidence == "uncertain" for f in hits)


def test_tx_origin_equals_msg_sender_is_low():
    hits = rule_hits(scan_fixture("tx_origin_low.sol"), "tx_origin")
    assert [(f.severity, f.confidence) for f in hits] == [("low", "likely")]


def test_max_value_through_a_constant_and_old_spellings():
    hits = rule_hits(scan_fixture("unlimited_approval_weak.sol"), "unlimited_approval")
    kinds = {f.line for f in hits}
    assert len(kinds) == 7


def test_reentrancy_reports_both_the_call_and_the_later_write():
    (hit,) = rule_hits(scan_fixture("reentrancy_weak.sol"), "reentrancy")
    assert len(hit.evidence) == 2
    assert ".call" in hit.evidence[0][1]
    assert "balances" in hit.evidence[1][1]


# ---- the gate never says "clean" ---------------------------------------------

def test_no_findings_is_not_called_clean():
    result = scan_text("contract A { uint public x; }")
    assert result.verdict == Verdict.NO_FINDINGS
    assert "clean" not in result.verdict
    # 17 since ruleset 12: uninitialized_storage and time_dependence were added (15 since ruleset 11).
    assert len(result.rules_run) == len(scanner_module.RULES) == 17


@pytest.mark.parametrize("text", ["", "   \n\n", "this is not solidity", "contract A { function f( {"])
def test_unreadable_or_unparseable_input_is_could_not_be_checked(text):
    result = scan_text(text)
    assert result.verdict == Verdict.COULD_NOT_BE_CHECKED
    assert result.reason


def test_missing_file_is_could_not_be_checked(tmp_path):
    result = scan_file(str(tmp_path / "missing.sol"))
    assert result.verdict == Verdict.COULD_NOT_BE_CHECKED


def test_non_utf8_file_is_could_not_be_checked(tmp_path):
    path = tmp_path / "bad.sol"
    path.write_bytes(b"contract A {\xff\xfe}")
    assert scan_file(str(path)).verdict == Verdict.COULD_NOT_BE_CHECKED


def test_a_failing_rule_never_looks_like_no_findings(monkeypatch):
    class Broken:
        RULE_ID = "broken"

        @staticmethod
        def scan(ctx):
            raise RuntimeError("boom")

    monkeypatch.setattr(scanner_module, "RULES", [Broken])
    result = scan_text("contract A { uint public x; }")
    assert result.verdict == Verdict.COULD_NOT_BE_CHECKED
    assert result.rules_failed[0][0] == "broken"


def test_partial_rule_failure_blocks_a_no_findings_verdict(monkeypatch):
    class Broken:
        RULE_ID = "broken"

        @staticmethod
        def scan(ctx):
            raise RuntimeError("boom")

    monkeypatch.setattr(scanner_module, "RULES", scanner_module.RULES + [Broken])
    result = scan_text("contract A { uint public x; }")
    assert result.verdict == Verdict.COULD_NOT_BE_CHECKED


# ---- evidence must be a real quote with the right line ------------------------

def test_every_finding_quotes_the_original_text_at_the_right_line():
    for name in sorted(os.listdir(FIXTURES)):
        path = os.path.join(FIXTURES, name)
        with open(path, encoding="utf-8") as handle:
            original = handle.read()
        lines = original.splitlines()
        for finding in scan_file(path).findings:
            assert finding.evidence, name
            for line_no, text in finding.evidence:
                assert text in original, (name, text)
                first = text.splitlines()[0].strip()
                assert lines[line_no - 1].strip().startswith(first[:20]), (name, line_no, text)
            assert finding.line == finding.evidence[0][0]


def test_mask_keeps_length_and_line_breaks():
    source = 'a // c\n/* x\ny */ b "s\\"t" \'q\' end'
    masked = mask(source)
    assert len(masked) == len(source)
    assert masked.count("\n") == source.count("\n")
    assert "c" not in masked.split("\n")[0].replace("a", "")
    assert "end" in masked


def test_mask_property_if_hypothesis_is_installed():
    hypothesis = pytest.importorskip("hypothesis")
    from hypothesis import given, strategies as st

    @given(st.text(alphabet=list("ab/*\"'\\\n ;{}()"), max_size=80))
    def check(text):
        masked = mask(text)
        assert len(masked) == len(text)
        assert masked.count("\n") == text.count("\n")

    check()


def test_scan_directory_finds_all_fixtures():
    results = scan_directory(FIXTURES)
    assert len(results) == len([n for n in os.listdir(FIXTURES) if n.endswith(".sol")])
