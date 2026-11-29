"""Tests for the second half of the Contract Gate rules, the correlation layer
and the scoring layer. No network; Solidity files are only read as text."""

import os

import pytest

from gulyabani.contract_gate import Verdict, scan_file, scan_text
from gulyabani.contract_gate import scanner as scanner_module
from gulyabani.contract_gate.context import ScanContext
from gulyabani.contract_gate.correlation import PREFIX, correlate
from gulyabani.contract_gate.finding import Finding
from gulyabani.contract_gate.rules import RULES
from gulyabani.contract_gate.rules.rule_arithmetic import has_real_arithmetic, pragma_is_before_08
from gulyabani.contract_gate.scanner import format_result
from gulyabani.contract_gate.scoring import (
    BAND_NO_FINDINGS, BAND_UNSCORED, WEIGHTS, band_for, score_findings, score_or_none,
)

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
NEW_RULES = ("arithmetic", "randomness", "front_running", "selfdestruct", "oracle", "fallback")


def scan_fixture(name):
    return scan_file(os.path.join(FIXTURES, name))


def hits(result, rule_id):
    return [f for f in result.findings if f.rule_id == rule_id]


def new_rule_hits(result):
    return [f for f in result.findings if f.rule_id in NEW_RULES]


def finding(severity, confidence, rule_id="x", line=1):
    return Finding("f.sol", line, rule_id, "t", "e", severity, confidence, ((line, "q"),))


# ---- registry -----------------------------------------------------------------

def test_seventeen_rules_with_unique_ids_that_are_documented():
    # 17 since ruleset 12: uninitialized_storage and time_dependence were added (15 since ruleset 11).
    ids = [r.RULE_ID for r in RULES]
    assert len(ids) == 17 and len(set(ids)) == 17
    docs = open(os.path.join(os.path.dirname(__file__), "..", "..", "docs",
                             "contract-gate-limits.md"), encoding="utf-8").read()
    for rule_id in ids:
        assert f"### {rule_id}" in docs, rule_id


# ---- weak fixtures are caught, safe fixtures stay quiet -----------------------

WEAK = [
    ("arithmetic_weak.sol", "arithmetic", 2),
    ("randomness_weak.sol", "randomness", 4),
    ("randomness_name_only.sol", "randomness", 1),
    ("front_running_weak.sol", "front_running", 3),
    ("selfdestruct_weak.sol", "selfdestruct", 1),
    ("oracle_weak.sol", "oracle", 4),
]


@pytest.mark.parametrize("name,rule,expected", WEAK)
def test_weak_fixture_is_caught_as_likely(name, rule, expected):
    result = scan_fixture(name)
    found = hits(result, rule)
    assert len(found) == expected, [(f.line, f.title) for f in found]
    assert result.verdict == Verdict.FINDINGS
    assert all(f.confidence == "likely" for f in found)


SAFE = [
    "arithmetic_safe.sol", "arithmetic_safemath.sol", "randomness_safe.sol",
    "front_running_safe.sol", "selfdestruct_safe.sol", "oracle_safe.sol", "fallback_safe.sol",
]


@pytest.mark.parametrize("name", SAFE)
def test_safe_fixture_raises_nothing_from_the_new_rules(name):
    result = scan_fixture(name)
    assert new_rule_hits(result) == [], [(f.rule_id, f.line) for f in new_rule_hits(result)]
    assert result.rules_failed == []


UNCERTAIN = [
    ("arithmetic_uncertain.sol", "arithmetic", [("medium", "uncertain"), ("low", "uncertain")]),
    ("selfdestruct_uncertain.sol", "selfdestruct",
     [("low", "uncertain"), ("medium", "uncertain"), ("medium", "uncertain")]),
    ("oracle_balance.sol", "oracle", [("low", "uncertain")]),
    ("front_running_reward.sol", "front_running", [("medium", "uncertain")]),
    ("fallback_locked.sol", "fallback", [("medium", "uncertain")]),
    ("fallback_uncertain.sol", "fallback",
     [("low", "uncertain"), ("low", "uncertain"), ("medium", "uncertain")]),
]


@pytest.mark.parametrize("name,rule,expected", UNCERTAIN)
def test_uncertain_cases_are_reported_as_uncertain(name, rule, expected):
    found = hits(scan_fixture(name), rule)
    assert sorted((f.severity, f.confidence) for f in found) == sorted(expected)


# ---- arithmetic ---------------------------------------------------------------

@pytest.mark.parametrize("pragma,expected", [
    ("^0.7.6", True), ("0.6.12", True), ("~0.5.0", True), (">=0.4.22 <0.8.0", True),
    ("^0.8.20", False), (">=0.6.0 <0.9.0", False), (">=0.7.0", False), ("0.8.0", False),
])
def test_pragma_before_08(pragma, expected):
    assert pragma_is_before_08(f"pragma solidity {pragma};") is expected


def test_no_pragma_is_unknown_not_old():
    assert pragma_is_before_08("contract A {}") is None
    findings = hits(scan_text("contract A { uint x; function f(uint a) external { x = x + a; } }"),
                    "arithmetic")
    assert findings == []


@pytest.mark.parametrize("text,expected", [
    ("x = a + b;", True), ("x -= y;", True), ("x = 24 * 60 * 60;", False),
    ("x = 1 ether * 2;", False), ("i += 1;", False), ("++i;", False),
    ("for (uint i = 0; i < n; i + 1)", False), ("emit Moved(a - b);", False),
    ("x = -1;", False),
])
def test_has_real_arithmetic(text, expected):
    assert has_real_arithmetic(text) is expected


def test_counter_only_unchecked_block_is_not_reported():
    text = ("pragma solidity ^0.8.20; contract A { function f(uint n) external pure {"
            " for (uint i = 0; i < n; ) { unchecked { ++i; } } } }")
    assert hits(scan_text(text), "arithmetic") == []


def test_internal_function_with_old_arithmetic_is_low_uncertain():
    text = ("pragma solidity ^0.7.0; contract A { uint x;"
            " function _bump(uint a) internal { x = x + a; } }")
    (f,) = hits(scan_text(text), "arithmetic")
    assert (f.severity, f.confidence) == ("low", "uncertain")


def test_cast_of_a_literal_or_type_max_is_not_reported():
    text = ("pragma solidity ^0.8.20; contract A { function f() external pure returns (uint8, uint8) {"
            " return (uint8(7), uint8(type(uint8).max)); } }")
    assert hits(scan_text(text), "arithmetic") == []


# ---- randomness ---------------------------------------------------------------

def test_time_checks_are_not_randomness():
    text = ("contract A { uint public t; function f() external { require(block.timestamp >= t);"
            " t = block.timestamp + 1 days; } }")
    assert hits(scan_text(text), "randomness") == []


def test_block_value_stored_then_turned_into_a_number_quotes_both_lines():
    found = hits(scan_fixture("randomness_weak.sol"), "randomness")
    two_lines = [f for f in found if len(f.evidence) == 2]
    assert len(two_lines) == 1
    assert "block.number" in two_lines[0].evidence[0][1]
    assert "%" in two_lines[0].evidence[1][1]


def test_comment_and_string_mentions_do_not_count_as_randomness():
    text = ('contract A { function f() external pure returns (uint) { '
            '// uint r = block.timestamp % 7;\n string memory s = "block.timestamp % 7"; return 1; } }')
    assert hits(scan_text(text), "randomness") == []


# ---- front running ------------------------------------------------------------

def test_eth_for_tokens_checks_the_first_argument():
    text = ("contract A { IRouter r; function buy(address[] calldata p) external payable {"
            " r.swapExactETHForTokens{value: msg.value}(0, p, msg.sender, block.timestamp); } }")
    found = hits(scan_text(text), "front_running")
    assert {f.title for f in found} == {
        "Swap accepts any price (minimum output is 0)", "Swap deadline is block.timestamp"}


def test_nonzero_minimum_and_real_deadline_are_quiet():
    assert hits(scan_fixture("front_running_safe.sol"), "front_running") == []


def test_reward_without_payout_is_not_reported():
    text = ("contract A { bytes32 h; function check(string calldata a) external view returns (bool) {"
            " return keccak256(abi.encodePacked(a)) == h; } }")
    assert hits(scan_text(text), "front_running") == []


# ---- selfdestruct -------------------------------------------------------------

def test_selfdestruct_with_access_modifier_is_low():
    text = ("contract A { address o; modifier onlyOwner() { require(msg.sender == o); _; }"
            " function bye(address payable t) external onlyOwner { selfdestruct(t); } }")
    (f,) = hits(scan_text(text), "selfdestruct")
    assert (f.severity, f.confidence) == ("low", "uncertain")


def test_selfdestruct_word_in_comment_is_ignored():
    text = "contract A { function f() external { /* selfdestruct(msg.sender); */ } }"
    assert hits(scan_text(text), "selfdestruct") == []


# ---- oracle -------------------------------------------------------------------

def test_reserves_without_division_are_not_a_price():
    text = ("contract A { IPair p; function liq() external view returns (uint112 a) {"
            " (a, , ) = p.getReserves(); } }")
    assert hits(scan_text(text), "oracle") == []


def test_updated_at_captured_but_never_used_is_reported():
    text = ("contract A { IFeed f; function p() external view returns (int256) {"
            " (, int256 a, , uint256 u, ) = f.latestRoundData(); return a; } }")
    assert len(hits(scan_text(text), "oracle")) == 1


# ---- fallback -----------------------------------------------------------------

def test_old_unnamed_fallback_with_selfdestruct_is_high():
    text = "contract A { function() external payable { selfdestruct(msg.sender); } }"
    (f,) = hits(scan_text(text), "fallback")
    assert (f.severity, f.confidence) == ("high", "likely")


def test_locked_ether_ignores_constructors_interfaces_and_abstract_contracts():
    text = ("interface I { function f() external payable; }"
            " abstract contract B { function g() external payable {} }"
            " contract C { constructor() payable {} }")
    assert hits(scan_text(text), "fallback") == []


def test_locked_ether_is_quiet_when_ether_can_leave():
    assert hits(scan_fixture("fallback_safe.sol"), "fallback") == []


# ---- correlation --------------------------------------------------------------

def test_every_correlation_pair_fires_on_the_combined_fixture():
    ids = {f.rule_id for f in scan_fixture("correlation_weak.sol").findings
           if f.rule_id.startswith(PREFIX)}
    assert ids == {
        PREFIX + "reentrancy+unchecked_call",
        PREFIX + "access_control+selfdestruct",
        PREFIX + "access_control+delegatecall",
        PREFIX + "access_control+arithmetic",
        PREFIX + "oracle+front_running",
        PREFIX + "delegatecall+selfdestruct",
    }


def test_randomness_with_payout_is_correlated_per_function():
    ids = [f.rule_id for f in scan_fixture("randomness_weak.sol").findings
           if f.rule_id.startswith(PREFIX)]
    assert ids == [PREFIX + "randomness+payout"] * 2


def test_correlated_finding_quotes_the_evidence_of_all_members():
    result = scan_fixture("correlation_weak.sol")
    (combo,) = [f for f in result.findings if f.rule_id == PREFIX + "reentrancy+unchecked_call"]
    assert [n for n, _ in combo.evidence] == [18, 19]
    assert ".call" in combo.evidence[0][1] and "balances" in combo.evidence[1][1]


def test_correlated_confidence_is_likely_only_when_every_member_is():
    result = scan_fixture("correlation_weak.sol")
    by_id = {f.rule_id: f for f in result.findings}
    assert by_id[PREFIX + "reentrancy+unchecked_call"].confidence == "likely"
    assert by_id[PREFIX + "access_control+arithmetic"].confidence == "uncertain"


def test_clean_fixtures_produce_no_correlations():
    for name in SAFE:
        assert [f for f in scan_fixture(name).findings if f.rule_id.startswith(PREFIX)] == []


def test_correlate_does_not_change_its_input_and_is_repeatable():
    text = open(os.path.join(FIXTURES, "correlation_weak.sol"), encoding="utf-8").read()
    result = scan_text(text, "x.sol")
    ctx = ScanContext.build("x.sol", text)
    before = list(result.findings)
    again = correlate(ctx, result.findings)
    assert result.findings == before
    existing = [f for f in result.findings if f.rule_id.startswith(PREFIX)]
    key = lambda f: (f.line, f.rule_id)
    assert sorted(again, key=key) == sorted(existing, key=key)


def test_a_failing_correlation_layer_is_visible_and_never_silent(monkeypatch):
    def boom(ctx, findings):
        raise RuntimeError("boom")

    monkeypatch.setattr(scanner_module, "correlate", boom)
    quiet = scan_text("contract A { uint public x; }")
    assert quiet.verdict == Verdict.COULD_NOT_BE_CHECKED
    assert quiet.rules_failed[0][0] == "correlation"
    loud = scan_text("contract A { function destroy(address payable t) external { selfdestruct(t); } }")
    assert loud.verdict == Verdict.FINDINGS
    assert ("correlation" in [r for r, _ in loud.rules_failed])


# ---- scoring ------------------------------------------------------------------

def test_weights_cover_every_severity_and_confidence():
    for severity in ("high", "medium", "low"):
        for confidence in ("likely", "uncertain"):
            assert (severity, confidence) in WEIGHTS


def test_stronger_findings_weigh_more():
    assert (WEIGHTS[("high", "likely")] > WEIGHTS[("high", "uncertain")]
            > WEIGHTS[("medium", "likely")] > WEIGHTS[("medium", "uncertain")]
            > WEIGHTS[("low", "likely")] > WEIGHTS[("low", "uncertain")] > 0)


def test_score_has_diminishing_returns_and_never_exceeds_100():
    one = score_findings([finding("high", "likely")])[0]
    two = score_findings([finding("high", "likely")] * 2)[0]
    many = score_findings([finding("high", "likely")] * 50)[0]
    assert one == 40 and one < two < many <= 100
    assert two - one < one


def test_adding_a_finding_never_lowers_the_score():
    findings = []
    last = 0
    for severity, confidence in [("low", "uncertain"), ("high", "likely"), ("medium", "uncertain")]:
        findings.append(finding(severity, confidence))
        current = score_findings(findings)[0]
        assert current >= last
        last = current


@pytest.mark.parametrize("score,band", [
    (0, BAND_NO_FINDINGS), (1, "low"), (14, "low"), (15, "elevated"), (39, "elevated"),
    (40, "high"), (69, "high"), (70, "critical"), (100, "critical"),
])
def test_bands(score, band):
    assert band_for(score) == band


def test_no_findings_is_score_zero_and_not_a_safety_word():
    score, band = score_findings([])
    assert score == 0 and band == BAND_NO_FINDINGS
    assert "safe" not in band and "clean" not in band


def test_unchecked_file_has_no_score():
    assert score_or_none([], checked=False) == (None, BAND_UNSCORED)
    result = scan_text("this is not solidity")
    assert result.score is None and result.band == BAND_UNSCORED


def test_scan_result_carries_score_and_the_report_explains_it():
    result = scan_fixture("selfdestruct_weak.sol")
    assert result.score == 40 and result.band == "high"
    text = format_result(result)
    assert "risk score: 40/100 (high)" in text
    # Group 25a: a contract result never uses the words "safe" or "clean"; the reminder is reworded.
    assert "not a probability and not a guarantee" in text


def test_report_for_no_findings_keeps_the_not_safe_reminder():
    text = format_result(scan_text("contract A { uint public x; }"))
    # Group 25a: reworded so that a contract result never uses the word "safe".
    assert "NOT a statement that the contract has no problems" in text
    assert "safe" not in text.lower() and "clean" not in text.lower()
    assert "risk score" not in text
