"""Tests for the arbitrary external call rule (task 25a.4).

Vulnerable -> finding, safe -> no finding, tricky but legitimate -> no finding or an explicitly lower
severity with a reason. Solidity is read as text only; nothing is compiled or run.
"""

from __future__ import annotations

import os
import re

import pytest

from gulyabani.contract_gate import scan_text
from gulyabani.contract_gate.rules import RULES, rule_arbitrary_external_call
from gulyabani.contract_gate.scoring import score_findings

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
RULE = "arbitrary_external_call"


def scan_fixture(name: str):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return scan_text(handle.read(), name)


def hits(result, rule: str = RULE):
    return [f for f in result.findings if f.rule_id == rule]


def wrap(body: str, extra: str = "    receive() external payable {}\n") -> str:
    return f"pragma solidity ^0.8.20;\ncontract C {{\n{extra}{body}\n}}\n"


# ---- the fixture pair -------------------------------------------------------------------------


def test_vulnerable_fixture_is_high_and_likely_with_the_call_line_quoted():
    (finding,) = hits(scan_fixture("arbitrary_call_weak.sol"))
    assert (finding.severity, finding.confidence) == ("high", "likely")
    assert finding.line == 15  # the function header
    quotes = [text for _, text in finding.evidence]
    assert any("target.call(data)" in q for q in quotes)
    assert [n for n, _ in finding.evidence] == [15, 16]


def test_a_comment_above_the_call_is_not_part_of_its_evidence():
    text = wrap("    function run(address t, bytes calldata d) external {\n"
                "        // a note\n"
                "        (bool ok, ) = t.call(d);\n        require(ok);\n    }")
    (finding,) = hits(scan_text(text))
    assert finding.evidence[1] == (6, "(bool ok, ) = t.call(d);")  # line 5 is the comment


def test_safe_fixture_raises_nothing():
    result = scan_fixture("arbitrary_call_safe.sol")
    assert hits(result) == []
    assert result.rules_failed == []


# ---- tricky but legitimate ----------------------------------------------------------------------


@pytest.mark.parametrize("name", [
    "arbitrary_call_legit_allowlist_router.sol",
    "arbitrary_call_legit_only_owner.sol",
    "arbitrary_call_legit_self_and_selector.sol",
])
def test_legitimate_shapes_raise_nothing(name):
    result = scan_fixture(name)
    assert hits(result) == [], [(f.line, f.explanation) for f in hits(result)]
    assert result.rules_failed == []


def test_admin_set_target_is_low_and_uncertain_with_its_reason():
    (finding,) = hits(scan_fixture("arbitrary_call_legit_admin_target.sol"))
    assert (finding.severity, finding.confidence) == ("low", "uncertain")
    assert "set only by a restricted function" in finding.explanation


# ---- severity logic -------------------------------------------------------------------------------


def test_no_sign_of_value_is_medium_uncertain():
    text = wrap("    function run(address t, bytes calldata d) external { (bool ok, ) = t.call(d); require(ok); }", extra="")
    (finding,) = hits(scan_text(text))
    assert (finding.severity, finding.confidence) == ("medium", "uncertain")
    assert "no sign that the contract holds balances or approvals" in finding.explanation


def test_unknown_modifier_is_medium_uncertain():
    text = wrap("    modifier gated() { _; }\n"
                "    function run(address t, bytes calldata d) external gated { (bool ok, ) = t.call(d); require(ok); }")
    (finding,) = hits(scan_text(text))
    assert (finding.severity, finding.confidence) == ("medium", "uncertain")
    assert "gated" in finding.explanation


@pytest.mark.parametrize("call", [
    "Address.functionCall(t, d);",
    "t.functionCall(d);",
    "t.functionCallWithValue(d, 1);",
    "(bool ok, ) = t.call{value: 1}(d); require(ok);",
])
def test_helper_and_value_forms_are_found(call):
    text = wrap(f"    function run(address t, bytes calldata d) external {{ {call} }}")
    assert [f.severity for f in hits(scan_text(text))] == ["high"]


def test_values_decoded_from_a_parameter_are_caller_chosen():
    text = wrap("    function run(bytes calldata payload) external {\n"
                "        (address t, bytes memory d) = abi.decode(payload, (address, bytes));\n"
                "        (bool ok, ) = t.call(d);\n"
                "        require(ok);\n    }")
    assert [f.severity for f in hits(scan_text(text))] == ["high"]


def test_storage_that_anyone_can_write_is_caller_chosen():
    text = wrap("    address public target;\n"
                "    function setTarget(address t) external { target = t; }\n"
                "    function run(bytes calldata d) external { (bool ok, ) = target.call(d); require(ok); }")
    (finding,) = hits(scan_text(text))
    assert (finding.severity, finding.confidence) == ("high", "likely")


def test_a_zero_address_check_is_not_an_allowlist():
    text = wrap("    function run(address t, bytes calldata d) external {\n"
                "        require(t != address(0));\n"
                "        (bool ok, ) = t.call(d);\n        require(ok);\n    }")
    assert [f.severity for f in hits(scan_text(text))] == ["high"]


def test_a_check_in_a_comment_does_not_count():
    text = wrap("    function run(address t, bytes calldata d) external {\n"
                "        // require(allowed[t]);\n"
                "        (bool ok, ) = t.call(d);\n        require(ok);\n    }")
    assert [f.severity for f in hits(scan_text(text))] == ["high"]


@pytest.mark.parametrize("call", [
    '(bool ok, ) = payable(t).call{value: amount}(""); require(ok);',
    "(bool ok, ) = t.call(abi.encodeWithSelector(IERC20.transfer.selector, msg.sender, amount)); require(ok);",
    '(bool ok, ) = t.call(abi.encodeWithSignature("ping()")); require(ok);',
])
def test_empty_or_fixed_selector_data_is_not_this_class(call):
    text = wrap(f"    function run(address t, uint256 amount) external {{ {call} }}")
    assert hits(scan_text(text)) == []


def test_a_caller_chosen_selector_inside_encode_counts():
    text = wrap("    function run(address t, bytes4 sel) external {\n"
                "        (bool ok, ) = t.call(abi.encodeWithSelector(sel, msg.sender));\n        require(ok);\n    }")
    assert [f.severity for f in hits(scan_text(text))] == ["high"]


def test_staticcall_is_low_uncertain():
    text = wrap("    uint256 public last;\n"
                "    function read(address t, bytes calldata d) external { (bool ok, bytes memory r) = t.staticcall(d); require(ok); last = r.length; }")
    (finding,) = hits(scan_text(text))
    assert (finding.severity, finding.confidence) == ("low", "uncertain")


def test_internal_and_view_functions_are_not_reported():
    text = wrap("    function _run(address t, bytes memory d) internal { (bool ok, ) = t.call(d); require(ok); }\n"
                "    function peek(address t, bytes calldata d) external view returns (bool ok) { (ok, ) = t.staticcall(d); }")
    assert hits(scan_text(text)) == []


# ---- registration: correlation, scoring, registry -------------------------------------------------


def test_correlates_with_unlimited_approval_in_the_same_file():
    text = wrap("    function arm(IERC20 token, address spender) external { token.approve(spender, type(uint256).max); }\n"
                "    function run(address t, bytes calldata d) external { (bool ok, ) = t.call(d); require(ok); }")
    combined = [f for f in scan_text(text).findings if f.rule_id == "correlation:arbitrary_external_call+unlimited_approval"]
    assert len(combined) == 1
    assert combined[0].severity == "high"
    assert any("t.call(d)" in q for _, q in combined[0].evidence)


def test_scoring_weighs_the_new_rule_like_any_other_high_likely_finding():
    assert score_findings(hits(scan_fixture("arbitrary_call_weak.sol"))) == (40, "high")
    assert score_findings(hits(scan_fixture("arbitrary_call_legit_admin_target.sol"))) == (2, "low")


def test_rule_is_registered_once():
    assert [r.RULE_ID for r in RULES].count(RULE) == 1


def test_rule_text_names_no_incident_or_date():
    with open(rule_arbitrary_external_call.__file__, encoding="utf-8") as handle:
        source = handle.read()
    assert not re.search(r"\b(19|20)\d\d\b", source)
    assert "incident" not in source.lower()
