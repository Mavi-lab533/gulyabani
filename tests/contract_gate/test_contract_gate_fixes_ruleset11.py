"""Contract Gate fixes after the first AI measurement on OpenZeppelin v5.7.0 (known-good).

Before: 8 of 18 known-good OpenZeppelin files carried a medium or high finding, almost all of them
"arithmetic inside an unchecked block" and two "access_control" highs on the ERC-4626 entry points.
After: none of them does. These tests pin the new behaviour and the shapes that must stay loud.
"""

import pytest

from gulyabani.contract_gate import scan_text


def hits(source: str, rule: str):
    return [f for f in scan_text(source).findings if f.rule_id == rule]


def severities(source: str, rule: str):
    return sorted(f.severity for f in hits(source, rule))


HEAD = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n"


# ---- unchecked arithmetic ---------------------------------------------------------------------------------------

def test_unchecked_in_a_pure_function_is_only_low():
    text = HEAD + "library L { function sub(uint256 a, uint256 b) internal pure returns (uint256 r) { unchecked { r = a - b; } } }"
    assert severities(text, "arithmetic") == ["low"]


def test_unchecked_in_an_internal_function_is_only_low():
    text = HEAD + ("contract C { mapping(address => uint256) b; "
                   "function _add(address a, uint256 v) internal { unchecked { b[a] += v; } } }")
    assert severities(text, "arithmetic") == ["low"]


def test_unchecked_after_a_comparison_guard_is_only_low():
    text = HEAD + ("contract C { mapping(address => uint256) b; "
                   "function take(uint256 v) external { uint256 x = b[msg.sender]; if (x < v) revert(); "
                   "unchecked { b[msg.sender] = x - v; } } }")
    assert severities(text, "arithmetic") == ["low"]


def test_guard_inside_the_unchecked_block_counts_too():
    text = HEAD + ("contract C { uint256 t; function f(uint256 v) external { unchecked { "
                   "if (t < v) revert(); t = t - v; } } }")
    assert severities(text, "arithmetic") == ["low"]


def test_unchecked_in_an_external_function_without_a_guard_stays_medium():
    text = HEAD + "contract C { uint256 t; function f(uint256 a, uint256 b) external { unchecked { t = a - b; } } }"
    assert severities(text, "arithmetic") == ["medium"]


def test_unchecked_in_a_public_function_with_only_unrelated_checks_stays_medium():
    text = HEAD + ("contract C { uint256 t; address o; function f(uint256 a, uint256 b) public { "
                   "require(msg.sender == o); unchecked { t = a - b; } } }")
    assert severities(text, "arithmetic") == ["medium"]


def test_the_explanation_says_why_it_is_only_an_observation():
    text = HEAD + "library L { function sub(uint256 a, uint256 b) internal pure returns (uint256 r) { unchecked { r = a - b; } } }"
    (finding,) = hits(text, "arithmetic")
    assert "only an observation" in finding.explanation


# ---- access control: caller-bound entry points ------------------------------------------------------------------

ERC4626_SHAPE = HEAD + """
contract V {
    function mint(uint256 shares, address receiver) public virtual returns (uint256) {
        uint256 assets = shares;
        _deposit(_msgSender(), receiver, assets, shares);
        return assets;
    }
    function withdraw(uint256 assets, address receiver, address owner) public virtual returns (uint256) {
        uint256 shares = assets;
        _withdraw(_msgSender(), receiver, owner, assets, shares);
        return shares;
    }
    function _deposit(address c, address r, uint256 a, uint256 s) internal virtual {}
    function _withdraw(address c, address r, address o, uint256 a, uint256 s) internal virtual {}
    function _msgSender() internal view returns (address) { return msg.sender; }
}
"""


def test_erc4626_entry_points_are_low_not_high():
    assert severities(ERC4626_SHAPE, "access_control") == ["low", "low"]


def test_caller_held_in_a_typed_local_is_also_bound():
    text = HEAD + """
contract V {
    function withdraw(uint256 assets, address receiver, address owner) public {
        address caller = _msgSender();
        _withdraw(caller, receiver, owner, assets);
    }
    function _withdraw(address c, address r, address o, uint256 a) internal {}
    function _msgSender() internal view returns (address) { return msg.sender; }
}
"""
    assert severities(text, "access_control") == ["low"]


@pytest.mark.parametrize("body", [
    "function mint(address to, uint256 amount) external { _mint(msg.sender, amount); }",
    "function mint(uint256 amount) public { _mint(msg.sender, amount); }",
    "function withdraw() public { payable(msg.sender).transfer(address(this).balance); }",
    "function withdraw(uint256 amount, address receiver, address owner) public { _send(receiver, amount); }",
    "function withdraw(uint256 amount, address receiver) public { address a = msg.sender; payable(a).transfer(amount); }",
])
def test_open_sensitive_functions_stay_high(body):
    text = HEAD + "contract T { " + body + " function _mint(address a, uint256 v) internal {} function _send(address a, uint256 v) internal {} }"
    assert "high" in severities(text, "access_control")
