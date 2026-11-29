"""Contract Gate, ruleset 13: false alarms found on the independent known-good set (Solmate, Uniswap, Aave).

Every shape has a twin that must still be reported, so the rules did not simply get quieter.
The twins are written from the shape of the code, not copied from the measured files.
"""

from gulyabani.contract_gate import scan_text


def sev(source: str, rule: str):
    return sorted((f.severity, f.confidence) for f in scan_text(source).findings if f.rule_id == rule)


NEW8 = "pragma solidity ^0.8.20;\n"
OLD6 = "pragma solidity ^0.6.12;\n"


def test_a_library_function_without_a_caller_check_is_only_a_low_note():
    text = NEW8 + "library L { function mintAll(uint[] storage s) external { s.push(1); } }"
    assert sev(text, "access_control") == [("low", "uncertain")]


def test_the_same_function_in_a_contract_is_still_high():
    text = NEW8 + "contract C { uint[] s; function mintAll() external { s.push(1); } }"
    assert sev(text, "access_control") == [("high", "likely")]


def test_a_function_that_takes_payment_from_the_caller_is_a_low_note():
    text = NEW8 + ("interface T { function transferFrom(address a, address b, uint v) external; } "
                   "contract C { T t; mapping(address => uint) m; "
                   "function mint(uint v) external { t.transferFrom(msg.sender, address(this), v); m[msg.sender] += v; } }")
    assert sev(text, "access_control") == [("low", "uncertain")]


def test_if_admin_modifier_counts_as_access_control():
    text = NEW8 + "contract P { address a; modifier ifAdmin() { if (msg.sender == a) { _; } } function upgradeTo(address n) external ifAdmin { a = n; } }"
    assert sev(text, "access_control") == []


def test_delegatecall_to_an_argument_in_a_constructor_is_quiet():
    text = NEW8 + "contract C { constructor(address l, bytes memory d) { (bool ok, ) = l.delegatecall(d); require(ok); } }"
    assert sev(text, "delegatecall") == []


def test_one_time_setup_delegatecall_is_medium_but_an_open_one_stays_high():
    once = NEW8 + ("contract C { address impl; function initialize(address l, bytes memory d) public { "
                   "require(impl == address(0)); impl = l; (bool ok, ) = l.delegatecall(d); require(ok); } }")
    open_ = NEW8 + "contract C { function run(address l, bytes memory d) public { (bool ok, ) = l.delegatecall(d); require(ok); } }"
    assert sev(once, "delegatecall") == [("medium", "uncertain")]
    assert sev(open_, "delegatecall") == [("high", "likely")]


def test_remainder_by_a_power_of_two_does_not_make_block_randomness():
    wrap = NEW8 + "contract C { uint32 t; function stamp() external { t = uint32(block.timestamp % 2**32); } }"
    dice = NEW8 + "contract C { uint r; function roll() external { r = block.timestamp % 6; } }"
    assert sev(wrap, "randomness") == []
    assert [s for s, _ in sev(dice, "randomness")] == ["high"]


def test_permit_with_packed_arguments_is_only_a_low_note():
    text = NEW8 + "contract C { function permit(bytes calldata args, bytes32 r, bytes32 ss) external { } }"
    assert sev(text, "unlimited_approval") == [("low", "uncertain")]


def test_permit_with_signature_and_no_deadline_stays_high():
    text = NEW8 + "contract C { function permit(address o, address s, uint v, uint8 vv, bytes32 r, bytes32 ss) external { } }"
    assert sev(text, "unlimited_approval") == [("high", "likely")]


def test_low_gas_safe_math_counts_as_safe_math():
    text = OLD6 + ("library LowGasSafeMath { function mul(uint a, uint b) internal pure returns (uint c) { require(a == 0 || (c = a * b) / a == b); } } "
                   "contract C { using LowGasSafeMath for uint; function f(uint a, uint b) external pure returns (uint) { return a.mul(b); } }")
    assert sev(text, "arithmetic") == []
