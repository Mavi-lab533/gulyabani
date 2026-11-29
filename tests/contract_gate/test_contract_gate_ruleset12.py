"""Contract Gate, ruleset 12: the ten known-bad SmartBugs contracts that were still missed.

Each shape has a case that must be reported and a near twin that must stay quiet, so a rule cannot
simply match every contract. The twins are written from the shape of correct code, not from any
contract of the measured sets.
"""

from gulyabani.contract_gate import scan_text


def hits(source: str, rule: str):
    return [f for f in scan_text(source).findings if f.rule_id == rule]


def sev(source: str, rule: str):
    return sorted(f.severity for f in hits(source, rule))


OLD4 = "pragma solidity ^0.4.24;\n"
NEW8 = "pragma solidity ^0.8.20;\n"


# ---- uninitialized storage pointer ----------------------------------------------------------------------------

REGISTRAR = ("contract R { struct Rec { bytes32 name; address who; } mapping(address => Rec) recs; "
             "function register(bytes32 n, address a) public { Rec r; r.name = n; r.who = a; recs[msg.sender] = r; } }")


def test_a_struct_local_without_a_location_before_0_5_is_high_when_assigned():
    assert sev(OLD4 + REGISTRAR, "uninitialized_storage") == ["high"]


def test_a_struct_local_that_is_only_declared_is_medium_and_uncertain():
    text = OLD4 + ("contract R { struct Rec { uint a; } function f() public { Rec r; } }")
    (finding,) = hits(text, "uninitialized_storage")
    assert (finding.severity, finding.confidence) == ("medium", "uncertain")


def test_a_memory_or_storage_struct_local_is_quiet():
    memory = OLD4 + ("contract R { struct Rec { uint a; } Rec stored; "
                     "function f() public { Rec memory r; r.a = 1; Rec storage s = stored; s.a = 2; } }")
    assert hits(memory, "uninitialized_storage") == []


def test_the_same_code_is_not_reported_when_the_pragma_allows_0_5_or_later():
    assert hits(NEW8 + REGISTRAR, "uninitialized_storage") == []
    assert hits("contract R { struct Rec { uint a; } function f() public { Rec r; } }", "uninitialized_storage") == []


# ---- exact calendar time --------------------------------------------------------------------------------------

def test_a_comparison_with_a_unix_time_is_reported_both_ways_round():
    a = OLD4 + "contract T { function over() view public returns (bool) { return block.timestamp >= 1546300800; } }"
    b = OLD4 + "contract T { function over() view public returns (bool) { return 1546300800 <= now; } }"
    assert sev(a, "time_dependence") == ["medium"] and sev(b, "time_dependence") == ["medium"]


def test_a_deadline_variable_or_a_short_number_is_quiet():
    text = NEW8 + ("contract T { uint public end; function over() view public returns (bool) { "
                   "return block.timestamp >= end || block.timestamp > 1000; } }")
    assert hits(text, "time_dependence") == []


# ---- hash answer, allowance race, payout that another function can change -------------------------------------

def test_a_reward_for_a_sha3_answer_is_reported_like_one_for_keccak256():
    text = OLD4 + ("contract F { bytes32 public hash = 0x01; function solve(string s) public { "
                   "require(hash == sha3(s)); msg.sender.transfer(1 ether); } }")
    assert sev(text, "front_running") == ["medium"]


def test_approve_that_overwrites_without_a_zero_check_is_reported():
    text = OLD4 + ("contract T { mapping(address => mapping(address => uint)) a; "
                   "function approve(address s, uint v) public returns (bool) { a[msg.sender][s] = v; return true; } }")
    assert sev(text, "front_running") == ["medium"]


def test_approve_with_a_zero_check_or_an_increase_function_is_quiet():
    zero = OLD4 + ("contract T { mapping(address => mapping(address => uint)) a; "
                   "function approve(address s, uint v) public returns (bool) { "
                   "require(v == 0 || a[msg.sender][s] == 0); a[msg.sender][s] = v; return true; } }")
    increase = OLD4 + ("contract T { mapping(address => mapping(address => uint)) a; "
                       "function approve(address s, uint v) public returns (bool) { a[msg.sender][s] = v; return true; } "
                       "function increaseAllowance(address s, uint v) public returns (bool) { a[msg.sender][s] += v; return true; } }")
    assert hits(zero, "front_running") == [] and hits(increase, "front_running") == []


def test_paying_a_state_variable_that_another_function_changes_is_reported():
    text = OLD4 + ("contract O { uint public reward; bool claimed; "
                   "function set() public payable { reward = msg.value; } "
                   "function claim() public { require(!claimed); msg.sender.transfer(reward); claimed = true; } }")
    assert sev(text, "front_running") == ["medium"]


def test_paying_a_state_variable_that_nothing_else_changes_is_quiet():
    text = OLD4 + ("contract O { uint public constant PRIZE = 1; uint prize; "
                   "function claim() public { msg.sender.transfer(prize); } }")
    assert hits(text, "front_running") == []


# ---- gas denial of service: clearing an array that anyone can grow -------------------------------------------

def test_clearing_an_array_that_anyone_can_grow_is_reported():
    text = OLD4 + ("contract D { address[] list; function add() public { for (uint i = 0; i < 350; i++) { list.push(msg.sender); } } "
                   "function reset() public { if (list.length > 1500) { list = new address[](0); } } }")
    assert sev(text, "denial_of_service") == ["medium"]


def test_an_array_that_only_the_owner_can_grow_is_quiet():
    text = OLD4 + ("contract D { address owner; address[] list; "
                   "function add() public { require(msg.sender == owner); list.push(msg.sender); } "
                   "function reset() public { list = new address[](0); } }")
    assert hits(text, "denial_of_service") == []


def test_clearing_in_the_constructor_is_not_reported():
    text = NEW8 + ("contract D { uint[] list; constructor() { list = new uint[](0); } "
                   "function add(uint v) public { list.push(v); } }")
    assert hits(text, "denial_of_service") == []


# ---- arithmetic: array length underflow, raw multiplication next to SafeMath ---------------------------------

def test_lowering_the_length_with_a_check_that_is_always_true_is_reported():
    text = OLD4 + ("contract W { uint[] codes; function pop() public { require(0 <= codes.length); codes.length--; } }")
    assert sev(text, "arithmetic") == ["medium"]


def test_lowering_the_length_after_a_real_check_or_after_0_6_is_quiet():
    guarded = OLD4 + "contract W { uint[] codes; function pop() public { require(codes.length > 0); codes.length--; } }"
    later = NEW8 + "contract W { uint[] codes; function pop() public { codes.pop(); } }"
    assert hits(guarded, "arithmetic") == [] and hits(later, "arithmetic") == []


SAFEMATH = ("library SafeMath { function mul(uint a, uint b) internal pure returns (uint) { "
            "if (a == 0) { return 0; } uint c = a * b; require(c / a == b); return c; } }\n")


def test_a_raw_multiplication_in_a_file_that_has_safemath_is_reported():
    text = OLD4 + SAFEMATH + ("contract T { using SafeMath for uint; mapping(address => uint) b; "
                              "function batch(address[] r, uint v) public { uint amount = r.length * v; b[msg.sender] -= amount; } }")
    (finding,) = [f for f in hits(text, "arithmetic") if f.title.startswith("Raw multiplication")]
    assert (finding.severity, finding.confidence) == ("medium", "uncertain")


def test_multiplication_with_mul_or_with_a_literal_or_inside_safemath_is_quiet():
    text = OLD4 + SAFEMATH + ("contract T { using SafeMath for uint; "
                              "function a(uint x, uint y) public returns (uint) { return x.mul(y); } "
                              "function b(uint x) public returns (uint) { return x * 2; } }")
    assert [f for f in hits(text, "arithmetic") if f.title.startswith("Raw multiplication")] == []
