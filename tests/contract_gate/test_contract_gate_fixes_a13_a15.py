"""Regression tests around the A13, A14 and A15 fixes (neighbouring cases, not the audit claims)."""

import pytest

from gulyabani.contract_gate import scan_text
from gulyabani.contract_gate.finding import Verdict
from gulyabani.contract_gate.solidity_text import mask

CALL_TEMPLATE = """
contract C {{
    function f(address t, bytes calldata payload) external returns (uint256) {{
        {body}
    }}
}}
"""


def _unchecked(body: str):
    result = scan_text(CALL_TEMPLATE.format(body=body))
    return [f for f in result.findings if f.rule_id == "unchecked_call"]


# ------------------------------------------------------------------ A13 (mask)

def test_mask_keeps_length_with_crlf_continuation() -> None:
    text = 'string s = "a\\\r\nb"; uint x = 1;'
    assert len(mask(text)) == len(text)


def test_mask_unterminated_string_with_trailing_backslash_does_not_crash() -> None:
    for text in ('string s = "abc\\', 'string s = "abc\\\r', 'string s = "abc\\\r\n'):
        assert len(mask(text)) == len(text)


def test_whole_file_scan_gives_same_findings_with_lf_and_crlf() -> None:
    lf = (
        'contract C {\n'
        '    string s = "a\\\nb";\n'
        '    function f() public { require(tx.origin == msg.sender); }\n'
        '}\n'
    )
    crlf = lf.replace("\n", "\r\n")
    lf_rules = sorted(f.rule_id for f in scan_text(lf).findings)
    crlf_rules = sorted(f.rule_id for f in scan_text(crlf).findings)
    assert "tx_origin" in lf_rules
    assert lf_rules == crlf_rules


# ---------------------------------------------------------------- A14 (flags)

@pytest.mark.parametrize("decl", ["(, bytes memory data)", "(bool, bytes memory data)",
                                  "(, )", "(bool, )"])
def test_discarded_flag_is_reported_even_when_data_is_read(decl: str) -> None:
    found = _unchecked(f"{decl} = t.call(payload);\n        return 1;")
    assert found and "discarded" in found[0].explanation


@pytest.mark.parametrize("decl", ["(bool ok, bytes memory data)", "(bool ok, )"])
def test_checked_flag_gives_no_finding(decl: str) -> None:
    assert _unchecked(f"{decl} = t.call(payload);\n        require(ok);\n        return 1;") == []


def test_named_flag_never_used_is_still_reported_when_data_is_used() -> None:
    found = _unchecked("(bool ok, bytes memory data) = t.call(payload);\n        return data.length;")
    assert found and "'ok'" in found[0].explanation


def test_flag_declared_earlier_and_assigned_in_tuple() -> None:
    body = "bool ok;\n        (ok, ) = t.call(payload);\n        require(ok);\n        return 1;"
    assert _unchecked(body) == []


def test_bare_call_is_still_reported() -> None:
    assert _unchecked("t.call(payload);\n        return 1;")


# ------------------------------------------------------------- A15 (keyword)

@pytest.mark.parametrize("text", [
    "uint contractBalance = 1;",
    "uint libraryCount = 2;",
    "uint interfaceId = 3;",
    "// contract Foo {}\nuint x = 1;",
    'string s = "contract Foo {}";',
])
def test_text_without_a_real_declaration_could_not_be_checked(text: str) -> None:
    assert scan_text(text).verdict == Verdict.COULD_NOT_BE_CHECKED


@pytest.mark.parametrize("header", [
    "contract C", "abstract contract C is Base", "library L", "interface I",
    "contract\n    C",
])
def test_real_declarations_are_still_scanned(header: str) -> None:
    result = scan_text(header + " {\n}\n")
    assert result.verdict != Verdict.COULD_NOT_BE_CHECKED
