"""A14: unchecked_call gives no finding when the success flag is discarded
but the returned data variable is read later.

Code path: gulyabani/contract_gate/rules/rule_unchecked_call.py, scan().
For "(, bytes memory data) = t.call(...)" and "(bool, bytes memory data) = ..."
the names left of "=" are filtered to ["data"], so `data` is taken as the
success flag. A later read of `data` then hides the unchecked call.
"""

import pytest

from gulyabani.contract_gate import scan_text

TEMPLATE = """
contract C {{
    function f(address t, bytes calldata payload) external returns (uint256) {{
        {decl} = t.call(payload);
        return data.length;
    }}
}}
"""

FORMS = [
    "(, bytes memory data)",
    "(bool, bytes memory data)",
]


@pytest.mark.parametrize(
    "decl",
    [pytest.param(f, marks=pytest.mark.xfail(strict=True, reason="A14: claim not yet fixed"))
     for f in FORMS],
)
def test_discarded_success_flag_is_reported(decl: str) -> None:
    result = scan_text(TEMPLATE.format(decl=decl))
    assert [f for f in result.findings if f.rule_id == "unchecked_call"]
