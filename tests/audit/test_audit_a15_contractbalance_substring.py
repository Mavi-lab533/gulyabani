"""A15: scan_text accepts a file as Solidity because "contract" is a substring.

Code path: gulyabani/contract_gate/scanner.py, scan_text(): the check
`"contract" not in masked and "library" not in masked and "interface" not in masked`
is a plain substring test, so the identifier `contractBalance` passes it.
Correct: no real contract/library/interface keyword -> could_not_be_checked.
"""

import pytest

from gulyabani.contract_gate import scan_text
from gulyabani.contract_gate.finding import Verdict


@pytest.mark.xfail(strict=True, reason="A15: claim not yet fixed")
def test_identifier_containing_contract_is_not_a_contract() -> None:
    result = scan_text("uint contractBalance = 1;")
    assert result.verdict == Verdict.COULD_NOT_BE_CHECKED
