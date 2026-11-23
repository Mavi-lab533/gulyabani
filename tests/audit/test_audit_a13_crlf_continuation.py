"""A13: solidity_text.mask mishandles a backslash line continuation with CRLF.

Code path: gulyabani/contract_gate/solidity_text.py, mask(), string branch.
For a backslash followed by CRLF inside a string, the loop skips the backslash and the CR
(j += 2) and lands on the LF, which it treats as the end of the string. The real closing
quote then opens a NEW string, so masking is inverted for the rest of the line. The same
source with LF only is masked correctly.
"""

import re

import pytest

from gulyabani.contract_gate.solidity_text import mask

CONTINUATION_LF = "\\\n"
CONTINUATION_CRLF = "\\\r\n"


def _shape(masked: str) -> str:
    """Masked text without spaces and carriage returns, to compare LF and CRLF."""
    return re.sub(r"[ \r]", "", masked)


# CONT is replaced with the continuation (str.format cannot be used: Solidity has braces).
HIDDEN_CODE = (
    'contract C { string s = "aCONTb"; '
    "function f() public { require(tx.origin == msg.sender); } }"
)

VISIBLE_STRING = 'contract C { string s = "aCONTb"; string t = "tx.origin"; }'


def _source(template: str, continuation: str) -> str:
    return template.replace("CONT", continuation)


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="A13: claim not yet fixed")
def test_code_after_crlf_continuation_string_stays_visible() -> None:
    lf = mask(_source(HIDDEN_CODE, CONTINUATION_LF))
    crlf = mask(_source(HIDDEN_CODE, CONTINUATION_CRLF))
    assert "tx.origin" in lf  # LF is handled correctly today
    assert "tx.origin" in crlf
    assert _shape(crlf) == _shape(lf)


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="A13: claim not yet fixed")
def test_string_after_crlf_continuation_string_stays_masked() -> None:
    lf = mask(_source(VISIBLE_STRING, CONTINUATION_LF))
    crlf = mask(_source(VISIBLE_STRING, CONTINUATION_CRLF))
    assert "tx.origin" not in lf  # LF is handled correctly today
    assert "tx.origin" not in crlf
    assert _shape(crlf) == _shape(lf)
