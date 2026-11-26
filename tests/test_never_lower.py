"""The shared floor rule `gulyabani/never_lower.py` (Group 27b): matching by place and name, and the verdict rank."""

from __future__ import annotations

import pytest

from gulyabani.court import contract_judge
from gulyabani.models import Finding
from gulyabani.never_lower import (
    finding_key,
    missing_or_lowered,
    never_lower,
    restore_missing,
    verdict_never_lower,
)


def finding(path: str = "a.sol", line: int = 3, technical: str = "tx.origin", severity: str | None = "medium") -> Finding:
    return Finding(path, line, line, "require(tx.origin == owner);", severity, "phrase", technical)  # type: ignore[arg-type]


def test_the_contract_judge_uses_the_shared_function() -> None:
    assert contract_judge.never_lower is never_lower


def test_the_key_is_file_line_and_technical_name() -> None:
    assert finding_key(finding()) == ("a.sol", 3, "tx.origin")


def test_findings_are_matched_by_place_and_name_not_by_position() -> None:
    first, second = finding(line=3), finding(line=9, technical="selfdestruct")
    assert never_lower([first, second], [second, first])
    assert never_lower([first, second], [finding(line=1, technical="new"), second, first])


def test_a_missing_finding_fails() -> None:
    assert not never_lower([finding(line=3), finding(line=9)], [finding(line=3)])


def test_a_finding_moved_to_another_line_or_name_fails() -> None:
    assert not never_lower([finding(line=3)], [finding(line=4)])
    assert not never_lower([finding(technical="tx.origin")], [finding(technical="other")])
    assert not never_lower([finding(path="a.sol")], [finding(path="b.sol")])


@pytest.mark.parametrize(("old", "new", "ok"), [
    ("medium", "high", True), ("medium", "medium", True), ("medium", "low", False), ("high", "medium", False),
    ("low", "high", True), (None, "low", True), ("low", None, True), ("medium", None, False),
])
def test_severity_may_rise_but_never_fall(old: str | None, new: str | None, ok: bool) -> None:
    assert never_lower([finding(severity=old)], [finding(severity=new)]) is ok


def test_findings_with_the_same_key_are_compared_with_the_best_severity_in_after() -> None:
    before = [finding(severity="high"), finding(severity="low")]
    assert never_lower(before, [finding(severity="high")])
    assert not never_lower(before, [finding(severity="medium")])


def test_the_quote_text_does_not_decide_the_match() -> None:
    changed = Finding("a.sol", 3, 3, "a different quote on the same line", "medium", "phrase", "tx.origin")
    assert never_lower([finding()], [changed])


def test_restore_missing_adds_back_what_is_gone_and_does_not_raise() -> None:
    kept, gone, lowered = finding(line=1), finding(line=2), finding(line=3, severity="high")
    after = [kept, finding(line=3, severity="low")]
    assert missing_or_lowered([kept, gone, lowered], after) == [gone, lowered]
    healed = restore_missing([kept, gone, lowered], after)
    assert never_lower([kept, gone, lowered], healed) and healed[: len(after)] == after
    assert restore_missing([], []) == []


@pytest.mark.parametrize(("before", "after", "ok"), [
    ("unscanned", "unscanned", True), ("unscanned", "clean", True), ("unscanned", "malicious", True),
    ("clean", "unscanned", False), ("clean", "clean", True), ("clean", "suspicious", True),
    ("suspicious", "clean", False), ("suspicious", "unscanned", False), ("suspicious", "malicious", True),
    ("malicious", "suspicious", False), ("malicious", "malicious", True),
])
def test_verdict_rank_never_lowers(before: str, after: str, ok: bool) -> None:
    assert verdict_never_lower(before, after) is ok
