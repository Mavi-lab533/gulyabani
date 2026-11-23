"""A7: decoded children vanish when a diff excerpt already covers the signal.

Code path: gulyabani/court/gulyabani_grimoire.py `Admission.offer_candidate`
returns early when `offer(candidate.excerpt)` is False. `offer` is False for a
"contained" excerpt (already shown by a diff excerpt), so the decoded children
of that candidate are never offered. `build_grimoire` offers children only
through `offer_candidate`, so the decoded payload is lost from the grimoire.

Fixed in task 22.1: the children are also offered when the candidate is already shown by an
admitted excerpt, but not when the candidate did not fit the budget.
"""

from __future__ import annotations

from gulyabani.court.gulyabani_grimoire import Admission, Candidate
from gulyabani.court.windows import DIFF_NOTE
from gulyabani.models import Excerpt

PATH = "extension/src/main.js"


def _diff_excerpt() -> Excerpt:
    diff_lines = [f"added{i}" for i in range(1, 11)]
    return Excerpt(
        number=0, file_path=PATH, start_line=1, end_line=10,
        text=DIFF_NOTE + "\n" + "\n".join(diff_lines), kind="diff",
    )


def _child() -> Excerpt:
    return Excerpt(
        number=0, file_path=PATH, start_line=3, end_line=4, text="decoded payload: http://localhost/x",
        kind="decoded",
    )


def test_decoded_child_is_offered_when_its_origin_is_inside_a_diff_excerpt() -> None:
    admission = Admission(budget=100_000)
    diff_lines = [f"added{i}" for i in range(1, 11)]
    diff = Excerpt(
        number=0, file_path=PATH, start_line=1, end_line=10,
        text=DIFF_NOTE + "\n" + "\n".join(diff_lines), kind="diff",
    )
    assert admission.offer(diff)  # setup: the diff excerpt is admitted

    origin = Excerpt(number=0, file_path=PATH, start_line=3, end_line=4, text="added3\nadded4", kind="code")
    child = Excerpt(
        number=0, file_path=PATH, start_line=3, end_line=4, text="decoded payload: http://localhost/x",
        kind="decoded",
    )
    admission.offer_candidate(Candidate(origin, match_count=1, children=[child]))

    assert child in admission.admitted, "the decoded payload must still reach the grimoire"


def test_the_contained_origin_is_not_admitted_twice_and_the_child_follows_the_diff() -> None:
    admission = Admission(budget=100_000)
    assert admission.offer(_diff_excerpt())
    origin = Excerpt(number=0, file_path=PATH, start_line=3, end_line=4, text="added3\nadded4", kind="code")
    child = _child()

    admitted = admission.offer_candidate(Candidate(origin, match_count=1, children=[child]))

    assert admitted is False  # the origin's lines are already shown by the diff excerpt
    assert [e.kind for e in admission.admitted] == ["diff", "decoded"]
    assert child.number == 2


def test_a_child_is_not_offered_when_its_origin_did_not_fit_the_budget() -> None:
    origin = Excerpt(number=0, file_path=PATH, start_line=3, end_line=4, text="x" * 500, kind="code")
    child = _child()
    admission = Admission(budget=200)  # too small for the origin, big enough for the child

    assert admission.offer_candidate(Candidate(origin, match_count=1, children=[child])) is False
    assert admission.admitted == []


def test_children_of_an_admitted_origin_are_still_offered() -> None:
    admission = Admission(budget=100_000)
    origin = Excerpt(number=0, file_path=PATH, start_line=3, end_line=4, text="added3\nadded4", kind="code")
    child = _child()

    assert admission.offer_candidate(Candidate(origin, match_count=1, children=[child])) is True
    assert admission.admitted == [origin, child]
